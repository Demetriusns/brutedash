"""ipintel.py -- best-effort IP enrichment for brutedash briefs.

Before writing a technical brief, the analyst enriches the attacker IP
(geolocation + hosting/proxy signals) so the brief carries context beyond
the raw log lines. This is the project's "tool use": gather evidence with a
tool, then reason over it.

Uses the free ipapi.co endpoint over HTTPS (no key needed). Results are
cached in SQLite for 24h; failures are cached for 10 minutes so an outage
costs one stall per IP per window, not one per brief. Any failure -- no
network, rate limit, reserved IP range -- returns {} and the brief is
written without enrichment. Intel never blocks the brief.

Provider note: ipapi.co does not return the proxy/hosting flags the old
ip-api provider gave, so enrichment dicts no longer carry those keys at
all -- absent means unknown, never "False". describe() renders flags
only when the keys are present.
"""
import json
import os
import sqlite3
import time
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "detections.db")
# Provider switched 2026-12-03 (owner-approved Option B of the
# 2026-10-20 Tier 2 proposal): ip-api's free endpoint is plaintext-HTTP
# only (HTTPS is a paid feature -- verified live 2026-10-20), so
# enrichment moved to ipapi.co, which serves free HTTPS. The response
# is still size-capped below and treated as untrusted context only
# (the brief shape is validated in app.py).
API_URL = "https://ipapi.co/{ip}/json/"
CACHE_TTL = 24 * 3600  # seconds
# Robustness L8 (council review, 2026-11-01): how long a failed lookup
# is cached before it is retried. A negative row is stored with empty
# country/org -- a shape _fetch() never produces (it defaults both to
# "unknown") -- so the read path can tell it apart from a real result.
NEGATIVE_CACHE_TTL = 10 * 60  # seconds
MAX_RESPONSE_BYTES = 64 * 1024  # a legit reply is a few hundred bytes
FETCH_TIMEOUT_S = 5  # per-socket-operation timeout for _fetch
# Council review 2026-12-23 (robustness, drip-feed): FETCH_TIMEOUT_S is
# per-socket-operation, so a host drip-feeding a byte every <5s kept
# every read "in time" while the single read(MAX+1) blocked unbounded
# (head reproduction: local drip server, still blocked after 9s).
# _fetch now reads in chunks against a total wall-clock deadline --
# the same fix threatintel._fetch_url got on 2026-12-20 (H2).
FETCH_DEADLINE_S = 10  # total wall-clock cap per _fetch (2x per-op)
_FETCH_CHUNK = 16 * 1024


def _db():
    # Robustness L7 (council review, 2026-11-01): timeout=30, matching
    # app.get_db() and netmon/db.py -- this module writes the same
    # detections.db and must wait out a lock, not fail at the 5s default.
    conn = sqlite3.connect(DB_PATH, timeout=30)
    # L1 (security, 2026-10-20): same file, same self-heal as app.get_db
    # -- this module also opens detections.db and must not leave a
    # fresh copy world-readable.
    try:
        if os.stat(DB_PATH).st_mode & 0o077:
            os.chmod(DB_PATH, 0o600)
    except OSError:
        pass
    conn.execute(
        "CREATE TABLE IF NOT EXISTS ip_intel ("
        "ip TEXT PRIMARY KEY, country TEXT, org TEXT, "
        "proxy INTEGER, hosting INTEGER, fetched_at REAL)"
    )
    return conn


def _fetch(ip):
    req = urllib.request.Request(API_URL.format(ip=ip),
                                 headers={"User-Agent": "brutedash/1.0"})
    started = time.monotonic()
    with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_S) as resp:
        # M3 (security, 2026-10-20): never read an unbounded body into
        # memory -- read one byte past the cap so an over-cap reply is
        # detected and dropped instead of parsed. Chunked (2026-12-23)
        # so the total deadline above is checked between reads; a
        # short read is EOF (http.client read(n) returns fewer than n
        # bytes only at end of body).
        chunks, total = [], 0
        # read1 (at most one raw socket read per call) is essential:
        # plain read(n) blocks until n bytes or EOF, so a drip-feed
        # would stall INSIDE one read and the deadline check between
        # reads would never fire. read1 returns whatever arrived, so
        # the loop re-checks the deadline after every packet. A short
        # read1 is NOT EOF -- only an empty one is. Fallback for
        # response objects without read1: plain read, where a short
        # read does mean EOF.
        read1 = getattr(resp, "read1", None)
        while total <= MAX_RESPONSE_BYTES:
            if time.monotonic() - started > FETCH_DEADLINE_S:
                raise ValueError("ipintel fetch exceeded total deadline")
            want = min(_FETCH_CHUNK, MAX_RESPONSE_BYTES + 1 - total)
            data = read1(want) if read1 is not None else resp.read(want)
            if not data:
                break
            chunks.append(data)
            total += len(data)
            if read1 is None and len(data) < want:
                break
        raw = b"".join(chunks)
    if len(raw) > MAX_RESPONSE_BYTES:
        return {}
    data = json.loads(raw.decode("utf-8"))
    # ipapi.co signals failure in-band ({"error": true, "reason": ...},
    # e.g. reserved IPs); a 429 rate-limit raises in urlopen instead and
    # is handled by lookup_ip's failure path.
    if data.get("error"):
        return {}
    # No proxy/hosting keys: ipapi.co does not provide those flags, and
    # an absent flag must stay absent -- never invent a False for a
    # signal we no longer receive.
    return {"country": data.get("country_name") or "unknown",
            "org": data.get("org") or "unknown"}


def lookup_ip(ip):
    """Return enrichment dict for ip, or {} when unavailable.

    Cached in SQLite for 24h; failures are cached for
    NEGATIVE_CACHE_TTL so a down endpoint is retried at most once per
    IP per window instead of stalling every brief. Never raises, and
    the connection is closed on every path (robustness L8: the old
    bare-except return leaked the handle whenever _fetch raised).
    """
    conn = None
    try:
        conn = _db()
        row = conn.execute(
            "SELECT country, org, proxy, hosting, fetched_at "
            "FROM ip_intel WHERE ip = ?", (ip,)).fetchone()
        if row:
            age = time.time() - row[4]
            if row[0] == "" and row[1] == "":
                # Negative marker (see NEGATIVE_CACHE_TTL): fresh
                # means "known unavailable", not a real result --
                # never return it as a positive dict.
                if age < NEGATIVE_CACHE_TTL:
                    return {}
            elif age < CACHE_TTL:
                cached = {"country": row[0], "org": row[1]}
                # Rows cached before the 2026-12-03 provider switch
                # hold real ip-api flags; newer rows store NULL (flag
                # not provided). Only surface a flag that exists.
                if row[2] is not None:
                    cached["proxy"] = bool(row[2])
                if row[3] is not None:
                    cached["hosting"] = bool(row[3])
                return cached
        try:
            intel = _fetch(ip)
        except Exception:
            intel = {}
        if intel:
            proxy = intel.get("proxy")
            hosting = intel.get("hosting")
            conn.execute(
                "INSERT OR REPLACE INTO ip_intel "
                "(ip, country, org, proxy, hosting, fetched_at) "
                "VALUES (?,?,?,?,?,?)",
                (ip, intel["country"], intel["org"],
                 None if proxy is None else int(proxy),
                 None if hosting is None else int(hosting), time.time()))
        else:
            conn.execute(
                "INSERT OR REPLACE INTO ip_intel "
                "(ip, country, org, proxy, hosting, fetched_at) "
                "VALUES (?,?,?,?,?,?)",
                (ip, "", "", 0, 0, time.time()))
        conn.commit()
        return intel
    except Exception:
        return {}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def describe(intel):
    """One-line human summary of an intel dict, for prompt evidence."""
    if not intel:
        return ""
    flags = []
    if intel.get("hosting"):
        flags.append("hosting provider")
    if intel.get("proxy"):
        flags.append("known proxy")
    suffix = f" ({', '.join(flags)})" if flags else ""
    return f"{intel.get('country', 'unknown')}, {intel.get('org', 'unknown')}{suffix}"


if __name__ == "__main__":
    import sys

    ip = sys.argv[1] if len(sys.argv) > 1 else "8.8.8.8"
    print(ip, "->", lookup_ip(ip))
