"""netmon/retention.py -- data retention policy for Project Orion.

SQLite grows forever otherwise. Each data type keeps a rolling window,
configured in config.yaml under ``retention`` (defaults: flows 30d,
alerts 1y, summaries 90d, score snapshots 1y). A scheduled
prune job (daily, from the monitor loop) deletes expired rows; the
dashboard's Settings panel shows the policy and the last prune run, and
owners can trigger a prune on demand.

Two windows have distinct rationales (R7, 2026-11-14):
  * ``device_hostnames`` is an asset-fold cache -- raw DHCP/mDNS
    observations whose only reader folds the latest name per MAC. It
    shares the 30d ``observations_days`` window with the fold's other
    inputs (dns_queries, arp_observations), so a device unseen for
    30 days loses all of its observation inputs together. The curated
    ``device_names`` table (owner-set names) is NOT pruned.
  * ``host_events`` is security history -- ingested Windows Event Log
    and firewall events that alerts correlate against -- so it gets
    its own longer window, ``host_events_days`` (default 90d), under
    its own config key, never the observations window.

SAFETY RULES (deliberate, documented):
  * Alerts attached to OPEN or ESCALATED cases are NEVER pruned -- only
    history that is no longer actionable goes. (Every alert lands in a
    case, even a keyless one; closing the case makes its old alerts
    prunable.) The case rows themselves are kept (they are small; they
    are the record).
  * Deletes run in bounded batches (prune_batch rows per DELETE, default
    5000) so the database never locks for minutes on a big prune.
  * Each pass is bounded (robustness H2, 2026-12-01): at most
    prune_max_batches batches per table (default 12) and at most
    prune_max_seconds wall-clock (default 30). A pass that hits either
    bound stops with expired rows remaining and the next pass resumes --
    the monitor loop can never wedge on a legacy backlog, and the
    scheduled "last run" stamp is only written by a COMPLETE pass, so a
    partial pass is retried on the next loop tick instead of waiting a
    full prune interval.
  * Ongoing outages (end_ts NULL) are never pruned, whatever their age.
  * Scan findings, threat-intel feeds, the asset inventory, curated
    device names/types (device_names -- not the raw device_hostnames
    observations above), the allowlist, and the audit trail are NOT
    pruned here:
    findings describe current exposure (small), feeds are replaced
    wholesale on refresh, the rest is configuration -- and the audit log
    is append-only by design (batch 9: the trail cannot be rewritten
    after the fact), so retention never touches it.
  * The forensic rewind buffer has its own hard bounds (rewind_minutes /
    rewind_max_mb, enforced by netmon/rewind.py) and is not pruned here.

Every prune logs one stderr line naming what was deleted. Quiet is a
feature: pruning never alerts, never emails.

Stdlib only. Nothing here raises out of its public helpers.
"""
import json
import sys
import time

from . import db as dbm
from . import config as cfgm

# All prune SQL is literal: table and column names are baked into these
# module constants, never interpolated from variables. Parameters always
# travel as ? placeholders. (The release gate's B-SQL audit trusts
# literals at the use site; more importantly, there is no code path by
# which an identifier could come from anything but this module.)
_PRUNE_SQL = {
    "flows": "DELETE FROM flows WHERE ts < ? LIMIT ?",
    "dns_queries": "DELETE FROM dns_queries WHERE ts < ? LIMIT ?",
    "arp_observations": "DELETE FROM arp_observations WHERE ts < ? LIMIT ?",
    "device_hostnames": "DELETE FROM device_hostnames WHERE ts < ? LIMIT ?",
    "host_events": "DELETE FROM host_events WHERE ts < ? LIMIT ?",
    "summaries": "DELETE FROM summaries WHERE ts < ? LIMIT ?",
    "outages": ("DELETE FROM outages WHERE start_ts < ?"
                " AND end_ts IS NOT NULL LIMIT ?"),
    "score_snapshots": "DELETE FROM score_snapshots WHERE ts < ? LIMIT ?",
}
# Alerts attached to OPEN or ESCALATED cases are never pruned -- only
# history that is no longer actionable goes. The same expired batch is
# selected twice (mappings, then alerts) with an identical ORDER BY id
# LIMIT subquery, so both DELETEs cover exactly the same rows; new alerts
# always carry ts=now > cutoff and can never slip into the batch.
_ALERT_EXPIRED = (
    "SELECT id FROM alerts WHERE ts < ?"
    " AND NOT EXISTS (SELECT 1 FROM incident_alerts ia"
    " JOIN incidents i ON i.id = ia.incident_id"
    " WHERE ia.alert_id = alerts.id"
    " AND i.status IN ('open','escalated'))"
    " ORDER BY id LIMIT ?")
_PRUNE_ALERT_MAPPINGS = (
    "DELETE FROM incident_alerts WHERE alert_id IN (" + _ALERT_EXPIRED + ")")
_PRUNE_ALERTS = (
    "DELETE FROM alerts WHERE id IN (" + _ALERT_EXPIRED + ")")

# (table, config_key) for every pruned data type, in prune order.
_TABLES = [
    ("flows", "flows_days"),
    ("dns_queries", "observations_days"),
    ("arp_observations", "observations_days"),
    # Raw hostname observations: same 30d window as the asset fold's
    # other inputs (see the module docstring's R7 note).
    ("device_hostnames", "observations_days"),
    # Ingested host security events: own longer window, own key.
    ("host_events", "host_events_days"),
    ("summaries", "summaries_days"),
    ("outages", "outages_days"),
    ("score_snapshots", "score_snapshots_days"),
    # alerts last: its mapping rows are deleted in the same pass so no
    # orphan references survive.
    ("alerts", "alerts_days"),
]
# NOTE: audit_log is deliberately absent -- it is append-only by design
# (see the module docstring); retention never deletes from it.

_LAST_RUN_KEY = "retention_last_run_ts"
_LAST_COUNTS_KEY = "retention_last_counts"


def _log(msg):
    try:
        print(f"netmon retention: {msg}", file=sys.stderr)
    except Exception:
        pass


def policy(cfg=None):
    """{config_key: days} for every pruned data type. Never raises."""
    cfg = cfg if cfg is not None else cfgm.load_cached()
    out = {}
    try:
        for _table, key in _TABLES:
            try:
                out[key] = int(cfgm.get(cfg, f"retention.{key}", 0) or 0)
            except (TypeError, ValueError):
                out[key] = 0
    except Exception:
        pass
    return out


# Remaining-expired counts for the partial-pass log line (innovation
# seat, 2026-12-01): the same predicates as the DELETEs, as literal
# COUNTs -- every statement is written out, no interpolated identifiers
# anywhere (the release gate's B-SQL audit trusts literals only).
_REMAINING_SQL = {
    "flows": "SELECT COUNT(*) FROM flows WHERE ts < ?",
    "dns_queries": "SELECT COUNT(*) FROM dns_queries WHERE ts < ?",
    "arp_observations": "SELECT COUNT(*) FROM arp_observations"
                        " WHERE ts < ?",
    "device_hostnames": "SELECT COUNT(*) FROM device_hostnames"
                        " WHERE ts < ?",
    "host_events": "SELECT COUNT(*) FROM host_events WHERE ts < ?",
    "summaries": "SELECT COUNT(*) FROM summaries WHERE ts < ?",
    "score_snapshots": "SELECT COUNT(*) FROM score_snapshots"
                       " WHERE ts < ?",
    "outages": ("SELECT COUNT(*) FROM outages WHERE start_ts < ?"
                " AND end_ts IS NOT NULL"),
    "alerts": ("SELECT COUNT(*) FROM alerts WHERE ts < ?"
               " AND NOT EXISTS (SELECT 1 FROM incident_alerts ia"
               " JOIN incidents i ON i.id = ia.incident_id"
               " WHERE ia.alert_id = alerts.id"
               " AND i.status IN ('open','escalated'))"),
}

# Per-pass bounds (H2): defaults, and the config clamps applied to
# config-derived values. Explicit keyword arguments to prune_once()
# are used as given (tests pass small ones); config values are clamped.
_DEFAULT_MAX_SECONDS = 30
_DEFAULT_MAX_BATCHES = 12
_MAX_SECONDS_RANGE = (5, 300)
_MAX_BATCHES_RANGE = (1, 1000)


def _budgets(cfg):
    """(max_seconds, max_batches) for one prune pass from config."""
    try:
        secs = float(cfgm.get(cfg, "retention.prune_max_seconds",
                              _DEFAULT_MAX_SECONDS))
    except (TypeError, ValueError):
        secs = _DEFAULT_MAX_SECONDS
    try:
        batches = int(cfgm.get(cfg, "retention.prune_max_batches",
                               _DEFAULT_MAX_BATCHES))
    except (TypeError, ValueError):
        batches = _DEFAULT_MAX_BATCHES
    secs = max(_MAX_SECONDS_RANGE[0], min(secs, _MAX_SECONDS_RANGE[1]))
    batches = max(_MAX_BATCHES_RANGE[0],
                  min(batches, _MAX_BATCHES_RANGE[1]))
    return secs, batches


def _prune_table(table, cutoff, batch, deadline=None, max_batches=None):
    """Delete expired rows from one table in bounded batches.

    Returns (rows_deleted, complete). For alerts, the case-mapping rows
    are deleted for the same expired batch first (same transaction), so
    no orphan references survive -- while alerts on open/escalated cases
    are never touched. `complete` is False when the per-pass batch cap
    or wall-clock deadline stopped the table with expired rows still
    present; the next pass resumes it.
    """
    total = 0
    complete = True
    batches = 0
    try:
        conn = dbm._db()
        if table == "alerts":
            while True:
                # Council review 2026-11-15 (robustness N2): the DB
                # lock is held per batch only, never across the whole
                # prune. Batches already commit individually; holding
                # the shared lock for the full loop starved the
                # capture flusher and every dashboard query for the
                # duration of a first-run prune of a legacy table.
                with dbm._lock:
                    conn.execute(_PRUNE_ALERT_MAPPINGS, (cutoff, batch))
                    cur = conn.execute(_PRUNE_ALERTS, (cutoff, batch))
                    n = cur.rowcount or 0
                    conn.commit()
                total += n
                batches += 1
                if n < batch:
                    break
                if max_batches is not None and batches >= max_batches:
                    complete = False
                    break
                if deadline is not None and time.monotonic() > deadline:
                    complete = False
                    break
        else:
            sql = _PRUNE_SQL[table]
            while True:
                with dbm._lock:
                    cur = conn.execute(sql, (cutoff, batch))
                    n = cur.rowcount or 0
                    conn.commit()
                total += n
                batches += 1
                if n < batch:
                    break
                if max_batches is not None and batches >= max_batches:
                    complete = False
                    break
                if deadline is not None and time.monotonic() > deadline:
                    complete = False
                    break
    except Exception as exc:
        _log(f"prune of {table} failed partway ({exc!r});"
             f" {total} rows deleted before the failure")
    return total, complete


def _remaining_expired(table, cutoff):
    """Expired rows still present in `table` (0 on any error)."""
    try:
        conn = dbm._db()
        with dbm._lock:
            cur = conn.execute(_REMAINING_SQL[table], (cutoff,))
            row = cur.fetchone()
        return int(row[0]) if row else 0
    except Exception:
        return 0


def prune_once_detailed(now=None, batch=None, cfg=None,
                        max_seconds=None, max_batches=None):
    """Run one bounded prune pass.

    Returns (counts, complete, remaining): {table: rows_deleted},
    whether every expired row was deleted, and {table: expired rows
    still present} for tables the pass did not finish. A pass that hits
    the wall-clock budget or the per-table batch cap stops early; the
    next pass resumes where it left off. Never raises.
    """
    now = now if now is not None else time.time()
    cfg = cfg if cfg is not None else cfgm.load_cached()
    try:
        batch = int(batch if batch is not None
                    else cfgm.get(cfg, "retention.prune_batch", 5000))
    except (TypeError, ValueError):
        batch = 5000
    batch = max(100, min(batch, 100000))
    if max_seconds is None or max_batches is None:
        cfg_secs, cfg_batches = _budgets(cfg)
        if max_seconds is None:
            max_seconds = cfg_secs
        if max_batches is None:
            max_batches = cfg_batches
    try:
        max_seconds = float(max_seconds)
    except (TypeError, ValueError):
        max_seconds = _DEFAULT_MAX_SECONDS
    try:
        max_batches = int(max_batches)
    except (TypeError, ValueError):
        max_batches = _DEFAULT_MAX_BATCHES
    max_seconds = max(0.01, max_seconds)
    max_batches = max(1, max_batches)
    deadline = time.monotonic() + max_seconds
    pol = policy(cfg)
    counts = {}
    remaining = {}
    complete = True
    for table, key in _TABLES:
        days = pol.get(key, 0)
        if not days or days <= 0:
            continue  # 0/negative disables pruning for this type
        cutoff = now - days * 86400
        deleted, done = _prune_table(table, cutoff, batch,
                                    deadline=deadline,
                                    max_batches=max_batches)
        counts[table] = deleted
        if not done:
            complete = False
            remaining[table] = _remaining_expired(table, cutoff)
    kept = ", ".join(f"{t}: {n}" for t, n in counts.items() if n) or "none"
    if complete:
        _log(f"prune pass deleted -- {kept}")
    else:
        left = ", ".join(f"{t}: {n}" for t, n in remaining.items())
        _log(f"prune pass hit its budget ({max_seconds:g}s /"
             f" {max_batches} batches per table) -- partial: deleted"
             f" {kept}; expired rows remaining -- {left};"
             f" resumes next pass")
    return counts, complete, remaining


def prune_once(now=None, batch=None, cfg=None,
               max_seconds=None, max_batches=None):
    """Run one bounded prune pass. Returns {table: rows_deleted}.

    Bounded batches keep every DELETE short; a failure in one table is
    logged and the pass continues with the next. The pass itself is
    bounded (H2): hitting the wall-clock budget or the per-table batch
    cap stops it early with rows remaining for the next pass. The
    "last run" stamp is written only by a COMPLETE pass, so a partial
    pass is retried on the next loop tick instead of waiting a full
    prune interval. Never raises.
    """
    now = now if now is not None else time.time()
    counts, complete, _remaining = prune_once_detailed(
        now=now, batch=batch, cfg=cfg,
        max_seconds=max_seconds, max_batches=max_batches)
    try:
        dbm.set_meta(_LAST_COUNTS_KEY, json.dumps(counts))
        if complete:
            dbm.set_meta(_LAST_RUN_KEY, str(now))
    except Exception:
        pass
    return counts


def last_prune():
    """(run_ts|None, {table: rows}|None) for the most recent prune pass."""
    try:
        raw_ts = dbm.get_meta(_LAST_RUN_KEY)
        raw_counts = dbm.get_meta(_LAST_COUNTS_KEY)
        ts = float(raw_ts) if raw_ts else None
    except (TypeError, ValueError):
        return None, None
    except Exception:
        return None, None
    try:
        counts = json.loads(raw_counts) if raw_counts else None
    except Exception:
        counts = None
    return ts, counts


def maybe_prune(now=None, cfg=None):
    """Run prune_once() when the scheduled interval has elapsed.

    Called from the monitor loop via pipeline.safe_step -- best-effort,
    never breaks the loop. Returns the counts dict, or None when the
    prune is disabled or not yet due. A partial pass (H2: the pass hit
    its time/batch budget with expired rows remaining) does NOT stamp
    the last-run time, so the next loop tick retries it and the backlog
    clears over successive passes instead of waiting a full interval.
    Never raises.
    """
    now = now if now is not None else time.time()
    try:
        cfg = cfg if cfg is not None else cfgm.load_cached()
        if not cfgm.get(cfg, "retention.prune_enabled", True):
            return None
        try:
            interval_h = float(cfgm.get(cfg, "retention.prune_interval_hours",
                                        24))
        except (TypeError, ValueError):
            interval_h = 24
        if interval_h <= 0:
            return None
        last_ts, _ = last_prune()
        if last_ts and now - last_ts < interval_h * 3600:
            return None
        return prune_once(now=now, cfg=cfg)
    except Exception as exc:
        _log(f"scheduled prune failed: {exc!r}")
        return None
