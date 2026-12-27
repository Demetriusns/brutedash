# Council review brief — 2026-12-27 — Robustness ROB-6: XML ingest skip keyed on mtime only

For: council seats (research, repair, innovation; security/attack seats vacant).
Verdict wanted: exactly one of APPLY / ADAPT / REJECT as the first token,
then reasons. Word cap: 120 words. No flattery, no hedging.
Risk score (pre-filled): LOW 3/10 — local log-ingestion bookkeeping only;
no network, auth, or egress surface; re-parse is already incremental.

## Verified facts (head-checked against source at HEAD e0c7326)

- netmon/ingest.py run_ingest(): the .xml branch skips an export solely
  on `state.get("mtime") == mtime`. The .log branch in the same loop got
  wholesale-replacement detection via a stored inode (council review,
  2026-10-18); the XML branch never did. ingest_state stores mtime,
  offset, inode — no size column.
- Head reproduction today (scratch DB, venv python): pass 1 ingests 1
  event from security.xml. The file is then replaced wholesale (new
  inode, one additional NEWER event, size changed) with the mtime
  restored exactly via os.utime. Passes 2 and 3 ingest 0 events: the
  replacement is skipped forever and the newer event is never ingested.
  Real-world vector: re-export/copy tools that preserve timestamps
  (robocopy, cp -p, archive extraction) or a same-name replacement.
- Re-parsing a changed XML export is safe by construction: the branch
  passes since_ts=_xml_max_ts(basename) (newest stored ts for that
  file), so only newer events are inserted; unchanged content re-parsed
  inserts nothing.

## Proposal (one focused batch)

1. db.py: add a `size` column to ingest_state with the same
   try/except migration pattern the inode column got; extend
   ingest_state_get/set with an optional size (existing callers and
   pre-migration DBs keep working, size=None).
2. ingest.py XML branch: skip only when mtime AND size AND inode all
   match the stored state; a stored None (pre-migration row) counts as
   a match for that field, mirroring the .log branch's tolerance, and
   the row is rewritten with the full key after the pass. Both branches
   pass the current size to ingest_state_set.
3. New tests (tests/test_council_20261227.py): replaced export with
   preserved mtime is re-parsed and its newer event ingested; truly
   unchanged export still skipped (no duplicate inserts on re-parse);
   in-place append with changed size/mtime re-parsed incrementally;
   ingest_state size round-trip incl. legacy set without size.
