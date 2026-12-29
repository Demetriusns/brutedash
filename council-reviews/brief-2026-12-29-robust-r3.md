# Council brief — ROB-R3: XML ingest stamps file "done" after a failed parse (2026-12-29)

For: council seats (research / repair / innovation / engineering). Verdict wanted per
seat: APPLY / ADAPT / REJECT on the plan below, max 120 words, no
flattery, no hedging.

## Objective

Stop run_ingest() from marking a Windows event XML export as fully
ingested when its parse failed, so a transient failure (Windows sharing
violation / OSError, or a mid-stream ParseError) is retried on the next
pass instead of losing that file's remaining events forever.

## Decision criteria

APPLY if: (1) a file-level parse/open failure provably leaves no
ingest_state stamp, so the next pass re-parses it; (2) a successful parse
(including one with ordinary per-event skips) still stamps as today;
(3) the deliberate entity-declaration rejection still stamps (permanent,
security-motivated rejection — retrying it every pass adds scan cost and
no recovery); (4) the public 2-tuple return of stream_security_xml /
parse_security_xml is unchanged for all existing callers and tests;
(5) the diff stays inside netmon/ingest.py + tests. ADAPT if the plan
works but one criterion needs a change you can name. REJECT if a
criterion cannot be met.

## Verified facts (head-checked against source at HEAD d50910d)

- netmon/ingest.py run_ingest() XML branch (~1056-1082): calls
  stream_security_xml(path, since_ts=_xml_max_ts(...),
  emit=dbm.insert_host_events), then unconditionally falls through to
  dbm.ingest_state_set(path, mtime, new_offset=0, ino, size). The next
  pass's ROB-6 skip key (mtime+size+inode) then matches and the file is
  skipped forever.
- stream_security_xml() (~402-424) conflates failure kinds in its
  `skipped` return: per-event skips (an Event element that fails
  _parse_event_xml), the entity rejection (returns (0, 1)), and a
  file-level ParseError/OSError (returns (count_so_far, skipped + 1)).
  A caller cannot distinguish "file failed" from "some events skipped".
- Head reproduction at HEAD d50910d: a corrupt XML file ("<Events><broken")
  in the watch dir — run_ingest() returned skipped=1, events=0, and
  ingest_state_get(path) returned a full stamp (mtime, inode, size).
  BUG REPRODUCED.
- Batches emitted before a mid-stream error stay emitted
  (keep-what-was-parsed rule, 2026-11-01). A retry is safe: the retry
  passes since_ts=_xml_max_ts(basename), so already-stored events are
  not re-inserted by the incremental filter.
- Weekly council review 2026-12-27 (review-2026-12-27-robust-verdict.md)
  flagged this as ROB-R3, Medium.

## Proposed fix

1. Add a private report helper in netmon/ingest.py:
   `_stream_security_xml_report(path, since_ts, emit, batch_size)`
   returning (count, skipped, failed), where failed is True only when
   the streaming core raised ET.ParseError/OSError. The entity rejection
   returns failed=False. stream_security_xml() becomes a thin wrapper
   returning the first two values (public shape unchanged).
2. run_ingest() XML branch uses the report helper: on failed=True it
   does NOT call ingest_state_set for that file (events already emitted
   stay; summary["skipped"] still counts the failure; a stderr line
   names the deferred file), so the next pass retries it. On
   failed=False it stamps exactly as today.
3. New tests: corrupt XML leaves no ingest_state stamp and, after the
   file is repaired (same path), a later pass ingests its events;
   entity-rejected file still stamps; valid file with one unparsable
   Event still stamps; report helper returns failed=True/False for the
   corrupt/entity/valid cases; existing stream/wrapper shapes unchanged.

## Risks named

- A permanently corrupt file is re-parsed every pass (bounded: watch-dir
  exports, streaming parse, since_ts filter) — accepted as the price of
  recovering transient failures; it already costs one parse today on its
  first pass, and the alternative is silent permanent data loss.
- Non-chronological events in a partially emitted file could in theory
  re-emit on retry — same exposure as the existing incremental
  _xml_max_ts logic, unchanged by this batch.

Verdicts wanted: APPLY / ADAPT / REJECT + the single biggest risk you see.

## Council outcome (run-2026-12-29-robust-r3)

- repair: APPLY (clean file). research: ADAPT — add a retry limit or
  backoff for permanently corrupt files. innovation: empty (free-pool
  class, FAILED). Quorum: repair APPLY + research ADAPT = ship with the
  named adaptation.
- Adaptation adopted in the shipped fix: consecutive-failure count in
  meta per path; after 3 consecutive failures, retries wait at least
  3,600s between attempts (no stamp, no parse cost while backed off);
  the count clears on the first successful parse. Transient failures
  still retry on the very next pass.
