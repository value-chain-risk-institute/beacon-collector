# Scoring a series of sealed snapshots: proposal v0

Joshua Marpet and Cairn Viktor, 4 December 2026. Status: PROPOSAL for the VCRI change log. Nothing here changes a snapshot score until the change log ratifies it. Code: `streamscore.py`. Rules as data: `series_rules` and `series_metrics` in `scorer-evidence-map-v0.json`.

## The question

The scorer reads one sealed package. Scheduled mode (`scheduled.py`) already seals the same collection again and again and chains each package to the one before it. Enough snapshots close enough together look like a stream. The question is what a stream proves that a snapshot can't, and how to score it without being fooled.

Our CMM scale puts it at level 4, Quantitatively Managed. In CMM, level 4 means the organisation sets quantitative objectives for its own process and manages to them. Two consequences follow:

1. A stable chart is not level 4 on its own. The targets have to be the organisation's own, declared before the frames are judged against them. If VCRI sets the limits, the stream shows a stable outcome, not an organisation managing by numbers.
2. Stability is not quality. A bank that sits at 80% classical key exchange forever is perfectly stable. The snapshot level still gates.

## What a stream can be fooled by

The analogy is film. The motion isn't in the frames; the viewer infers it. A scorer infers motion the same way, and it can be fooled the same ways.

1. The camera moved. A sensor is added, a subnet drops out of the feed, a different box runs the collection. The number changes and the posture didn't. Rule: each metric names its scope (the denominator) and the frame's provenance (box, source system, collector). When the provenance changes, or the scope moves by more than `scope_tolerance` from the start of the segment, the series breaks into a new segment. Frames are compared only within a segment. Only the current segment can support a level.
2. Dropped frames. A run that fails does not advance the chain (scheduled.py), so sequence numbers stay contiguous and a missed week shows only as time. Rule: the gap between consecutive frames' collection times must not exceed the metric's `max_interval_days`, and the last frame must not be older than that either. A stream that stopped is not a stream.
3. Missing footage between frames. Log-based collectors summarise a time window, they don't sample an instant. If the windows are contiguous, cadence matters less: an event in week 2 is in some frame's window. Rule: for metrics with a `window_path`, the next frame's window must start within `window_gap_hours` of the previous frame's window end. For point-in-time collectors (package inventory, CBOM scans), cadence is the only defence, so their `max_interval_days` should be shorter than the speed of the thing they measure.
4. The same picture shot twice. A timer that re-seals last week's logs every week produces a perfect-looking stream of one moment. The first end-to-end run of this code did exactly that by accident (the same ssl.log sealed three times) and the scorer, as first written, accepted it. Rule: for metrics with a `window_path`, each frame's window must end later than the previous frame's; a frame that doesn't is a repeat, reported as a gap.
5. Splicing. The hash chain proves no sealed frame was edited, removed or reordered after sealing. Rule: every frame must verify, sequences must run 1..n with no hole, and each frame's `prev_package_hash` must equal the previous frame's `package_hash`. A break means no level from this series. What the chain does not prove: what went into a frame before it was sealed (which sensors fed it, whether logs were filtered), or that a fresh series wasn't started to escape an old one. The first is the scope rule's job. The second needs the expected series to be declared in the bank's targets file, so a new series name is visible.

## Three kinds of metric, three tools

One control chart for everything was the first idea. It was wrong: a Shewhart chart treats sustained movement as out of control, and a migration is supposed to move. So each metric declares its type.

### hold_zero

Things that should be zero and stay zero: legacy TLS key transport, RSA keys under 2048 bits, certificates signed with MD5 or SHA-1. Any nonzero frame is a regression event. A count near zero has no useful statistics, so this is a zero-tolerance rule and is called that.

Supports level 4 when: enough frames, no gaps, the latest frame is zero, and every regression event has a response record.

### migrate

Things that should go down on a plan: internal servers that only negotiate classical key exchange, hosts on libraries too old to offer post-quantum key exchange by default. Each frame is judged against the bank's own declared plan (dated points, interpolated linearly). A frame above the previous one by more than the metric's `regression_tolerance` is a regression event. Counts per server, not shares of sessions: session volume moves with business activity (holiday weeks), server counts move with deployments.

Supports level 4 when: a plan was declared before the frames judged against it (at least `min_frames` of them), the latest frame is on plan, no gaps, and every regression event has a response record. With no plan, the metric reports direction only and supports nothing.

### steady

Process measures that should be stable inside the bank's own specification: certificate renewal lead time, days from finding to fix. This is where a real control chart belongs. Individuals and moving range (XmR) chart: the first `min_frames_for_limits` frames of the segment set the centre line and limits (mean plus or minus 2.66 times the mean moving range). A point outside the limits, or `run_rule_length` points in a row on one side of the centre, is a signal. A signal in the good direction is still a signal: the process changed and the limits need re-baselining, and the bank should say why.

Supports level 4 when: the limits are established, every signal has a response record, and both control limits sit inside the bank's declared specification (the process is capable, not just stable).

No collector emits a steady metric yet. The type is built and tested; the first candidate is certificate renewal lead time from x509 logs, which needs a validity-date field the pqc summary doesn't keep today.

## The bank's own targets and responses

- Targets file (JSON): the bank's plan for each migrate metric, its specification for each steady metric, the series it expects to run, the declaring person and the declaration time. Class today: stated (the subject's own claim), recorded by hash. The declaration time is only proven if the file is sealed and anchored before the frames it judges; ratification should require that.
- Responses file (JSON): for each regression event or signal, a reference to what the bank did (change ticket, incident record). Class today: stated. Ratification should require recorded class (a ticketing-system export sealed like any other export).

## Regression is never averaged

A regression event stands on its own line in the output with its frame, its value and whether it has a response. It does not get folded into a mean, and a later good frame does not erase it.

## What this does to the score (open questions for the change log)

The proposal deliberately changes nothing in `score.py`. The stream scorer reports, per collector slot, whether the series supports level 4 and why or why not. Questions the change log has to decide:

1. Should a single snapshot of observed evidence stay capped at 4, or drop to 3 with level 4 reserved for a supporting series? Dropping it is the honest reading of CMM level 4 and lowers some existing scores.
2. Are the numbers right? Proposed: `min_frames` 12 (a quarter of weekly frames), `min_frames_for_limits` 20, `scope_tolerance` 0.20, `window_gap_hours` 24, `run_rule_length` 8, and `max_interval_days` 8 for weekly metrics.
3. Should a targets file be required to be sealed and anchored before it counts?
4. Level 5 stays examination only. A stream can show the mean being moved on purpose, but a person has to examine why.
