#!/usr/bin/env python3
"""streamscore.py, series scoring for scheduled evidence (v0, ratified 2026-12-04; numbers provisional).

score.py reads one sealed package. This reads a scheduled series of them (one job
directory written by scheduled.py) and answers a different question: does the
series show the organisation managing a metric to its own declared targets? That
is the CMM level 4 question. Method and open questions:
METHODOLOGY-series-scoring-v0.md. Rules as data: series_rules and
series_metrics in the evidence map.

  streamscore.py seal-targets TARGETS.json --out-dir DIR [--sign]   # BEFORE the frames
  streamscore.py JOB_DIR [--map scorer-evidence-map-v0.json] [--targets DIR/package.json]
                         [--responses R.json] [--registry DIR] [--now ISO8601]
                         [--json OUT.json]

JOB_DIR is <state>/<series>/<job>/ from scheduled.py (holds seqNNNN-*/package.json).

Rules of the house, in code:
  - Fail closed. Every frame is verified; a frame that does not verify, a hole in
    the sequence or a broken prev_package_hash link means this series supports no
    level. Metrics are still shown over verified frames, marked untrusted.
  - Three metric types, never one chart: hold_zero (zero tolerance), migrate
    (against the bank's own dated plan), steady (XmR control chart inside the
    bank's own specification).
  - The camera must not move: provenance and the metric's scope are compared, and a
    change starts a new segment. Only the current segment can support a level.
  - Gaps are gaps: cadence, window contiguity and staleness are checked.
  - Regressions are listed one by one, never averaged.
  - The organisation's targets count only when sealed and anchored (seal-targets);
    a plan is judged from its proven anchor time, never the date written in it.
  - This file changes no score by itself. score.py --stream reads its JSON: observed
    evidence reaches level 4 only on a slot whose series supports it, and only in
    the package that is the series' latest frame. Level 5 is never awarded.
"""
import argparse
import contextlib
import datetime
import glob
import io
import json
import os
import sys

import beaconlib as bl

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA = "vcri.beacon.stream-score/v0"
NOT_COLLECTED = "not collected in this series"


# ---------------------------------------------------------------- helpers

def load(path):
    with open(path) as f:
        return json.load(f)


def get_path(obj, dotted):
    cur = obj
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def parse_t(s):
    if not s:
        return None
    if isinstance(s, (int, float)):
        return datetime.datetime.fromtimestamp(float(s), datetime.timezone.utc)
    s = str(s).strip()
    if len(s) == 10:  # a bare date in a plan
        s += "T00:00:00+00:00"
    t = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    if t.tzinfo is None:
        t = t.replace(tzinfo=datetime.timezone.utc)
    return t


def days(a, b):
    return (b - a).total_seconds() / 86400.0


# ---------------------------------------------------------------- frames

def load_frames(job_dir, registry=None):
    """Every package under the job directory, verified, ordered by chain sequence."""
    frames = []
    for path in glob.glob(os.path.join(job_dir, "seq*", "package.json")):
        try:
            pkg = load(path)
        except (OSError, ValueError) as e:
            frames.append({"path": path, "verified": False, "why": "unreadable: %s" % type(e).__name__,
                           "sequence": None})
            continue
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            ok = bl.verify_package(pkg, blob_dir=os.path.join(os.path.dirname(path), "blobs"),
                                   registry=registry)
        chain = pkg.get("collector", {}).get("chain") or {}
        items = pkg.get("items", [])
        collected = None
        for it in items:
            collected = it.get("collected_utc") or collected
        collected = collected or pkg.get("subject", {}).get("collected_utc")
        frames.append({
            "path": path, "pkg": pkg, "verified": ok,
            "why": None if ok else buf.getvalue().strip().splitlines()[-1:],
            "sequence": chain.get("sequence"), "prev": chain.get("prev_package_hash"),
            "series": chain.get("series"), "hash": pkg.get("seal", {}).get("package_hash"),
            "collected": parse_t(collected),
            "collector": pkg.get("collector", {}).get("name"),
            "items": {it.get("subcriterion"): it for it in items},
        })
    frames.sort(key=lambda f: (f["sequence"] is None, f["sequence"] or 0))
    return frames


def check_chain(frames):
    breaks = []
    if not frames:
        return {"ok": False, "breaks": ["no frames"]}
    series = {f.get("series") for f in frames if f.get("verified")}
    if len(series) > 1:
        breaks.append("more than one series name in one job directory: %s" % sorted(map(str, series)))
    prev = None
    for i, f in enumerate(frames):
        if not f["verified"]:
            breaks.append("frame %s does not verify (%s)" % (f.get("sequence"), f.get("why")))
        if f.get("sequence") is None:
            breaks.append("%s carries no chain link (not a scheduled package)" % f["path"])
            continue
        if f["sequence"] != i + 1:
            breaks.append("sequence hole: expected %d, found %d (a frame was removed or never sealed)"
                          % (i + 1, f["sequence"]))
        if prev is not None and f.get("prev") != prev.get("hash"):
            breaks.append("frame %d prev_package_hash does not match frame %d package_hash"
                          % (f["sequence"], prev.get("sequence") or 0))
        if prev is None and f.get("prev"):
            breaks.append("frame %d points at a predecessor that is not here" % f["sequence"])
        prev = f
    return {"ok": not breaks, "breaks": breaks}


# ---------------------------------------------------------------- scope and gaps

def provenance_key(item, frame):
    p = item.get("provenance") or {}
    return (p.get("box"), p.get("source_system"), frame.get("collector"))


def segment(points, metric, rules):
    """Split a metric's points where the camera moved. Returns (segments, breaks)."""
    tol = rules.get("scope_tolerance", 0.2)
    segs, breaks = [], []
    cur = []
    for p in points:
        if cur:
            first = cur[0]
            moved = None
            if p["prov"] != first["prov"]:
                moved = "provenance changed %s -> %s" % (list(first["prov"]), list(p["prov"]))
            elif metric.get("scope_path"):
                a, b = first["scope"], p["scope"]
                if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
                    moved = "scope not recorded"
                elif a == 0 and b != 0 or a and abs(b - a) / a > tol:
                    moved = "scope moved %s -> %s (more than %d%%)" % (a, b, round(tol * 100))
            if moved:
                breaks.append({"at_sequence": p["seq"], "why": moved})
                segs.append(cur)
                cur = []
        cur.append(p)
    if cur:
        segs.append(cur)
    return segs, breaks


def find_gaps(seg, metric, rules, now):
    gaps = []
    max_days = metric.get("max_interval_days", rules.get("default_max_interval_days", 8))
    wgap = rules.get("window_gap_hours", 24)
    for a, b in zip(seg, seg[1:]):
        if a["t"] and b["t"] and days(a["t"], b["t"]) > max_days:
            gaps.append({"between": [a["seq"], b["seq"]], "kind": "cadence",
                         "why": "%.1f days between frames (max %s)" % (days(a["t"], b["t"]), max_days)})
        if metric.get("window_path"):
            ae, bs = a.get("win_last"), b.get("win_first")
            be = b.get("win_last")
            if ae is None or bs is None:
                gaps.append({"between": [a["seq"], b["seq"]], "kind": "window",
                             "why": "log window not recorded"})
            elif be is not None and be <= ae:
                # The same logs sealed again: a new frame of an old picture. The
                # cheapest way to fake a stream is a timer that re-seals last week.
                gaps.append({"between": [a["seq"], b["seq"]], "kind": "repeat",
                             "why": "log window did not advance (ends %s, previous ended %s)"
                                    % (be.isoformat(), ae.isoformat())})
            elif (bs - ae).total_seconds() / 3600.0 > wgap:
                gaps.append({"between": [a["seq"], b["seq"]], "kind": "window",
                             "why": "%.0f hours of log not covered by any frame (max %s)"
                                    % ((bs - ae).total_seconds() / 3600.0, wgap)})
    stale = None
    if seg and seg[-1]["t"] and now and days(seg[-1]["t"], now) > max_days:
        stale = "last frame is %.1f days old (max %s): the stream stopped" % (days(seg[-1]["t"], now), max_days)
    return gaps, stale


# ---------------------------------------------------------------- the three types

def responded(responses, metric_id, seq):
    for r in responses:
        if r.get("metric") == metric_id and r.get("frame_sequence") == seq:
            return r.get("ref") or True
    return None


def eval_hold_zero(seg, metric, rules, responses):
    events = []
    for i, p in enumerate(seg):
        v = p["value"]
        if isinstance(v, (int, float)) and v > 0 and (i == 0 or not seg[i - 1]["value"]):
            events.append({"sequence": p["seq"], "value": v,
                           "kind": "nonzero" if i == 0 else "regression",
                           "response": responded(responses, metric["id"], p["seq"])})
    latest = seg[-1]["value"]
    nonzero = [p["seq"] for p in seg if isinstance(p["value"], (int, float)) and p["value"] > 0]
    status = ("held at zero" if not nonzero else
              "back at zero" if latest == 0 else "not at zero")
    why = []
    if latest != 0:
        why.append("latest frame is %s, not zero" % latest)
    # Nonzero at the first frame is the starting condition, shown by getting to zero.
    # A return to nonzero after zero is a regression and needs its own response.
    unans = [e["sequence"] for e in events if e["kind"] == "regression" and not e["response"]]
    if unans:
        why.append("no response recorded for regression(s) at frame %s" % unans)
    return {"status": status, "latest": latest, "nonzero_frames": nonzero, "events": events}, why


def plan_value(plan, t):
    pts = sorted((parse_t(d), float(v)) for d, v in plan)
    if not pts or t < pts[0][0]:
        return None
    for (t0, v0), (t1, v1) in zip(pts, pts[1:]):
        if t0 <= t <= t1:
            return v0 + (v1 - v0) * (t - t0).total_seconds() / max((t1 - t0).total_seconds(), 1)
    return pts[-1][1]


def eval_migrate(seg, metric, rules, responses, target):
    tol = metric.get("regression_tolerance", 0)
    down = metric.get("direction", "down") == "down"
    events = []
    for a, b in zip(seg, seg[1:]):
        va, vb = a["value"], b["value"]
        if isinstance(va, (int, float)) and isinstance(vb, (int, float)):
            worse = vb - va > tol if down else va - vb > tol
            if worse:
                events.append({"sequence": b["seq"], "from": va, "to": vb, "kind": "regression",
                               "response": responded(responses, metric["id"], b["seq"])})
    first, latest = seg[0]["value"], seg[-1]["value"]
    out = {"first": first, "latest": latest, "frames": len(seg), "events": events,
           "direction": "improving" if (latest < first if down else latest > first)
           else "flat" if latest == first else "worsening"}
    why = []
    plan = (target or {}).get("plan")
    if not plan:
        out["plan"] = None
        why.append("no plan declared by the organisation; direction only")
        return out, why
    declared = parse_t((target or {}).get("_declared_utc"))
    judged = []
    for p in seg:
        if declared and p["t"] and p["t"] < declared:
            continue  # a plan cannot be judged against frames older than itself
        pv = plan_value(plan, p["t"]) if p["t"] else None
        if pv is None or not isinstance(p["value"], (int, float)):
            continue
        ok = p["value"] <= pv if down else p["value"] >= pv
        judged.append({"sequence": p["seq"], "value": p["value"], "plan": round(pv, 2), "on_plan": ok})
    if not target.get("_proven"):
        why.append("plan is not sealed and anchored, so its date is only a claim (%s)"
                   % (target.get("_proof") or "plain JSON"))
    out["plan"] = {"points": plan, "proven": bool(target.get("_proven")), "judged_frames": len(judged),
                   "latest": judged[-1] if judged else None,
                   "frames_behind": [j["sequence"] for j in judged if not j["on_plan"]]}
    if len(judged) < rules.get("min_frames", 12):
        why.append("only %d frame(s) judged against a plan declared beforehand (need %d)"
                   % (len(judged), rules.get("min_frames", 12)))
    if judged and not judged[-1]["on_plan"]:
        why.append("latest frame is behind plan (%s against %s)" % (judged[-1]["value"], judged[-1]["plan"]))
    unans = [e["sequence"] for e in events if not e["response"]]
    if unans:
        why.append("no response recorded for regression(s) at frame %s" % unans)
    return out, why


def eval_steady(seg, metric, rules, responses, target):
    n = rules.get("min_frames_for_limits", 20)
    k = rules.get("xmr_limit_constant", 2.66)
    vals = [p["value"] for p in seg if isinstance(p["value"], (int, float))]
    if len(vals) < n:
        return {"limits": None, "frames": len(vals)}, [
            "control limits need %d frames, have %d" % (n, len(vals))]
    base = vals[:n]
    centre = sum(base) / n
    mr = sum(abs(b - a) for a, b in zip(base, base[1:])) / (n - 1)
    ucl, lcl = centre + k * mr, centre - k * mr
    signals = []
    run_len = rules.get("run_rule_length", 8)
    side_run, side = 0, 0
    pts = [p for p in seg if isinstance(p["value"], (int, float))]
    for p in pts:
        v = p["value"]
        if v > ucl or v < lcl:
            signals.append({"sequence": p["seq"], "value": v, "kind": "outside limits",
                            "response": responded(responses, metric["id"], p["seq"])})
        s = 1 if v > centre else -1 if v < centre else 0
        side_run = side_run + 1 if s and s == side else (1 if s else 0)
        side = s
        if side_run == run_len:
            signals.append({"sequence": p["seq"], "value": v,
                            "kind": "%d in a row %s the centre line" % (run_len, "above" if s > 0 else "below"),
                            "response": responded(responses, metric["id"], p["seq"])})
    out = {"limits": {"centre": round(centre, 3), "ucl": round(ucl, 3), "lcl": round(lcl, 3),
                      "baseline_frames": n},
           "latest": vals[-1], "signals": signals}
    why = []
    unans = [s["sequence"] for s in signals if not s["response"]]
    if unans:
        why.append("unanswered signal(s) at frame %s" % unans)
    spec = target or {}
    lo, hi = spec.get("spec_lower"), spec.get("spec_upper")
    if lo is None and hi is None:
        why.append("no specification declared by the organisation; stability is not capability")
    else:
        if not spec.get("_proven"):
            why.append("specification is not sealed and anchored, so its date is only a claim (%s)"
                       % (spec.get("_proof") or "plain JSON"))
        capable = (lo is None or lcl >= lo) and (hi is None or ucl <= hi)
        out["capable"] = capable
        if not capable:
            why.append("control limits [%.2f, %.2f] fall outside the declared specification [%s, %s]"
                       % (lcl, ucl, lo, hi))
    return out, why


# ---------------------------------------------------------------- the organisation's targets

TARGETS_SLOT = "stream:declared-targets"


def targets_proven_time(pkg_path):
    """When was this targets package PROVEN to exist? An RFC 3161 token that verifies
    offline against the pinned TSA certificate. Returns (datetime or None, how)."""
    try:
        import anchors as an
    except Exception as e:  # pragma: no cover
        return None, "anchors module unavailable (%s)" % type(e).__name__
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ok, findings = an.verify_package_anchors(pkg_path)
    tok = [f for k, f in findings if k == "rfc3161"]
    rec = an._load_json(an.record_path(pkg_path)) or {}
    ts = [a for a in rec.get("anchors", []) if a.get("kind") == "rfc3161" and a.get("state") == "confirmed"]
    if not ok:
        return None, "anchor check FAILED: %s" % "; ".join("%s %s" % kv for kv in findings)[:200]
    if ts and tok and "verifies offline" in tok[0]:
        return parse_t(ts[0].get("observed_time")), "RFC 3161 token from %s verifies offline" % ts[0].get("authority")
    return None, "sealed but no verifying RFC 3161 anchor (%s)" % (tok[0] if tok else "no sidecar")


def load_targets(path, registry=None):
    obj = load(path)
    if "seal" not in obj:
        t = dict(obj)
        t["_proven_utc"], t["_proof"] = None, "plain JSON, not sealed"
        return t
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ok = bl.verify_package(obj, blob_dir=os.path.join(os.path.dirname(os.path.abspath(path)), "blobs"),
                               registry=registry)
    if not ok:
        sys.exit("REFUSED: targets package does not verify.\n" + buf.getvalue().strip())
    items = [it for it in obj.get("items", []) if it.get("subcriterion") == TARGETS_SLOT]
    if not items:
        sys.exit("REFUSED: %s is a sealed package but holds no %s item" % (path, TARGETS_SLOT))
    t = dict(items[0]["observation"]["targets"])
    t["_proven_utc"], t["_proof"] = targets_proven_time(path)
    return t


def seal_targets(argv):
    ap = argparse.ArgumentParser(prog="streamscore.py seal-targets",
                                 description="Seal and anchor the organisation's declared targets. "
                                             "Do it BEFORE the frames they will judge.")
    ap.add_argument("targets")
    ap.add_argument("--out-dir", default="out-targets")
    ap.add_argument("--sign", action="store_true")
    ap.add_argument("--home", default=os.path.expanduser("~/.beacon"))
    ap.add_argument("--no-anchor", action="store_true", help="testing only: an unanchored plan proves no date")
    a = ap.parse_args(argv)
    targets = load(a.targets)
    if "metrics" not in targets:
        sys.exit("%s has no 'metrics' block; see samples/stream-targets-sample.json" % a.targets)
    now = bl.utcnow()
    item = {"subcriterion": TARGETS_SLOT, "mode": "document",
            "source": {"tool": "streamscore", "kind": "declared-targets",
                       "raw_sha256": None, "raw_note": "the targets are the observation itself"},
            "observation": {"targets": targets},
            "epistemic": "subject_claim", "verified_by_collector": False, "context": [],
            "collected_utc": now,
            "note": "the organisation's own plan and specification; stated class. Sealing and "
                    "anchoring prove WHEN it was declared, which is what the series scorer needs"}
    item["source"].pop("raw_sha256")
    core = bl.build_package({"name": targets.get("subject", "unknown"), "scope": "declared-targets",
                             "collected_utc": now},
                            {"name": "beacon-targets", "version": "0.1.0"}, [item])
    try:
        pkg = bl.seal_and_sign(core, sign=a.sign, home=a.home)
    except RuntimeError as e:
        sys.exit(str(e))
    os.makedirs(a.out_dir, exist_ok=True)
    out = os.path.join(a.out_dir, "package.json")
    with open(out, "w") as f:
        f.write(json.dumps(pkg, indent=2))
    print("targets sealed: %s -> %s" % (pkg["seal"]["package_hash"][:16], out))
    bl.anchor_after_write(out, sealed_utc=now, home=a.home, enabled=not a.no_anchor)
    when, how = targets_proven_time(out)
    print("proven declaration time: %s (%s)" % (when.isoformat() if when else "NONE", how))


# ---------------------------------------------------------------- the series

def score_series(frames, emap, targets=None, responses=None, now=None):
    rules = emap.get("series_rules", {})
    metrics_by_slot = {k: v for k, v in emap.get("series_metrics", {}).items() if not k.startswith("_")}
    targets = targets or {}
    responses = (responses or {}).get("responses", [])
    chain = check_chain(frames)
    good = [f for f in frames if f["verified"]]
    out = {"schema": SCHEMA, "status": rules.get("_status"),
           "frames": len(frames), "frames_verified": len(good),
           "series": sorted({str(f.get("series")) for f in good}),
           "chain": chain, "slots": {}, "level_5_awarded": False,
           "latest_package_hash": good[-1]["hash"] if good else None,
           "latest_sequence": good[-1]["sequence"] if good else None,
           "targets_proof": {"proven_utc": str(targets["_proven_utc"]) if targets.get("_proven_utc") else None,
                             "how": targets.get("_proof")} if targets else None,
           "effect_on_snapshot_score": ("score.py --stream: observed evidence in the package whose hash is "
                                        "latest_package_hash may reach level 4 on a slot whose series supports it; "
                                        "every other observed snapshot is capped at 3 (change log 2026-12-04)")}
    tmetrics = targets.get("metrics", {})
    expected = targets.get("expected_series")
    if expected and expected not in out["series"]:
        chain["ok"] = False
        chain["breaks"].append("the organisation declared series %r; this directory holds %s"
                               % (expected, out["series"]))
    for slot, metrics in metrics_by_slot.items():
        if not any(slot in f["items"] for f in good):
            continue
        slot_out = {"metrics": {}, "supports_level_4": None, "why": []}
        for m in metrics:
            pts = []
            for f in good:
                it = f["items"].get(slot)
                if not it:
                    continue
                obs = it.get("observation", {})
                w = get_path(obs, m["window_path"]) if m.get("window_path") else None
                v = get_path(obs, m["path"])
                if m.get("count") and isinstance(v, (list, tuple)):
                    v = len(v)  # e.g. the accounts without MFA: the metric is how many
                if v is None and m.get("absent_is_zero_when") and get_path(obs, m["absent_is_zero_when"]):
                    v = 0  # scanners omit a severity they found none of
                pts.append({"seq": f["sequence"], "t": f["collected"], "prov": provenance_key(it, f),
                            "value": v,
                            "scope": get_path(obs, m["scope_path"]) if m.get("scope_path") else None,
                            "win_first": parse_t((w or {}).get("first")) if w else None,
                            "win_last": parse_t((w or {}).get("last")) if w else None})
            pts = [p for p in pts if p["value"] is not None]
            if not pts:
                # The lens that feeds this metric was never supplied in this series
                # (no x509 log, no Wazuh export). Absence is recorded as absence.
                slot_out["metrics"][m["id"]] = {"type": m["type"], "path": m["path"],
                                                "status": NOT_COLLECTED, "supports_level_4": None,
                                                "why_not": []}
                continue
            segs, breaks = segment(pts, m, rules)
            cur = segs[-1] if segs else []
            gaps, stale = find_gaps(cur, m, rules, now)
            tgt = dict(tmetrics.get(m["id"]) or {})
            if tgt:
                # A plan is judged from the time it is PROVEN to have existed (its
                # anchor), not the date written inside it (decision 3, 2026-12-04).
                tgt["_declared_utc"] = (targets.get("_proven_utc") or targets.get("declared_utc"))
                tgt["_proven"] = bool(targets.get("_proven_utc"))
                tgt["_proof"] = targets.get("_proof")
            if m["type"] == "hold_zero":
                res, why = eval_hold_zero(cur, m, rules, responses)
            elif m["type"] == "migrate":
                res, why = eval_migrate(cur, m, rules, responses, tgt)
            elif m["type"] == "steady":
                res, why = eval_steady(cur, m, rules, responses, tgt)
            else:
                res, why = {}, ["unknown metric type %r" % m["type"]]
            if len(cur) < rules.get("min_frames", 12):
                why.insert(0, "current segment has %d frame(s) (need %d)" % (len(cur), rules.get("min_frames", 12)))
            if gaps:
                why.append("%d gap(s) in the current segment" % len(gaps))
            if stale:
                why.append(stale)
            if not chain["ok"]:
                why.append("chain broken; this series supports no level")
            res.update({"type": m["type"], "path": m["path"],
                        "segments": len(segs), "segment_breaks": breaks,
                        "current_segment": {"frames": len(cur),
                                            "from_sequence": cur[0]["seq"] if cur else None,
                                            "to_sequence": cur[-1]["seq"] if cur else None},
                        "gaps": gaps, "stale": stale,
                        "supports_level_4": not why, "why_not": why})
            slot_out["metrics"][m["id"]] = res
        present = [r for r in slot_out["metrics"].values() if r.get("status") != NOT_COLLECTED]
        slot_out["supports_level_4"] = bool(present) and all(r["supports_level_4"] for r in present)
        slot_out["not_collected"] = [mid for mid, r in slot_out["metrics"].items()
                                     if r.get("status") == NOT_COLLECTED]
        slot_out["why"] = ["%s: %s" % (mid, "; ".join(r["why_not"]))
                           for mid, r in slot_out["metrics"].items() if r["why_not"]]
        out["slots"][slot] = slot_out
    return out


def render(out, job_dir):
    lines = ["SERIES SCORE (v0; numbers provisional; feeds score.py --stream; level 5 never awarded)",
             "job: %s" % job_dir,
             "frames: %d (%d verified); series %s; chain %s" % (
                 out["frames"], out["frames_verified"], ", ".join(out["series"]),
                 "intact" if out["chain"]["ok"] else "BROKEN")]
    for b in out["chain"]["breaks"]:
        lines.append("   chain: %s" % b)
    tp = out.get("targets_proof")
    if tp:
        lines.append("targets: %s" % ("declared no later than %s (%s)" % (tp["proven_utc"], tp["how"])
                                       if tp["proven_utc"] else "date NOT proven (%s)" % tp["how"]))
    lines.append("latest frame: seq %s, package %s" % (out.get("latest_sequence"),
                                                         (out.get("latest_package_hash") or "")[:16]))
    for slot, s in out["slots"].items():
        lines.append("")
        lines.append("== %s: supports level 4: %s" % (slot, "YES" if s["supports_level_4"] else "no"))
        for mid, r in s["metrics"].items():
            head = "   %-34s %-9s" % (mid, r["type"])
            if r.get("status") == NOT_COLLECTED:
                lines.append(head + " not collected in this series (its input was never supplied)")
                continue
            if r["type"] == "hold_zero" and "status" in r:
                head += " %s (latest %s)" % (r["status"], r.get("latest"))
            elif r["type"] == "migrate" and "latest" in r:
                head += " %s -> %s, %s" % (r["first"], r["latest"], r["direction"])
                pl = (r.get("plan") or {}).get("latest")
                if pl:
                    head += "; plan %s, %s" % (pl["plan"], "on plan" if pl["on_plan"] else "BEHIND")
            elif r["type"] == "steady" and r.get("limits"):
                L = r["limits"]
                head += " centre %s, limits [%s, %s], latest %s" % (L["centre"], L["lcl"], L["ucl"], r["latest"])
            lines.append(head)
            cs = r["current_segment"]
            lines.append("      segment frames %s..%s (%d), %d earlier segment(s)" % (
                cs["from_sequence"], cs["to_sequence"], cs["frames"], r["segments"] - 1))
            for b in r["segment_breaks"]:
                lines.append("      camera moved at frame %s: %s" % (b["at_sequence"], b["why"]))
            for e in r.get("events", []) + r.get("signals", []):
                lines.append("      EVENT frame %s: %s %s; response: %s" % (
                    e["sequence"], e["kind"],
                    e.get("value", "%s -> %s" % (e.get("from"), e.get("to"))),
                    e["response"] or "NONE RECORDED"))
            for g in r["gaps"]:
                lines.append("      GAP frames %s: %s" % (g["between"], g["why"]))
            for w in r["why_not"]:
                lines.append("      not yet: %s" % w)
    if not out["slots"]:
        lines.append("no slot in these frames has series metrics in the evidence map")
    return "\n".join(lines)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "seal-targets":
        return seal_targets(sys.argv[2:])
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("job_dir")
    ap.add_argument("--map", default=os.path.join(HERE, "scorer-evidence-map-v0.json"))
    ap.add_argument("--targets", help="the organisation's own declared plans and specifications (JSON)")
    ap.add_argument("--responses", help="the organisation's responses to regressions and signals (JSON)")
    ap.add_argument("--registry")
    ap.add_argument("--now", help="evaluate as of this time (ISO 8601); default: now")
    ap.add_argument("--json", help="also write the full result here")
    a = ap.parse_args()

    frames = load_frames(os.path.expanduser(a.job_dir), registry=a.registry)
    if not frames:
        sys.exit("no seq*/package.json under %s" % a.job_dir)
    targets = load_targets(a.targets, registry=a.registry) if a.targets else None
    responses = load(a.responses) if a.responses else None
    now = parse_t(a.now) if a.now else datetime.datetime.now(datetime.timezone.utc)
    out = score_series(frames, load(a.map), targets, responses, now)
    for name, path in (("targets", a.targets), ("responses", a.responses)):
        if path:
            with open(path, "rb") as f:
                out[name] = {"file": os.path.basename(path), "sha256": bl.sha256(f.read()),
                             "class": "stated"}
    if targets:
        out["targets"].update({"proven_utc": str(targets["_proven_utc"]) if targets["_proven_utc"] else None,
                               "proof": targets["_proof"]})
    print(render(out, a.job_dir))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(out, f, indent=2, default=str)


if __name__ == "__main__":
    main()
