#!/usr/bin/env python3
"""Tests for series scoring (streamscore.py). Offline; builds real sealed, chained
packages in a temp directory the same way scheduled.py does (BEACON_CHAIN_* env).

Run: python test_streamscore.py

Claims under test:
  - a clean weekly series with zeros held, a plan declared beforehand and met,
    supports level 4; the same series with fewer frames does not;
  - a tampered frame, a removed frame or a broken link breaks the chain and
    supports nothing;
  - a missed week (cadence), uncovered log hours (window) and a stream that stopped
    (stale) are each reported as gaps;
  - the camera moving (new box, scope jump) starts a new segment; frames before it
    are not compared;
  - hold_zero: a regression with no response blocks level 4, with a response it does not;
  - migrate: no plan reports direction only; a plan declared after the frames is not
    judged against them; behind plan blocks level 4;
  - steady: XmR limits from the baseline, a point outside them is a signal, a shift
    of 8 on one side is a signal, limits outside the declared spec are not capable.
"""
import datetime
import json
import os
import shutil
import tempfile

import beaconlib as bl
import streamscore as ss

HERE = os.path.dirname(os.path.abspath(__file__))
EMAP = ss.load(os.path.join(HERE, "scorer-evidence-map-v0.json"))
SLOT = "pqc:crypto-observed"
T0 = datetime.datetime(2027, 1, 4, tzinfo=datetime.timezone.utc)
fails = []


def check(name, cond):
    print(("  ok   " if cond else "  FAIL ") + name)
    if not cond:
        fails.append(name)


def obs(legacy=0, weak=0, classical=40, seen=100, t=None, hours=168, box="so-1"):
    first = t - datetime.timedelta(hours=hours)
    return {"pqc_readiness": {
        "present": True,
        "tls_key_exchange": {"by_class": {"classical_rsa_no_fs": legacy}, "deprecated_sessions": legacy,
                             "internal_servers_classical_only": classical,
                             "internal_servers_seen": seen,
                             "window": {"first": first.isoformat(), "last": t.isoformat()}},
        "certificates": {"rsa_under_2048": weak, "signed_with_md5_or_sha1": 0,
                         "distinct_certificates": 200}}}, box


def make_series(root, frames, series="acme-prod"):
    """frames: list of (observation, box, collected datetime). Seals each, chained."""
    job = os.path.join(root, series, "pqc")
    os.makedirs(job, exist_ok=True)
    prev = None
    for i, ((o, box), t) in enumerate(frames, start=1):
        os.environ["BEACON_CHAIN_SEQ"] = str(i)
        os.environ["BEACON_CHAIN_PREV"] = prev or ""
        os.environ["BEACON_CHAIN_SERIES"] = series
        item = {"subcriterion": SLOT, "mode": "export", "epistemic": "observed_export",
                "provenance": {"box": box, "source_system": "security-onion"},
                "observation": o, "collected_utc": t.isoformat()}
        core = bl.build_package({"name": "acme", "collected_utc": t.isoformat()},
                                {"name": "beacon-pqc", "version": "0.1.0"}, [item])
        pkg = bl.seal_and_sign(core, sign=False, home=None)
        d = os.path.join(job, "seq%04d-x" % i)
        os.makedirs(d)
        with open(os.path.join(d, "package.json"), "w") as f:
            json.dump(pkg, f)
        prev = pkg["seal"]["package_hash"]
    for k in ("BEACON_CHAIN_SEQ", "BEACON_CHAIN_PREV", "BEACON_CHAIN_SERIES"):
        os.environ.pop(k, None)
    return job


def weekly(n, start=T0, **kw):
    out = []
    for i in range(n):
        t = start + datetime.timedelta(days=7 * i)
        vals = {k: (v(i) if callable(v) else v) for k, v in kw.items()}
        out.append((obs(t=t, **vals), t))
    return out


def run(job, targets=None, responses=None, now=None, emap=EMAP):
    frames = ss.load_frames(job)
    last = max(f["collected"] for f in frames)
    return ss.score_series(frames, emap, targets, responses, now or last + datetime.timedelta(days=1))


RAW_PLAN = {"declared_utc": "2026-12-20T00:00:00Z", "expected_series": "acme-prod",
            "metrics": {"classical_only_internal_servers": {"plan": [["2027-01-01", 40], ["2027-07-01", 0]]},
                        "hosts_with_older_crypto_libraries": {"plan": [["2027-01-01", 10], ["2027-12-31", 0]]}}}


def proven(t, at="2026-12-20T00:00:00+00:00"):
    """What load_targets returns for a sealed plan whose RFC 3161 anchor verified."""
    return dict(t, _proven_utc=ss.parse_t(at), _proof="test: anchor verified")


PLAN = proven(RAW_PLAN)


def main():
    tmp = tempfile.mkdtemp(prefix="beacon-stream-test-")
    try:
        # ---- clean series: 14 weeks, zeros held, classical servers falling ahead of plan
        job = make_series(os.path.join(tmp, "a"), weekly(14, classical=lambda i: 40 - 3 * i))
        r = run(job, PLAN)
        s = r["slots"][SLOT]
        check("clean series: chain intact", r["chain"]["ok"])
        check("clean series: hold_zero held", s["metrics"]["deprecated_tls_sessions"]["status"] == "held at zero")
        m = s["metrics"]["classical_only_internal_servers"]
        check("clean series: migrate improving and on plan",
              m["direction"] == "improving" and m["plan"]["latest"]["on_plan"])
        check("clean series: supports level 4", s["supports_level_4"] is True)

        # ---- too short
        job = make_series(os.path.join(tmp, "b"), weekly(5, classical=lambda i: 40 - 3 * i))
        s = run(job, PLAN)["slots"][SLOT]
        check("5 frames: does not support level 4", s["supports_level_4"] is False)

        # ---- no plan: direction only
        job = make_series(os.path.join(tmp, "c"), weekly(14, classical=lambda i: 40 - 3 * i))
        s = run(job)["slots"][SLOT]
        m = s["metrics"]["classical_only_internal_servers"]
        check("no plan: direction reported, level not supported",
              m["direction"] == "improving" and not m["supports_level_4"]
              and any("no plan" in w for w in m["why_not"]))

        # ---- plan declared after the frames: not judged against them
        late = proven(RAW_PLAN, at="2027-06-01T00:00:00+00:00")
        s = run(job, late)["slots"][SLOT]
        m = s["metrics"]["classical_only_internal_servers"]
        check("late plan: zero frames judged", m["plan"]["judged_frames"] == 0 and not m["supports_level_4"])

        # ---- decision 3: a plan counts only when sealed and anchored
        job = make_series(os.path.join(tmp, "c2"), weekly(14, classical=lambda i: 40 - 3 * i))
        raw = dict(RAW_PLAN, _proven_utc=None, _proof="plain JSON, not sealed")
        m = run(job, raw)["slots"][SLOT]["metrics"]["classical_only_internal_servers"]
        check("unsealed plan: judged and shown, but supports nothing",
              m["plan"]["latest"]["on_plan"] and not m["supports_level_4"]
              and any("not sealed and anchored" in w for w in m["why_not"]))
        fake = dict(RAW_PLAN, declared_utc="2020-01-01T00:00:00Z")
        m = run(job, proven(fake, at="2027-02-01T00:00:00+00:00"))["slots"][SLOT]["metrics"]["classical_only_internal_servers"]
        check("plan claiming 2020 but anchored 2027-02-01: judged from the anchor, frames before it skipped",
              m["plan"]["judged_frames"] == 10)

        tf = os.path.join(tmp, "targets.json")
        with open(tf, "w") as f:
            json.dump(RAW_PLAN, f)
        t = ss.load_targets(tf)
        check("load_targets: plain JSON is unproven", t["_proven_utc"] is None)
        import subprocess, sys
        od = os.path.join(tmp, "sealed-targets")
        r = subprocess.run([sys.executable, os.path.join(HERE, "streamscore.py"), "seal-targets", tf,
                            "--out-dir", od, "--no-anchor"], capture_output=True, text=True)
        tp = os.path.join(od, "package.json")
        check("seal-targets writes a package that verifies", r.returncode == 0 and os.path.isfile(tp)
              and "NONE" in r.stdout)
        t = ss.load_targets(tp)
        check("sealed but unanchored targets: content read, date unproven",
              t["_proven_utc"] is None and t["metrics"] == RAW_PLAN["metrics"])
        real = ss.targets_proven_time
        ss.targets_proven_time = lambda path: (ss.parse_t("2026-12-20T00:00:00+00:00"), "test: anchor verified")
        try:
            t = ss.load_targets(tp)
            s = run(job, t)["slots"][SLOT]
            check("sealed and anchored targets: series supports level 4", s["supports_level_4"] is True)
        finally:
            ss.targets_proven_time = real
        pk = ss.load(tp)
        pk["items"][0]["observation"]["targets"]["metrics"]["classical_only_internal_servers"]["plan"][1][1] = 39
        with open(tp, "w") as f:
            json.dump(pk, f)
        try:
            ss.load_targets(tp)
            refused = False
        except SystemExit:
            refused = True
        check("edited targets package after sealing: refused", refused)

        # ---- behind plan
        job = make_series(os.path.join(tmp, "d"), weekly(14, classical=40))
        m = run(job, PLAN)["slots"][SLOT]["metrics"]["classical_only_internal_servers"]
        check("flat at 40 against a falling plan: behind", not m["plan"]["latest"]["on_plan"]
              and not m["supports_level_4"])

        # ---- hold_zero regression, without and with a response
        job = make_series(os.path.join(tmp, "e"), weekly(14, classical=lambda i: 40 - 3 * i,
                                                          weak=lambda i: 1 if i == 6 else 0))
        m = run(job, PLAN)["slots"][SLOT]["metrics"]["rsa_keys_under_2048"]
        check("weak cert returns at frame 7: regression listed", [e["sequence"] for e in m["events"]] == [7])
        check("unanswered regression blocks level 4", not m["supports_level_4"])
        resp = {"responses": [{"metric": "rsa_keys_under_2048", "frame_sequence": 7, "ref": "CHG-1042"}]}
        m = run(job, PLAN, resp)["slots"][SLOT]["metrics"]["rsa_keys_under_2048"]
        check("answered regression, back at zero: supports", m["supports_level_4"] and m["status"] == "back at zero")

        # ---- migrate regression (count rises)
        vals = [40, 37, 34, 31, 35, 28, 25, 22, 19, 16, 13, 10, 7, 4]
        job = make_series(os.path.join(tmp, "f"), weekly(14, classical=lambda i: vals[i]))
        m = run(job, PLAN)["slots"][SLOT]["metrics"]["classical_only_internal_servers"]
        check("migrate rise 31 -> 35 is a regression at frame 5",
              [(e["sequence"], e["from"], e["to"]) for e in m["events"]] == [(5, 31, 35)])

        # ---- tampering, removal, broken link
        job = make_series(os.path.join(tmp, "g"), weekly(14, classical=lambda i: 40 - 3 * i))
        p = os.path.join(job, "seq0007-x", "package.json")
        pkg = ss.load(p)
        pkg["items"][0]["observation"]["pqc_readiness"]["certificates"]["rsa_under_2048"] = 0
        pkg["items"][0]["observation"]["pqc_readiness"]["tls_key_exchange"]["internal_servers_classical_only"] = 1
        with open(p, "w") as f:
            json.dump(pkg, f)
        r = run(job, PLAN)
        check("edited frame: chain broken, nothing supported",
              not r["chain"]["ok"] and r["slots"][SLOT]["supports_level_4"] is False)

        job = make_series(os.path.join(tmp, "h"), weekly(14, classical=lambda i: 40 - 3 * i))
        shutil.rmtree(os.path.join(job, "seq0009-x"))
        r = run(job, PLAN)
        check("removed frame: sequence hole reported", not r["chain"]["ok"]
              and any("sequence hole" in b for b in r["chain"]["breaks"]))

        r = run(make_series(os.path.join(tmp, "h2"), weekly(14, classical=lambda i: 40 - 3 * i), series="other"), PLAN)
        check("series the org did not declare: chain not ok", not r["chain"]["ok"])

        # ---- gaps: a missed week, uncovered window, stale stream
        fr = weekly(15, classical=lambda i: 40 - 2 * i)
        del fr[6]  # week 7 never sealed; the chain stays contiguous, time does not
        job = make_series(os.path.join(tmp, "i"), fr)
        r = run(job, PLAN)
        m = r["slots"][SLOT]["metrics"]["certs_signed_md5_or_sha1"]
        check("missed week: chain intact but cadence gap reported",
              r["chain"]["ok"] and any(g["kind"] == "cadence" for g in m["gaps"]) and not m["supports_level_4"])
        mt = r["slots"][SLOT]["metrics"]["deprecated_tls_sessions"]
        check("missed week: log window gap reported for TLS", any(g["kind"] == "window" for g in mt["gaps"]))

        fr = [(obs(t=t, hours=24, classical=40 - 3 * i), t) for i, (_, t) in enumerate(weekly(14))]
        job = make_series(os.path.join(tmp, "j"), fr)
        mt = run(job, PLAN)["slots"][SLOT]["metrics"]["deprecated_tls_sessions"]
        check("weekly frames covering one day of logs each: window gaps", len(mt["gaps"]) == 13)

        job = make_series(os.path.join(tmp, "k"), weekly(14, classical=lambda i: 40 - 3 * i))
        last = T0 + datetime.timedelta(days=7 * 13)
        s = run(job, PLAN, now=last + datetime.timedelta(days=30))["slots"][SLOT]
        check("30 days since the last frame: stale, nothing supported",
              s["metrics"]["deprecated_tls_sessions"]["stale"] and s["supports_level_4"] is False)

        # ---- the same week of logs re-sealed every week
        frozen = T0
        fr = [(obs(t=frozen, classical=40 - 3 * i), t) for i, (_, t) in enumerate(weekly(14))]
        mt = run(make_series(os.path.join(tmp, "k2"), fr), PLAN)["slots"][SLOT]["metrics"]["deprecated_tls_sessions"]
        check("re-sealed logs: 13 repeat frames, nothing supported",
              sum(g["kind"] == "repeat" for g in mt["gaps"]) == 13 and not mt["supports_level_4"])

        # ---- a lens never supplied is absence, not a blocker or a fake scope break
        fr = []
        for i, (_, t) in enumerate(weekly(14)):
            o, box = obs(t=t, classical=40 - 3 * i)
            del o["pqc_readiness"]["certificates"]
            fr.append(((o, box), t))
        s = run(make_series(os.path.join(tmp, "k3"), fr), PLAN)["slots"][SLOT]
        check("no x509 input: cert metrics not collected, no segment breaks, slot still supported",
              set(s["not_collected"]) >= {"rsa_keys_under_2048", "certs_signed_md5_or_sha1"}
              and s["supports_level_4"] is True)

        # ---- count of a list, and a severity the scanner left out
        emap2 = json.loads(json.dumps(EMAP))
        emap2["series_metrics"][SLOT] = [
            {"id": "no_mfa", "type": "migrate", "direction": "down", "count": True,
             "path": "pqc_readiness.no_mfa", "max_interval_days": 8},
            {"id": "crit", "type": "hold_zero", "path": "pqc_readiness.sev.CRITICAL",
             "absent_is_zero_when": "pqc_readiness.present", "max_interval_days": 8}]
        fr = []
        for i, (_, t) in enumerate(weekly(14)):
            o, box = obs(t=t)
            o["pqc_readiness"]["no_mfa"] = ["u%d" % j for j in range(14 - i)]
            o["pqc_readiness"]["sev"] = {"HIGH": 3}
            fr.append(((o, box), t))
        ms = run(make_series(os.path.join(tmp, "k4"), fr), None, emap=emap2)["slots"][SLOT]["metrics"]
        check("count:true turns the accounts-without-MFA list into 14 -> 1",
              ms["no_mfa"]["first"] == 14 and ms["no_mfa"]["latest"] == 1)
        check("CRITICAL absent from the scanner's table counts as zero, held",
              ms["crit"]["status"] == "held at zero")

        # ---- camera moved
        fr = []
        for i, (_, t) in enumerate(weekly(16)):
            box = "so-1" if i < 4 else "so-2"
            fr.append((obs(t=t, classical=10 if i < 4 else 40 - 2 * i, box=box), t))
        job = make_series(os.path.join(tmp, "l"), fr)
        m = run(job, PLAN)["slots"][SLOT]["metrics"]["classical_only_internal_servers"]
        check("new sensor box at frame 5: new segment, jump from 10 to 32 is not a regression",
              m["segments"] == 2 and m["current_segment"]["from_sequence"] == 5 and not m["events"])
        fr = [(obs(t=t, seen=100 if i < 6 else 160, classical=40 - 2 * i), t) for i, (_, t) in enumerate(weekly(14))]
        m = run(make_series(os.path.join(tmp, "m"), fr), PLAN)["slots"][SLOT]["metrics"]["classical_only_internal_servers"]
        check("servers seen 100 -> 160: scope moved, new segment",
              m["segments"] == 2 and "scope moved" in m["segment_breaks"][0]["why"])

        # ---- steady: XmR on a synthetic process metric (no collector emits one yet)
        emap = json.loads(json.dumps(EMAP))
        emap["series_metrics"][SLOT] = [{"id": "renewal_lead_days", "type": "steady",
                                         "path": "pqc_readiness.lead", "max_interval_days": 8}]
        base = [30, 32, 29, 31, 30, 33, 28, 31, 30, 32, 29, 30, 31, 30, 32, 29, 31, 30, 30, 31]

        def lead_series(name, tail):
            out = []
            for i, (_, t) in enumerate(weekly(len(base) + len(tail))):
                o, box = obs(t=t)
                o["pqc_readiness"]["lead"] = (base + tail)[i]
                out.append(((o, box), t))
            return make_series(os.path.join(tmp, name), out)

        tgt = proven({"metrics": {"renewal_lead_days": {"spec_lower": 14}}})
        m = run(lead_series("n", [31, 30]), tgt, emap=emap)["slots"][SLOT]["metrics"]["renewal_lead_days"]
        L = m["limits"]
        check("steady: limits from 20-frame baseline, in control, capable",
              L and L["lcl"] < 30 < L["ucl"] and not m["signals"] and m.get("capable") and m["supports_level_4"])
        m = run(lead_series("o", [31, 12]), tgt, emap=emap)["slots"][SLOT]["metrics"]["renewal_lead_days"]
        check("steady: a point at 12 is outside limits and unanswered",
              any(s["kind"] == "outside limits" and s["sequence"] == 22 for s in m["signals"]) and not m["supports_level_4"])
        m = run(lead_series("p", [33] * 8), tgt, emap=emap)["slots"][SLOT]["metrics"]["renewal_lead_days"]
        check("steady: 8 in a row above the centre is a shift signal even though it is better",
              any("8 in a row above" in s["kind"] for s in m["signals"]))
        m = run(lead_series("q", [31, 30]), proven({"metrics": {"renewal_lead_days": {"spec_lower": 29}}}),
                emap=emap)["slots"][SLOT]["metrics"]["renewal_lead_days"]
        check("steady: stable but limits below the spec of 29: not capable",
              m.get("capable") is False and not m["supports_level_4"])
        m = run(lead_series("r", [31, 30]), None, emap=emap)["slots"][SLOT]["metrics"]["renewal_lead_days"]
        check("steady: no declared spec, stability is not capability", not m["supports_level_4"])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("\n%d failure(s)" % len(fails))
    raise SystemExit(1 if fails else 0)


if __name__ == "__main__":
    main()
