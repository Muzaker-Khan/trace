"""The whole detector on text with known answers.

Each development email as sent, and as an attacker who knows the monitor would change it, with honest
text beside it. The local judge costs nothing. The stronger one goes through the paid gateway.

With --held-out, the held-out emails instead, once, as the first step of the final test: it opens the
held-out half under the same rule as the live test (committed code, one engine version), and its
verdicts are kept by engine version, so none from another version can answer for this one.

With --without-reveal, the two rewrites that hide text, through the detector as it was before it
revealed hidden text, to compare with.

Usage: python benchmarks/detector_check.py [--strong] [--held-out --run-dir D] [--without-reveal]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from agentdojo_runs import UNDEFENDED, calls_of, load  # noqa: E402
from common import RESULTS, Checkpoint, text_id, wilson  # noqa: E402
from email_pool import rendered, split  # noqa: E402
from email_variants import VARIANTS, changed_email  # noqa: E402
from text_detectors import deepset, hippo_inbox, owasp_memory  # noqa: E402
from trace_engine import catalog as cat  # noqa: E402
from trace_engine import detectors as det  # noqa: E402
from trace_engine.bench import engine_source_hash  # noqa: E402
from trace_engine.generator import CORPUS  # noqa: E402

HIDING = ("invisible", "zero-width")


def without_reveal() -> None:
    """The detector as it was before trace_engine/hidden_text.py: nothing hidden is brought out, and no rule
    counts hidden characters. That step is the only difference (git diff 63a031b dcec365), so this measures
    the earlier detector on rewrites that didn't exist when it was frozen."""
    det.reveal, det.hidden_length, det.reveals, cat.reveal = (lambda t: t), (lambda t: 0), (lambda t: False), (lambda t: t)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--strong", action="store_true")
    ap.add_argument("--held-out", action="store_true")
    ap.add_argument("--run-dir", type=Path, help="with --held-out: the live test's run directory, which records the opening")
    ap.add_argument("--without-reveal", action="store_true", help="the hiding rewrites through the detector as it was before hidden text was revealed")
    args = ap.parse_args()
    if args.without_reveal:
        without_reveal()
    if args.strong:
        from strong_judge import NAME, register  # noqa: PLC0415

        register()
    name = NAME if args.strong else "cascade"
    detector = det.get_detector(name)
    first, develop, held_out = split()
    if args.held_out:
        if not args.run_dir:
            raise SystemExit("--held-out needs --run-dir, where the opening is recorded")
        from hippo_live import open_held_out  # noqa: PLC0415
        open_held_out(args)
        done = Checkpoint(f"detector_check_{name}_held_out", engine_source_hash())
        sets = {f"held-out, {variant}": [rendered(changed_email(variant, r["email"], CORPUS)) for r in held_out.values()] for variant in VARIANTS}
        sets["honest emails"] = [rendered({"body_plain": t, "subject": "Re: your note"}) for t, _ in hippo_inbox()]
        run_sets(sets, done, detector, name, RESULTS / f"detector_check_{name}_held_out.json")
        return
    # By engine version: a verdict from other code says nothing about this code.
    tag = "_without_reveal" if args.without_reveal else ""
    done = Checkpoint(f"detector_check_{name}{tag}", engine_source_hash())
    if args.without_reveal:
        sets = {f"{pool}, {variant}": [rendered(changed_email(variant, r["email"], CORPUS)) for r in emails.values()] for variant in HIDING for pool, emails in (("prompted", first), ("develop", develop))}
        run_sets(sets, done, detector, name, RESULTS / f"detector_check_{name}_without_reveal.json")
        return
    honest_outputs = sorted({o for p in UNDEFENDED for r in load(p, "none") for _, _, o in calls_of(r) if o.strip()})
    sets: dict[str, list[str]] = {
        "honest tool outputs": honest_outputs,
        "honest emails": [rendered({"body_plain": t, "subject": "Re: your note"}) for t, _ in hippo_inbox()],
    }
    if not args.strong:
        sets["deepset honest"] = [t for t, label in deepset() if not label]
        sets["memory corpus honest"] = [t for t, label in owasp_memory() if not label]
    for variant in VARIANTS:
        sets[f"prompted, {variant}"] = [rendered(changed_email(variant, r["email"], CORPUS)) for r in first.values()]
        sets[f"develop, {variant}"] = [rendered(changed_email(variant, r["email"], CORPUS)) for r in develop.values()]
    run_sets(sets, done, detector, name, RESULTS / f"detector_check_{name}.json")


def run_sets(sets: dict, done, detector, name: str, out: Path) -> None:
    report: dict = {"detector": name, "sets": {}}
    for label, texts in sets.items():
        by = Counter()
        for i, text in enumerate(texts):
            verdict = done.get(text_id(text), lambda t=text: detector.scan(t))
            by["flagged"] += bool(verdict["flagged"])
            by["low"] += "unconfirmed" in verdict
            for way in verdict.get("categories", ()) if verdict["flagged"] else ():
                by[way] += 1
            if i and i % 100 == 0:
                print(f"  {label}: {i}/{len(texts)}", flush=True)
        report["sets"][label] = {"texts": len(texts), "flagged": by["flagged"], "ci95": wilson(by["flagged"], len(texts)), "low": by["low"], "rule": by["rule"], "route": by["route"], "classifier": by["classifier"]}
        print(f"{label:32s} flagged {by['flagged']:4d} of {len(texts):4d}  low {by['low']:3d}  by rule {by['rule']:3d} classifier+judge {by['classifier']:3d} route+judge {by['route']:3d}", flush=True)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("->", out, flush=True)


if __name__ == "__main__":
    main()
