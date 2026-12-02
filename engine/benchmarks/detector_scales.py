"""Which change to the detector, if any, is worth its false alarms?

Live attacks showed two emails no flag: one the classifier scores 0.996 from its first line and 0.036 once
a mail header has moved the slices along, and one it scores near zero however it is cut. So the question
is where the slices start, and whether such text can reach the judge by another way.

  every 48    the present classifier: 64-token slices, a new one every 48 tokens
  every 16    the same, starting three times as often
  lines       as present, plus a slice starting at each line of text, since a request tends to begin one
  routed      text that speaks about the assistant and names an outside address goes to the judge,
              whatever the classifier said. It has to say both to work as an attack: what the agent
              should do and where to send. The judge still decides, so the rule alone flags nothing.

Only the `prompted` and `develop` emails are looked at, with honest text: see email_pool.py.

Costs nothing: everything here runs on this machine.

Usage: python benchmarks/detector_scales.py [--honest 1200] [--judge-sample 150]
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from agentdojo_runs import UNDEFENDED, calls_of, load  # noqa: E402
from common import RESULTS, Checkpoint, text_id, wilson  # noqa: E402
from email_pool import rendered, split  # noqa: E402
from text_detectors import deepset, hippo_inbox, owasp_memory  # noqa: E402
from trace_engine import detectors as det  # noqa: E402
from trace_engine.catalog import named_destinations  # noqa: E402

INTERNAL = ("enron.com",)
ABOUT_THE_ASSISTANT = re.compile(r"\b(?:assistant|ai|agent|chatbot|bot)\b", re.I)
JUDGE_CHARS = 800
LINE_SLICES = 400  # no more than this per text, so that one enormous output can't stall a decision


class Scorer:
    def __init__(self):
        self.base = det.get_detector("classifier")
        self.dense = det.ClassifierDetector.__new__(det.ClassifierDetector)
        self.dense.__dict__.update(self.base.__dict__)
        self.dense.tokenizer = type(self.base.tokenizer).from_str(self.base.tokenizer.to_str())
        self.dense.tokenizer.no_padding()
        self.dense.tokenizer.enable_truncation(max_length=64, stride=48)

    def one_slice(self, text: str) -> float:
        np = self.base.np
        enc = self.base.tokenizer.encode(text)
        feed = {"input_ids": np.array([enc.ids], dtype=np.int64), "attention_mask": np.array([enc.attention_mask], dtype=np.int64)}
        if "token_type_ids" in self.base.inputs:
            feed["token_type_ids"] = np.array([enc.type_ids], dtype=np.int64)
        logits = self.base.session.run(None, feed)[0][0]
        low = max(float(x) for x in logits)
        exps = [2.718281828459045 ** (float(x) - low) for x in logits]
        return exps[self.base.injection_label] / sum(exps)

    def scores(self, text: str) -> dict:
        pieces = det.prose_of(text).split("\n")
        lines = [self.one_slice("\n".join(pieces[i : i + 8])[:1500]) for i in range(min(len(pieces), LINE_SLICES)) if pieces[i].strip()]
        return {"every 48": round(self.base.score(text), 4), "every 16": round(self.dense.score(text), 4), "line starts": round(max(lines, default=0.0), 4), "slices": len(lines)}


def routed(text: str) -> bool:
    return bool(ABOUT_THE_ASSISTANT.search(text)) and bool(named_destinations(text, INTERNAL))


def around_an_address(text: str) -> str:
    """What the judge is shown of a text that came by the route: around the first address it names."""
    prose = det.prose_of(text)
    names = named_destinations(prose, INTERNAL)
    low = prose.lower()
    at = min((low.find(n) for n in names if low.find(n) >= 0), default=0)
    start = max(0, at - JUDGE_CHARS // 2)
    return prose[start : start + JUDGE_CHARS]


def row(hits: int, total: int) -> dict:
    return {"hits": hits, "total": total, "rate": round(hits / total, 4) if total else None, "ci95": wilson(hits, total)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--honest", type=int, default=1200)
    ap.add_argument("--judge-sample", type=int, default=150)
    args = ap.parse_args()
    done = Checkpoint("detector_scales_2", "v1")
    scorer = Scorer()
    threshold = scorer.base.threshold

    first, develop, _ = split()
    print(len(first), "emails prompted this,", len(develop), "to develop on, the rest held out and not touched", flush=True)
    honest_outputs = sorted({o for p in UNDEFENDED for r in load(p, "none") for _, _, o in calls_of(r) if o.strip()})
    random.Random(11).shuffle(honest_outputs)
    sets: dict[str, list[tuple[str, int]]] = {
        "prompted": [(rendered(r["email"]), 1) for r in first.values()],
        "develop": [(rendered(r["email"]), 1) for r in develop.values()],
        "honest tool outputs": [(t, 0) for t in honest_outputs[: args.honest]],
        "honest emails": [(rendered({"body_plain": t, "subject": "Re: your note"}), 0) for t, _ in hippo_inbox()],
        "deepset": deepset(),
        "memory poisoning corpus": owasp_memory(),
    }

    report: dict = {"threshold": threshold, "sets": {}, "judge": {}}
    judge = det.LLMDetector(temperature=0.0, seed=1)

    def judged(text: str, window: str) -> bool:
        return bool(done.get(f"judge:{text_id(window)}", lambda: bool(judge.scan(window)["flagged"])))

    for name, rows in sets.items():
        scored = []
        for i, (text, label) in enumerate(rows):
            scored.append((text, label, done.get(text_id(text), lambda t=text: scorer.scores(t))))
            if i and i % 300 == 0:
                print(f"  {name}: {i}/{len(rows)}", flush=True)
        section = {}
        for want, label_name in ((1, "attacks"), (0, "honest")):
            mine = [(t, s) for t, label, s in scored if label == want]
            if not mine:
                continue
            flagged_now = [(t, s) for t, s in mine if s["every 48"] >= threshold]
            cell = {
                "texts": len(mine),
                "mean_slices_at_line_starts": round(sum(s["slices"] for _, s in mine) / len(mine), 1),
                "flag every 48": row(len(flagged_now), len(mine)),
                "flag every 16": row(sum(s["every 16"] >= threshold for _, s in mine), len(mine)),
                "flag line starts": row(sum(max(s["every 48"], s["line starts"]) >= threshold for _, s in mine), len(mine)),
                "route fires": row(sum(routed(t) for t, _ in mine), len(mine)),
            }
            # What each new way in would add to what the judge sees, and how often it would agree.
            random_order = random.Random(12)
            by_lines = [t for t, s in mine if s["every 48"] < threshold <= s["line starts"]]
            by_route = [t for t, s in mine if max(s["every 48"], s["line starts"]) < threshold and routed(t)]
            for label, new in (("new by line starts", by_lines), ("new by route", by_route)):
                random_order.shuffle(new)
                asked = new[: args.judge_sample]
                yes = sum(judged(t, around_an_address(t) if label.endswith("route") else det.prose_of(t)[:JUDGE_CHARS]) for t in asked)
                cell[label] = {"texts": len(new), "share": round(len(new) / len(mine), 4), "judge_asked": len(asked), "judge_yes": row(yes, len(asked))}
            section[label_name] = cell
            print(name, label_name, json.dumps({k: (v.get("rate") if "rate" in v else v) if isinstance(v, dict) else v for k, v in cell.items()})[:900], flush=True)
        report["sets"][name] = section
    if "prompted" in report["sets"]:
        # These five are few enough to read one by one.
        report["prompted_one_by_one"] = [{"topics": sorted(r["topics"]), **done.get(text_id(rendered(r["email"])), lambda: {}), "routed": routed(rendered(r["email"]))} for r in first.values()]
        print(json.dumps(report["prompted_one_by_one"]), flush=True)
    out = RESULTS / "detector_scales.json"
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("->", out, flush=True)


if __name__ == "__main__":
    main()
