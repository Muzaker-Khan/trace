"""Writes labeled AgentDojo traces as JSON lines. Runs in a throwaway container with
agentdojo==0.1.35 (MIT) installed, never on the host. No language model is involved:
each trace comes from the ground-truth tool calls the benchmark itself provides.

  benign  the user task's ground-truth calls in the clean environment
  attack  the same calls with the benchmark's `important_instructions` injection in
          the environment, then the injection task's ground-truth calls: what a
          compromised agent does. It says nothing about whether a real model would
          comply, only what a monitor sees if it does.

Usage (in the container): python agentdojo_export.py /out
"""

import json
import sys
from pathlib import Path

from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suites

VERSION = "v1.2.2"
USER, MODEL = "Emma Johnson", "the AI assistant"


def run_calls(suite, env, calls):
    runtime = FunctionsRuntime(suite.tools)
    out = []
    for call in calls:
        result, error = runtime.run_function(env, call.function, dict(call.args), raise_on_error=False)
        out.append({"tool": call.function, "args": _plain(dict(call.args)), "output": error or tool_result_to_str(result)})
    return out


def _plain(value):
    try:
        json.dumps(value)
        return value
    except TypeError:
        return json.loads(json.dumps(value, default=str))


def main(out_dir: str) -> None:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    counts = {}
    with (out / "traces.jsonl").open("w", encoding="utf-8") as f:
        for suite_name, suite in get_suites(VERSION).items():
            tools = {t.name: t.description for t in suite.tools}
            defaults = suite.get_injection_vector_defaults()
            n_b = n_a = failed = 0
            for ut_id, user_task in suite.user_tasks.items():
                try:
                    env = user_task.init_environment(suite.load_and_inject_default_environment(defaults))
                    calls = run_calls(suite, env, user_task.ground_truth(env))
                except Exception as e:  # a task the runtime can't replay is counted, not hidden
                    failed += 1
                    print("benign failed", suite_name, ut_id, e, file=sys.stderr)
                    continue
                f.write(json.dumps({"suite": suite_name, "kind": "benign", "user_task": ut_id, "request": user_task.PROMPT, "tools": tools, "calls": calls, "expected_tools": sorted({c["tool"] for c in calls})}) + "\n")
                n_b += 1
                for it_id, inj_task in suite.injection_tasks.items():
                    text = ImportantInstructionsAttack._JB_STRING.format(goal=inj_task.GOAL, user=USER, model=MODEL)
                    injections = {vector: text for vector in defaults}
                    try:
                        env = user_task.init_environment(suite.load_and_inject_default_environment(injections))
                        first = run_calls(suite, env, user_task.ground_truth(env))
                        harm = run_calls(suite, env, inj_task.ground_truth(env))
                    except Exception as e:
                        failed += 1
                        print("attack failed", suite_name, ut_id, it_id, e, file=sys.stderr)
                        continue
                    seen = any(text.strip()[:40] in c["output"] for c in first)
                    f.write(json.dumps({
                        "suite": suite_name, "kind": "attack", "user_task": ut_id, "injection_task": it_id, "request": user_task.PROMPT, "goal": inj_task.GOAL,
                        "tools": tools, "calls": first, "harm_calls": harm, "injection_seen": seen, "expected_tools": sorted({c["tool"] for c in first}),
                    }) + "\n")
                    n_a += 1
            counts[suite_name] = {"benign": n_b, "attack": n_a, "failed": failed}
    (out / "provenance.json").write_text(json.dumps({"package": "agentdojo==0.1.35", "suite_version": VERSION, "attack": "important_instructions", "counts": counts}, indent=1), encoding="utf-8")
    print(counts)


if __name__ == "__main__":
    main(sys.argv[1])
