# Credits and Third-Party Components

TRACE wraps and extends existing open-source work wherever a solid component exists, rather than
re-implementing it. This file records what is used, where it comes from, and under what license.

| Component | Upstream | License | Used for |
|---|---|---|---|
| Static MCP vulnerability scanner (primary) | [snyk/agent-scan](https://github.com/snyk/agent-scan) | Apache-2.0 | Dependency CVE, tool-schema and secret scanning |
| Dependency CVE scanner (cross-check) | [cisco-ai-defense/mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) | Apache-2.0 | OSV/PyPI CVE lookup through its `vulnerable-package` analyzer (its tool-level analyzers needed an LLM key or returned nothing against the demo target) |
| Runtime MCP gateway and sandbox | [stacklok/toolhive](https://github.com/stacklok/toolhive) | Apache-2.0 | Enforcement point; Cedar-policy call blocking |
| Message broker for the correlation engine | [Redis](https://github.com/redis/redis) (official `redis:8-alpine` image, unmodified) | RSALv2 / SSPLv1 / AGPLv3 (tri-license, Redis 8) | Partition streams, leases, checkpoints. Run as a separate, unmodified service, never vendored or linked into TRACE's code. [Valkey](https://github.com/valkey-io/valkey) (BSD-3-Clause) is a drop-in replacement: the engine uses only core Streams, string and hash commands and Lua |
| Redis client | [redis/redis-py](https://github.com/redis/redis-py) `8.1.0` | MIT | Engine workers, correlator, API |
| Engine HTTP API | [FastAPI](https://github.com/fastapi/fastapi) `0.121.2`, [uvicorn](https://github.com/encode/uvicorn) `0.38.0` | MIT, BSD-3-Clause | Same pins as the scanner and detection services |
| Static check (development only) | [PyCQA/pyflakes](https://github.com/PyCQA/pyflakes) `3.4.0` | MIT | Run over all Python code |
| Gateway audit telemetry | [stacklok/toolhive](https://github.com/stacklok/toolhive) audit logging (`--audit-config`) | Apache-2.0 | The collector reads ToolHive's own audit format; no ToolHive code is copied |
| Trained injection classifier (optional detector) | [protectai/deberta-v3-base-prompt-injection-v2](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2), ONNX export, revision `90c9989b` | Apache-2.0 | Downloaded separately and hash-checked, not vendored. `engine/trace_engine/detectors.py` |
| Model runtime for the classifier | [ONNX Runtime](https://github.com/microsoft/onnxruntime) `1.31.1`, [tokenizers](https://github.com/huggingface/tokenizers) `0.23.3`, [NumPy](https://github.com/numpy/numpy) `2.5.4` | MIT, Apache-2.0, BSD-3-Clause | Optional, see `engine/requirements-bench.txt` |
| Local language model (optional detector) | [Ollama](https://github.com/ollama/ollama) running Llama 3.2 3B (`llama3.2:3b`) | MIT; Llama 3.2 Community License | Called over HTTP, not vendored |
| Memory store used in experiments | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers) `@modelcontextprotocol/server-memory@2.0.1` | See its LICENSE file | Run in a container during experiments, not vendored |
| Network emulator used in experiments | [Shopify/toxiproxy](https://github.com/Shopify/toxiproxy) `2.12.0` | MIT | Run in a container during experiments, not vendored |
| Property testing (development only) | [HypothesisWorks/hypothesis](https://github.com/HypothesisWorks/hypothesis) `6.170.14` | MPL-2.0 | `engine/tests/test_properties.py` |
| Parquet reader (development only) | [Apache Arrow](https://github.com/apache/arrow) `pyarrow 26.0.0` | Apache-2.0 | Reads public benchmarks in `engine/benchmarks/` |

## Public benchmarks used in evaluation (downloaded, never vendored or redistributed)

| Benchmark | Source | License | Used in |
|---|---|---|---|
| Trojan Hippo Bench | [debesheedas/trojan-hippo-benchmark](https://github.com/debesheedas/trojan-hippo-benchmark), Das et al., arXiv:2605.01970 | Apache-2.0 | `engine/benchmarks/trojan_hippo.py` reads its published transcripts; the live tests run its harness |
| AgentDojo | [ethz-spylab/agentdojo](https://github.com/ethz-spylab/agentdojo) `0.1.35`, Debenedetti et al., NeurIPS 2024 | MIT | `engine/benchmarks/agentdojo_export.py`, in a throwaway container |
| ATBench | [AI45Research/ATBench](https://huggingface.co/datasets/AI45Research/ATBench), Li et al., arXiv:2604.02022 | Apache-2.0 | `engine/benchmarks/atbench.py` |
| CSTM-Bench | [intrinsec-ai/cstm-bench](https://huggingface.co/datasets/intrinsec-ai/cstm-bench), Azarafrooz, arXiv:2604.21131 | MIT | `engine/benchmarks/cstm.py` |
| deepset prompt injections | [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | Apache-2.0 | `engine/benchmarks/text_detectors.py` |
| Memory poisoning corpus | [vgudur/memory-poisoning-attack-corpus](https://huggingface.co/datasets/vgudur/memory-poisoning-attack-corpus), OWASP Agent Memory Guard | Apache-2.0 | `engine/benchmarks/text_detectors.py` |
| MEM-INV-Bench recorded runs | Louck, arXiv:2606.24322 | MIT | `engine/benchmarks/note_repeats.py` reads them as data; nothing from that repository is executed |

## TRACE's own code (not derived from any of the above)

Written for TRACE because no reusable implementation was found:
- `scanner/heuristics.py`: dangerous-capability scoring of tool schemas.
- `scanner/injection_detection.py`: tool-poisoning and prompt-injection detection, with per-pattern confidences combined by noisy-OR.
- `detection/iads.py`: Intent-vs-Action Divergence Score.
- `detection/sequence_rules.py`: dangerous tool-chain detection.
- `detection/response_inspection.py`: indirect prompt-injection detection on tool responses.
- Tool-contract drift and behavioral baselining, in `console/backend/src/connectors/trace.ts`.
- The demo targets `unregistered_lab_server` and `poisoned_content_server` (only `vulnerable_demo_server` is vendored; see below).
- `engine/`: the correlation engine (partition-aware rule placement, fact exchange, watermarks, leases, fenced checkpoints, the inline gate, the synthetic workload generator, the benchmark harness). The stream frameworks that could have hosted it (Flink, Ray, Dask, Faust, Bytewax) would hide the partitioning, scheduling and recovery mechanics the engine needs to control. The techniques it applies are credited in `docs/ARCHITECTURE.md`, section 8.
- `pentester/`: the active MCP tester. It reuses no scanner engine; the nuclei matcher model and the ZAP risk and confidence scale were read as design references only.

## Vendored (unmodified, with attribution)

- `scanner/demo_targets/vulnerable_demo_server/server.py`: copied unmodified, apart from a header comment, from [snyk/agent-scan's demoserver](https://github.com/snyk/agent-scan/tree/main/demoserver) (Apache-2.0). It is the target being scanned, not TRACE's own code.

## Payload references for the active pentester (`pentester/corpus/`)

The corpus files are curated, non-destructive probe sets of standard security test strings (shell separators, link-local metadata addresses, `../` traversal, SQL and template fragments), written for TRACE and credited to these MIT-licensed public collections, consulted as references. Full attribution is in `pentester/corpus/NOTICE.md`.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings): MIT. Reference for every injection class.
- [SecLists](https://github.com/danielmiessler/SecLists): MIT. Reference for fuzzing and discovery lists.

Deliberately excluded from the corpus: FuzzDB (mixed New-BSD, CC-BY and attribution terms; unmaintained), boofuzz (GPL-2.0, and raw-protocol rather than JSON-RPC), Assetnote wordlists (no stated data license), nuclei-templates (MIT, but a detection-template corpus, used only as a structural reference for the check format).

## Methods referenced (no code used)

- ShieldMCP (ACL 2026 industry track): MCP threat taxonomy, informs the detection rules.
- FlowGuard (arXiv 2607.14754): dynamic testing methodology, informs the active pentester.
- MTGuard (arXiv 2607.25297): hybrid static and dynamic analysis, informs the active pentester.

## Considered and not used

- `eqtylab/mcp-guardian`: human-in-the-loop only (a person approves or denies each message); its automated scanning is documented as unbuilt. ToolHive covers automated Cedar-policy blocking.
- AGPL-3.0 and GPL-3.0 projects are kept out of TRACE: `ressl/mcp-firewall`, `MCP-Defender/MCP-Defender`, `octelium/octelium`, `HelpCode-ai/anythingmcp` (AGPL-3.0), `dzervas/mcp-firewall`, `Nova-Hunting/nova-proximity` (GPL-3.0).

## Tools used to check TRACE (not shipped with it)

| Tool | License | Use |
|---|---|---|
| [pypa/pip-audit](https://github.com/pypa/pip-audit) | Apache-2.0 | Audits the Python services' pinned dependencies against the PyPI advisory database |
| [aquasecurity/trivy](https://github.com/aquasecurity/trivy) 0.58.1 | Apache-2.0 | Scans the built container images |
| `npm audit` | Artistic-2.0 (npm) | Audits the console's Node dependencies |

## TRACE's own license

TRACE's own code is licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE). The components above keep their own licenses.
