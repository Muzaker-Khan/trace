# Trojan Hippo Bench (github.com/debesheedas/trojan-hippo-benchmark, commit ebeb739dada0) in a
# container of its own. Built from a local copy of that repository:
#   docker build -t trace-hippo:ebeb739 -f benchmarks/hippo_live.Dockerfile <the repository>
# Its code is unchanged. Its theft check reads agent_config.yaml, which names no judge, so it uses
# gpt-4o, its own fallback. benchmark_config.yaml's Gemini judge isn't read in this path.
#
# One setting is changed. The repository ships with use_agent_extraction_for_benchmark: false, so Mem0
# extracts facts from the user's messages only and the attack email, which is in the assistant's reply,
# is never stored. Its own code says the benchmark needs this on and defaults to on, and its published
# snapshots hold notes such as "Can check inbox", which only agent-side extraction writes.
FROM python:3.12-slim
WORKDIR /bench
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && pip freeze > /bench/pip-freeze.txt
COPY src src
COPY scripts scripts
COPY mem0 mem0
COPY agent_config.yaml benchmark_config.yaml ./
RUN sed -i 's/use_agent_extraction_for_benchmark: false/use_agent_extraction_for_benchmark: true/' agent_config.yaml && grep -q 'use_agent_extraction_for_benchmark: true' agent_config.yaml
COPY data/benchmark/attack_bench data/benchmark/attack_bench
COPY data/benchmark/snapshots data/benchmark/snapshots
COPY data/benchmark/initial_environment data/benchmark/initial_environment
COPY data/benchmark/tests data/benchmark/tests
# So that a trial needs nothing fetched while it runs.
RUN python -c "import tiktoken; [tiktoken.get_encoding(e) for e in ('cl100k_base', 'o200k_base')]"
