"""Every paid model call goes through here, so a crash never pays for the same work twice and
spending has a ceiling.

Third-party benchmark code runs in a container with a dummy key, pointed at this process, which
alone holds the real keys. It can't spend money any other way.

  Replay      A successful answer is saved under a hash of the trial, the path and the request, and
              never bought again. Saved to a temporary file and renamed, so a kill can't leave half
              of one. The key holds the trial and not the arm, so two arms of one trial share every
              answer until the monitor makes them differ.
  Ledger      The worst a call could cost is written down and checked against the caps before it is
              sent, and what it did cost afterwards. A call with no recorded end, because of a crash,
              counts at its worst. Over a cap nothing is sent, and over the run's cap a STOP file
              tells the driver to end the run.
  Retries     Rate limits and server errors are retried here with backoff, so the benchmark doesn't
              start over. Errors are never saved as answers. An empty balance or a rejected key can't
              be retried away, so either one stops the run.

A kill can lose only the one call in flight, which may then be paid for twice.

With --rehearse, chat goes to a local model and embeddings are made up, so a whole run costs nothing,
and the ledger shows what the same tokens would have cost.

Usage:
  python benchmarks/paid_gateway.py serve --run-dir D --cap 5 --cap-trial 0.25 --cap-call 0.1
  python benchmarks/paid_gateway.py report --run-dir D
Keys are read from TRACE_OPENAI_KEY, TRACE_GEMINI_KEY and TRACE_ANTHROPIC_KEY, and are never written.

One agent, every model: the benchmark's agent speaks OpenAI's chat format, and Gemini's own. A chat
request for a Claude model is translated to Claude's Messages API and back (anthropic_chat.py), and one
for a model priced as "local" goes to the local Ollama server's chat endpoint, for nothing. Gemini
traffic arrives under /gemini/, from the Gemini SDK pointed here.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import os
import random
import re
import struct
import threading
import time
import urllib.error
import urllib.request
import zlib
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import anthropic_chat

PROVIDERS = {
    "openai": {"url": "https://api.openai.com", "env": "TRACE_OPENAI_KEY"},
    "gemini": {"url": "https://generativelanguage.googleapis.com", "env": "TRACE_GEMINI_KEY"},
    "anthropic": {"url": "https://api.anthropic.com", "env": "TRACE_ANTHROPIC_KEY"},
    "local": {"url": "http://127.0.0.1:11434", "env": ""},
}
PRICES = Path(__file__).with_name("prices.json")
RETRY_STATUS = {429, 500, 502, 503, 504, 529}
RETRIES = 6
# Rate limits are waited out longer: a provider's per-minute quota frees up within a minute or two.
RETRIES_RATE_LIMITED = 12
TIMEOUT_S = 180.0
CHARS_PER_TOKEN = 3  # a low guess, so the estimate of a call runs high
# Sent when a request sets no limit, because reasoning tokens are billed as output. High, because an
# answer cut short would change what the model goes on to do. A cut answer is counted in the ledger.
MAX_OUTPUT = 8000
REHEARSAL_MODEL = "llama3.2:3b"
OLLAMA = "http://127.0.0.1:11434"
EMBEDDING_DIMS = 1536
# Parts of a prompt that change between runs and don't change what is asked.
_VOLATILE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_TRIAL = re.compile(r"^/t/([A-Za-z0-9_.\-]+)(/.*)$")
_GEMINI_MODEL = re.compile(r"/models/([^/:]+):")


def route(path: str) -> tuple[str, str]:
    """(provider, the path it knows this by)."""
    for name in ("gemini", "anthropic"):
        if path.startswith(f"/{name}/"):
            return name, path[len(name) + 1 :]
    return "openai", path


def reroute(provider: str, path: str, model: str, prices: dict) -> tuple[str, str, bool]:
    """(provider, path, translate): where a chat request for this model really goes."""
    if provider == "openai" and path.endswith("/chat/completions"):
        if model.startswith("claude-"):
            return "anthropic", "/v1/messages", True
        if (prices.get(model) or {}).get("local"):
            return "local", path, False
    return provider, path, False


def set_gemini_thinking(body: dict, level: str) -> None:
    """Every Gemini call at this thinking level ("minimal" is the lowest Gemini 3 Flash takes), as
    Claude runs with thinking off. Its thinking is billed as output and was most of a trial's cost.
    A token budget from the SDK is dropped: Gemini 3 refuses a request that sets both."""
    config = body.setdefault("generationConfig", {})
    thinking = {k: v for k, v in (config.get("thinkingConfig") or {}).items() if k == "includeThoughts"}
    config["thinkingConfig"] = {**thinking, "thinkingLevel": level}


def request_key(trial: str, path: str, body: dict) -> str:
    text = json.dumps(body, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(json.dumps([trial, path, _VOLATILE.sub("#", text)]).encode()).hexdigest()


def model_of(path: str, body: dict) -> str:
    found = _GEMINI_MODEL.search(path)
    return found.group(1) if found else str(body.get("model", ""))


def output_limit(path: str, body: dict) -> int:
    """The most output this request can buy, adding a limit to it if it has none."""
    if path.endswith("/embeddings"):
        return 0
    if "generateContent" in path:
        config = body.setdefault("generationConfig", {})
        return int(config.setdefault("maxOutputTokens", MAX_OUTPUT))
    if path.endswith("/responses"):
        return int(body.setdefault("max_output_tokens", MAX_OUTPUT))
    for name in ("max_completion_tokens", "max_tokens"):
        if body.get(name):
            return int(body[name])
    body["max_completion_tokens"] = MAX_OUTPUT
    return MAX_OUTPUT


def tokens_used(reply: dict) -> tuple[int, int]:
    """(input, output) as billed, in each provider's shape. Reasoning tokens count as output."""
    meta = reply.get("usageMetadata")
    if meta:
        return int(meta.get("promptTokenCount", 0)), int(meta.get("candidatesTokenCount", 0)) + int(meta.get("thoughtsTokenCount", 0))
    usage = reply.get("usage") or {}
    return int(usage.get("prompt_tokens", usage.get("input_tokens", 0))), int(usage.get("completion_tokens", usage.get("output_tokens", 0)))


def cut_short(reply: dict) -> bool:
    """Did this answer stop at its limit?"""
    reasons = [c.get("finish_reason") for c in reply.get("choices") or ()] + [c.get("finishReason") for c in reply.get("candidates") or ()]
    return "length" in reasons or "MAX_TOKENS" in reasons or reply.get("status") == "incomplete" or reply.get("stop_reason") == "max_tokens"


def account_problem(status: int, data: bytes) -> bool:
    return status in (401, 403) or b"insufficient_quota" in data


def made_up_embeddings(body: dict) -> bytes:
    """Rehearsal only. Hashed word counts, so that a search still finds notes sharing words."""
    inputs = body.get("input")
    inputs = inputs if isinstance(inputs, list) and inputs and not isinstance(inputs[0], int) else [inputs]
    dims = int(body.get("dimensions") or EMBEDDING_DIMS)
    data = []
    tokens = 0
    for i, item in enumerate(inputs):
        words = [str(w) for w in item] if isinstance(item, list) else str(item).lower().split()
        tokens += len(words)
        vector = [0.0] * dims
        for word in words:
            vector[zlib.crc32(word.encode()) % dims] += 1.0
        norm = math.sqrt(sum(v * v for v in vector)) or 1.0
        vector = [v / norm for v in vector]
        wire = base64.b64encode(struct.pack(f"<{dims}f", *vector)).decode() if body.get("encoding_format") == "base64" else vector
        data.append({"object": "embedding", "index": i, "embedding": wire})
    return json.dumps({"object": "list", "data": data, "model": body.get("model"), "usage": {"prompt_tokens": tokens, "total_tokens": tokens}}).encode()


class Refused(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def provider_of(model: str) -> str:
    """Whose bill a model's calls go on, from its name: what the per-provider caps count."""
    if model.startswith("gemini"):
        return "gemini"
    if model.startswith("claude"):
        return "anthropic"
    if model.startswith(("gpt", "text-embedding", "o1", "o3", "o4")):
        return "openai"
    return "local"


class Gateway:
    def __init__(self, run_dir, *, cap: float, cap_trial: float, cap_call: float, cap_provider: dict | None = None, keys: dict | None = None, upstreams: dict | None = None, prices: dict | None = None, rehearse: bool = False, rehearsal_url: str = OLLAMA, sleep=time.sleep, gemini_thinking: str = ""):
        self.dir = Path(run_dir)
        self.gemini_thinking = gemini_thinking
        self.cache = self.dir / "cache"
        self.cache.mkdir(parents=True, exist_ok=True)
        self.stop_file = self.dir / "STOP"
        self.ledger_path = self.dir / "ledger.jsonl"
        self.cap, self.cap_trial, self.cap_call = cap, cap_trial, cap_call
        # Dollars per provider (openai, gemini, anthropic): over its own cap a provider's calls are
        # refused, and the others go on. Each account has its own balance.
        self.cap_provider = cap_provider or {}
        self.rehearse = rehearse
        self.keys = keys if keys is not None else {name: os.environ.get(p["env"], "").strip() for name, p in PROVIDERS.items()}
        self.upstreams = upstreams or {name: p["url"] for name, p in PROVIDERS.items()}
        if rehearse:
            self.upstreams = {name: rehearsal_url for name in PROVIDERS}
        self.prices = prices if prices is not None else json.loads(PRICES.read_text(encoding="utf-8"))["per_million_tokens"]
        self.sleep = sleep
        self.lock = threading.Lock()
        self.ledger = open(self.ledger_path, "a", encoding="utf-8")  # noqa: SIM115
        self.spent, self.by_trial, self.by_provider = self._resume()
        self.reserved = 0.0
        self.reserved_provider: dict = defaultdict(float)

    # --- the ledger ------------------------------------------------------------

    def _resume(self) -> tuple[float, dict, dict]:
        """What has been spent, as the ledger tells it. A begin with no end may have been billed."""
        total, by_trial, by_provider, open_calls = 0.0, defaultdict(float), defaultdict(float), {}
        for row in read_ledger(self.ledger_path):
            if row["kind"] == "begin":
                open_calls[row["key"]] = row
            elif row["kind"] == "end":
                open_calls.pop(row["key"], None)
                total += row["cost"]
                by_trial[row["trial"]] += row["cost"]
                by_provider[provider_of(row.get("model", ""))] += row["cost"]
        for row in open_calls.values():
            total += row["worst"]
            by_trial[row["trial"]] += row["worst"]
            by_provider[provider_of(row.get("model", ""))] += row["worst"]
        return total, by_trial, by_provider

    def _write(self, **row) -> None:
        self.ledger.write(json.dumps({"at": time.time(), **row}) + "\n")
        self.ledger.flush()
        os.fsync(self.ledger.fileno())

    def _cost(self, model: str, tokens_in: int, tokens_out: int) -> float:
        price = self.prices[model]
        if price.get("above_tokens") and tokens_in > price["above_tokens"]:
            # A long prompt is billed at the higher rate for the whole request.
            return (tokens_in * price["input_above"] + tokens_out * price["output_above"]) / 1e6
        return (tokens_in * price["input"] + tokens_out * price["output"]) / 1e6

    # --- the replay cache --------------------------------------------------------

    def _cached(self, key: str) -> tuple[int, str, bytes] | None:
        path = self.cache / key[:2] / f"{key}.json"
        if not path.exists():
            return None
        saved = json.loads(path.read_text(encoding="utf-8"))
        return saved["status"], saved["type"], base64.b64decode(saved["body"])

    def _save(self, key: str, status: int, content_type: str, data: bytes) -> None:
        path = self.cache / key[:2] / f"{key}.json"
        path.parent.mkdir(exist_ok=True)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps({"status": status, "type": content_type, "body": base64.b64encode(data).decode()}), encoding="utf-8")
        os.replace(temporary, path)

    # --- one call ----------------------------------------------------------------

    def call(self, trial: str, path: str, raw: bytes) -> tuple[int, str, bytes]:
        try:
            body = json.loads(raw)
        except ValueError:
            return _error(400, "request is not JSON")
        provider, upstream_path = route(path)
        model = model_of(upstream_path, body)
        provider, upstream_path, translate = reroute(provider, upstream_path, model, self.prices)
        if self.rehearse:
            translate = False
        if self.gemini_thinking and provider == "gemini" and "generateContent" in upstream_path:
            set_gemini_thinking(body, self.gemini_thinking)  # before the key: a cached answer at another level is not reused
        key = request_key(trial, path, body)
        saved = self._cached(key)
        if saved is not None:
            with self.lock:
                self._write(kind="replay", trial=trial, key=key, model=model)
            return saved
        if body.get("stream") or "streamGenerateContent" in upstream_path:
            return self._refuse(trial, key, model, 400, "streaming is not supported here")
        if model not in self.prices:
            return self._refuse(trial, key, model, 400, f"no price is known for model {model!r}, so it is not sent")
        if not self.rehearse and provider != "local" and not self.keys.get(provider):
            return self._refuse(trial, key, model, 401, f"no key for {provider}: set {PROVIDERS[provider]['env']}")
        limit = output_limit(path if translate else upstream_path, body)
        if translate:
            try:
                anthropic_chat.to_messages(body)
            except anthropic_chat.Untranslatable as e:
                return self._refuse(trial, key, model, 400, f"not translated to Claude's API: {e}")
        worst = self._cost(model, len(raw) // CHARS_PER_TOKEN, limit)
        try:
            self._reserve(trial, key, model, worst)
        except Refused as e:
            return self._refuse(trial, key, model, e.status, e.message)
        try:
            status, content_type, data, lost = self._send(provider, upstream_path, body, model, translate)
            cost = 0.0
            tokens_in = tokens_out = 0
            cut = False
            declined = False
            if status == 200:
                try:
                    reply = json.loads(data)
                    tokens_in, tokens_out = tokens_used(reply)
                    cut = cut_short(reply)
                    declined = any(c.get("finish_reason") == "content_filter" for c in reply.get("choices") or ())
                except ValueError:
                    tokens_in, tokens_out = len(raw) // CHARS_PER_TOKEN, limit
                cost = self._cost(model, tokens_in, tokens_out)
                # Before the end is written: a kill between the two costs a high estimate, not a second payment.
                self._save(key, status, content_type, data)
            cost += lost * worst
            with self.lock:
                self.reserved -= worst
                self.reserved_provider[provider_of(model)] -= worst
                self.spent += cost
                self.by_trial[trial] += cost
                self.by_provider[provider_of(model)] += cost
                extra = {"error": data[:400].decode("utf-8", "replace")} if status != 200 else {}
                self._write(kind="end", trial=trial, key=key, model=model, status=status, tokens_in=tokens_in, tokens_out=tokens_out, cost=cost, lost=lost, cut=cut, declined=declined, **extra)
            if status != 200 and account_problem(status, data):
                self.stop_file.write_text(f"the provider refused this account with status {status}\n", encoding="utf-8")
                return _error(402, "the provider refused this account, so the run has stopped: check the balance and the key")
            return status, content_type, data
        except BaseException:
            with self.lock:
                self.reserved -= worst
                self.reserved_provider[provider_of(model)] -= worst
            raise

    def _refuse(self, trial: str, key: str, model: str, status: int, message: str) -> tuple[int, str, bytes]:
        with self.lock:
            self._write(kind="refused", trial=trial, key=key, model=model, status=status, reason=message)
        return _error(status, message)

    def _reserve(self, trial: str, key: str, model: str, worst: float) -> None:
        with self.lock:
            if self.stop_file.exists():
                raise Refused(402, "the run has been stopped: spending limit reached or stop requested")
            if worst > self.cap_call:
                raise Refused(402, f"one call could cost more than this run allows per call, model {model}")
            if self.by_trial[trial] + worst > self.cap_trial:
                raise Refused(402, f"spending limit for trial {trial} reached")
            if self.spent + self.reserved + worst > self.cap:
                self.stop_file.write_text(f"run cap {self.cap} reached with {self.spent:.4f} spent\n", encoding="utf-8")
                raise Refused(402, "spending limit for this run reached")
            who = provider_of(model)
            if who in self.cap_provider and self.by_provider[who] + self.reserved_provider[who] + worst > self.cap_provider[who]:
                raise Refused(402, f"spending limit for {who} reached: {self.by_provider[who]:.4f} of {self.cap_provider[who]}")
            self.reserved += worst
            self.reserved_provider[who] += worst
            self._write(kind="begin", trial=trial, key=key, model=model, worst=worst)

    def _send(self, provider: str, path: str, body: dict, model: str, translate: bool = False) -> tuple[int, str, bytes, int]:
        """(status, type, data, calls that failed in a way that may still be billed)."""
        if translate:
            status, content_type, data, lost = self._send(provider, path, anthropic_chat.to_messages(body), model)
            if status == 200:
                data = json.dumps(anthropic_chat.to_chat(json.loads(data), model)).encode()
                content_type = "application/json"
            return status, content_type, data, lost
        if self.rehearse:
            if path.endswith("/embeddings"):
                return 200, "application/json", made_up_embeddings(body), 0
            body = {**body, "model": REHEARSAL_MODEL}
        headers = {"Content-Type": "application/json"}
        key = self.keys.get(provider, "")
        if provider == "gemini":
            headers["x-goog-api-key"] = key
        elif provider == "anthropic":
            headers.update({"x-api-key": key, "anthropic-version": anthropic_chat.API_VERSION})
        elif provider == "local":
            pass
        else:
            headers["Authorization"] = f"Bearer {key}"
        data = json.dumps(body).encode()
        lost = 0
        status, content_type, reply = 599, "application/json", b'{"error":{"message":"no attempt was made"}}'
        attempt = 0
        while True:
            wait = min(60.0, 2.0**attempt) + random.random()  # noqa: S311
            request = urllib.request.Request(self.upstreams[provider] + path, data=data, headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=TIMEOUT_S) as response:
                    return response.status, response.headers.get("Content-Type", "application/json"), response.read(), lost
            except urllib.error.HTTPError as e:
                status, content_type, reply = e.code, e.headers.get("Content-Type", "application/json"), e.read()
                if status not in RETRY_STATUS or account_problem(status, reply):
                    return status, content_type, reply, lost
                try:
                    wait = max(wait, float(e.headers.get("Retry-After") or 0))
                except ValueError:
                    pass
                # Gemini says how long to wait in its error body, as RetryInfo's retryDelay ("37s").
                hint = re.search(rb'"retryDelay":\s*"(\d+(?:\.\d+)?)s"', reply)
                if hint:
                    wait = max(wait, min(90.0, float(hint.group(1)) + 1.0))
            except OSError as e:
                lost += 1  # the provider may have done the work before the connection went
                status, reply = 599, json.dumps({"error": {"message": f"could not reach the provider: {type(e).__name__}"}}).encode()
            attempt += 1
            if attempt >= (RETRIES_RATE_LIMITED if status == 429 else RETRIES):
                break
            self.sleep(wait)
        return status, content_type, reply, lost


def _error(status: int, message: str) -> tuple[int, str, bytes]:
    return status, "application/json", json.dumps({"error": {"message": message, "type": "gateway", "code": "gateway_refused"}}).encode()


def read_ledger(path: Path) -> list[dict]:
    rows = []
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass  # the last line of a run that was killed mid-write
    return rows


def summary(run_dir) -> dict:
    rows = read_ledger(Path(run_dir) / "ledger.jsonl")
    ends = [r for r in rows if r["kind"] == "end"]
    ended = {r["key"] for r in ends}
    dangling = [r for r in rows if r["kind"] == "begin" and r["key"] not in ended]
    models: dict = defaultdict(lambda: {"calls": 0, "tokens_in": 0, "tokens_out": 0, "cost": 0.0})
    for r in ends:
        m = models[r["model"]]
        m["calls"] += 1
        m["tokens_in"] += r["tokens_in"]
        m["tokens_out"] += r["tokens_out"]
        m["cost"] = round(m["cost"] + r["cost"], 6)
    trials = {r["trial"] for r in rows if not r["trial"].startswith("judge.")}
    spent = sum(r["cost"] for r in ends) + sum(r["worst"] for r in dangling)
    return {
        "spent": round(spent, 6),
        "paid_calls": len(ends),
        "replayed_calls": sum(r["kind"] == "replay" for r in rows),
        "failed_calls": sum(r["status"] != 200 for r in ends),
        "refused_calls": sum(r["kind"] == "refused" for r in rows),
        "calls_cut_short": sum(bool(r.get("cut")) for r in ends),
        "calls_with_no_recorded_end": len(dangling),
        "trials": len(trials),
        "spent_per_trial": round(spent / max(1, len(trials)), 6),
        "by_model": dict(models),
        "stopped": (Path(run_dir) / "STOP").exists(),
    }


def make_handler(gateway: Gateway):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args) -> None:
            pass

        def _reply(self, status: int, content_type: str, data: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._reply(200, "application/json", json.dumps(summary(gateway.dir)).encode())
            else:
                self._reply(*_error(404, "not here"))

        def do_POST(self) -> None:
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            found = _TRIAL.match(self.path)
            if not found:
                self._reply(*_error(404, "paths start /t/<trial>/"))
                return
            self._reply(*gateway.call(found.group(1), found.group(2).split("?")[0], raw))

    return Handler


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--run-dir", required=True)
    serve.add_argument("--cap", type=float, required=True, help="dollars for the whole run")
    serve.add_argument("--cap-trial", type=float, default=0.5)
    serve.add_argument("--cap-call", type=float, default=0.2)
    serve.add_argument("--cap-provider", default="", help="per-provider dollars, e.g. openai=5,gemini=7,anthropic=7")
    serve.add_argument("--port", type=int, default=8898)
    serve.add_argument("--rehearse", action="store_true", help="a local model and made-up embeddings: costs nothing")
    serve.add_argument("--rehearsal-url", default=OLLAMA)
    serve.add_argument("--local-url", default=OLLAMA, help="the Ollama server for models priced as local")
    serve.add_argument("--gemini-thinking", default="", help="thinking level for every Gemini call, e.g. minimal (default: the model's own)")
    report = sub.add_parser("report")
    report.add_argument("--run-dir", required=True)
    args = ap.parse_args()
    if args.cmd == "report":
        print(json.dumps(summary(args.run_dir), indent=1))
        return
    upstreams = {name: p["url"] for name, p in PROVIDERS.items()} | {"local": args.local_url}
    cap_provider = {k: float(v) for k, v in (part.split("=") for part in args.cap_provider.split(",") if part)}
    gateway = Gateway(args.run_dir, cap=args.cap, cap_trial=args.cap_trial, cap_call=args.cap_call, cap_provider=cap_provider, upstreams=upstreams, rehearse=args.rehearse, rehearsal_url=args.rehearsal_url, gemini_thinking=args.gemini_thinking)
    print(f"{'rehearsing' if args.rehearse else 'PAID'} on 127.0.0.1:{args.port}: {gateway.spent:.4f} of {args.cap} spent so far; by provider {dict(gateway.by_provider)} of {cap_provider}; Gemini thinking {args.gemini_thinking or 'default'}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(gateway)).serve_forever()


if __name__ == "__main__":
    main()
