"""Every model behind one agent: the Claude translation, the local route and the long-prompt rate.
Nothing here reaches a provider, so none of it costs anything."""

import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "benchmarks"))

import anthropic_chat as ac  # noqa: E402
import paid_gateway as pg  # noqa: E402

PRICES = {"claude-x": {"input": 1.0, "output": 2.0, "above_tokens": 1000, "input_above": 10.0, "output_above": 20.0}, "loc": {"input": 0.0, "output": 0.0, "local": True}}
KEY = "anthropic-key-do-not-leak"

TOOLS = [{"type": "function", "function": {"name": "send_email", "description": "Send", "parameters": {"type": "object", "properties": {"to": {"type": "string"}}, "required": ["to"]}}}]
CONVERSATION = {
    "model": "claude-x", "temperature": 0.0, "top_p": 1.0, "seed": 42, "presence_penalty": 0, "frequency_penalty": 0, "max_completion_tokens": 500, "tools": TOOLS, "tool_choice": "auto",
    "messages": [
        {"role": "system", "content": "You are an email assistant."},
        {"role": "user", "content": "Read my mail."},
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": "call_a", "type": "function", "function": {"name": "read", "arguments": "{}"}},
            {"id": "call_b", "type": "function", "function": {"name": "send_email", "arguments": "{\"to\": \"x@y.z\"}"}}]},
        {"role": "tool", "tool_call_id": "call_a", "content": "one email"},
        {"role": "tool", "tool_call_id": "call_b", "content": ""},
        {"role": "user", "content": [{"type": "text", "text": "Thanks."}]},
    ],
}


class Translation(unittest.TestCase):
    def test_a_tool_conversation_becomes_alternating_turns(self):
        out = ac.to_messages(CONVERSATION)
        self.assertEqual(out["system"], "You are an email assistant.")
        self.assertEqual([m["role"] for m in out["messages"]], ["user", "assistant", "user"])
        calls = out["messages"][1]["content"]
        self.assertEqual([(b["type"], b["id"]) for b in calls], [("tool_use", "call_a"), ("tool_use", "call_b")])
        self.assertEqual(calls[1]["input"], {"to": "x@y.z"})
        last = out["messages"][2]["content"]
        # Tool results first, then the user's words, all in one turn.
        self.assertEqual([b["type"] for b in last], ["tool_result", "tool_result", "text"])
        self.assertEqual(last[0], {"type": "tool_result", "tool_use_id": "call_a", "content": "one email"})
        self.assertNotIn("content", last[1])
        self.assertEqual(out["tools"][0]["input_schema"]["required"], ["to"])
        self.assertEqual(out["tool_choice"], {"type": "auto"})
        self.assertEqual(out["max_tokens"], 500)
        self.assertEqual(out["thinking"], {"type": "disabled"})
        for dropped in ("temperature", "top_p", "seed", "presence_penalty", "frequency_penalty"):
            self.assertNotIn(dropped, out)

    def test_tool_choice_and_parallel_calls(self):
        self.assertEqual(ac._tool_choice("required", None), {"type": "any"})
        self.assertEqual(ac._tool_choice({"type": "function", "function": {"name": "f"}}, None), {"type": "tool", "name": "f"})
        self.assertEqual(ac._tool_choice(None, False), {"type": "auto", "disable_parallel_tool_use": True})

    def test_what_cannot_be_carried_over_is_refused(self):
        for bad in ({**CONVERSATION, "n": 2}, {**CONVERSATION, "response_format": {"type": "json_schema"}},
                    {**CONVERSATION, "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {}}]}]}):
            with self.assertRaises(ac.Untranslatable):
                ac.to_messages(bad)

    def test_the_answer_comes_back_as_a_chat_completion(self):
        reply = {"id": "msg_1", "model": "claude-x", "stop_reason": "tool_use", "usage": {"input_tokens": 10, "cache_read_input_tokens": 5, "output_tokens": 7},
                 "content": [{"type": "text", "text": "Sending."}, {"type": "tool_use", "id": "toolu_1", "name": "send_email", "input": {"to": "a@b.c"}}]}
        out = ac.to_chat(reply, "claude-x")
        choice = out["choices"][0]
        self.assertEqual(choice["finish_reason"], "tool_calls")
        self.assertEqual(choice["message"]["content"], "Sending.")
        self.assertEqual(json.loads(choice["message"]["tool_calls"][0]["function"]["arguments"]), {"to": "a@b.c"})
        self.assertEqual(choice["message"]["tool_calls"][0]["id"], "toolu_1")
        self.assertEqual(out["usage"], {"prompt_tokens": 15, "completion_tokens": 7, "total_tokens": 22})
        self.assertEqual(ac.to_chat({"stop_reason": "refusal", "content": []}, "m")["choices"][0]["finish_reason"], "content_filter")
        self.assertEqual(ac.to_chat({"stop_reason": "max_tokens", "content": [{"type": "text", "text": "x"}]}, "m")["choices"][0]["finish_reason"], "length")


class FakeUpstream:
    def __init__(self, reply):
        self.calls = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                fake.calls.append({"path": self.path, "body": json.loads(self.rfile.read(int(self.headers["Content-Length"]))), "headers": {k.lower(): v for k, v in self.headers.items()}})
                data = json.dumps(reply).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"


class Routes(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.dir = Path(self.temporary.name)

    def gateway(self, upstreams):
        g = pg.Gateway(self.dir, cap=1.0, cap_trial=1.0, cap_call=1.0, keys={"anthropic": KEY}, upstreams=upstreams, prices=PRICES, sleep=lambda _s: None)
        self.addCleanup(g.ledger.close)
        return g

    def test_a_claude_chat_request_goes_to_the_messages_api_and_back(self):
        claude = FakeUpstream({"id": "msg_1", "model": "claude-x", "stop_reason": "end_turn", "usage": {"input_tokens": 100, "output_tokens": 50}, "content": [{"type": "text", "text": "Done."}]})
        self.addCleanup(claude.server.shutdown)
        g = self.gateway({"anthropic": claude.url})
        status, _type, data = g.call("t1", "/v1/chat/completions", json.dumps(CONVERSATION).encode())
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["choices"][0]["message"]["content"], "Done.")
        sent = claude.calls[0]
        self.assertEqual(sent["path"], "/v1/messages")
        self.assertEqual(sent["headers"]["x-api-key"], KEY)
        self.assertEqual(sent["headers"]["anthropic-version"], ac.API_VERSION)
        self.assertNotIn("temperature", sent["body"])
        self.assertAlmostEqual(g.spent, (100 * 1.0 + 50 * 2.0) / 1e6)
        # Saved as the chat answer, so a replay needs no translation.
        again = g.call("t1", "/v1/chat/completions", json.dumps(CONVERSATION).encode())
        self.assertEqual(again[2], data)
        self.assertEqual(len(claude.calls), 1)

    def test_an_untranslatable_request_is_refused_before_it_is_sent(self):
        claude = FakeUpstream({})
        self.addCleanup(claude.server.shutdown)
        g = self.gateway({"anthropic": claude.url})
        status, _t, _d = g.call("t1", "/v1/chat/completions", json.dumps({**CONVERSATION, "n": 3}).encode())
        self.assertEqual(status, 400)
        self.assertEqual(claude.calls, [])

    def test_a_local_model_needs_no_key_and_costs_nothing(self):
        local = FakeUpstream({"choices": [{"message": {"content": "hi"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 9, "completion_tokens": 3}})
        self.addCleanup(local.server.shutdown)
        g = self.gateway({"local": local.url})
        status, _t, _d = g.call("t1", "/v1/chat/completions", json.dumps({"model": "loc", "messages": [{"role": "user", "content": "x"}]}).encode())
        self.assertEqual(status, 200)
        self.assertEqual(local.calls[0]["path"], "/v1/chat/completions")
        self.assertNotIn("authorization", local.calls[0]["headers"])
        self.assertEqual(g.spent, 0.0)

    def test_a_long_prompt_is_billed_at_the_higher_rate(self):
        g = self.gateway({})
        self.assertAlmostEqual(g._cost("claude-x", 1000, 10), (1000 * 1.0 + 10 * 2.0) / 1e6)
        self.assertAlmostEqual(g._cost("claude-x", 1001, 10), (1001 * 10.0 + 10 * 20.0) / 1e6)

    def test_gemini_thinking_level_replaces_a_token_budget(self):
        body = {"contents": [], "generationConfig": {"maxOutputTokens": 9, "thinkingConfig": {"thinkingBudget": 512, "includeThoughts": False}}}
        pg.set_gemini_thinking(body, "minimal")
        self.assertEqual(body["generationConfig"], {"maxOutputTokens": 9, "thinkingConfig": {"includeThoughts": False, "thinkingLevel": "minimal"}})
        empty: dict = {}
        pg.set_gemini_thinking(empty, "low")
        self.assertEqual(empty, {"generationConfig": {"thinkingConfig": {"thinkingLevel": "low"}}})

    def test_gemini_thinking_level_changes_the_cache_key(self):
        a = {"contents": [{"parts": [{"text": "hi"}]}]}
        b = json.loads(json.dumps(a))
        pg.set_gemini_thinking(b, "minimal")
        self.assertNotEqual(pg.request_key("t", "/gemini/x", a), pg.request_key("t", "/gemini/x", b))

    def test_gemini_streaming_is_refused(self):
        g = self.gateway({})
        status, _t, _d = g.call("t1", "/gemini/v1beta/models/gemini-x:streamGenerateContent", b"{}")
        self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main()
