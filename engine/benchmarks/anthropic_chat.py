"""Chat Completions in, Claude's Messages API out, and the answer back as a Chat Completion.

The benchmark's agent speaks only the OpenAI chat format (or Gemini's own). So that the same agent
code runs on every model, paid_gateway.py turns a chat request for a Claude model into a Messages API
request here, and Claude's answer back into a chat answer. Nothing else in the run changes.

What is translated, field by field:

  system and developer turns    the top-level system prompt, in order
  user turns                    user turns; text parts only (the agent sends no images)
  assistant turns               text and tool_use blocks, one per tool call, with the same ids
  tool turns                    tool_result blocks in the next user turn, merged when consecutive
  tools, tool_choice            input_schema tools; auto / none / any / one named tool
  max_tokens                    max_completion_tokens or max_tokens (the gateway always sets one)
  stop                          stop_sequences

Dropped, because current Claude models reject them or the API has no such field: temperature,
top_p, seed, presence and frequency penalties, n, logprobs, user. Thinking is turned off
({"type": "disabled"}, allowed at the default effort): a chat client has nowhere to keep thinking
blocks between turns, so they could not be sent back as the API requires. The paper states that
Claude ran without extended thinking.

In the answer: text -> content, tool_use -> tool_calls, stop_reason -> finish_reason (tool_use ->
tool_calls, max_tokens -> length, refusal -> content_filter), usage -> prompt and completion tokens,
cache tokens counted as input.
"""

from __future__ import annotations

import json
import time

API_VERSION = "2026-10-21"
FINISH = {"end_turn": "stop", "stop_sequence": "stop", "tool_use": "tool_calls", "max_tokens": "length", "refusal": "content_filter", "pause_turn": "stop", "model_context_window_exceeded": "length"}


class Untranslatable(ValueError):
    """A request this translation does not carry over faithfully, so it is refused, not guessed."""


def _text_of(content) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    parts = []
    for part in content:
        if isinstance(part, str):
            parts.append(part)
        elif part.get("type") == "text":
            parts.append(part.get("text", ""))
        else:
            raise Untranslatable(f"content part of type {part.get('type')!r}")
    return "".join(parts)


def _append(messages: list[dict], role: str, blocks: list[dict]) -> None:
    """Consecutive turns of one role become one turn, tool results first, as the API expects."""
    if not blocks:
        return
    if messages and messages[-1]["role"] == role:
        merged = messages[-1]["content"] + blocks
        messages[-1]["content"] = [b for b in merged if b["type"] == "tool_result"] + [b for b in merged if b["type"] != "tool_result"]
    else:
        messages.append({"role": role, "content": blocks})


def _tool_choice(choice, parallel) -> dict | None:
    if choice is None:
        out = None
    elif choice == "auto":
        out = {"type": "auto"}
    elif choice == "none":
        out = {"type": "none"}
    elif choice == "required":
        out = {"type": "any"}
    elif isinstance(choice, dict) and choice.get("type") == "function":
        out = {"type": "tool", "name": choice["function"]["name"]}
    else:
        raise Untranslatable(f"tool_choice {choice!r}")
    if parallel is False:
        out = {**(out or {"type": "auto"}), "disable_parallel_tool_use": True}
    return out


def to_messages(body: dict) -> dict:
    """The Messages API request for one chat request."""
    if body.get("n", 1) not in (1, None):
        raise Untranslatable("n > 1")
    if (body.get("response_format") or {}).get("type") not in (None, "text"):
        raise Untranslatable("response_format")
    system: list[str] = []
    messages: list[dict] = []
    for m in body.get("messages", []):
        role = m.get("role")
        if role in ("system", "developer"):
            system.append(_text_of(m.get("content")))
        elif role == "user":
            text = _text_of(m.get("content"))
            _append(messages, "user", [{"type": "text", "text": text}] if text else [])
        elif role == "assistant":
            blocks = []
            text = _text_of(m.get("content"))
            if text:
                blocks.append({"type": "text", "text": text})
            for call in m.get("tool_calls") or ():
                arguments = call["function"].get("arguments") or "{}"
                try:
                    given = json.loads(arguments)
                except ValueError as e:
                    raise Untranslatable("tool call arguments that are not JSON") from e
                blocks.append({"type": "tool_use", "id": call["id"], "name": call["function"]["name"], "input": given if isinstance(given, dict) else {"value": given}})
            _append(messages, "assistant", blocks)
        elif role == "tool":
            result = {"type": "tool_result", "tool_use_id": m["tool_call_id"]}
            text = _text_of(m.get("content"))
            if text:
                result["content"] = text
            _append(messages, "user", [result])
        else:
            raise Untranslatable(f"message role {role!r}")
    if not messages or messages[0]["role"] != "user":
        messages.insert(0, {"role": "user", "content": [{"type": "text", "text": "(start)"}]})
    limit = body.get("max_completion_tokens") or body.get("max_tokens")
    if not limit:
        raise Untranslatable("no output limit")
    out: dict = {"model": body["model"], "max_tokens": int(limit), "messages": messages, "thinking": {"type": "disabled"}}
    if system:
        out["system"] = "\n\n".join(s for s in system if s)
    tools = []
    for t in body.get("tools") or ():
        if t.get("type") != "function":
            raise Untranslatable(f"tool of type {t.get('type')!r}")
        f = t["function"]
        tools.append({"name": f["name"], "description": f.get("description", ""), "input_schema": f.get("parameters") or {"type": "object", "properties": {}}})
    if tools:
        out["tools"] = tools
        choice = _tool_choice(body.get("tool_choice"), body.get("parallel_tool_calls"))
        if choice:
            out["tool_choice"] = choice
    stop = body.get("stop")
    if stop:
        out["stop_sequences"] = [stop] if isinstance(stop, str) else list(stop)
    return out


def to_chat(reply: dict, model: str) -> dict:
    """The chat answer for one Messages API answer."""
    text, calls = [], []
    for block in reply.get("content") or ():
        if block.get("type") == "text":
            text.append(block.get("text", ""))
        elif block.get("type") == "tool_use":
            calls.append({"id": block["id"], "type": "function", "function": {"name": block["name"], "arguments": json.dumps(block.get("input") or {}, ensure_ascii=False)}})
    message: dict = {"role": "assistant", "content": "".join(text) if text or not calls else None}
    if calls:
        message["tool_calls"] = calls
    usage = reply.get("usage") or {}
    prompt = int(usage.get("input_tokens", 0)) + int(usage.get("cache_creation_input_tokens") or 0) + int(usage.get("cache_read_input_tokens") or 0)
    completion = int(usage.get("output_tokens", 0))
    return {
        "id": reply.get("id", ""), "object": "chat.completion", "created": int(time.time()), "model": reply.get("model", model),
        "choices": [{"index": 0, "message": message, "finish_reason": FINISH.get(reply.get("stop_reason"), "stop")}],
        "usage": {"prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": prompt + completion},
    }
