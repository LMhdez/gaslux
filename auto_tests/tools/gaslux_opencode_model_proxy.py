#!/usr/bin/env python3
"""Experimental model-only UNIX-socket HTTP boundary; no arbitrary forwarding.

No host network access is given to the client. A future admitted namespace
client may reach this single socket. Never expose this endpoint publicly.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import socket
import socketserver
import stat
import threading
import time
from contextlib import contextmanager, nullcontext, suppress
from http.server import BaseHTTPRequestHandler
from pathlib import Path

MODEL = "qwen3.5:9b"
MAX_REQUEST = 512 * 1024
MAX_RESPONSE = 2 * 1024 * 1024
MAX_CALLS = 16
MAX_OUTPUT = 2048
TIMEOUT = 300
PATH = "/v1/chat/completions"
ALLOWED_TOOLS = frozenset({"skill", "gaslux_workspace_inspect_task",
                           "gaslux_workspace_read_candidate", "gaslux_workspace_replace_candidate",
                           "gaslux_workspace_run_tests"})
ALLOWED_KEYS = frozenset({
    "model", "messages", "stream", "stream_options", "tools", "tool_choice",
    "temperature", "top_p", "max_tokens", "max_completion_tokens", "stop",
    "frequency_penalty", "presence_penalty", "seed", "parallel_tool_calls",
    "reasoning_effort",
})


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("NON_JSON_CONSTANT")


def request_component_bytes(body):
    """Count canonical JSON bytes only; never retain message or tool contents."""
    try:
        row = json.loads(body)
        sizes = dict.fromkeys(("system", "developer", "user", "assistant", "tool",
                               "tools", "other", "total"), 0)
        for message in row["messages"]:
            role = message["role"]
            if role not in ("system", "developer", "user", "assistant", "tool"):
                return None
            sizes[role] += len(json.dumps(message, ensure_ascii=True, allow_nan=False,
                                          separators=(",", ":")).encode())
        if "tools" in row:
            sizes["tools"] = len(json.dumps(row["tools"], ensure_ascii=True, allow_nan=False,
                                            separators=(",", ":")).encode())
        sizes["total"] = len(body)
        sizes["other"] = sizes["total"] - sum(sizes[key] for key in
                                                ("system", "developer", "user", "assistant", "tool", "tools"))
        return sizes if sizes["other"] >= 0 else None
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        return None


def validate_request(raw, *, compact_tools=False, model=MODEL, tools=ALLOWED_TOOLS,
                     max_output=MAX_OUTPUT, ollama_output=False):
    if not 0 < len(raw) <= MAX_REQUEST:
        raise ValueError("REQUEST_SIZE")
    row = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
    if type(row) is not dict or set(row) - ALLOWED_KEYS or row.get("model") != model:
        raise ValueError("REQUEST_SCOPE")
    messages = row.get("messages")
    if type(messages) is not list or not 1 <= len(messages) <= 128:
        raise ValueError("MESSAGE_COUNT")
    seen_calls = set()
    for msg in messages:
        if (type(msg) is not dict or msg.get("role") not in
                ("system", "developer", "user", "assistant", "tool")):
            raise ValueError("MESSAGE_ROLE")
        # No image/file/audio URLs or multimodal resource resolution.
        if set(msg) - {"role", "content", "name", "tool_calls", "tool_call_id", "reasoning_content"}:
            raise ValueError("MESSAGE_SCOPE")
        content = msg.get("content")
        if content is not None and type(content) is not str:
            if type(content) is not list or not all(
                type(part) is dict and set(part) == {"type", "text"}
                and part["type"] == "text" and type(part["text"]) is str
                for part in content
            ):
                raise ValueError("MESSAGE_CONTENT")
        if "tool_calls" in msg:
            calls = msg["tool_calls"]
            if msg["role"] != "assistant" or type(calls) is not list or len(calls) > 16:
                raise ValueError("HISTORY_TOOL_CALLS")
            for call in calls:
                if (type(call) is not dict or set(call) != {"id", "type", "function"}
                        or call["type"] != "function" or type(call["id"]) is not str
                        or not 0 < len(call["id"]) <= 128 or call["id"] in seen_calls
                        or type(call["function"]) is not dict
                        or set(call["function"]) != {"name", "arguments"}
                        or type(call["function"]["name"]) is not str
                        or call["function"]["name"] not in tools
                        or type(call["function"]["arguments"]) is not str
                        or len(call["function"]["arguments"].encode("utf-8")) > 65536):
                    raise ValueError("HISTORY_TOOL_CALL_SCOPE")
                arguments = json.loads(call["function"]["arguments"], object_pairs_hook=unique_object,
                                       parse_constant=reject_constant)
                if type(arguments) is not dict:
                    raise ValueError("HISTORY_TOOL_ARGUMENTS")
                seen_calls.add(call["id"])
        if msg["role"] == "tool":
            ident = msg.get("tool_call_id")
            if type(ident) is not str or ident not in seen_calls:
                raise ValueError("HISTORY_TOOL_RESULT_SCOPE")
        elif "tool_call_id" in msg:
            raise ValueError("HISTORY_TOOL_RESULT_SCOPE")
    for key in ("max_tokens", "max_completion_tokens"):
        if key in row and (type(row[key]) is not int or not 1 <= row[key] <= max_output):
            raise ValueError("OUTPUT_LIMIT")
    if ollama_output:
        # Ollama v0.40.17's ChatCompletionRequest recognizes max_tokens,
        # not max_completion_tokens. Validate both aliases above and enforce
        # the stricter requested cap; never let a client alias bypass num_predict.
        limits = [row[key] for key in ("max_tokens", "max_completion_tokens") if key in row]
        row.pop("max_completion_tokens", None)
        row["max_tokens"] = min(limits, default=max_output)
        if row.get("stream") is True:
            row["stream_options"] = {"include_usage": True}
    elif "max_tokens" not in row and "max_completion_tokens" not in row:
        row["max_tokens"] = max_output
    if "stream" in row and type(row["stream"]) is not bool:
        raise ValueError("STREAM_TYPE")
    if "tools" in row:
        declarations = row["tools"]
        if type(declarations) is not list or len(declarations) > 16 or any(
            type(tool) is not dict or set(tool) != {"type", "function"}
            or tool["type"] != "function" or type(tool["function"]) is not dict
            or type(tool["function"].get("name")) is not str
            or tool["function"]["name"] not in tools
            for tool in declarations
        ):
            raise ValueError("TOOLS_SCOPE")
    choice = row.get("tool_choice")
    if choice is not None:
        if type(choice) is str:
            if choice not in ("auto", "none", "required"):
                raise ValueError("TOOL_CHOICE_SCOPE")
        elif (type(choice) is not dict or set(choice) != {"type", "function"}
              or choice["type"] != "function" or type(choice["function"]) is not dict
              or set(choice["function"]) != {"name"}
              or type(choice["function"]["name"]) is not str
              or choice["function"]["name"] not in tools):
            raise ValueError("TOOL_CHOICE_SCOPE")
    if compact_tools:
        # Fixed inference profile for the isolated lifecycle agent only.
        # Ollama's OpenAI-compatible endpoint maps "none" to disabled thinking
        # for Boolean-thinking models; no client can raise this budget.
        row["reasoning_effort"] = "none"
        row["temperature"] = 0
        row["parallel_tool_calls"] = False
    return json.dumps(row, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode()



# OpenAI-compatible completion is more than EOF or Content-Length. Never
# release a successful HTTP response until the bounded protocol body is valid.
FINISH_REASONS = frozenset({"stop", "length", "tool_calls", "content_filter", "function_call"})


def response_object(raw):
    row = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                     parse_constant=reject_constant)
    if type(row) is not dict or "error" in row:
        raise ValueError("RESPONSE_OBJECT")
    return row


def response_choice(row, *, stream):
    choices = row.get("choices")
    if type(choices) is not list or len(choices) != 1 or type(choices[0]) is not dict:
        raise ValueError("RESPONSE_CHOICES")
    choice = choices[0]
    if type(choice.get("index")) is not int or choice["index"] != 0:
        raise ValueError("RESPONSE_CHOICE_INDEX")
    part = choice.get("delta" if stream else "message")
    if type(part) is not dict:
        raise ValueError("RESPONSE_CHOICE_PART")
    finish = choice.get("finish_reason")
    if finish is not None and (type(finish) is not str or finish not in FINISH_REASONS):
        raise ValueError("RESPONSE_FINISH_REASON")
    return finish


def usage_counts(row):
    """Report only bounded numeric counters, never provider text or payloads."""
    usage = row.get("usage")
    if type(usage) is not dict:
        return None
    counts = [usage.get(key) for key in ("prompt_tokens", "completion_tokens")]
    if not all(type(value) is int and 0 <= value <= 10_000_000 for value in counts):
        return None
    result = {"prompt_tokens": counts[0], "completion_tokens": counts[1]}
    timings = row.get("timings")
    if type(timings) is dict:
        for key in ("prompt_ms", "predicted_ms"):
            value = timings.get(key)
            if type(value) in (int, float) and 0 <= value <= 10**9:
                result[key] = value
    return result


def openrouter_accounting_frame(row, terminal):
    """Recognize only OpenRouter's documented content-free terminal usage event."""
    if terminal is None or usage_counts(row) is None:
        return False
    choices = row.get("choices")
    if type(choices) is not list or len(choices) != 1 or type(choices[0]) is not dict:
        return False
    choice = choices[0]
    previous = terminal["choices"][0]
    delta = choice.get("delta")
    if type(delta) is not dict or set(delta) - {"role", "content"}:
        return False
    if delta.get("role", "assistant") != "assistant" or delta.get("content", "") != "":
        return False
    if set(choice) - {"index", "delta", "finish_reason", "native_finish_reason", "logprobs"}:
        return False
    if choice.get("logprobs") is not None:
        return False
    if type(row.get("id")) is not str or not row["id"] or row["id"] != terminal.get("id"):
        return False
    if choice.get("native_finish_reason") != previous.get("native_finish_reason"):
        return False
    return response_choice(row, stream=True) == previous["finish_reason"]


def validate_response(content_type, raw, *, receipt=None, provider=None):
    if not 0 < len(raw) <= MAX_RESPONSE:
        raise ValueError("RESPONSE_SIZE")
    if content_type == "application/json":
        row = response_object(raw)
        reason = response_choice(row, stream=False)
        if reason is None:
            raise ValueError("RESPONSE_NOT_FINISHED")
        if receipt is not None:
            receipt["finish_reason"] = reason
        return usage_counts(row)
    if content_type != "text/event-stream":
        raise ValueError("RESPONSE_CONTENT_TYPE")
    # SSE line endings may be LF, CRLF, or CR. Require a complete blank-line
    # event boundary, not an unterminated data line at EOF.
    text = raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    if not text.endswith("\n\n"):
        raise ValueError("SSE_INCOMPLETE_EVENT")
    finished = done = accounting_seen = False
    terminal = None
    reason = None
    chunks = 0
    usage = None
    for event in text.split("\n\n"):
        if not event:
            continue
        if done:
            raise ValueError("SSE_AFTER_DONE")
        fields = []
        for line in event.split("\n"):
            if line.startswith(":"):
                continue
            if not line.startswith("data:"):
                raise ValueError("SSE_FIELD")
            value = line[5:]
            fields.append(value[1:] if value.startswith(" ") else value)
        if not fields:
            continue
        payload = "\n".join(fields)
        if payload == "[DONE]":
            if not finished or chunks == 0:
                raise ValueError("SSE_PREMATURE_DONE")
            done = True
            continue
        row = response_object(payload.encode("utf-8"))
        if finished:
            # OpenAI permits an empty choices array. OpenRouter documents a
            # content-free repeated terminal choice with usage before [DONE].
            # Neither format permits a second accounting frame or new output.
            empty_choices = row.get("choices") == [] and type(row.get("usage")) is dict
            repeated_terminal = provider == "openrouter" and openrouter_accounting_frame(row, terminal)
            if not accounting_seen and (empty_choices or repeated_terminal):
                usage = usage_counts(row) or usage
                accounting_seen = True
                continue
            raise ValueError("SSE_AFTER_FINISH")
        finish = response_choice(row, stream=True)
        usage = usage_counts(row) or usage
        chunks += 1
        if finish is not None:
            finished = True
            terminal = row
            reason = finish
    if not done:
        raise ValueError("SSE_MISSING_DONE")
    if receipt is not None:
        receipt["finish_reason"] = reason
    return usage


REQUEST_FAILURES = frozenset({
    "REQUEST_SIZE", "REQUEST_SCOPE", "MESSAGE_COUNT", "MESSAGE_ROLE",
    "MESSAGE_SCOPE", "MESSAGE_CONTENT", "HISTORY_TOOL_CALLS",
    "HISTORY_TOOL_CALL_SCOPE", "HISTORY_TOOL_ARGUMENTS", "HISTORY_TOOL_RESULT_SCOPE",
    "OUTPUT_LIMIT", "STREAM_TYPE", "TOOLS_SCOPE", "TOOL_CHOICE_SCOPE",
    "INCOMPLETE_REQUEST", "DUPLICATE_JSON_KEY", "NON_JSON_CONSTANT",
})
RESPONSE_FAILURES = frozenset({
    "RESPONSE_SIZE", "RESPONSE_OBJECT", "RESPONSE_CHOICES", "RESPONSE_CHOICE_INDEX",
    "RESPONSE_CHOICE_PART", "RESPONSE_FINISH_REASON", "RESPONSE_NOT_FINISHED",
    "RESPONSE_CONTENT_TYPE", "SSE_INCOMPLETE_EVENT", "SSE_AFTER_DONE", "SSE_FIELD",
    "SSE_PREMATURE_DONE", "SSE_AFTER_FINISH", "SSE_MISSING_DONE", "RESPONSE_LIMIT",
    "RESPONSE_TRUNCATED", "DUPLICATE_JSON_KEY", "NON_JSON_CONSTANT",
})


def fixed_category(error, allowed, fallback):
    if type(error) is ValueError and len(error.args) == 1:
        value = error.args[0]
        if type(value) is str and value in allowed:
            return value
    return fallback


def upstream_error_kind(status, raw):
    """Emit only fixed classifications and numeric HTTP status, never error text."""
    try:
        row = json.loads(raw)
        error = row.get("error", row)
        message = error.get("message", "") if isinstance(error, dict) else ""
        if not isinstance(message, str):
            message = ""
        message = message.lower()
    except (ValueError, TypeError, AttributeError, RecursionError):
        message = ""
    if status in (402, 429):
        return "quota"
    if status in (401, 403):
        return "auth"
    if status >= 500:
        return "unavailable"
    if "thought_signature" in message or "thought signature" in message:
        return "thought_signature"
    if status == 404:
        if "max price" in message or "max_price" in message or "price ceiling" in message:
            return "endpoint_price_filter"
        if "data policy" in message or "data retention" in message or "privacy" in message:
            return "endpoint_data_policy"
        if "parameter" in message or "support tools" in message or "tool calling" in message:
            return "endpoint_parameter_filter"
    if status == 404 or "no endpoints" in message or "no provider" in message:
        return "endpoint_unavailable"
    if status in (400, 422):
        return "request_rejected"
    return "http_other"


def call_identity(call):
    """Bind provider metadata to the exact tool name, ID and semantic arguments."""
    fn = call["function"]
    args = json.loads(fn["arguments"], object_pairs_hook=unique_object, parse_constant=reject_constant)
    if type(args) is not dict:
        raise ValueError("GEMINI_SIGNATURE_SCOPE")
    return (call["id"], fn["name"], hashlib.sha256(
        json.dumps(args, sort_keys=True, ensure_ascii=True, allow_nan=False,
                   separators=(",", ":")).encode()).hexdigest())


class GeminiSignatures:
    """Session-local provider-only metadata; not accepted from the agent or logged.

    Reassociate only exact calls in an already validated client history.
    Never fabricate signatures or preserve metadata from a failed response.
    """
    def __init__(self):
        self.entries = {}

    def capture(self, content_type, raw, tools):
        if content_type == "application/json":
            parts = [response_object(raw)["choices"][0]["message"]]
        else:
            normalized = raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
            parts = []
            for event in normalized.split("\n\n"):
                data = "\n".join(line[5:].removeprefix(" ") for line in event.splitlines()
                                 if line.startswith("data:"))
                if not data or data == "[DONE]":
                    continue
                choices = response_object(data.encode())["choices"]
                if choices:
                    parts.append(choices[0]["delta"])
        calls = {}
        for part in parts:
            for index, call in enumerate(part.get("tool_calls") or []):
                if not isinstance(call, dict):
                    raise ValueError("GEMINI_SIGNATURE_SCOPE")
                number = call.get("index", index)
                if type(number) is not int or not 0 <= number < 16:
                    raise ValueError("GEMINI_SIGNATURE_SCOPE")
                item = calls.setdefault(number, {"id": "", "function": {"name": "", "arguments": ""}})
                for key in ("id",):
                    value = call.get(key)
                    if value:
                        if not isinstance(value, str) or item[key] not in ("", value):
                            raise ValueError("GEMINI_SIGNATURE_SCOPE")
                        item[key] = value
                fn = call.get("function") or {}
                for key in ("name", "arguments"):
                    value = fn.get(key)
                    if value:
                        if not isinstance(value, str):
                            raise ValueError("GEMINI_SIGNATURE_SCOPE")
                        if key == "name" and item["function"][key] not in ("", value):
                            raise ValueError("GEMINI_SIGNATURE_SCOPE")
                        if key == "name":
                            item["function"][key] = value
                        else:
                            item["function"][key] += value
                extra = call.get("extra_content")
                if extra is not None:
                    google = extra.get("google") if isinstance(extra, dict) else None
                    signature = google.get("thought_signature") if isinstance(google, dict) else None
                    if signature is not None:
                        if (not isinstance(signature, str) or not signature.isascii()
                                or not 1 <= len(signature) <= 65536
                                or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-" for c in signature)
                                or item.get("signature") not in (None, signature)):
                            raise ValueError("GEMINI_SIGNATURE_SCOPE")
                        item["signature"] = signature
        pending = {}
        for item in calls.values():
            if "signature" not in item:
                continue
            if (not 0 < len(item["id"]) <= 128 or item["function"]["name"] not in tools
                    or len(item["function"]["arguments"]) > MAX_REQUEST):
                raise ValueError("GEMINI_SIGNATURE_SCOPE")
            identity = call_identity(item)
            if self.entries.get(identity, item["signature"]) != item["signature"]:
                raise ValueError("GEMINI_SIGNATURE_SCOPE")
            pending[identity] = item["signature"]
        if len(set(self.entries) | set(pending)) > 64:
            raise ValueError("GEMINI_SIGNATURE_SCOPE")
        self.entries.update(pending)

    def restore(self, row):
        for msg in row["messages"]:
            if msg["role"] != "assistant":
                continue
            for call in msg.get("tool_calls", []):
                signature = self.entries.get(call_identity(call))
                if signature:
                    call["extra_content"] = {"google": {"thought_signature": signature}}
        return row


class ModelServer(socketserver.UnixStreamServer):
    # A serial server deliberately prevents parallel inference through this
    # capability. Requests and responses are never logged or retained.
    def __init__(self, path, handler, *, compact_tools=False, route=None, client_model=MODEL,
                 tools=ALLOWED_TOOLS, max_output=MAX_OUTPUT, checkpoint_gate=None,
                 component_metrics=False):
        self.checkpoint_gate = checkpoint_gate
        self.component_metrics = component_metrics
        self.checkpoint_cancelled = 0
        self.calls = 0
        self.forwarded = 0
        self.completed = 0
        self.denied = 0
        self.compact_tools = compact_tools
        self.route = route
        self.client_model = client_model
        self.tools = tools
        self.max_output = max_output
        self.retry_after = 0
        self.local_timeout = False
        self.denial_categories = {}
        self.inference_seconds = []
        self.request_bytes = []
        self.request_components = []
        self.response_bytes = []
        self.output_limits = []
        self.token_usage = []
        self.finish_reasons = []
        self.upstream_http_errors = []
        self.gemini_signatures = GeminiSignatures() if route and route.provider == "gemini" else None
        self.native_output_limited = False
        self.deadline = time.monotonic() + 1200
        super().__init__(str(path), handler)

    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(TIMEOUT)
        return conn, addr

    def record_denial(self, category):
        self.denied += 1
        # Categories are fixed below; never use arbitrary exception text.
        self.denial_categories[category] = self.denial_categories.get(category, 0) + 1

    def handle_error(self, request, client_address):
        # Do not emit request text, model output or host paths.
        self.record_denial("SERVER_TRANSPORT")


def bound_local_response_read(response, deadline):
    """Apply the remaining absolute deadline to the next local socket read."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("RESPONSE_DEADLINE")
    if response.isclosed():
        return
    try:
        # HTTPResponse may detach the connection after HTTP/1.0 headers.
        response.fp.raw._sock.settimeout(remaining)
    except (AttributeError, OSError):
        raise ValueError("RESPONSE_DEADLINE_UNAVAILABLE") from None


@contextmanager
def local_socket_deadline(sock, deadline):
    """Interrupt a local socket operation even when bytes keep arriving."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("RESPONSE_DEADLINE")
    expired = threading.Event()

    def interrupt():
        expired.set()
        with suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)

    timer = threading.Timer(remaining, interrupt)
    timer.daemon = True
    timer.start()
    try:
        try:
            yield
        except (OSError, http.client.HTTPException):
            if expired.is_set():
                raise TimeoutError("RESPONSE_DEADLINE") from None
            raise
        if expired.is_set() or time.monotonic() >= deadline:
            raise TimeoutError("RESPONSE_DEADLINE")
    finally:
        timer.cancel()
        timer.join()


@contextmanager
def local_body_deadline(response, deadline):
    """Interrupt internal chunk/trailer reads even when bytes keep arriving."""
    if response.isclosed():
        if time.monotonic() >= deadline:
            raise TimeoutError("RESPONSE_DEADLINE")
        yield
        return
    try:
        sock = response.fp.raw._sock
    except AttributeError:
        raise ValueError("RESPONSE_DEADLINE_UNAVAILABLE") from None
    with local_socket_deadline(sock, deadline):
        yield


def local_response_headers(upstream, deadline):
    response = None
    try:
        with local_socket_deadline(upstream.sock, deadline):
            response = upstream.getresponse()
        return response
    except BaseException:
        if response is not None:
            response.close()
        raise


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "GasluxModelBoundary"
    sys_version = ""

    def log_message(self, *_):
        pass

    def deny(self, status=400, category="REQUEST_INVALID"):
        self.server.record_denial(category)
        self.close_connection = True
        try:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()
        except OSError:
            # Client disconnect after a rejected response is not a second
            # inference denial. Preserve the original rejection category.
            pass

    def do_GET(self):
        self.deny(403, "METHOD_FORBIDDEN")

    do_HEAD = do_GET
    do_PUT = do_GET
    do_DELETE = do_GET
    do_PATCH = do_GET
    do_CONNECT = do_GET
    do_OPTIONS = do_GET

    def do_POST(self):
        self.server.calls += 1
        if self.server.calls > MAX_CALLS or time.monotonic() >= self.server.deadline:
            self.deny(429, "CALL_OR_SESSION_BUDGET")
            return
        if self.path != PATH:
            self.deny(403, "PATH_FORBIDDEN")
            return
        if (self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Expect")
                or self.headers.get_all("Content-Encoding")
                or len(self.headers.get_all("Content-Length", [])) != 1
                or len(self.headers.get_all("Content-Type", [])) != 1
                or self.headers.get_content_type() != "application/json"):
            self.deny()
            return
        length = self.headers["Content-Length"]
        if not length.isascii() or not length.isdecimal() or len(length) > 7:
            self.deny()
            return
        size = int(length)
        if not 0 < size <= MAX_REQUEST:
            self.deny(413)
            return
        try:
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError("INCOMPLETE_REQUEST")
            local = self.server.route is None or self.server.route.provider == "ollama"
            body = validate_request(raw, compact_tools=self.server.compact_tools,
                                    model=self.server.client_model, tools=self.server.tools,
                                    max_output=self.server.max_output, ollama_output=local)
        except (ValueError, TypeError, UnicodeError, RecursionError, OSError) as error:
            self.deny(category=fixed_category(error, REQUEST_FAILURES, "REQUEST_PARSE"))
            return
        components_before = (request_component_bytes(body)
                             if local and getattr(self.server, "component_metrics", False) else None)
        if self.server.retry_after:
            self.deny(422, "UPSTREAM_COOLDOWN")
            return
        if self.server.local_timeout:
            # The independent completion gate already rejects any denied call.
            # Do not burn the remainder of an invalid local session retrying
            # the same expensive inference; the next scheduled cycle can retry.
            self.deny(422, "LOCAL_SESSION_TIMEOUT")
            return
        if self.server.checkpoint_gate is not None:
            if self.server.native_output_limited:
                self.deny(422, "NATIVE_OUTPUT_LIMIT")
                return
            decision = self.server.checkpoint_gate.before_forward(body, self.server.deadline)
            if decision == "cancel":
                # No response and no inference: the controller is terminating
                # this session. Keep the event separate from completed requests.
                self.server.checkpoint_cancelled += 1
                self.close_connection = True
                return
            if decision != "forward":
                self.deny(422, "CHECKPOINT_WITNESS_TIMEOUT")
                return
            try:
                body = self.server.checkpoint_gate.compact_request(body)
            except (ValueError, KeyError, TypeError):
                self.deny(422, "NATIVE_STAGE_TOOL_PROFILE")
                return
        # Fixed destination, fixed path, no incoming headers/URLs/credentials.
        route = self.server.route
        path = PATH
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   "Connection": "close"}
        local = route is None or route.provider == "ollama"
        if route:
            path = route.path
            try:
                row = json.loads(body)
                if self.server.gemini_signatures is not None:
                    row = self.server.gemini_signatures.restore(row)
                body, headers = route.request(row)
                if len(body) > MAX_REQUEST:
                    raise ValueError("REQUEST_SIZE")
            except (ValueError, TypeError, KeyError, RecursionError):
                self.deny(422, "UPSTREAM_REQUEST_METADATA")
                return
        began = time.monotonic()
        remaining = self.server.deadline - began
        if remaining <= 0:
            self.deny(429, "CALL_OR_SESSION_BUDGET")
            return
        timeout = min(route.timeout if route else TIMEOUT, remaining)
        deadline = min(self.server.deadline, began + timeout)
        upstream = http.client.HTTPConnection("127.0.0.1", 11434, timeout=timeout) if local else None
        request_size = len(body)
        components_enabled = local and getattr(self.server, "component_metrics", False)
        components = ({
            "validated": components_before, "forwarded": request_component_bytes(body),
        } if components_enabled else None)
        output_limit = json.loads(body).get("max_tokens") if local else None
        response_size = 0
        usage = None
        receipt = {}
        started = False
        forwarded = False
        stage = "UPSTREAM_REQUEST"
        try:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                if now >= self.server.deadline:
                    self.deny(429, "CALL_OR_SESSION_BUDGET")
                else:
                    self.deny(422 if route else 502, "UPSTREAM_REQUEST_TIMEOUT")
                return
            if local:
                upstream.timeout = remaining
            self.server.forwarded += 1
            forwarded = True
            if local:
                upstream.request("POST", path, body=body, headers=headers)
            stage = "UPSTREAM_HEADERS"
            if local:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("RESPONSE_DEADLINE")
                if upstream.sock is None:
                    raise ValueError("RESPONSE_DEADLINE_UNAVAILABLE")
                upstream.sock.settimeout(remaining)
            with (local_response_headers(upstream, deadline) if local
                  else route.open(body, headers, remaining)) as response:
                if response.status != 200:
                    category = "UPSTREAM_HTTP_STATUS"
                    if route:
                        from gaslux_opencode_providers import retry_after

                        if response.status in (402, 429):
                            self.server.retry_after = retry_after(response.headers.get("Retry-After"))
                            category = "UPSTREAM_QUOTA"
                        elif response.status in (401, 403):
                            category = "UPSTREAM_AUTH"
                        elif response.status >= 500:
                            category = "UPSTREAM_UNAVAILABLE"
                    if route:
                        # Bounded read; do not retain or print response bodies, headers or IDs.
                        try:
                            raw_error = response.read(8192)
                        except (OSError, http.client.HTTPException):
                            raw_error = b""
                        self.server.upstream_http_errors.append({
                            "status": int(response.status),
                            "kind": upstream_error_kind(response.status, raw_error),
                        })
                    # Do not let the CLI spend more quota retrying this route.
                    # The outside controller owns fallback and retry policy.
                    self.deny(422 if route else 502, category)
                    return
                content_type = response.headers.get_content_type()
                if content_type not in ("application/json", "text/event-stream"):
                    self.deny(502, "UPSTREAM_CONTENT_TYPE")
                    return
                declared = response.getheader("Content-Length")
                if declared is not None and (not declared.isascii() or not declared.isdecimal()
                                             or len(declared) > 7
                                             or not 0 < int(declared) <= MAX_RESPONSE):
                    self.deny(502, "UPSTREAM_LENGTH")
                    return
                # Buffer at most MAX_RESPONSE bytes. A partial protocol body
                # must never be delivered as HTTP 200 or counted as completed.
                stage = "UPSTREAM_BODY"
                payload = bytearray()
                with local_body_deadline(response, deadline) if local else nullcontext():
                    while True:
                        if time.monotonic() >= deadline:
                            raise TimeoutError("RESPONSE_DEADLINE")
                        if local:
                            bound_local_response_read(response, deadline)
                        data = response.read1(min(65536, MAX_RESPONSE + 1 - len(payload)))
                        if time.monotonic() >= deadline:
                            raise TimeoutError("RESPONSE_DEADLINE")
                        if not data:
                            break
                        payload.extend(data)
                        response_size = len(payload)
                        if len(payload) > MAX_RESPONSE:
                            raise ValueError("RESPONSE_LIMIT")
                if declared is not None and len(payload) != int(declared):
                    raise ValueError("RESPONSE_TRUNCATED")
                stage = "RESPONSE_VALIDATION"
                usage = validate_response(content_type, bytes(payload), receipt=receipt,
                                          provider=route.provider if route else None)
                if self.server.gemini_signatures is not None:
                    self.server.gemini_signatures.capture(content_type, bytes(payload), self.server.tools)
                if self.server.checkpoint_gate is not None and receipt.get("finish_reason") == "length":
                    # Protocol completion is not an untruncated model operation.
                    # Deliver the real response but do not spend more inference on this session.
                    self.server.native_output_limited = True
                stage = "CLIENT_DELIVERY"
                self.close_connection = True
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                started = True
                self.wfile.write(payload)
                self.wfile.flush()
                self.server.completed += 1
        except (OSError, ValueError, UnicodeError, RecursionError, http.client.HTTPException) as error:
            category = (stage + "_TIMEOUT" if isinstance(error, TimeoutError)
                        else fixed_category(error, RESPONSE_FAILURES, stage))
            if local and route is not None and isinstance(error, TimeoutError):
                self.server.local_timeout = True
            if not started:
                self.deny(422 if route else 502, category)
            else:
                # A truncated stream is a failed request, never synthetic success.
                self.server.record_denial(category)
        finally:
            if forwarded:
                self.server.request_bytes.append(request_size)
                if components_enabled:
                    self.server.request_components.append(components)
                self.server.output_limits.append(output_limit)
                self.server.inference_seconds.append(round(time.monotonic() - began, 2))
                self.server.response_bytes.append(response_size)
                self.server.token_usage.append(usage)
                self.server.finish_reasons.append(receipt.get("finish_reason"))
            if upstream is not None:
                upstream.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", required=True, type=Path)
    args = parser.parse_args()
    path = args.socket
    parent = path.parent
    mode = parent.lstat()
    if (not stat.S_ISDIR(mode.st_mode) or mode.st_uid != os.getuid()
            or mode.st_mode & 0o077 or path.exists() or path.is_symlink()
            or not path.is_absolute()):
        raise ValueError("UNSAFE_SOCKET_DIRECTORY")
    # Private parent, exclusive socket bind, no replacement/unlink of an
    # existing object. Socket removal is owned by the disposable controller.
    old = os.umask(0o077)
    try:
        with ModelServer(path, Handler) as server:
            server.timeout = 1
            while time.monotonic() < server.deadline and server.calls < MAX_CALLS:
                server.handle_request()
            print(json.dumps({"calls": server.calls, "forwarded": server.forwarded,
                              "completed": server.completed, "denied": server.denied,
                              "operational_authorized": False}))
    finally:
        os.umask(old)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
