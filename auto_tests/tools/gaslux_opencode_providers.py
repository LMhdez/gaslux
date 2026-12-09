"""Host-side routing for OpenCode. Only admitted, zero-cost routes are exposed."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

CLIENT_MODEL = "gaslux-coder"
LOCAL_MODEL = "qwen3.5:9b"
CONTEXT = 16384
LOCAL_CALL_TIMEOUT = 650
USER_AGENT = "gaslux-opencode/1.0"
MAX_CATALOG = 4 * 1024 * 1024
ZEN_CATALOG = "https://opencode.ai/zen/v1/models"
ROUTER_CATALOG = "https://openrouter.ai/api/v1/models"
ZEN_MODELS = ("deepseek-v4.1-flash-free", "mimo-v2.6-flash-free", "big-pickle")
ROUTER_MODELS = (
    "nvidia/nemotron-3-ultra-550b-a55b:free",
    "recursive/flint-v1.1:free",
    "google/gemma-4-31b-it:free",
)


def compact_local_history(messages):
    """Preserve instructions, tool calls and unique results; omit repeated payloads.

    This is applied only after the proxy validated the original conversation.
    No user/system messages, tool arguments, or unique source bytes are dropped.
    Keep the first copy to preserve a stable prompt prefix across calls.
    """
    seen = {}
    result = []
    for index, message in enumerate(messages):
        message = dict(message)
        if message.get("role") == "assistant":
            message.pop("reasoning_content", None)
        elif message.get("role") == "tool":
            content = message.get("content")
            key = json.dumps(content, ensure_ascii=False, sort_keys=True)
            if len(key) >= 128:
                if key in seen:
                    message["content"] = f"Exact duplicate of earlier tool result at message {seen[key] + 1}; bytes unchanged."
                else:
                    seen[key] = index
        result.append(message)
    return result


@dataclass(frozen=True)
class Route:
    provider: str
    model: str
    host: str
    path: str
    key: str = field(repr=False)
    context: int = CONTEXT
    timeout: int = 45

    def request(self, row):
        row = dict(row, model=self.model)
        row.pop("reasoning_effort", None)
        # Send only controls supported by the selected provider. The proxy
        # already imposed the output cap and restricted the tool set.
        if self.provider == "ollama":
            row["reasoning_effort"] = "none"
            row["messages"] = compact_local_history(row["messages"])
        elif self.provider == "openrouter":
            if "max_completion_tokens" in row:
                limit = row.pop("max_completion_tokens")
                row["max_tokens"] = min(limit, row.get("max_tokens", limit))
            # Optional OpenAI sampling and transport extensions are not
            # universally supported by the selected free endpoints. Do not
            # ask require_parameters to match them. Tool/byte/operation scope
            # remains enforced by the trusted proxy and workspace broker.
            for optional in ("parallel_tool_calls", "stream_options", "temperature",
                             "top_p", "frequency_penalty", "presence_penalty", "seed", "stop"):
                row.pop(optional, None)
            if row.get("tool_choice") == "auto":
                row.pop("tool_choice")
            row["provider"] = {
                "max_price": {"prompt": 0, "completion": 0},
                "require_parameters": True,
            }
        elif self.provider == "gemini":
            row.pop("parallel_tool_calls", None)
            row.pop("stream_options", None)
            if "max_completion_tokens" in row:
                limit = row.pop("max_completion_tokens")
                row["max_tokens"] = min(limit, row.get("max_tokens", limit))
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Connection": "close",
            "User-Agent": USER_AGENT,
        }
        if self.key:
            headers["Authorization"] = f"Bearer {self.key}"
        return json.dumps(
            row, ensure_ascii=True, allow_nan=False, separators=(",", ":")
        ).encode(), headers

    def open(self, body, headers, timeout):
        request = Request(
            f"https://{self.host}{self.path}", data=body, headers=headers, method="POST"
        )
        try:
            return build_opener(NoRedirect()).open(request, timeout=timeout)
        except HTTPError as error:
            return error


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def catalog(url):
    try:
        request = Request(url, headers={"Accept": "application/json", "User-Agent": USER_AGENT})
        with build_opener(NoRedirect()).open(request, timeout=8) as response:
            raw = response.read(MAX_CATALOG + 1)
        if len(raw) > MAX_CATALOG:
            return {}
        data = json.loads(raw)["data"]
        return {row["id"]: row for row in data if type(row) is dict and type(row.get("id")) is str}
    except (OSError, URLError, ValueError, TypeError, KeyError):
        return {}


def zen_context(row):
    try:
        text = row["cost"]["text"]
        api = row["api"]["chat-completions"]
        if (
            row["capabilities"]["tools"]["supported"] is True
            and api["base_url"] == "https://opencode.ai/inference/openai/v1"
            and all(
                type(text[key]["price"]) in (int, float) and text[key]["price"] == 0
                for key in ("input", "output")
            )
        ):
            return int(row["limit"]["context"])
    except (ValueError, TypeError, KeyError):
        pass
    return 0


def router_context(row):
    try:
        pricing = row["pricing"]
        if (
            "tools" in row["supported_parameters"]
            and {"prompt", "completion"} <= pricing.keys()
            and all(value in ("0", "0.0", 0) for value in pricing.values())
        ):
            return int(row["context_length"])
    except (ValueError, TypeError, KeyError):
        pass
    return 0


def routes(mode, *, environ=None, read_catalog=catalog):
    env = os.environ if environ is None else environ
    if mode == "local":
        return [Route("ollama", LOCAL_MODEL, "127.0.0.1", "/v1/chat/completions", "", timeout=LOCAL_CALL_TIMEOUT)]
    zen = read_catalog(ZEN_CATALOG)
    primary = [
        Route(
            "zen", model, "opencode.ai", "/inference/openai/v1/chat/completions", "public", context
        )
        for model in ZEN_MODELS
        if (context := zen_context(zen.get(model, {}))) >= CONTEXT
    ]
    groq = env.get("GASLUX_GROQ_FREE_API_KEY")
    gemini = env.get("GASLUX_GEMINI_FREE_API_KEY")
    router_key = env.get("GASLUX_OPENROUTER_FREE_API_KEY")
    alternate = []
    if groq:
        alternate.append(
            Route(
                "groq",
                "openai/gpt-oss-120b",
                "api.groq.com",
                "/openai/v1/chat/completions",
                groq,
                131072,
                35,
            )
        )
    if gemini:
        alternate.append(
            Route(
                "gemini",
                "gemini-3.5-flash-lite",
                "generativelanguage.googleapis.com",
                "/v1beta/openai/chat/completions",
                gemini,
                1048576,
            )
        )
    if router_key:
        router = read_catalog(ROUTER_CATALOG)
        alternate.extend(
            Route(
                "openrouter",
                model,
                "openrouter.ai",
                "/api/v1/chat/completions",
                router_key,
                context,
            )
            for model in ROUTER_MODELS
            if (context := router_context(router.get(model, {}))) >= CONTEXT
        )
    # Prefer the highest-ranked eligible Zen model, then other providers
    # before spending more attempts on the same provider's daily budget.
    return primary[:1] + alternate + primary[1:]


def retry_after(value, *, now=None):
    try:
        wait = int(value)
    except (TypeError, ValueError):
        try:
            wait = (parsedate_to_datetime(value) - (now or datetime.now(UTC))).total_seconds()
        except (TypeError, ValueError, OverflowError):
            return 60
    return max(1, min(wait, 24 * 60 * 60))


class Router:
    def __init__(self, candidates):
        self.candidates = candidates
        self.cooldown = {}
        self.failed_routes = set()

    def available(self):
        for route in self.candidates:
            if ((route.provider, route.model) not in self.failed_routes
                    and self.cooldown.get(route.provider, 0) <= time.monotonic()):
                yield route

    def reject_route(self, route):
        # A model-specific protocol or endpoint failure must not block other
        # eligible free models, nor be retried on every gap in the same cycle.
        self.failed_routes.add((route.provider, route.model))

    def pause(self, route, seconds):
        self.cooldown[route.provider] = time.monotonic() + seconds
