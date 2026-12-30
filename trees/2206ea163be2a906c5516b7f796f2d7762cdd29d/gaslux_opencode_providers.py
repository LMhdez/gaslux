"""Host-side routing for OpenCode. Only admitted, zero-cost routes are exposed."""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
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


STATE_TTL = 24 * 60 * 60
MAX_ROUTE_STATE = 16 * 1024
MODEL_COOLDOWN = 15 * 60


class Router:
    def __init__(self, candidates, *, state_path=None):
        self.candidates = candidates
        self.cooldown = {}
        self.failed_routes = set()
        self.model_cooldown = {}
        self.health = {}
        configured = state_path if state_path is not None else os.getenv("GASLUX_ROUTE_STATE")
        self.state_path = Path(configured) if configured else None
        self.identities = {(r.provider, r.model) for r in candidates if r.provider != "ollama"}
        self._restore()

    def _restore(self):
        path = self.state_path
        if not path or not path.is_absolute() or path.is_symlink() or not path.is_file():
            return
        try:
            if path.stat().st_size > MAX_ROUTE_STATE:
                return
            data = json.loads(path.read_text(encoding="utf-8"))
            if type(data) is not dict or set(data) != {"schema", "saved_at", "providers", "models"}:
                return
            now = int(time.time())
            saved = data["saved_at"]
            if data["schema"] != 1 or type(saved) is not int or not now - STATE_TTL <= saved <= now:
                return
            if type(data["providers"]) is not dict or type(data["models"]) is not list:
                return
            if len(data["models"]) > 32:
                return
            for provider in {key[0] for key in self.identities}:
                until = data["providers"].get(provider)
                if type(until) is int and now < until <= saved + STATE_TTL:
                    self.cooldown[provider] = time.monotonic() + until - now
            for row in data["models"]:
                if type(row) is not dict or set(row) != {
                    "provider", "model", "seen", "success", "failure", "elapsed_ms", "until"
                }:
                    continue
                if type(row["provider"]) is not str or type(row["model"]) is not str:
                    continue
                key = (row["provider"], row["model"])
                if key not in self.identities:
                    continue
                seen, good, bad, elapsed, until = (row[k] for k in (
                    "seen", "success", "failure", "elapsed_ms", "until"))
                if not all(type(v) is int for v in (seen, good, bad, elapsed, until)):
                    continue
                if not (now - STATE_TTL <= seen <= saved and 0 <= good <= 16
                        and 0 <= bad <= 16 and 0 <= elapsed <= 500_000
                        and 0 <= until <= saved + MODEL_COOLDOWN):
                    continue
                self.health[key] = (seen, good, bad, elapsed)
                if until > now:
                    self.model_cooldown[key] = time.monotonic() + until - now
        except (OSError, ValueError, TypeError, RecursionError):
            return

    def _save(self):
        path = self.state_path
        if not path or not path.is_absolute() or path.is_symlink() or not self.identities:
            return
        now, mono = int(time.time()), time.monotonic()
        model_rows = []
        for provider, model in sorted(self.identities):
            key = (provider, model)
            seen, good, bad, elapsed = self.health.get(key, (now, 0, 0, 0))
            until = int(now + max(0, self.model_cooldown.get(key, mono) - mono))
            if now - STATE_TTL <= seen <= now:
                model_rows.append({"provider": provider, "model": model, "seen": seen,
                                   "success": good, "failure": bad, "elapsed_ms": elapsed,
                                   "until": until})
        data = {"schema": 1, "saved_at": now,
                "providers": {p: int(now + max(0, until - mono))
                              for p, until in self.cooldown.items()
                              if p in {key[0] for key in self.identities}},
                "models": model_rows}
        raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        if len(raw) > MAX_ROUTE_STATE:
            return
        temporary = None
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if path.parent.is_symlink():
                return
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
                temporary = Path(handle.name)
                handle.write(raw)
            os.replace(temporary, path)
        except OSError:
            pass
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def available(self):
        now = int(time.time())
        def rank(route):
            row = self.health.get((route.provider, route.model))
            if not row or row[0] < now - STATE_TTL or row[1] == 0:
                return (1, 0, 0)
            _, good, bad, elapsed = row
            return (0, -(good + 1) / (good + bad + 2), elapsed)

        # Periodically explore the original admitted ordering rather than
        # permanently starving free routes that have not yet succeeded.
        run = os.getenv("GITHUB_RUN_NUMBER", "")
        explore = run.isdecimal() and int(run) % 4 == 0
        ordered = self.candidates if explore else sorted(self.candidates, key=rank)
        for route in ordered:
            key = (route.provider, route.model)
            if (key not in self.failed_routes
                    and self.cooldown.get(route.provider, 0) <= time.monotonic()
                    and self.model_cooldown.get(key, 0) <= time.monotonic()):
                yield route

    def observe(self, route, report):
        """Learn from controller verdicts only; no provider text or credentials."""
        key = (route.provider, route.model)
        if key not in self.identities or type(report.get("accepted")) is not bool:
            return
        if (report.get("proxy_diagnostics") or {}).get("denial_categories"):
            return
        elapsed = report.get("elapsed_seconds")
        if type(elapsed) not in (int, float) or not 0 <= elapsed <= 500:
            return
        now = int(time.time())
        seen, good, bad, average = self.health.get(key, (now, 0, 0, 0))
        if now - seen > STATE_TTL:
            good = bad = average = 0
        if good + bad >= 16:
            good, bad = good // 2, bad // 2
        if report["accepted"]:
            measured = int(elapsed * 1000)
            average = (average * 3 + measured) // 4 if good else measured
            good += 1
        else:
            bad += 1
        self.health[key] = (now, good, bad, average)
        self._save()

    def reject_route(self, route):
        # A model-specific protocol or endpoint failure must not block other
        # eligible free models, nor be retried on every gap in the same cycle.
        key = (route.provider, route.model)
        self.failed_routes.add(key)
        if key in self.identities:
            self.model_cooldown[key] = time.monotonic() + MODEL_COOLDOWN
            self._save()

    def pause(self, route, seconds):
        self.cooldown[route.provider] = max(self.cooldown.get(route.provider, 0),
                                             time.monotonic() + max(1, min(seconds, STATE_TTL)))
        self._save()
