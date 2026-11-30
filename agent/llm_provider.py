"""Which language model narrates and plans: Gemini, or any OpenAI-compatible API.

The agents (investigator, fleet specialists, commander, mentor) are ADK agents.
ADK speaks Gemini natively; this module adds one more backend, written here on
the stdlib: an ADK ``BaseLlm`` that talks to any server implementing the
OpenAI-compatible Chat Completions API with tool calling — OpenAI itself,
Ollama, vLLM, llama.cpp's server, LM Studio, OpenRouter, Anthropic's
OpenAI-compatible endpoint, and so on.

Why a hand-written adapter instead of LiteLLM: the adapter is a few hundred
auditable lines over ``urllib``, and adds no dependency. LiteLLM would add a
heavy package with a recorded supply-chain compromise (its 1.82.7 and 1.82.8
releases are missing from PyPI), pinned by ADK to an old range. None of this is
in the sealed path either way; it is still code that sees the conversation.

None of this touches a verdict. Whatever model is configured chooses what to
investigate and words the result; the deterministic core decides and seals
before any model is called, and swapping the model changes the narration, never
the seal. ``tests/test_llm_provider.py`` pins that against a scripted server.

Configuration (environment):

``ANNACONDA_LLM_PROVIDER``
    ``gemini`` (default) or ``openai-compatible``. Any other value is refused:
    a typo must not silently fall back to Gemini.
``ANNACONDA_LLM_MODEL``
    The model name the server expects (e.g. ``llama3.1``, ``gpt-5``,
    ``claude-sonnet-5-5``). Required for ``openai-compatible``.
``ANNACONDA_LLM_BASE_URL``
    Base URL of the API, up to and including the version segment, e.g.
    ``http://localhost:11434/v1`` (Ollama) or ``https://api.openai.com/v1``.
    Required for ``openai-compatible``. Plain ``http://`` is accepted only for
    loopback hosts, so a key is never sent in clear over a network.
``ANNACONDA_LLM_API_KEY``
    Bearer token, if the server needs one (a local Ollama does not). Read from
    the environment at call time; never logged, never returned by
    ``describe()``.
``ANNACONDA_LLM_TIMEOUT``
    Seconds per request (default 120).

The Gemini path is unchanged: ``annaconda_GEMINI_MODEL`` and the Gemini/Vertex
credentials work exactly as before.
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, AsyncGenerator, Optional

GEMINI = "gemini"
OPENAI_COMPATIBLE = "openai-compatible"
PROVIDERS = (GEMINI, OPENAI_COMPATIBLE)

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash"
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


class ProviderConfigError(ValueError):
    """The LLM provider configuration is incomplete or unsafe."""


# --- configuration ---------------------------------------------------------

def provider() -> str:
    value = (os.environ.get("ANNACONDA_LLM_PROVIDER") or GEMINI).strip().lower()
    if value not in PROVIDERS:
        raise ProviderConfigError(
            f"ANNACONDA_LLM_PROVIDER={value!r} is not one of {list(PROVIDERS)}")
    return value


def gemini_model_id() -> str:
    return (os.environ.get("annaconda_GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip()
            or DEFAULT_GEMINI_MODEL)


def _openai_settings() -> tuple[str, str]:
    model = (os.environ.get("ANNACONDA_LLM_MODEL") or "").strip()
    base = (os.environ.get("ANNACONDA_LLM_BASE_URL") or "").strip().rstrip("/")
    if not model or not base:
        raise ProviderConfigError(
            "ANNACONDA_LLM_PROVIDER=openai-compatible requires "
            "ANNACONDA_LLM_MODEL and ANNACONDA_LLM_BASE_URL")
    _check_base_url(base)
    return model, base


def _check_base_url(base: str) -> None:
    parts = urllib.parse.urlsplit(base)
    if parts.scheme == "https":
        return
    if parts.scheme == "http" and parts.hostname in _LOOPBACK:
        return
    raise ProviderConfigError(
        f"ANNACONDA_LLM_BASE_URL must be https://, or http:// on a loopback "
        f"host; got {parts.scheme}://{parts.hostname}")


def model_name() -> str:
    """The configured model's display name (for /health and logs)."""
    if provider() == GEMINI:
        return gemini_model_id()
    return _openai_settings()[0]


def describe() -> dict:
    """What /health reports: provider, model, endpoint host. Never the key."""
    try:
        prov = provider()
        if prov == GEMINI:
            return {"provider": GEMINI, "model": gemini_model_id()}
        model, base = _openai_settings()
        return {"provider": prov, "model": model,
                "endpoint_host": urllib.parse.urlsplit(base).hostname,
                "api_key_configured": bool(os.environ.get("ANNACONDA_LLM_API_KEY"))}
    except ProviderConfigError as exc:
        return {"provider": "misconfigured", "error": str(exc)}


def reachable() -> bool:
    """Whether an agent turn can even be attempted with the configured provider.

    For Gemini: the same credential check as before. For an OpenAI-compatible
    server: the configuration is complete and safe. Reachability of the server
    itself is discovered by trying — a failed turn falls back and is recorded,
    which is the honest place to learn it."""
    try:
        prov = provider()
    except ProviderConfigError:
        return False
    if prov == GEMINI:
        if os.environ.get("GOOGLE_GENAI_USE_VERTEXAI", "").upper() == "TRUE":
            return bool(os.environ.get("GOOGLE_CLOUD_PROJECT"))
        return bool(os.environ.get("GEMINI_API_KEY")
                    or os.environ.get("GOOGLE_API_KEY"))
    try:
        _openai_settings()
    except ProviderConfigError:
        return False
    return True


def agent_model(override: Any = None) -> Any:
    """The ``model=`` value to hand an ADK Agent.

    An explicit ``override`` (a test's scripted model, a caller's choice) wins.
    Otherwise: the Gemini model id string, or an ``OpenAICompatLlm``."""
    if override is not None:
        return override
    if provider() == GEMINI:
        return gemini_model_id()
    model, base = _openai_settings()
    return openai_compat_llm(model, base)


def planner_label(model: Any = None) -> str:
    """The name recorded for an agent-driven cycle (``planner`` in results).

    ``"gemini"`` keeps its existing meaning for every case already recorded,
    and for an explicitly supplied ADK model (whose native backend is Gemini).
    An OpenAI-compatible backend is recorded as such — the record never claims
    a Gemini turn that did not happen."""
    if model is not None:
        return OPENAI_COMPATIBLE if _is_openai_compat(model) else GEMINI
    try:
        return provider()
    except ProviderConfigError:
        return GEMINI


def _is_openai_compat(model: Any) -> bool:
    return _OPENAI_COMPAT_CLASS is not None and isinstance(model,
                                                           _OPENAI_COMPAT_CLASS)


# --- request translation: ADK/genai -> Chat Completions --------------------
# Plain functions over duck-typed genai objects, so the translation is testable
# without a network and is easy to audit line by line.

def _lower_types(schema: Any) -> None:
    """genai schemas spell JSON types in upper case (OBJECT, STRING); the JSON
    Schema that OpenAI-compatible servers validate against is lower case."""
    if isinstance(schema, list):
        for item in schema:
            _lower_types(item)
        return
    if not isinstance(schema, dict):
        return
    if isinstance(schema.get("type"), str):
        schema["type"] = schema["type"].lower()
    for key in ("properties", "$defs", "defs", "patternProperties"):
        child = schema.get(key)
        if isinstance(child, dict):
            for value in child.values():
                _lower_types(value)
    for key in ("items", "additionalProperties", "not"):
        child = schema.get(key)
        if isinstance(child, (dict, list)):
            _lower_types(child)
    for key in ("anyOf", "allOf", "oneOf", "any_of", "all_of", "one_of"):
        child = schema.get(key)
        if isinstance(child, list):
            _lower_types(child)


def tool_schema(declaration) -> dict:
    """One genai FunctionDeclaration as a Chat Completions ``tools`` entry."""
    if getattr(declaration, "parameters_json_schema", None):
        params = copy.deepcopy(declaration.parameters_json_schema)
    elif getattr(declaration, "parameters", None):
        params = declaration.parameters.model_dump(by_alias=True,
                                                   exclude_none=True)
    else:
        params = {"type": "object", "properties": {}}
    _lower_types(params)
    params.setdefault("type", "object")
    params.setdefault("properties", {})
    return {"type": "function", "function": {
        "name": declaration.name,
        "description": declaration.description or "",
        "parameters": params,
    }}


def _system_text(instruction) -> Optional[str]:
    if instruction is None:
        return None
    if isinstance(instruction, str):
        return instruction
    parts = getattr(instruction, "parts", None) or []
    text = "".join(getattr(p, "text", None) or "" for p in parts)
    return text or None


def _json_text(value) -> str:
    """Tool results go to the model as JSON text; sorted keys keep the bytes
    stable for identical results."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def to_messages(llm_request) -> list[dict]:
    """ADK conversation -> Chat Completions messages.

    A model turn's function calls become one assistant message with
    ``tool_calls``; each function response becomes a ``tool`` message carrying
    the same id. ADK does not always assign ids, so a missing id is minted from
    the call's position — the response that follows it gets the same one."""
    config = getattr(llm_request, "config", None)
    messages: list[dict] = []
    system = _system_text(getattr(config, "system_instruction", None))
    if system:
        messages.append({"role": "system", "content": system})

    pending_ids: dict[str, list[str]] = {}   # tool name -> ids awaiting a result
    minted = 0
    for content in getattr(llm_request, "contents", None) or []:
        role = "assistant" if content.role in ("model", "assistant") else "user"
        texts, calls, results = [], [], []
        for part in content.parts or []:
            if getattr(part, "thought", None):
                continue  # private reasoning is not replayed to another model
            fc = getattr(part, "function_call", None)
            fr = getattr(part, "function_response", None)
            if fc is not None:
                call_id = fc.id
                if not call_id:
                    call_id = f"call_{minted}"
                    minted += 1
                pending_ids.setdefault(fc.name, []).append(call_id)
                calls.append({"id": call_id, "type": "function", "function": {
                    "name": fc.name, "arguments": _json_text(fc.args or {})}})
            elif fr is not None:
                call_id = fr.id
                queue = pending_ids.get(fr.name) or []
                if call_id and call_id in queue:
                    queue.remove(call_id)
                elif queue:
                    call_id = queue.pop(0)
                if not call_id:
                    call_id = f"call_{minted}"
                    minted += 1
                results.append({"role": "tool", "tool_call_id": call_id,
                                "content": _json_text(fr.response or {})})
            elif getattr(part, "text", None):
                texts.append(part.text)
        if role == "assistant" and (texts or calls):
            msg = {"role": "assistant", "content": "".join(texts) or None}
            if calls:
                msg["tool_calls"] = calls
            messages.append(msg)
        elif role == "user":
            messages.extend(results)
            if texts:
                messages.append({"role": "user", "content": "".join(texts)})
    return messages


def to_payload(llm_request, model: str) -> dict:
    config = getattr(llm_request, "config", None)
    payload: dict = {"model": model, "messages": to_messages(llm_request)}
    tools = []
    for tool in (getattr(config, "tools", None) or []):
        for declaration in (getattr(tool, "function_declarations", None) or []):
            tools.append(tool_schema(declaration))
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"
    temperature = getattr(config, "temperature", None)
    if temperature is not None:
        payload["temperature"] = temperature
    max_tokens = getattr(config, "max_output_tokens", None)
    if max_tokens:
        payload["max_tokens"] = max_tokens
    return payload


# --- response translation: Chat Completions -> ADK -------------------------

_FINISH = {"stop": "STOP", "length": "MAX_TOKENS", "tool_calls": "STOP",
           "function_call": "STOP", "content_filter": "SAFETY"}


def to_llm_response(body: dict):
    """Chat Completions response -> one complete (non-partial) LlmResponse.

    A tool call whose arguments are not valid JSON is reported as an error
    response (MALFORMED_FUNCTION_CALL) rather than guessed at: the agent sees
    that its call failed, and nothing is executed with arguments it never
    actually produced."""
    from google.adk.models.llm_response import LlmResponse
    from google.genai import types

    choices = body.get("choices") or []
    if not choices:
        return LlmResponse(error_code="EMPTY_RESPONSE",
                           error_message="model returned no choices")
    choice = choices[0]
    message = choice.get("message") or {}
    parts = []
    if message.get("content"):
        parts.append(types.Part(text=message["content"]))
    for call in message.get("tool_calls") or []:
        fn = call.get("function") or {}
        raw = fn.get("arguments") or "{}"
        try:
            args = json.loads(raw) if isinstance(raw, str) else dict(raw)
            if not isinstance(args, dict):
                raise ValueError("arguments are not a JSON object")
        except (TypeError, ValueError) as exc:
            return LlmResponse(
                error_code="MALFORMED_FUNCTION_CALL",
                error_message=f"tool call {fn.get('name')!r} had invalid "
                              f"arguments: {exc}")
        part = types.Part.from_function_call(name=fn.get("name", ""), args=args)
        if call.get("id"):
            part.function_call.id = call["id"]
        parts.append(part)

    usage = body.get("usage") or {}
    usage_md = None
    if usage:
        usage_md = types.GenerateContentResponseUsageMetadata(
            prompt_token_count=usage.get("prompt_tokens"),
            candidates_token_count=usage.get("completion_tokens"),
            total_token_count=usage.get("total_tokens"))
    finish = _FINISH.get(choice.get("finish_reason") or "", "OTHER")
    return LlmResponse(
        content=types.Content(role="model", parts=parts) if parts else None,
        finish_reason=types.FinishReason[finish],
        usage_metadata=usage_md,
        turn_complete=True,
    )


# --- the ADK model ----------------------------------------------------------
# Built on first use, so this module (and /health's describe()) imports without
# google-adk installed.

_OPENAI_COMPAT_CLASS = None


def openai_compat_class():
    """The ADK ``BaseLlm`` subclass for OpenAI-compatible endpoints."""
    global _OPENAI_COMPAT_CLASS
    if _OPENAI_COMPAT_CLASS is not None:
        return _OPENAI_COMPAT_CLASS
    from google.adk.models.base_llm import BaseLlm

    class OpenAICompatLlm(BaseLlm):
        """ADK model over an OpenAI-compatible Chat Completions endpoint.

        Non-streaming: one complete response per turn (``partial=False``), as
        BaseLlm's contract allows. The API key is read from the environment at
        call time and only ever placed in the Authorization header."""

        api_base: str
        timeout_s: float = 120.0

        def _post(self, payload: dict) -> dict:
            _check_base_url(self.api_base)
            data = json.dumps(payload).encode("utf-8")
            headers = {"Content-Type": "application/json",
                       "Accept": "application/json"}
            key = os.environ.get("ANNACONDA_LLM_API_KEY")
            if key:
                headers["Authorization"] = f"Bearer {key}"
            req = urllib.request.Request(
                self.api_base.rstrip("/") + "/chat/completions",
                data=data, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                    return json.loads(resp.read())
            except urllib.error.HTTPError as exc:
                detail = exc.read(2000).decode("utf-8", errors="replace")
                raise RuntimeError(
                    f"LLM endpoint returned HTTP {exc.code}: {detail}") from exc

        async def generate_content_async(
                self, llm_request, stream: bool = False) -> AsyncGenerator:
            self._maybe_append_user_content(llm_request)
            payload = to_payload(llm_request, self.model)
            body = await asyncio.to_thread(self._post, payload)
            yield to_llm_response(body)

    _OPENAI_COMPAT_CLASS = OpenAICompatLlm
    return OpenAICompatLlm


def openai_compat_llm(model: str, api_base: str):
    """An ``OpenAICompatLlm`` instance (``ANNACONDA_LLM_TIMEOUT`` applies)."""
    _check_base_url(api_base.rstrip("/"))
    timeout = float(os.environ.get("ANNACONDA_LLM_TIMEOUT", "120"))
    return openai_compat_class()(model=model, api_base=api_base.rstrip("/"),
                                 timeout_s=timeout)
