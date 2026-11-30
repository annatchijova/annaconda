"""Any OpenAI-compatible model can drive the agents; none of them touches a seal.

The adapter (agent/llm_provider.py) is exercised here against a real HTTP
server on loopback that speaks the Chat Completions wire format and plays a
scripted plan — reading the actual tool results out of the conversation, the
same way tests/test_commander_loop.py's ScriptedModel does inside ADK. So the
whole path runs for real: ADK builds the tool declarations, the adapter turns
them into JSON over HTTP, the "model" answers with tool calls, ADK executes
them, and the results travel back. What stays untested without credentials is
a real model's judgement, not the machinery it drives.

Pinned:
- the investigator loop sealed through a non-Google model produces the same
  entry hash as the deterministic scripted path (the model words, never decides);
- the commander's unattended cycle runs end to end on the adapter and records
  its planner honestly (``openai-compatible``, never ``gemini``);
- an unreachable endpoint falls back to the deterministic planner and says so;
- the request the model receives carries no score/state/hash parameter;
- configuration is refused rather than guessed (unknown provider, clear-text
  http to a remote host), and the API key never appears in /health.
"""

import asyncio
import json
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

pytest.importorskip("google.adk")

from google.genai import types  # noqa: E402

from agent import autonomy, llm_provider  # noqa: E402
from agent.tools import PurpleTeamSession  # noqa: E402
from tools.velociraptor.adapter import MockTransport  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
ATTACK = REPO / "tests" / "fixtures" / "attack"
HOST = {"client_id": "C.1", "hostname": "WIN11-VICTIM", "os": "windows"}
FORBIDDEN = {"score", "verdict", "state", "verdict_state", "confidence", "hash",
             "entry_hash", "window_hash", "seal", "mitre_techniques"}


def _session(case_id="LLM"):
    return PurpleTeamSession(
        MockTransport(ATTACK), case_id=case_id, host=HOST, examiner_id="op",
        out_dir=tempfile.mkdtemp(), source="replay",
        time_base="2026-08-12T14:10:00Z")


# --- a scripted model behind a real Chat Completions endpoint ---------------

def _tool_results(messages):
    """name -> parsed result, reading tool messages back through their ids."""
    names = {}
    for m in messages:
        for call in m.get("tool_calls") or []:
            names[call["id"]] = call["function"]["name"]
    out = {}
    for m in messages:
        if m.get("role") == "tool":
            out[names.get(m["tool_call_id"], "?")] = json.loads(m["content"])
    return out


def _called(messages):
    return [c["function"]["name"] for m in messages
            for c in (m.get("tool_calls") or [])]


class ScriptedServer:
    """Loopback HTTP server that answers /chat/completions from a plan."""

    def __init__(self, plan, final=lambda r: "Done."):
        self.plan, self.final = plan, final
        self.requests, self.headers = [], []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):  # keep pytest output clean
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append(body)
                outer.headers.append(dict(self.headers))
                reply = outer._reply(body)
                data = json.dumps(reply).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base_url(self):
        return f"http://127.0.0.1:{self.httpd.server_address[1]}/v1"

    def _reply(self, body):
        messages = body["messages"]
        called, results = _called(messages), _tool_results(messages)
        for i, step in enumerate(self.plan):
            if step["tool"] in called:
                continue
            args = step["args"](results) if callable(step["args"]) else step["args"]
            return {"choices": [{"finish_reason": "tool_calls", "message": {
                "role": "assistant", "content": None, "tool_calls": [{
                    "id": f"srv_{len(called)}_{i}", "type": "function",
                    "function": {"name": step["tool"],
                                 "arguments": json.dumps(args)}}]}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5,
                          "total_tokens": 15}}
        return {"choices": [{"finish_reason": "stop", "message": {
            "role": "assistant", "content": self.final(results)}}]}

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture()
def openai_env(monkeypatch):
    def configure(base_url, key="test-key-not-real"):
        monkeypatch.setenv("ANNACONDA_LLM_PROVIDER", "openai-compatible")
        monkeypatch.setenv("ANNACONDA_LLM_MODEL", "scripted-local")
        monkeypatch.setenv("ANNACONDA_LLM_BASE_URL", base_url)
        monkeypatch.setenv("ANNACONDA_LLM_API_KEY", key)
        monkeypatch.setenv("ANNACONDA_LLM_TIMEOUT", "30")
        for var in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENAI_USE_VERTEXAI"):
            monkeypatch.delenv(var, raising=False)
    return configure


async def _drive(agent, prompt):
    from google.adk.runners import InMemoryRunner
    runner = InMemoryRunner(agent=agent, app_name="t")
    await runner.session_service.create_session(app_name="t", user_id="u",
                                                session_id="s")
    out = []
    async for ev in runner.run_async(
            user_id="u", session_id="s",
            new_message=types.Content(role="user", parts=[types.Part(text=prompt)])):
        if ev.is_final_response() and ev.content:
            out.extend(p.text for p in ev.content.parts or [] if p.text)
    return "".join(out)


# --- the investigator, end to end -------------------------------------------

INVESTIGATOR_PLAN = [
    {"tool": "list_available_hunts", "args": {}},
    {"tool": "run_hunt", "args": {"hunt_ids": ["pslist", "netstat"],
                                  "reason": "processes and network together"}},
    {"tool": "adjudicate",
     "args": lambda r: {"window_id": r["run_hunt"]["window_id"]}},
    {"tool": "verify_chain", "args": {}},
]


def test_a_non_google_model_drives_the_investigator_and_the_seal_does_not_move(openai_env):
    from agent.purple_team_agent import build_agent

    def final(results):
        return f"Sealed verdict: {results['adjudicate']['verdict_state']}."

    with ScriptedServer(INVESTIGATOR_PLAN, final) as srv:
        openai_env(srv.base_url)
        session = _session()
        narration = asyncio.run(_drive(build_agent(session), "Investigate."))

    # The same evidence sealed with no model at all.
    reference = _session()
    window = reference.run_hunt(["pslist", "netstat"], "reference")
    expected = reference.adjudicate(window["window_id"])

    assert len(session._entries) == 1
    assert session._entries[0]["entry_hash"] == expected["entry_hash"]
    assert expected["verdict_state"] in narration

    # What the model was actually shown.
    first = srv.requests[0]
    assert first["model"] == "scripted-local"
    assert first["messages"][0]["role"] == "system"
    names = sorted(t["function"]["name"] for t in first["tools"])
    assert names == ["adjudicate", "list_available_hunts", "run_hunt", "verify_chain"]
    for tool in first["tools"]:
        params = tool["function"]["parameters"]
        assert params["type"] == "object"
        assert not (set(params.get("properties", {})) & FORBIDDEN), tool
    # The key travels only in the Authorization header.
    assert srv.headers[0].get("Authorization") == "Bearer test-key-not-real"
    assert all("test-key-not-real" not in json.dumps(r) for r in srv.requests)


# --- the commander, unattended ----------------------------------------------

COMMANDER_PLAN = [
    {"tool": "read_mission_brief", "args": {}},
    {"tool": "task_hunter", "args": {"specialist": "windows-hunter",
                                     "reason": "baseline running state"}},
    {"tool": "request_adjudication",
     "args": lambda r: {"window_id": r.get("task_hunter", {}).get("window_id")}},
    {"tool": "escalate_to_human",
     "args": lambda r: {"why": "the engine adjudicated "
                               f"{r['request_adjudication']['verdict_state']}",
                        "what_to_check": "confirm containment on the host"}},
    {"tool": "schedule_next_cycle",
     "args": {"action": "re-check running state", "in_hours": 1,
              "why": "watching a host under an adjudicated verdict"}},
]


def _case(case_id):
    return {"case_id": case_id, "host": HOST, "status": "open",
            "worst_verdict": None, "entries": [], "verdicts": [],
            "audit_trail": [], "runs": 0}


def test_the_commander_cycle_runs_on_an_openai_compatible_model(openai_env):
    with ScriptedServer(COMMANDER_PLAN, lambda r: "Cycle complete.") as srv:
        openai_env(srv.base_url)
        assert autonomy.model_reachable() is True
        result = asyncio.run(autonomy.run_cycle(_session("CMD"), _case("CMD"),
                                                trigger="test"))
    assert result["planner"] == "openai-compatible", result["planner_error"]
    assert result["planner_error"] is None
    actions = [(e["role"], e["action"]) for e in result["fleet_log"]]
    assert ("correlator", "adjudicate") in actions
    assert len(srv.requests) >= len(COMMANDER_PLAN)


def test_an_unreachable_endpoint_falls_back_and_says_so(openai_env):
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # nothing listens here now
    openai_env(f"http://127.0.0.1:{port}/v1")
    result = asyncio.run(autonomy.run_cycle(_session("DOWN"), _case("DOWN"),
                                            trigger="test"))
    assert result["planner"] == "deterministic-fallback"
    assert result["planner_error"]
    assert any(e["action"] == "agent_turn_failed" for e in result["fleet_log"])


# --- configuration is refused, not guessed ----------------------------------

def test_default_provider_is_gemini_and_unchanged(monkeypatch):
    monkeypatch.delenv("ANNACONDA_LLM_PROVIDER", raising=False)
    monkeypatch.setenv("annaconda_GEMINI_MODEL", "gemini-test")
    assert llm_provider.agent_model() == "gemini-test"
    assert llm_provider.describe() == {"provider": "gemini", "model": "gemini-test"}
    assert llm_provider.planner_label() == "gemini"


def test_an_unknown_provider_is_refused_not_defaulted(monkeypatch):
    monkeypatch.setenv("ANNACONDA_LLM_PROVIDER", "gemnii")
    with pytest.raises(llm_provider.ProviderConfigError):
        llm_provider.agent_model()
    assert llm_provider.reachable() is False
    assert llm_provider.describe()["provider"] == "misconfigured"


def test_incomplete_openai_config_is_not_reachable(monkeypatch):
    monkeypatch.setenv("ANNACONDA_LLM_PROVIDER", "openai-compatible")
    monkeypatch.delenv("ANNACONDA_LLM_MODEL", raising=False)
    monkeypatch.setenv("ANNACONDA_LLM_BASE_URL", "https://api.example.invalid/v1")
    assert llm_provider.reachable() is False


@pytest.mark.parametrize("url,ok", [
    ("https://api.example.invalid/v1", True),
    ("http://localhost:11434/v1", True),
    ("http://127.0.0.1:8000/v1", True),
    ("http://api.example.invalid/v1", False),   # key would travel in clear
    ("ftp://127.0.0.1/v1", False),
])
def test_clear_text_http_is_only_allowed_on_loopback(monkeypatch, url, ok):
    monkeypatch.setenv("ANNACONDA_LLM_PROVIDER", "openai-compatible")
    monkeypatch.setenv("ANNACONDA_LLM_MODEL", "m")
    monkeypatch.setenv("ANNACONDA_LLM_BASE_URL", url)
    assert llm_provider.reachable() is ok


def test_health_never_reports_the_api_key(monkeypatch):
    secret = "sk-should-never-appear"
    monkeypatch.setenv("ANNACONDA_LLM_PROVIDER", "openai-compatible")
    monkeypatch.setenv("ANNACONDA_LLM_MODEL", "m")
    monkeypatch.setenv("ANNACONDA_LLM_BASE_URL", "https://api.example.invalid/v1")
    monkeypatch.setenv("ANNACONDA_LLM_API_KEY", secret)
    info = llm_provider.describe()
    assert secret not in json.dumps(info)
    assert info["api_key_configured"] is True
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from service.app import app
    with TestClient(app) as client:
        body = client.get("/health").text
    assert secret not in body
    assert '"provider":"openai-compatible"' in body


# --- translation details ----------------------------------------------------

def test_calls_and_results_keep_matching_ids_when_adk_assigns_none():
    from google.adk.models.llm_request import LlmRequest
    call = types.Part.from_function_call(name="run_hunt", args={"hunt_ids": ["pslist"]})
    call.function_call.id = None
    result = types.Part.from_function_response(name="run_hunt",
                                               response={"window_id": "w0"})
    req = LlmRequest(contents=[
        types.Content(role="user", parts=[types.Part(text="go")]),
        types.Content(role="model", parts=[call]),
        types.Content(role="user", parts=[result]),
    ], config=types.GenerateContentConfig(system_instruction="be exact"))
    msgs = llm_provider.to_messages(req)
    assert [m["role"] for m in msgs] == ["system", "user", "assistant", "tool"]
    assert msgs[2]["tool_calls"][0]["id"] == msgs[3]["tool_call_id"]
    assert json.loads(msgs[3]["content"]) == {"window_id": "w0"}


def test_genai_schema_types_are_lowered_for_json_schema():
    decl = types.FunctionDeclaration(
        name="run_hunt", description="d",
        parameters=types.Schema(type="OBJECT", properties={
            "hunt_ids": types.Schema(type="ARRAY", items=types.Schema(type="STRING")),
            "reason": types.Schema(type="STRING")}, required=["hunt_ids"]))
    params = llm_provider.tool_schema(decl)["function"]["parameters"]
    assert params["type"] == "object"
    assert params["properties"]["hunt_ids"]["type"] == "array"
    assert params["properties"]["hunt_ids"]["items"]["type"] == "string"
    assert params["required"] == ["hunt_ids"]


def test_malformed_tool_arguments_are_an_error_not_a_guess():
    resp = llm_provider.to_llm_response({"choices": [{"finish_reason": "tool_calls",
        "message": {"tool_calls": [{"id": "x", "type": "function", "function": {
            "name": "adjudicate", "arguments": "{not json"}}]}}]})
    assert resp.error_code == "MALFORMED_FUNCTION_CALL"
    assert resp.content is None


@pytest.mark.parametrize("arguments", [7, ["not", "an", "object"]])
def test_non_mapping_tool_arguments_are_an_error_not_a_crash(arguments):
    resp = llm_provider.to_llm_response({"choices": [{"finish_reason": "tool_calls",
        "message": {"tool_calls": [{"id": "x", "type": "function", "function": {
            "name": "adjudicate", "arguments": arguments}}]}}]})
    assert resp.error_code == "MALFORMED_FUNCTION_CALL"
    assert resp.content is None
