"""The standalone MCP investigator: any model drives, the core still decides.

What is pinned here:

- the tool surface gives the model no way to pass a score, a state or a hash;
- the gates (sealed registry, catalog) refuse before anything is served;
- the case is fixed by the operator, and a case on disk that does not verify,
  or belongs to another host, is refused rather than continued;
- a verdict sealed through MCP is byte-identical to the same evidence sealed
  through the HTTP service — one shared policy, not two that can drift;
- the chain continues across process restarts, and the same investigation
  reproduces bit-for-bit in fresh processes with different PYTHONHASHSEED.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agent import catalog, investigation
from agent.registry import REGISTRY_VERSION, require_approved
from service.case_store import CaseIntegrityError, FileCaseStore
from service.mcp_investigator import (
    AGENT_NAME, TOOL_NAMES, MCPInvestigator, StartupRefused,
)
from tools.velociraptor.adapter import MockTransport

REPO = Path(__file__).resolve().parent.parent
ATTACK = REPO / "tests" / "fixtures" / "attack"
HOST = {"client_id": "C.demo01", "hostname": "WIN11-VICTIM", "os": "windows"}
ATTACK_TIME_BASE = "2026-08-12T14:10:00Z"

FORBIDDEN_PARAMS = {"score", "verdict", "state", "verdict_state", "confidence",
                    "hash", "entry_hash", "window_hash", "seal", "mitre",
                    "mitre_techniques", "case_id", "examiner_id", "department"}


def _investigator(tmp_path, *, case_id="MCP-1", department="forensics",
                  host=None, store=None):
    store = store or FileCaseStore(tmp_path / "cases")
    return MCPInvestigator(
        store=store, case_id=case_id, examiner_id="anna",
        department=department, transport=MockTransport(ATTACK),
        host=dict(host or HOST), work_dir=tmp_path / "work",
        source="replay", time_base=ATTACK_TIME_BASE, scenario="attack")


def _seal_attack(inv):
    hunt = inv.run_hunt(["pslist", "netstat"], "baseline running state")
    assert "error" not in hunt, hunt
    verdict = inv.adjudicate(hunt["window_id"])
    assert "error" not in verdict, verdict
    return verdict


# -- the contract the model sees ----------------------------------------------

def test_tool_surface_is_exactly_the_approved_manifest():
    require_approved(AGENT_NAME, REGISTRY_VERSION, list(TOOL_NAMES))
    pub = catalog.publication(AGENT_NAME)
    assert sorted(pub["tools"]) == sorted(TOOL_NAMES)
    assert catalog.catalog_matches_registry() == []


def test_no_tool_lets_the_model_supply_a_sealed_value_or_redirect_the_case():
    import inspect
    for name in TOOL_NAMES:
        params = set(inspect.signature(getattr(MCPInvestigator, name)).parameters)
        params.discard("self")
        assert not (params & FORBIDDEN_PARAMS), (name, params)


def test_registered_mcp_schemas_carry_no_forbidden_parameter(tmp_path):
    pytest.importorskip("mcp")
    import asyncio
    from service.mcp_investigator import build_server
    server = build_server(_investigator(tmp_path))
    tools = asyncio.run(server.list_tools())
    assert sorted(t.name for t in tools) == sorted(TOOL_NAMES)
    for tool in tools:
        schema = getattr(tool, "input_schema", None) or getattr(tool, "inputSchema")
        props = set((schema or {}).get("properties") or {})
        assert not (props & FORBIDDEN_PARAMS), (tool.name, props)
        assert tool.description, f"{tool.name} has no description for the model"


# -- gates and refusals -------------------------------------------------------

def test_catalog_refuses_a_department_the_investigator_is_not_published_to(tmp_path):
    with pytest.raises(StartupRefused):
        _investigator(tmp_path, department="soc")
    # Refused before anything was written.
    assert not (tmp_path / "cases" / "MCP-1.json").exists()


def test_a_case_from_another_host_is_not_continued(tmp_path):
    store = FileCaseStore(tmp_path / "cases")
    _seal_attack(_investigator(tmp_path, store=store))
    other = dict(HOST, hostname="SOMEONE-ELSE")
    with pytest.raises(StartupRefused, match="refusing to mix hosts"):
        _investigator(tmp_path, store=store, host=other)


def test_a_tampered_case_on_disk_is_refused_at_load(tmp_path):
    _seal_attack(_investigator(tmp_path))
    path = tmp_path / "cases" / "MCP-1.json"
    doc = json.loads(path.read_text())
    doc["entries"][0]["verdict"]["state"] = "BENIGN"
    path.write_text(json.dumps(doc))
    with pytest.raises(CaseIntegrityError, match="does not verify"):
        FileCaseStore(tmp_path / "cases")


def test_a_tampered_mission_memory_is_refused_at_load(tmp_path):
    from agent import mission as mem
    store = FileCaseStore(tmp_path / "cases")
    _seal_attack(_investigator(tmp_path, store=store))
    # An MCP run leaves the mission journal empty (its head IS the all-zero
    # genesis), so seed one real sealed memory entry before tampering with it.
    mission = store.get_case("MCP-1")["mission"]
    mem.add_hypothesis(mission, actor="test", text="beacon predates process")
    store.save_mission("MCP-1", mission)
    assert FileCaseStore(tmp_path / "cases").get_case("MCP-1")  # verifies

    path = tmp_path / "cases" / "MCP-1.json"
    doc = json.loads(path.read_text())
    doc["mission"]["journal"][0]["detail"] = {"text": "rewritten later"}
    path.write_text(json.dumps(doc))
    with pytest.raises(CaseIntegrityError, match="mission memory"):
        FileCaseStore(tmp_path / "cases")


def test_a_document_renamed_onto_another_case_is_refused(tmp_path):
    _seal_attack(_investigator(tmp_path))
    cases = tmp_path / "cases"
    (cases / "MCP-1.json").rename(cases / "OTHER.json")
    with pytest.raises(CaseIntegrityError, match="does not belong"):
        FileCaseStore(cases)


def test_case_ids_cannot_escape_the_store_root(tmp_path):
    store = FileCaseStore(tmp_path / "cases")
    for bad in ("../x", "a/b", "", "x" * 129):
        with pytest.raises(ValueError):
            store.create_case(bad, HOST, "anna")


def test_an_unknown_window_is_an_error_not_a_verdict(tmp_path):
    out = _investigator(tmp_path).adjudicate("no-such-window")
    assert "error" in out and "verdict_state" not in out


def test_raw_queries_are_not_accepted(tmp_path):
    out = _investigator(tmp_path).run_hunt(["SELECT * FROM pslist()"], "x")
    assert "error" in out


# -- persistence and continuity -----------------------------------------------

def test_the_chain_continues_across_restarts_and_verifies_on_disk(tmp_path):
    first = _seal_attack(_investigator(tmp_path))
    assert first["sequence"] == 0 and first["persisted"] is True

    # A fresh store and a fresh investigator: a new process, same case.
    second_inv = _investigator(tmp_path)
    second = _seal_attack(second_inv)
    assert second["sequence"] == 1

    report = second_inv.verify_chain()
    assert report["chain_ok"] is True, report
    assert report["sealed_verdicts"] == 2
    assert report["worst_verdict"] == first["verdict_state"]

    stored = FileCaseStore(tmp_path / "cases").get_case("MCP-1")
    assert stored["entries"][1]["prev_entry_hash"] == first["entry_hash"]
    actions = [a["action"] for a in stored["audit_trail"]]
    assert actions.count("mcp_session_opened") == 2
    opened = next(a for a in stored["audit_trail"]
                  if a["action"] == "mcp_session_opened")
    assert opened["detail"]["identity"] == "asserted"


def test_a_second_investigator_process_on_the_same_case_is_refused(tmp_path):
    pytest.importorskip("fcntl")
    from service.mcp_investigator import _CaseLock
    path = tmp_path / ".MCP-1.lock"
    first = _CaseLock(path)
    first.acquire()
    try:
        with pytest.raises(StartupRefused, match="locked"):
            _CaseLock(path).acquire()
    finally:
        first.release()
    again = _CaseLock(path)
    again.acquire()
    again.release()


# -- one policy, not two -------------------------------------------------------

def test_mcp_and_http_service_seal_byte_identical_verdicts(tmp_path, monkeypatch):
    """The reason the policy is shared: the same evidence, host, examiner and
    time base sealed through the HTTP service and through MCP must produce the
    same entry hash. A divergence here is a drift between two sealing paths."""
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from service import app as app_mod

    monkeypatch.setattr(app_mod, "_CASE_STORE", FileCaseStore(tmp_path / "svc"))
    app_mod._RATE_HITS.clear()
    with TestClient(app_mod.app) as client:
        r = client.post("/cases", json={
            "case_id": "EQ-1", "hostname": HOST["hostname"],
            "client_id": HOST["client_id"], "examiner_id": "anna",
            "scenario": "attack"})
        assert r.status_code == 200, r.text
        r = client.post("/cases/EQ-1/investigate", json={
            "mode": "scripted", "department": "forensics", "scenario": "attack",
            "hunt_groups": [["pslist", "netstat"]]})
        assert r.status_code == 200, r.text
        http_verdict = r.json()["run_verdicts"][0]

    mcp_verdict = _seal_attack(_investigator(tmp_path, case_id="EQ-1"))
    assert mcp_verdict["entry_hash"] == http_verdict["entry_hash"]
    assert mcp_verdict["verdict_state"] == http_verdict["verdict_state"]


def test_default_hunt_groups_match_what_the_service_ran_before():
    # Pinned: the service's defaults were moved into the shared module.
    assert investigation.default_hunt_groups("attack") == [["pslist", "netstat"]]
    assert investigation.default_hunt_groups("insufficient") == [["pslist"]]
    assert investigation.default_hunt_groups("benign") == [
        ["pslist", "netstat"], ["process_creation_evtx"]]


# -- end to end over real stdio, reproducible across processes -----------------

_CLIENT = r'''
import asyncio, json, sys
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

def body(res):
    sc = getattr(res, "structured_content", None) or getattr(res, "structuredContent", None)
    return sc if sc else json.loads(res.content[0].text)

async def main(case_dir, seed):
    env = dict(__import__("os").environ, PYTHONHASHSEED=seed)
    params = StdioServerParameters(command=sys.executable, cwd=sys.argv[3], env=env, args=[
        "-m", "service.mcp_investigator", "--case-dir", case_dir,
        "--case-id", "STDIO-1", "--examiner-id", "anna",
        "--evidence-dir", "tests/fixtures/attack", "--hostname", "WIN11-VICTIM",
        "--client-id", "C.demo01", "--time-base", "2026-08-12T14:10:00Z"])
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            h = body(await s.call_tool("run_hunt", {"hunt_ids": ["pslist", "netstat"], "reason": "r"}))
            v = body(await s.call_tool("adjudicate", {"window_id": h["window_id"]}))
            c = body(await s.call_tool("verify_chain", {}))
            print(json.dumps({"entry_hash": v["entry_hash"], "state": v["verdict_state"],
                              "chain_ok": c["chain_ok"]}))

asyncio.run(main(sys.argv[1], sys.argv[2]))
'''


def _stdio_run(tmp_path, name, seed):
    script = tmp_path / "client.py"
    script.write_text(_CLIENT)
    out = subprocess.run(
        [sys.executable, str(script), str(tmp_path / name), seed, str(REPO)],
        capture_output=True, text=True, timeout=180, cwd=str(REPO),
        env=dict(os.environ, PYTHONHASHSEED=seed))
    assert out.returncode == 0, out.stderr[-2000:]
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_stdio_end_to_end_reproduces_bit_for_bit_across_hash_seeds(tmp_path):
    pytest.importorskip("mcp")
    a = _stdio_run(tmp_path, "run-a", "1")
    b = _stdio_run(tmp_path, "run-b", "4242")
    assert a["chain_ok"] is True and b["chain_ok"] is True
    assert a["state"].startswith("MALICE")
    assert a["entry_hash"] == b["entry_hash"]
