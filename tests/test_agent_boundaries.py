"""Local regressions for isolated tool results and interrupted cycles."""
import asyncio
from copy import deepcopy
from pathlib import Path

import pytest

from agent import autonomy, catalog, mission as mem, registry
from agent.tools import PurpleTeamSession
from tools.velociraptor.adapter import MockTransport


@pytest.fixture
def pair(tmp_path):
    host = {"client_id": "C.1", "hostname": "WIN11", "os": "windows"}
    session = PurpleTeamSession(
        MockTransport(Path(__file__).parent / "fixtures" / "attack"),
        case_id="CASE", host=host, examiner_id="op", out_dir=tmp_path,
        source="replay", time_base="2026-08-12T14:10:00Z")
    case = {"case_id": "CASE", "host": host, "entries": [], "status": "open"}
    return session, case


def test_catalog_and_registry_are_snapshots(monkeypatch):
    monkeypatch.setattr(catalog, "_CATALOG", deepcopy(catalog._CATALOG))
    monkeypatch.setattr(registry, "_APPROVED_MANIFESTS", deepcopy(registry._APPROVED_MANIFESTS))
    before = deepcopy((catalog.catalog(), registry.approved_registry()))
    for field in ("tools", "available_to", "data_classes", "delegates_to"):
        catalog.publication("fleet-commander")[field].clear()
    registry.approved_registry()[0]["tools"].clear()
    assert (catalog.catalog(), registry.approved_registry()) == before


def test_tool_result_does_not_change_seal_or_audit(pair):
    session, _ = pair
    hunts = ["pslist", "netstat"]
    window = session.run_hunt(hunts, "first")
    result = session.adjudicate(window["window_id"])
    before = deepcopy((session._entries, session.audit_trail))
    hunts.clear()
    result["mitre_techniques"].append("changed")
    result["verdict_state"] = "changed"
    assert (session._entries, session.audit_trail) == before
    assert session.verify_chain()["chain_ok"]


def test_commander_cannot_edit_memory_through_return_values(pair):
    session, case = pair
    mission = mem.attach(case)
    tools = {f.__name__: f for f in autonomy.commander_tools(session, case, mission)}
    plan = tools["schedule_next_cycle"]("check", 1, "due")
    original = deepcopy(mission)
    plan.clear()
    assert mission == original
    tools["read_mission_brief"]()["last_plan"].clear()
    assert mission == original


@pytest.mark.parametrize("stage", ["collect", "seal", "two_windows"])
def test_interruption_continues_without_repeating_work(pair, monkeypatch, stage):
    session, case = pair

    async def interrupted(session, case, mission, **kwargs):
        tools = {f.__name__: f for f in autonomy.commander_tools(session, case, mission)}
        first = tools["task_hunter"]("windows-hunter", "start")
        if stage == "seal":
            tools["request_adjudication"](first["window_id"])
        if stage == "two_windows":
            tools["task_hunter"]("persistence-agent", "next")
        raise RuntimeError("503 provider-private-detail")

    monkeypatch.setattr(autonomy, "_run_commander_turn", interrupted)
    result = asyncio.run(autonomy.run_cycle(session, case, model=object()))
    count = 2 if stage == "two_windows" else 1
    assert len(session._windows) == count
    assert [v["sequence"] for v in result["verdicts"]] == list(range(count))
    assert result["planner"] == "deterministic-fallback"
    assert result["memory"]["memory_ok"] and result["escalation"]
    assert result["next_action"]["in_hours"] <= autonomy.COMPROMISED_MAX_INTERVAL_H
    assert "provider-private-detail" not in str(result)
    assert session.verify_chain()["chain_ok"]


def test_early_stand_down_cannot_outlive_a_malicious_seal(pair, monkeypatch):
    session, case = pair

    async def turn(session, case, mission, **kwargs):
        tools = {f.__name__: f for f in autonomy.commander_tools(session, case, mission)}
        tools["stand_down"]("early")
        summary = tools["task_hunter"]("windows-hunter", "collect")
        tools["request_adjudication"](summary["window_id"])
        return "done"

    monkeypatch.setattr(autonomy, "_run_commander_turn", turn)
    result = asyncio.run(autonomy.run_cycle(session, case, model=object()))
    assert result["verdicts"][0]["verdict_state"].startswith("MALICE")
    assert not result["standing_down"]
    assert result["next_action"]["in_hours"] <= autonomy.COMPROMISED_MAX_INTERVAL_H
    assert mem.verify_mission(case["mission"])["memory_ok"]


def test_out_of_order_attempt_is_recoverable(pair):
    session, _ = pair
    a, b = [session.run_hunt(["pslist"], "collect")["window_id"] for _ in range(2)]
    assert "error" in session.adjudicate(b)
    assert not session._entries
    assert session.adjudicate(a)["sequence"] == 0
    assert "error" in session.adjudicate(a)
    assert session.adjudicate(b)["sequence"] == 1
    assert session.verify_chain()["chain_ok"]


def test_deterministic_dispatch_checks_actual_contract_before_collection(pair, monkeypatch):
    from agent import fleet
    session, _ = pair
    original = fleet.FLEET["detection-engineer"]["tools"]

    def extra():
        return {}

    monkeypatch.setitem(fleet.FLEET["detection-engineer"], "tools",
                        lambda s: original(s) + [extra])
    with pytest.raises(registry.UnapprovedAgentError):
        fleet.dispatch_investigation(session)
    assert not session._windows and not session.audit_trail


def test_commander_respects_delegation_list(pair, monkeypatch):
    session, case = pair
    monkeypatch.setitem(catalog._CATALOG["fleet-commander"], "delegates_to", [])
    tools = {f.__name__: f for f in autonomy.commander_tools(session, case, mem.attach(case))}
    assert "error" in tools["task_hunter"]("windows-hunter", "check")
    assert not session._windows


def test_prior_long_schedule_cannot_outlive_new_malice(pair, monkeypatch):
    session, case = pair

    async def turn(session, case, mission, **kwargs):
        tools = {f.__name__: f for f in autonomy.commander_tools(session, case, mission)}
        tools["schedule_next_cycle"]("review", 720, "early")
        summary = tools["task_hunter"]("windows-hunter", "collect")
        tools["request_adjudication"](summary["window_id"])
        return "done"

    monkeypatch.setattr(autonomy, "_run_commander_turn", turn)
    result = asyncio.run(autonomy.run_cycle(session, case, model=object()))
    assert result["next_action"]["in_hours"] <= autonomy.COMPROMISED_MAX_INTERVAL_H
    assert result["memory"]["memory_ok"]


def test_registry_refusal_is_not_a_provider_outage(pair, monkeypatch):
    session, case = pair

    async def refused(*args, **kwargs):
        raise registry.UnapprovedAgentError("not approved")

    monkeypatch.setattr(autonomy, "_run_commander_turn", refused)
    with pytest.raises(registry.UnapprovedAgentError):
        asyncio.run(autonomy.run_cycle(session, case, model=object()))
    assert not session._windows and not session._entries
