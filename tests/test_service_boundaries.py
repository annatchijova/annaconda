"""HTTP policy and conversation isolation without a model or cloud credentials."""
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from agent import principal
from service import app as api
from service.case_store import MemoryCaseStore


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv(principal.ROSTER_ENV, "a@test:forensics,b@test:forensics,t@test:training")
    monkeypatch.setenv(principal.REQUIRE_AUTH_ENV, "true")
    monkeypatch.setattr(principal, "verify_identity_token",
                        lambda token: {"A": "a@test", "B": "b@test", "T": "t@test"}.get(token))
    monkeypatch.setattr(api, "_CASE_STORE", MemoryCaseStore())
    monkeypatch.setattr(api, "_STORE", {})
    monkeypatch.setattr(api, "_RATE_HITS", {})
    monkeypatch.setattr(api, "DEMO_ONLY", False)
    monkeypatch.setattr(api.autonomy, "model_reachable", lambda: False)
    host = {"hostname": "WIN11", "client_id": "C.1", "os": "windows"}
    api._CASE_STORE.create_case("C", host, "op")
    with TestClient(api.app, raise_server_exceptions=False) as http:
        yield http


A = {"Authorization": "Bearer A"}
B = {"Authorization": "Bearer B"}
TRAINING = {"Authorization": "Bearer T"}


@pytest.mark.parametrize("path,body", [
    ("/consult", {"message": "test"}), ("/tasks/sweep", {}),
    ("/cases/C/cycle", {}), ("/cases/absent/cycle", {}),
    ("/cases/absent/investigate", {"mode": "scripted"}),
    ("/cases/absent/escalations/0/acknowledge", {"note": "test", "examiner_id": "op"}),
    ("/cases", {"case_id": "new", "examiner_id": "op"}),
    ("/demo/seed", {}), ("/cases/C/push-to-secops", {}),
])
def test_authentication_precedes_work(client, path, body):
    assert client.post(path, json=body).status_code == 403


@pytest.mark.parametrize("path", ["/cases", "/cases/C", "/cases/C/mission",
                                  "/cases/C/exhibit", "/cases/C/stix", "/cases/C/cacao"])
def test_case_data_uses_strict_posture(client, path):
    assert client.get(path).status_code == 403
    assert client.get(path, headers=TRAINING).status_code == 403
    assert client.get(path, headers=A).status_code == 200


@pytest.mark.parametrize("path", ["/cases/C/cycle", "/tasks/sweep"])
def test_catalog_refusal_precedes_case_lookup(client, monkeypatch, path):
    def forbidden(*args):
        pytest.fail("catalog refusal must happen before reading a case")
    monkeypatch.setattr(api._CASE_STORE, "get_case", forbidden)
    monkeypatch.setattr(api._CASE_STORE, "list_cases", forbidden)
    response = client.post(path, headers=TRAINING, json={"department": "forensics"})
    assert response.status_code == 403


def test_one_off_reads_are_scoped(client):
    record = client.post("/investigate", headers=A, json={
        "case_id": "ONE", "examiner_id": "op", "mode": "scripted"}).json()
    path = "/investigations/" + record["investigation_id"]
    for suffix in ("", "/stream"):
        assert client.get(path + suffix, headers=B).status_code == 404
        assert client.get(path + suffix).status_code == 403
        assert client.get(path + suffix, headers=A).status_code == 200


class Runner:
    def __init__(self):
        self.session_service = self
        self.closed = False

    async def create_session(self, **kw):
        self.session = kw["session_id"]

    async def run_async(self, **kw):
        assert kw["session_id"] == self.session
        if kw["new_message"].parts[0].text == "fail":
            raise RuntimeError("private provider error")
        yield SimpleNamespace(error_code=None, is_final_response=lambda: True, content=kw["new_message"])

    async def close(self):
        self.closed = True


def test_mentor_session_owner_and_failed_turn(client, monkeypatch):
    from google.adk import runners
    instances = []

    def factory(**kw):
        instances.append(Runner())
        return instances[-1]

    monkeypatch.setattr(runners, "InMemoryRunner", factory)
    monkeypatch.setattr(api.autonomy, "model_reachable", lambda: True)
    monkeypatch.setattr("agent.consult_agent.build_consult_agent", lambda tools: object())

    def ask(owner, sid=None, text="hello"):
        return client.post("/consult", headers=owner, json={"message": text, "session_id": sid})

    sid = ask(A).json()["session_id"]
    assert ask(B, sid).status_code == 404
    assert ask(A, sid).json()["answer"] == "hello"
    assert ask(A, "unissued").status_code == 404
    failed = ask(A, sid, "fail")
    assert failed.status_code == 503 and "private" not in failed.text
    assert instances[0].closed
    assert ask(A, sid).status_code == 404
    assert ask(A).json()["session_id"] != sid


def test_pool_pins_busy_turns_expires_idle_and_cleans_cancellation():
    import asyncio
    from fastapi import HTTPException
    from service.mentor_sessions import Conversations

    async def check():
        pool = Conversations(capacity=1, idle_seconds=0)
        owner = (True, "first", "forensics")
        async with pool.turn(owner, None, Runner) as (sid, first):
            for key, status in [(sid, 409), (None, 503)]:
                with pytest.raises(HTTPException) as error:
                    async with pool.turn(owner, key, Runner):
                        pytest.fail("active conversation displaced")
                assert error.value.status_code == status
        with pytest.raises(asyncio.CancelledError):
            async with pool.turn(owner, None, Runner) as (_, second):
                assert first.closed
                raise asyncio.CancelledError()
        assert second.closed and not pool._items

    asyncio.run(check())


def test_mentor_can_only_project_an_authorized_owners_record(client, monkeypatch):
    from google.adk import runners
    tools = []
    monkeypatch.setattr(runners, "InMemoryRunner", lambda **kw: Runner())
    monkeypatch.setattr(api.autonomy, "model_reachable", lambda: True)
    monkeypatch.setattr("agent.consult_agent.build_consult_agent", tools.append)
    record = client.post("/investigate", headers=A, json={
        "case_id": "READ", "examiner_id": "op", "mode": "scripted"}).json()
    for headers, found in ((A, True), (B, False), (TRAINING, False)):
        assert client.post("/consult", headers=headers, json={"message": "read"}).status_code == 200
        result = tools[-1].explain_investigation(record["investigation_id"])
        assert result["found"] is found
        assert not ({"stream", "audit_trail", "narration"} & result.keys())


def test_same_email_does_not_merge_distinct_oidc_subjects(client, monkeypatch):
    monkeypatch.setattr(principal, "verify_identity", lambda token: {
        "iss": "https://idp.test", "sub": token, "email": "a@test"})
    record = client.post("/investigate", headers=A, json={
        "case_id": "OWN", "examiner_id": "op", "mode": "scripted"}).json()
    path = "/investigations/" + record["investigation_id"]
    assert client.get(path, headers=A).status_code == 200
    assert client.get(path, headers=B).status_code == 404


def test_failed_cycle_still_consumes_sweep_budget(client, monkeypatch):
    monkeypatch.setattr(api, "SWEEP_MAX_CYCLES", 1)
    api._CASE_STORE.create_case("D", {}, "op")
    calls = []

    async def fail(*args, **kwargs):
        calls.append(True)
        raise RuntimeError("private model error")

    monkeypatch.setattr(api.autonomy, "run_cycle", fail)
    result = client.post("/tasks/sweep", headers=A, json={})
    assert result.status_code == 200
    assert "private model error" not in result.text
    assert len(calls) == 1
    assert result.json()["attempted"] == 1
    assert result.json()["deferred"] == 1


@pytest.mark.parametrize("sealed", [False, True])
def test_interrupted_investigator_keeps_only_completed_work(client, monkeypatch, sealed):
    from google.adk import runners

    class FailedTurn(Runner):
        async def run_async(self, **kw):
            if sealed:
                window = self.session_obj.run_hunt(["pslist", "netstat"], "test")
                self.session_obj.adjudicate(window["window_id"])
            raise RuntimeError("private model error")
            yield  # pragma: no cover

    def factory(agent, **kw):
        runner = FailedTurn()
        runner.session_obj = agent
        return runner

    monkeypatch.setattr(runners, "InMemoryRunner", factory)
    monkeypatch.setattr("agent.purple_team_agent.build_agent", lambda session: session)
    response = client.post("/cases/C/investigate", headers=A,
                           json={"mode": "agent", "scenario": "attack"})
    assert "private model error" not in response.text
    saved = api._CASE_STORE.get_case("C")
    if sealed:
        assert response.status_code == 200
        assert response.json()["narration"] is None and response.json()["agent_error"]
        assert len(saved["entries"]) == 1
        assert saved["entries"][0]["entry_hash"] == response.json()["run_verdicts"][0]["entry_hash"]
    else:
        assert response.status_code == 503
        assert saved["runs"] == 0 and not saved["entries"]


def test_full_pool_retires_the_longest_idle_conversation():
    import asyncio
    from fastapi import HTTPException
    from service.mentor_sessions import Conversations

    async def check():
        pool = Conversations(capacity=2, idle_seconds=3600)
        owner = (False, None, "forensics")
        ids = []
        for _ in range(3):
            async with pool.turn(owner, None, Runner) as (sid, runner):
                ids.append((sid, runner))
        assert ids[0][1].closed and not ids[1][1].closed
        with pytest.raises(HTTPException) as error:
            async with pool.turn(owner, ids[0][0], Runner):
                pytest.fail("retired conversation resumed")
        assert error.value.status_code == 404
        async with pool.turn(owner, ids[1][0], Runner):
            pass

    asyncio.run(check())


@pytest.mark.parametrize("forge", [
    lambda m: m["journal"][0].update(actor="someone-else"),
    lambda m: m.update(standing_down={"rationale": "forged"}),
])
def test_unverifiable_memory_is_reported_without_buying_a_cycle(client, monkeypatch, forge):
    assert client.post("/cases/C/cycle", headers=A, json={}).status_code == 200
    forge(api._CASE_STORE._cases["C"]["mission"])

    async def forbidden(*args, **kwargs):
        pytest.fail("a cycle that cannot commit must not run")

    monkeypatch.setattr(api.autonomy, "run_cycle", forbidden)
    swept = client.post("/tasks/sweep", headers=A, json={}).json()
    assert swept["attempted"] == 0
    assert swept["not_due"][0]["reason"] == "case memory failed verification"
    refused = client.post("/cases/C/cycle", headers=A, json={})
    assert refused.status_code == 409
    assert "failed verification" in refused.json()["detail"]
