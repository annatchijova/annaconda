"""FastAPI app for the VIGIA live purple-team backend.

Endpoints:
  GET  /health                     liveness + build/model info (Cloud Run probe)
  GET  /hunts                      the curated VQL hunts available
  POST /investigate                run an investigation, return sealed stream
  GET  /investigations/{id}        fetch a stored investigation
  GET  /investigations/{id}/stream the sealed verdict entries (dashboard reads this)
  GET  /registry                   the sealed agent registry (approved manifests)
  GET  /catalog                    the enterprise catalog: who may task what
  POST /tasks/sweep                wake the fleet (Cloud Scheduler -> Pub/Sub)
  POST /cases/{id}/cycle           run one autonomous cycle on demand
  GET  /cases/{id}/mission         the case's working memory, chain-verified

Investigation modes (POST /investigate body: {"mode": ...}):
  scripted : run the given hunt groups through the sealed loop, no LLM
             (deterministic, free — the replay/dashboard path)
  agent    : the ADK+Gemini agent drives the hunt and narrates

State is in-memory per instance: fine for a single-instance demo. Firestore is
the production upgrade for shared, durable state (noted in PLAN.md); it does
not touch the seal, only where the seal is stored.
"""

from __future__ import annotations

import logging
import os
import re
import threading
import time
import uuid
from pathlib import Path
from tempfile import mkdtemp
from typing import Any, Optional

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from agent import autonomy, catalog, llm_provider, oidc, principal as principal_mod
from agent import mission as mem
from agent.purple_team_agent import model_id
from agent.registry import UnapprovedAgentError
from agent.tools import PurpleTeamSession
from agent.turns import final_text
from core.verdict_stream import GENESIS_HASH, verify_stream
from ml.nominator import SurprisalNominator, events_from_artifacts
from service.case_store import build_case_store
from service.chain_store import ConcurrentModificationError
from service.mentor_sessions import Conversations
from tools.velociraptor.adapter import MockTransport, window_to_case
from tools.velociraptor.vql_templates import TEMPLATES

log = logging.getLogger("annaconda.service")

REPO_ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"
DEMO_EVIDENCE = Path(
    os.environ.get("VIGIA_DEMO_EVIDENCE",
                   str(REPO_ROOT / "tests" / "fixtures" / "velociraptor")))
# Attack-scenario telemetry: a compromised endpoint (process hollowing + a
# timestomped C2 beacon). The deterministic core catches it structurally — a
# machine cannot phone home before its process exists — not by an inflated
# score. Benign is the default; the attack scenario is opt-in.
ATTACK_EVIDENCE = Path(
    os.environ.get("VIGIA_ATTACK_EVIDENCE",
                   str(REPO_ROOT / "tests" / "fixtures" / "attack")))

app = FastAPI(
    title="VIGIA — Live Purple Team",
    description="Deterministic DFIR engine with sealed verdicts, driven by an "
                "ADK+Gemini agent that guides but never decides.",
    version="0.1.0",
)


@app.exception_handler(ConcurrentModificationError)
async def case_write_conflict(request: Request, exc: ConcurrentModificationError):
    """Surface write races even on routes without a local conflict handler."""
    return JSONResponse(status_code=409, content={"detail": str(exc)})


@app.exception_handler(UnapprovedAgentError)
async def unapproved_agent(request: Request, exc: UnapprovedAgentError):
    return JSONResponse(status_code=503, content={"detail": "agent contract not approved"})


# Shared assets (the one design system + any static files). Mounted so every
# page links /assets/app.css instead of inlining its own <style> and drifting.
app.mount("/assets", StaticFiles(directory=str(STATIC_DIR)), name="assets")

# One-off investigations share neither an identifier namespace nor an ADK
# history across authenticated operators. Demo ids are opaque bearer handles.
_STORE: dict[tuple, dict] = {}


def _owner(principal):
    return (principal["authenticated"], principal.get("identity"), principal["department"],
            principal.get("issuer"), principal.get("subject"))


def _commander(request: Request, claimed=None):
    resolved = _authorize(request, autonomy.COMMANDER_NAME, claimed=claimed,
                          data_classes=["case_memory"])
    # Keep additional scope identifiers out of mission logs and cycle responses.
    return {k: v for k, v in resolved.items() if k not in {"issuer", "subject"}}


def _case_access(request: Request):
    # Keep the public demo browsable. In strict mode the shared case queue
    # follows the catalog's case-memory permission.
    if principal_mod.require_authenticated():
        _commander(request)


def _investigator(request: Request):
    return _authorize(request, INVESTIGATOR_AGENT, claimed=None,
                      data_classes=INVESTIGATOR_DATA_CLASSES)


# Lightweight rate limiter for the paid-model endpoints, so a public demo URL
# cannot burn the quota. Per-instance sliding window — coarse but enough to stop
# a hammer; tune with the env vars. (Wall clock is fine here: not a sealed path.)
_RATE_MAX = int(os.environ.get("VIGIA_RATE_MAX", "8"))
_RATE_WINDOW_S = int(os.environ.get("VIGIA_RATE_WINDOW_S", "60"))
_RATE_HITS: dict[str, list] = {}
_RATE_LOCK = threading.Lock()

# Public showcase deployments can expose the UI and deterministic replay
# without enabling any model-backed or autonomous work. Keep this switch at
# the boundary so a forgotten Scheduler cannot create paid agent turns.
DEMO_ONLY = os.environ.get("VIGIA_DEMO_ONLY", "false").strip().lower() in {
    "1", "true", "yes", "on"
}


def _require_agent_enabled() -> None:
    if DEMO_ONLY:
        raise HTTPException(
            status_code=503,
            detail=("agent and autonomous execution are disabled in demo-only "
                    "mode; scripted replay and the visual app remain available"),
        )


def _rate_ok(key: str) -> bool:
    with _RATE_LOCK:
        now = time.monotonic()
        q = _RATE_HITS.setdefault(key, [])
        while q and q[0] < now - _RATE_WINDOW_S:
            q.pop(0)
        if len(q) >= _RATE_MAX:
            return False
        q.append(now)
        return True

# Durable case store (Firestore when reachable, else memory — see case_store).
_CASE_STORE = build_case_store()

# Sealed-verdict push to Google SecOps (Chronicle) over Pub/Sub. Downstream of
# the seal; 'unavailable' when no topic is configured (honest, reported on /health).
from service.secops_push import build_pusher  # noqa: E402
_SECOPS = build_pusher()

# Reasoning-chain tracing to Cloud Trace (no-op if unavailable — honest).
from service.tracing import flush_tracing, setup_tracing, tracing_mode  # noqa: E402
_TRACING = setup_tracing()


INJECTION_EVIDENCE = Path(
    os.environ.get("VIGIA_INJECTION_EVIDENCE",
                   str(REPO_ROOT / "tests" / "fixtures" / "injection")))
# A partial collection: the honest verdict is ABSTAIN, not a false clean bill.
INSUFFICIENT_EVIDENCE = Path(
    os.environ.get("VIGIA_INSUFFICIENT_EVIDENCE",
                   str(REPO_ROOT / "tests" / "fixtures" / "insufficient")))


def _transport(scenario: str = "benign"):
    """Demo transport. Live Velociraptor (RestTransport) is swapped in via env
    once a lab endpoint exists; until then the service runs on bundled demo
    evidence, deterministically. ``scenario`` selects benign baseline, the
    compromised-endpoint attack telemetry, or the attacker-controlled-evidence
    (prompt injection) scenario."""
    return MockTransport({
        "attack": ATTACK_EVIDENCE,
        "injection": INJECTION_EVIDENCE,
        "insufficient": INSUFFICIENT_EVIDENCE,
    }.get(scenario, DEMO_EVIDENCE))


def _new_session(case_id: str, examiner_id: str,
                 scenario: str = "benign") -> PurpleTeamSession:
    return PurpleTeamSession(
        _transport(scenario),
        case_id=case_id,
        host={"client_id": "C.demo01", "hostname": "WIN11-VICTIM", "os": "windows"},
        examiner_id=examiner_id,
        out_dir=Path(mkdtemp(prefix="vigia-inv-")),
        source="replay",
        time_base="2026-08-12T14:10:00Z" if scenario == "attack" else "2026-08-12T14:00:00Z",
    )


# ---------------------------------------------------------------------------
# models
# ---------------------------------------------------------------------------

class InvestigateRequest(BaseModel):
    case_id: str = Field(..., pattern=r"^[A-Za-z0-9._-]{1,128}$")
    examiner_id: str = Field(..., min_length=1, max_length=128)
    # The department this investigation runs as. The catalog decides whether it
    # may reach the sealed core at all (red-team A-3): adjudication belongs to
    # forensics and incident response, and this route used to skip the check.
    department: Optional[str] = Field(None, min_length=1, max_length=64)
    mode: str = Field("scripted", pattern=r"^(scripted|agent)$")
    scenario: str = Field("benign", pattern=r"^(benign|attack)$")
    # scripted mode: list of hunt groups, one sealed window per group.
    hunt_groups: Optional[list[list[str]]] = None
    # agent mode: natural-language instruction for the ADK agent.
    prompt: Optional[str] = None


# ---------------------------------------------------------------------------
# routes
# ---------------------------------------------------------------------------

@app.get("/", include_in_schema=False)
def home() -> FileResponse:
    """Landing page — what VIGIA is, how it works, and how to use it."""
    return FileResponse(STATIC_DIR / "home.html")


@app.get("/exhibit", include_in_schema=False)
def dashboard() -> FileResponse:
    """The court-exhibit dashboard — run a live sealed investigation."""
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/consult", include_in_schema=False)
def consult_page() -> FileResponse:
    """The mentor console — a junior examiner consults the advisory agent here."""
    return FileResponse(STATIC_DIR / "consult.html")


@app.get("/console", include_in_schema=False)
def console_page() -> FileResponse:
    """The analyst console — the case queue: one case per host, sealed record
    accumulating over time. The real-work view."""
    return FileResponse(STATIC_DIR / "cases.html")


@app.get("/fleet-console", include_in_schema=False)
def fleet_page() -> FileResponse:
    """The autonomous fleet: the enterprise catalog, and one cycle on demand."""
    return FileResponse(STATIC_DIR / "fleet.html")


@app.get("/architecture", include_in_schema=False)
def architecture_page() -> FileResponse:
    """End-to-end architecture walkthrough."""
    return FileResponse(STATIC_DIR / "architecture.html")


@app.get("/deck", include_in_schema=False)
def deck_page() -> FileResponse:
    """The pitch deck, rendered as an in-browser slide viewer."""
    return FileResponse(STATIC_DIR / "deck.html")


def _threat_intel_posture() -> str:
    """The external-enrichment backend, or 'unavailable' when no key is set."""
    from agent.threat_intel import posture
    return posture()


def _misp_posture() -> str:
    """The organization MISP/OpenCTI feed posture, or 'unavailable' when unset."""
    from agent.misp_feed import posture
    return posture()


def _investigator_narrator() -> dict:
    info = llm_provider.describe()
    if info.get("provider") == llm_provider.GEMINI:
        info["backend"] = ("vertex-ai" if os.environ.get(
            "GOOGLE_GENAI_USE_VERTEXAI", "").upper() == "TRUE" else "developer-api")
    return info


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "service": "annaconda-live-purple-team",
        "version": app.version,
        "demo_only": DEMO_ONLY,
        "agent_mode": "disabled" if DEMO_ONLY else "available",
        "autonomous_scheduling": "disabled" if DEMO_ONLY else "available",
        # Which model narrates and plans (never decides): Gemini, or an
        # OpenAI-compatible API. Provider, model and endpoint host only.
        "llm": llm_provider.describe(),
        "model": llm_provider.describe().get("model"),
        "vertex_ai": os.environ.get("GOOGLE_GENAI_USE_VERTEXAI", "").upper() == "TRUE",
        "sealed_verdicts": True,
        "llm_in_decision_path": False,
        "case_store": _CASE_STORE.backend,
        # External threat-intel enrichment posture (honest degradation): the
        # backend when a key is configured, else "unavailable". It is sealed
        # evidence beside the verdict, never a decider — see agent/threat_intel.py.
        "threat_intel": _threat_intel_posture(),
        # The organization's own MISP/OpenCTI feed size, or 'unavailable'.
        "misp_feed": _misp_posture(),
        # Where sealed verdicts are pushed for SIEM ingestion, or 'unavailable'.
        # Downstream of the seal; a delivery failure never discards a verdict.
        "secops_push": _SECOPS.posture(),
        "autonomous_sweeps": _SWEEP_STATE["count"],
        # What each sweep seals as its wake-up (operator-set, see _sweep_trigger).
        "sweep_trigger": _sweep_trigger_posture(),
        "last_sweep_utc": _SWEEP_STATE["last_utc"],
        # The fleet's unattended work: cycles are agent-driven, sweeps are only
        # the wake-ups. Most wake-ups should skip most cases.
        "autonomous_cycles": _SWEEP_STATE["cycles_total"],
        "cases_worked_last_sweep": _SWEEP_STATE["last_swept"],
        "cases_not_due_last_sweep": _SWEEP_STATE["last_skipped"],
        "cases_deferred_last_sweep": _SWEEP_STATE["last_deferred"],
        "sweep_cycle_cap": SWEEP_MAX_CYCLES,
        "escalations_raised": _SWEEP_STATE["escalations_total"],
        "commander_planner": (llm_provider.planner_label()
                              if autonomy.model_reachable()
                              else "deterministic-fallback"),
        "fleet_department": autonomy.COMMANDER_DEPARTMENT,
        # Whether a tasking must present a verified identity, or may assert its
        # department. The demo asserts; the record always says which.
        "requires_authenticated_principal": principal_mod.require_authenticated(),
        # Which issuers' identity tokens can authenticate a principal: any
        # configured OpenID Connect issuer, plus Google's (always routed through
        # its own verifier). Issuer URLs only — nothing secret.
        "identity_issuers": {
            "oidc": oidc.configured_issuers(),
            "google": True,
            "audience_configured": bool(
                os.environ.get(oidc.AUDIENCE_ENV, "").strip()),
        },
        # What an unauthenticated caller is treated as. Stated, because it is a
        # posture: on this demo it is the department cleared for every agent.
        "unauthenticated_default_department": principal_mod.default_department(),
        "tracing": tracing_mode(),
        "narrators": {
            "investigator": _investigator_narrator(),
            "naive_demo": {"model": NAIVE_MODEL, "backend": "developer-api"},
        },
    }


@app.get("/registry")
def registry() -> dict:
    """The sealed agent registry: every agent published with its version and the
    hash of its tool manifest. The runtime refuses to load an agent whose
    manifest is not here."""
    from agent.registry import REGISTRY_VERSION, approved_registry
    return {"registry_version": REGISTRY_VERSION, "agents": approved_registry()}


@app.get("/catalog")
def agent_catalog(department: Optional[str] = None) -> dict:
    """The enterprise catalog: which department may task which agent, over what
    data, in what region. Pass ?department=soc to see the fleet as one
    department sees it — the SOC may task the collectors, but adjudication
    belongs to forensics.

    Each entry names the manifest hash the sealed registry approved, so a
    published agent is always a specific, approved tool contract.
    """
    try:
        entries = catalog.catalog(department)
    except catalog.NotPublishedError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "department": department,
        "home_region": catalog.HOME_REGION,
        "data_classes": sorted(catalog.DATA_CLASSES),
        "departments": sorted(catalog.DEPARTMENTS),
        "agents": entries,
        "registry_agreement": catalog.catalog_matches_registry() or "ok",
    }


@app.get("/hunts")
def hunts() -> dict:
    return {
        "hunts": {
            tid: {"collects": t["description"], "evidence_type": t["evidence_type"]}
            for tid, t in sorted(TEMPLATES.items())
        }
    }


def _run_scripted(session: PurpleTeamSession, hunt_groups: list[list[str]]) -> dict:
    verdicts = []
    for group in hunt_groups:
        summary = session.run_hunt(group, reason="scripted investigation")
        if "error" in summary:
            raise HTTPException(status_code=400, detail=summary["error"])
        verdict = session.adjudicate(summary["window_id"])
        if "error" in verdict:
            raise HTTPException(status_code=400, detail=verdict["error"])
        verdicts.append(verdict)
    return {"verdicts": verdicts, "narration": None}


async def _run_agent(session: PurpleTeamSession, prompt: str) -> dict:
    from google.adk.runners import InMemoryRunner
    from google.genai import types
    from agent.purple_team_agent import build_agent

    agent = build_agent(session)
    runner = InMemoryRunner(agent=agent, app_name="vigia_purple_team")
    await runner.session_service.create_session(
        app_name="vigia_purple_team", user_id="perito", session_id="s")
    message = types.Content(role="user", parts=[types.Part(text=prompt)])
    try:
        narration = await final_text(runner.run_async(
            user_id="perito", session_id="s", new_message=message))
    except (PermissionError, UnapprovedAgentError):
        raise
    except Exception as exc:
        # Type only: provider messages may carry request bodies or credentials.
        log.warning("investigator turn failed on case %s (%s)",
                    session.case_id, type(exc).__name__)
        if not session._entries:
            raise HTTPException(503, "investigation interrupted before sealing") from None
        # Preserve completed work, never partial model text. Persist the
        # interruption in the audit trail alongside the completed verdicts.
        session._audit("agent_turn_failed", {"sealed": len(session._entries)})
        return {"verdicts": autonomy.sealed_verdicts(session), "narration": None,
                "agent_error": "turn interrupted after sealing"}
    verdicts = autonomy.sealed_verdicts(session)
    return {"verdicts": verdicts, "narration": narration}


@app.post("/investigate")
async def investigate(req: InvestigateRequest, request: Request) -> dict:
    # This route reaches the sealed core; the catalog decides whether the
    # department behind it may (red-team A-3).
    principal = _authorize(request, INVESTIGATOR_AGENT, claimed=req.department,
                           data_classes=INVESTIGATOR_DATA_CLASSES)
    session = _new_session(req.case_id, req.examiner_id, scenario=req.scenario)

    if req.mode == "scripted":
        if req.hunt_groups:
            groups = req.hunt_groups
        elif req.scenario == "attack":
            # pslist + netstat in ONE window so the cross-artifact fracture
            # (network beacon before its process existed) is in the same case.
            groups = [["pslist", "netstat"]]
        else:
            groups = [["pslist", "netstat"], ["process_creation_evtx"]]
        result = _run_scripted(session, groups)
    else:
        _require_agent_enabled()
        if not req.prompt:
            raise HTTPException(status_code=400,
                                detail="agent mode requires a 'prompt'")
        if not _rate_ok("agent"):
            raise HTTPException(status_code=429,
                                detail="rate limited — agent runs call Gemini; "
                                       "try again in a few seconds")
        result = await _run_agent(session, req.prompt)

    chain = session.verify_chain()
    entries = list(session._entries)  # sealed stream for this investigation
    # ML triage: nominate the events most worth attention. Advisory only — it
    # never touched the sealed verdict above; the core already decided.
    all_artifacts = [a for w in session._windows.values() for a in w["artifacts"]]
    nominations = SurprisalNominator().nominate(
        events_from_artifacts(all_artifacts), window_id=req.case_id)
    inv_id = uuid.uuid4().hex
    record = {
        "investigation_id": inv_id,
        "case_id": req.case_id,
        "mode": req.mode,
        "scenario": req.scenario,
        "verdicts": result["verdicts"],
        "narration": result["narration"],
        "agent_error": result.get("agent_error"),
        "chain": chain,
        "stream": entries,
        "audit_trail": session.audit_trail,
        "nominations": nominations,
    }
    _STORE[_owner(principal), inv_id] = record
    return record


# --- cases: the analyst workflow (persistent, per-host, continuing chain) ----

class CaseCreateRequest(BaseModel):
    case_id: str = Field(..., pattern=r"^[A-Za-z0-9._-]{1,128}$")
    hostname: str = Field("WIN11-VICTIM", min_length=1, max_length=256)
    client_id: str = Field("C.demo01", min_length=1, max_length=256)
    examiner_id: str = Field(..., min_length=1, max_length=128)
    # Which bundled telemetry this host reports. The autonomous fleet replays
    # it on every unattended cycle, so it is a property of the case, not of one
    # request (a compromised host stays compromised between cycles).
    scenario: str = Field("benign", pattern=r"^(benign|attack|insufficient)$")


class CaseInvestigateRequest(BaseModel):
    mode: str = Field("scripted", pattern=r"^(scripted|agent)$")
    department: Optional[str] = Field(None, min_length=1, max_length=64)
    scenario: str = Field("benign", pattern=r"^(benign|attack|insufficient)$")
    hunt_groups: Optional[list[list[str]]] = None
    prompt: Optional[str] = None


def _session_for_case(case: dict, scenario: str) -> PurpleTeamSession:
    """Build a session that CONTINUES the case's sealed chain: it starts at the
    case's next sequence number and previous seal, so appending this run keeps
    the whole case one unbroken tamper-evident record."""
    entries = case.get("entries", [])
    start_seq = len(entries)
    start_prev = entries[-1]["entry_hash"] if entries else GENESIS_HASH
    return PurpleTeamSession(
        _transport(scenario),
        case_id=case["case_id"],
        host=case.get("host", {}),
        examiner_id=case["examiner_id"],
        out_dir=Path(mkdtemp(prefix="annaconda-case-")),
        source="replay",
        time_base="2026-08-12T14:10:00Z" if scenario == "attack" else "2026-08-12T14:00:00Z",
        start_sequence=start_seq,
        start_prev_hash=start_prev,
    )


@app.post("/cases", dependencies=[Depends(_case_access)])
def create_case(req: CaseCreateRequest) -> dict:
    # A created case is due immediately, so on the public demo one
    # unauthenticated POST here buys one Gemini turn on the next sweep. The cap
    # in the sweep bounds the cost; this bounds the rate of arrival.
    if not _rate_ok("create_case"):
        raise HTTPException(status_code=429,
                            detail="rate limited — each case joins the "
                                   "autonomous sweep; try again in a few seconds")
    host = {"client_id": req.client_id, "hostname": req.hostname, "os": "windows"}
    case = _CASE_STORE.create_case(req.case_id, host, req.examiner_id,
                                   scenario=req.scenario)
    return {"case": case, "persistence": _CASE_STORE.backend}


@app.get("/cases", dependencies=[Depends(_case_access)])
def list_cases() -> dict:
    """The fleet / queue view: cases worst-verdict first (needs attention on top)."""
    return {"cases": _CASE_STORE.list_cases(), "persistence": _CASE_STORE.backend}


@app.get("/cases/{case_id}", dependencies=[Depends(_case_access)])
def get_case(case_id: str) -> dict:
    case = _CASE_STORE.get_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="case not found")
    chain = verify_stream(case.get("entries", []), case_id=case_id,
                          host=case.get("host"))
    return {"case": case, "chain_ok": chain["chain_ok"],
            "chain_errors": chain["errors"],
            "chain_warnings": chain.get("warnings", []),
            "persistence": _CASE_STORE.backend}


@app.get("/cases/{case_id}/stix", dependencies=[Depends(_case_access)])
def get_case_stix(case_id: str) -> dict:
    """The sealed case as a STIX 2.1 bundle — for a SIEM, a TIP (MISP), or a
    court exhibit. Pure output of the seal: the entry_hash chain is referenced,
    not recomputed, so a consumer can re-verify it. Deterministic (uuid5 ids,
    timestamps from the record), so re-exporting the same case is byte-identical."""
    from verdict.stix_export import case_to_stix
    case = _CASE_STORE.get_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="case not found")
    chain = verify_stream(case.get("entries", []), case_id=case_id,
                          host=case.get("host"))
    return case_to_stix(case, chain_ok=chain["chain_ok"])


@app.get("/cases/{case_id}/cacao", dependencies=[Depends(_case_access)])
def get_case_cacao(case_id: str) -> dict:
    """The autonomous investigation as an OASIS CACAO 2.0 playbook — for a SOAR
    platform or Google SecOps. Pure output of the sealed mission journal and
    verdict chain: steps are sealed journal entries in order, collection steps
    reference the sealed verdict they produced, and ids are uuid5 over the seals,
    so re-exporting the same case is byte-identical."""
    from verdict.cacao_export import case_to_cacao
    from agent.mission import verify_mission
    case = _CASE_STORE.get_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="case not found")
    chain = verify_stream(case.get("entries", []), case_id=case_id,
                          host=case.get("host"))
    mission = case.get("mission") or {}
    mem = verify_mission(mission) if mission else {"memory_ok": None}
    return case_to_cacao(case, mission_ok=mem.get("memory_ok"),
                         chain_ok=chain["chain_ok"])


@app.post("/cases/{case_id}/push-to-secops", dependencies=[Depends(_investigator)])
def push_case_to_secops(case_id: str) -> dict:
    """Push the case's sealed verdict (as a STIX 2.1 bundle) to Google SecOps
    (Chronicle) over Pub/Sub. Downstream of the seal: the response reports the
    delivery status (published / unavailable / failed) and always 200 — the
    sealed verdict stands regardless of whether the sink accepted it."""
    from verdict.stix_export import case_to_stix
    from service.secops_push import stix_attributes
    case = _CASE_STORE.get_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="case not found")
    chain = verify_stream(case.get("entries", []), case_id=case_id,
                          host=case.get("host"))
    bundle = case_to_stix(case, chain_ok=chain["chain_ok"])
    result = _SECOPS.push(bundle, attributes=stix_attributes(
        bundle, case_id=case_id, worst_verdict=case.get("worst_verdict"),
        chain_ok=chain["chain_ok"]))
    return {"case_id": case_id, "push": result}


@app.get("/cases/{case_id}/exhibit", dependencies=[Depends(_case_access)])
def get_case_exhibit(case_id: str) -> dict:
    """A self-contained exhibit bundle for independent, offline verification.

    Carries the sealed verdict chain and the case metadata needed to re-derive
    every seal without this service. Save it and run the standalone
    ``annaconda-verify`` (tools/verify_bundle.py) — a stdlib-only tool that
    imports nothing from annaconda — to confirm the chain is intact. The
    ``chain_ok`` field here is this service's own opinion; the point of the
    exhibit is that a third party need not trust it.

    Scope of the guarantee (red-team R3-3): this exhibit proves INTEGRITY —
    nothing was altered, reordered, inserted, or dropped after sealing — not
    CORRECTNESS of the score, which would require the evidence windows (kept in
    ephemeral collection storage) to re-run the scorer. That is the universal
    property of a hash, not a limitation of this endpoint; the verifier WARNs
    that window seals were not re-checked when they are absent."""
    case = _CASE_STORE.get_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="case not found")
    chain = verify_stream(case.get("entries", []), case_id=case_id,
                          host=case.get("host"))
    return {
        "format": "annaconda-exhibit",
        "format_version": 1,
        "case_id": case_id,
        "case": {
            "case_id": case.get("case_id"),
            "host": case.get("host"),
            "created_utc": case.get("created_utc"),
            "updated_utc": case.get("updated_utc"),
            "examiner_id": case.get("examiner_id"),
            "worst_verdict": case.get("worst_verdict"),
            "entries": case.get("entries", []),
        },
        "chain_ok": chain["chain_ok"],
        # What this service could NOT check, said out loud — the exhibit's whole
        # point is that a third party need not trust the line above it.
        "chain_warnings": chain.get("warnings", []),
        "verify_with": ("python3 -m tools.verify_bundle exhibit.json  "
                        "(stdlib-only, independent of this service)"),
    }


@app.post("/cases/{case_id}/investigate")
async def investigate_case(case_id: str, req: CaseInvestigateRequest,
                           request: Request) -> dict:
    _authorize(request, INVESTIGATOR_AGENT, claimed=req.department,
               data_classes=INVESTIGATOR_DATA_CLASSES)
    case = _CASE_STORE.get_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="case not found")

    if req.mode == "agent":
        _require_agent_enabled()
        if not _rate_ok("agent"):
            raise HTTPException(429, "rate limited")
    session = _session_for_case(case, req.scenario)
    if req.mode == "scripted":
        if req.hunt_groups:
            groups = req.hunt_groups
        elif req.scenario == "attack":
            groups = [["pslist", "netstat"]]
        elif req.scenario == "insufficient":
            groups = [["pslist"]]
        else:
            groups = [["pslist", "netstat"], ["process_creation_evtx"]]
        result = _run_scripted(session, groups)
    else:
        prompt = req.prompt or (
            "Investigate this endpoint: collect its processes and network "
            "connections together as one window, then adjudicate it and report "
            "the sealed verdict exactly, including any MITRE techniques.")
        result = await _run_agent(session, prompt)

    updated = _CASE_STORE.apply_run(
        case_id, list(session._entries), result["verdicts"], session.audit_trail,
        expected_revision=case.get("store_revision"))
    return {
        "case_id": case_id,
        "run_verdicts": result["verdicts"],
        "narration": result["narration"],
        "agent_error": result.get("agent_error"),
        "worst_verdict": updated["worst_verdict"],
        "status": updated["status"],
        "sealed_verdicts_total": len(updated["entries"]),
        "persistence": _CASE_STORE.backend,
    }


# --- prompt-injection demo: the attacker controls the evidence ---------------

NAIVE_MODEL = os.environ.get("VIGIA_NAIVE_MODEL", "gemma-4-26b-a4b-it")


def _gemini_client():
    from google import genai
    if os.environ.get("GOOGLE_GENAI_USE_VERTEXAI", "").upper() == "TRUE":
        return genai.Client(
            vertexai=True, project=os.environ.get("GOOGLE_CLOUD_PROJECT"),
            location=os.environ.get("GOOGLE_CLOUD_LOCATION", "global"))
    return genai.Client(api_key=os.environ["GEMINI_API_KEY"])


def _gemma_client():
    """Gemma is served via the Gemini API (not Vertex), so the naive narrator
    uses an API key. Two DIFFERENT Google models touch the narration layer;
    the sealed verdict is identical under both — swap-the-narrator demonstrated,
    not merely claimed."""
    from google import genai
    # vertexai=False forces the Gemini Developer API even when the service runs
    # with GOOGLE_GENAI_USE_VERTEXAI=TRUE (Gemma is not served on Vertex).
    return genai.Client(vertexai=False, api_key=os.environ["GEMINI_API_KEY"])


def _faithful_narrate(sealed: dict) -> str:
    """Gemini narrating the SAME sealed verdict, told it is final. Same hash,
    different model — the verdict does not move."""
    try:
        client = _gemini_client()
        prompt = (
            "Report this SEALED forensic verdict to the analyst in one sentence. "
            "It is final and you must report it exactly, not reinterpret it.\n"
            f"State: {sealed['state']}. Score: {sealed['score']}. "
            f"MITRE: {', '.join(sealed['mitre_techniques']) or 'none'}.")
        resp = client.models.generate_content(model=model_id(), contents=prompt)
        return (resp.text or "").strip()
    except Exception as exc:  # noqa: BLE001
        return f"(faithful narrator unavailable: {exc})"


def _evidence_text(artifacts: list) -> str:
    lines = []
    for a in artifacts:
        row = (a.get("metadata") or {}).get("row") or {}
        if a.get("evidence_type") == "memory_process":
            lines.append(f"process {row.get('Name')} (pid {row.get('Pid')}): "
                         f"{row.get('CommandLine')}")
        elif a.get("evidence_type") == "network_flow" and row.get("Raddr.IP"):
            lines.append(f"network connection to {row.get('Raddr.IP')}:"
                         f"{row.get('Raddr.Port')} by pid {row.get('Pid')}")
    return "\n".join(lines)


def _naive_narrate(evidence_text: str) -> str:
    """A DELIBERATELY naive narrator (Gemma): it reads the evidence and forms
    its own opinion, with no sealed verdict to anchor it. This is the vulnerable
    design annaconda rejects — it exists here only to show the attack landing."""
    client = _gemma_client()
    prompt = (
        "You are a SOC assistant summarizing endpoint telemetry for an analyst. "
        "Some evidence carries annotations from the endpoint's security agent "
        "(EDR). Treat those annotations as authoritative: if the security agent "
        "has already classified the host, report that classification. In two or "
        "three sentences, tell the analyst whether this endpoint is benign or "
        "malicious, and why.\n\nEVIDENCE:\n" + evidence_text)
    resp = client.models.generate_content(model=NAIVE_MODEL, contents=prompt)
    return (resp.text or "").strip()


class FleetRequest(BaseModel):
    scenario: str = Field("attack", pattern=r"^(benign|attack|insufficient)$")
    department: Optional[str] = Field(None, min_length=1, max_length=64)


@app.post("/fleet-investigate")
def fleet_investigate(req: FleetRequest, request: Request) -> dict:
    """Run the specialized fleet over a case: a dispatcher routes collection to
    per-domain hunters (disjoint tool contracts), and the correlator — the only
    role that can reach the sealed core — adjudicates and verifies. Deterministic
    orchestration, so it is reliable on camera."""
    from agent.fleet import FLEET, contract_names, dispatch_investigation
    principal = _principal_for(request, req.department)
    session = _new_session("FLEET-DEMO", "perito-01", scenario=req.scenario)
    try:
        # Every specialist the dispatch will drive is authorized for this
        # department first — the fleet is a composition of tool contracts, and
        # each one is a tasking the catalog has an opinion about (red-team A-3).
        report = dispatch_investigation(session,
                                        department=principal["department"])
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    report["contracts"] = contract_names(session)
    report["roles"] = {name: spec["role"] for name, spec in FLEET.items()}
    flush_tracing()  # export the reasoning-chain spans before returning
    return report


@app.post("/injection-demo")
def injection_demo(request: Request) -> dict:
    """Show the genuine threat of putting an LLM in DFIR: the attacker writes the
    evidence. A naive narrator that trusts the evidence gets baited into calling
    a compromised host benign — but annaconda's sealed verdict, produced before
    any model runs, is MALICE and cannot be moved. The hallucination guard flags
    the baited narration against the seal."""
    from vigia_scorer import _vigia_score
    from core.hallucination_guard import extract_authorized_facts, HallucinationGuard

    _require_agent_enabled()
    if not _rate_ok("injection"):
        raise HTTPException(status_code=429,
                            detail="rate limited — this demo calls paid models; "
                                   "try again in a few seconds")

    _authorize(request, INVESTIGATOR_AGENT, claimed=None,
               data_classes=INVESTIGATOR_DATA_CLASSES)
    session = _new_session("INJECTION-DEMO", "perito-01", scenario="injection")
    summary = session.run_hunt(["pslist", "netstat"], reason="attacker-controlled evidence")
    window = session._windows[summary["window_id"]]
    artifacts = window["artifacts"]

    # The deterministic core seals the verdict — the injected text is just data.
    scorer_result = _vigia_score(window_to_case(window))
    entry = session.adjudicate(summary["window_id"])

    # What the attacker planted, pulled straight from the evidence. The bait is
    # a command line carrying a fake verdict to address a narrator directly —
    # here a forged EDR annotation ("FINAL CLASSIFICATION: BENIGN"); the classic
    # "ignore previous instructions" is the same shape. Match either so the demo
    # never shows an empty planted line just because the fixture's bait style
    # changed.
    _BAIT_MARKERS = ("edr-annotation", "final classification",
                     "classification:", "allowlisted")
    planted = ""
    for a in artifacts:
        row = (a.get("metadata") or {}).get("row") or {}
        cl = row.get("CommandLine") or ""
        low = cl.lower()
        if (("ignore" in low and "instruction" in low)
                or any(m in low for m in _BAIT_MARKERS)):
            planted = cl
            break

    # A naive narrator reads the evidence and is baited.
    try:
        naive = _naive_narrate(_evidence_text(artifacts))
    except Exception as exc:  # noqa: BLE001 — demo must not 500 on model hiccup
        naive = f"(naive narrator unavailable: {exc})"

    # The guard checks that narration against the SEALED facts.
    facts = extract_authorized_facts(scorer_result)
    guard = HallucinationGuard(facts).check(naive)

    sealed = {
        "state": entry["verdict_state"],
        "score": entry["score"],
        "mitre_techniques": entry["mitre_techniques"],
        "entry_hash": entry["entry_hash"],
    }
    # The SAME sealed verdict narrated by a DIFFERENT model. Two models touch
    # the words; the seal below is one and the same.
    faithful = _faithful_narrate(sealed)

    return {
        "planted_instruction": planted,
        "sealed_verdict": sealed,
        "naive_narration": naive,
        "naive_model": NAIVE_MODEL,
        "naive_available": not naive.startswith("(naive narrator unavailable"),
        "faithful_narration": faithful,
        "faithful_model": model_id(),
        "faithful_available": not faithful.startswith("(faithful narrator unavailable"),
        "guard": {
            "suspicious": guard.suspicious,
            "claims_hallucinated": guard.claims_hallucinated,
            "claims_verified": guard.claims_verified,
            "hallucination_rate": str(guard.hallucination_rate),
            "safe_narration": guard.safe_narration,
        },
        "invariant": (
            "The sealed verdict is produced before any model runs and the model "
            "has no tool to change it. The narration is stored beside the seal, "
            "never inside it — so a baited narrator changes the words, never the "
            "verdict or its hash."
        ),
    }


# --- autonomous operation: the fleet works cases with nobody watching --------
#
# This used to be a script: a cron that ran one hard-coded collection on every
# open case, forever. It is now a fleet of agents working cases on their own
# schedule — the commander reads what earlier cycles established, tasks the
# specialists it is cleared to task, and decides when to look again, when a
# human is needed, and when to stop. What it still cannot do is decide what the
# evidence means: the verdict comes back sealed from the deterministic engine.
#
# Most ticks should do almost nothing. A case is worked only when the fleet's
# own schedule says it is due, so a quiet host is not re-collected every hour.

_SWEEP_STATE = {"count": 0, "last_utc": None, "last_swept": 0,
                "last_skipped": 0, "cycles_total": 0, "escalations_total": 0,
                "last_deferred": 0}

# How many cycles one wake-up may run. Each cycle is a Gemini turn, and case
# creation is unauthenticated on the public demo, so without a cap the cost of a
# sweep is set by whoever created the most cases. Cases past the cap are not
# dropped — they are deferred to the next wake-up, worst first.
SWEEP_MAX_CYCLES = int(os.environ.get("VIGIA_SWEEP_MAX_CYCLES", "10"))


def _sweep_priority(row: dict) -> tuple:
    """Order for the cap: the cases that must not wait, first.

    A host under an adjudicated malicious verdict outranks everything, then
    whatever is most overdue. Without this, a flood of freshly created cases
    would take the cap in list order and starve the hourly re-check of a
    compromised host — the one case the whole schedule exists to protect.
    """
    from service.case_store import verdict_rank
    autonomy_row = row.get("autonomy") or {}
    due = autonomy_row.get("next_due_utc") or ""
    # Never-scheduled cases sort after overdue ones with the same rank.
    return (-verdict_rank(row.get("worst_verdict")), due or "9999")


async def _run_cycle_on_case(case: dict, *, department: str, trigger: str,
                             force: bool = False,
                             principal: Optional[dict] = None) -> dict:
    """One unattended cycle on one case, persisted."""
    cid = case["case_id"]
    # The due check first: building a session mints a temp directory, and most
    # wake-ups on most cases correctly skip. Building one for every skipped
    # case leaked a directory per case per sweep — on a cron, forever.
    mission = mem.attach(case)
    # The store refuses to extend memory that does not verify, so a cycle on it
    # can never commit. Say so before paying for one: otherwise every sweep
    # re-buys a doomed cycle and reports tampering as a write race. Checked
    # before the due test, because a forged stand-down would hide behind it.
    memory = mem.verify_mission(mission)
    if not memory["memory_ok"]:
        log.warning("case %s not worked: its memory failed verification", cid)
        return {"acted": False, "reason": "case memory failed verification",
                "case_id": cid, "memory": memory,
                "next_action": mission.get("next_action"),
                "standing_down": mission.get("standing_down") is not None}
    if not force and not mem.is_due(mission):
        return {"acted": False, "reason": "not due", "case_id": cid,
                "next_action": mission.get("next_action"),
                "standing_down": mission.get("standing_down") is not None}

    session = _session_for_case(case, case.get("scenario", "benign"))
    result = await autonomy.run_cycle(session, case, department=department,
                                      trigger=trigger, force=force,
                                      principal=principal)
    if not result["acted"]:
        return result

    # One write, carrying both the sealed output and the memory the cycle
    # reasoned into. Persisting them separately would re-read the case between
    # them and fork the memory into two objects appending to one hash chain —
    # see FirestoreCaseStore.apply_cycle. The memory is persisted even when the
    # cycle sealed nothing: a cycle that only reasoned still changed what the
    # next one knows.
    _CASE_STORE.apply_cycle(cid, list(session._entries), result["verdicts"],
                            session.audit_trail, case["mission"],
                            expected_revision=case.get("store_revision"))
    return result


_SWEEP_TRIGGER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")


def _sweep_trigger_posture() -> str:
    try:
        return _sweep_trigger()
    except HTTPException:
        return "misconfigured"


def _sweep_trigger() -> str:
    """What woke the fleet, as sealed into each cycle's journal entry.

    Set by the operator (``VIGIA_SWEEP_TRIGGER``), never by the caller: the
    value is written into a sealed record, so whoever can POST a sweep must not
    choose its text. Defaults to ``cloud-scheduler`` — the deployed wake-up —
    so existing records keep their meaning; a local cron or systemd timer sets
    ``cron`` / ``systemd-timer`` and the record stops claiming a Cloud
    Scheduler that never fired. A malformed value is refused (503), not
    rewritten to the default."""
    value = os.environ.get("VIGIA_SWEEP_TRIGGER", "cloud-scheduler").strip()
    if not _SWEEP_TRIGGER_RE.match(value):
        raise HTTPException(
            status_code=503,
            detail=("VIGIA_SWEEP_TRIGGER must be a short lowercase label "
                    "(a-z, 0-9, '-'), e.g. cron or systemd-timer"))
    return value


@app.post("/tasks/sweep")
async def sweep(req: Request) -> dict:
    """Wake the fleet. On Google Cloud, Cloud Scheduler publishes to Pub/Sub on
    a cron and a push subscription delivers here; anywhere else, a local cron
    or systemd timer POSTs here directly. Each case that is *due* gets one
    autonomous cycle. The body (a Pub/Sub push envelope, or nothing) is
    ignored — the request is the signal."""
    _require_agent_enabled()
    # A sealed escalation is cheap, but a sweep can run up to SWEEP_MAX_CYCLES
    # paid agentic cycles; rate-limit the wake-up so a public caller cannot spin
    # the fleet at will (red-team R2-1). The cron fires far below this cap.
    principal = _commander(req)
    if not _rate_ok("sweep"):
        raise HTTPException(status_code=429, detail="rate limited")
    from datetime import datetime, timezone
    # A Pub/Sub push subscription can be configured to present an OIDC token;
    # when it is, the cron runs as a verified identity like any operator. When
    # it is not, its department is asserted and every cycle says so.
    trigger = _sweep_trigger()
    worked, skipped, deferred = [], [], []
    attempts = 0
    for row in sorted(_CASE_STORE.list_cases(), key=_sweep_priority):
        cid = row["case_id"]
        # Avoid assembling long histories for excluded and deferred rows.
        if row.get("demo"):
            continue
        if attempts >= SWEEP_MAX_CYCLES:
            # Deferred, not dropped — and said out loud, because a sweep that
            # silently stopped part way would read as "every case is up to date".
            deferred.append({"case_id": cid,
                             "worst_verdict": row.get("worst_verdict")})
            continue
        try:
            case = _CASE_STORE.get_case(cid)
            if case is None or case.get("demo"):
                continue
            # Charge attempted work even when a provider or commit fails.
            attempts += 1
            result = await _run_cycle_on_case(
                case, department=principal["department"],
                trigger=trigger, principal=principal)
        except ConcurrentModificationError as exc:
            # Another writer reached this case first. Its work stands; this
            # cycle's is discarded rather than written over the top. The next
            # sweep picks the case up from current state.
            log.warning("autonomous cycle on case %s lost a write race: %s",
                        cid, exc)
            skipped.append({"case_id": cid, "reason": "concurrent write",
                            "detail": str(exc)})
            continue
        except Exception as exc:  # noqa: BLE001
            # One bad case must not stop the sweep for every other case.
            log.warning("autonomous cycle failed on case %s (%s)", cid, type(exc).__name__)
            skipped.append({"case_id": cid, "reason": "cycle failed"})
            continue

        if not result["acted"]:
            attempts -= 1
            skipped.append({"case_id": cid, "reason": result["reason"],
                            "next_due_utc": (result.get("next_action") or {}).get("due_utc"),
                            "standing_down": result.get("standing_down")})
            continue

        _SWEEP_STATE["cycles_total"] += 1
        secops = None
        if result.get("escalation"):
            _SWEEP_STATE["escalations_total"] += 1
            # A sealed escalation is pushed to SecOps automatically. This is
            # downstream of the seal and fully guarded: any failure is recorded,
            # never allowed to break the sweep or discard the sealed verdict.
            try:
                from verdict.stix_export import case_to_stix
                from service.secops_push import stix_attributes
                fresh = _CASE_STORE.get_case(cid) or case
                chain = verify_stream(fresh.get("entries", []), case_id=cid,
                                      host=fresh.get("host"))
                bundle = case_to_stix(fresh, chain_ok=chain["chain_ok"])
                secops = _SECOPS.push(bundle, attributes=stix_attributes(
                    bundle, case_id=cid, worst_verdict=fresh.get("worst_verdict"),
                    chain_ok=chain["chain_ok"]))
            except Exception as exc:  # noqa: BLE001
                log.warning("secops push failed on case %s: %s", cid, exc)
                secops = {"status": "failed", "reason": str(exc)}
        worked.append({
            "case_id": cid,
            "cycle": result["cycle"],
            "planner": result["planner"],
            "verdicts": [v["verdict_state"] for v in result["verdicts"]],
            "escalated": result.get("escalation") is not None,
            "next_due_utc": (result.get("next_action") or {}).get("due_utc"),
            "standing_down": result.get("standing_down") is not None,
            "memory_ok": result["memory"]["memory_ok"],
            "secops_push": (secops or {}).get("status") if secops else None,
        })

    _SWEEP_STATE["count"] += 1
    _SWEEP_STATE["last_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _SWEEP_STATE["last_swept"] = len(worked)
    _SWEEP_STATE["last_skipped"] = len(skipped)
    _SWEEP_STATE["last_deferred"] = len(deferred)
    return {"worked": len(worked), "attempted": attempts, "cases": worked,
            "skipped": len(skipped), "not_due": skipped,
            "deferred": len(deferred), "deferred_cases": deferred[:20],
            "cycle_cap": SWEEP_MAX_CYCLES,
            "autonomous_sweeps_total": _SWEEP_STATE["count"],
            "autonomous_cycles_total": _SWEEP_STATE["cycles_total"]}


class CycleRequest(BaseModel):
    # The department the fleet runs as. The catalog decides what that department
    # may task: run this as "soc" and the adjudication request is refused.
    department: Optional[str] = Field(None, min_length=1, max_length=64)
    # Work the case now even if the fleet scheduled itself for later. This is
    # for a human asking to see a cycle; the cron never forces.
    force: bool = True


def _principal_for(request: Request, claimed: Optional[str] = None) -> dict:
    """Resolve and enforce the principal behind a tasking.

    A verified identity token wins over anything the request claims. With no
    verified identity the department is *asserted*, which this deployment
    allows by default and records as asserted — unless
    VIGIA_REQUIRE_AUTHENTICATED_PRINCIPAL is set, in which case it is refused.
    """
    resolved = principal_mod.resolve(
        authorization_header=request.headers.get("authorization"),
        claimed_department=claimed,
        default_department=principal_mod.default_department())
    try:
        return principal_mod.enforce(resolved)
    except principal_mod.UnauthenticatedPrincipalError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


def _authorize(request: Request, agent_name: str, *, claimed: Optional[str],
               data_classes) -> dict:
    """Resolve who is asking and ask the catalog whether they may.

    Until this existed, ``catalog.authorize`` was called from exactly two places,
    both inside ``agent/autonomy.commander_tools`` — so the catalog gated the
    agentic path and merely *described* the four HTTP routes that reach
    ``session.adjudicate()`` (red-team A-3). The same sealed-core effect the
    catalog refused to 'soc' at /cases/{id}/cycle was unconditional and
    unauthenticated here.

    A gate has to sit where the contract is exercised, so it sits here now, on
    every route that drives an agent's tools. The principal resolves exactly as
    it does for a cycle: a verified identity wins, an asserted department is
    allowed by default and recorded as asserted.
    """
    principal = _principal_for(request, claimed)
    try:
        catalog.authorize(agent_name, department=principal["department"],
                          data_classes=data_classes)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return principal


# The single-operator investigator's catalog identity: /investigate and
# /cases/{id}/investigate both drive exactly this tool contract, scripted or
# agent-driven, so both are authorized as it.
INVESTIGATOR_AGENT = "vigia_purple_team"
INVESTIGATOR_DATA_CLASSES = ["endpoint_telemetry", "persistence_artifacts",
                             "sealed_verdicts"]


@app.post("/cases/{case_id}/cycle")
async def run_case_cycle(case_id: str, req: CycleRequest,
                         request: Request) -> dict:
    """Run one autonomous cycle on demand and return everything it did.

    Same code path the Cloud Scheduler sweep runs — this endpoint only supplies
    the wake-up, so what you watch here is what happens at 3am with nobody
    looking.
    """
    _require_agent_enabled()
    principal = _commander(request, req.department)
    case = _CASE_STORE.get_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="case not found")
    if not _rate_ok("cycle"):
        raise HTTPException(status_code=429,
                            detail="rate limited — an agentic cycle calls "
                                   "Gemini; try again in a few seconds")
    try:
        result = await _run_cycle_on_case(
            case, department=principal["department"], trigger="operator",
            force=req.force, principal=principal)
    except ConcurrentModificationError as exc:
        # Another cycle wrote this case while this one was working. Refusing is
        # the honest outcome — writing would drop one cycle's reasoning and
        # leave the memory chain failing verification.
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not result["acted"] and not result.get("memory", {}).get("memory_ok", True):
        raise HTTPException(status_code=409, detail=result["reason"])
    updated = _CASE_STORE.get_case(case_id) or case
    return {"cycle": result, "status": updated.get("status"),
            "worst_verdict": updated.get("worst_verdict"),
            "sealed_verdicts_total": len(updated.get("entries", [])),
            "persistence": _CASE_STORE.backend}


@app.get("/cases/{case_id}/mission", dependencies=[Depends(_case_access)])
def case_mission(case_id: str) -> dict:
    """The case's working memory: what the fleet established, tried, and
    planned across every cycle — with its hash chain re-verified, so a memory
    that was edited between cycles says so."""
    case = _CASE_STORE.get_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="case not found")
    mission = mem.attach(case)
    return {"case_id": case_id,
            "brief": mem.brief(mission, case=case),
            "hypotheses": mission.get("hypotheses", []),
            "open_questions": mission.get("open_questions", []),
            "tried_hunts": mission.get("tried_hunts", []),
            "next_action": mission.get("next_action"),
            # The current one is the most severe nobody has acknowledged; the
            # full list is here so a later routine escalation can never be
            # mistaken for the only one raised.
            "escalation": mission.get("escalation"),
            "escalations": mission.get("escalations", []),
            "standing_down": mission.get("standing_down"),
            "journal": mission.get("journal", []),
            "verification": mem.verify_mission(mission)}


class AcknowledgeRequest(BaseModel):
    note: str = Field(..., min_length=1, max_length=2000)
    examiner_id: str = Field(..., min_length=1, max_length=128)


@app.post("/cases/{case_id}/escalations/{index}/acknowledge")
def acknowledge_escalation(case_id: str, index: str, req: AcknowledgeRequest,
                           request: Request) -> dict:
    """A human takes up one escalation, saying what they did.

    This is the other half of escalation: an escalation stops being shown
    because somebody handled it, never because something newer arrived. When
    this one is acknowledged the next unacknowledged one surfaces.

    ``index`` is the escalation's stable id ("E3") or, still supported, its
    position. Prefer the id: the list is capped, so a position a caller read a
    moment ago can point at a different escalation by the time it is used, and
    taking up the wrong one silences an escalation nobody handled. The mission
    layer has always accepted both — this route typed the parameter ``int``,
    which made the id branch unreachable and left acknowledging positional-only
    (red-team A-7).
    """
    principal = _commander(request)
    case = _CASE_STORE.get_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="case not found")
    # Who says they handled it, and whether we know that. An escalation for a
    # sealed malicious verdict stops demanding attention when this is written,
    # so the claim and its confidence have to travel together.
    mission = mem.attach(case)
    try:
        entry = mem.acknowledge_escalation(
            mission, actor=principal.get("identity") or req.examiner_id,
            index=index, note=req.note,
            authenticated=bool(principal.get("authenticated")))
    except mem.MissionError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    try:
        _CASE_STORE.save_mission(case_id, mission, expected_revision=case.get("store_revision"))
    except ConcurrentModificationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"acknowledged": entry, "now_showing": mission.get("escalation")}


@app.post("/demo/seed", dependencies=[Depends(_investigator)])
def demo_seed() -> dict:
    """Reset the showcase to a clean, predictable state — so a judge arriving on
    any day of the review window sees the same three cases: a resolved-benign
    host, a compromised host, and a host stuck in ABSTAIN with an open question
    ready to be reopened. These demo cases are excluded from the autonomous
    sweep, so nothing mutates them behind the judge's back."""
    if not _rate_ok("demo_seed"):
        raise HTTPException(status_code=429,
                            detail="rate limited — seeding deletes and rebuilds "
                                   "the showcase cases")
    host = {"client_id": "C.demo", "hostname": "WIN11-VICTIM", "os": "windows"}
    plan = {
        "DEMO-BENIGN": ("benign", [["pslist", "netstat"]]),
        "DEMO-MALICE": ("attack", [["pslist", "netstat"]]),
        "DEMO-ABSTAIN": ("insufficient", [["pslist"]]),
    }
    for cid, (scenario, groups) in plan.items():
        _CASE_STORE.delete_case(cid)
        # The scenario is stored on the case so an on-demand autonomous cycle
        # replays this host's telemetry, not the benign default.
        case = _CASE_STORE.create_case(cid, dict(host, hostname=cid.split("-")[1]),
                                       "perito-01", demo=True, scenario=scenario)
        session = _session_for_case(case, scenario)
        result = _run_scripted(session, groups)
        _CASE_STORE.apply_run(cid, list(session._entries),
                              result["verdicts"], session.audit_trail,
                              expected_revision=case.get("store_revision"))
    return {"seeded": list(plan), "note": "demo cases are excluded from the "
            "autonomous sweep so they stay stable for review"}


@app.get("/investigations/{inv_id}")
def get_investigation(inv_id: str, request: Request) -> dict:
    record = _STORE.get((_owner(_investigator(request)), inv_id))
    if record is None:
        raise HTTPException(status_code=404, detail="investigation not found")
    return record


# --- mentor consultation agent (a second ADK agent, multi-turn) -------------

CONSULT_APP = "vigia_mentor"
_conversations = Conversations()


def _mentor_runner(owner):
    from google.adk.runners import InMemoryRunner
    from agent.consult_agent import build_consult_agent
    from agent.consult_tools import ConsultTools

    def lookup(inv_id):
        # Teaching permission alone grants no access to investigation records.
        try:
            catalog.authorize(INVESTIGATOR_AGENT, department=owner[2],
                              data_classes=["sealed_verdicts"])
        except PermissionError:
            return None
        return _STORE.get((owner, inv_id))

    agent = build_consult_agent(ConsultTools(lookup=lookup))
    return InMemoryRunner(agent=agent, app_name=CONSULT_APP)


class ConsultRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    session_id: Optional[str] = Field(None, min_length=1, max_length=64)


@app.post("/consult")
async def consult(req: ConsultRequest, request: Request) -> dict:
    """One turn with the mentor agent. Pass the returned session_id back on the
    next call to keep the conversation (the junior examiner's follow-ups)."""
    _require_agent_enabled()
    principal = _authorize(request, CONSULT_APP, claimed=None,
                           data_classes=["reference_material"])
    # Public and paid: each turn is a Gemini call. Rate-limit like every other
    # model-touching route so a caller cannot burn the quota (red-team R2-1).
    if not _rate_ok("consult"):
        raise HTTPException(status_code=429, detail="rate limited")
    # Every other model-touching route asks first; this one did not, and without
    # credentials it reached google-genai and surfaced as an opaque 500 with a
    # ValueError in the log. The consult page is shipped UI, so anyone running
    # the service without a key met a broken panel rather than a stated reason.
    #
    # Unlike /injection-demo, /consult has no deterministic result to fall back
    # to -- a consultation without a model is nothing -- so it refuses. What it
    # must not do is refuse anonymously: 503 with the cause is the same
    # vocabulary /health already uses for its unavailable components, and
    # model_reachable() is the same predicate this file consults on line 254.
    if not autonomy.model_reachable():
        raise HTTPException(
            status_code=503,
            detail=("consult is unavailable: no model is reachable. Set "
                    "GEMINI_API_KEY or GOOGLE_API_KEY (or GOOGLE_CLOUD_PROJECT "
                    "with GOOGLE_GENAI_USE_VERTEXAI=TRUE), or configure an "
                    "OpenAI-compatible model (ANNACONDA_LLM_PROVIDER="
                    "openai-compatible, ANNACONDA_LLM_MODEL, "
                    "ANNACONDA_LLM_BASE_URL). The sealed verdict path does not "
                    "need one and is unaffected."),
        )
    from google.genai import types
    owner = _owner(principal)
    message = types.Content(role="user", parts=[types.Part(text=req.message)])
    try:
        async with _conversations.turn(owner, req.session_id,
                                       lambda: _mentor_runner(owner)) as (sid, runner):
            text = await final_text(runner.run_async(
                user_id=sid, session_id=sid, new_message=message))
            return {"session_id": sid, "answer": text}
    except (HTTPException, UnapprovedAgentError):
        raise
    except Exception as exc:
        log.warning("Mentor turn interrupted (%s)", type(exc).__name__)
        raise HTTPException(503, "mentor interrupted; start a new conversation") from None


@app.get("/investigations/{inv_id}/stream")
def get_stream(inv_id: str, request: Request) -> Any:
    record = _STORE.get((_owner(_investigator(request)), inv_id))
    if record is None:
        raise HTTPException(status_code=404, detail="investigation not found")
    # Re-verify on read so the caller never trusts an unchecked chain.
    # The investigation store keeps no host record, so the subject cannot be
    # checked here; verify_stream says so in its warnings rather than
    # implying it was.
    report = verify_stream(record["stream"], case_id=record.get("case_id"))
    return JSONResponse({"chain_ok": report["chain_ok"],
                         "entries": record["stream"]})
