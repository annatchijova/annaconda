"""Shared investigation policy: one implementation for every caller that seals.

Two front doors drive the single-operator investigator's tool contract and
seal verdicts into a case's chain:

- the HTTP service (``service/app.py``: ``/investigate`` and
  ``/cases/{id}/investigate``), and
- the standalone MCP investigator (``service/mcp_investigator.py``), which runs
  with no service, no Google dependency and no network, so any MCP-capable
  client — and therefore any language model — can drive an investigation.

Two front doors that each re-implemented the gate, the chain continuation and
the run loop would drift, and a drift between two sealing paths is exactly the
class of defect the red-team rounds found (A-3: the catalog gated one path and
merely described the other). So the policy lives here, once, and both import it.

Nothing in this module imports FastAPI, ADK, Gemini or any third-party package:
it is plain policy over ``agent.catalog``, ``agent.tools`` and the stdlib-only
core. Errors are raised as ordinary exceptions; each front door translates them
into its own vocabulary (an HTTP status, an MCP tool error).
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from agent import catalog
from agent.tools import PurpleTeamSession
from core.verdict_stream import GENESIS_HASH
from tools.velociraptor.adapter import Transport

# The single-operator investigator's catalog identity. Every front door that
# drives list_available_hunts / run_hunt / adjudicate is authorized as this
# contract (or as a contract that is a superset of it), over these data classes.
INVESTIGATOR_AGENT = "vigia_purple_team"
INVESTIGATOR_DATA_CLASSES = ["endpoint_telemetry", "persistence_artifacts",
                             "sealed_verdicts"]


class InvestigationError(RuntimeError):
    """A hunt could not be collected or a window could not be adjudicated.

    The front door decides how to surface it; it never becomes a verdict."""


def authorize(department: str, *, agent_name: str = INVESTIGATOR_AGENT,
              data_classes=None) -> dict:
    """Ask the catalog whether ``department`` may drive the investigator.

    Raises ``PermissionError`` (``catalog.NotPublishedError`` /
    ``catalog.ClearanceError``) on refusal. Identity resolution — whether the
    department is verified or merely asserted — is the caller's job; this only
    asks the catalog the question."""
    return catalog.authorize(
        agent_name, department=department,
        data_classes=INVESTIGATOR_DATA_CLASSES if data_classes is None
        else data_classes)


def default_hunt_groups(scenario: str) -> list[list[str]]:
    """The curated hunt grouping used when a caller does not name one.

    pslist + netstat always share a window so the cross-artifact fracture (a
    network beacon that predates its own process) lands in the same case."""
    if scenario == "attack":
        return [["pslist", "netstat"]]
    if scenario == "insufficient":
        return [["pslist"]]
    return [["pslist", "netstat"], ["process_creation_evtx"]]


def chain_position(case: dict) -> tuple[int, str]:
    """Where the next sealed entry of ``case`` goes: (sequence, prev hash)."""
    entries = case.get("entries") or []
    if not entries:
        return 0, GENESIS_HASH
    return len(entries), entries[-1]["entry_hash"]


def session_for_case(case: dict, transport: Transport, *, out_dir: str | Path,
                     source: str = "replay", time_base: Optional[str] = None,
                     enricher=None) -> PurpleTeamSession:
    """Build a session that CONTINUES the case's sealed chain: it starts at the
    case's next sequence number and previous seal, so appending this run keeps
    the whole case one unbroken tamper-evident record."""
    start_seq, start_prev = chain_position(case)
    return PurpleTeamSession(
        transport,
        case_id=case["case_id"],
        host=case.get("host", {}),
        examiner_id=case["examiner_id"],
        out_dir=out_dir,
        source=source,
        time_base=time_base,
        start_sequence=start_seq,
        start_prev_hash=start_prev,
        enricher=enricher,
    )


def run_hunt_groups(session: PurpleTeamSession,
                    hunt_groups: list[list[str]]) -> list[dict]:
    """Collect one sealed window per hunt group and adjudicate each.

    Deterministic: no model is involved. Stops at the first failure and raises
    ``InvestigationError``; verdicts already sealed before the failure remain
    in ``session._entries`` (a seal is never rolled back)."""
    verdicts = []
    for group in hunt_groups:
        summary = session.run_hunt(group, reason="scripted investigation")
        if "error" in summary:
            raise InvestigationError(summary["error"])
        verdict = session.adjudicate(summary["window_id"])
        if "error" in verdict:
            raise InvestigationError(verdict["error"])
        verdicts.append(verdict)
    return verdicts
