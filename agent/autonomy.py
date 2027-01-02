"""The autonomous cycle: the fleet working a case with nobody watching.

Before this module, annaconda's autonomy and its agency were separate things.
``/tasks/sweep`` ran a hard-coded collection on every open case on a cron — a
script, with no agent and no decision in it — while the agents only ever moved
when a human typed a prompt. Neither half was what an autonomous fleet is.

Here they meet. A cycle is one wake-up on one case:

    read the mission memory  →  decide  →  task specialists  →  write back
                                   ▲                                │
                                   └──── schedule the next wake-up ─┘

The commander decides *what to investigate, whom to task, when to look again,
when a human is needed, and when to stop*. It cannot decide what the evidence
means: it holds no collection tool and no adjudication tool of its own — only
the authority to task the specialists that hold them, through the enterprise
catalog, which refuses a tasking the commander's department is not published
for. The verdict still comes from the deterministic core, already sealed, and
the commander reports it as returned.

So the fleet gains real agency over the investigation and none at all over the
adjudication — which is the whole architecture, now running unattended.

Honest degradation: when no model is reachable (no credentials, offline, CI)
the cycle runs a **deterministic planner** instead, and says so in its result
(``planner: "deterministic-fallback"``). The fallback makes the same *kind* of
decisions from rules, so the service keeps working and the tests stay offline —
but it is never reported as agent reasoning.
"""

from __future__ import annotations

import logging
import re
from copy import deepcopy
from typing import Optional

from agent import catalog, llm_provider, mission as mem
from agent._tracing import annotate, span
from agent.fleet import approved_tools
from agent.registry import REGISTRY_VERSION, UnapprovedAgentError, require_approved
from agent.tools import PurpleTeamSession
from agent.turns import final_text

log = logging.getLogger("annaconda.autonomy")

# The commander runs as incident response: the one department published to task
# the collectors *and* to request adjudication from forensics. Run it as "soc"
# and the catalog refuses the adjudication — least privilege, demonstrable.
COMMANDER_DEPARTMENT = "incident-response"

COMMANDER_NAME = "fleet-commander"

# Which specialist collects what. The commander names a specialist; the data
# class it will touch is fixed here, not chosen by the model.
_HUNTERS = {
    "windows-hunter": {
        "tool": "survey_running_state",
        "data_classes": ["endpoint_telemetry"],
        "collects": "running processes and their network connections",
        "hunts": ["pslist", "netstat"],
    },
    "persistence-agent": {
        "tool": "survey_persistence",
        "data_classes": ["persistence_artifacts"],
        "collects": "scheduled tasks and process-creation logs",
        "hunts": ["scheduled_tasks", "process_creation_evtx"],
    },
}

INSTRUCTION = """\
You are the fleet commander in annaconda's forensic fleet, working one case \
autonomously. No human is watching this cycle: whatever you decide is what \
happens, and whatever you record is what the next cycle — possibly days from \
now — will know.

Start by calling read_mission_brief. It tells you what earlier cycles already \
did: which lines of inquiry are open, which collections were already run (do \
not repeat them without a reason), what questions are unresolved, and the \
sealed status of the case so far.

Then work the case:
- Task a specialist to collect what you actually need. task_hunter takes \
'windows-hunter' (running process and network state) or 'persistence-agent' \
(scheduled tasks and execution logs). You cannot collect anything yourself.
- Send each frozen window to request_adjudication. The verdict comes back \
SEALED from the deterministic engine. You cannot change it, argue with it, or \
substitute your own reading of the evidence — report it exactly as returned.
- Record what you are thinking: open_line_of_inquiry when you form a \
hypothesis, settle_line_of_inquiry when a sealed result supports or refutes \
one. This memory is the only thing that survives to the next cycle.
- Decide when to look again: schedule_next_cycle. A quiet benign host earns a \
long interval; an unresolved lead a short one. Say why. Weigh the case's SEALED \
record, not only the window you just adjudicated: a host whose history contains \
a malicious verdict is still a compromised host even when a later window looks \
clean, and it earns a short interval.
- escalate_to_human when the case needs a person — a malicious verdict, or a \
question you cannot resolve by collecting more. Say what they should check.
- stand_down when there is nothing left worth doing on a cron. An agent that \
cannot stop is a loop, not an investigator.

End every cycle having either scheduled the next one, escalated, or stood \
down — never leave the case with no decision about its future.

Absolute rules: verdicts, scores, MITRE techniques and hashes come only from \
request_adjudication and are final. Never invent one. If a tool refuses you \
(the catalog may say your department cannot task an agent), report the refusal \
plainly — do not try to work around it.
"""


def sealed_verdicts(session: PurpleTeamSession) -> list:
    """What this session actually sealed, read from the investigation's own
    audit trail. The single source for any claim about a verdict."""
    return [deepcopy(e["detail"]) for e in session.audit_trail
            if e["action"] == "adjudicate" and "verdict_state" in e["detail"]]


# How closely a host whose sealed record is malicious must be re-checked. The
# fleet may choose any interval up to this on such a case; it may not park it.
COMPROMISED_MAX_INTERVAL_H = 2

# The same discipline for a host the engine could not conclude on. ABSTAIN was
# the only state with no exit (red-team A-4): MALICE escalated at once, BENIGN
# stood down after three cycles, and ABSTAIN looped forever — no escalation, no
# interval ceiling, and stand_down permitted, so a host whose analyzers were
# disabled could be parked for a month or closed outright. "We could not tell"
# is a finding about our visibility, not a quiet host.
UNRESOLVED_MAX_INTERVAL_H = 12

# After this many cycles still unable to conclude, a person decides whether to
# collect differently or accept the gap. The fleet does not get to keep trying
# forever without saying so.
ABSTAIN_ESCALATION_CYCLES = 3


def is_compromised(session: PurpleTeamSession, case: dict) -> bool:
    """Whether the SEALED record says this host is compromised.

    Read only from adjudicated sources — the case's worst verdict, which the
    case store computes from its sealed chain, and what this session sealed.
    Never from mission memory, which the agent writes.
    """
    worst = (case or {}).get("worst_verdict") or ""
    if worst.startswith("MALICE") or worst == "ESCALATE":
        return True
    return any(v.get("verdict_state", "").startswith("MALICE")
               for v in sealed_verdicts(session))


def is_unresolved(session: PurpleTeamSession, case: dict) -> bool:
    """Whether the SEALED record says this host could not be concluded on.

    Read only from adjudicated sources, exactly like ``is_compromised``: the
    case's worst verdict and what this session sealed. Never from mission
    memory, which the agent writes.
    """
    if any(v.get("verdict_state", "").startswith("ABSTAIN")
           for v in sealed_verdicts(session)):
        return True
    # The case's own record of a gap that is still open. Deliberately not
    # `worst_verdict.startswith("ABSTAIN")`: worst_verdict is the worst EVER
    # seen, so testing it would trap a case that genuinely re-collected and
    # concluded — one absorbing state traded for another. The open question is
    # the live signal, and the case store resolves it when a later run
    # concludes.
    question = (case or {}).get("open_question")
    if isinstance(question, dict) and question.get("state") and not question.get(
            "resolved"):
        return True
    return False


def commander_tools(session: PurpleTeamSession, case: dict, mission: dict,
                    *, department: str = COMMANDER_DEPARTMENT,
                    log_sink: Optional[list] = None) -> list:
    """The commander's tool contract: delegation and memory, nothing else.

    Deliberately absent: any tool that collects evidence or adjudicates it.
    The commander reaches those only through ``task_hunter`` and
    ``request_adjudication``, each of which asks the catalog for permission
    first — so authority is checked at the boundary, on every call.
    """
    catalog.authorize(COMMANDER_NAME, department=department, data_classes=["case_memory"])
    events = log_sink if log_sink is not None else []

    def _delegate(role, data_classes):
        if role not in catalog.publication(COMMANDER_NAME)["delegates_to"]:
            raise catalog.NotPublishedError(f"commander cannot delegate to {role!r}")
        catalog.authorize(role, department=department, data_classes=data_classes)
        return approved_tools(role, session)

    def _note(role: str, action: str, **detail):
        events.append({"role": role, "action": action, **detail})

    def read_mission_brief() -> dict:
        """Read what earlier cycles of this investigation already established:
        open lines of inquiry, collections already run, unresolved questions,
        the plan the last cycle left, and the case's sealed status."""
        out = mem.brief(mission, case=case)
        _note(COMMANDER_NAME, "read_mission_brief",
              cycles_so_far=out["cycles_so_far"],
              open_lines=len(out["open_hypotheses"]))
        return deepcopy(out)

    def task_hunter(specialist: str, reason: str) -> dict:
        """Task a collection specialist to freeze a sealed evidence window.

        ``specialist`` must be 'windows-hunter' (running processes and network
        connections) or 'persistence-agent' (scheduled tasks and execution
        logs). ``reason`` is your investigative purpose, recorded in the case's
        memory. Returns a summary of the frozen window including its
        window_id — not a verdict. Call request_adjudication for that.
        """
        spec = _HUNTERS.get(specialist)
        if spec is None:
            return {"error": f"unknown specialist {specialist!r}; "
                             f"available: {sorted(_HUNTERS)}"}
        with span(f"{specialist}.collect", **{"fleet.role": specialist,
                                              "fleet.department": department,
                                              "fleet.reason": reason}) as sp:
            try:
                tools = _delegate(specialist, spec["data_classes"])
            except PermissionError as exc:
                annotate(sp, **{"catalog.refused": True,
                                "catalog.reason": str(exc)})
                _note(specialist, "refused_by_catalog", detail=str(exc))
                return {"error": f"catalog refused this tasking: {exc}"}

            summary = tools[spec["tool"]](reason)
            if "error" in summary:
                annotate(sp, **{"collect.failed": True})
                _note(specialist, "collect_failed", detail=summary["error"])
                return summary
            annotate(sp, **{"window.id": summary["window_id"],
                            "window.artifacts": summary.get("artifacts")})
        mem.record_collection(mission, actor=specialist, hunts=spec["hunts"],
                              reason=reason, window_id=summary["window_id"])
        _note(specialist, "collect", window_id=summary["window_id"],
              artifacts=summary.get("artifacts"), reason=reason)
        return summary

    def request_adjudication(window_id: str) -> dict:
        """Ask the correlator to adjudicate a frozen window into a SEALED
        verdict from the deterministic engine. The result is final: report the
        verdict state, score and MITRE techniques exactly as returned."""
        with span("correlator.adjudicate", **{"fleet.role": "correlator",
                                              "fleet.department": department,
                                              "window.id": window_id}) as sp:
            try:
                tools = _delegate("correlator", ["endpoint_telemetry",
                                                 "persistence_artifacts", "sealed_verdicts"])
            except PermissionError as exc:
                annotate(sp, **{"catalog.refused": True,
                                "catalog.reason": str(exc)})
                _note("correlator", "refused_by_catalog", detail=str(exc))
                return {"error": f"catalog refused this tasking: {exc}"}

            verdict = tools["adjudicate_window"](window_id)
            if "error" in verdict:
                annotate(sp, **{"adjudicate.failed": True})
                _note("correlator", "adjudicate_failed", detail=verdict["error"])
                return deepcopy(verdict)
            annotate(sp, **{"verdict.state": verdict["verdict_state"],
                            "verdict.sealed": True,
                            "verdict.entry_hash": verdict.get("entry_hash"),
                            "verdict.mitre": ",".join(
                                verdict.get("mitre_techniques", []))})
        _note("correlator", "adjudicate", window_id=window_id,
              verdict_state=verdict["verdict_state"],
              mitre_techniques=verdict.get("mitre_techniques", []))
        return deepcopy(verdict)

    def open_line_of_inquiry(text: str) -> dict:
        """Record a hypothesis you intend to pursue, so a later cycle knows it
        is open. Returns the hypothesis with the id used to settle it."""
        try:
            h = mem.add_hypothesis(mission, actor=COMMANDER_NAME, text=text)
        except mem.MissionError as exc:
            return {"error": str(exc)}
        _note(COMMANDER_NAME, "open_line_of_inquiry", id=h["id"], text=h["text"])
        return deepcopy(h)

    def settle_line_of_inquiry(hypothesis_id: str, status: str,
                               rationale: str) -> dict:
        """Close a hypothesis: status must be 'supported' or 'refuted', with
        the reasoning that settled it. Refuted lines are kept, not deleted —
        the discarded ground is what a later examiner needs."""
        try:
            h = mem.update_hypothesis(mission, actor=COMMANDER_NAME,
                                      hypothesis_id=hypothesis_id,
                                      status=status, rationale=rationale)
        except mem.MissionError as exc:
            return {"error": str(exc)}
        _note(COMMANDER_NAME, "settle_line_of_inquiry", id=h["id"],
              status=h["status"], rationale=h["rationale"])
        return deepcopy(h)

    def schedule_next_cycle(action: str, in_hours: int, why: str) -> dict:
        """Set when this case should be worked again and what to do then.
        ``in_hours`` is 1 to 720. The sweep will not touch this case before
        then — this is how the fleet paces itself across weeks."""
        bounded = isinstance(in_hours, int) and not isinstance(in_hours, bool)
        if (bounded and in_hours > UNRESOLVED_MAX_INTERVAL_H
                and not is_compromised(session, case)
                and is_unresolved(session, case)):
            _note(COMMANDER_NAME, "schedule_refused",
                  detail=f"{in_hours}h on a host the engine could not conclude "
                         f"on")
            return {"error": f"this host's sealed record is unresolved (the "
                             f"engine could not conclude), so it cannot be "
                             f"scheduled more than "
                             f"{UNRESOLVED_MAX_INTERVAL_H}h out; choose a "
                             f"shorter interval or collect what is missing"}
        if (bounded and in_hours > COMPROMISED_MAX_INTERVAL_H
                and is_compromised(session, case)):
            # Structural, not advisory. The instruction asks the commander to
            # weigh the sealed record; this makes parking a host the engine
            # adjudicated malicious impossible rather than discouraged.
            _note(COMMANDER_NAME, "schedule_refused",
                  detail=f"{in_hours}h on a host whose sealed record is "
                         f"malicious")
            return {"error": f"this host's sealed record is malicious, so it "
                             f"cannot be scheduled more than "
                             f"{COMPROMISED_MAX_INTERVAL_H}h out; choose a "
                             f"shorter interval"}
        try:
            plan = mem.schedule_next_action(mission, actor=COMMANDER_NAME,
                                            action=action, in_hours=in_hours,
                                            why=why)
        except mem.MissionError as exc:
            return {"error": str(exc)}
        _note(COMMANDER_NAME, "schedule_next_cycle", due_utc=plan["due_utc"],
              planned=plan["action"], why=plan["why"])
        return deepcopy(plan)

    def escalate_to_human(why: str, what_to_check: str) -> dict:
        """Hand this case to a human examiner, with the reasoning that made it
        necessary and what they should look at first."""
        with span("commander.escalate", **{"fleet.role": COMMANDER_NAME}) as sp:
            try:
                esc = mem.escalate(mission, actor=COMMANDER_NAME, why=why,
                                   what_to_check=what_to_check,
                                   # Read from the adjudicated record, not from
                                   # the caller: the agent has no way to state,
                                   # inflate or hide what was actually sealed.
                                   sealed_basis=sealed_verdicts(session))
            except mem.MissionError as exc:
                return {"error": str(exc)}
            annotate(sp, **{
                "escalation.unsupported_by_seal": esc["unsupported_by_seal"],
                "escalation.unsealed_claims": ",".join(
                    esc["unsealed_verdict_claims"])})
        _note(COMMANDER_NAME, "escalate_to_human", why=esc["why"],
              what_to_check=esc["what_to_check"],
              unsupported_by_seal=esc["unsupported_by_seal"],
              unsealed_verdict_claims=esc["unsealed_verdict_claims"])
        return deepcopy(esc)

    def stand_down(rationale: str) -> dict:
        """Stop scheduling autonomous cycles on this case. The sealed record and
        the case's status are untouched; a human can always reopen it."""
        if is_compromised(session, case):
            _note(COMMANDER_NAME, "stand_down_refused",
                  detail="the sealed record of this host is malicious")
            return {"error": "this host's sealed record is malicious — the "
                             "fleet does not stop watching it. Escalate to a "
                             "human instead, and schedule a short interval."}
        if is_unresolved(session, case):
            # Standing down here would turn "we could not observe it" into "it
            # was not there" — the case stops being due forever, and the last
            # thing its record says is that the engine could not conclude.
            _note(COMMANDER_NAME, "stand_down_refused",
                  detail="the sealed record of this host is unresolved")
            return {"error": "this host's sealed record is unresolved — the "
                             "engine could not conclude, which is a gap in what "
                             "we saw, not a clean bill of health. Collect what "
                             "is missing, or escalate so a person decides."}
        try:
            sd = mem.stand_down(mission, actor=COMMANDER_NAME, rationale=rationale)
        except mem.MissionError as exc:
            return {"error": str(exc)}
        _note(COMMANDER_NAME, "stand_down", rationale=sd["rationale"])
        return deepcopy(sd)

    tools = [read_mission_brief, task_hunter, request_adjudication,
             open_line_of_inquiry, settle_line_of_inquiry, schedule_next_cycle,
             escalate_to_human, stand_down]
    return tools


def _approved_commander_tools(session, case, mission, *, department, log_sink):
    tools = commander_tools(session, case, mission, department=department, log_sink=log_sink)
    require_approved(COMMANDER_NAME, REGISTRY_VERSION, [t.__name__ for t in tools])
    return tools


def build_commander(session: PurpleTeamSession, case: dict, mission: dict, *,
                    department: str = COMMANDER_DEPARTMENT,
                    log_sink: Optional[list] = None, model=None):
    """Build the commander as a real ADK agent, gated by the sealed registry."""
    from google.adk.agents import Agent
    from agent.llm_provider import agent_model

    tools = _approved_commander_tools(session, case, mission, department=department,
                                      log_sink=log_sink)
    return Agent(
        name="vigia_fleet_commander",
        model=agent_model(model),
        description=("annaconda fleet · commander: works a case autonomously, "
                     "tasking the specialists and carrying the investigation's "
                     "memory across cycles."),
        instruction=INSTRUCTION,
        tools=tools,
    )


def model_reachable() -> bool:
    """Whether an agent turn can even be attempted. Checked rather than assumed
    so a cron on a machine with no credentials degrades instead of erroring
    every hour. Provider-aware: Gemini credentials, or a complete
    OpenAI-compatible configuration (agent/llm_provider.py)."""
    return llm_provider.reachable()


def plan_deterministically(session: PurpleTeamSession, case: dict,
                           mission: dict, *,
                           department: str = COMMANDER_DEPARTMENT,
                           log_sink: Optional[list] = None) -> None:
    """The fallback planner: same decisions, made by rules instead of a model.

    It exists so an unattended cycle still does something defensible when no
    model is reachable — and so the whole autonomous path is testable offline.
    Its output is labelled ``deterministic-fallback`` and must never be
    presented as agent reasoning.
    """
    tools = {t.__name__: t for t in
             _approved_commander_tools(session, case, mission, department=department,
                             log_sink=log_sink)}
    brief = tools["read_mission_brief"]()

    collected = {tuple(t["hunts"]) for t in mission.get("tried_hunts", [])}
    # Pursue something not yet tried; if both surfaces are covered, revisit the
    # running state (a beacon that was quiet last cycle may not be quiet now).
    for specialist, spec in _HUNTERS.items():
        if tuple(sorted(spec["hunts"])) not in collected:
            target = specialist
            break
    else:
        target = "windows-hunter"

    reason = ("first look at this host" if not collected
              else f"cycle {mission['cycles']}: surface not yet covered"
              if target != "windows-hunter"
              else f"cycle {mission['cycles']}: re-checking running state")
    summary = tools["task_hunter"](target, reason)

    verdict = None
    if "error" not in summary:
        verdict = tools["request_adjudication"](summary["window_id"])
        if "error" in verdict:
            verdict = None
    else:
        # A collection that failed is a finding, not a quiet host. Saying
        # nothing here would let the next cycle read "no open lead" and treat
        # an endpoint it could not see as one it saw and found clean.
        mem.note_open_question(
            mission, actor=COMMANDER_NAME,
            question=f"{target} could not collect from this host: "
                     f"{summary['error']}",
            what_would_resolve="a successful collection of the same surface, "
                               "or confirmation that the artifact is "
                               "unavailable on this endpoint")
        tools["schedule_next_cycle"](
            action=f"retry the {target} collection",
            in_hours=2,
            why="the last collection failed, so this host is unobserved — not "
                "observed and quiet")
        return

    state = (verdict or {}).get("verdict_state", "")
    unresolved = brief.get("unresolved_questions", [])
    # The case's sealed record, not just this cycle's window. A host whose
    # history contains MALICE stays a compromised host even when a later
    # window — the persistence surface, say — adjudicates to nothing alarming.
    # Reading only the current verdict scheduled such a case as "quiet" for 24
    # hours; that is the same downgrade the case store already refuses to make.
    history = brief.get("sealed_worst_verdict") or ""
    compromised = history.startswith("MALICE") or history == "ESCALATE"

    if state.startswith("MALICE"):
        tools["escalate_to_human"](
            why=f"the sealed engine adjudicated {state} on this host",
            what_to_check=("confirm containment, then review the sealed chain "
                           "and the MITRE techniques the engine returned"))
        tools["schedule_next_cycle"](
            action="re-collect running state to watch for further activity",
            in_hours=1,
            why="a host under an adjudicated malicious verdict is watched closely "
                "until a human takes it over")
    elif compromised:
        tools["schedule_next_cycle"](
            action="re-collect running state to watch for further activity",
            in_hours=1,
            why=f"this window adjudicated {state or 'nothing'}, but the case's "
                f"sealed record is {history} — a compromised host is not quiet "
                f"because one later window looked clean")
    elif state.startswith("ABSTAIN") or unresolved:
        tools["schedule_next_cycle"](
            action="collect the surface not yet covered and adjudicate it",
            in_hours=6,
            why="the case has an unresolved question; a later collection may "
                "close it")
    elif state.startswith("BENIGN") and mission["cycles"] >= 3:
        tools["stand_down"](
            rationale=f"{mission['cycles']} cycles have adjudicated benign with "
                      f"no unresolved question; further cron collection would "
                      f"add cost, not evidence")
    else:
        tools["schedule_next_cycle"](
            action="routine re-collection of running state",
            in_hours=24,
            why="no open lead; a quiet host earns a long interval")


def raise_unescalated_malice(session: PurpleTeamSession, mission: dict,
                             events: list) -> list:
    """A malicious verdict reaches a human because the ENGINE reached it.

    Not because the commander chose to say so: the planner escalates, an agent
    might not, and a cycle that seals MALICE and tells nobody is the failure
    this whole system exists to prevent. Raised here, from the sealed record,
    with the basis attached mechanically — the agent cannot state, inflate or
    hide it.

    The condition is per-verdict (red-team A-2). Gating on "is any escalation
    still open" made the guarantee suppressible by call order alone: the
    commander raising any escalation before adjudicating left one open, the
    check read "already handled", and the sealed MALICE verdict reached nobody.
    Every malicious verdict this cycle sealed that no escalation yet cites is
    escalated; one already cited is not re-raised.

    Returns the verdicts it escalated (empty when there was nothing new to say).
    """
    uncovered = [
        v for v in sealed_verdicts(session)
        if v.get("verdict_state", "").startswith("MALICE")
        and not mem.escalation_covers_verdict(mission, v.get("entry_hash"))
    ]
    if not uncovered:
        return []
    states = ", ".join(sorted({v["verdict_state"] for v in uncovered}))
    mem.escalate(
        mission, actor="engine",
        why=f"the sealed engine adjudicated {states} on this host and the "
            f"cycle closed without escalating it",
        what_to_check="confirm containment, then review the sealed chain and "
                      "the MITRE techniques the engine returned",
        sealed_basis=uncovered)
    events.append({"role": "engine", "action": "escalate_to_human",
                   "why": f"sealed {states}; the cycle closed without "
                          f"escalating it",
                   "what_to_check": "confirm containment",
                   "unsupported_by_seal": False,
                   "unsealed_verdict_claims": []})
    return uncovered


def raise_unresolved_abstain(session: PurpleTeamSession, case: dict,
                             mission: dict, events: list) -> list:
    """After enough cycles that could not conclude, a person decides.

    ABSTAIN is the engine being honest about what it could not see, and it was
    the one state with no route to a human (red-team A-4): a host sealing
    ABSTAIN_* every cycle looped indefinitely, raising nothing. Left alone that
    is how "we did not observe X" quietly becomes "X was not there" — the case
    ages, the queue shows it, and nobody is ever asked to decide whether the
    gap can be closed or must be accepted.

    Raised from the sealed record, with the basis attached mechanically, like
    every other escalation the engine makes. Not raised again while a person
    still has an unhandled report of the same gap in front of them.
    """
    if mission.get("cycles", 0) < ABSTAIN_ESCALATION_CYCLES:
        return []
    if not is_unresolved(session, case):
        return []
    if mem.has_open_escalation_for_state(mission, "ABSTAIN"):
        return []
    abstained = [v for v in sealed_verdicts(session)
                 if v.get("verdict_state", "").startswith("ABSTAIN")]
    if not abstained:
        return []
    states = ", ".join(sorted({v["verdict_state"] for v in abstained}))
    mem.escalate(
        mission, actor="engine",
        why=f"the sealed engine has been unable to conclude on this host for "
            f"{mission['cycles']} cycles (latest: {states}) — this is a gap in "
            f"what was collected, not a quiet host",
        what_to_check="decide whether the missing evidence can be collected "
                      "another way, or whether this gap is accepted and "
                      "recorded as such",
        sealed_basis=abstained)
    events.append({"role": "engine", "action": "escalate_to_human",
                   "why": f"{mission['cycles']} cycles sealed {states}; the "
                          f"engine still cannot conclude",
                   "what_to_check": "close the collection gap or accept it",
                   "unsupported_by_seal": False,
                   "unsealed_verdict_claims": []})
    return abstained


def _recover_turn(session, case, mission, department, events, start):
    """Finish frozen work in order through the same catalog-gated tools."""
    tools = {t.__name__: t for t in _approved_commander_tools(
        session, case, mission, department=department, log_sink=events)}
    expected = max(start, session.next_adjudication)
    for wid, window in session._windows.items():
        if window["sequence"] < expected:
            continue
        outcome = tools["request_adjudication"](wid)
        if "error" in outcome:
            mem.note_open_question(
                mission, actor=COMMANDER_NAME,
                question="An interrupted collection is still unadjudicated.",
                what_would_resolve="Review the pending window with an authorized correlator.")
            break
    sealed = max(0, session.next_adjudication - start)
    pending = session._seq - start - sealed
    mem.record(mission, actor=COMMANDER_NAME, action="interrupted_turn",
               detail={"sealed": sealed, "pending": pending})
    events.append({"role": COMMANDER_NAME, "action": "interrupted_turn",
                   "sealed": sealed, "pending": pending})
    tools["schedule_next_cycle"]("review interrupted cycle", 1,
                                 "Model stopped after collection; review recorded work.")


def _enforce_final_schedule(mission, events, limit):
    """A plan made before adjudication must still fit the final sealed record."""
    plan = mission.get("next_action") or {}
    if not mission.get("standing_down") and plan.get("in_hours", 0) <= limit:
        return
    if mission.get("standing_down"):
        mission["standing_down"] = None
        mem.record(mission, actor="engine", action="resume_monitoring",
                   detail={"reason": "sealed record requires further review"})
    mem.schedule_next_action(mission, actor="engine", action="re-assess this case",
                             in_hours=limit, why="The final sealed record requires follow-up.")
    events.append({"role": "engine", "action": "schedule_corrected", "in_hours": limit})


async def run_cycle(session: PurpleTeamSession, case: dict, *,
                    department: str = COMMANDER_DEPARTMENT,
                    trigger: str = "scheduler",
                    principal: Optional[dict] = None,
                    force: bool = False, model=None) -> dict:
    """Work one case for one cycle, unattended.

    Returns what happened, including which planner ran. A case that is not yet
    due is skipped without opening a cycle — that is the point of the fleet
    pacing itself: most wake-ups on most cases should do nothing.
    """
    # The delegator itself is a tasking. Until this check existed, the catalog
    # authorized what the commander DELEGATED and never the commander
    # (red-team A-9), so a department the fleet-commander is not published to —
    # 'training', 'compliance' — opened cycles and wrote the case's memory, a
    # data class it holds no clearance for. Checked before the due test, so a
    # refused department cannot even learn whether a case is due.
    catalog.authorize(COMMANDER_NAME, department=department,
                      data_classes=catalog.publication(
                          COMMANDER_NAME)["data_classes"])

    mission = mem.attach(case)
    if not force and not mem.is_due(mission):
        return {"acted": False, "reason": "not due", "case_id": case["case_id"],
                "next_action": mission.get("next_action"),
                "standing_down": mission.get("standing_down") is not None}

    # Who asked for this cycle, and whether we actually know — sealed into the
    # journal, so a case's record answers "who ran this, and was that verified"
    # months later.
    mem.begin_cycle(mission, actor=COMMANDER_NAME, trigger=trigger,
                    principal=principal)
    events: list = []
    planner = "deterministic-fallback"
    narration = None
    error = None

    cycle_span = span("fleet.cycle", **{
        "case.id": case["case_id"],
        "cycle.number": mission["cycles"],
        "cycle.trigger": trigger,
        "fleet.department": department,
        "principal.authenticated": bool((principal or {}).get("authenticated")),
    })
    start = session._seq
    with cycle_span as root:
        # An explicitly supplied model is used whatever the environment says:
        # the credential check exists for the cron on a machine that may have
        # none, and a caller that handed us a model has already answered that.
        if model is not None or model_reachable():
            try:
                narration = await _run_commander_turn(
                    session, case, mission, department=department,
                    log_sink=events, model=model)
                planner = llm_provider.planner_label(model)
            except (UnapprovedAgentError, PermissionError):
                # A policy refusal must never be retried as a provider outage.
                raise
            except Exception as exc:  # noqa: BLE001
                # An unattended cycle must not die because the model was
                # unreachable, rate limited, or refused. Fall back, and record
                # that it fell back — silence would look like agent reasoning.
                # Provider exceptions may contain request bodies or credentials.
                status = re.search(r"\b[45][0-9]{2}\b", str(exc))
                error = "model turn failed" + (f" ({status[0]})" if status else "")
                log.warning("commander turn failed on case %s (%s)",
                            case.get("case_id"), error)
                events.append({"role": COMMANDER_NAME,
                               "action": "agent_turn_failed",
                               "detail": error})

        if planner == "deterministic-fallback":
            if session._seq > start:
                _recover_turn(session, case, mission, department, events, start)
            else:
                plan_deterministically(session, case, mission,
                                       department=department, log_sink=events)

        compromised = is_compromised(session, case)

        if compromised:
            _enforce_final_schedule(mission, events, COMPROMISED_MAX_INTERVAL_H)
        elif is_unresolved(session, case):
            _enforce_final_schedule(mission, events, UNRESOLVED_MAX_INTERVAL_H)
        raise_unescalated_malice(session, mission, events)
        raise_unresolved_abstain(session, case, mission, events)

        # A cycle that ended with no decision about the case's future would
        # strand it: the sweep would revisit it every tick forever. Close that
        # hole here rather than trusting the planner to have done it.
        #
        # The condition is "is this case still due?", not "is the plan absent?".
        # A cycle that left the previous, already past-due plan untouched used
        # to slip through — and since is_due stays True, every wake-up ran a
        # full Gemini cycle on that case, for as long as it existed.
        if (not mission.get("standing_down")
                and (mission.get("next_action") is None or mem.is_due(mission))):
            default_hours = (COMPROMISED_MAX_INTERVAL_H if compromised else
                             UNRESOLVED_MAX_INTERVAL_H
                             if is_unresolved(session, case) else 24)
            mem.schedule_next_action(
                mission, actor=COMMANDER_NAME,
                action="re-assess this case",
                in_hours=default_hours,
                why=("this host's sealed record is malicious, so the default "
                     "interval is short" if compromised else
                     "the cycle ended without setting its own next step; a "
                     "default interval is applied so the case is neither "
                     "stranded nor revisited every tick"))
            events.append({"role": COMMANDER_NAME,
                           "action": "default_schedule_applied",
                           "detail": f"the cycle set no next step; applied "
                                     f"{default_hours}h"})

        annotate(root, **{
            "cycle.planner": planner,
            "cycle.sealed_verdicts": len(sealed_verdicts(session)),
            "cycle.escalated": mission.get("escalation") is not None,
            "cycle.standing_down": mission.get("standing_down") is not None,
        })

    verdicts = sealed_verdicts(session)
    # The narration is the agent's own words about a cycle it just ran. It is
    # stored beside the sealed record, never inside it — and checked against it
    # mechanically, so a cycle that sealed nothing cannot report a verdict.
    invented = mem.unsealed_verdict_claims(
        narration or "", [v["verdict_state"] for v in verdicts])
    if invented:
        events.append({"role": COMMANDER_NAME, "action": "narration_unsupported",
                       "detail": f"the narration names {', '.join(invented)}, "
                                 f"which this cycle did not seal"})
    return {
        "acted": True,
        "case_id": case["case_id"],
        "cycle": mission["cycles"],
        "planner": planner,
        "planner_error": error,
        "department": department,
        "principal": principal,
        "fleet_log": events,
        "verdicts": verdicts,
        "narration": narration,
        "unsealed_verdict_claims": invented,
        "next_action": mission.get("next_action"),
        "escalation": mission.get("escalation"),
        "standing_down": mission.get("standing_down"),
        "memory": mem.verify_mission(mission),
    }


async def _run_commander_turn(session: PurpleTeamSession, case: dict,
                              mission: dict, *, department: str,
                              log_sink: list, model=None) -> str:
    from google.adk.runners import InMemoryRunner
    from google.genai import types

    commander = build_commander(session, case, mission, department=department,
                                log_sink=log_sink, model=model)
    app_name = "vigia_fleet_commander"
    runner = InMemoryRunner(agent=commander, app_name=app_name)
    await runner.session_service.create_session(
        app_name=app_name, user_id="fleet", session_id=case["case_id"])
    prompt = (
        f"Autonomous cycle {mission['cycles']} on case {case['case_id']} "
        f"(host {case.get('host', {}).get('hostname', 'unknown')}). No human is "
        f"watching. Read the mission brief first, then work the case and leave "
        f"it with a decision about its future.")
    message = types.Content(role="user", parts=[types.Part(text=prompt)])
    return await final_text(runner.run_async(
        user_id="fleet", session_id=case["case_id"], new_message=message))
