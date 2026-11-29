"""Standalone MCP investigator: any MCP client, any model, one sealed case.

Where ``service/mcp_server.py`` is a read-only bridge over a running service,
this is a separate capability plane that can *write*: it collects evidence
windows and seals verdicts into a case's chain. It runs with no HTTP service,
no Google package and no network — a local process over stdio — so an
examiner can drive an investigation from any MCP-capable client (Claude
Desktop, Claude Code, Cursor, a local model behind an MCP client, ...).

The two planes are separate on purpose (same posture as zaynor's ADR 0001):
most MCP clients grant permission per *server*, so a client trusted to read
should not thereby be trusted to seal. Enable this server only where writing
is intended.

What the model can and cannot do
--------------------------------
The model chooses *what to investigate* (which curated hunts, and why) and
puts the sealed result into words. It cannot:

- pass a score, a verdict state, a confidence, a MITRE technique or a hash to
  any tool (no tool has such a parameter — pinned by tests);
- author a query (hunts are named from the curated VQL registry only);
- choose the case, the examiner, the department or the evidence source: those
  are fixed by the operator on the command line when the process starts, so a
  prompt-injected model cannot redirect the investigation to another case.

The policy is not re-implemented here. The catalog gate, the chain
continuation and the session are ``agent/investigation.py`` — the same code the
HTTP service seals through — and persistence is ``FileCaseStore``, which
re-verifies the verdict chain and the mission memory on every load.

Honest limitations (also in the README)
---------------------------------------
- Identity is *asserted*: the department comes from the operator's command
  line, not from a verified token. It is recorded as asserted.
- The narration the client's model writes back to the user is outside this
  process: ``hallucination_guard`` cannot police it. Every adjudication returns
  the sealed state and entry hash so the reader can check any claim against
  the seal.
- Evidence source in this version: replay of a collected evidence directory
  (``--evidence-dir``). A live Velociraptor transport is not wired here yet.
- The catalog's residency check names the cloud deployment's region; it does
  not describe where a local process runs.
"""

from __future__ import annotations

import argparse
import contextlib
import functools
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from agent import investigation
from agent.registry import REGISTRY_VERSION, require_approved
from core.verdict_stream import verify_stream
from service.case_store import ConcurrentModificationError, FileCaseStore
from tools.velociraptor.adapter import MockTransport, Transport

AGENT_NAME = "vigia_mcp_investigator"
TOOL_NAMES = ("list_available_hunts", "run_hunt", "adjudicate",
              "synthesize_detection", "verify_chain")


class StartupRefused(RuntimeError):
    """The process refuses to serve: a gate said no, or the case is unsafe."""


def _quiet_stdout(fn):
    """Run a tool with stdout routed to stderr.

    stdio MCP carries JSON-RPC on stdout; a stray print anywhere below a tool
    (the core and its bridges log liberally) would corrupt the protocol
    silently. stderr is the client's log channel, so nothing is lost."""
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        with contextlib.redirect_stdout(sys.stderr):
            return fn(*args, **kwargs)
    return wrapper


class _CaseLock:
    """Exclusive per-case lock across processes (POSIX ``flock``).

    FileCaseStore serializes writers inside one process only; two MCP servers
    on the same case would both extend one sealed chain. Where ``fcntl`` is
    unavailable (Windows) the lock degrades and says so on stderr."""

    def __init__(self, path: Path):
        self.path = path
        self._fh = None
        self.enforced = False

    def acquire(self) -> None:
        try:
            import fcntl
        except ImportError:
            print(f"[mcp-investigator] WARNING: no fcntl on this platform; "
                  f"the per-case lock {self.path} is NOT enforced — do not run "
                  f"two investigators on one case", file=sys.stderr)
            return
        self._fh = open(self.path, "a+", encoding="utf-8")
        try:
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            self._fh.close()
            self._fh = None
            raise StartupRefused(
                f"case is locked by another investigator ({self.path})") from exc
        self.enforced = True

    def release(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None


class MCPInvestigator:
    """One case, one examiner, one evidence source — fixed at construction.

    The public methods named in ``TOOL_NAMES`` are the whole tool surface. They
    are plain Python, importable and testable without the MCP SDK."""

    def __init__(self, *, store: FileCaseStore, case_id: str, examiner_id: str,
                 department: str, transport: Transport, host: dict,
                 work_dir: str | Path, source: str = "replay",
                 time_base: Optional[str] = None, scenario: str = "benign"):
        # Gate 1 — sealed registry: refuse to serve a tool surface that was not
        # approved (same recipe that seals verdicts).
        self.manifest_hash = require_approved(AGENT_NAME, REGISTRY_VERSION,
                                              list(TOOL_NAMES))
        # Gate 2 — catalog: may this (asserted) department drive this contract
        # over these data classes? Shared policy, same call as the service.
        try:
            investigation.authorize(department, agent_name=AGENT_NAME)
        except PermissionError as exc:
            raise StartupRefused(str(exc)) from exc
        self.department = department.strip().lower()

        if not examiner_id or not examiner_id.strip():
            raise StartupRefused("examiner_id is required (chain of custody)")

        case = store.get_case(case_id)
        if case is None:
            case = store.create_case(case_id, host, examiner_id.strip(),
                                     scenario=scenario)
        elif case.get("host") != host:
            # The chain is sealed over its host. Continuing it with evidence
            # from a different machine would put one host's telemetry into
            # another host's record.
            raise StartupRefused(
                f"case {case_id!r} belongs to host {case.get('host')!r}, not "
                f"{host!r} — refusing to mix hosts in one sealed chain")

        self.store = store
        self.case_id = case_id
        self.operator = examiner_id.strip()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_dir = Path(work_dir) / case_id / f"session-{stamp}-{os.getpid()}"
        self.session = investigation.session_for_case(
            case, transport, out_dir=out_dir, source=source,
            time_base=time_base)
        # Who is at the controls, and how we know it, goes on the record.
        self.session._audit("mcp_session_opened", {
            "agent": AGENT_NAME, "manifest_hash": self.manifest_hash,
            "operator": self.operator, "department": self.department,
            "identity": "asserted", "source": source,
        })
        self._persisted_entries = 0
        self._persisted_audit = 0

    # -- persistence ---------------------------------------------------------

    def _persist(self, verdicts: list) -> None:
        """Append what this session sealed since the last persist."""
        entries = self.session._entries[self._persisted_entries:]
        audit = self.session.audit_trail[self._persisted_audit:]
        self.store.apply_run(self.case_id, list(entries), verdicts, list(audit))
        self._persisted_entries = len(self.session._entries)
        self._persisted_audit = len(self.session.audit_trail)

    # -- the tool surface ----------------------------------------------------

    def list_available_hunts(self) -> dict:
        """List the curated hunt collections you may run on this case.

        These are the ONLY hunts that can run: raw or ad-hoc queries are not
        permitted. Pick hunts by id and pass them to run_hunt."""
        return self.session.list_available_hunts()

    def run_hunt(self, hunt_ids: list[str], reason: str) -> dict:
        """Run curated hunts and freeze ONE sealed evidence window.

        ``hunt_ids``: ids from list_available_hunts. Put related evidence in
        the same call (e.g. pslist and netstat together) so the engine can see
        contradictions between them. ``reason``: your investigative purpose,
        recorded in the audit trail.

        Returns a summary with a window_id. It does NOT return a verdict: call
        adjudicate(window_id) for that."""
        return self.session.run_hunt(hunt_ids, reason)

    def adjudicate(self, window_id: str) -> dict:
        """Adjudicate a frozen window and return the SEALED verdict.

        The deterministic engine decides; the result is sealed into the case's
        tamper-evident chain and written to disk before this returns. The
        verdict state, score, confidence and MITRE techniques are FINAL: report
        them exactly as returned, and cite the entry_hash. Anything you say
        that contradicts this result is wrong; the seal is authoritative."""
        verdict = self.session.adjudicate(window_id)
        if "error" in verdict:
            return verdict
        try:
            self._persist([verdict])
        except ConcurrentModificationError as exc:
            return {"error": f"sealed in this session but NOT persisted: {exc}",
                    "verdict": verdict}
        verdict = dict(verdict)
        verdict["persisted"] = True
        return verdict

    def synthesize_detection(self, window_id: str) -> dict:
        """Draft Sigma detection rules from a sealed MALICE window.

        Read-only and deterministic: no model authors the rule logic and no
        sealed value changes. A non-MALICE verdict yields no rule. Output is a
        DRAFT for a human to review before deployment."""
        return self.session.synthesize_detection(window_id)

    def verify_chain(self) -> dict:
        """Verify the whole case's sealed record, as stored on disk.

        Re-checks every sealed verdict of the case — this session's and every
        earlier one — for alteration, insertion, reordering or deletion, and
        that the chain belongs to this case and host."""
        case = self.store.get_case(self.case_id)
        report = verify_stream(case.get("entries") or [], case_id=self.case_id,
                               host=case.get("host"))
        return {
            "case_id": self.case_id,
            "chain_ok": report["chain_ok"],
            "sealed_verdicts": len(case.get("entries") or []),
            "worst_verdict": case.get("worst_verdict"),
            "status": case.get("status"),
            "errors": report["errors"],
            "warnings": report.get("warnings", []),
            "this_session": self.session.verify_chain(),
        }


def build_server(investigator: MCPInvestigator):
    """Register the investigator's tool surface on an MCP server.

    Each tool is a thin closure with an explicit signature (the schema the
    model sees is derived from it) and the method's docstring. Nothing else is
    exposed."""
    from service._mcp_compat import MCPServerClass

    server = MCPServerClass("annaconda-investigator")
    inv = investigator

    def list_available_hunts() -> dict:
        return inv.list_available_hunts()

    def run_hunt(hunt_ids: list[str], reason: str) -> dict:
        return inv.run_hunt(hunt_ids, reason)

    def adjudicate(window_id: str) -> dict:
        return inv.adjudicate(window_id)

    def synthesize_detection(window_id: str) -> dict:
        return inv.synthesize_detection(window_id)

    def verify_chain() -> dict:
        return inv.verify_chain()

    tools = (list_available_hunts, run_hunt, adjudicate,
             synthesize_detection, verify_chain)
    assert tuple(t.__name__ for t in tools) == TOOL_NAMES
    for tool in tools:
        tool.__doc__ = getattr(MCPInvestigator, tool.__name__).__doc__
        server.tool()(_quiet_stdout(tool))
    return server


def _parser() -> argparse.ArgumentParser:
    env = os.environ.get
    p = argparse.ArgumentParser(
        prog="annaconda-investigate-mcp",
        description="Standalone MCP investigator over one sealed case "
                    "(no service, no Google dependency).")
    p.add_argument("--case-dir", default=env("ANNACONDA_CASE_DIR"),
                   help="directory holding the case store (one JSON per case)")
    p.add_argument("--case-id", default=env("ANNACONDA_CASE_ID"))
    p.add_argument("--examiner-id", default=env("ANNACONDA_EXAMINER_ID"))
    p.add_argument("--department", default=env("ANNACONDA_DEPARTMENT",
                                               "forensics"))
    p.add_argument("--evidence-dir", default=env("ANNACONDA_EVIDENCE_DIR"),
                   help="collected evidence to replay (Velociraptor fixtures)")
    p.add_argument("--hostname", default=env("ANNACONDA_HOSTNAME"))
    p.add_argument("--client-id", default=env("ANNACONDA_CLIENT_ID"))
    p.add_argument("--os", dest="host_os", default=env("ANNACONDA_HOST_OS",
                                                       "windows"))
    p.add_argument("--time-base", default=env("ANNACONDA_TIME_BASE"),
                   help="UTC start of the first window, %%Y-%%m-%%dT%%H:%%M:%%SZ; "
                        "makes replayed windows reproducible bit-for-bit")
    p.add_argument("--work-dir", default=env("ANNACONDA_WORK_DIR"),
                   help="where frozen windows are written (default: "
                        "<case-dir>/work)")
    return p


def main(argv: Optional[list] = None) -> int:
    args = _parser().parse_args(argv)
    missing = [flag for flag, value in (
        ("--case-dir", args.case_dir), ("--case-id", args.case_id),
        ("--examiner-id", args.examiner_id),
        ("--evidence-dir", args.evidence_dir), ("--hostname", args.hostname),
        ("--client-id", args.client_id)) if not value]
    if missing:
        print(f"[mcp-investigator] missing required settings: {missing}",
              file=sys.stderr)
        return 2

    case_dir = Path(args.case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)
    lock = _CaseLock(case_dir / f".{args.case_id}.lock")
    try:
        with contextlib.redirect_stdout(sys.stderr):
            lock.acquire()
            store = FileCaseStore(case_dir)
            investigator = MCPInvestigator(
                store=store, case_id=args.case_id,
                examiner_id=args.examiner_id, department=args.department,
                transport=MockTransport(args.evidence_dir),
                host={"client_id": args.client_id, "hostname": args.hostname,
                      "os": args.host_os},
                work_dir=args.work_dir or case_dir / "work",
                source="replay", time_base=args.time_base)
            server = build_server(investigator)
    except Exception as exc:  # noqa: BLE001 — refuse loudly, never half-serve
        lock.release()
        print(f"[mcp-investigator] refusing to start: {exc}", file=sys.stderr)
        return 1
    try:
        server.run()
    finally:
        lock.release()
    return 0


if __name__ == "__main__":
    sys.exit(main())
