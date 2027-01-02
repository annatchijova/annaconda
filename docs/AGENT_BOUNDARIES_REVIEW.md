# Agent isolation, authorization and recovery

Review the changes after `906cb11` on `fix/segment-integrity`. The earlier case
store changes are covered in [the persistence review](CASE_STORE_REGRESSION_REVIEW.md).

## Reproduce locally

Use Python 3.12 from the repository root with the service requirements and
pytest installed. Run in a disposable environment without cloud credentials.

```bash
git diff --stat 906cb11..HEAD
git diff --check 906cb11..HEAD
python -m pytest -p scripts.pytest_offline -rsf \
  tests/test_agent_boundaries.py tests/test_service_boundaries.py \
  tests/test_commander_loop.py tests/test_tool_schemas.py \
  tests/test_determinism.py
python -m pytest -p scripts.pytest_offline -rsf
```

The optional pytest plugin selects memory storage, stubs Google credential
discovery, Google token verification and Cloud Trace setup, and blocks external
Python socket connections in the pytest process. Local OIDC fixtures still use
signed tokens. Local HTTP fixtures use loopback. Native clients and child
processes require their own network controls.

## Review targets

| Component | Invariant to check | Regression coverage |
| --- | --- | --- |
| Catalog, registry, session and commander | Editing a returned list or dict cannot edit permissions, audit entries, mission state or the seal | test_agent_boundaries.py |
| Fleet and commander | Validate actual tool names before collection. Both model and deterministic paths must honor publication, declared delegation and clearance | test_agent_boundaries.py, test_tool_schemas.py |
| ADK turns | An error event, exception or empty final response cannot count as a successful narration. Registry refusal cannot trigger permission-free fallback | test_commander_loop.py, test_agent_boundaries.py |
| Interrupted cycle | Resume pending windows once in sequence under the original department. Keep completed verdicts. Record pending work if adjudication is refused | test_commander_loop.py, test_agent_boundaries.py |
| Scheduling | A decision made before a malicious seal cannot leave the case stood down or on a long interval | test_agent_boundaries.py |
| HTTP | Resolve the principal and check the catalog before case access or scheduling. Count failed attempts against the sweep budget | test_service_boundaries.py, test_oidc_identity.py |
| Mentor | An active turn cannot be displaced. Cancellation and failure discard partial history. Two subjects with the same email remain distinct when subject identifiers are available | test_service_boundaries.py |

The registry checks tool names and versions. It does not attest the function
implementation or isolate arbitrary Python code. The tests cover tool data
boundaries within a trusted process.

## Operational changes

- Strict mode requires a verified rostered identity for case creation and
  reads. The shared queue uses the commander's case-memory permission. Clients
  must send credentials on reads too, including exports. Existing static pages
  and read-only MCP clients need an authenticated gateway if they cannot send
  a bearer token. The queue remains shared across authorized departments.
- A cycle, sweep or acknowledgment requires commander access. Demo seeding and
  manual SecOps publication use investigator access. The public demo still
  allows asserted departments by default. Enable strict mode before using
  private evidence.
- One-off investigations and mentor sessions are scoped by identity, issuer,
  subject when available, department and authentication state. Anonymous
  callers with the same scope rely on the secrecy of server-generated IDs.
  The mentor can explain a stored result only within its owner's scope and
  when that department also has investigator permission. Training retains
  reference lookups.
- The mentor keeps up to 128 isolated conversations per process. Idle sessions
  expire after 30 minutes on the next request. At capacity the longest-idle
  conversation is retired. Only when every conversation is mid-turn does a new
  one get a 503. A concurrent turn returns 409.
  Unknown, expired or differently scoped IDs return 404. A failed turn returns
  503 and retires that conversation. Start again without a session ID. Process
  restarts discard conversations and one-off records. These are not durable
  case storage.
- A case whose mission memory fails verification is not worked. The sweep skips
  it with that reason and without spending its budget, and an on-demand cycle
  returns 409. It needs a human to examine the record.
- An interrupted investigator returns 503 before the first seal. After a seal,
  it returns the completed results with a null narration and an explicit
  agent_error. Sweeps report attempted and worked counts separately. A model
  failure during an autonomous cycle recovers in the current process only.
  A crash before the case transaction commits still requires a fresh cycle.

## Independent checks before deployment

Check the department mapping with the intended operators and confirm that
clients forward identity on every protected route. Exercise a service restart
and concurrent updates in a Firestore emulator. Run Windows and Velociraptor
integration jobs separately. No live cloud deployment, identity provider,
model endpoint, or SecOps publication was used to validate these changes.
