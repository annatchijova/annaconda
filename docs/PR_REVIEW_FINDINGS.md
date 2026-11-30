# PR review findings

Reviewed PRs #1–#4 against the live repository. The complete working packet is
also on the Desktop as `annaconda_pr_defects_2026-11-29.md` and
`annaconda_review_pr1/`.

## Open: PR #1

PR #1 was not merged. Two defects must be corrected before approval:

1. `service/case_store.py::FileCaseStore._read_verified()` verifies the sealed
   `entries` chain but does not verify the duplicated `case["verdicts"]`
   summaries. A summary can be changed from `MALICE_HIGH` to `BENIGN_HIGH` and
   still load while `verify_chain()` reports OK. `agent/consult_tools.py` reads
   those summaries, so a consumer can receive a false verdict. Derive summaries
   from sealed entries or reject any mismatch.

2. `service/mcp_investigator.py::MCPInvestigator.run_hunt()` returns collection
   failures without persisting the `run_hunt_failed` audit event. The event only
   exists in memory; after process exit the case does not record that the
   evidence surface was unobserved. Persist the audit event without creating a
   verdict.

## Fixed: PR #2

`agent/llm_provider.py` could raise `TypeError` on non-mapping tool arguments
instead of returning `MALFORMED_FUNCTION_CALL`. Fixed by catching
`(TypeError, ValueError)` and adding regression coverage in commit `0d0c316`.
PR #2 merged as `6fb52c2`; CI passed after the fix.

## Reviewed without blocking defects

- PR #3: operator-controlled sweep trigger is validated, request-forged values
  are ignored, and the trigger is sealed in the mission journal. Merged as
  `dfe7fea`.
- PR #4: OIDC issuer, audience, signature algorithm, key type, key id, expiry,
  subject/email roster and fail-closed behavior were reviewed. It required the
  forward-only integration merge `08f0adb`, then merged as `c76119a` with CI
  green.

## Repository state

This document is a review artifact only; it does not implement the two PR #1
fixes. Existing local modifications were preserved. The next implementation
should be made in a PR/branch, tested, and pushed before Claude is asked to
continue.
