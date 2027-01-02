# Case persistence and identity regression review

Baseline `d0fcbd2` includes the two initial fixes on `fix/segment-integrity`.
This follow-up exercises failures at the service boundary, in both stores,
and in the issuer cache. All measurements are local.

## Findings and compatibility

| Condition | Observed before the follow-up | Expected now |
| --- | --- | --- |
| Delete and recreate a case while a cycle runs | HTTP 200 for work started on the prior case | HTTP 409 and an empty replacement history |
| A second write changes only case metadata | An old snapshot could replace the newer run count | Reject the stale revision |
| An interior entry in a batch has the wrong sequence, predecessor or case | The store accepted the batch | Reject the whole batch before publication |
| Mission from a different case, altered journal, inconsistent cycle count or head | Both stores accepted the update | Reject it and retain the previous snapshot |
| One case cannot be assembled | The sweep could stop before reaching the next case | Report the failed case and continue |
| Unknown key on initial discovery | Two discovery and key fetch pairs | One pair, then bounded retries |
| One identity provider stalls | Unrelated issuers wait for the global lock | Independent per-issuer locks |

Service calls carry the revision observed before starting work. Direct callers
that read a case and later submit work should pass
`expected_revision=case.get("store_revision")` to `apply_run`, `apply_cycle`
or `save_mission`. Omitting the keyword starts a fresh store operation.
Legacy inline cases have no revision until their first successful write.
The opaque revision is storage metadata. It never participates in the verdict
or the journal seal. Update all writers together because older code does not
advance the revision. On conflict, reread the case and recompute the operation.

New verdict batches require a contiguous sequence starting at zero, a nonempty
entry hash and the correct predecessor, including the genesis link. Full seal
recomputation stays in the forensic verifier. Passing a structural check alone
does not establish the validity of a verdict.

Google email identities require a nonempty string and a boolean true
`email_verified` claim. An unlisted non-Google issuer is refused locally.
Check roster mappings before deployment. Unverified principals remain subject
to the existing deployment policy. Discovery failures delay another attempt
for up to 60 seconds. Expired keys stay unusable during that interval.

## Local measurements

A synthetic sweep used 1,000 in-memory cases with 100 audit rows each,
a cap of five, and a stubbed successful cycle. The median of seven runs was
197.74 ms on the baseline and 18.30 ms after the changes. Full case reads
fell from 1,000 to five. Both runs processed five and deferred 995.
Listing and sorting the queue still touches all summaries. There was no
model inference, collection, network latency or live Firestore billing.

A separate stress run synchronized 32 writers after reading the same case
revision. In each of 100 rounds one writer committed, the other 31 reported
conflicts, and the single-entry journal passed mission verification.

## Verification scope

The regression tests live in the case isolation, chain segmentation, segment
layout, autonomous service, principal and OIDC identity suites. The Firestore
double checks transaction wiring, read consistency boundaries and queued
deletions. It does not model server retries, transaction size limits or
contention in a deployed database. Large deletes must fit one transaction.
Cloud credentials, Google identity verification and Cloud Trace export were
stubbed for the offline run. Local signed OIDC fixtures and the loopback model
server exercised their real verification and HTTP paths. Windows-only tests
and live Velociraptor collection were outside this run.
