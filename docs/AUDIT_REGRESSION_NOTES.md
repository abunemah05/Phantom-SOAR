# 25 December audit regression notes

These checks separate Phantom SOAR native behavior from the external batch classifier used by the audit.

- **ClamAV is harness-only.** Phantom SOAR does not start `clamscan`, ingest samples, or classify its output. `backend.integrations.clamav.interpret_clamscan_exit` is a pure result-boundary helper for offline tooling: exit 0 is clean, exit 1 is a detection, and every other/missing exit is an inconclusive scanner error. It performs no I/O.
- **Threat intelligence is native.** No decisive live or lab-fixture score produces `Unknown`; `not_found`, missing configuration, rate limits, and provider errors are not clean votes.
- **NVD is native.** Selection is deterministic: newest primary metric first, then the newest secondary metric only when no primary exists.
- **Connection checks are native and read-only.** HTTP 401, HTTP 403 permission/policy denial, rate limiting, TLS verification failure, and network reachability remain distinct. TLS/hostname verification policy is reported with the test result.
- **AI measurements are native.** Evidence rows come from stored provider results, processing time is measured locally, and uncertainty is explicitly `1 - model-reported confidence`; it is not presented as calibrated probability. Provider health is `unchecked` until the read-only Configuration test runs. Local quota and provider-reported quota are labeled separately.
- **Performance metrics are native stored-data calculations.** MTTR is null when there are no measured completed executions; zero is not manufactured. PDF export uses the same filters and sample counts as the on-screen report.

Offline regressions live in `backend/tests/test_audit_regressions.py`. They do not start VMs, invoke scanners, call providers, consume model credits, enable containment, or rewrite historical results.
