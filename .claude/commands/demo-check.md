---
description: Demo-readiness check — run the acceptance matrix, measure performance, list what is still missing
---
1. Run all automated tests and the scripts in `tools/` (dns_suite, latency_probe if the server is running). Paste the results.
2. Compare against `docs/en/06_TEST_PLAN.md §2`: for each ID write PASS / FAIL / NOT TESTED + evidence (test name or manual step).
3. List the manual VM steps for D1–D5 (§6) in order, with the commands to reset state.
4. Check the deliverable docs: PRIVACY.md complete, categories.csv ≥ 200 entries, test_domains.csv follows the rules (no real adult domains), ADR-0004 (fail-open/closed).
5. Conclusion: list of missing work ordered MUST → SHOULD → COULD.
