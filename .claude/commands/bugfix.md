---
description: Disciplined bug fixing — reproduce with a test, find the root cause, smallest fix, regression test
argument-hint: <bug description / log / steps to reproduce>
---
Bug: $ARGUMENTS

0. If there is no issue yet: create one with `gh issue create --template bug.yml` (or `--label type:bug`). Create the branch with `gh issue develop <N> --name fix/T-xxx-… --checkout`.

1. **Reproduce**: write a failing test that reproduces exactly this bug (use FakeClock/fake adapters/respx/a fake DNS upstream). If you can't reproduce it yet, list the missing information and ask me.
2. **Diagnose** (skill `systematic-debugging` if available): list ≥ 2 hypotheses, evidence for/against, commands to verify. Narrow down to the root cause. Do not change code in this step.
3. **Fix**: the smallest change that addresses the root cause (do not patch the symptom). Do not disable tests, do not loosen assertions.
4. **Regression**: the step-1 test is green; run the whole test suite; look for the same bug pattern elsewhere (`grep`) and report it.
5. **Verify**: `python tools/dev.py check` and paste the output.
6. **Record**: commit `fix(<ID>): …`; in the description write Root cause · Fix · Why the existing tests missed it · Network layer involved (if any).
7. Open a PR with `gh pr create --fill --body "Closes #<N>"`; never merge it yourself.
