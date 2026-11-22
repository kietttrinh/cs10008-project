---
description: Record an architecture decision (ADR) with alternatives and consequences
argument-hint: <decision title>
---
Use the `architect` subagent to create a new ADR for: **$ARGUMENTS**

- Number = highest number in `docs/adr/` + 1; file name `NNNN-slug.md`; follow `docs/en/adr/0000-template.md`.
- Write the ADR in Vietnamese in `docs/adr/NNNN-slug.md` and in English in `docs/en/adr/NNNN-slug.md`, then run `python tools/guards/check_docs_sync.py --fix-hash docs/en/adr/NNNN-slug.md`.
- At least 2 genuinely feasible alternatives, a pros/cons table tied to the requirements (ID F?.?) and CIA, cost within the 7 weeks.
- Propose a recommendation but leave the status `Proposed`; ask me to choose. Once I choose → `Accepted` and update the related docs (02/03/04, both VI and EN).
