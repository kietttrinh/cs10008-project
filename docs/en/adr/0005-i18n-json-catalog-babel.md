<!-- source: docs/adr/0005-i18n-json-catalog-babel.md sha256: 5ae8894fee97d79026401375886e009e380d3ceff53368f9f41797775f4b01ba — update this file whenever the source changes -->
# ADR-0005: Multilingual support with a shared JSON catalog + Babel (CLDR)

- **Status:** Accepted · **Related:** F6.1–F6.8, docs/08_I18N.md

## Context
The interactive applications (PySide6 tray, Jinja2/HTMX dashboard, block notifications) need Vietnamese and English, switchable at runtime. The child and the parent may use different languages.

## Options
| Option | Pros | Cons |
|-----------|----|-------|
| gettext `.po/.mo` (Babel + `jinja2.ext.i18n`) for the web, Qt Linguist `.ts/.qm` for the tray | Industry standard, good translation tools | Two catalog systems for one product; runtime language switching in Qt needs `QTranslator` + `changeEvent`, duplicated effort |
| **Shared JSON catalog in `ogk_core` + Babel for plurals/dates/numbers** | One source for tray, web, service; easy to check automatically (guard); switching language = a simple Observer | Hand-written `Translator` (~100 lines); no ready-made GUI translation tool |
| Send translated sentences from the server | Simple client | Wrong when viewers use different languages; signed policy contains free text; costs bytes |

## Decision
JSON catalog (`vi.json` is the source of truth) + a `Translator` with fallback and Observer + Babel for CLDR. On the wire only **codes + parameters** are sent (`reason_code`, `category`, `minutes`); translation happens at the display end.

## Consequences
- (+) Strings are edited in one place; `check_i18n.py` catches missing keys, mismatched placeholders, missing plural forms and hard-coded strings.
- (+) The child's language choice is a local preference and never goes into the signed policy.
- (−) Adds the `babel` dependency to `ogk_core` (pure Python, acceptable).
- Verification: 7 tests in `reference/test_i18n.py`; E2E language switching on the VM and the dashboard at 360 px.
