# SPEC — T-035 (Dashboard) App & Domain Rules Management Page

- **Requirement ID:** F2.1, F2.2, F2.3, F2.4, F2.5, F1.6, NT4, NT5, NT6, F6.1, F6.2 (from `docs/01_PDD.md`)
- **Owner:** SV-UI (reviews by SV-Server for shared boundary `web/routes.py`)
- **Status:** Draft

> Scope note: The Tray half of T-035 (`blocked_window.py`) was merged in PR #53 (`docs/specs/T-035.md`). This spec covers the **Web Dashboard** half: the parent rules-management page built on top of `RulesPageVM` (T-008), `base.html` + `dashboard.css` (T-025), dashboard i18n (T-072), and the T-032 Rules API (`apps/server/ogk_server/api/v1/rules.py`).

## 1. Goal
Give parents a clean, mobile-first (`360 px`–`1280 px`) bilingual web page to manage content rules for a child: apply the 6–11 age preset, configure SafeSearch (`strict` / `moderate` / `off`), edit verdicts and daily budgets for all 6 categories, and add or remove custom domain and `.exe` app rules — with transparent NT5 messaging (*"Your child will see this change in the log"*), clear NT6 protection feedback (`nt6_protected`), and zero external CDN assets.

## 2. Acceptance criteria
- [ ] **Page rendering (`F2.1`–`F2.5`, `F6.1`):** Given `GET /web/demo/rules` (loading `fixtures/rules.json` via `load_rules()`); When rendered in VI or EN (via T-072 `request_locale` + `apply_i18n_headers`); Then the page displays:
  1. Policy version badge and NT5 transparency notice (`dash.confirm.visible_to_child`).
  2. Age preset `6-11` action button and SafeSearch selector (`strict` / `moderate` / `off`).
  3. All 6 category rows (`education`, `entertainment`, `social`, `games`, `adult`, `uncategorized`) with verdict (`allow` / `limit` / `block`) and optional daily budget (`0–1440` min).
  4. Domain rules list + add/delete form (with client-side filter input).
  5. App rules list + add/delete form (showing `name`, optional truncated `sha256` badge, category, verdict, and delete action).
- [ ] **Navigation & i18n (`F6.2`):** Given `base.html` with `hide_nav=False`; When rendered; Then the top nav includes both **Schedule** and **Rules** links with proper `aria-current="page"`, and every HTML response includes `Content-Language` and `Vary: Accept-Language, Cookie`.
- [ ] **Demo CRUD & CSRF enforcement (`F5`):** Given `POST /web/demo/rules` (demo action handler for `preset`, `safesearch`, `category`, `domain_add`, `domain_delete`, `app_add`, `app_delete`); When called without a valid CSRF token; Then it returns `403`. When called with invalid domain suffix (single label, scheme, `/`, spaces), invalid `.exe` name (path separator), invalid category/verdict, or out-of-range budget (`< 0` or `> 1440`); Then it returns `422`. When called to block/limit an NT6 domain (from `data/nt6_allowlist.json`); Then it returns `422` (`nt6_protected`) with a clear translated error message (`NT6`).
- [ ] **Real T-032 API wiring readiness (`T-032`):** Given `rules_page.js` running in API mode (`data-api-mode="1"`, used when SV-Server mounts the authenticated page route); When the parent submits any rule change; Then `rules_page.js` sends JSON with `X-CSRF-Token` directly to T-032 endpoints (`POST /api/v1/children/{cid}/preset`, `PUT /categories/{cat}`, `PUT/DELETE /domains/{suffix}`, `PUT/DELETE /apps/by-name/{exe}`, `DELETE /apps/by-hash/{sha256}`, `PUT /safesearch`) and translates error codes (`nt6_protected`, `policy_conflict`, `rule_limit_reached`, `csrf_failed`, network error) via an explicit code→message map.
- [ ] **Security & hygiene:** Zero `|safe` in all templates, zero external CDN/URLs in HTML/CSS/JS, strict Jinja2 autoescaping, and `python tools/dev.py check` passes (`RESULT: OK`).

## 3. Design
- **Files created / modified:**
  - `apps/server/ogk_server/web/templates/rules.html` *(new — SV-UI)*: extends `base.html`, renders page title + `{% include '_rules.html' %}` and loads `/web/static/rules_page.js`.
  - `apps/server/ogk_server/web/templates/_rules.html` *(replaces 1-line placeholder — SV-UI)*:
    - Root `#rules-panel` carrying `data-child-id`, `data-policy-version`, `data-api-mode` (`"0"` for demo, `"1"` for live T-032 API), and translated error templates (`data-err-nt6`, `data-err-conflict`, `data-err-limit`, `data-err-invalid`, `data-err-csrf`, `data-err-network`).
    - Four responsive cards: (1) Preset 6–11 & SafeSearch, (2) Categories table/grid (6 rows), (3) Domains list + filter + Add form, (4) Apps list + filter + Add form.
    - Every `<form>` includes `<input type="hidden" name="csrf_token" value="{{ csrf_token }}">` and works with progressive enhancement.
  - `apps/server/ogk_server/web/static/rules_page.js` *(new — SV-UI, self-hosted)*:
    - Handles client-side search filter for domains/apps lists (pure DOM `hidden` toggle, no external libs).
    - Intercepts rule forms: in demo mode (`data-api-mode="0"`), sends `POST /web/demo/rules` with `X-CSRF-Token` and swaps `#rules-panel` cleanly (preserving error banner on 403/422 instead of overwriting DOM); in API mode (`data-api-mode="1"`), sends JSON to T-032 endpoints (`PUT`/`POST`/`DELETE`) and maps Problem JSON `code` → translated toast banner.
  - `apps/server/ogk_server/web/templates/base.html` *(SV-UI)*: add nav link for `dash.nav.rules` (`/web/demo/rules`, `active_nav == 'rules'`).
  - `apps/server/ogk_server/web/static/dashboard.css` *(SV-UI)*: add compact styles for rules cards, verdict badges (`allow`/`limit`/`block`), inline add forms, filter bar, and mobile stacking at `360 px`.
  - `apps/server/ogk_server/web/routes.py` *(shared boundary — SV-Server review)*:
    - Add `GET /web/demo/rules` (loads `load_rules()`, renders `rules.html` with `apply_i18n_headers`).
    - Add `POST /web/demo/rules` (CSRF-verified demo handler supporting `preset`, `safesearch`, `category`, `domain_add`, `domain_delete`, `app_add`, `app_delete`, validating suffix/exe/budget and NT6 allowlist via `load_nt6`, returning updated `_rules.html` partial + `ToastVM`).
  - `packages/ogk_core/ogk_core/locales/{vi,en}.json` *(SV-UI)*: add `dash.rules.*` and `dash.verdict.*` keys.
- **Protocol change?** No (`RulesPageVM` in `viewmodels.py` and T-032 API in `api/v1/rules.py` are used as-is; no `contract` change needed).
- **Change to collected data?** No.

## 3b. UI strings (VI/EN)
| Key | Vietnamese | English | Parameters |
|------|-----------|---------|------------|
| `dash.rules.title` | Quy tắc ứng dụng & trang web | App & website rules | — |
| `dash.rules.version` | Chính sách phiên bản v{version} | Policy version v{version} | `version` |
| `dash.rules.preset_section` | Cấu hình nhanh & SafeSearch | Quick preset & SafeSearch | — |
| `dash.rules.preset_6_11` | Áp dụng gói 6–11 tuổi | Apply 6–11 age preset | — |
| `dash.rules.preset_hint` | Điền sẵn quy tắc cho 6 nhóm nội dung; các luật bạn đã tự đặt sẽ được giữ nguyên. | Fills default rules for all 6 categories while keeping your custom overrides. | — |
| `dash.rules.safesearch_label` | Mức lọc tìm kiếm an toàn (SafeSearch) | SafeSearch filter level | — |
| `dash.rules.safesearch_strict` | Nghiêm ngặt (Khuyên dùng) | Strict (Recommended) | — |
| `dash.rules.safesearch_moderate` | Trung bình | Moderate | — |
| `dash.rules.safesearch_off` | Tắt | Off | — |
| `dash.rules.categories_section` | Quy tắc theo nhóm nội dung | Category rules | — |
| `dash.rules.domains_section` | Danh sách trang web | Website rules | — |
| `dash.rules.apps_section` | Danh sách ứng dụng | App rules | — |
| `dash.rules.domain_placeholder` | vd: study.example | e.g. study.example | — |
| `dash.rules.app_placeholder` | vd: minecraft.exe | e.g. minecraft.exe | — |
| `dash.rules.filter_placeholder` | Lọc nhanh… | Quick filter… | — |
| `dash.rules.add` | Thêm luật | Add rule | — |
| `dash.rules.remove` | Xóa | Remove | — |
| `dash.rules.update` | Lưu | Save | — |
| `dash.rules.empty_domains` | Chưa có luật trang web riêng nào. | No custom website rules yet. | — |
| `dash.rules.empty_apps` | Chưa có luật ứng dụng riêng nào. | No custom app rules yet. | — |
| `dash.rules.saved` | Đã cập nhật quy tắc. | Rules updated. | — |
| `dash.rules.err_nt6` | Tên miền này thuộc danh sách thiết yếu (NT6) nên không thể chặn hoặc giới hạn. | This domain is protected (NT6 essential list) and cannot be blocked or limited. | — |
| `dash.rules.err_conflict` | Chính sách vừa được cập nhật ở nơi khác. Vui lòng tải lại trang rồi thử lại. | Policy was updated elsewhere. Please reload the page and try again. | — |
| `dash.rules.err_limit` | Đã đạt giới hạn số lượng quy tắc tự thêm. | Custom rule limit reached. | — |
| `dash.rules.err_invalid` | Dữ liệu quy tắc chưa hợp lệ (kiểm tra tên miền, tên .exe hoặc số phút). | Invalid rule input (check domain, .exe name, or minutes). | — |
| `dash.verdict.allow` | Cho phép | Allow | — |
| `dash.verdict.limit` | Giới hạn | Limit | — |
| `dash.verdict.block` | Chặn | Block | — |

## 4. Network analysis
| Layer | Protocol | Size / frequency | Impact on latency / bandwidth |
|------|-----------|--------------------|-----------------------------|
| L7 (HTTP) | `GET /web/demo/rules` (or authenticated rules page) | ~12–25 KB HTML (~3–5 KB gzipped via Caddy), once on page open | Small; negligible latency on LAN/broadband |
| L7 (HTTP) | `PUT/POST/DELETE /api/v1/children/{cid}/...` (T-032 JSON API) | ~80–150 B JSON request + ~40 B JSON response (`{version, changed}`) per parent edit | Minimal; only sent on explicit parent clicks |
| L7 (HTTP) | `GET /web/static/rules_page.js` | ~4 KB static JS (cacheable locally) | One-time load |

## 5. Security (CIA)
| Threat | C/I/A | Countermeasure | Test |
|--------|-------|----------------|------|
| CSRF modifying child rules | I | Every form & fetch call sends `X-CSRF-Token` (and hidden `csrf_token`); missing/invalid token returns `403` | `test_f2_4_rules_post_requires_csrf` |
| Blocking an NT6 essential domain (`111.gov.vn`, `moet.gov.vn`) | A | Server rejects `block`/`limit` on NT6 suffixes with `422 nt6_protected`; UI surfaces translated NT6 explanation | `test_nt6_rules_post_rejects_blocking_nt6_domain` |
| XSS via untrusted domain/app name in list | C/I | Zero `|safe` in templates; Jinja2 autoescaping on all dynamic values (`suffix`, `name`, `sha256`); JS uses `textContent`, never `innerHTML` for user strings | `test_f2_4_rules_templates_no_safe_no_cdn_and_escape_html` |
| Invalid TLD-wide block (e.g. `com`) or path traversal in `.exe` (`../cmd.exe`) | I | Suffix validator requires ≥ 2 labels + `HOSTNAME_PATTERN`; exe validator uses `ProcessInfo(exe, None)` rejecting `/`, `\`, `:` | `test_f2_4_rules_post_validates_suffix_exe_and_budget` |

## 6. Test plan
- **Integration (`apps/server/tests/web/test_rules_dashboard_t035.py`):**
  - `test_f2_4_rules_page_renders_categories_domains_apps_vi_en` (renders `/web/demo/rules` in VI & EN with `Content-Language` + `Vary`, checks all 6 categories, SafeSearch, fixture domains/apps, NT5 transparency notice).
  - `test_f2_4_rules_post_requires_csrf` (missing/bad CSRF → `403`).
  - `test_nt6_rules_post_rejects_blocking_nt6_domain` (`moet.gov.vn` with `block`/`limit` → `422 nt6_protected`).
  - `test_f2_4_rules_post_validates_suffix_exe_and_budget` (single-label `com`, `https://a.example`, `../a.exe`, budget `2000` → `422`).
  - `test_f2_4_rules_post_mutations_return_updated_partial` (`safesearch`, `category`, `domain_add`/`domain_delete`, `app_add`/`app_delete`, `preset` → `200` with updated HTML + toast).
  - `test_f2_4_rules_templates_no_safe_no_cdn_and_escape_html` (scans `rules.html`, `_rules.html`, `rules_page.js` for `|safe` and external URLs; confirms `/web/static/rules_page.js` serves `200`).
- **Existing tests:** `test_dashboard_t025.py`, `test_dashboard_i18n_t072.py`, `test_i18n.py`.
- **Full check:** `python tools/dev.py check` → `RESULT: OK`.
- **Manual:** Inspect `/web/demo/rules` at `360 px` and desktop width in both VI and EN, test add/remove/filter/NT6 error/VI↔EN toggle.

## 7. Implementation plan (small steps, one commit each)
1. Add `dash.rules.*` and `dash.verdict.*` keys to `vi.json` and `en.json`; run `check_i18n.py`.
2. Implement `rules.html`, `_rules.html`, `rules_page.js`, update `base.html` nav + `dashboard.css`.
3. Add `/web/demo/rules` (GET + POST) in `web/routes.py` using `load_rules()`, `load_nt6()`, and T-072's `request_locale`/`apply_i18n_headers`.
4. Write `apps/server/tests/web/test_rules_dashboard_t035.py`, run `mypy` + `ruff` + `lint-imports` + `pytest` + `python tools/dev.py check`.

## 8. Risks / open questions
- **Authenticated page route (SV-Server follow-up):** Like T-104 for Schedule, mounting the real authenticated `GET /children/{cid}/rules` page (building `RulesPageVM` from the child's latest signed policy in DB and passing `data-api-mode="1"`) requires SV-Server session/UoW wiring. `rules_page.js` already supports `data-api-mode="1"` against the merged T-032 API so SV-Server only needs to add the page route without touching the templates or JS.
- **Branch stacking:** Stacking `feat/T-035-rules-dashboard` on top of `feat/T-072-dashboard-translator` avoids merge conflicts in `base.html`, `routes.py`, and `locales/{vi,en}.json`.
