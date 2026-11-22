# 09 — Làm việc nhóm: 3 máy, Claude Code, GitHub flow

> Ba người (Client, Server, UI — xem [`10_ASSIGNMENTS.md`](10_ASSIGNMENTS.md)), mỗi người một máy (Windows/macOS/Linux), cùng dùng **Claude Code**. Bí quyết để không giẫm chân: luật đặt ở những nơi **ai cũng phải đi qua** — `CLAUDE.md`, git hook, CI, ruleset GitHub — và mọi trạng thái nằm trên GitHub chứ không nằm trong lịch sử chat.

---

## 1. Mô hình tổng thể

```mermaid
flowchart TB
  subgraph M1["Máy SV-Client · Windows"]
    A1[Claude Code<br/>CLAUDE.md · .claude/]
  end
  subgraph M2["Máy SV-Server · macOS/Linux"]
    A2[Claude Code<br/>CLAUDE.md · .claude/]
  end
  subgraph M3["Máy SV-UI · bất kỳ"]
    A3[Claude Code<br/>CLAUDE.md · .claude/]
  end
  subgraph GATE["Cổng kiểm soát"]
    G1["git hooks (pre-commit, commit-msg)"]
    G2["GitHub Actions: python tools/dev.py check<br/>ubuntu + windows · PR hygiene · labeler"]
    G3["Ruleset main: PR bắt buộc, CI xanh,<br/>1 approve CODEOWNER, squash, linear"]
  end
  A1 & A2 & A3 --> G1 --> GH[(GitHub<br/>Issues · Project · PR)]
  GH --> G2 --> G3 --> MAIN[main luôn xanh]
```

| Lớp | Thành phần | Vai trò |
|-----|-----------|---------|
| Luật | `CLAUDE.md`, `.claude/commands`, `.claude/agents`, `.claude/skills` | Cùng một quy trình trên cả 3 máy (repo là nguồn, không cấu hình riêng từng máy) |
| Lệnh chung | `python tools/dev.py check` | Chạy giống hệt trên Windows/macOS/Linux và CI |
| Cổng kiểm soát | pre-commit, commit-msg, CI, ruleset, CODEOWNERS | Bắt buộc — sai luật thì không merge được |
| Trạng thái | Issue, Project, `docs/specs/T-xxx.md` (spec + Nhật ký tiến độ), PR | Người khác/máy khác đọc là tiếp tục được |

## 2. Thiết lập lần đầu

### 2.1 SV-Server tạo repo — 1 lần, ~10 phút

```bash
gh auth login
gh auth refresh -s project
cd ogk
bash tools/github/setup_repo.sh <owner> ogk <client_user> <server_user> <ui_user> --private
```

Script: tạo repo + push → chỉ squash merge, tự xóa nhánh → điền CODEOWNERS (`@sv-client/@sv-server/@sv-ui` → username thật) → mời thành viên → tạo nhãn (`owner:client|server|ui`, `contract`, `prio:*`…) → milestone `Week 1…7` → ruleset bảo vệ `main` → GitHub Project → tạo issue từ `tasks/BACKLOG.md` và **gán đúng vai**.

Sau đó vào Project → Settings → trường **Status**: `Todo`, `Spec`, `In progress`, `Review`, `Done`; bật workflow *Item added → Todo*, *PR merged → Done*.

> **Repo private trên gói GitHub Free không áp dụng được ruleset.** Đăng ký **GitHub Student Developer Pack** (GitHub Pro miễn phí) hoặc để repo public.

### 2.2 Mỗi thành viên — trên máy của mình

```bash
gh auth login
gh repo clone <owner>/ogk && cd ogk
git config user.name "Tên Thật"; git config user.email "email@github"
python tools/dev.py doctor
python tools/dev.py setup        # uv sync + git hooks
python tools/dev.py check        # RESULT: OK
claude                           # Claude Code tại gốc repo
```

| Vai | Thêm |
|-----|------|
| **Client** | VM Windows 11 (tài khoản Admin của phụ huynh + tài khoản Standard của trẻ), snapshot "sạch"; `git config --global core.longpaths true` |
| **Server** | Caddy + Python 3.12 trên máy chủ lab/VPS (`docs/05 §1.2–1.3`) |
| **UI** | `uv sync --all-packages --extra tray` (PySide6) — làm tray với `fake_bridge.py`, không cần Windows; trình duyệt + Playwright cho dashboard |

## 4. GitHub flow: từ Issue đến Merge

```mermaid
sequenceDiagram
  autonumber
  actor Dev as SV (Client/Server/UI)
  participant AG as Claude Code
  participant GH as GitHub
  participant CI as Actions
  actor Rev as Reviewer (CODEOWNER)
  Dev->>AG: /feature 42
  AG->>GH: gh issue edit 42 --add-assignee @me (Project: In progress)
  AG->>AG: gh issue develop 42 --name feat/T-030-app-guard --checkout
  AG->>GH: commit spec + push + Draft PR "Closes #42" (Project: Spec)
  Dev-->>AG: Duyệt spec ✔
  loop TDD từng bước
    AG->>AG: test đỏ → code → xanh → commit (hook kiểm tra)
    AG->>AG: git fetch && git rebase origin/main
  end
  AG->>AG: python tools/dev.py check → OK
  AG->>GH: push · gh pr ready (Project: Review)
  GH->>CI: check (ubuntu) · check (windows) · hygiene · labeler
  GH->>Rev: CODEOWNERS yêu cầu review
  Rev->>GH: Review: Approve / Request changes
  Dev->>GH: Viết mục "Student explanation"
  Rev->>GH: Squash & merge (khi CI xanh + approve)
  GH->>GH: Đóng issue #42, xóa nhánh, Project: Done
```

### 4.1 Từng bước bằng lệnh (nếu làm tay)

| Bước | Lệnh |
|------|------|
| Xem việc của mình | `gh issue list --assignee @me --milestone "Week 2"` |
| Nhận việc | `gh issue edit 42 --add-assignee @me` |
| Tạo nhánh gắn issue | `git switch main && git pull --rebase && gh issue develop 42 --base main --name feat/T-030-app-guard --checkout` |
| Commit | `git commit -m "feat(F2.1): nhận diện app theo SHA-256"` |
| Đẩy & Draft PR sớm | `git push -u origin HEAD && gh pr create --draft --fill --body "Closes #42"` |
| Cập nhật theo main | `git fetch && git rebase origin/main && git push --force-with-lease` |
| Sẵn sàng review | `python tools/dev.py check && gh pr ready` |
| Xem CI | `gh pr checks --watch` |
| Review PR của bạn | `gh pr checkout 57 && python tools/dev.py check && gh pr review 57 --approve -b "LGTM: …"` |
| Merge (reviewer) | `gh pr merge 57 --squash --delete-branch` (hoặc bấm nút) |
| Bật auto-merge | `gh pr merge 57 --squash --auto` (tự merge khi CI xanh + đủ approve) |

### 4.2 Quy ước

| Thứ | Quy ước | Ai kiểm tra |
|-----|---------|------------|
| Issue | Mẫu *Story/Bug/Spike*; tiêu đề `T-xxx: …`; có nhãn area + prio; có milestone | Mẫu issue bắt buộc trường |
| Nhánh | `feat|fix|docs|refactor|test|chore/T-xxx-mo-ta-ngan` | CI `hygiene` |
| Commit | Conventional Commits; `feat`/`fix` phải có scope `F?.?`/`T-xxx` | commit-msg hook |
| PR | Tiêu đề Conventional (thành commit squash); `Closes #N`; ghi vai; < 600 dòng; mục "Student explanation" (giải thích của SV) | CI `hygiene` + reviewer |
| Merge | Chỉ squash; lịch sử thẳng; CI xanh; 1 approve CODEOWNER; resolve mọi comment | Ruleset |
| Nhãn | `owner:client|server|ui` tự gắn theo thư mục; `contract` (đổi `protocol/`, `ipc.py`, `viewmodels.py`, `events.py`) và `privacy` → cả hai bên/cả nhóm duyệt | Labeler + CODEOWNERS |
| Release | Cuối tuần tag `v0.<tuần>.0` trên main → Actions build installer → GitHub Release | `release.yml` |

### 4.3 Bảng Project (Kanban)

| Cột | Vào khi | Ra khi |
|-----|--------|-------|
| Todo | Issue được tạo | Có người nhận |
| Spec | Draft PR có spec | Spec được duyệt |
| In progress | Đang TDD | `gh pr ready` |
| Review | PR chờ review / sửa theo góp ý | Merge |
| Done | PR merge (tự động) | — |

Xem nhanh: `gh project item-list <số> --owner <owner>`; nhóm theo *Assignee* để họp nhanh, nhóm theo *Milestone* để xem tiến độ tuần.

## 5. Nhịp làm việc

| Khi | Việc | Lệnh/công cụ |
|-----|------|-------------|
| Đầu mỗi phiên | Đồng bộ | workflow `sync` (`/sync`) |
| Hằng ngày (async, 3 dòng) | Comment vào issue đang làm: *Hôm qua / Hôm nay / Vướng gì* | `gh issue comment` |
| Trong ngày | Review PR được giao trong ≤ 24 giờ | `gh pr list --search "review-requested:@me"` |
| Rời máy giữa chừng | Bàn giao | workflow `handoff` (`/handoff`) |
| Cuối tuần | Demo tuần (VM), tag release, retro 15' (*giữ / bỏ / thử*), mỗi người "giảng lại" module 10' | `git tag v0.3.0 && git push --tags` |

Thảo luận thiết kế dài → **GitHub Discussions** hoặc issue loại *Spike*, kết thúc bằng ADR; không chốt quyết định trong chat riêng của một người.

## 6. Phân chia để tránh giẫm chân

- **Sở hữu theo vai** (CODEOWNERS, [`10_ASSIGNMENTS.md`](10_ASSIGNMENTS.md)): Client — `domain/`, `ogk_agent/`, installer; Server — `apps/server/` (trừ giao diện), `protocol/messages.py`, `crypto/`, `tools/`, `.github/`; UI — `tray/`, `web/templates|static|fixtures`, `i18n/`, `locales/`. Sửa vùng của người khác vẫn được, nhưng người đó sẽ review.
- **Hợp đồng trước, cài đặt sau:** hợp đồng A (`ipc.py`, Client↔UI) và B (`viewmodels.py`, Server↔UI) chốt tuần 1; đổi sau đó bằng PR riêng nhãn `contract`.
- **Làm với bản giả:** UI dùng `tray/fake_bridge.py` và `web/fixtures/`; Client dùng `platform/fake/` và respx mock server; Server test API không cần agent thật.
- **Không có nhánh sống lâu** quá 2 ngày.

## 7. Xung đột và các file "nóng"

| File | Vì sao hay xung đột | Cách xử lý |
|------|--------------------|-----------|
| `uv.lock` | Hai người cùng thêm gói | Không sửa tay: lấy bản của `main` (`git checkout --theirs uv.lock` khi rebase) rồi chạy `uv lock` → commit `chore(deps): relock` |
| `locales/vi.json`, `en.json` | Ai cũng thêm chuỗi | Thêm khóa vào **cuối nhóm** của khu vực mình (`tray.*`, `dash.*`…). Xung đột → giữ cả hai dòng, sửa dấu phẩy, chạy `python tools/guards/check_i18n.py` |
| Migration Alembic | Hai người cùng tạo revision → 2 head | `alembic merge heads -m "merge"`; CI có `check_alembic_heads.py`. Quy ước: chỉ SV-Server tạo migration |
| `.claude/` | Hai người cùng sửa lệnh/subagent | PR riêng, cả nhóm duyệt (CODEOWNERS) |
| `tasks/BACKLOG.md` | Cập nhật trạng thái | Không cập nhật trạng thái trong file nữa — dùng Project |
| Docs dạng bảng | Sửa cùng bảng | PR docs nhỏ, merge nhanh; rebase trước khi sửa |
| Xuống dòng CRLF/LF | Windows vs Unix | `.gitattributes` + `.editorconfig` đã chuẩn hóa; hook `mixed-line-ending` báo lỗi |

Quy trình rebase khi có xung đột:

```bash
git fetch origin
git rebase origin/main            # dừng ở commit xung đột
git status                        # xem file xung đột → sửa → git add <file>
git rebase --continue
python tools/dev.py check
git push --force-with-lease       # CHỈ trên nhánh của mình
```

Lỡ tay: `git reflog` để tìm lại commit cũ; không bao giờ force-push vào `main` (ruleset chặn).

## 8. Bàn giao giữa máy / giữa người

Workflow `handoff` buộc mọi trạng thái nằm trong repo:

```markdown
## Nhật ký tiến độ            ← trong docs/specs/T-030.md
- 2026-10-28 · SV-Client · Bước 3/5 xong (WMI watcher + cache SHA-256). Đỏ: test_f2_1_renamed_exe (chưa map hash→tên).
  Quyết định: cache theo (path,size,mtime_ns). Câu hỏi mở: bỏ qua %SystemRoot% hay chỉ System32?
  Tái hiện: python tools/dev.py test -k f2_1
- 2026-10-29 · SV-Server · Nhận bàn giao khi SV-Client ốm, xong bước 4.
```

Người nhận: `gh pr checkout <PR>`, đọc Nhật ký tiến độ, chạy `/feature 42` — lệnh phát hiện spec đã có và tiếp tục.

## 9. Bảo mật trên GitHub

- Bật **2FA** cho cả 3 tài khoản. Quyền `write` cho thành viên, chỉ SV-Server là admin.
- **Không commit bí mật**: `.gitignore` chặn `.env`, `*.key`, `secrets/`; `detect-secrets` ở pre-commit + CI. Khóa ký Ed25519 dev: mỗi máy tự sinh, không chia sẻ qua repo.
- Không đưa dữ liệu thật của trẻ/gia đình vào repo, issue hay log đính kèm.
- Actions: `permissions` tối thiểu ở từng workflow; Dependabot cập nhật action và gói hằng tuần.
- Claude Code không có quyền merge: `.claude/settings.json` chặn `gh pr merge`; workflow ghi rõ "không tự merge"; ruleset yêu cầu approve của **người**.

## 10. (Tùy chọn) Claude Code chạy trên GitHub

Chỉ dùng nếu nhóm thấy cần (vd sửa lỗi nhỏ khi không ngồi máy). Workflow `.github/workflows/claude.yml` dùng `anthropics/claude-code-action@v1`, kích hoạt khi comment `@claude` trong issue/PR; cần secret `ANTHROPIC_API_KEY` (tốn phí API). Action đọc `CLAUDE.md`; PR nó tạo vẫn qua cùng CI + review của người.

Ví dụ tối giản (kiểm tra lại README của action trước khi dùng):

```yaml
# .github/workflows/claude.yml
name: Claude on demand
on:
  issue_comment: { types: [created] }
permissions: { contents: write, pull-requests: write, issues: write }
jobs:
  claude:
    if: contains(github.event.comment.body, '@claude') && github.event.comment.author_association != 'NONE'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
```

## 11. Xử lý sự cố thường gặp

| Triệu chứng | Nguyên nhân | Cách sửa |
|-------------|------------|---------|
| Commit bị từ chối "Commit message does not follow the convention" | commit-msg hook | Viết lại `feat(F2.3): …`; `git commit --amend` |
| "no-commit-to-branch" | Đang ở `main` | `git switch -c feat/T-xxx-…` (commit đã tạo thì `git branch <nhánh mới> && git reset --soft origin/main` rồi chuyển nhánh) |
| Hook không chạy trên máy mới | Chưa `setup` | `python tools/dev.py setup` |
| Claude Code không thấy lệnh `/feature` | Không mở `claude` ở gốc repo | `cd` về gốc repo rồi chạy lại `claude` |
| CI windows đỏ, ubuntu xanh | Đường dẫn `\`, encoding, CRLF | Dùng `pathlib`, `encoding="utf-8"`; kiểm tra `.gitattributes` |
| `gh issue develop` lỗi | gh cũ | `gh --version` ≥ 2.40, hoặc `git switch -c` + `Closes #N` trong PR |
| Ruleset không tạo được | Repo private gói Free | §3.1 |

## 12. Bảng tra cứu nhanh

```bash
python tools/dev.py doctor | setup | check [--fast] | test -k X | fmt
gh issue list --assignee @me                         # việc của tôi
gh issue develop <N> --name feat/T-xxx-… --checkout  # nhánh từ issue
gh pr create --draft --fill --body "Closes #<N>"     # PR nháp sớm
gh pr ready && gh pr checks --watch                  # xin review, xem CI
gh pr list --search "review-requested:@me"           # PR chờ tôi review
gh pr merge <PR> --squash --auto                     # tự merge khi đủ điều kiện (reviewer)
git fetch && git rebase origin/main && git push --force-with-lease
```
