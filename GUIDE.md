# GUIDE.md — Dùng Claude Code trong dự án OGK

> Cả nhóm dùng **Claude Code**. Claude viết nhanh, nhưng **người** duyệt spec, duyệt bảo mật, và phải **hiểu** từng dòng, vì vấn đáp là cá nhân.
> Phân công: [`docs/10_ASSIGNMENTS.md`](docs/10_ASSIGNMENTS.md) · GitHub flow: [`docs/09_TEAM_WORKFLOW.md`](docs/09_TEAM_WORKFLOW.md)

## 1. Quy trình một story

```mermaid
flowchart LR
  I[Issue T-xxx<br/>assign cho mình] --> S["/feature 42<br/>Spec docs/specs/T-xxx.md"]
  S -->|người duyệt spec| P[Plan các bước nhỏ]
  P --> T["TDD: test đỏ → code → xanh<br/>commit mỗi bước"]
  T --> R["/sec-review · /net-review · /ui"]
  R --> V["python tools/dev.py check"]
  V --> PR["PR · Closes #42<br/>SV tự viết 'Giải thích'"]
  PR -->|reviewer theo CODEOWNERS| M[Squash merge]
  V -. lỗi .-> B["/bugfix"] --> T
```

**Năm luật:**
1. Không code khi spec chưa được duyệt.
2. Test trước; tên test chứa ID yêu cầu (`test_f2_1_…`).
3. Một issue = một nhánh = một PR nhỏ (< 600 dòng).
4. Claude không được tự nhận "xong" nếu chưa chạy `python tools/dev.py check` và dán kết quả.
5. Người phụ trách **tự viết** mục "Student explanation" (giải thích của SV) trong PR (cơ chế, tầng mạng, đánh đổi).

## 2. Cài đặt

1. Cài Claude Code theo tài liệu chính thức: <https://docs.claude.com/en/docs/claude-code>.
2. Ở gốc repo: `python tools/dev.py setup`, rồi chạy `claude`.
3. Claude Code tự nạp `CLAUDE.md`, lệnh trong `.claude/commands/`, subagent trong `.claude/agents/`, skill trong `.claude/skills/` và hook trong `.claude/settings.json`.

### Plugin gợi ý (tùy chọn)

| Plugin | Dùng cho | Cài |
|--------|---------|-----|
| [`obra/superpowers`](https://github.com/obra/superpowers) | brainstorming, writing-plans, test-driven-development, systematic-debugging, verification-before-completion | `/plugin marketplace add obra/superpowers-marketplace` → `/plugin install superpowers@superpowers-marketplace` |
| [`anthropics/skills`](https://github.com/anthropics/skills) | `webapp-testing` (Playwright cho dashboard), `docx`/`pptx` (báo cáo, slide vấn đáp), `frontend-design` | `/plugin marketplace add anthropics/skills` |
| [`trailofbits/skills`](https://github.com/trailofbits/skills) | Skill audit bảo mật | `/plugin marketplace add trailofbits/skills` |

Đọc `SKILL.md` trước khi cài, vì plugin có thể chạy lệnh shell. Cú pháp cài có thể đổi; kiểm tra README của từng repo. Plugin chỉ là tùy chọn; quy trình bắt buộc là các lệnh trong `.claude/commands/`.

## 3. Cấu hình Claude Code trong repo

```
CLAUDE.md                       Luật dự án, phân công thư mục, lệnh — Claude đọc mỗi phiên
.claude/
├── settings.json               Quyền (allow/ask/deny) + hook chặn code vi phạm, tự format
├── commands/                   Slash command
│   ├── sync.md                 /sync         đầu phiên: cập nhật main, rebase, setup, check nhanh
│   ├── feature.md              /feature 42   issue → spec → plan → TDD → verify → PR
│   ├── bugfix.md               /bugfix …     test tái hiện → root cause → sửa → hồi quy
│   ├── handoff.md              /handoff      bàn giao: ghi nhật ký tiến độ vào spec, push
│   ├── sec-review.md           /sec-review   bảo mật CIA/STRIDE + quyền riêng tư
│   ├── net-review.md           /net-review   phân tích mạng: tầng, byte, độ trễ, lab Wireshark
│   ├── ui.md                   /ui …         thiết kế/sửa màn hình, kiểm 360 px VI/EN
│   ├── adr.md                  /adr …        ghi quyết định kiến trúc
│   ├── explain.md              /explain …    chế độ giảng viên ôn vấn đáp
│   └── demo-check.md           /demo-check   ma trận nghiệm thu trước demo
├── agents/                     Subagent chuyên môn
│   ├── architect.md            Kiến trúc Hexagonal, pattern, ADR
│   ├── network-engineer.md     Phân tích tầng, byte, độ trễ; review code mạng
│   ├── security-auditor.md     STRIDE/CIA, checklist docs/04 §6
│   ├── privacy-guardian.md     NT1–NT6, PRIVACY.md, danh mục cấm
│   ├── windows-systems.md      pywin32, Session 0, WMI, WFP, DPAPI
│   ├── test-engineer.md        TDD, test nghiệm thu theo ID
│   └── ux-reviewer.md          UX trẻ em và phụ huynh mobile, VI/EN
└── skills/
    ├── ogk-protocol-change/    Đổi hợp đồng (protocol, ipc, viewmodels, events) an toàn
    ├── ogk-network-analysis/   Viết phần "Phân tích mạng" chuẩn
    └── ogk-windows-agent/      Bẫy Windows
```

### Lệnh và subagent hay dùng theo vai

| Vai | Thường dùng |
|-----|------------|
| **Client** | `/feature`, `/net-review`, subagent `windows-systems`, `network-engineer`, skill `ogk-windows-agent` |
| **Server** | `/feature`, `/sec-review`, subagent `security-auditor`, `architect`, skill `ogk-protocol-change` |
| **UI** | `/ui`, `/feature`, subagent `ux-reviewer`, `privacy-guardian`, plugin `webapp-testing` |

## 4. Guardrail tự động

| Lớp | Cơ chế | Chặn gì |
|-----|--------|--------|
| `CLAUDE.md` | Danh mục cấm, luật kỹ thuật | Claude từ chối keylogger, chụp màn hình, ẩn tiến trình… |
| `.claude/settings.json` deny | Quyền | `rm -rf`, `git push --force`, `gh pr merge`, đọc `.env`/khóa |
| Hook PreToolUse | `tools/guards/pre_edit_guard.py` | `verify=False`, bắt phím, chụp màn hình, đọc tiêu đề cửa sổ, bí mật hard-code |
| Hook PostToolUse | `tools/guards/post_edit_format.py` | Tự format file Python vừa sửa |
| Git pre-commit, commit-msg | `.pre-commit-config.yaml` | Privacy, i18n, code cấm, secrets, commit message, commit thẳng `main` |
| CI | `python tools/dev.py check` (ubuntu + windows) | ruff, mypy, import-linter, pytest, guards |
| GitHub | Ruleset + CODEOWNERS | Merge thiếu review của đúng vai, CI đỏ |

## 5. Prompt mẫu

**Tốt:**

> `/feature T-033` — SafeSearch cho Google, Bing, YouTube, DuckDuckGo. Không hard-code IP đích. Test cả A và AAAA.

**Khi bị kẹt:**

> Dừng lại. Liệt kê 3 giả thuyết nguyên nhân, bằng chứng cho/chống từng cái, và lệnh kiểm chứng. Chưa sửa code.

**Review chéo:**

> Dùng subagent `security-auditor` review `git diff main...HEAD`. Chỉ báo lỗi có bằng chứng (file:dòng + kịch bản khai thác), xếp theo mức độ.

**Học:**

> Giải thích dòng 40–70 của `pipeline.py` như cho sinh viên năm 2, liên hệ slide nào.

## 6. Học thật, không chỉ "nộp được"

- Mỗi PR có mục "Tầng mạng liên quan" do SV tự viết lại.
- Mỗi tuần mỗi người làm một lab Wireshark trong `docs/03 §11`.
- Trước vấn đáp: `/explain` 23 câu ở `docs/07 §3`, đổi vai hỏi nhau.
