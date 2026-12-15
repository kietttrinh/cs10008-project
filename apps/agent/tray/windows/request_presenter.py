"""RequestPresenter: pure-Python NT3 child request builder and RequestUpdate formatter.

Owner: SV-UI · Task: T-049
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from typing import Literal

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc

RequestKind = Literal["more_time", "wrong_block"]
StatusKind = Literal["", "pending", "sent", "approved", "rejected"]

MINUTE_PRESETS: tuple[int, ...] = (15, 30, 45, 60)
REASONS: tuple[ipc.RequestReason, ...] = ("homework", "unfinished", "other")
MIN_MINUTES = 1
MAX_MINUTES = 120
MAX_SUBJECT_LEN = 253
_BLOCKED_UNICODE_CATS = frozenset({"Cc", "Cf", "Zl", "Zp"})


def sanitize_subject(raw: str) -> str:
    """Strip control, BiDi format, and line/paragraph separator chars; trim and cap length."""
    cleaned = "".join(ch for ch in raw if unicodedata.category(ch) not in _BLOCKED_UNICODE_CATS)
    return cleaned.strip()[:MAX_SUBJECT_LEN]


def _infer_update_kind(msg: ipc.RequestUpdate) -> RequestKind:
    if msg.kind == "wrong_block":
        return "wrong_block"
    if msg.kind is None and msg.minutes is None and bool(sanitize_subject(msg.subject)):
        return "wrong_block"
    return "more_time"


def format_update_message(tr: Translator, msg: ipc.RequestUpdate) -> str:
    """Translate a RequestUpdate into a calm VI/EN message; ignores reason_code in v1."""
    if msg.status == "pending":
        return tr.t("request.status.pending")
    if msg.status == "rejected":
        return tr.t("request.status.rejected")
    minutes = msg.minutes
    if isinstance(minutes, int) and not isinstance(minutes, bool) and minutes > 0:
        return tr.t("request.status.approved_minutes", count=minutes)
    subject = sanitize_subject(msg.subject)
    if subject:
        return tr.t("request.status.approved_subject", subject=subject)
    return tr.t("request.status.approved_generic")


@dataclass(frozen=True)
class RequestSnapshot:
    """Immutable translated view state for RequestDialog. Owner: SV-UI · Task: T-049"""

    kind: RequestKind
    title: str
    subtitle: str
    minutes_label: str
    minute_options: tuple[tuple[int, str], ...]
    selected_minutes: int
    reason_label: str
    reason_options: tuple[tuple[str, str], ...]
    selected_reason: ipc.RequestReason
    subject_label: str
    subject_placeholder: str
    subject: str
    send_label: str
    cancel_label: str
    inputs_enabled: bool
    can_send: bool
    status_kind: StatusKind
    status_text: str


class RequestPresenter:
    """Display-only child request state; never grants time or unblocks. Owner: SV-UI · Task: T-049"""

    def __init__(self, tr: Translator) -> None:
        self.tr = tr
        self.kind: RequestKind = "more_time"
        self.minutes: int = MINUTE_PRESETS[0]
        self.reason: ipc.RequestReason = REASONS[0]
        self.subject: str = ""
        self.more_time_pending: bool = False
        self._wrong_block_sent_subject: str = ""
        self._last_updates: dict[RequestKind, ipc.RequestUpdate | None] = {
            "more_time": None,
            "wrong_block": None,
        }

    def open(self, kind: RequestKind, subject: str = "") -> RequestSnapshot:
        """Open form for a request; keeps pending lock if a more_time request is already pending."""
        self.kind = kind
        self._wrong_block_sent_subject = ""
        if kind == "more_time":
            if not self.more_time_pending:
                self.minutes = MINUTE_PRESETS[0]
                self.reason = REASONS[0]
                self._last_updates["more_time"] = None
        else:
            self.subject = sanitize_subject(subject)
            self._last_updates["wrong_block"] = None
        return self.snapshot()

    def set_minutes(self, minutes: int) -> RequestSnapshot:
        if not self.more_time_pending:
            self.minutes = max(MIN_MINUTES, min(MAX_MINUTES, int(minutes)))
        return self.snapshot()

    def set_reason(self, reason: ipc.RequestReason) -> RequestSnapshot:
        if not self.more_time_pending and reason in REASONS:
            self.reason = reason
        return self.snapshot()

    def set_subject(self, subject: str) -> RequestSnapshot:
        self.subject = sanitize_subject(subject)
        if self.subject:
            self._wrong_block_sent_subject = ""
            self._last_updates["wrong_block"] = None
        return self.snapshot()

    def build_request(self) -> ipc.ChildRequest | None:
        """Build a validated ipc.ChildRequest, or None if invalid or blocked by pending state."""
        if self.kind == "more_time":
            if self.more_time_pending:
                return None
            mins = max(MIN_MINUTES, min(MAX_MINUTES, self.minutes))
            reason = self.reason if self.reason in REASONS else REASONS[0]
            return ipc.ChildRequest(kind="more_time", minutes=mins, reason=reason)
        subject = sanitize_subject(self.subject)
        if not subject:
            return None
        return ipc.ChildRequest(kind="wrong_block", subject=subject, minutes=0, reason=None)

    def submit(self) -> tuple[ipc.ChildRequest | None, RequestSnapshot]:
        """Validate and submit: locks more_time as pending; shows success & resets wrong_block input."""
        req = self.build_request()
        if req is None:
            return None, self.snapshot()
        self._last_updates[req.kind] = None
        if req.kind == "more_time":
            self.more_time_pending = True
        else:
            self._wrong_block_sent_subject = req.subject
            self.subject = ""
        return req, self.snapshot()

    def apply_update(self, msg: ipc.RequestUpdate) -> RequestSnapshot:
        """Record latest RequestUpdate per kind; clears more_time pending lock once approved/rejected."""
        target_kind = _infer_update_kind(msg)
        if target_kind == "more_time":
            self.more_time_pending = msg.status == "pending"
        self._last_updates[target_kind] = msg
        return self.snapshot()

    def _status_view(self) -> tuple[StatusKind, str]:
        if self.kind == "more_time" and self.more_time_pending:
            return "pending", self.tr.t("request.status.pending")
        update = self._last_updates[self.kind]
        if update is not None:
            return update.status, format_update_message(self.tr, update)
        if self.kind == "wrong_block" and self._wrong_block_sent_subject:
            return "sent", self.tr.t("request.status.wrong_block_sent", subject=self._wrong_block_sent_subject)
        return "", ""

    def snapshot(self) -> RequestSnapshot:
        """Build a freshly translated snapshot in the active locale."""
        prefix = "request.more_time" if self.kind == "more_time" else "request.wrong_block"
        status_kind, status_text = self._status_view()
        inputs_enabled = not (self.kind == "more_time" and self.more_time_pending)
        can_send = inputs_enabled and (self.kind == "more_time" or bool(self.subject))
        return RequestSnapshot(
            kind=self.kind,
            title=self.tr.t(f"{prefix}.title"),
            subtitle=self.tr.t(f"{prefix}.subtitle"),
            minutes_label=self.tr.t("request.more_time.minutes_label"),
            minute_options=tuple((m, self.tr.t("request.more_time.minute_chip", minutes=m)) for m in MINUTE_PRESETS),
            selected_minutes=self.minutes,
            reason_label=self.tr.t("request.more_time.reason_label"),
            reason_options=tuple((r, self.tr.t(f"request.reason.{r}")) for r in REASONS),
            selected_reason=self.reason,
            subject_label=self.tr.t("request.wrong_block.subject_label"),
            subject_placeholder=self.tr.t("request.wrong_block.subject_placeholder"),
            subject=self.subject,
            send_label=self.tr.t("request.send"),
            cancel_label=self.tr.t("common.cancel"),
            inputs_enabled=inputs_enabled,
            can_send=can_send,
            status_kind=status_kind,
            status_text=status_text,
        )
