"""RequestPresenter: pure-Python NT3 child request builder and RequestUpdate formatter.

Owner: SV-UI · Task: T-049, T-127
"""

from __future__ import annotations

import re
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc

RequestKind = Literal["more_time", "wrong_block"]
StatusKind = Literal["", "pending", "timeout", "error", "sent", "approved", "rejected"]

MINUTE_PRESETS: tuple[int, ...] = (15, 30, 45, 60)
REASONS: tuple[ipc.RequestReason, ...] = ("homework", "unfinished", "other")
MIN_MINUTES = 1
MAX_MINUTES = 120
MAX_SUBJECT_LEN = 253
ACK_TTL_SEC = 120.0  # the service has not confirmed the request: it may be lost, so let the child retry
# Confirmed: the server keeps a more_time request 30 minutes; plus 2 for its one-minute worker and the delivery.
PENDING_TTL_SEC = 32 * 60.0
_BLOCKED_UNICODE_CATS = frozenset({"Cc", "Cf", "Zl", "Zp"})
_FORBIDDEN_SUBJECT_CHARS = frozenset(":/?#@\\")
_EXE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*\.exe$", re.ASCII)
_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$", re.ASCII)
_REJECT_REASON_KEYS: dict[str, str] = {
    "refused": "request.status.rejected_refused",
    "expired": "request.status.rejected_expired",
    "unsent": "request.status.rejected_unsent",
    "not_blocked": "request.status.rejected_not_blocked",
    "rate_limited": "request.status.rejected_rate_limited",
    "unavailable": "request.status.rejected_unavailable",
    "not_applied": "request.status.rejected_not_applied",
}


def sanitize_subject(raw: str) -> str:
    """Strip control, BiDi format, and line/paragraph separator chars; trim and cap length."""
    cleaned = "".join(ch for ch in raw if unicodedata.category(ch) not in _BLOCKED_UNICODE_CATS)
    return cleaned.strip()[:MAX_SUBJECT_LEN]


def is_valid_subject(raw: str) -> bool:
    """Accept only an ASCII bare hostname or strict_exe app name; reject URLs, paths, non-ASCII, free text."""
    cleaned = sanitize_subject(raw)
    if not cleaned or len(cleaned) > MAX_SUBJECT_LEN or not cleaned.isascii():
        return False
    lowered = cleaned.lower()
    if any(ch.isspace() or ch in _FORBIDDEN_SUBJECT_CHARS for ch in lowered):
        return False
    return bool(_EXE_RE.fullmatch(lowered) or _HOST_RE.fullmatch(lowered))


def format_update_message(tr: Translator, msg: ipc.RequestUpdate) -> str:
    """Translate a RequestUpdate into a calm VI/EN message with safe reason_code fallback."""
    if msg.status == "pending":
        return tr.t("request.status.pending")
    if msg.status == "rejected":
        key = _REJECT_REASON_KEYS.get(msg.reason_code, "request.status.rejected")
        return tr.t(key)
    minutes = msg.minutes
    if isinstance(minutes, int) and not isinstance(minutes, bool) and minutes > 0:
        return tr.t("request.status.approved_minutes", count=minutes, formatted=tr.number(minutes))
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
    subject_hint: str
    send_label: str
    cancel_label: str
    inputs_enabled: bool
    can_send: bool
    status_kind: StatusKind
    status_text: str


class RequestPresenter:
    """Display-only child request state; never grants time or unblocks. Owner: SV-UI · Task: T-049"""

    def __init__(
        self,
        tr: Translator,
        *,
        clock: Callable[[], float] = time.monotonic,
        ack_ttl_sec: float = ACK_TTL_SEC,
        pending_ttl_sec: float = PENDING_TTL_SEC,
    ) -> None:
        self.tr = tr
        self._clock = clock
        self._ack_ttl_sec = ack_ttl_sec
        self._pending_ttl_sec = pending_ttl_sec
        self.kind: RequestKind = "more_time"
        self.minutes: int = MINUTE_PRESETS[0]
        self.reason: ipc.RequestReason = REASONS[0]
        self.subject: str = ""
        self.more_time_pending: bool = False
        self._pending_since: float | None = None
        self._pending_request_id: str | None = None
        self._pending_timed_out: bool = False
        self._send_failed_kind: RequestKind | None = None
        self._wrong_block_sent_subject: str = ""
        self._last_updates: dict[RequestKind, ipc.RequestUpdate | None] = {
            "more_time": None,
            "wrong_block": None,
        }

    def _clear_pending(self, *, timed_out: bool = False) -> None:
        self.more_time_pending = False
        self._pending_since = None
        self._pending_request_id = None
        self._pending_timed_out = timed_out

    def _refresh_pending_expiry(self) -> bool:
        if not self.more_time_pending or self._pending_since is None:
            return False
        limit = self._pending_ttl_sec if self._pending_request_id else self._ack_ttl_sec
        if (self._clock() - self._pending_since) >= limit:
            self._clear_pending(timed_out=True)
            return True
        return False

    def check_timeout(self) -> RequestSnapshot | None:
        """Release more_time pending lock once TTL expires and return refreshed snapshot."""
        return self.snapshot() if self._refresh_pending_expiry() else None

    def on_disconnected(self) -> RequestSnapshot:
        """Release local more_time pending lock when the service pipe disconnects."""
        self._clear_pending(timed_out=False)
        self._send_failed_kind = None
        if (upd := self._last_updates["more_time"]) is not None and upd.status == "pending":
            self._last_updates["more_time"] = None
        return self.snapshot()

    def mark_send_failed(self, kind: RequestKind) -> RequestSnapshot:
        """Release lock / clear fake sent state and show a retryable error when pipe send fails."""
        if kind == "more_time":
            self._clear_pending(timed_out=False)
        else:
            self._wrong_block_sent_subject = ""
        self._last_updates[kind] = None
        self._send_failed_kind = kind
        return self.snapshot()

    def open(self, kind: RequestKind, subject: str = "") -> RequestSnapshot:
        """Open form for a request; keeps pending lock if a more_time request is still active."""
        self._refresh_pending_expiry()
        self.kind = kind
        self._wrong_block_sent_subject = ""
        if self._send_failed_kind == kind:
            self._send_failed_kind = None
        if kind == "more_time":
            if not self.more_time_pending:
                self.minutes = MINUTE_PRESETS[0]
                self.reason = REASONS[0]
                self._last_updates["more_time"] = None
                self._pending_timed_out = False
        else:
            self.subject = sanitize_subject(subject)
            self._last_updates["wrong_block"] = None
        return self.snapshot()

    def set_minutes(self, minutes: int) -> RequestSnapshot:
        self._refresh_pending_expiry()
        if not self.more_time_pending:
            self.minutes = max(MIN_MINUTES, min(MAX_MINUTES, int(minutes)))
        return self.snapshot()

    def set_reason(self, reason: ipc.RequestReason) -> RequestSnapshot:
        self._refresh_pending_expiry()
        if not self.more_time_pending and reason in REASONS:
            self.reason = reason
        return self.snapshot()

    def set_subject(self, subject: str) -> RequestSnapshot:
        self.subject = sanitize_subject(subject)
        if self.subject:
            self._wrong_block_sent_subject = ""
            self._last_updates["wrong_block"] = None
            if self._send_failed_kind == "wrong_block":
                self._send_failed_kind = None
        return self.snapshot()

    def build_request(self) -> ipc.ChildRequest | None:
        """Build a validated ipc.ChildRequest, or None if invalid or blocked by pending state."""
        self._refresh_pending_expiry()
        if self.kind == "more_time":
            if self.more_time_pending:
                return None
            mins = max(MIN_MINUTES, min(MAX_MINUTES, self.minutes))
            reason = self.reason if self.reason in REASONS else REASONS[0]
            return ipc.ChildRequest(kind="more_time", minutes=mins, reason=reason)
        subject = sanitize_subject(self.subject).lower()
        if not is_valid_subject(subject):
            return None
        return ipc.ChildRequest(kind="wrong_block", subject=subject, minutes=0, reason=None)

    def submit(self) -> tuple[ipc.ChildRequest | None, RequestSnapshot]:
        """Validate and submit: locks more_time with TTL; shows success & resets wrong_block input."""
        req = self.build_request()
        if req is None:
            return None, self.snapshot()
        self._last_updates[req.kind] = None
        if self._send_failed_kind == req.kind:
            self._send_failed_kind = None
        if req.kind == "more_time":
            self.more_time_pending = True
            self._pending_since = self._clock()
            self._pending_request_id = None
            self._pending_timed_out = False
        else:
            self._wrong_block_sent_subject = req.subject
            self.subject = ""
        return req, self.snapshot()

    def apply_update(self, msg: ipc.RequestUpdate) -> RequestSnapshot:
        """Record RequestUpdate by explicit kind; match request_id so replayed updates cannot unlock."""
        if msg.kind is None:
            return self.snapshot()
        if msg.kind == "more_time":
            if msg.status == "pending":
                self.more_time_pending = True
                self._pending_timed_out = False
                if self._pending_since is None:
                    self._pending_since = self._clock()
                if msg.request_id:
                    self._pending_request_id = msg.request_id
                self._last_updates["more_time"] = msg
            else:
                if self._pending_request_id and msg.request_id != self._pending_request_id:
                    return self.snapshot()
                self._clear_pending(timed_out=False)
                self._last_updates["more_time"] = msg
        else:
            self._last_updates["wrong_block"] = msg
        return self.snapshot()

    def _status_view(self) -> tuple[StatusKind, str]:
        self._refresh_pending_expiry()
        if self._send_failed_kind == self.kind:
            return "error", self.tr.t("request.status.send_failed")
        if self.kind == "more_time" and self.more_time_pending:
            return "pending", self.tr.t("request.status.pending")
        if self.kind == "more_time" and self._pending_timed_out:
            return "timeout", self.tr.t("request.status.pending_timeout")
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
        valid_subject = is_valid_subject(self.subject)
        subject_hint = (
            self.tr.t("request.wrong_block.invalid_subject")
            if self.kind == "wrong_block" and bool(self.subject) and not valid_subject
            else ""
        )
        can_send = inputs_enabled and (self.kind == "more_time" or valid_subject)
        cancel_key = "common.close" if status_kind in ("pending", "sent", "approved", "rejected") else "common.cancel"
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
            subject_hint=subject_hint,
            send_label=self.tr.t("request.send"),
            cancel_label=self.tr.t(cancel_key),
            inputs_enabled=inputs_enabled,
            can_send=can_send,
            status_kind=status_kind,
            status_text=status_text,
        )
