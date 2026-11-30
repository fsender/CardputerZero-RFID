"""Small dependency-free progress bar helpers for the PN532 CLI.

The CLI runs long hardware operations (dictionary authentication, darkside,
static-nested and hardnested).  A progress line is rendered with ``\r`` and is
cleared before normal log output so stage messages stay readable.
"""

from __future__ import annotations

import os
import re
import sys
import time
from typing import Optional, TextIO

from pn532_utils import C0, CG, CY


def format_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours:d}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


class ProgressBar:
    """Render ``[####----] 12/32 37.5%`` on the current terminal line."""

    def __init__(
        self,
        total: Optional[int],
        prefix: str = "",
        width: int = 28,
        stream: Optional[TextIO] = None,
        enabled: Optional[bool] = None,
        min_interval: float = 0.05,
        show_rate: bool = True,
    ):
        self.total = total if total and total > 0 else None
        self.prefix = prefix
        self.width = max(8, int(width))
        self.stream = stream or sys.stdout
        if enabled is None:
            enabled = os.environ.get("PN532_NO_PROGRESS", "").strip() not in ("1", "true", "yes")
        self.enabled = bool(enabled)
        self.min_interval = max(0.0, float(min_interval))
        self.show_rate = show_rate
        self.done = 0
        self.started = time.perf_counter()
        self.last_render = 0.0
        self.last_len = 0
        self.active = False
        self.closed = False
        self.finished = False

    # -- rendering ---------------------------------------------------------
    def _percent(self) -> float:
        if not self.total:
            return 0.0
        return min(100.0, max(0.0, self.done * 100.0 / self.total))

    def _rate_text(self) -> str:
        if not self.show_rate or not self.total:
            return ""
        elapsed = max(time.perf_counter() - self.started, 0.001)
        rate = self.done / elapsed
        if not rate:
            return ""
        if self.finished:
            return f" {rate:5.1f}/s"
        remaining = max(0, self.total - self.done)
        eta = format_duration(remaining / rate) if remaining else "00:00"
        return f" {rate:5.1f}/s ETA {eta}"

    def _render(self, detail: str = "", suffix: str = "", force: bool = False) -> None:
        if not self.enabled or self.closed:
            return
        now = time.perf_counter()
        if not force and now - self.last_render < self.min_interval:
            return
        self.last_render = now
        if self.total:
            pct = self._percent()
            filled = min(self.width, int(self.width * pct / 100.0))
            bar = "#" * filled + "-" * (self.width - filled)
            text = (
                f"\r{self.prefix} [{CG}{bar}{C0}] "
                f"{self.done:>4}/{self.total:<4} {pct:5.1f}%{self._rate_text()}"
            )
        else:
            elapsed = time.perf_counter() - self.started
            text = f"\r{self.prefix} [working] {self.done} tried {format_duration(elapsed)}"
        extra = " ".join(part for part in (detail, suffix) if part)
        if extra:
            text += f"  {extra}"
        # Pad to erase a previously longer line.  ANSI colour codes do not
        # occupy terminal columns, so measure the visible text.
        visible_len = len(re.sub(r"\x1b\[[0-9;]*m", "", text))
        pad = max(0, self.last_len - visible_len + 2)
        self.stream.write(text + (" " * pad if pad else ""))
        self.stream.flush()
        self.last_len = visible_len
        self.active = True

    # -- public API --------------------------------------------------------
    def set(self, done: int, detail: str = "", suffix: str = "") -> "ProgressBar":
        self.done = max(0, int(done))
        if self.total:
            self.done = min(self.done, self.total)
        self._render(detail, suffix)
        return self

    def update(self, n: int = 1, detail: str = "", suffix: str = "") -> "ProgressBar":
        return self.set(self.done + int(n), detail, suffix)

    def detail(self, detail: str = "", suffix: str = "") -> "ProgressBar":
        """Redraw the current line without changing the completed count."""
        self._render(detail, suffix)
        return self

    def clear(self) -> None:
        if self.enabled and self.active and not self.closed:
            self.stream.write("\r" + " " * (self.last_len + 2) + "\r")
            self.stream.flush()
        self.active = False
        self.last_len = 0

    def log(self, message: str) -> None:
        """Print a normal line without leaving the progress bar on it."""
        if self.enabled and self.active:
            self.clear()
            print(message, file=self.stream, flush=True)
            self._render(force=True)
        else:
            print(message, file=self.stream, flush=True)

    def finish(self, suffix: str = "") -> "ProgressBar":
        if self.closed:
            return self
        self.finished = True
        self._render(suffix=suffix, force=True)
        if self.enabled:
            self.stream.write("\n")
            self.stream.flush()
        self.active = False
        self.closed = True
        return self

    def abort(self, suffix: str = "") -> "ProgressBar":
        if self.closed:
            return self
        self.finished = True
        self._render(suffix=suffix, force=True)
        self.clear()
        self.closed = True
        return self

    def __enter__(self) -> "ProgressBar":
        self._render(force=True)
        return self

    def __exit__(self, *_exc) -> None:
        if not self.closed:
            self.finish()


__all__ = ["ProgressBar", "format_duration"]
