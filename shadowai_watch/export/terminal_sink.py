# Copyright 2026 Thales
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#  https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from __future__ import annotations

import os
import re
import sys
from datetime import datetime
from typing import Any, TextIO


RESET = "\x1b[0m"
DIM = "\x1b[2m"
TAG = "\x1b[36m"  # cyan, muted-friendly

# Stable palette of ANSI 256-color foreground codes for per-agent coloring.
# Picked to be readable on both light and dark backgrounds and visually distinct.
_AGENT_PALETTE = [
    "\x1b[38;5;39m",   # bright blue
    "\x1b[38;5;208m",  # orange
    "\x1b[38;5;46m",   # green
    "\x1b[38;5;201m",  # magenta
    "\x1b[38;5;226m",  # yellow
    "\x1b[38;5;51m",   # bright cyan
    "\x1b[38;5;213m",  # pink
    "\x1b[38;5;141m",  # purple
]


# C0 controls (incl. ESC, which starts CSI/OSC sequences, BEL, CR, LF, TAB),
# DEL, and C1 controls (incl. the 8-bit CSI 0x9b and OSC 0x9d introducers).
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def safe_text(value: Any) -> str:
    """Render agent-controlled text inert for a terminal.

    Cmdlines, paths and hostnames come from the monitored agent. Printed raw,
    they can carry escape sequences that clear or rewrite the screen (CSI),
    set the clipboard or window title (OSC 52 / OSC 0) or overwrite the line
    with a carriage return. Every control character is shown as a visible
    ``\\xNN`` instead, so the sequence is displayed rather than executed.
    """
    text = value if isinstance(value, str) else str(value)
    return _CONTROL_RE.sub(lambda m: f"\\x{ord(m.group()):02x}", text)


class TerminalSink:
    """Prints each event as one colored, time-stamped line.

    Color is assigned per agent_pid so concurrent agents are easy to follow.
    Disables coloring on non-TTYs and when NO_COLOR is set in the environment.
    """

    def __init__(self, stream: TextIO | None = None, force_color: bool | None = None):
        self._stream = stream if stream is not None else sys.stdout
        if force_color is None:
            self._use_color = (
                hasattr(self._stream, "isatty")
                and self._stream.isatty()
                and "NO_COLOR" not in os.environ
            )
        else:
            self._use_color = force_color

    def start(self) -> None:
        pass

    def stop(self, timeout: float = 5.0) -> None:
        pass

    def handle(self, envelope: dict[str, Any]) -> None:
        line = self.format(envelope)
        try:
            self._stream.write(line + "\n")
            self._stream.flush()
        except (OSError, ValueError):
            pass

    def format(self, envelope: dict[str, Any]) -> str:
        event = envelope.get("event", {})
        ts = safe_text(_format_timestamp(event.get("timestamp", "")))
        event_type = safe_text(event.get("event_type", "?"))
        raw_pid = event.get("agent_pid", 0)
        agent_pid = safe_text(raw_pid)
        detail = format_event_detail(event)

        if self._use_color:
            tag = f"{TAG}[{event_type}]{RESET}"
            color_idx = raw_pid if isinstance(raw_pid, int) else 0
            pid_color = _AGENT_PALETTE[color_idx % len(_AGENT_PALETTE)]
            pid_label = f"{pid_color}PID {agent_pid}{RESET}"
            ts_part = f"{DIM}{ts}{RESET}"
        else:
            tag = f"[{event_type}]"
            pid_label = f"PID {agent_pid}"
            ts_part = ts

        return f"{ts_part}  {tag}  {pid_label}  {detail}"


def format_event_detail(event: dict[str, Any]) -> str:
    """Render the event-specific suffix shown after the PID column.

    Every field in it is agent-controlled, so the result is passed through
    safe_text() (the literal separators added here contain no controls).
    """
    return safe_text(_format_event_detail_raw(event))


def _format_event_detail_raw(event: dict[str, Any]) -> str:
    etype = event.get("event_type", "")
    if etype == "agent_discovered":
        cmdline = event.get("agent_cmdline", []) or []
        domain = event.get("llm_domain", "?")
        provider = event.get("llm_provider", "?")
        runtime = event.get("llm_runtime")
        tag = f" [{runtime}]" if runtime == "local" else ""
        return f"{' '.join(map(str, cmdline[:4]))} -> {domain} ({provider}){tag}"
    if etype == "command_executed":
        cmdline = event.get("process_cmdline", []) or []
        return " ".join(map(str, cmdline[:4]))
    if etype == "file_modified":
        return f"{event.get('operation', '?')} {event.get('path', '?')}"
    if etype == "file_accessed":
        return f"{event.get('operation', 'read')} {event.get('path', '?')}"
    if etype == "network_connection":
        host = event.get("remote_hostname") or event.get("remote_ip") or "?"
        port = event.get("remote_port", "?")
        return f"{host}:{port}"
    if etype == "agent_exited":
        return f"ran {event.get('duration_seconds', '?')}s, {event.get('total_events', '?')} events"
    return ""


def _format_timestamp(iso_ts: str) -> str:
    """Convert envelope ISO timestamp to local 'YYYY-MM-DD HH:MM:SS.mmm'.

    Falls back to the raw string if parsing fails so we never lose the date.
    """
    if not iso_ts:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S.") + f"{datetime.now().microsecond // 1000:03d}"
    try:
        dt = datetime.fromisoformat(iso_ts)
    except ValueError:
        return iso_ts
    local = dt.astimezone()
    return local.strftime("%Y-%m-%d %H:%M:%S.") + f"{local.microsecond // 1000:03d}"
