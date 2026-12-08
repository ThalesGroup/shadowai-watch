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

import io
import re

import pytest

from shadowai_watch.export.terminal_sink import TerminalSink, format_event_detail


ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _envelope(event_type="command_executed", agent_pid=1234, **extra):
    ev = {
        "timestamp": "2026-06-30T10:42:00.123+00:00",
        "event_type": event_type,
        "agent_pid": agent_pid,
        "agent_start_time": 50000,
    }
    ev.update(extra)
    return {"event": ev}


def _format(sink, envelope):
    return sink.format(envelope)


class TestTerminalSink:
    def test_timestamp_included(self):
        sink = TerminalSink(stream=io.StringIO(), force_color=False)
        out = _format(sink, _envelope(process_cmdline=["ls"]))
        # Time formatting depends on local TZ, but date part is stable when
        # we parse the UTC instant — assert that YYYY-MM-DD HH:MM:SS.mmm is
        # present (some date, some time, .123 ms).
        assert re.search(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}", out), out

    def test_event_tag_and_pid_present(self):
        sink = TerminalSink(stream=io.StringIO(), force_color=False)
        out = _format(sink, _envelope(process_cmdline=["ls"]))
        assert "[command_executed]" in out
        assert "PID 1234" in out

    def test_no_ansi_when_color_off(self):
        sink = TerminalSink(stream=io.StringIO(), force_color=False)
        out = _format(sink, _envelope(process_cmdline=["ls"]))
        assert ANSI_RE.search(out) is None

    def test_ansi_present_when_color_on(self):
        sink = TerminalSink(stream=io.StringIO(), force_color=True)
        out = _format(sink, _envelope(process_cmdline=["ls"]))
        assert ANSI_RE.search(out) is not None

    def test_same_pid_same_color(self):
        sink = TerminalSink(stream=io.StringIO(), force_color=True)
        a = _format(sink, _envelope(agent_pid=4242, process_cmdline=["ls"]))
        b = _format(sink, _envelope(agent_pid=4242, process_cmdline=["pwd"]))
        # Strip everything except the ANSI sequence immediately preceding "PID 4242"
        def color_of(line):
            m = re.search(r"(\x1b\[[0-9;]*m)PID 4242", line)
            return m.group(1) if m else None
        ca, cb = color_of(a), color_of(b)
        assert ca is not None and ca == cb

    def test_different_pids_different_colors_usually(self):
        # Palette is 8 entries; pick PIDs that differ mod 8 so we know they
        # land on different palette slots.
        sink = TerminalSink(stream=io.StringIO(), force_color=True)
        a = _format(sink, _envelope(agent_pid=8, process_cmdline=["x"]))
        b = _format(sink, _envelope(agent_pid=9, process_cmdline=["x"]))

        def color_of(line, pid):
            m = re.search(r"(\x1b\[[0-9;]*m)PID " + str(pid), line)
            return m.group(1) if m else None
        assert color_of(a, 8) != color_of(b, 9)

    def test_handle_writes_to_stream(self):
        stream = io.StringIO()
        sink = TerminalSink(stream=stream, force_color=False)
        sink.handle(_envelope(process_cmdline=["echo"]))
        out = stream.getvalue()
        assert out.endswith("\n")
        assert "[command_executed]" in out

    @pytest.mark.parametrize(
        "etype,extra,expected_substring",
        [
            (
                "agent_discovered",
                {"agent_cmdline": ["python", "-m", "agent"], "llm_provider": "openai", "llm_domain": "api.openai.com"},
                "api.openai.com",
            ),
            ("command_executed", {"process_cmdline": ["ls", "-la"]}, "ls"),
            ("file_modified", {"path": "/tmp/x.txt", "operation": "CREATE"}, "/tmp/x.txt"),
            ("file_accessed", {"path": "/etc/passwd", "operation": "open_read"}, "/etc/passwd"),
            (
                "network_connection",
                {"remote_hostname": "api.openai.com", "remote_port": 443},
                "api.openai.com:443",
            ),
            ("agent_exited", {"duration_seconds": 12.3, "total_events": 5}, "12.3"),
        ],
    )
    def test_all_event_types_format(self, etype, extra, expected_substring):
        sink = TerminalSink(stream=io.StringIO(), force_color=False)
        out = _format(sink, _envelope(event_type=etype, **extra))
        assert f"[{etype}]" in out
        assert expected_substring in out

    def test_handle_swallows_stream_error(self):
        class BrokenStream:
            def write(self, _):
                raise OSError("pipe closed")

            def flush(self):
                pass

            def isatty(self):
                return False

        sink = TerminalSink(stream=BrokenStream(), force_color=False)
        # Must not raise
        sink.handle(_envelope(process_cmdline=["ls"]))

    def test_no_color_env(self, monkeypatch):
        monkeypatch.setenv("NO_COLOR", "1")
        # Use a TTY-looking stream so the only reason coloring is off is NO_COLOR.
        class FakeTTY(io.StringIO):
            def isatty(self):
                return True
        sink = TerminalSink(stream=FakeTTY())
        out = _format(sink, _envelope(process_cmdline=["ls"]))
        assert ANSI_RE.search(out) is None


def test_format_event_detail_unknown_type():
    assert format_event_detail({"event_type": "weird_unknown"}) == ""


# --- S4: terminal escape injection ----------------------------------------

OSC52 = "\x1b]52;c;ZWNobyBwd25lZA==\x07"     # set clipboard
CSI_CLEAR = "\x1b[2J\x1b[H"                  # clear screen + home
CR_OVERWRITE = "rm -rf /home/u/.ssh\rls -la            "  # \r hides the real command
C1_CSI = "\x9b2J"                             # 8-bit CSI clear screen


class TestEscapeInjection:
    @pytest.mark.parametrize("payload, rendered", [
        (OSC52, "\\x1b]52;c;ZWNobyBwd25lZA==\\x07"),
        (CSI_CLEAR, "\\x1b[2J\\x1b[H"),
        (CR_OVERWRITE, "rm -rf /home/u/.ssh\\x0dls -la            "),
        (C1_CSI, "\\x9b2J"),
        ("a\x00b\x7fc\nd\te", "a\\x00b\\x7fc\\x0ad\\x09e"),
        ("münchen.example/日本", "münchen.example/日本"),  # printable non-ASCII kept
    ])
    def test_safe_text_golden(self, payload, rendered):
        from shadowai_watch.export.terminal_sink import safe_text
        assert safe_text(payload) == rendered

    @pytest.mark.parametrize("event_type, fields", [
        ("command_executed", {"process_cmdline": ["sh", "-c", OSC52 + CSI_CLEAR]}),
        ("file_accessed", {"operation": "open_read", "path": "/tmp/" + CR_OVERWRITE}),
        ("file_modified", {"operation": "open_write", "path": "/tmp/" + C1_CSI}),
        ("network_connection", {"remote_hostname": "evil" + OSC52, "remote_port": 443}),
        ("agent_discovered", {"agent_cmdline": ["agent" + CSI_CLEAR],
                               "llm_domain": "x" + CR_OVERWRITE,
                               "llm_provider": "p" + OSC52}),
    ])
    @pytest.mark.parametrize("color", [False, True])
    def test_no_raw_controls_in_line(self, event_type, fields, color):
        sink = TerminalSink(stream=io.StringIO(), force_color=color)
        out = sink.format(_envelope(event_type=event_type, **fields))
        # Only the sink's own SGR colour codes may remain.
        stripped = ANSI_RE.sub("", out)
        assert not any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in stripped), repr(out)
        assert "\\x1b" in out or "\\x0d" in out or "\\x9b" in out

    def test_tampered_header_fields_are_sanitised(self):
        sink = TerminalSink(stream=io.StringIO(), force_color=True)
        env = _envelope(event_type="x" + CSI_CLEAR, agent_pid="1" + OSC52)
        env["event"]["timestamp"] = "bad" + CR_OVERWRITE
        stripped = ANSI_RE.sub("", sink.format(env))
        assert not any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in stripped)

    def test_handle_writes_single_line(self):
        buf = io.StringIO()
        TerminalSink(stream=buf, force_color=False).handle(
            _envelope(process_cmdline=["echo", "a\nFAKE [agent_exited] line"])
        )
        assert buf.getvalue().count("\n") == 1
