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

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from shadowai_watch.cli import main
from shadowai_watch.config import LLM_PROVIDER_DOMAINS, ShadowAIWatchConfig
from shadowai_watch.models import ProcessInfo


@pytest.fixture
def home(tmp_path, monkeypatch):
    """Isolate `~/.shadowai_watch/` under a tmpdir for every CLI test."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    for var in (
        "SHADOWAI_WATCH_EXPORT_URL",
        "SHADOWAI_WATCH_EXPORT_API_KEY",
        "SHADOWAI_WATCH_EXPORT_CA_BUNDLE",
    ):
        monkeypatch.delenv(var, raising=False)
    return tmp_path


def _run(args, **kwargs):
    return CliRunner().invoke(main, args, catch_exceptions=False, **kwargs)


class TestDomains:
    def test_lists_seed_providers(self, home):
        result = _run(["domains"])
        assert result.exit_code == 0
        for provider in LLM_PROVIDER_DOMAINS:
            assert provider in result.output


class TestScan:
    def test_empty_result(self, home, monkeypatch):
        from shadowai_watch.discovery import proc_scanner, dns_resolver
        monkeypatch.setattr(dns_resolver.DnsResolver, "resolve_all", lambda self: None)
        monkeypatch.setattr(proc_scanner.ProcNetScanner, "scan_once", lambda self: [])
        result = _run(["scan"])
        assert result.exit_code == 0
        assert "No AI agent processes detected." in result.output

    def _one_hit(self):
        info = ProcessInfo(
            pid=4242, ppid=1, uid=1000, comm="curl",
            cmdline=["curl", "https://api.openai.com/v1"],
            exe_path="/usr/bin/curl", cwd="/tmp", start_time=99999,
        )
        return [(info, "openai", "api.openai.com")]

    def test_table_format(self, home, monkeypatch):
        from shadowai_watch.discovery import proc_scanner, dns_resolver
        monkeypatch.setattr(dns_resolver.DnsResolver, "resolve_all", lambda self: None)
        monkeypatch.setattr(
            proc_scanner.ProcNetScanner, "scan_once",
            lambda self: TestScan._one_hit(self),
        )
        result = _run(["scan", "--format", "table"])
        assert result.exit_code == 0
        assert "PID" in result.output and "PROVIDER" in result.output
        assert "4242" in result.output
        assert "openai" in result.output
        assert "api.openai.com" in result.output

    def test_json_format(self, home, monkeypatch):
        from shadowai_watch.discovery import proc_scanner, dns_resolver
        monkeypatch.setattr(dns_resolver.DnsResolver, "resolve_all", lambda self: None)
        monkeypatch.setattr(
            proc_scanner.ProcNetScanner, "scan_once",
            lambda self: TestScan._one_hit(self),
        )
        result = _run(["scan", "--format", "json"])
        assert result.exit_code == 0
        parsed = [json.loads(l) for l in result.output.strip().split("\n") if l]
        assert len(parsed) == 1
        assert parsed[0]["pid"] == 4242
        assert parsed[0]["provider"] == "openai"


class TestLog:
    def _seed(self, path: Path, entries):
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            for entry in entries:
                f.write(json.dumps(entry) + "\n")

    def test_missing_log_file(self, home):
        result = _run(["--log-file", str(home / "does-not-exist.jsonl"), "log"])
        assert result.exit_code == 0
        assert "No audit log found at" in result.output
        assert "does-not-exist.jsonl" in result.output

    def test_filter_by_agent_pid(self, home):
        log_path = home / "audit.jsonl"
        self._seed(log_path, [
            {"event": {"event_type": "command_executed", "agent_pid": 111, "timestamp": "2026-01-01T00:00:00.000Z"}},
            {"event": {"event_type": "command_executed", "agent_pid": 222, "timestamp": "2026-01-01T00:00:00.000Z"}},
        ])
        result = _run([
            "--log-file", str(log_path), "log", "--agent-pid", "222",
        ])
        assert result.exit_code == 0
        lines = [json.loads(l) for l in result.output.strip().split("\n") if l]
        assert len(lines) == 1
        assert lines[0]["event"]["agent_pid"] == 222

    def test_filter_by_event_type(self, home):
        log_path = home / "audit.jsonl"
        self._seed(log_path, [
            {"event": {"event_type": "command_executed", "agent_pid": 111, "timestamp": "2026-01-01T00:00:00.000Z"}},
            {"event": {"event_type": "network_connection", "agent_pid": 111, "timestamp": "2026-01-01T00:00:00.000Z"}},
        ])
        result = _run([
            "--log-file", str(log_path),
            "log", "--event-type", "network_connection",
        ])
        lines = [json.loads(l) for l in result.output.strip().split("\n") if l]
        assert len(lines) == 1
        assert lines[0]["event"]["event_type"] == "network_connection"

    def test_table_format(self, home):
        log_path = home / "audit.jsonl"
        self._seed(log_path, [
            {"event": {
                "event_type": "command_executed", "agent_pid": 111,
                "timestamp": "2026-01-01T12:34:56.789Z",
                "process_cmdline": ["ls", "-la"],
            }},
        ])
        result = _run([
            "--log-file", str(log_path), "log", "--format", "table",
        ])
        assert result.exit_code == 0
        assert "command_executed" in result.output
        assert "111" in result.output
        assert "ls -la" in result.output

    def test_malformed_lines_are_skipped(self, home):
        log_path = home / "audit.jsonl"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "w") as f:
            f.write("this is not json\n")
            f.write(json.dumps({
                "event": {
                    "event_type": "command_executed",
                    "agent_pid": 111,
                    "timestamp": "2026-01-01T00:00:00.000Z",
                }
            }) + "\n")
        result = _run(["--log-file", str(log_path), "log"])
        assert result.exit_code == 0
        # Only the valid line survives.
        emitted = [l for l in result.output.strip().split("\n") if l.strip()]
        assert len(emitted) == 1
        json.loads(emitted[0])


class TestExportStatus:
    def test_missing_spool_file(self, home):
        result = _run(["export-status"])
        assert result.exit_code == 0
        assert "No spool file found." in result.output

    def test_with_spool_file(self, home):
        spool = home / ".shadowai_watch" / "export_spool.jsonl"
        spool.parent.mkdir(parents=True, exist_ok=True)
        with open(spool, "w") as f:
            f.write('{"a":1}\n{"a":2}\n{"a":3}\n')
        result = _run(["export-status"])
        assert result.exit_code == 0
        assert "Pending events: 3" in result.output
        assert "Spool size:" in result.output


class TestExportReplay:
    def test_missing_source(self, home):
        result = _run([
            "export-replay",
            "--url", "http://localhost/",
            "--from-log", str(home / "no-such-file.jsonl"),
        ])
        assert result.exit_code == 0
        assert "Source file not found:" in result.output

    def test_url_required(self, home):
        result = _run(["export-replay"])
        assert result.exit_code == 2  # click UsageError

    def test_queues_valid_events_skips_flat_lines(self, home, monkeypatch):
        log_path = home / "audit.jsonl"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "w") as f:
            # flat / pre-envelope line — should be skipped
            f.write(json.dumps({"event_type": "command_executed"}) + "\n")
            # malformed
            f.write("not json\n")
            # valid envelope
            f.write(json.dumps({"schema_version": "1.0", "event": {"event_type": "x"}}) + "\n")
            f.write(json.dumps({"schema_version": "1.0", "event": {"event_type": "y"}}) + "\n")

        # Stub ExportQueue + ExportWorker so we don't hit the network.
        from shadowai_watch import cli as cli_mod

        class FakeQueue:
            def __init__(self, **_): self.items = []
            def enqueue(self, envelope): self.items.append(envelope)
            def pending_count(self): return 0

        class FakeWorker:
            def __init__(self, **kw): self._queue = kw.get("queue"); self._n = 0
            def start(self): self._n = len(self._queue.items) if self._queue else 0
            def stop(self): pass
            @property
            def sent_events(self): return self._n
            @property
            def failed_events(self): return 0

        monkeypatch.setattr(cli_mod, "ExportQueue", FakeQueue, raising=False)
        monkeypatch.setattr(cli_mod, "ExportWorker", FakeWorker, raising=False)
        # cli.py imports ExportQueue/ExportWorker inside the function — patch
        # them at their source module instead.
        from shadowai_watch.export import queue as queue_mod, worker as worker_mod
        monkeypatch.setattr(queue_mod, "ExportQueue", FakeQueue)
        monkeypatch.setattr(worker_mod, "ExportWorker", FakeWorker)

        result = _run([
            "--log-file", str(log_path),
            "export-replay",
            "--url", "http://example.invalid/",
        ])
        assert result.exit_code == 0
        assert "Queued 2 events for replay." in result.output
        assert "Replay complete. 2 events sent." in result.output


class TestVendors:
    def test_list_default_seed(self, home):
        result = _run(["vendors", "list"])
        assert result.exit_code == 0
        assert "openai" in result.output
        assert "api.openai.com" in result.output

    def test_list_json_format(self, home):
        result = _run(["vendors", "list", "--format", "json"])
        assert result.exit_code == 0
        entries = [json.loads(l) for l in result.output.strip().split("\n") if l]
        assert any(e["name"] == "openai" for e in entries)

    def test_add_local_vendor(self, home):
        add = _run([
            "vendors", "add", "myllm", "--local", "--port", "9000",
            "--port", "9001",
        ])
        assert add.exit_code == 0
        assert "Added local vendor: myllm" in add.output
        assert "9000,9001" in add.output

        listed = _run(["vendors", "list", "--format", "json"])
        entries = [json.loads(l) for l in listed.output.strip().split("\n") if l]
        myllm = [e for e in entries if e["name"] == "myllm"]
        assert len(myllm) == 1
        assert myllm[0].get("local") is True
        assert myllm[0]["loopback_ports"] == [9000, 9001]

    def test_add_local_requires_port(self, home):
        r = _run(["vendors", "add", "x", "--local"])
        assert r.exit_code != 0
        assert "--port" in r.output.lower() or "--port" in (r.stderr or "").lower()

    def test_add_local_rejects_domain_arg(self, home):
        r = _run([
            "vendors", "add", "x", "api.x.com", "--local", "--port", "1234",
        ])
        assert r.exit_code != 0

    def test_seed_includes_local_runtimes(self, home):
        r = _run(["vendors", "list", "--format", "json"])
        assert r.exit_code == 0
        entries = [json.loads(l) for l in r.output.strip().split("\n") if l]
        names = {e["name"] for e in entries}
        assert "ollama" in names
        ollama = next(e for e in entries if e["name"] == "ollama")
        assert ollama.get("local") is True
        assert ollama["loopback_ports"] == [11434]

    def test_add_and_remove_roundtrip(self, home):
        add = _run([
            "vendors", "add", "acme", "api.acme.com",
            "--cmdline", "python*",
        ])
        assert add.exit_code == 0
        assert "Added known vendor: acme" in add.output

        listed = _run(["vendors", "list", "--format", "json"])
        entries = [json.loads(l) for l in listed.output.strip().split("\n") if l]
        acme = [e for e in entries if e["name"] == "acme"]
        assert len(acme) == 1
        assert acme[0]["domain_pattern"] == "api.acme.com"
        assert acme[0]["cmdline_pattern"] == "python*"

        rm = _run(["vendors", "remove", "acme"])
        assert rm.exit_code == 0
        assert "Removed 1 entry." in rm.output

        listed_after = _run(["vendors", "list", "--format", "json"])
        entries2 = [json.loads(l) for l in listed_after.output.strip().split("\n") if l]
        assert not any(e["name"] == "acme" for e in entries2)


class TestIgnore:
    def test_add_list_remove(self, home):
        add = _run(["ignore", "add", "*.telemetry.example"])
        assert add.exit_code == 0
        assert "Added ignored vendor: *.telemetry.example" in add.output

        listed = _run(["ignore", "list", "--format", "json"])
        entries = [json.loads(l) for l in listed.output.strip().split("\n") if l]
        assert any(e["domain_pattern"] == "*.telemetry.example" for e in entries)

        rm = _run(["ignore", "remove", "*.telemetry.example"])
        assert rm.exit_code == 0
        assert "Removed 1 entry." in rm.output


class TestVendorExportImport:
    def test_export_to_stdout(self, home):
        result = _run(["export-vendors"])
        assert result.exit_code == 0
        payload = json.loads(result.output)
        assert "known_vendors" in payload and "ignored_vendors" in payload
        assert any(v["name"] == "openai" for v in payload["known_vendors"])

    def test_export_to_file_then_import(self, home, tmp_path):
        # Seed some entries in the source HOME.
        _run(["vendors", "add", "custom", "api.custom.example"])
        _run(["ignore", "add", "*.noisy.example"])

        out_file = tmp_path / "vendors_dump.json"
        exp = _run(["export-vendors", "--out", str(out_file)])
        assert exp.exit_code == 0
        assert f"Exported vendors to {out_file}" in exp.output
        payload = json.loads(out_file.read_text())
        assert any(v["name"] == "custom" for v in payload["known_vendors"])

        # Import back with --replace so the counts match exactly.
        imp = _run([
            "import-vendors", str(out_file), "--replace",
        ])
        assert imp.exit_code == 0
        assert "replaced with" in imp.output
        assert "known" in imp.output

    def test_import_missing_file_exits_two(self, home):
        result = _run(["import-vendors", "/nonexistent/vendors.json"])
        assert result.exit_code == 2  # click.Path(exists=True)


class TestMainFlags:
    def test_log_file_override_reflected(self, home, tmp_path):
        # --log-file must override the default ~/.shadowai_watch/audit.jsonl.
        custom_log = tmp_path / "custom" / "elsewhere.jsonl"
        result = _run(["--log-file", str(custom_log), "log"])
        assert result.exit_code == 0
        assert str(custom_log) in result.output


class TestLogTableEscapes:
    """S4: `log --format table` must not pass agent-controlled escape
    sequences to the terminal; JSON output stays byte-identical."""

    def _seed(self, path: Path, entries):
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            for entry in entries:
                f.write(json.dumps(entry) + "\n")

    ENTRIES = [
        {"event": {"event_type": "command_executed", "agent_pid": 1,
                   "timestamp": "2026-01-01T00:00:00.000Z",
                   "process_cmdline": ["sh", "-c", "\x1b]52;c;cHduZWQ=\x07\x1b[2J"]}},
        {"event": {"event_type": "file_accessed", "agent_pid": 1,
                   "timestamp": "2026-01-01T00:00:00.000Z",
                   "operation": "open_read", "path": "/x\rFAKE"}},
        {"event": {"event_type": "network_connection", "agent_pid": 1,
                   "timestamp": "2026-01-01T00:00:00.000Z",
                   "remote_hostname": "h\x9b2J", "remote_port": 443}},
        {"event": {"event_type": "agent_discovered\x1b[2J", "agent_pid": "1\x07",
                   "timestamp": "2026\r"}},
    ]

    def test_table_output_has_no_raw_controls(self, home):
        log_path = home / "audit.jsonl"
        self._seed(log_path, self.ENTRIES)
        result = _run(["--log-file", str(log_path), "log", "--format", "table"])
        assert result.exit_code == 0
        body = result.output.replace("\n", "")
        assert not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in body), repr(result.output)
        assert "\\x1b]52;c;cHduZWQ=\\x07\\x1b[2J" in result.output
        assert "/x\\x0dFAKE" in result.output
        assert "h\\x9b2J" in result.output
        assert len(result.output.strip().split("\n")) == len(self.ENTRIES)

    def test_json_output_unchanged(self, home):
        log_path = home / "audit.jsonl"
        self._seed(log_path, self.ENTRIES)
        result = _run(["--log-file", str(log_path), "log", "--format", "json"])
        assert result.exit_code == 0
        assert result.output == "".join(json.dumps(e) + "\n" for e in self.ENTRIES)


# --- S5: API key handling and cleartext transport ---------------------------


class _StopWatch(Exception):
    """Raised from a stub to end `watch` right after option handling."""


@pytest.fixture
def stop_before_monitoring(monkeypatch):
    """Capture the final config and stop `watch` before any backend starts."""
    from shadowai_watch.util import privileges

    seen = {}

    def _detect(cls):
        raise _StopWatch()

    monkeypatch.setattr(privileges.Privileges, "detect", classmethod(_detect))
    orig = ShadowAIWatchConfig.__init__

    def _capture(self, *a, **k):
        orig(self, *a, **k)
        seen["config"] = self

    monkeypatch.setattr(ShadowAIWatchConfig, "__init__", _capture)
    return seen


def _watch(args):
    return CliRunner().invoke(main, ["watch", *args])


class TestApiKeyAndTransport:
    def test_argv_key_warns_but_still_works(self, home, stop_before_monitoring):
        r = _watch(["--dashboard-url", "https://dash.example.com/api/ingest/events/batch",
                    "--dashboard-api-key", "argv-key"])
        assert isinstance(r.exception, _StopWatch)
        assert "--dashboard-api-key puts the API key on the command line" in r.output
        assert stop_before_monitoring["config"].export.api_key == "argv-key"
        assert "argv-key" not in r.output  # the warning never echoes the key

    def test_export_api_key_argv_warns(self, home, stop_before_monitoring):
        r = _watch(["--export-url", "https://x.example.com/e", "--export-api-key", "k"])
        assert "--export-api-key puts the API key on the command line" in r.output

    def test_api_key_file(self, home, tmp_path, stop_before_monitoring):
        keyfile = tmp_path / "key"
        keyfile.write_text("file-key\n")
        keyfile.chmod(0o600)
        r = _watch(["--dashboard-url", "https://dash.example.com/api/ingest/events/batch",
                    "--api-key-file", str(keyfile)])
        assert isinstance(r.exception, _StopWatch)
        assert stop_before_monitoring["config"].export.api_key == "file-key"
        assert "WARNING" not in r.output
        assert "file-key" not in r.output

    def test_api_key_file_world_readable_warns(self, home, tmp_path, stop_before_monitoring):
        keyfile = tmp_path / "key"
        keyfile.write_text("file-key\n")
        keyfile.chmod(0o644)
        r = _watch(["--dashboard-url", "https://d.example.com/x", "--api-key-file", str(keyfile)])
        assert "accessible by group/others" in r.output

    def test_api_key_file_empty_is_usage_error(self, home, tmp_path, stop_before_monitoring):
        keyfile = tmp_path / "key"
        keyfile.write_text("\n")
        keyfile.chmod(0o600)
        r = _watch(["--api-key-file", str(keyfile)])
        assert r.exit_code == 2 and "is empty" in r.output

    def test_env_key_overridden_by_file(self, home, tmp_path, monkeypatch, stop_before_monitoring):
        monkeypatch.setenv("SHADOWAI_WATCH_EXPORT_API_KEY", "env-key")
        keyfile = tmp_path / "key"
        keyfile.write_text("file-key")
        keyfile.chmod(0o600)
        _watch(["--dashboard-url", "https://d.example.com/x", "--api-key-file", str(keyfile)])
        assert stop_before_monitoring["config"].export.api_key == "file-key"

    def test_cleartext_token_warns_today(self, home, tmp_path, stop_before_monitoring):
        keyfile = tmp_path / "key"
        keyfile.write_text("k")
        keyfile.chmod(0o600)
        r = _watch(["--dashboard-host", "dashboard.example.com:8000",
                    "--api-key-file", str(keyfile)])
        # Q3 open: still allowed (behaviour unchanged), but loudly flagged.
        assert isinstance(r.exception, _StopWatch)
        assert "sent in cleartext over http://" in r.output
        cfg = stop_before_monitoring["config"]
        assert cfg.export.endpoint_url == "http://dashboard.example.com:8000/api/ingest/events/batch"

    def test_insecure_http_silences_warning(self, home, tmp_path, stop_before_monitoring):
        keyfile = tmp_path / "key"
        keyfile.write_text("k")
        keyfile.chmod(0o600)
        r = _watch(["--dashboard-host", "dashboard.example.com:8000",
                    "--api-key-file", str(keyfile), "--insecure-http"])
        assert "cleartext" not in r.output

    @pytest.mark.parametrize("url, key, warned", [
        ("https://d.example.com/x", "k", False),
        ("http://d.example.com/x", "", False),         # no token, nothing to leak
        ("http://127.0.0.1:8000/x", "k", False),       # loopback
        ("http://localhost:8000/x", "k", False),
        ("http://[::1]:8000/x", "k", False),
        ("http://192.0.2.5:8000/x", "k", True),       # non-loopback host
        ("HTTP://d.example.com/x", "k", True),
    ])
    def test_check_cleartext_token_matrix(self, url, key, warned, capsys):
        from shadowai_watch.cli import _check_cleartext_token
        _check_cleartext_token(url, key, insecure_http=False)
        assert ("cleartext" in capsys.readouterr().err) is warned

    def test_refuse_mode_ready_for_q3(self):
        import click as _click
        from shadowai_watch.cli import _check_cleartext_token
        with pytest.raises(_click.UsageError, match="--insecure-http"):
            _check_cleartext_token("http://d.example.com/x", "k", False, refuse=True)
        _check_cleartext_token("http://d.example.com/x", "k", True, refuse=True)

    def test_replay_argv_key_warns(self, home):
        r = CliRunner().invoke(main, ["export-replay", "--url", "https://d.example.com/x",
                                      "--api-key", "k", "--from-log",
                                      str(home / "missing.jsonl")])
        assert "--api-key puts the API key on the command line" in r.output



class TestIgnoreBroadGuard:
    def test_broad_pattern_refused(self, home):
        r = CliRunner().invoke(main, ["ignore", "add", "*"])
        assert r.exit_code == 2
        assert "would blind discovery" in r.output
        r = _run(["ignore", "list", "--format", "json"])
        assert r.output.strip() == ""

    def test_broad_pattern_with_flag(self, home):
        r = _run(["ignore", "add", "*", "--allow-broad-ignore"])
        assert r.exit_code == 0 and "Added ignored vendor: *" in r.output

    def test_narrow_pattern_ok(self, home):
        r = _run(["ignore", "add", "telemetry.example"])
        assert r.exit_code == 0

    def test_watch_flag_reaches_config(self, home, stop_before_monitoring):
        _watch(["--allow-broad-ignore"])
        assert stop_before_monitoring["config"].allow_broad_ignore is True
        _watch([])
        assert stop_before_monitoring["config"].allow_broad_ignore is False


class TestStateTrustWarning:
    def test_no_warning_when_not_root(self, home):
        cfg = ShadowAIWatchConfig()
        assert cfg.state_trust_warnings(euid=1000) == []

    def test_root_with_user_owned_state_warns(self, home):
        cfg = ShadowAIWatchConfig()
        cfg.ensure_dirs()
        cfg.ignored_vendors_file.write_text("")
        cfg.ignored_vendors_file.chmod(0o666)
        problems = cfg.state_trust_warnings(euid=0)
        if os.geteuid() == 0:  # pragma: no cover - CI as root owns the files
            assert any("group/other-writable" in p for p in problems)
        else:
            assert any(str(cfg.log_file.parent) in p and "not root" in p
                       for p in problems)
            assert any(str(cfg.ignored_vendors_file) in p
                       and "group/other-writable" in p for p in problems)

    def test_symlinked_state_file_flagged(self, home, tmp_path):
        cfg = ShadowAIWatchConfig()
        cfg.ensure_dirs()
        target = tmp_path / "elsewhere.jsonl"
        target.write_text("")
        cfg.known_vendors_file.symlink_to(target)
        problems = cfg.state_trust_warnings(euid=0)
        assert any(str(cfg.known_vendors_file) in p and "symlink" in p
                   for p in problems)

    def test_watch_prints_trust_warning_as_root(self, home, monkeypatch,
                                                stop_before_monitoring):
        monkeypatch.setattr(
            ShadowAIWatchConfig, "state_trust_warnings",
            lambda self, euid=None: ["/home/u/.shadowai_watch is owned by uid 1000, not root"],
        )
        r = _watch([])
        assert "running as root, but state that controls what is monitored" in r.output
        assert "owned by uid 1000" in r.output
