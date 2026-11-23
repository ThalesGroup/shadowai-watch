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

import ipaddress
import json
import logging
import stat
import sys
import urllib.parse
from pathlib import Path

import click

from shadowai_watch import __version__
from shadowai_watch.config import ShadowAIWatchConfig, ExportConfig, LLM_PROVIDER_DOMAINS
from shadowai_watch.export.terminal_sink import safe_text


@click.group()
@click.version_option(__version__, prog_name="shadowai-watch")
@click.option("--log-file", type=click.Path(), default=None, help="Audit log path")
@click.option("--verbose", "-v", is_flag=True, help="Verbose logging")
@click.option("--quiet", "-q", is_flag=True, help="Suppress output")
@click.pass_context
def main(ctx, log_file, verbose, quiet):
    """shadowai-watch: AI Agent Discovery & Monitoring Tool"""
    ctx.ensure_object(dict)

    level = logging.WARNING
    if verbose:
        level = logging.DEBUG
    elif quiet:
        level = logging.ERROR
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(name)s %(levelname)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    config = ShadowAIWatchConfig()
    if log_file:
        config.log_file = Path(log_file)
    ctx.obj["config"] = config


# --- export credentials and transport (S5) ---------------------------------
#
# FIX_PLAN 2026-11-18 Q3 is still open: the booth dashboard is plain HTTP on
# port 8000. Until it is decided, a bearer token over cleartext http:// is
# WARNED about rather than refused, and --dashboard-host keeps its http://
# default. Once decided: set this to True and switch the --dashboard-host
# scheme to https:// (then --insecure-http becomes the explicit opt-out).
REFUSE_CLEARTEXT_TOKEN = False

_ARGV_KEY_WARNING = (
    "WARNING: {flag} puts the API key on the command line, where other local "
    "users can read it (ps, /proc/<pid>/cmdline). Prefer the "
    "SHADOWAI_WATCH_EXPORT_API_KEY environment variable or --api-key-file."
)


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _check_cleartext_token(
    url: str | None,
    api_key: str | None,
    insecure_http: bool,
    refuse: bool | None = None,
) -> None:
    """Warn (or, once Q3 is decided, refuse) a bearer token over plain http://.

    Loopback endpoints are exempt: the token does not leave the host.
    """
    if refuse is None:
        refuse = REFUSE_CLEARTEXT_TOKEN
    if not url or not api_key or insecure_http:
        return
    parts = urllib.parse.urlsplit(url)
    if parts.scheme.lower() != "http" or _is_loopback_host(parts.hostname):
        return
    msg = (
        f"the API key would be sent in cleartext over http:// to "
        f"{parts.hostname}. Use an https:// endpoint (--dashboard-url / "
        f"--export-url), or pass --insecure-http to accept this explicitly."
    )
    if refuse:
        raise click.UsageError(msg)
    click.echo(f"WARNING: {msg}", err=True)


def _read_api_key_file(path: str) -> str:
    """Read an API key from a file (first line, whitespace stripped)."""
    p = Path(path)
    try:
        mode = p.stat().st_mode
        text = p.read_text()
    except OSError as e:
        raise click.UsageError(f"cannot read --api-key-file {path}: {e}")
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        click.echo(
            f"WARNING: --api-key-file {path} is accessible by group/others "
            f"(mode {stat.S_IMODE(mode):o}); chmod 600 it.",
            err=True,
        )
    lines = text.splitlines()
    key = lines[0].strip() if lines else ""
    if not key:
        raise click.UsageError(f"--api-key-file {path} is empty")
    return key


@main.command()
@click.option("--mode", type=click.Choice(["auto", "polling", "sni", "ebpf", "all"]), default="auto")
@click.option("--interval", type=float, default=0.2, help="Scan interval in seconds")
@click.option("--dns-interval", type=float, default=60.0, help="DNS refresh interval")
@click.option("--watch-depth", type=int, default=3, help="Inotify recursive depth")
@click.option("--export-url", default=None, help="Export endpoint URL")
@click.option("--export-api-key", default=None, help="Export API key (visible in the process list; prefer --api-key-file or env var SHADOWAI_WATCH_EXPORT_API_KEY)")
@click.option("--api-key-file", type=click.Path(dir_okay=False), default=None, help="Read the export/dashboard API key from this file (first line). Keeps it out of the process list.")
@click.option("--insecure-http", is_flag=True, help="Accept sending the API key over plain http:// to a non-loopback host (silences the warning).")
@click.option("--export-ca-bundle", default=None, help="CA bundle for export TLS")
@click.option("--export-batch-size", type=int, default=None, help="Events per export batch")
@click.option("--export-no-tls-verify", is_flag=True, help="Disable TLS verification for export")
@click.option("--export-file", type=click.Path(), default=None, help="Also write export envelopes to a JSONL file (can run alongside --dashboard-host)")
@click.option("--dashboard-host", default=None, help="Dashboard host as HOST:PORT (e.g. dashboard.example.com:8443). Assumes http:// and /api/ingest/events/batch.")
@click.option("--dashboard-url", default=None, help="Full dashboard ingest URL. Use instead of --dashboard-host for custom scheme/path.")
@click.option("--dashboard-api-key", default=None, help="Dashboard bearer token (visible in the process list; prefer --api-key-file or env var SHADOWAI_WATCH_EXPORT_API_KEY)")
@click.option("--dashboard-no-tls-verify", is_flag=True, help="Disable TLS verification for dashboard endpoint")
@click.option("--heartbeat-interval", type=float, default=None, help="Seconds between dashboard heartbeats (0 disables). Default 30s or SHADOWAI_WATCH_HEARTBEAT_INTERVAL.")
@click.option("--no-terminal", is_flag=True, help="Suppress colored per-event terminal output")
@click.option("--allow-broad-ignore", is_flag=True, help="Apply ignore patterns that match half or more of the known AI-vendor domains (skipped by default).")
@click.pass_context
def watch(ctx, mode, interval, dns_interval, watch_depth,
          export_url, export_api_key, api_key_file, insecure_http,
          export_ca_bundle, export_batch_size,
          export_no_tls_verify, export_file,
          dashboard_host, dashboard_url, dashboard_api_key, dashboard_no_tls_verify,
          heartbeat_interval,
          no_terminal, allow_broad_ignore):
    """Start discovery and monitoring (main mode).

    Events always append to the local audit log (~/.shadowai_watch/audit.jsonl by
    default). Additional sinks (terminal, dashboard, file) can run in parallel.
    """
    config: ShadowAIWatchConfig = ctx.obj["config"]
    config.mode = mode
    config.scan_interval = interval
    config.dns_interval = dns_interval
    config.watch_depth = watch_depth

    # Key precedence: env var < --api-key-file < --dashboard-api-key /
    # --export-api-key (argv keys still work, with a warning).
    if api_key_file:
        config.export.api_key = _read_api_key_file(api_key_file)

    # --dashboard-* are aliases for --export-* targeting the dashboard endpoint.
    if dashboard_host:
        config.export.endpoint_url = f"http://{dashboard_host}/api/ingest/events/batch"
        config.export.enabled = True
    if dashboard_url:
        config.export.endpoint_url = dashboard_url
        config.export.enabled = True
    if dashboard_api_key:
        click.echo(_ARGV_KEY_WARNING.format(flag="--dashboard-api-key"), err=True)
        config.export.api_key = dashboard_api_key
    if dashboard_no_tls_verify:
        config.export.verify_tls = False

    if export_url:
        config.export.endpoint_url = export_url
        config.export.enabled = True
    if export_api_key:
        click.echo(_ARGV_KEY_WARNING.format(flag="--export-api-key"), err=True)
        config.export.api_key = export_api_key
    if export_ca_bundle:
        config.export.ca_bundle = export_ca_bundle
    if export_batch_size is not None:
        config.export.batch_size = export_batch_size
    if export_no_tls_verify:
        config.export.verify_tls = False
    if export_file:
        config.export.export_file = Path(export_file)
        config.export.enabled = True
    if heartbeat_interval is not None:
        config.export.heartbeat_interval = heartbeat_interval

    _check_cleartext_token(
        config.export.endpoint_url, config.export.api_key, insecure_http
    )
    config.allow_broad_ignore = allow_broad_ignore

    trust_problems = config.state_trust_warnings()
    if trust_problems:
        click.echo(
            "WARNING: running as root, but state that controls what is "
            "monitored is writable by a non-root user, who could change or "
            "suppress what gets recorded:\n"
            + "\n".join(f"  - {safe_text(p)}" for p in trust_problems)
            + "\n  Use a root-owned state directory (e.g. run sudo without "
            "preserving HOME).",
            err=True,
        )

    from shadowai_watch.monitoring.orchestrator import MonitorOrchestrator
    from shadowai_watch.discovery.ebpf_connect import EbpfConnectProbe
    from shadowai_watch.discovery.sni_sniffer import SniSniffer
    from shadowai_watch.util.privileges import Privileges

    privs = Privileges.detect()
    want_polling, want_sni, want_ebpf = _select_backends(config.mode, privs)

    orchestrator = MonitorOrchestrator(
        config, with_polling=want_polling, terminal=not no_terminal
    )

    enabled: list[str] = ["polling"] if want_polling else []

    is_auto = config.mode == "auto"

    if want_sni:
        sniffer = SniSniffer(orchestrator.vendors)
        if sniffer.is_available():
            orchestrator.add_scanner(sniffer)
            enabled.append("sni")
        elif is_auto:
            click.echo(
                "NOTE: SNI backend unavailable (CAP_NET_RAW not granted). "
                "Continuing without it.",
                err=True,
            )
        else:
            click.echo(
                "ERROR: --mode {} requested SNI backend, but CAP_NET_RAW is not available.\n"
                "  Fix one of:\n"
                "    sudo -E python3 -m shadowai_watch watch --mode {}\n"
                "    sudo setcap cap_net_raw=eip $(readlink -f $(which python3))\n"
                "  Then re-run.".format(config.mode, config.mode),
                err=True,
            )
            if not enabled:
                sys.exit(2)

    if want_ebpf:
        probe = EbpfConnectProbe(orchestrator._dns, orchestrator.vendors)
        ebpf_available = probe.is_available()
        if ebpf_available:
            orchestrator.add_scanner(probe)
            orchestrator.register_ebpf_connect(probe)
            enabled.append("ebpf-connect")
            if orchestrator.enable_ebpf_execve():
                enabled.append("ebpf-execve")
            if orchestrator.enable_ebpf_file():
                enabled.append("ebpf-file")
        elif is_auto:
            reason = getattr(probe, "unavailable_reason", None) or (
                "need root/CAP_BPF, libbpf >= 1.0, and kernel BTF"
            )
            click.echo(
                "NOTE: eBPF backends unavailable. Continuing with polling only.\n"
                "      Reason: {}".format(reason),
                err=True,
            )
        else:
            reason = getattr(probe, "unavailable_reason", None) or (
                "requires root/CAP_BPF, libbpf >= 1.0, and kernel BTF"
            )
            click.echo(
                "ERROR: --mode {} requested eBPF backend, but it could not be loaded.\n"
                "  Reason: {}".format(config.mode, reason),
                err=True,
            )
            if not enabled:
                sys.exit(2)

    if not enabled:
        click.echo(
            "ERROR: no discovery backend enabled.\n"
            "  --mode auto picks every backend whose capability is present;\n"
            "  none of polling/sni/ebpf could be started in this environment.",
            err=True,
        )
        sys.exit(2)

    orchestrator.run()


def _select_backends(mode: str, privs) -> tuple[bool, bool, bool]:
    """Return (want_polling, want_sni, want_ebpf) for the chosen mode.

    Exact modes (polling/sni/ebpf) enable ONLY that backend. `auto` picks
    every backend whose capability is present (polling is always available).
    `all` enables every backend; missing capabilities surface as start-up
    errors so the operator can fix them.
    """
    if mode == "polling":
        return (True, False, False)
    if mode == "sni":
        return (False, True, False)
    if mode == "ebpf":
        return (False, False, True)
    if mode == "all":
        return (True, True, True)
    # auto: best available; polling is the floor
    return (True, privs.can_net_raw, privs.can_ebpf)


@main.command()
@click.option("--format", "fmt", type=click.Choice(["table", "json"]), default="table")
@click.pass_context
def scan(ctx, fmt):
    """One-shot scan: show currently active LLM-connected processes."""
    config: ShadowAIWatchConfig = ctx.obj["config"]

    from shadowai_watch.discovery.dns_resolver import DnsResolver
    from shadowai_watch.discovery.local_loopback_scanner import LocalLoopbackScanner
    from shadowai_watch.discovery.proc_scanner import ProcNetScanner

    dns = DnsResolver(config.provider_domains, config.dns_interval)
    dns.resolve_all()

    vendors = _vendor_store(ctx)
    scanner = ProcNetScanner(dns, vendors)
    local_scanner = LocalLoopbackScanner(vendors)
    discovered = scanner.scan_once() + local_scanner.scan_once()

    if not discovered:
        click.echo("No AI agent processes detected.")
        return

    if fmt == "json":
        for proc_info, provider, domain in discovered:
            click.echo(
                json.dumps(
                    {
                        "pid": proc_info.pid,
                        "cmdline": proc_info.cmdline,
                        "exe": proc_info.exe_path,
                        "cwd": proc_info.cwd,
                        "provider": provider,
                        "domain": domain,
                    }
                )
            )
    else:
        click.echo(f"{'PID':<8} {'PROVIDER':<12} {'DOMAIN':<35} {'COMMAND'}")
        click.echo("-" * 90)
        for proc_info, provider, domain in discovered:
            cmd = safe_text(" ".join(proc_info.cmdline[:4]))
            if len(cmd) > 40:
                cmd = cmd[:37] + "..."
            click.echo(f"{proc_info.pid:<8} {safe_text(provider):<12} {safe_text(domain):<35} {cmd}")


@main.command("log")
@click.option("--agent-pid", type=int, default=None, help="Filter by agent PID")
@click.option("--event-type", "event_types", multiple=True, help="Filter by event type")
@click.option("--follow", "-f", is_flag=True, help="Tail the log")
@click.option("--format", "fmt", type=click.Choice(["json", "table"]), default="json")
@click.pass_context
def log_cmd(ctx, agent_pid, event_types, follow, fmt):
    """Query and filter the audit log."""
    config: ShadowAIWatchConfig = ctx.obj["config"]
    log_path = config.log_file

    if not log_path.exists():
        click.echo(f"No audit log found at {log_path}")
        return

    def matches(entry: dict) -> bool:
        ev = entry.get("event", entry)
        if agent_pid and ev.get("agent_pid") != agent_pid:
            return False
        if event_types and ev.get("event_type") not in event_types:
            return False
        return True

    if follow:
        import time

        with open(log_path) as f:
            f.seek(0, 2)  # end of file
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.5)
                    continue
                try:
                    entry = json.loads(line)
                    if matches(entry):
                        _print_entry(entry, fmt)
                except json.JSONDecodeError:
                    continue
    else:
        with open(log_path) as f:
            for line in f:
                try:
                    entry = json.loads(line)
                    if matches(entry):
                        _print_entry(entry, fmt)
                except json.JSONDecodeError:
                    continue


@main.command()
@click.pass_context
def domains(ctx):
    """List LLM provider domains being tracked (remote vendors only).

    Local runtimes have no DNS surface; use `vendors list` to see them.
    """
    config: ShadowAIWatchConfig = ctx.obj["config"]

    for provider, domain_list in sorted(config.provider_domains.items()):
        click.echo(f"  {provider}:")
        for domain in domain_list:
            click.echo(f"    {domain}")


@main.command("export-status")
@click.pass_context
def export_status(ctx):
    """Show export spool status."""
    config: ShadowAIWatchConfig = ctx.obj["config"]
    spool = config.export.spool_file

    if not spool.exists():
        click.echo("No spool file found. Export pipeline has not spooled any events.")
        return

    size = spool.stat().st_size
    count = 0
    try:
        with open(spool) as f:
            for _ in f:
                count += 1
    except OSError:
        pass

    click.echo(f"Spool file: {spool}")
    click.echo(f"Pending events: {count}")
    click.echo(f"Spool size: {size:,} bytes")


@main.command("export-replay")
@click.option("--url", required=True, help="Export endpoint URL")
@click.option("--api-key", default="", help="Export API key (visible in the process list; prefer --api-key-file or env var SHADOWAI_WATCH_EXPORT_API_KEY)")
@click.option("--api-key-file", type=click.Path(dir_okay=False), default=None, help="Read the API key from this file (first line)")
@click.option("--insecure-http", is_flag=True, help="Accept sending the API key over plain http:// to a non-loopback host")
@click.option("--from-log", "source", default=None, help="Source log file (default: audit log)")
@click.option("--no-tls-verify", is_flag=True, help="Disable TLS verification")
@click.pass_context
def export_replay(ctx, url, api_key, api_key_file, insecure_http, source, no_tls_verify):
    """Replay local audit log to an export server."""
    config: ShadowAIWatchConfig = ctx.obj["config"]
    source_path = Path(source) if source else config.log_file
    if api_key:
        click.echo(_ARGV_KEY_WARNING.format(flag="--api-key"), err=True)
    elif api_key_file:
        api_key = _read_api_key_file(api_key_file)
    _check_cleartext_token(url, api_key or config.export.api_key, insecure_http)

    if not source_path.exists():
        click.echo(f"Source file not found: {source_path}")
        return

    from shadowai_watch.export.queue import ExportQueue
    from shadowai_watch.export.worker import ExportWorker

    export_queue = ExportQueue(max_size=10000)
    worker = ExportWorker(
        queue=export_queue,
        endpoint_url=url,
        api_key=api_key or config.export.api_key,
        verify_tls=not no_tls_verify,
    )

    count = 0
    with open(source_path) as f:
        for line in f:
            try:
                envelope = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(envelope, dict) or "event" not in envelope:
                # Old flat-format line from before the envelope migration; skip.
                continue
            envelope["replayed"] = True
            export_queue.enqueue(envelope)
            count += 1

    click.echo(f"Queued {count} events for replay.")
    worker.start()

    import time
    while worker.sent_events + worker.failed_events < count:
        time.sleep(0.5)

    worker.stop()
    if worker.failed_events:
        click.echo(
            f"Replay finished with errors: {worker.sent_events}/{count} sent, "
            f"{worker.failed_events} dropped (server rejected or unreachable).",
            err=True,
        )
        sys.exit(1)
    click.echo(f"Replay complete. {worker.sent_events} events sent.")


def _vendor_store(ctx) -> "VendorStore":
    from shadowai_watch.discovery.vendors import VendorStore
    config: ShadowAIWatchConfig = ctx.obj["config"]
    store = VendorStore(
        known_path=config.known_vendors_file,
        ignored_path=config.ignored_vendors_file,
        seed_known=config.provider_domains,
        seed_local=config.local_runtimes,
    )
    store.load()
    return store


@main.group()
def vendors():
    """Manage the catalog of known AI vendors to monitor."""


@vendors.command("list")
@click.option("--format", "fmt", type=click.Choice(["table", "json"]), default="table")
@click.pass_context
def vendors_list(ctx, fmt):
    """Show the known-vendors list."""
    store = _vendor_store(ctx)
    entries = store.list_known()
    if fmt == "json":
        for e in entries:
            click.echo(json.dumps(e.to_dict()))
        return
    click.echo(f"{'NAME':<20} {'KIND':<7} {'MATCH':<44} CMDLINE PATTERN")
    click.echo("-" * 90)
    for e in entries:
        if e.local:
            kind = "local"
            match = "loopback:" + ",".join(str(p) for p in e.loopback_ports)
        else:
            kind = "remote"
            match = e.domain_pattern or ""
        click.echo(f"{e.name:<20} {kind:<7} {match:<44} {e.cmdline_pattern or ''}")


@vendors.command("add")
@click.argument("name")
@click.argument("domain", required=False)
@click.option("--cmdline", default=None, help="Optional cmdline glob (fnmatch)")
@click.option(
    "--local", "is_local", is_flag=True,
    help="Register a local-runtime vendor (loopback + port match) instead of a domain match.",
)
@click.option(
    "--port", "ports", type=int, multiple=True,
    help="Loopback port for a --local vendor (repeatable).",
)
@click.pass_context
def vendors_add(ctx, name, domain, cmdline, is_local, ports):
    """Add a known AI vendor.

    Remote (default):  shadowai-watch vendors add NAME DOMAIN [--cmdline GLOB]
    Local runtime:     shadowai-watch vendors add NAME --local --port PORT [--port ...]
    """
    from shadowai_watch.discovery.vendors import KnownVendor
    store = _vendor_store(ctx)

    if is_local:
        if not ports:
            raise click.UsageError("--local requires at least one --port PORT")
        if domain is not None:
            raise click.UsageError("--local does not take a DOMAIN argument")
        vendor = KnownVendor(
            name=name, local=True, loopback_ports=tuple(ports),
            cmdline_pattern=cmdline,
        )
        store.add_known(vendor)
        click.echo(
            f"Added local vendor: {name} -> loopback:{','.join(str(p) for p in ports)}"
        )
        return

    if domain is None:
        raise click.UsageError("DOMAIN is required for a remote vendor (or use --local)")
    store.add_known(
        KnownVendor(name=name, domain_pattern=domain, cmdline_pattern=cmdline)
    )
    click.echo(f"Added known vendor: {name} -> {domain}")


@vendors.command("remove")
@click.argument("name")
@click.pass_context
def vendors_remove(ctx, name):
    """Remove all known-vendor entries with the given NAME."""
    store = _vendor_store(ctx)
    removed = store.remove_known(name)
    click.echo(f"Removed {removed} entr{'y' if removed == 1 else 'ies'}.")


@main.group()
def ignore():
    """Manage the AI vendor ignore list."""


@ignore.command("list")
@click.option("--format", "fmt", type=click.Choice(["table", "json"]), default="table")
@click.pass_context
def ignore_list(ctx, fmt):
    """Show the ignored-vendors list."""
    store = _vendor_store(ctx)
    entries = store.list_ignored()
    if fmt == "json":
        for e in entries:
            click.echo(json.dumps(e.to_dict()))
        return
    click.echo(f"{'DOMAIN PATTERN':<40} ADDED AT")
    click.echo("-" * 70)
    for e in entries:
        click.echo(f"{e.domain_pattern:<40} {e.added_at}")


@ignore.command("add")
@click.argument("domain")
@click.option("--allow-broad-ignore", is_flag=True, help="Allow a pattern that matches half or more of the known AI-vendor domains. `watch` also needs --allow-broad-ignore to apply it.")
@click.pass_context
def ignore_add(ctx, domain, allow_broad_ignore):
    """Add an ignored vendor by DOMAIN pattern."""
    from shadowai_watch.discovery.vendors import IgnoredVendor
    store = _vendor_store(ctx)
    matched, total = store.ignore_coverage(domain)
    if store.is_broad_ignore(domain) and not allow_broad_ignore:
        raise click.UsageError(
            f"pattern {safe_text(domain)!r} matches {matched} of {total} known "
            f"AI-vendor domains and would blind discovery. Use a narrower "
            f"pattern, or pass --allow-broad-ignore."
        )
    store.add_ignored(IgnoredVendor(domain_pattern=domain))
    click.echo(f"Added ignored vendor: {safe_text(domain)}")


@ignore.command("remove")
@click.argument("domain")
@click.pass_context
def ignore_remove(ctx, domain):
    """Remove an ignored vendor by DOMAIN pattern."""
    store = _vendor_store(ctx)
    removed = store.remove_ignored(domain)
    click.echo(f"Removed {removed} entr{'y' if removed == 1 else 'ies'}.")


@main.command("export-vendors")
@click.option("--out", type=click.Path(), default=None, help="Destination (default: stdout)")
@click.pass_context
def export_vendors_cmd(ctx, out):
    """Dump known + ignored vendor lists to a JSON file."""
    store = _vendor_store(ctx)
    if out:
        with open(out, "w") as f:
            store.export(f)
        click.echo(f"Exported vendors to {out}")
    else:
        import sys
        store.export(sys.stdout)


@main.command("import-vendors")
@click.argument("path", type=click.Path(exists=True))
@click.option("--merge/--replace", default=True, help="Merge into existing (default) or replace")
@click.pass_context
def import_vendors_cmd(ctx, path, merge):
    """Bulk-load known + ignored vendor lists from a JSON file."""
    store = _vendor_store(ctx)
    with open(path) as f:
        added_k, added_i = store.load_from(f, merge=merge)
    verb = "merged" if merge else "replaced with"
    click.echo(
        f"Import complete: {verb} {added_k} known, {added_i} ignored vendors."
    )


def _print_entry(entry: dict, fmt: str):
    if fmt == "json":
        click.echo(json.dumps(entry))
        return

    # Table output goes to a terminal: every field is agent-controlled (or
    # read back from a log file that could be edited), so all of them pass
    # through safe_text(). JSON output above is already escaped by json.dumps.
    ev = entry.get("event", entry)
    ts = safe_text(str(ev.get("timestamp", ""))[:19])
    etype = ev.get("event_type", "?")
    pid = safe_text(ev.get("agent_pid", "?"))
    detail = ""
    if etype == "command_executed":
        detail = " ".join(map(str, ev.get("process_cmdline", [])[:4]))
    elif etype == "file_modified":
        detail = f"{ev.get('operation', '?')} {ev.get('path', '?')}"
    elif etype == "file_accessed":
        detail = f"{ev.get('operation', 'read')} {ev.get('path', '?')}"
    elif etype == "network_connection":
        detail = f"{ev.get('remote_hostname', ev.get('remote_ip', '?'))}:{ev.get('remote_port', '?')}"
    elif etype == "agent_discovered":
        runtime = ev.get("llm_runtime")
        tag = f" [{runtime}]" if runtime == "local" else ""
        detail = f"{ev.get('llm_domain', '?')} ({ev.get('llm_provider', '?')}){tag}"
    elif etype == "agent_exited":
        detail = f"duration={ev.get('duration_seconds', '?')}s"
    click.echo(f"{ts} [{safe_text(etype):<20}] PID {pid}: {safe_text(detail)}")
