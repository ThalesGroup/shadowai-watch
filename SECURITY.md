# Security Policy

<!-- Owner sign-off pending (FIX_PLAN 2026-11-18 #11): the reporting channel
     (open question Q8: Thales PSIRT + GitHub private vulnerability reporting
     vs. a team alias vs. the current address) and the response times below. -->

`shadowai-watch` is a host monitoring tool that often runs as root, so we take
reports about it seriously. Thank you for helping keep its users safe.

## Supported versions

| Version | Supported          |
| ------- | ------------------ |
| 0.3.x   | :white_check_mark: |
| < 0.3   | :x:                |

Security fixes go into a patch release of the latest minor version.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Email **oss@thalesgroup.com** with:

- the version (`shadowai-watch --version`) or commit, the distribution and kernel;
- the monitoring mode (`polling`, `sni`, `ebpf`) and whether it ran as root;
- steps to reproduce, and what an attacker gains (for example: escape detection,
  tamper with the audit log, gain privileges through the watcher, leak the export
  API key).

You can expect:

- an acknowledgement within **5 business days**;
- an initial assessment (accepted or declined, with reasons) within **10 business days**;
- a status update at least every **2 weeks** until the issue is resolved.

## Disclosure policy

We follow coordinated disclosure. Once a report is accepted, we agree a
disclosure date with the reporter, by default no later than **90 days** after
the report, earlier if a fix ships sooner. We credit reporters in the release
notes unless they ask us not to. If a report is declined, you are free to
publish it.

## Security update policy

Fixes are published as a GitHub release of the affected minor version, with
release notes describing the issue, affected versions and any action needed.
Significant issues also get a GitHub security advisory.

## Security-related configuration

- **Run as root, with root-owned state, for tamper-evidence.** Run unprivileged,
  `shadowai-watch` is a visibility tool, not a security boundary: an agent
  running as the same user can stop it or edit its state and log. Use plain
  `sudo` (not `sudo -E`) so state lives in `/root/.shadowai_watch/`, and
  install the tool root-owned. `watch` warns at start-up when it runs as root
  with state that a non-root user can write.
- **Export over HTTPS** and keep the API key out of the command line:
  use `--dashboard-url https://…` with `--api-key-file` (mode 600) or the
  `SHADOWAI_WATCH_EXPORT_API_KEY` environment variable. Plain `http://`
  (`--dashboard-host`) sends events and the key unencrypted; use it only on a
  trusted lab network. Never use `--dashboard-no-tls-verify` /
  `--export-no-tls-verify` outside development.
- **Ignore list.** Patterns that match half or more of the known AI-vendor
  domains are not applied unless `--allow-broad-ignore` is given, and
  suppressed connections are reported in the log. Review
  `ignored_vendors.jsonl` like any other security configuration.
- **Ship events off the host** (dashboard or SIEM) if you need evidence that
  survives a compromise of the monitored machine.

## Known security gaps and future enhancements

These are known limitations, not vulnerabilities; reports that extend them in
new ways are still welcome.

- Unprivileged mode is not tamper-resistant (see above).
- Polling mode can miss commands that exit between scans. In eBPF mode a
  command's details are read from `/proc` after the exec, so one that exits
  immediately can still be missed.
- Network visibility covers TCP connects and TLS SNI. QUIC/UDP, traffic through
  HTTP proxies (`CONNECT`) and encrypted ClientHello are not attributed to a
  vendor. The SNI parser does not reassemble TCP, so a ClientHello whose
  `server_name` comes after a large extension in a later segment is missed.
- Containers and other PID namespaces are not handled specially.
- The prebuilt eBPF objects target x86_64; file paths longer than 255 bytes
  are truncated in eBPF events.
- The audit log lives on the monitored host; root on that host can rewrite it.

## For contributors

Never commit credentials, tokens, internal hostnames or addresses, or real
packet captures. Use placeholders such as `dashboard.example.com`, and run a
secret scanner before you push.
