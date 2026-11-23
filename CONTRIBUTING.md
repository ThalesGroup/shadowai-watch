# Contributing to shadowai-watch

<!-- Owner sign-off pending (FIX_PLAN 2026-11-18 #11): the sign-off policy
     (DCO below vs. a Thales CLA) and the review rules. -->

Thanks for your interest. Bug reports, fixes, new vendor entries and
documentation improvements are all welcome.

**Security problems:** please do not open a public issue; follow
[SECURITY.md](SECURITY.md) instead.

## Issues

- Search existing issues first.
- For a bug, include the version (`shadowai-watch --version`), distribution
  and kernel, the monitoring mode (`polling`, `sni`, `ebpf`), whether it ran
  as root, and the relevant lines of the audit log or terminal output.
  **Redact** hostnames, internal addresses, usernames, tokens and paths that
  identify your environment.
- For a feature, describe the use case before the implementation.

## Pull requests

1. Fork the repository and create a topic branch from `main`.
2. Keep each pull request to one change; open an issue first for anything
   large or for a change to the wire protocol
   ([docs/DASHBOARD_PROTOCOL.md](docs/DASHBOARD_PROTOCOL.md)).
3. Add or update tests for every behaviour change, and update the README or
   docs when user-visible behaviour changes.
4. Make sure `make build` passes (see below).
5. Sign off your commits (see below).

A maintainer reviews every pull request. At least one approving review and a
green CI run are required to merge.

### Sign-off (Developer Certificate of Origin)

By contributing you certify the [Developer Certificate of Origin](https://developercertificate.org/):
you wrote the change, or otherwise have the right to submit it under the
project's license. Add a `Signed-off-by` line to each commit with
`git commit -s`.

### License

The project is licensed under Apache 2.0 ([LICENSE](LICENSE)); contributions
are accepted under the same license. New source files start with the Apache
2.0 header used in the existing files ("Copyright 2026 Thales").

## Development

### Set-up

```bash
git clone https://github.com/ThalesGroup/shadowai-watch.git
cd shadowai-watch
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pip install -e .
make hooks      # optional: run the build pipeline before every push
```

### Coding style

- Python 3.10+, standard library first. `click` is the only runtime
  dependency; please discuss before adding another.
- Follow the style of the surrounding code (PEP 8, type hints, docstrings
  that explain *why*).
- Anything the monitored agent controls (command lines, paths, hostnames)
  is untrusted: escape it before printing it to a terminal (`safe_text()` in
  `export/terminal_sink.py`), and never follow symlinks when writing as root.
- Do not commit credentials, internal hostnames or addresses, or real
  packet captures; use `example.com` placeholders.

### Testing

```bash
make test       # unit tests (PYTHONPATH=. python -m pytest -q tests/)
make verify     # committed BPF objects match their sources
make build      # verify + test + wheel: what CI and the pre-push hook run
```

- The full suite needs **Linux**: many tests use `/proc`, inotify and
  `AF_PACKET`. On macOS those tests fail; the pure-Python parts
  (parsers, CLI, export, audit log, vendor store) still run.
- Loading and attaching the eBPF programs needs root and a kernel with BTF;
  test eBPF changes on a Linux host with `--mode ebpf` in addition to the
  unit tests.

### Changing the eBPF programs

The compiled CO-RE objects in `shadowai_watch/bpf_obj/` are committed so
users need no compiler. If you change `bpf/*.bpf.c`:

```bash
sudo apt-get install clang llvm libbpf-dev bpftool   # one-time, on Linux
make bpf                                              # runs bpf/build.sh
git add bpf/ shadowai_watch/bpf_obj/
```

`bpf/build.sh` generates `vmlinux.h` from the running kernel's BTF. If that
header does not compile with your clang (very new kernels can emit
constructs older clang rejects), it says so and falls back to the committed
`bpf/ci/vmlinux.h`, the same input CI uses. Pick the header explicitly with
`make bpf VMLINUX=kernel|ci|/path/to/vmlinux.h` (or `bpf/build.sh --vmlinux …`).

Commit the sources, objects and `build_manifest.txt` together. `make verify`,
CI and the pre-push hook fail when a source changed without a rebuild.
Keep each event struct in sync with its Python decoder (the struct comment
names it), and keep new programs optional in the Python loader until the
objects that contain them are released.

### Pull request checklist

- [ ] Tests added or updated, and `make build` passes
- [ ] README / docs updated for user-visible changes
- [ ] BPF objects rebuilt if `bpf/*.bpf.c` changed
- [ ] No secrets, internal hosts or real captures in the diff
- [ ] Commits signed off (`git commit -s`)
