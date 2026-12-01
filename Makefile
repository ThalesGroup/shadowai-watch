# shadowai-watch build pipeline
#
# Everyday targets:
#   make bpf       compile the CO-RE BPF objects (needs clang + libbpf-dev + bpftool;
#                  VMLINUX=auto|kernel|ci|PATH picks the vmlinux.h, default auto)
#   make verify    check committed BPF objects are in sync with their sources
#   make test      run the unit test suite
#   make wheel     build the distributable wheel (from committed objects)
#   make build     verify + test + wheel  (what the pre-push hook runs)
#   make hooks     install the git pre-push hook
#   make clean     remove build artifacts
#
# `make bpf` is the ONLY target that needs the BPF toolchain. Everything else
# -- including building the wheel -- works from the committed objects alone.
PYTHON ?= python3
# vmlinux.h source for `make bpf`: auto | kernel | ci | PATH (see bpf/build.sh)
VMLINUX ?= auto

.PHONY: all build bpf verify test wheel hooks clean

all: build

build: verify test wheel

bpf:
	./bpf/build.sh --vmlinux $(VMLINUX)

verify:
	$(PYTHON) tools/verify_bpf_objects.py

test:
	PYTHONPATH=. $(PYTHON) -m pytest -q tests/

wheel: verify
	rm -rf dist build *.egg-info
	$(PYTHON) -m pip wheel --no-deps -w dist .
	$(PYTHON) tools/check_wheel.py

hooks:
	$(PYTHON) tools/install_hooks.py

clean:
	rm -rf dist build *.egg-info
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
