#!/usr/bin/env bash
set -euo pipefail

if [[ -z "${AIVA_KAFKA_BROKERS:-}" ]]; then
  echo "Set AIVA_KAFKA_BROKERS to a reachable test broker." >&2
  exit 2
fi
if [[ ! -r /sys/kernel/btf/vmlinux ]]; then
  echo "Kernel BTF is unavailable at /sys/kernel/btf/vmlinux." >&2
  exit 2
fi

printf 'kernel=%s\n' "$(uname -r)"
printf 'arch=%s\n' "$(uname -m)"
clang --version | head -n 1
bpftool version
go version
make collector

set +e
timeout --signal=INT 20s ./bin/aiva-collector
status=$?
set -e
if [[ "$status" -ne 0 && "$status" -ne 124 && "$status" -ne 130 ]]; then
  echo "collector exited with status $status" >&2
  exit "$status"
fi
