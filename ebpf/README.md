# eBPF Sensor Layer

## Toolchain
- clang/LLVM >= 15 with the BPF target, `bpftool`, and kernel BTF at `/sys/kernel/btf/vmlinux`
- libbpf headers >= 1.3 (for `<bpf/...>` headers used to compile the probes)
- Linux kernel >= 5.8 with BTF enabled; loading requires `CAP_BPF` + `CAP_PERFMON` or root
- Go 1.22+; dependency versions are pinned in `ebpf/userspace/go.mod`

## Build steps

```bash
# Generate vmlinux.h, run bpf2go, and build from the repository root.
make collector
```

## Running

Requires `CAP_BPF` + `CAP_PERFMON` (kernel >= 5.8) or root.

```bash
sudo AIVA_HOST_ID=$(hostname) AIVA_KAFKA_BROKERS=localhost:9092 ./bin/aiva-collector
```

## Notes on collector.go

`collector.go` attaches the process probes and the `sys_enter_connect` probe,
decodes their shared ring buffer, and publishes JSON to Kafka using a bounded
queue and batched writes. Network events represent IPv4 connect attempts with
destination address and port. They do not prove the connection succeeded.
IPv6, local/source addresses, connection results, and accepted inbound sessions
are not captured. Published `time` is userspace receive time because the BPF timestamp
is monotonic and the current collector does not calculate a boot-time-to-UTC
offset. Kafka write failures, decode failures, queue-full drops, and kernel
ring-buffer reservation failures are counted in periodic collector metrics.
The ring-buffer loss counter is a per-CPU BPF map read by the userspace
collector.
`LoadProcessSensorObjects()` and the `ProcessSensorObjects` type are produced
by the bpf2go workflow above; the collector allocates the generated object
struct and passes it to that loader. `binaryUnmarshal` is a thin wrapper around
`encoding/binary.Read` with a
`binary.LittleEndian` reader over `bytes.NewReader(raw)`, matching the
`struct aiva_event` layout in `include/events.h` field-for-field. Struct
padding (the `_ [3]byte` fields) exists because C struct alignment differs
from Go's default packing. Run `make collector` from the repository root on
a supported Linux host to regenerate `vmlinux.h`, run `go generate`, and build
`bin/aiva-collector`.

## Kernel build/run matrix

Run `scripts/kernel-matrix.sh` inside each supported Linux VM with Kafka
reachable at `AIVA_KAFKA_BROKERS`. It prints kernel/tool versions, builds the
CO-RE objects against that VM's `/sys/kernel/btf/vmlinux`, then loads and runs
the collector for 20 seconds. Record the output in release verification notes.
CI builds the object but does not load eBPF or verify runtime attachment.
