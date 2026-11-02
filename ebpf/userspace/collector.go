// AIVA-KS userspace collector.
// Loads the generated process sensor eBPF object, attaches it, drains its
// ring buffer, enriches with host metadata,
// and publishes structured JSON events to Kafka topic "raw.events".
//
// Build: requires cilium/ebpf, segmentio/kafka-go
//   go build -o bin/aiva-collector ./ebpf/userspace

package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -target bpf" ProcessSensor ../src/process_sensor.bpf.c -- -I../include

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/sasl/plain"
	"github.com/segmentio/kafka-go/sasl/scram"
)

// mirrors ebpf/include/events.h — field order and sizes must match exactly.
type rawEvent struct {
	TimestampNs   uint64
	Pid           uint32
	Tid           uint32
	Ppid          uint32
	Uid           uint32
	Gid           uint32
	Type          uint8
	_             [3]byte // struct padding to match C alignment
	Comm          [16]byte
	Filename      [256]byte
	Saddr         uint32
	Daddr         uint32
	Sport         uint16
	Dport         uint16
	Protocol      uint8
	_             [3]byte
	Addr          uint64
	Length        uint64
	ProtFlags     uint32
	PtraceRequest uint32
	TargetPid     uint32
	Ret           int32
}

var eventTypeNames = map[uint8]string{
	1: "execve", 2: "fork", 3: "clone", 4: "open", 5: "unlink",
	6: "connect", 7: "accept", 8: "ptrace", 9: "mprotect",
	10: "mmap", 11: "socket", 12: "bind", 13: "listen",
	14: "write",
}

// OutEvent is what actually gets published — schema shared with
// streaming/schemas/event.schema.json
type OutEvent struct {
	EventID   string                 `json:"event_id"`
	Time      string                 `json:"time"`
	HostID    string                 `json:"host_id"`
	PID       uint32                 `json:"pid"`
	TID       uint32                 `json:"tid"`
	PPID      uint32                 `json:"ppid"`
	UID       uint32                 `json:"uid"`
	Comm      string                 `json:"comm"`
	Syscall   string                 `json:"syscall"`
	Category  string                 `json:"category"`
	Args      map[string]interface{} `json:"args"`
	Signature string                 `json:"signature,omitempty"`
}

func kafkaTransport() (*kafka.Transport, error) {
	protocol := os.Getenv("AIVA_KAFKA_SECURITY_PROTOCOL")
	if protocol == "" || protocol == "PLAINTEXT" {
		return &kafka.Transport{}, nil
	}
	if protocol != "SSL" && protocol != "SASL_SSL" {
		return nil, fmt.Errorf("unsupported or unsafe Kafka security protocol %q", protocol)
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	caFile := os.Getenv("AIVA_KAFKA_SSL_CA_FILE")
	if caFile != "" {
		caBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caBytes) {
			return nil, fmt.Errorf("invalid Kafka CA certificate")
		}
		tlsConfig.RootCAs = pool
	}
	if certFile, keyFile := os.Getenv("AIVA_KAFKA_SSL_CERT_FILE"), os.Getenv("AIVA_KAFKA_SSL_KEY_FILE"); certFile != "" || keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	transport := &kafka.Transport{TLS: tlsConfig}
	if protocol == "SASL_SSL" {
		username, password := os.Getenv("AIVA_KAFKA_SASL_USERNAME"), os.Getenv("AIVA_KAFKA_SASL_PASSWORD")
		if username == "" || password == "" {
			return nil, fmt.Errorf("Kafka SASL credentials are required")
		}
		var err error
		switch os.Getenv("AIVA_KAFKA_SASL_MECHANISM") {
		case "PLAIN":
			transport.SASL = plain.Mechanism{Username: username, Password: password}
		case "SCRAM-SHA-256":
			transport.SASL, err = scram.Mechanism(scram.SHA256, username, password)
		case "SCRAM-SHA-512":
			transport.SASL, err = scram.Mechanism(scram.SHA512, username, password)
		default:
			return nil, fmt.Errorf("unsupported Kafka SASL mechanism")
		}
		if err != nil {
			return nil, err
		}
	}
	return transport, nil
}

func signEvent(out *OutEvent, secret string) error {
	if secret == "" {
		return nil
	}
	out.Signature = ""
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	err := encoder.Encode(out)
	if err != nil {
		return err
	}
	unsigned := bytes.TrimSpace(buffer.Bytes())
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(unsigned)
	out.Signature = hex.EncodeToString(mac.Sum(nil))
	return nil
}

func category(t uint8) string {
	switch t {
	case 1, 2, 3:
		return "process"
	case 4, 5, 14:
		return "file"
	case 6, 7, 11, 12, 13:
		return "network"
	case 8, 9, 10:
		return "memory"
	default:
		return "unknown"
	}
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func ipToStr(be uint32) string {
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, be)
	return ip.String()
}

func argsForRawEvent(re rawEvent) map[string]interface{} {
	args := map[string]interface{}{}
	switch re.Type {
	case 1: // execve
		args["filename"] = cstr(re.Filename[:])
	case 4: // openat
		args["filename"] = cstr(re.Filename[:])
		args["flags"] = re.ProtFlags
	case 5: // unlinkat
		args["filename"] = cstr(re.Filename[:])
	case 14: // write byte count; file descriptor path is not resolved
		args["bytes"] = re.Length
	case 6: // IPv4 connect attempt
		if re.Saddr != 0 {
			args["saddr"] = ipToStr(re.Saddr)
		}
		if re.Daddr != 0 {
			args["daddr"] = ipToStr(re.Daddr)
		}
		args["dport"] = re.Dport
	case 8: // ptrace
		args["ptrace_request"] = re.PtraceRequest
		args["target_pid"] = re.TargetPid
	case 9: // mprotect
		args["addr"] = re.Addr
		args["length"] = re.Length
		args["prot_flags"] = re.ProtFlags
	}
	return args
}

// binaryUnmarshal decodes the fixed-width struct shared with events.h.
func binaryUnmarshal(raw []byte, dst any) error {
	return binary.Read(bytes.NewReader(raw), binary.LittleEndian, dst)
}

func stableEventID(hostID string, raw []byte) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte(hostID))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write(raw)
	return hex.EncodeToString(hash.Sum(nil))
}

func configuredQueueSize() int {
	value, err := strconv.Atoi(os.Getenv("AIVA_COLLECTOR_QUEUE_SIZE"))
	if err != nil || value < 1 {
		return 1024
	}
	if value > 65536 {
		return 65536
	}
	return value
}

func kernelRingbufLost(counter interface {
	Lookup(key, valueOut interface{}) error
}) uint64 {
	var values []uint64
	key := uint32(0)
	if err := counter.Lookup(&key, &values); err != nil {
		return 0
	}
	var total uint64
	for _, value := range values {
		total += value
	}
	return total
}

func main() {
	hostID := os.Getenv("AIVA_HOST_ID")
	if hostID == "" {
		hostID = "unregistered-host"
	}
	kafkaBrokers := os.Getenv("AIVA_KAFKA_BROKERS")
	if kafkaBrokers == "" {
		kafkaBrokers = "localhost:9092"
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("removing memlock rlimit: %v", err)
	}

	// Objects are loaded via the bpf2go-generated process-sensor bindings.
	procObjs := ProcessSensorObjects{}
	if err := LoadProcessSensorObjects(&procObjs, nil); err != nil {
		log.Fatalf("loading process sensor objects: %v", err)
	}
	defer procObjs.Close()

	execLink, err := link.Tracepoint("syscalls", "sys_enter_execve", procObjs.TraceExecve, nil)
	if err != nil {
		log.Fatalf("attaching execve tracepoint: %v", err)
	}
	defer execLink.Close()

	forkLink, err := link.Tracepoint("sched", "sched_process_fork", procObjs.TraceFork, nil)
	if err != nil {
		log.Fatalf("attaching fork tracepoint: %v", err)
	}
	defer forkLink.Close()

	ptraceLink, err := link.Tracepoint("syscalls", "sys_enter_ptrace", procObjs.TracePtrace, nil)
	if err != nil {
		log.Fatalf("attaching ptrace tracepoint: %v", err)
	}
	defer ptraceLink.Close()

	mprotectLink, err := link.Tracepoint("syscalls", "sys_enter_mprotect", procObjs.TraceMprotect, nil)
	if err != nil {
		log.Fatalf("attaching mprotect tracepoint: %v", err)
	}
	defer mprotectLink.Close()

	connectLink, err := link.Tracepoint("syscalls", "sys_enter_connect", procObjs.TraceConnect, nil)
	if err != nil {
		log.Fatalf("attaching connect tracepoint: %v", err)
	}
	defer connectLink.Close()

	openLink, err := link.Tracepoint("syscalls", "sys_enter_openat", procObjs.TraceOpenat, nil)
	if err != nil {
		log.Fatalf("attaching openat tracepoint: %v", err)
	}
	defer openLink.Close()

	unlinkLink, err := link.Tracepoint("syscalls", "sys_enter_unlinkat", procObjs.TraceUnlinkat, nil)
	if err != nil {
		log.Fatalf("attaching unlinkat tracepoint: %v", err)
	}
	defer unlinkLink.Close()

	writeLink, err := link.Tracepoint("syscalls", "sys_enter_write", procObjs.TraceWrite, nil)
	if err != nil {
		log.Fatalf("attaching write tracepoint: %v", err)
	}
	defer writeLink.Close()

	rd, err := ringbuf.NewReader(procObjs.Events)
	if err != nil {
		log.Fatalf("opening ring buffer reader: %v", err)
	}
	defer rd.Close()

	transport, err := kafkaTransport()
	if err != nil {
		log.Fatalf("Kafka security configuration: %v", err)
	}
	writer := &kafka.Writer{
		Addr:         kafka.TCP(kafkaBrokers),
		Topic:        "raw.events",
		Balancer:     &kafka.Hash{}, // partition by key = host_id (ordering per host)
		WriteTimeout: 10 * time.Second,
		Transport:    transport,
	}
	defer writer.Close()
	metricsTopic := os.Getenv("AIVA_KAFKA_METRICS_TOPIC")
	if metricsTopic == "" {
		metricsTopic = "collector.metrics"
	}
	metricsWriter := &kafka.Writer{
		Addr: kafka.TCP(kafkaBrokers), Topic: metricsTopic,
		Balancer: &kafka.Hash{}, WriteTimeout: 5 * time.Second,
		Transport: transport,
	}
	defer metricsWriter.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	log.Printf("aiva-collector started host_id=%s kafka=%s", hostID, kafkaBrokers)
	log.Printf("network sensor attached: IPv4 connect attempts (destination address and port only)")
	var published, dropped, queueFull atomic.Uint64
	queue := make(chan kafka.Message, configuredQueueSize())
	producerDone := make(chan struct{})
	go func() {
		defer close(producerDone)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		batch := make([]kafka.Message, 0, 100)
		flush := func() {
			if len(batch) == 0 {
				return
			}
			count := len(batch)
			if err := writer.WriteMessages(context.Background(), batch...); err != nil {
				dropped.Add(uint64(count))
				log.Printf("Kafka batch publish failed records=%d: %v", count, err)
			} else {
				published.Add(uint64(count))
			}
			batch = batch[:0]
		}
		for {
			select {
			case message, ok := <-queue:
				if !ok {
					flush()
					return
				}
				batch = append(batch, message)
				if len(batch) >= cap(batch) {
					flush()
				}
			case <-ticker.C:
				flush()
			}
		}
	}()
	defer func() {
		close(queue)
		<-producerDone
	}()
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		var previous uint64
		for range ticker.C {
			count := published.Load()
			kernelLost := kernelRingbufLost(procObjs.RingbufLost)
			metric := map[string]interface{}{
				"type": "collector_metrics", "time": time.Now().UTC().Format(time.RFC3339Nano),
				"events_per_sec": float64(count-previous) / 10.0,
				"dropped_events": dropped.Load(), "queue_full_drops": queueFull.Load(),
				"kernel_ringbuf_lost": kernelLost,
			}
			payload, err := json.Marshal(metric)
			if err == nil {
				err = metricsWriter.WriteMessages(ctx, kafka.Message{Key: []byte(hostID), Value: payload})
			}
			if err != nil {
				log.Printf("collector metrics publish failed: %v", err)
			}
			log.Printf("collector_metrics events_per_sec=%.2f dropped_events=%d queue_full_drops=%d kernel_ringbuf_lost=%d",
				float64(count-previous)/10.0, dropped.Load(), queueFull.Load(), kernelLost)
			previous = count
		}
	}()

	go func() {
		<-ctx.Done()
		rd.Close()
	}()

	for {
		record, err := rd.Read()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("ring buffer read error: %v", err)
			continue
		}

		var re rawEvent
		if err := binaryUnmarshal(record.RawSample, &re); err != nil {
			log.Printf("decode error: %v", err)
			continue
		}
		if eventTypeNames[re.Type] == "" {
			dropped.Add(1)
			log.Printf("unknown event type: %d", re.Type)
			continue
		}

		// BPF timestamps use bpf_ktime_get_ns() (monotonic time since boot),
		// which cannot be formatted as UTC without a boot-time clock offset.
		// Record userspace receive time rather than publishing a false epoch.
		out := OutEvent{
			EventID:  stableEventID(hostID, record.RawSample),
			Time:     time.Now().UTC().Format(time.RFC3339Nano),
			HostID:   hostID,
			PID:      re.Pid,
			TID:      re.Tid,
			PPID:     re.Ppid,
			UID:      re.Uid,
			Comm:     cstr(re.Comm[:]),
			Syscall:  eventTypeNames[re.Type],
			Category: category(re.Type),
			Args:     argsForRawEvent(re),
		}

		if err := signEvent(&out, os.Getenv("AIVA_KAFKA_EVENT_HMAC_SECRET")); err != nil {
			dropped.Add(1)
			log.Printf("event signing failed")
			continue
		}
		payload, err := json.Marshal(out)
		if err != nil {
			dropped.Add(1)
			log.Printf("marshal error: %v", err)
			continue
		}

		message := kafka.Message{
			Key:   []byte(hostID),
			Value: payload,
		}
		select {
		case queue <- message:
		default:
			queueFull.Add(1)
			dropped.Add(1)
		}
	}
}
