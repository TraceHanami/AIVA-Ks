package main

import (
	"encoding/json"
	"testing"
)

func TestIPv4ConnectEventUsesSharedSchemaFields(t *testing.T) {
	args := argsForRawEvent(rawEvent{Type: 6, Daddr: 0x7f000001, Dport: 8443})
	if args["daddr"] != "127.0.0.1" || args["dport"] != uint16(8443) {
		t.Fatalf("unexpected network args: %#v", args)
	}
	event := OutEvent{
		EventID: "connect-test", Time: "2026-10-22T10:00:00Z", HostID: "test-host",
		PID: 42, Syscall: "connect", Category: "network", Args: args,
	}
	payload, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["syscall"] != "connect" || decoded["category"] != "network" {
		t.Fatalf("event is not a network connection event: %s", payload)
	}
}

func TestFileAndWriteSensorsUseSchemaFields(t *testing.T) {
	opened := argsForRawEvent(rawEvent{Type: 4, Filename: [256]byte{'/', 'e', 't', 'c'}, ProtFlags: 65})
	if opened["filename"] != "/etc" || opened["flags"] != uint32(65) {
		t.Fatalf("unexpected openat args: %#v", opened)
	}
	written := argsForRawEvent(rawEvent{Type: 14, Length: 2048})
	if written["bytes"] != uint64(2048) {
		t.Fatalf("unexpected write args: %#v", written)
	}
}
