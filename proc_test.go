package main

import (
	"net"
	"strings"
	"testing"
)

func TestDecodeProcIP(t *testing.T) {
	tests := []struct {
		hex  string
		ipv6 bool
		want string
	}{
		{"0100007F", false, "127.0.0.1"},
		{"00000000", false, "0.0.0.0"},
		{"0701A8C0", false, "192.168.1.7"},
		{"5C117AFD0000E0A10000000058F82E8A", true, "fd7a:115c:a1e0::8a2e:f858"},
		{"00000000000000000000000001000000", true, "::1"},
		{"00000000000000000000000000000000", true, "::"},
	}
	for _, tt := range tests {
		ip, err := decodeProcIP(tt.hex, tt.ipv6)
		if err != nil {
			t.Fatalf("decodeProcIP(%q): %v", tt.hex, err)
		}
		if ip.String() != tt.want {
			t.Errorf("decodeProcIP(%q) = %s, want %s", tt.hex, ip, tt.want)
		}
	}
}

func TestParseProcNetTCP(t *testing.T) {
	data := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:9B55 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 25652 2 00000000759374ae 100 0 0 10 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 17983 1 000000002b4a88de 100 0 0 10 0
   2: 0100007F:1000 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 99999 1 0000000000000000 100 0 0 10 0
   3: 0100007F:9B55 0100007F:9999 01 00000000:00000000 00:00000000 00000000  1000        0 12345 2 0000000000000000 100 0 0 10 0
`
	entries, err := parseProcNetTCP(strings.NewReader(data), false, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2: %+v", len(entries), entries)
	}
	// 9B55 = 39765
	if entries[0].Port != 0x9B55 || !entries[0].Bind.Equal(net.ParseIP("127.0.0.1")) || entries[0].Inode != 25652 {
		t.Errorf("unexpected first entry: %+v", entries[0])
	}
	if entries[1].Port != 0x1000 || !entries[1].Bind.Equal(net.ParseIP("127.0.0.1")) {
		t.Errorf("unexpected second entry: %+v", entries[1])
	}
}

func TestUnitFromCgroup(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{"/user.slice/user-1000.slice/user@1000.service/app.slice/t3code.service", "t3code.service"},
		{"/user.slice/user-1000.slice/user@1000.service/app.slice/tailpages.service", "tailpages.service"},
		{"/user.slice/user-1000.slice/user@1000.service/app.slice/kitty-123.scope", ""},
		{"/user.slice/user-1000.slice/user@1000.service", ""},
		{"/system.slice/foo.service", ""},
		{"/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome.scope/session.service", "session.service"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := unitFromCgroup(tt.path); got != tt.want {
			t.Errorf("unitFromCgroup(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

func TestReadProcStatSelf(t *testing.T) {
	state, start, err := readProcStat(1)
	if err == nil {
		if state == 0 && start == 0 {
			t.Error("expected state/start for pid 1")
		}
	}
	// Our own process must be readable and have a non-zero start time.
	_, start, err = readProcStat(currentPIDForTest())
	if err != nil {
		t.Fatalf("readProcStat(self): %v", err)
	}
	if start == 0 {
		t.Error("expected non-zero start time")
	}
}

func currentPIDForTest() int {
	// avoid importing os just for tests elsewhere
	return ownPIDValue()
}
