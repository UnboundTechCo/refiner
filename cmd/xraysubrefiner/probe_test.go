package main

import (
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestHysteriaHostPort(t *testing.T) {
	cases := []struct {
		line string
		host string
		port int
	}{
		{"hysteria2://pass@example.com:443?sni=a#x", "example.com", 443},
		{"hy2://pass@example.com:20000-30000/?obfs=salamander", "example.com", 20000},
		{"hysteria2://pass@example.com:443,5000-6000#x", "example.com", 443},
		{"hysteria2://pass@[2001:db8::1]:8443#x", "2001:db8::1", 8443},
		{"hysteria2://user:pa@ss@example.com#x", "example.com", 443},
	}
	for _, c := range cases {
		host, port, err := hysteriaHostPort(c.line)
		if err != nil || host != c.host || port != c.port {
			t.Errorf("hysteriaHostPort(%q) = %q, %d, %v; want %q, %d", c.line, host, port, err, c.host, c.port)
		}
	}
	if _, _, err := hysteriaHostPort("hysteria2://pass@example.com:abc"); err == nil {
		t.Error("a bad port was accepted")
	}
}

func TestValidateAcceptsHysteria2(t *testing.T) {
	if err := validateLine("hysteria2://pass@example.com:443?sni=a#x"); err != nil {
		t.Fatalf("hysteria2 rejected: %v", err)
	}
	if err := validateLine("hysteria2://example.com:443"); err == nil {
		t.Fatal("hysteria2 without auth accepted")
	}
}

// TestProbeTCPTestsEveryConfigOnce covers the old cap: every config is
// tested, and configs on the same server share one connect.
func TestProbeTCPTestsEveryConfigOnce(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			conn.Close()
		}
	}()
	open := listener.Addr().(*net.TCPAddr).Port

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	closed.Close()

	var entries []*entry
	for i := range 1500 {
		entries = append(entries, &entry{Line: "trojan://p" + strconv.Itoa(i) + "@127.0.0.1:" + strconv.Itoa(open) + "#x"})
	}
	dead := &entry{Line: "trojan://p@127.0.0.1:" + strconv.Itoa(closedPort) + "#x"}
	udp := &entry{Line: "hysteria2://p@127.0.0.1:" + strconv.Itoa(closedPort) + "#x"}
	entries = append(entries, dead, udp)

	probeTCP(entries, time.Second, 16, newPacer(0))

	for i, e := range entries[:1500] {
		if e.TCPms <= 0 {
			t.Fatalf("config %d on the open port got TCPms %d", i, e.TCPms)
		}
	}
	if dead.TCPms != -1 {
		t.Errorf("closed port got TCPms %d, want -1", dead.TCPms)
	}
	if udp.TCPms != 0 {
		t.Errorf("hysteria2 config was TCP tested: TCPms %d", udp.TCPms)
	}
	time.Sleep(50 * time.Millisecond)
	if n := accepted.Load(); n != 1 {
		t.Errorf("open server got %d connects, want 1 shared by all its configs", n)
	}
}
