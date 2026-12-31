package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	"google.golang.org/protobuf/encoding/prototext"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// startShadowsocksServer runs an Xray Shadowsocks server on loopback.
func startShadowsocksServer(t *testing.T, port int) {
	t.Helper()
	startXrayServer(t, fmt.Sprintf(`{"listen": "127.0.0.1", "port": %d, "protocol": "shadowsocks",
		"settings": {"method": "aes-128-gcm", "password": "test-pass", "network": "tcp"}}`, port))
}

// startXrayServer runs an Xray server with one inbound on loopback.
func startXrayServer(t *testing.T, inbound string) {
	t.Helper()
	// freedom refuses private addresses by default; the test target is on
	// loopback.
	config := fmt.Sprintf(`{
		"log": {"loglevel": "none"},
		"inbounds": [%s],
		"outbounds": [{"protocol": "freedom",
			"settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}]
	}`, inbound)
	decoded, err := serial.DecodeJSONConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	built, err := decoded.Build()
	if err != nil {
		t.Fatal(err)
	}
	server, err := core.New(built)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
}

func TestProbeProxyThroughARealServer(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	port := freePort(t)
	startShadowsocksServer(t, port)
	deadPort := freePort(t)

	ssLink := func(p int, password string) string {
		return fmt.Sprintf("ss://aes-128-gcm:%s@127.0.0.1:%d#x", password, p)
	}
	working := &entry{Line: ssLink(port, "test-pass"), TCPms: 1}
	wrongPassword := &entry{Line: ssLink(port, "wrong-pass"), TCPms: 1}
	dead := &entry{Line: ssLink(deadPort, "test-pass"), TCPms: 1}
	notBuildable := &entry{Line: "vless://broken", TCPms: 1}
	unreachable := &entry{Line: ssLink(deadPort, "x"), TCPms: -1, Status: statusUnreachable}

	entries := []*entry{working, wrongPassword, dead, notBuildable, unreachable}
	probeProxy(entries, proxyOptions{URL: target.URL, Timeout: 3 * time.Second, Workers: 4, Batch: 2}, newPacer(0))

	if working.Status != statusWorking || working.DelayMs <= 0 {
		t.Errorf("working config: status %q, delay %d", working.Status, working.DelayMs)
	}
	for name, e := range map[string]*entry{"wrong password": wrongPassword, "dead server": dead} {
		if e.Status != statusProxyFailed {
			t.Errorf("%s: status %q, want %q", name, e.Status, statusProxyFailed)
		}
	}
	if notBuildable.Status != statusUnsupported {
		t.Errorf("broken link: status %q, want %q", notBuildable.Status, statusUnsupported)
	}
	if unreachable.Status != statusUnreachable {
		t.Errorf("TCP-dead config was proxy tested: status %q", unreachable.Status)
	}
}

// The app's core runs VLESS and Trojan without TLS to public addresses,
// which Xray's JSON builder refuses; they must be built and tested, with
// their real server, not marked unsupported.
func TestPlaintextVlessAndTrojanAreBuiltLikeDXcore(t *testing.T) {
	cases := map[string]string{
		"trojan raw":    "trojan://p@plain.example.com:2053#x",
		"vless ws":      "vless://" + testUUID + "@plain.example.com:80?type=ws&security=none&path=%2F#x",
		"vless ws host": "vless://" + testUUID + "@plain.example.com:443?type=ws&security=&host=cdn.example.org&path=%2Fa#x",
		"trojan ip":     "trojan://p@104.17.97.5:2053?#x",
	}
	for name, line := range cases {
		t.Run(name, func(t *testing.T) {
			outbound, err := outboundFor(line)
			if err != nil {
				t.Fatalf("not built: %v", err)
			}
			proxy, err := outbound.ProxySettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			text := prototext.Format(proxy) + prototext.Format(outbound.SenderSettings)
			if strings.Contains(line, "plain.example.com") && !strings.Contains(text, "plain.example.com") {
				t.Errorf("real server missing from %s", text)
			}
			if strings.Contains(text, placeholderHost) {
				t.Errorf("placeholder left in %s", text)
			}
		})
	}
	withTLS := &entry{Line: "trojan://p@104.17.97.5:443?security=tls&sni=a.com#x", TCPms: 1}
	plain := &entry{Line: cases["vless ws"], TCPms: 1}
	markUnsupported([]*entry{withTLS, plain})
	if withTLS.Status != "" || plain.Status != "" {
		t.Errorf("marked unsupported: %q, %q", withTLS.Status, plain.Status)
	}
}

func TestAnOutboundBuiltLikeDXcoreCarriesTraffic(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	port := freePort(t)
	startXrayServer(t, fmt.Sprintf(`{"listen": "127.0.0.1", "port": %d, "protocol": "vless",
		"settings": {"clients": [{"id": %q}], "decryption": "none"},
		"streamSettings": {"network": "ws", "wsSettings": {"path": "/ws"}}}`, port, testUUID))

	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?type=ws&security=none&path=%%2Fws#x", testUUID, port)
	detour, err := plaintextDetour(link)
	if err != nil {
		t.Fatal(err)
	}
	outbound, err := buildLikeDXcore(detour)
	if err != nil {
		t.Fatal(err)
	}
	outbound.Tag = "p0"
	e := &entry{Line: link, TCPms: 1}
	if err := probeBatch([]*entry{e}, []*core.OutboundHandlerConfig{outbound}, proxyOptions{URL: target.URL, Timeout: 3 * time.Second, Workers: 1}, newPacer(0)); err != nil {
		t.Fatal(err)
	}
	if e.Status != statusWorking {
		t.Fatalf("status %q, want %q", e.Status, statusWorking)
	}
}

// Xray's builder panics on a VLESS encryption ending in "."; the CI run of
// 2026-12-17 stopped on such a link.
func TestABuilderPanicMakesTheConfigUnsupported(t *testing.T) {
	line := "vless://" + testUUID + "@a.com:443?security=tls&sni=a.com&type=tcp&encryption=mlkem768x25519plus.native.1rtt.#x"
	if _, err := outboundFor(line); err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("outboundFor = %v, want the recovered panic", err)
	}
	e := &entry{Line: line, TCPms: 1}
	probeProxy([]*entry{e}, proxyOptions{URL: "http://127.0.0.1:1", Timeout: time.Second, Workers: 1, Batch: 1}, newPacer(0))
	if e.Status != statusUnsupported {
		t.Fatalf("status %q, want %q", e.Status, statusUnsupported)
	}
}

func TestSettleUDP(t *testing.T) {
	failed := func() *entry { return &entry{Line: "hysteria2://p@a.com:443", Status: statusProxyFailed} }

	// No UDP config worked: the runner probably drops UDP, keep them.
	alone := failed()
	settleUDP([]*entry{alone, {Line: "trojan://p@a.com:443", Status: statusWorking}})
	if alone.Status != statusProxyFailed {
		t.Errorf("with no UDP config working: %q", alone.Status)
	}

	// Some worked: the failed ones are really unreachable.
	f := failed()
	settleUDP([]*entry{f, {Line: "hy2://p@b.com:443", Status: statusWorking}})
	if f.Status != statusUnreachable {
		t.Errorf("with UDP working elsewhere: %q", f.Status)
	}
}
