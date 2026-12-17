package main

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"testing"
)

func vmessLink(t *testing.T, fields map[string]string) string {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return "vmess://" + base64.StdEncoding.EncodeToString(b)
}

const testUUID = "11111111-2222-3333-4444-555555555555"

func TestFingerprintIgnoresRemarkQueryOrderAndHostCase(t *testing.T) {
	a := "vless://" + testUUID + "@Example.com:443?type=ws&security=tls&path=%2Fws#first"
	b := "vless://" + testUUID + "@example.com:443?path=%2Fws&security=tls&type=ws#second%20name"
	if fingerprint(a) != fingerprint(b) {
		t.Fatalf("same config, different fingerprints:\n%s\n%s", canonical(a), canonical(b))
	}
	c := "vless://" + testUUID + "@example.com:8443?path=%2Fws&security=tls&type=ws#first"
	if fingerprint(a) == fingerprint(c) {
		t.Fatal("different ports got the same fingerprint")
	}
}

func TestFingerprintIgnoresLegacyVmessRemark(t *testing.T) {
	base := map[string]string{"v": "2", "add": "1.2.3.4", "port": "443", "id": testUUID, "net": "ws", "path": "/"}
	withName := map[string]string{"ps": "Germany 1"}
	for k, v := range base {
		withName[k] = v
	}
	if fingerprint(vmessLink(t, base)) != fingerprint(vmessLink(t, withName)) {
		t.Fatal("vmess remark changed the fingerprint")
	}
}

func TestLegacyVmessBecomesABuildableOutbound(t *testing.T) {
	cases := map[string]map[string]string{
		"ws+tls":          {"add": "example.com", "port": "443", "id": testUUID, "net": "ws", "host": "cdn.example.com", "path": "/ray", "tls": "tls", "sni": "cdn.example.com", "ps": "ws"},
		"grpc":            {"add": "example.com", "port": "443", "id": testUUID, "net": "grpc", "path": "svc", "type": "multi", "tls": "tls", "ps": "grpc"},
		"tcp+http header": {"add": "1.2.3.4", "port": "80", "id": testUUID, "net": "tcp", "type": "http", "host": "a.com", "path": "/", "ps": "tcp"},
		"numeric port":    {"add": "1.2.3.4", "port": "8080", "id": testUUID, "ps": "plain"},
	}
	for name, fields := range cases {
		t.Run(name, func(t *testing.T) {
			line := vmessLink(t, fields)
			converted, err := legacyVmessToURL(line)
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(converted)
			if err != nil || u.User.Username() != testUUID {
				t.Fatalf("converted link %q: %v", converted, err)
			}
			if _, err := outboundFor(line); err != nil {
				t.Fatalf("outboundFor(%s): %v", converted, err)
			}
		})
	}
}

func TestLegacyVmessGRPCPathIsTheServiceName(t *testing.T) {
	converted, err := legacyVmessToURL(vmessLink(t, map[string]string{"add": "a.com", "port": "443", "id": testUUID, "net": "grpc", "path": "svc"}))
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.Parse(converted)
	if q.Query().Get("serviceName") != "svc" || q.Query().Get("path") != "" {
		t.Fatalf("grpc query = %v", q.Query())
	}
}

func TestOutboundForOtherSchemes(t *testing.T) {
	for _, line := range []string{
		"vless://" + testUUID + "@example.com:443?type=ws&security=tls&sni=example.com&path=%2Fws#v",
		"trojan://pass@example.com:443?sni=example.com#t",
		"ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNz@1.2.3.4:8388#s",
		"hysteria2://pass@example.com:443?sni=example.com#h",
	} {
		if _, err := outboundFor(line); err != nil {
			t.Errorf("outboundFor(%s): %v", line, err)
		}
	}
	if _, err := outboundFor("vless://broken"); err == nil {
		t.Error("a broken link built an outbound")
	}
}

func TestServerHost(t *testing.T) {
	cases := map[string]string{
		"vless://" + testUUID + "@Example.COM:443#x":            "example.com",
		"trojan://p@[2001:db8::1]:443#x":                        "2001:db8::1",
		"hysteria2://p@hy.example.com:443,20000-30000/?sni=a#x": "hy.example.com",
		"bogus": "",
	}
	for line, want := range cases {
		if got := serverHost(line); got != want {
			t.Errorf("serverHost(%q) = %q, want %q", line, got, want)
		}
	}
}
