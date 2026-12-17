package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
)

// fingerprint names a config by what makes it connect: its scheme, server,
// credentials and transport. The remark (the #fragment, or "ps" in a legacy
// vmess payload) is left out, and query parameters are sorted, so the same
// server posted under different names in different sources is tested once.
func fingerprint(line string) string {
	sum := sha256.Sum256([]byte(canonical(line)))
	return hex.EncodeToString(sum[:8])
}

func canonical(line string) string {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "vmess://") {
		if fields, err := legacyVmessFields(line); err == nil {
			delete(fields, "ps")
			// json.Marshal sorts map keys, so field order doesn't matter.
			if b, err := json.Marshal(fields); err == nil {
				return "vmess:" + string(b)
			}
		}
	}
	u, err := url.Parse(line)
	if err != nil || u.Host == "" {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			return line[:i]
		}
		return line
	}
	u.Fragment = ""
	u.RawFragment = ""
	u.Host = strings.ToLower(u.Host)
	u.RawQuery = u.Query().Encode()
	return u.String()
}

// serverHost is the address a config connects to, lower-cased and without
// the port, or "" when it can't be read.
func serverHost(line string) string {
	host, _, err := extractHostPort(line)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.Trim(host, "[]"))
}

// legacyVmessFields decodes a vmess://<base64 JSON> link (the v2rayN format
// almost every public source uses). Values are kept as strings.
func legacyVmessFields(line string) (map[string]string, error) {
	raw := strings.TrimPrefix(strings.TrimSpace(line), "vmess://")
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		raw = raw[:i]
	}
	payload, err := decodeVmessBase64(raw)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		return nil, err
	}
	fields := make(map[string]string, len(m))
	for k, v := range m {
		switch val := v.(type) {
		case string:
			fields[k] = val
		case float64:
			fields[k] = strconv.FormatFloat(val, 'f', -1, 64)
		case bool:
			fields[k] = strconv.FormatBool(val)
		}
	}
	return fields, nil
}

// legacyVmessToURL rewrites a legacy vmess link as a standard VMess share
// URL (vmess://id@host:port?type=...), the only vmess form libXray parses.
func legacyVmessToURL(line string) (string, error) {
	f, err := legacyVmessFields(line)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	set := func(key, value string) {
		if value = strings.TrimSpace(value); value != "" {
			q.Set(key, value)
		}
	}

	network := strings.ToLower(f["net"])
	switch network {
	case "", "tcp":
		network = "tcp"
	case "h2":
		network = "http"
	case "splithttp":
		network = "xhttp"
	}
	q.Set("type", network)
	set("encryption", f["scy"])
	set("host", f["host"])

	switch network {
	case "grpc":
		set("serviceName", f["path"])
		if mode := f["type"]; mode == "multi" || mode == "gun" {
			q.Set("mode", mode)
		}
	case "tcp", "kcp", "quic":
		set("path", f["path"])
		if header := f["type"]; header != "" && header != "none" {
			q.Set("headerType", header)
		}
	default:
		set("path", f["path"])
	}

	if security := strings.ToLower(f["tls"]); security == "tls" || security == "reality" {
		q.Set("security", security)
		set("sni", f["sni"])
		set("alpn", f["alpn"])
		set("fp", f["fp"])
		set("pbk", f["pbk"])
		set("sid", f["sid"])
	}

	u := url.URL{
		Scheme:   "vmess",
		User:     url.User(f["id"]),
		Host:     joinHostPort(f["add"], f["port"]),
		RawQuery: q.Encode(),
		Fragment: f["ps"],
	}
	return u.String(), nil
}

func joinHostPort(host, port string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return host + ":" + port
}
