package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// isUDPScheme says whether a config runs over UDP (QUIC), where a TCP
// connect says nothing about the server; those go straight to the proxy test.
func isUDPScheme(line string) bool {
	l := strings.ToLower(line)
	return strings.HasPrefix(l, "hysteria2://") || strings.HasPrefix(l, "hy2://")
}

// probeTCP connects to the server of every TCP config, all of them, with no
// cap. Configs that share a server address share one connect. It sets TCPms
// to the connect time, or -1 when the server can't be reached.
func probeTCP(entries []*entry, timeout time.Duration, workers int) {
	byAddr := map[string][]*entry{}
	for _, e := range entries {
		if isUDPScheme(e.Line) {
			continue
		}
		host, port, err := extractHostPort(e.Line)
		if err != nil || host == "" || port == 0 {
			e.TCPms = -1
			continue
		}
		addr := net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
		byAddr[addr] = append(byAddr[addr], e)
	}

	if workers <= 0 {
		workers = 256
	}
	addrs := make(chan string)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for addr := range addrs {
				ms := dialMs(addr, timeout)
				mu.Lock()
				for _, e := range byAddr[addr] {
					e.TCPms = ms
				}
				mu.Unlock()
			}
		}()
	}
	for addr := range byAddr {
		addrs <- addr
	}
	close(addrs)
	wg.Wait()
}

// dialMs returns how long a TCP connect to addr took in milliseconds (at
// least 1), or -1 when it failed.
func dialMs(addr string, timeout time.Duration) int {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return -1
	}
	conn.Close()
	return max(1, int(time.Since(start).Milliseconds()))
}

func extractHostPort(line string) (host string, port int, err error) {
	line = strings.TrimSpace(line)
	lower := strings.ToLower(line)
	switch {
	case strings.HasPrefix(lower, "vless://"),
		strings.HasPrefix(lower, "trojan://"),
		strings.HasPrefix(lower, "ss://"):

		u, perr := url.Parse(line)
		if perr != nil {
			return "", 0, perr
		}
		h := u.Hostname()
		pStr := u.Port()
		if h == "" || pStr == "" {
			return "", 0, fmt.Errorf("missing host or port")
		}
		p, perr := strconv.Atoi(pStr)
		if perr != nil {
			return "", 0, perr
		}
		return h, p, nil

	case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
		return hysteriaHostPort(line)

	case strings.HasPrefix(lower, "vmess://"):
		raw := line[len("vmess://"):]
		if i := strings.IndexByte(raw, '#'); i >= 0 {
			raw = raw[:i]
		}
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return "", 0, fmt.Errorf("empty vmess payload")
		}

		payload, err := decodeVmessBase64(raw)
		if err != nil {
			return "", 0, err
		}

		var m map[string]any
		if err := json.Unmarshal(payload, &m); err != nil {
			return "", 0, err
		}

		h, _ := m["add"].(string)
		if strings.TrimSpace(h) == "" {
			return "", 0, fmt.Errorf("vmess missing add")
		}
		p, err := extractPortFromJSON(m["port"])
		if err != nil {
			return "", 0, err
		}
		return h, p, nil
	}

	return "", 0, fmt.Errorf("unsupported scheme")
}

// hysteriaHostPort reads the server of a hysteria2 link by hand: its port
// may be a hopping list like 443,20000-30000, which url.Parse rejects. The
// first port of the list is returned.
func hysteriaHostPort(line string) (string, int, error) {
	rest := line[strings.Index(line, "://")+3:]
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		rest = rest[at+1:]
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	var host, ports string
	if strings.HasPrefix(rest, "[") {
		end := strings.Index(rest, "]")
		if end < 0 {
			return "", 0, fmt.Errorf("bad ipv6 host")
		}
		host, ports = rest[1:end], strings.TrimPrefix(rest[end+1:], ":")
	} else {
		var found bool
		host, ports, found = strings.Cut(rest, ":")
		if !found {
			ports = "443"
		}
	}
	if host == "" {
		return "", 0, fmt.Errorf("missing host")
	}
	first := ports
	if i := strings.IndexAny(first, ",-"); i >= 0 {
		first = first[:i]
	}
	p, err := strconv.Atoi(first)
	if err != nil || p <= 0 || p > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", ports)
	}
	return host, p, nil
}
