package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readExport(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(b))
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) == 0 {
		return nil
	}
	return strings.Split(string(decoded), "\n")
}

// TestRunEndToEnd runs the whole tool against local sources, without the
// proxy test: lists are written for a good source, a failing source keeps
// its last good lists, and first-seen times survive between runs.
func TestRunEndToEnd(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	open := listener.Addr().(*net.TCPAddr).Port
	deadPort := freePort(t)

	var good []string
	for i := range 1200 {
		good = append(good, fmt.Sprintf("trojan://p%d@127.0.0.1:%d#n%d", i, open, i))
	}
	// The same config under another remark, and one dead server.
	good = append(good, fmt.Sprintf("trojan://p0@127.0.0.1:%d#renamed", open))
	good = append(good, fmt.Sprintf("trojan://dead@127.0.0.1:%d#dead", deadPort))
	body := base64.StdEncoding.EncodeToString([]byte(strings.Join(good, "\n")))

	sources := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/good" {
			fmt.Fprint(w, body)
			return
		}
		http.NotFound(w, r)
	}))
	defer sources.Close()

	cfg := &Config{
		AllowedSchemes: []string{"trojan"},
		Lite:           LiteCfg{Strategy: "per_host", MaxTotal: 100, PerHostLimit: 1},
		Subscriptions: []Subscription{
			{Key: "good", URL: sources.URL + "/good"},
			{Key: "flaky", URL: sources.URL + "/flaky"},
		},
	}

	// A previous export: "flaky" was fine an hour ago, and one config of
	// "good" was first seen long before.
	prev := t.TempDir()
	firstSeen := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	must(writeJSON(filepath.Join(prev, "index.json"), indexFile{Version: 1, Configs: map[string]*indexEntry{
		fingerprint(good[5]): {FirstSeen: firstSeen, LastSeen: now.Add(-time.Hour).Unix()},
	}}))
	must(writeJSON(filepath.Join(prev, "sources.json"), sourcesFile{Sources: map[string]*sourceStatus{
		"flaky": {Status: sourceOK, LastOK: now.Add(-time.Hour).Unix()},
	}}))
	must(os.MkdirAll(filepath.Join(prev, "flaky"), 0o755))
	for _, name := range exportFiles {
		must(writeBase64Atomic(filepath.Join(prev, "flaky", name), []string{"trojan://kept@1.2.3.4:443#k"}))
	}

	out := t.TempDir()
	opts := options{outDir: out, prevDir: prev, timeout: 5 * time.Second, tcpTimeout: time.Second, tcpWorkers: 64, carryOver: 24 * time.Hour}
	if err := run(cfg, opts, now); err != nil {
		t.Fatal(err)
	}

	normal := readExport(t, filepath.Join(out, "good", "normal"))
	if len(normal) != 1200 {
		t.Fatalf("normal has %d configs, want all 1200 reachable ones (no cap, renamed duplicate and dead server out)", len(normal))
	}
	// All are untested here; newer ranks first, so the one seen in January
	// comes last.
	if normal[len(normal)-1] != good[5] {
		t.Errorf("last of normal = %s, want the oldest config %s", normal[len(normal)-1], good[5])
	}
	if lite := readExport(t, filepath.Join(out, "good", "lite")); len(lite) != 100 {
		t.Errorf("lite has %d configs, want 100", len(lite))
	}
	if kept := readExport(t, filepath.Join(out, "flaky", "lite")); len(kept) != 1 || kept[0] != "trojan://kept@1.2.3.4:443#k" {
		t.Errorf("flaky source lists = %v, want the carried-over ones", kept)
	}

	var statuses sourcesFile
	must(readJSON(filepath.Join(out, "sources.json"), &statuses))
	if s := statuses.Sources["good"]; s.Status != sourceOK || s.Exported != 1200 || s.Valid != 1202 {
		t.Errorf("good status = %+v", s)
	}
	if s := statuses.Sources["flaky"]; s.Status != sourceCarriedOver || s.LastOK != now.Add(-time.Hour).Unix() || s.Error != "fetch_error status 404" {
		t.Errorf("flaky status = %+v", s)
	}

	var index indexFile
	must(readJSON(filepath.Join(out, "index.json"), &index))
	if e := index.Configs[fingerprint(good[5])]; e == nil || e.FirstSeen != firstSeen {
		t.Errorf("first_seen not kept: %+v", e)
	}
	if e := index.Configs[fingerprint(good[0])]; e == nil || e.FirstSeen != now.Unix() || e.Status != statusUntested {
		t.Errorf("new config index entry = %+v", e)
	}
}

func TestFetchErrorTextHidesTheURL(t *testing.T) {
	err := &url.Error{Op: "Get", URL: "https://secret.example/sub", Err: errors.New("dial tcp: no such host")}
	if got := fetchErrorText(err); strings.Contains(got, "secret") {
		t.Fatalf("fetchErrorText leaked the URL: %q", got)
	}
	if got := fetchErrorText(statusError(404)); got != "status 404" {
		t.Fatalf("fetchErrorText(404) = %q", got)
	}
}

func TestUpdateIndexForgetsAfterAWeek(t *testing.T) {
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	prev := map[string]*indexEntry{
		"recent": {FirstSeen: 1, LastSeen: now.Add(-6 * 24 * time.Hour).Unix()},
		"old":    {FirstSeen: 1, LastSeen: now.Add(-8 * 24 * time.Hour).Unix()},
	}
	index := updateIndex(prev, nil, nil, now)
	if index["recent"] == nil || index["old"] != nil {
		t.Fatalf("index after a week = %v", index)
	}
}

func TestCarryOverOnlyWhileRecent(t *testing.T) {
	prev, out := t.TempDir(), t.TempDir()
	must(os.MkdirAll(filepath.Join(prev, "location/DE"), 0o755))
	for _, name := range exportFiles {
		must(writeBase64Atomic(filepath.Join(prev, "location/DE", name), []string{"x"}))
	}
	now := time.Now()
	if carryOver(prev, out, "location/DE", &sourceStatus{LastOK: now.Add(-25 * time.Hour).Unix()}, now, 24*time.Hour) {
		t.Error("carried over lists older than a day")
	}
	if !carryOver(prev, out, "location/DE", &sourceStatus{LastOK: now.Add(-time.Hour).Unix()}, now, 24*time.Hour) {
		t.Error("didn't carry over recent lists")
	}
	if carryOver(prev, out, "missing", &sourceStatus{LastOK: now.Unix()}, now, 24*time.Hour) {
		t.Error("carried over a source with no previous lists")
	}
}
