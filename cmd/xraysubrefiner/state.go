package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"
)

// What a config looked like in a run, kept in index.json on the export
// branch so the next run knows when each config was first seen.
type indexEntry struct {
	FirstSeen int64    `json:"first_seen"`
	LastSeen  int64    `json:"last_seen"`
	Status    string   `json:"status"`
	DelayMs   int      `json:"delay_ms,omitempty"`
	TCPms     int      `json:"tcp_ms,omitempty"`
	Sources   []string `json:"sources,omitempty"`
	// When it was last tested, and how often in a row it has failed since.
	LastTested int64 `json:"last_tested,omitempty"`
	Fails      int   `json:"fails,omitempty"`
}

type indexFile struct {
	Version     int                    `json:"version"`
	GeneratedAt int64                  `json:"generated_at"`
	Configs     map[string]*indexEntry `json:"configs"`
}

// A source's outcome in a run, kept in sources.json. No URLs: the source
// list is a private Actions variable, and the export branch is public.
type sourceStatus struct {
	Status   string `json:"status"`
	Error    string `json:"error,omitempty"`
	Valid    int    `json:"valid"`
	Unique   int    `json:"unique"`
	Exported int    `json:"exported"`
	Working  int    `json:"working"`
	LastOK   int64  `json:"last_ok,omitempty"`
}

type sourcesFile struct {
	GeneratedAt int64                    `json:"generated_at"`
	Sources     map[string]*sourceStatus `json:"sources"`
}

const (
	sourceOK          = "ok"
	sourceFetchError  = "fetch_error"
	sourceEmpty       = "empty"
	sourceNoReachable = "no_reachable"
	sourceCarriedOver = "carried_over"
)

// forgetAfter is how long a config that has disappeared stays in the index,
// so one that comes back keeps its first_seen.
const forgetAfter = 7 * 24 * time.Hour

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func loadIndex(prevDir string) map[string]*indexEntry {
	var f indexFile
	if prevDir == "" || readJSON(filepath.Join(prevDir, "index.json"), &f) != nil || f.Configs == nil {
		return map[string]*indexEntry{}
	}
	return f.Configs
}

func loadSources(prevDir string) map[string]*sourceStatus {
	var f sourcesFile
	if prevDir == "" || readJSON(filepath.Join(prevDir, "sources.json"), &f) != nil || f.Sources == nil {
		return map[string]*sourceStatus{}
	}
	return f.Sources
}

// updateIndex records this run's configs in prev and returns it. Configs
// not seen this run are kept, unchanged, until forgetAfter has passed.
func updateIndex(prev map[string]*indexEntry, entries []*entry, sourcesOf map[string][]string, now time.Time) map[string]*indexEntry {
	for fp, e := range prev {
		if now.Sub(time.Unix(e.LastSeen, 0)) > forgetAfter {
			delete(prev, fp)
		}
	}
	for _, e := range entries {
		sources := append([]string(nil), sourcesOf[e.FP]...)
		sort.Strings(sources)
		prev[e.FP] = &indexEntry{
			FirstSeen:  e.FirstSeen,
			LastSeen:   now.Unix(),
			Status:     e.Status,
			DelayMs:    e.DelayMs,
			TCPms:      max(e.TCPms, 0),
			Sources:    sources,
			LastTested: e.LastTested,
			Fails:      e.Fails,
		}
	}
	return prev
}

func writeJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

var exportFiles = []string{"normal", "lite", "ipv4", "ipv6"}

// carryOver copies a source's lists from the previous export when this run
// got nothing usable from it and the last good run is recent enough, so a
// source that fails once doesn't vanish (a 404 for every app) until the next
// run. It reports whether it copied them.
func carryOver(prevDir, outDir, key string, prev *sourceStatus, now time.Time, maxAge time.Duration) bool {
	if prevDir == "" || prev == nil || prev.LastOK == 0 || now.Sub(time.Unix(prev.LastOK, 0)) > maxAge {
		return false
	}
	for _, name := range exportFiles {
		if _, err := os.Stat(filepath.Join(prevDir, key, name)); err != nil {
			return false
		}
	}
	for _, name := range exportFiles {
		b, err := os.ReadFile(filepath.Join(prevDir, key, name))
		if err != nil {
			return false
		}
		dst := filepath.Join(outDir, key, name)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return false
		}
		if err := os.WriteFile(dst, b, 0o644); err != nil {
			return false
		}
	}
	return true
}

// fetchErrorText is a fetch error without the URL it may contain.
func fetchErrorText(err error) string {
	var status statusError
	switch {
	case errors.As(err, &status):
		return status.Error()
	case os.IsTimeout(err):
		return "timeout"
	default:
		return "network error"
	}
}

type statusError int

func (s statusError) Error() string { return "status " + strconv.Itoa(int(s)) }
