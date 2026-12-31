package main

import (
	"testing"
	"time"
)

func TestPacerSpacesConnectionsWithoutBursts(t *testing.T) {
	p := newPacer(10)
	start := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	for i := range 5 {
		if got, want := p.reserve(start), start.Add(time.Duration(i)*100*time.Millisecond); !got.Equal(want) {
			t.Fatalf("connection %d starts at %v, want %v", i, got, want)
		}
	}
	// A quiet minute doesn't earn a burst.
	later := start.Add(time.Minute)
	if first, second := p.reserve(later), p.reserve(later); !first.Equal(later) || second.Sub(first) != 100*time.Millisecond {
		t.Errorf("after a pause: %v, then %v", first, second)
	}
}

func TestProbeTCPKeepsThePace(t *testing.T) {
	var entries []*entry
	for range 6 {
		entries = append(entries, &entry{Line: trojan("127.0.0.1", freePort(t))})
	}
	started := time.Now()
	probeTCP(entries, time.Second, 6, newPacer(50))
	if took := time.Since(started); took < 100*time.Millisecond {
		t.Errorf("6 connects at 50 a second took %v, want at least 100ms", took)
	}
}
