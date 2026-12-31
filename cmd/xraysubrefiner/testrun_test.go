package main

import (
	"testing"
	"time"
)

func TestRecall(t *testing.T) {
	never := &entry{FirstSeen: 9}
	recall(never, nil, time.Unix(6, 0))
	if never.Status != statusWaiting || never.exported() || never.FirstSeen != 9 {
		t.Errorf("a new config = %+v, want it waiting and left out", never)
	}

	// index.json as it was before last_tested: every config seen was tested.
	old := &entry{FirstSeen: 9}
	recall(old, &indexEntry{FirstSeen: 1, LastSeen: 5, Status: statusWorking, DelayMs: 70, TCPms: 7}, time.Unix(6, 0))
	if old.Status != statusWorking || old.DelayMs != 70 || old.TCPms != 7 || old.LastTested != 5 || old.FirstSeen != 1 {
		t.Errorf("a config from an old index = %+v", old)
	}

	waiting := &entry{FirstSeen: 9}
	recall(waiting, &indexEntry{FirstSeen: 1, LastSeen: 5, Status: statusWaiting}, time.Unix(6, 0))
	if waiting.LastTested != 0 || waiting.FirstSeen != 1 {
		t.Errorf("a config still waiting = %+v, want it never tested", waiting)
	}

	stale := &entry{}
	recall(stale, &indexEntry{LastTested: 5, LastSeen: 5, Status: statusWorking}, time.Unix(5, 0).Add(8*24*time.Hour))
	if stale.Status != statusUntested || !stale.exported() {
		t.Errorf("a config that worked 8 days ago = %+v, want it untested", stale)
	}
}

func TestTestEntriesCountsFailuresInARow(t *testing.T) {
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	dead := &entry{Line: trojan("127.0.0.1", freePort(t)), Status: statusWorking, DelayMs: 70, TCPms: 7}
	opts := options{tcpTimeout: time.Second, tcpWorkers: 1}
	for want := 1; want <= 2; want++ {
		testEntries([]*entry{dead}, opts, now)
		if dead.Fails != want || dead.Status != statusUnreachable || dead.DelayMs != 0 || dead.LastTested != now.Unix() {
			t.Fatalf("after %d failed tests: %+v", want, dead)
		}
	}
}

func TestWorkingLiteIsWhatTheAppsTryFirst(t *testing.T) {
	unique := map[string]*entry{
		"a": {FP: "a", Host: "a", Status: statusWorking, FirstSeen: 3},
		"b": {FP: "b", Host: "b", Status: statusWorking, FirstSeen: 2},
		"c": {FP: "c", Host: "c", Status: statusProxyFailed, FirstSeen: 4},
	}
	runs := []*sourceRun{{fps: []string{"a", "b", "c"}}, {fps: []string{"c"}}}
	if got := workingLite(runs, unique, 1, 0); len(got) != 1 || got[0].FP != "a" {
		t.Errorf("workingLite = %v, want only a", got)
	}
}
