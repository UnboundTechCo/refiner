package main

import (
	"fmt"
	"testing"
	"time"
)

var planNow = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

func trojan(host string, port int) string { return fmt.Sprintf("trojan://p@%s:%d#x", host, port) }

func tested(host, status string, fails int, ago time.Duration) *entry {
	return &entry{Line: trojan(host, 443), Status: status, Fails: fails, LastTested: planNow.Add(-ago).Unix()}
}

func TestNetworkOf(t *testing.T) {
	for addr, want := range map[string]string{
		"203.0.113.7:443":          "203.0.113.0/24",
		"[2001:db8:1:2::3]:443":    "2001:db8:1::/48",
		"[::ffff:203.0.113.7]:443": "203.0.113.0/24",
		"CDN.example.com:443":      "cdn.example.com",
	} {
		if got := networkOf(addr); got != want {
			t.Errorf("networkOf(%q) = %q, want %q", addr, got, want)
		}
	}
}

// Many neighbours on one port are what the provider called a scan on
// 2026-12-31. The rest of a range gets its turn in later runs.
func TestARangeIsNeverTestedAsAWhole(t *testing.T) {
	var all []*entry
	for i := range 92 {
		all = append(all, &entry{Line: trojan(fmt.Sprintf("203.0.113.%d", i), 38388)})
	}
	seen := map[*entry]bool{}
	for run := range 23 {
		now := planNow.Add(time.Duration(run) * time.Hour)
		picked := planTests(all, nil, testLimits{PerNetwork: 4}, now)
		if len(picked) != 4 {
			t.Fatalf("run %d tests %d addresses of one /24, want 4", run, len(picked))
		}
		for _, e := range picked {
			seen[e] = true
			e.Status, e.Fails, e.LastTested = statusUnreachable, 1, now.Unix()
		}
	}
	if len(seen) != 92 {
		t.Errorf("23 runs reached %d of 92 addresses", len(seen))
	}
}

func TestPlanKeepsToItsConnections(t *testing.T) {
	var all []*entry
	for i := range 100 {
		all = append(all, &entry{Line: trojan(fmt.Sprintf("s%d.example.com", i), 443)})
	}
	if n := len(planTests(all, nil, testLimits{MaxConnections: 20}, planNow)); n != 10 {
		t.Errorf("20 connections test %d configs on servers of their own, want 10", n)
	}
	for i, e := range all {
		e.Line = fmt.Sprintf("trojan://p%d@one.example.com:443#x", i)
	}
	if n := len(planTests(all, nil, testLimits{MaxConnections: 20}, planNow)); n != 19 {
		t.Errorf("20 connections test %d configs on one server, want 19", n)
	}
}

// Configs the range limit holds back must not use up their queue's turns.
func TestAFullRangeDoesNotCostAQueueItsTurn(t *testing.T) {
	var all []*entry
	for i := range 50 {
		all = append(all, tested(fmt.Sprintf("203.0.113.%d", i), statusWorking, 0, 9*time.Hour))
		all = append(all, &entry{Line: trojan(fmt.Sprintf("n%d.example.com", i), 443)})
	}
	last := tested("elsewhere.example.com", statusWorking, 0, 8*time.Hour)
	picked := planTests(append(all, last), nil, testLimits{MaxConnections: 20, PerNetwork: 1}, planNow)
	for _, e := range picked {
		if e == last {
			return
		}
	}
	t.Error("a due config was held back by a full range in front of it")
}

func TestPlanTakesLiteFirstAndThenTurns(t *testing.T) {
	lite := tested("lite.example.com", statusWorking, 0, time.Minute)
	fresh1 := &entry{Line: trojan("f1.example.com", 443), FirstSeen: 1}
	fresh2 := &entry{Line: trojan("f2.example.com", 443), FirstSeen: 2}
	working := tested("w.example.com", statusWorking, 0, 7*time.Hour)
	failed := tested("d.example.com", statusUnreachable, 1, 25*time.Hour)
	all := []*entry{fresh1, failed, lite, working, fresh2}

	got := planTests(all, []*entry{lite, lite}, testLimits{}, planNow)
	want := []*entry{lite, fresh2, working, failed, fresh1}
	if len(got) != len(want) {
		t.Fatalf("%d configs planned, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("place %d: %s, want %s", i, got[i].Line, want[i].Line)
		}
	}
}

func TestDeadConfigsAreTestedLessAndLess(t *testing.T) {
	const day = 24 * time.Hour
	cases := []struct {
		status string
		fails  int
		ago    time.Duration
		want   bool
	}{
		{statusWorking, 0, 5 * time.Hour, false},
		{statusWorking, 0, 6 * time.Hour, true},
		{statusUntested, 0, time.Minute, true},
		{statusUnreachable, 0, day, true}, // from an index without the count
		{statusUnreachable, 1, 23 * time.Hour, false},
		{statusProxyFailed, 2, day, false},
		{statusProxyFailed, 2, 2 * day, true},
		{statusUnreachable, 9, 6 * day, false},
		{statusUnreachable, 9, 7 * day, true},
	}
	for _, c := range cases {
		if got := due(tested("a.example.com", c.status, c.fails, c.ago), planNow); got != c.want {
			t.Errorf("%s after %d failures, tested %v ago: due = %v", c.status, c.fails, c.ago, got)
		}
	}
}
