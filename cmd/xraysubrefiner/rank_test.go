package main

import (
	"reflect"
	"testing"
)

func names(entries []*entry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.FP
	}
	return out
}

func TestRankEntriesOrder(t *testing.T) {
	entries := []*entry{
		{FP: "failed", Status: statusProxyFailed, TCPms: 5, FirstSeen: 300},
		{FP: "old-fast", Status: statusWorking, DelayMs: 100, FirstSeen: 100},
		{FP: "dead", Status: statusUnreachable, FirstSeen: 300},
		{FP: "new-slow", Status: statusWorking, DelayMs: 900, FirstSeen: 200},
		{FP: "old-slow", Status: statusWorking, DelayMs: 500, FirstSeen: 100},
		{FP: "untested", Status: statusUntested, TCPms: 40, FirstSeen: 300},
		{FP: "unsupported", Status: statusUnsupported, TCPms: 1, FirstSeen: 400},
	}
	got := names(rankEntries(entries))
	want := []string{"new-slow", "old-fast", "old-slow", "untested", "failed", "unsupported"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rank = %v, want %v", got, want)
	}
}

func TestPickLiteLimitsEachServerThenFills(t *testing.T) {
	ranked := []*entry{
		{FP: "a1", Host: "a"}, {FP: "a2", Host: "a"}, {FP: "b1", Host: "b"},
		{FP: "a3", Host: "a"}, {FP: "c1", Host: "c"},
	}
	if got := names(pickLite(ranked, 3, 1)); !reflect.DeepEqual(got, []string{"a1", "b1", "c1"}) {
		t.Errorf("one per server = %v", got)
	}
	// Four places, three servers: the fourth goes to the best config left,
	// and the list stays in rank order.
	if got := names(pickLite(ranked, 4, 1)); !reflect.DeepEqual(got, []string{"a1", "a2", "b1", "c1"}) {
		t.Errorf("filled = %v", got)
	}
	if got := names(pickLite(ranked, 2, 0)); !reflect.DeepEqual(got, []string{"a1", "a2"}) {
		t.Errorf("no server limit = %v", got)
	}
	if got := pickLite(ranked, 100, 1); len(got) != len(ranked) {
		t.Errorf("short list cut to %d", len(got))
	}
}

func TestSplitByIPVersion(t *testing.T) {
	ranked := []*entry{
		{FP: "domain", Host: "example.com"},
		{FP: "v4", Host: "1.2.3.4"},
		{FP: "v6", Host: "2001:db8::1"},
		{FP: "a.b.c.example.com", Host: "a.b.c.example.com"},
	}
	v4, v6 := splitByIPVersion(ranked)
	if got := names(v4); !reflect.DeepEqual(got, []string{"domain", "v4", "a.b.c.example.com"}) {
		t.Errorf("ipv4 = %v", got)
	}
	if got := names(v6); !reflect.DeepEqual(got, []string{"v6"}) {
		t.Errorf("ipv6 = %v", got)
	}
}
