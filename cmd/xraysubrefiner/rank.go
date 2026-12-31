package main

import (
	"net"
	"sort"
	"strings"
)

// A config's state after its last test.
const (
	// The request through it answered.
	statusWorking = "working"
	// Its server took a TCP connect, but it wasn't tested through: the proxy
	// test is off, or the Xray instance for it couldn't start.
	statusUntested = "untested"
	// Its server took a TCP connect, but a request through it failed from
	// the runner. It may still work from elsewhere, so it is kept.
	statusProxyFailed = "proxy_failed"
	// Xray can't build an outbound from it: a mislabelled or malformed link,
	// or a cipher Xray dropped. The app's core uses the same Xray, so it
	// can't run these either; they are kept, last.
	statusUnsupported = "unsupported"
	// Its server can't be reached at all. Left out.
	statusUnreachable = "unreachable"
	// It was never tested. Left out until its turn comes.
	statusWaiting = "waiting"
)

// entry is one unique config, shared by every source that lists it.
type entry struct {
	Line       string
	FP         string
	Host       string
	TCPms      int // 0 not tested (UDP), -1 failed
	DelayMs    int // through the proxy, when working
	Status     string
	FirstSeen  int64
	LastTested int64 // 0 never
	Fails      int   // failed tests in a row
}

func (e *entry) exported() bool {
	return e.Status != statusUnreachable && e.Status != statusWaiting
}

func statusTier(status string) int {
	switch status {
	case statusWorking:
		return 0
	case statusUntested:
		return 1
	case statusProxyFailed:
		return 2
	default:
		return 3
	}
}

// rankEntries orders configs best first: working, untested, failed, then
// unsupported; within that, newer first (a config that appeared recently is less
// likely to be blocked yet), then faster. Unreachable and waiting configs are
// left out.
func rankEntries(entries []*entry) []*entry {
	out := make([]*entry, 0, len(entries))
	for _, e := range entries {
		if e.exported() {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ta, tb := statusTier(a.Status), statusTier(b.Status); ta != tb {
			return ta < tb
		}
		if a.FirstSeen != b.FirstSeen {
			return a.FirstSeen > b.FirstSeen
		}
		if da, db := speed(a), speed(b); da != db {
			return da < db
		}
		return a.FP < b.FP
	})
	return out
}

// speed is the delay a config is ranked by: through the proxy when it was
// tested, else the TCP connect.
func speed(e *entry) int {
	if e.DelayMs > 0 {
		return e.DelayMs
	}
	if e.TCPms > 0 {
		return e.TCPms
	}
	return 1 << 30
}

// pickLite takes the first size configs of ranked. With perHost > 0, a
// first pass takes at most perHost configs per server, so one server can't
// fill the list; leftover places are then filled in rank order.
func pickLite(ranked []*entry, size, perHost int) []*entry {
	if size <= 0 || size >= len(ranked) {
		return ranked
	}
	if perHost <= 0 {
		return ranked[:size]
	}
	taken := make(map[*entry]bool, size)
	perServer := map[string]int{}
	for _, e := range ranked {
		if len(taken) == size {
			break
		}
		if e.Host != "" && perServer[e.Host] >= perHost {
			continue
		}
		perServer[e.Host]++
		taken[e] = true
	}
	for _, e := range ranked {
		if len(taken) == size {
			break
		}
		taken[e] = true
	}
	// In rank order: the core tries the first configs of a list first.
	lite := make([]*entry, 0, size)
	for _, e := range ranked {
		if taken[e] {
			lite = append(lite, e)
		}
	}
	return lite
}

// splitByIPVersion puts configs whose server is an IPv6 address in ipv6 and
// all others in ipv4, keeping their order. A domain name is taken as IPv4:
// the old split sent every domain to ipv6.
func splitByIPVersion(ranked []*entry) (ipv4, ipv6 []*entry) {
	for _, e := range ranked {
		ip := net.ParseIP(strings.Trim(e.Host, "[]"))
		if ip != nil && ip.To4() == nil {
			ipv6 = append(ipv6, e)
		} else {
			ipv4 = append(ipv4, e)
		}
	}
	return ipv4, ipv6
}

func lines(entries []*entry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Line
	}
	return out
}
