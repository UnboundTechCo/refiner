package main

import (
	"fmt"
	"os"
	"time"
)

// recall gives a config the result of its last test. One that was never
// tested waits for its first. One that worked too long ago to say it still
// does counts as untested, so it ranks behind those that worked lately.
func recall(e *entry, prev *indexEntry, now time.Time) {
	e.Status = statusWaiting
	if prev == nil {
		return
	}
	if prev.FirstSeen > 0 {
		e.FirstSeen = prev.FirstSeen
	}
	if prev.Status == "" || prev.Status == statusWaiting {
		return
	}
	e.Status, e.DelayMs, e.TCPms, e.Fails = prev.Status, prev.DelayMs, prev.TCPms, prev.Fails
	// Until 2026-12-31 every run tested every config it saw.
	if e.LastTested = prev.LastTested; e.LastTested == 0 {
		e.LastTested = prev.LastSeen
	}
	if e.Status == statusWorking && now.Sub(time.Unix(e.LastTested, 0)) > retestAtLatest {
		e.Status = statusUntested
	}
}

// workingLite is the working configs of every source's lite list, going by
// their last results: the ones the apps try first.
func workingLite(runs []*sourceRun, unique map[string]*entry, size, perHost int) []*entry {
	var out []*entry
	for _, r := range runs {
		entries := make([]*entry, len(r.fps))
		for i, fp := range r.fps {
			entries[i] = unique[fp]
		}
		for _, e := range pickLite(rankEntries(entries), size, perHost) {
			if e.Status == statusWorking {
				out = append(out, e)
			}
		}
	}
	return out
}

// testEntries tests the given configs, TCP and then a request through each
// one whose server answered, and records the results in them. Both steps
// share one pace.
func testEntries(entries []*entry, opts options, now time.Time) {
	for _, e := range entries {
		e.Status, e.TCPms, e.DelayMs = "", 0, 0
	}
	pace := newPacer(opts.rate)

	started := time.Now()
	probeTCP(entries, opts.tcpTimeout, opts.tcpWorkers, pace)
	for _, e := range entries {
		if e.TCPms < 0 {
			e.Status = statusUnreachable
		}
	}
	fmt.Fprintf(os.Stderr, "Info: TCP tested %d configs in %s\n", len(entries), time.Since(started).Round(time.Second))

	if opts.proxyTest {
		started = time.Now()
		probeProxy(entries, opts.proxy, pace)
		settleUDP(entries)
		fmt.Fprintf(os.Stderr, "Info: proxy tested in %s\n", time.Since(started).Round(time.Second))
	} else {
		markUnsupported(entries)
	}

	for _, e := range entries {
		e.LastTested = now.Unix()
		switch e.Status {
		case "", statusUntested:
			e.Status = statusUntested
		case statusWorking:
			e.Fails = 0
		default:
			e.Fails++
		}
	}
}
