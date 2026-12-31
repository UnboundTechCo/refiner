package main

import (
	"sort"
	"time"
)

// How long a result stands before the config is due for another test.
const (
	retestWorking  = 6 * time.Hour
	retestFailed   = 24 * time.Hour // doubled with every failure in a row
	retestAtLatest = 7 * 24 * time.Hour
)

// testLimits keep a run from looking like a network scan. 0 means no limit.
type testLimits struct {
	// MaxConnections is how many connections a run may open.
	MaxConnections int
	// PerNetwork is how many server addresses of one range (see networkOf)
	// a run may contact.
	PerNetwork int
}

// planTests picks the configs to test in this run; the others keep their last
// result. The configs of first come first. What is left of the limits goes in
// turns to configs never tested (newest first), working ones and failed ones
// that are due (longest untested first), so none of the three starves.
func planTests(all, first []*entry, limits testLimits, now time.Time) []*entry {
	p := planner{limits: limits, taken: map[*entry]bool{}, addrs: map[string]bool{}, perNetwork: map[string]int{}}
	for _, e := range first {
		p.take(e)
	}
	queues := dueQueues(all, now)
	for busy := true; busy; {
		busy = false
		for i, queue := range queues {
			queues[i] = p.takeNext(queue)
			busy = busy || len(queues[i]) > 0
		}
	}
	return p.picked
}

type planner struct {
	limits      testLimits
	picked      []*entry
	taken       map[*entry]bool
	addrs       map[string]bool
	perNetwork  map[string]int
	connections int
	full        bool
}

// takeNext adds the first config of queue that the limits allow and returns
// the rest of the queue. One that can't be taken doesn't cost the queue its
// turn: the servers of some lists sit in few ranges.
func (p *planner) takeNext(queue []*entry) []*entry {
	for i, e := range queue {
		if p.full {
			return nil
		}
		if p.take(e) {
			return queue[i+1:]
		}
	}
	return nil
}

// take adds e unless a limit forbids it, and reports whether it did. A config costs one connection for
// the request through it, and one more when its server isn't contacted yet.
func (p *planner) take(e *entry) bool {
	if p.taken[e] || p.full {
		return false
	}
	addr := serverAddr(e.Line)
	network, cost := networkOf(addr), 1
	if !p.addrs[addr] {
		if p.limits.PerNetwork > 0 && p.perNetwork[network] >= p.limits.PerNetwork {
			return false
		}
		cost = 2
	}
	if p.limits.MaxConnections > 0 && p.connections+cost > p.limits.MaxConnections {
		p.full = true
		return false
	}
	if !p.addrs[addr] {
		p.addrs[addr] = true
		p.perNetwork[network]++
	}
	p.connections += cost
	p.taken[e] = true
	p.picked = append(p.picked, e)
	return true
}

func dueQueues(all []*entry, now time.Time) [][]*entry {
	var fresh, working, failed []*entry
	for _, e := range all {
		switch {
		case e.LastTested == 0:
			fresh = append(fresh, e)
		case !due(e, now):
		case e.Status == statusWorking:
			working = append(working, e)
		default:
			failed = append(failed, e)
		}
	}
	for _, queue := range [][]*entry{fresh, working, failed} {
		sort.SliceStable(queue, func(i, j int) bool {
			a, b := queue[i], queue[j]
			if a.LastTested != b.LastTested {
				return a.LastTested < b.LastTested
			}
			return a.FirstSeen > b.FirstSeen
		})
	}
	return [][]*entry{fresh, working, failed}
}

// due says whether e's last result is too old to stand.
func due(e *entry, now time.Time) bool {
	age := now.Sub(time.Unix(e.LastTested, 0))
	switch e.Status {
	case statusWorking:
		return age >= retestWorking
	case statusUntested:
		return true
	}
	wait := retestFailed
	for range e.Fails - 1 {
		if wait *= 2; wait >= retestAtLatest {
			return age >= retestAtLatest
		}
	}
	return age >= wait
}
