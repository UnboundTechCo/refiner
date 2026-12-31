package main

import (
	"sync"
	"time"
)

// pacer spaces out the starts of new connections, however many workers ask
// for one. It never makes up for lost time with a burst: a burst of connects
// to many servers is what a network scan looks like to a provider.
type pacer struct {
	gap  time.Duration
	mu   sync.Mutex
	next time.Time
}

// newPacer allows perSecond new connections a second; 0 means no limit.
func newPacer(perSecond float64) *pacer {
	if perSecond <= 0 {
		return &pacer{}
	}
	return &pacer{gap: time.Duration(float64(time.Second) / perSecond)}
}

// wait blocks until the caller may open its connection.
func (p *pacer) wait() {
	if p.gap == 0 {
		return
	}
	time.Sleep(time.Until(p.reserve(time.Now())))
}

// reserve returns when the next connection may start, and takes that slot.
func (p *pacer) reserve(now time.Time) time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	at := p.next
	if at.Before(now) {
		at = now
	}
	p.next = at.Add(p.gap)
	return at
}
