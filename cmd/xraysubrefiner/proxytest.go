package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	xlog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	_ "github.com/xtls/xray-core/main/distro/all"
)

type proxyOptions struct {
	URL     string
	Timeout time.Duration
	Workers int
	Batch   int
}

// quietXray drops Xray's own log lines: building tens of thousands of
// outbounds prints a deprecation warning for most of them.
type quietXray struct{}

func (quietXray) Handle(xlog.Message) {}

var quietOnce sync.Once

// probeProxy sends one request through each config that the TCP test didn't
// rule out, and sets its status: working with the delay, failed, or
// unsupported when no Xray outbound can be built from it. Configs are tested
// in batches, each batch one Xray instance with one outbound per config.
func probeProxy(entries []*entry, opts proxyOptions, pace *pacer) {
	var testable []*entry
	var outbounds []*core.OutboundHandlerConfig
	for _, e := range entries {
		if e.TCPms < 0 {
			continue
		}
		outbound, err := outboundFor(e.Line)
		if err != nil {
			e.Status = statusUnsupported
			continue
		}
		outbound.Tag = fmt.Sprintf("p%d", len(testable))
		testable = append(testable, e)
		outbounds = append(outbounds, outbound)
	}

	batch := max(opts.Batch, 1)
	for start := 0; start < len(testable); start += batch {
		end := min(start+batch, len(testable))
		if err := probeBatch(testable[start:end], outbounds[start:end], opts, pace); err != nil {
			// One outbound the batch can't take fails the whole instance;
			// test the batch one by one instead of losing it.
			for i := start; i < end; i++ {
				if err := probeBatch(testable[i:i+1], outbounds[i:i+1], opts, pace); err != nil {
					testable[i].Status = statusUntested
				}
			}
		}
	}
}

// markUnsupported finds the reachable configs Xray can't build, for runs
// without the proxy test.
func markUnsupported(entries []*entry) {
	for _, e := range entries {
		if e.TCPms < 0 {
			continue
		}
		if _, err := outboundFor(e.Line); err != nil {
			e.Status = statusUnsupported
		}
	}
}

func probeBatch(entries []*entry, outbounds []*core.OutboundHandlerConfig, opts proxyOptions, pace *pacer) (err error) {
	// Every outbound already built once in outboundFor; this is a backstop.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("xray panicked: %v", r)
		}
	}()
	// Without a log setting each instance installs Xray's default logger.
	quiet := &conf.LogConfig{LogLevel: "none", AccessLog: "none"}
	config, err := (&conf.Config{LogConfig: quiet}).Build()
	if err != nil {
		return err
	}
	config.Outbound = outbounds
	instance, err := core.New(config)
	if err != nil {
		return err
	}
	if err := instance.Start(); err != nil {
		instance.Close()
		return err
	}
	defer instance.Close()

	jobs := make(chan int)
	var wg sync.WaitGroup
	for range max(opts.Workers, 1) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				pace.wait()
				ms, err := requestThrough(instance, outbounds[i].Tag, opts.URL, opts.Timeout)
				if err != nil {
					entries[i].Status = statusProxyFailed
					continue
				}
				entries[i].Status = statusWorking
				entries[i].DelayMs = ms
			}
		}()
	}
	for i := range entries {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return nil
}

// requestThrough GETs target through the outbound tagged tag and returns the
// time it took in milliseconds. Any 2xx or 3xx answer counts as working.
func requestThrough(instance *core.Instance, tag, target string, timeout time.Duration) (int, error) {
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			dest, err := xnet.ParseDestination("tcp:" + address)
			if err != nil {
				return nil, err
			}
			return core.Dial(session.SetForcedOutboundTagToContext(ctx, tag), instance, dest)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	start := time.Now()
	resp, err := client.Get(target)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return 0, fmt.Errorf("status %d", resp.StatusCode)
	}
	return max(1, int(time.Since(start).Milliseconds())), nil
}

// settleUDP decides about UDP configs whose request failed: they count as
// unreachable, unless none of them worked at all, which more likely means
// the runner's network drops UDP; then they are kept as failed.
func settleUDP(all []*entry) {
	working := 0
	for _, e := range all {
		if isUDPScheme(e.Line) && e.Status == statusWorking {
			working++
		}
	}
	if working == 0 {
		return
	}
	for _, e := range all {
		if isUDPScheme(e.Line) && e.Status == statusProxyFailed {
			e.Status = statusUnreachable
		}
	}
}
