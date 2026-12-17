package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/xtls/libxray/share"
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

// outboundFor turns a share link into an Xray outbound, or an error when
// libXray can't build it. Legacy vmess links are rewritten first.
func outboundFor(line string) (outbound *conf.OutboundDetourConfig, err error) {
	quietOnce.Do(func() { xlog.RegisterHandler(quietXray{}) })
	// Some malformed values make Xray's builder panic instead of returning an
	// error (a VLESS "encryption" ending in "." does); one bad link must not
	// stop the run.
	defer func() {
		if r := recover(); r != nil {
			outbound, err = nil, fmt.Errorf("xray panicked building it: %v", r)
		}
	}()
	link := line
	if strings.HasPrefix(line, "vmess://") && !strings.Contains(line, "@") {
		converted, err := legacyVmessToURL(line)
		if err != nil {
			return nil, err
		}
		link = converted
	}
	raw, err := share.ConvertShareLinksToXrayJson(link, "")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Outbounds []conf.OutboundDetourConfig `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Outbounds) != 1 {
		return nil, fmt.Errorf("expected one outbound, got %d", len(doc.Outbounds))
	}
	built := doc.Outbounds[0]
	if _, err := built.Build(); err != nil {
		return nil, err
	}
	return &built, nil
}

// probeProxy sends one request through each config that the TCP test didn't
// rule out, and sets its status: working with the delay, failed, or
// unsupported when no Xray outbound can be built from it. Configs are tested
// in batches, each batch one Xray instance with one outbound per config.
func probeProxy(entries []*entry, opts proxyOptions) {
	var testable []*entry
	var outbounds []conf.OutboundDetourConfig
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
		outbounds = append(outbounds, *outbound)
	}

	batch := max(opts.Batch, 1)
	for start := 0; start < len(testable); start += batch {
		end := min(start+batch, len(testable))
		if err := probeBatch(testable[start:end], outbounds[start:end], opts); err != nil {
			// One outbound the batch can't take fails the whole instance;
			// test the batch one by one instead of losing it.
			for i := start; i < end; i++ {
				if err := probeBatch(testable[i:i+1], outbounds[i:i+1], opts); err != nil {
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

func probeBatch(entries []*entry, outbounds []conf.OutboundDetourConfig, opts proxyOptions) (err error) {
	// Every outbound already built once in outboundFor; this is a backstop.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("xray panicked: %v", r)
		}
	}()
	// Without a log setting each instance installs Xray's default logger.
	quiet := &conf.LogConfig{LogLevel: "none", AccessLog: "none"}
	config, err := (&conf.Config{LogConfig: quiet, OutboundConfigs: outbounds}).Build()
	if err != nil {
		return err
	}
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
