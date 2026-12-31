package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

type options struct {
	outDir     string
	prevDir    string
	timeout    time.Duration
	tcpTimeout time.Duration
	tcpWorkers int
	proxyTest  bool
	proxy      proxyOptions
	carryOver  time.Duration
	rate       float64
	limits     testLimits
}

func main() {
	cfgPath := flag.String("config", "", "path to config.yaml")
	var opts options
	flag.StringVar(&opts.outDir, "out", "export", "output directory")
	flag.StringVar(&opts.prevDir, "prev", "", "the previous export, for first-seen times and carrying over failed sources")
	flag.DurationVar(&opts.timeout, "timeout", 20*time.Second, "HTTP client timeout for fetching sources")
	flag.DurationVar(&opts.tcpTimeout, "tcp-timeout", 2*time.Second, "TCP connect timeout")
	flag.IntVar(&opts.tcpWorkers, "tcp-workers", 64, "concurrent TCP connects")
	flag.BoolVar(&opts.proxyTest, "proxy-test", true, "send a request through every reachable config")
	flag.StringVar(&opts.proxy.URL, "probe-url", "https://www.gstatic.com/generate_204", "URL requested through each config")
	flag.DurationVar(&opts.proxy.Timeout, "proxy-timeout", 6*time.Second, "timeout of a request through a config")
	flag.IntVar(&opts.proxy.Workers, "proxy-workers", 64, "concurrent requests through configs")
	flag.IntVar(&opts.proxy.Batch, "proxy-batch", 1000, "configs per Xray instance")
	flag.DurationVar(&opts.carryOver, "carry-over", 24*time.Hour, "how long a failing source keeps its last good lists")
	flag.Float64Var(&opts.rate, "rate", 10, "new connections a second, for all tests together (0: no limit)")
	flag.IntVar(&opts.limits.MaxConnections, "max-connections", 9000, "connections a run may open (0: no limit)")
	flag.IntVar(&opts.limits.PerNetwork, "per-network", 4, "server addresses a run may contact in one /24 or IPv6 /48 (0: no limit)")
	flag.Parse()

	var explicitConfig bool
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			explicitConfig = true
		}
	})

	configSource := resolveConfigSource(explicitConfig, *cfgPath, os.Getenv(configEnvVar))
	cfg, err := loadConfig(configSource)
	must(err)
	must(run(cfg, opts, time.Now()))
}

// sourceRun is what one source gave this run: its configs, by fingerprint,
// in the source's order.
type sourceRun struct {
	key    string
	fps    []string
	status *sourceStatus
}

func run(cfg *Config, opts options, now time.Time) error {
	if len(cfg.AllowedSchemes) == 0 {
		return fmt.Errorf("allowed_schemes is missing or empty in config.yaml")
	}
	allowed := make(map[string]struct{})
	for _, s := range cfg.AllowedSchemes {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			return fmt.Errorf("allowed_schemes contains an empty value in config.yaml")
		}
		allowed[s] = struct{}{}
	}

	prevIndex := loadIndex(opts.prevDir)
	prevSources := loadSources(opts.prevDir)
	client := &http.Client{Timeout: opts.timeout}

	// 1. Fetch every source. Each config is kept once, however many sources
	// list it, so it is tested once.
	unique := map[string]*entry{}
	var all []*entry
	sourcesOf := map[string][]string{}
	var runs []*sourceRun

	for _, sub := range append(cfg.Subscriptions, cfg.Locations...) {
		fmt.Printf("Processing %s\n", sub.Key)
		r := &sourceRun{key: sub.Key, status: &sourceStatus{}}
		runs = append(runs, r)

		raw, err := fetch(client, sub.URL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "!! %s: fetch error: %s\n", sub.Key, fetchErrorText(err))
			r.status.Status, r.status.Error = sourceFetchError, fetchErrorText(err)
			continue
		}
		valid := filterValidLines(dedupe(parseAndFilterLines(tryDecodeIfBase64(raw), allowed)), sub.Key)
		r.status.Valid = len(valid)

		inSource := map[string]bool{}
		for _, line := range valid {
			fp := fingerprint(line)
			if inSource[fp] {
				continue
			}
			inSource[fp] = true
			r.fps = append(r.fps, fp)
			sourcesOf[fp] = append(sourcesOf[fp], sub.Key)
			if _, ok := unique[fp]; ok {
				continue
			}
			e := &entry{Line: line, FP: fp, Host: serverHost(line), FirstSeen: now.Unix()}
			recall(e, prevIndex[fp], now)
			unique[fp] = e
			all = append(all, e)
		}
		r.status.Unique = len(r.fps)
		if len(r.fps) == 0 {
			r.status.Status = sourceEmpty
		}
		fmt.Fprintf(os.Stderr, "Info: %s -> %d valid, %d unique\n", sub.Key, r.status.Valid, r.status.Unique)
	}

	perHost := 0
	if cfg.Lite.Strategy == "per_host" {
		perHost = cfg.Lite.PerHostLimit
	}

	// 2. Test the configs whose turn it is; the others keep the result of
	// their last test.
	lite := workingLite(runs, unique, cfg.Lite.MaxTotal, perHost)
	tests := planTests(all, lite, opts.limits, now)
	fmt.Fprintf(os.Stderr, "Info: testing %d of %d unique configs\n", len(tests), len(all))
	testEntries(tests, opts, now)
	logTotals(all)

	// 3. Write each source's lists, best first.
	statuses := map[string]*sourceStatus{}
	for _, r := range runs {
		statuses[r.key] = r.status
		prev := prevSources[r.key]
		if err := writeSource(r, unique, opts.outDir, cfg.Lite.MaxTotal, perHost, now); err != nil {
			return err
		}
		if r.status.Status == sourceOK {
			continue
		}
		if prev != nil {
			r.status.LastOK = prev.LastOK
		}
		if carryOver(opts.prevDir, opts.outDir, r.key, prev, now, opts.carryOver) {
			fmt.Fprintf(os.Stderr, "Info: %s: %s, keeping the lists of the last good run\n", r.key, r.status.Status)
			r.status.Error = strings.TrimSpace(r.status.Status + " " + r.status.Error)
			r.status.Status = sourceCarriedOver
		}
	}

	index := updateIndex(prevIndex, all, sourcesOf, now)
	if err := writeJSON(filepath.Join(opts.outDir, "index.json"), indexFile{Version: 1, GeneratedAt: now.Unix(), Configs: index}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(opts.outDir, "sources.json"), sourcesFile{GeneratedAt: now.Unix(), Sources: statuses})
}

func logTotals(all []*entry) {
	counts := map[string]int{}
	for _, e := range all {
		counts[e.Status]++
	}
	fmt.Fprintf(os.Stderr, "Info: %d unique configs: %d working, %d untested, %d proxy_failed, %d unsupported, %d unreachable, %d waiting\n",
		len(all), counts[statusWorking], counts[statusUntested], counts[statusProxyFailed], counts[statusUnsupported], counts[statusUnreachable], counts[statusWaiting])
}
