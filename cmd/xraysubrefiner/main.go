package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const configEnvVar = "XRAY_SUBREFINER_CONFIG"

type Subscription struct {
	Key string `yaml:"key"`
	URL string `yaml:"url"`
}

// LiteCfg shapes the lite list. MaxTotal is its size. With Strategy
// "per_host", a server may appear at most PerHostLimit times before the
// remaining places are filled in rank order. N is kept for old configs and
// is not used.
type LiteCfg struct {
	Strategy     string `yaml:"strategy"`
	MaxTotal     int    `yaml:"max_total"`
	PerHostLimit int    `yaml:"per_host_limit"`
	N            int    `yaml:"n"`
}

type Config struct {
	AllowedSchemes []string       `yaml:"allowed_schemes"`
	Lite           LiteCfg        `yaml:"lite"`
	Subscriptions  []Subscription `yaml:"subscriptions"`
	Locations      []Subscription `yaml:"locations"`
}

var (
	rePossibleB64 = regexp.MustCompile(`^[A-Za-z0-9+/=\r\n]+$`)
	reCommentLine = regexp.MustCompile(`^\s*(#|//|;).*$`)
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
}

func main() {
	cfgPath := flag.String("config", "", "path to config.yaml")
	var opts options
	flag.StringVar(&opts.outDir, "out", "export", "output directory")
	flag.StringVar(&opts.prevDir, "prev", "", "the previous export, for first-seen times and carrying over failed sources")
	flag.DurationVar(&opts.timeout, "timeout", 20*time.Second, "HTTP client timeout for fetching sources")
	flag.DurationVar(&opts.tcpTimeout, "tcp-timeout", 2*time.Second, "TCP connect timeout")
	flag.IntVar(&opts.tcpWorkers, "tcp-workers", 512, "concurrent TCP connects")
	flag.BoolVar(&opts.proxyTest, "proxy-test", true, "send a request through every reachable config")
	flag.StringVar(&opts.proxy.URL, "probe-url", "https://www.gstatic.com/generate_204", "URL requested through each config")
	flag.DurationVar(&opts.proxy.Timeout, "proxy-timeout", 6*time.Second, "timeout of a request through a config")
	flag.IntVar(&opts.proxy.Workers, "proxy-workers", 256, "concurrent requests through configs")
	flag.IntVar(&opts.proxy.Batch, "proxy-batch", 1000, "configs per Xray instance")
	flag.DurationVar(&opts.carryOver, "carry-over", 24*time.Hour, "how long a failing source keeps its last good lists")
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
			if prev, ok := prevIndex[fp]; ok && prev.FirstSeen > 0 {
				e.FirstSeen = prev.FirstSeen
			}
			unique[fp] = e
			all = append(all, e)
		}
		r.status.Unique = len(r.fps)
		if len(r.fps) == 0 {
			r.status.Status = sourceEmpty
		}
		fmt.Fprintf(os.Stderr, "Info: %s -> %d valid, %d unique\n", sub.Key, r.status.Valid, r.status.Unique)
	}

	// 2. Test every unique config: TCP for all, then a request through each
	// one whose server answered.
	started := time.Now()
	probeTCP(all, opts.tcpTimeout, opts.tcpWorkers)
	for _, e := range all {
		if e.TCPms < 0 {
			e.Status = statusUnreachable
		}
	}
	fmt.Fprintf(os.Stderr, "Info: TCP tested %d unique configs in %s\n", len(all), time.Since(started).Round(time.Second))

	if opts.proxyTest {
		started = time.Now()
		probeProxy(all, opts.proxy)
		settleUDP(all)
		fmt.Fprintf(os.Stderr, "Info: proxy tested in %s\n", time.Since(started).Round(time.Second))
	} else {
		markUnsupported(all)
	}
	for _, e := range all {
		if e.Status == "" {
			e.Status = statusUntested
		}
	}
	logTotals(all)

	// 3. Write each source's lists, best first.
	perHost := 0
	if cfg.Lite.Strategy == "per_host" {
		perHost = cfg.Lite.PerHostLimit
	}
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

// writeSource writes the four lists of one source, unless none of its
// configs can be reached, and fills in its status.
func writeSource(r *sourceRun, unique map[string]*entry, outDir string, liteSize, perHost int, now time.Time) error {
	if len(r.fps) == 0 {
		return nil
	}
	entries := make([]*entry, len(r.fps))
	for i, fp := range r.fps {
		entries[i] = unique[fp]
	}
	ranked := rankEntries(entries)
	for _, e := range ranked {
		if e.Status == statusWorking {
			r.status.Working++
		}
	}
	r.status.Exported = len(ranked)
	fmt.Fprintf(os.Stderr, "Info: %s -> %d unique, %d exported, %d working\n", r.key, len(entries), len(ranked), r.status.Working)
	if len(ranked) == 0 {
		r.status.Status = sourceNoReachable
		return nil
	}

	ipv4, ipv6 := splitByIPVersion(ranked)
	keyDir := filepath.Join(outDir, r.key)
	if err := os.MkdirAll(keyDir, 0o755); err != nil {
		return err
	}
	for name, list := range map[string][]*entry{
		"normal": ranked,
		"lite":   pickLite(ranked, liteSize, perHost),
		"ipv4":   ipv4,
		"ipv6":   ipv6,
	} {
		if err := writeBase64Atomic(filepath.Join(keyDir, sanitizeFileName(name)), lines(list)); err != nil {
			return err
		}
	}
	r.status.Status = sourceOK
	r.status.LastOK = now.Unix()
	return nil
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

func logTotals(all []*entry) {
	counts := map[string]int{}
	for _, e := range all {
		counts[e.Status]++
	}
	fmt.Fprintf(os.Stderr, "Info: %d unique configs: %d working, %d untested, %d proxy_failed, %d unsupported, %d unreachable\n",
		len(all), counts[statusWorking], counts[statusUntested], counts[statusProxyFailed], counts[statusUnsupported], counts[statusUnreachable])
}

func resolveConfigSource(explicitConfig bool, flagValue, envValue string) string {
	flagValue = strings.TrimSpace(flagValue)
	if explicitConfig && flagValue != "" {
		return flagValue
	}
	if envValue != "" {
		return envValue
	}
	return flagValue
}

func loadConfig(source string) (*Config, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		return nil, fmt.Errorf("config source is empty")
	}

	if looksLikeInlineYAML(source) {
		return parseConfig([]byte(source))
	}

	if info, err := os.Stat(source); err == nil {
		if info.IsDir() {
			return nil, fmt.Errorf("config path %q is a directory", source)
		}
		b, err := os.ReadFile(source)
		if err != nil {
			return nil, err
		}
		return parseConfig(b)
	} else if err != nil && !os.IsNotExist(err) {
		return nil, err
	}

	return nil, fmt.Errorf("config source %q not found", source)
}

func parseConfig(b []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	if cfg.Lite.MaxTotal <= 0 {
		cfg.Lite.MaxTotal = 100
	}
	if cfg.Lite.N <= 0 {
		cfg.Lite.N = 100
	}
	return &cfg, nil
}

func looksLikeInlineYAML(source string) bool {
	if strings.Contains(source, "\n") || strings.Contains(source, "\r") {
		return true
	}
	if strings.Contains(source, ":") || strings.Contains(source, "{") || strings.Contains(source, "[") {
		return true
	}
	return false
}

func fetch(client *http.Client, rawurl string) ([]byte, error) {
	req, err := http.NewRequest("GET", rawurl, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "XraySubRefiner/1.1")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, statusError(resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return body, nil
}

func tryDecodeIfBase64(b []byte) []byte {
	trim := bytes.TrimSpace(b)
	if len(trim) == 0 {
		return trim
	}
	if !rePossibleB64.Match(trim) {
		return b
	}
	dec, err := base64.StdEncoding.DecodeString(string(trim))
	if err != nil {
		dec2, err2 := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(trim), "\n", ""))
		if err2 != nil {
			return b
		}
		dec = dec2
	}
	if strings.Contains(strings.ToLower(string(dec)), "://") {
		return dec
	}
	return b
}

func parseAndFilterLines(b []byte, allowed map[string]struct{}) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	buf := make([]byte, 0, 1024*1024)
	sc.Buffer(buf, 10*1024*1024)

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || reCommentLine.MatchString(line) {
			continue
		}
		items := splitPossible(line)
		for _, it := range items {
			it = strings.TrimSpace(it)
			if it == "" || reCommentLine.MatchString(it) {
				continue
			}
			l := strings.ToLower(it)
			ok := false
			for sch := range allowed {
				if strings.HasPrefix(l, sch+"://") {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
			out = append(out, normalizeScheme(it))
		}
	}
	return out
}

func normalizeScheme(s string) string {
	idx := strings.Index(s, "://")
	if idx < 0 {
		return s
	}
	return strings.ToLower(s[:idx]) + s[idx:]
}

func splitPossible(s string) []string {
	if strings.Count(s, "://") <= 1 {
		return []string{s}
	}
	parts := []string{}
	cur := s
	for {
		idx := strings.Index(cur, "://")
		if idx < 0 {
			break
		}
		start := idx - 1
		for start >= 0 && isSchemeChar(cur[start]) {
			start--
		}
		start++
		rest := cur[start:]
		next := strings.Index(rest[3:], "://")
		if next >= 0 {
			parts = append(parts, strings.TrimSpace(rest[:next+3]))
			cur = rest[next+3:]
			continue
		}
		parts = append(parts, strings.TrimSpace(rest))
		break
	}
	return parts
}

func isSchemeChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func dedupe(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		k := strings.TrimSpace(s)
		if k == "" {
			continue
		}
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	return out
}

func writeBase64Atomic(path string, lines []string) error {
	payload := strings.Join(lines, "\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(payload))

	dir := filepath.Dir(path)
	base := filepath.Base(path)
	tmpFile, err := os.CreateTemp(dir, base+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()

	w := bufio.NewWriter(tmpFile)
	if _, err := w.WriteString(encoded); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := w.Flush(); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	const maxRetries = 6
	for i := 0; i < maxRetries; i++ {
		_ = os.Remove(path)
		if err := os.Rename(tmpPath, path); err != nil {
			lower := strings.ToLower(err.Error())
			busy := strings.Contains(lower, "used by another process") ||
				strings.Contains(lower, "access is denied") ||
				strings.Contains(lower, "sharing violation")
			if busy && i < maxRetries-1 {
				time.Sleep(time.Duration(200*(i+1)) * time.Millisecond)
				continue
			}
			_ = os.Remove(tmpPath)
			return fmt.Errorf("rename failed (%d tries): %w", i+1, err)
		}
		return nil
	}
	_ = os.Remove(tmpPath)
	return fmt.Errorf("rename failed after retries")
}

func sanitizeFileName(name string) string {
	name = strings.TrimSpace(name)
	name = strings.ReplaceAll(name, "/", "_")
	invalid := regexp.MustCompile(`[<>:"\\|?*\x00-\x1F]`)
	name = invalid.ReplaceAllString(name, "_")
	if name == "" {
		name = "default"
	}
	return name
}
