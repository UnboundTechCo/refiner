package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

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
