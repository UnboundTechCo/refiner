package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"regexp"
	"strings"
)

var (
	rePossibleB64 = regexp.MustCompile(`^[A-Za-z0-9+/=\r\n]+$`)
	reCommentLine = regexp.MustCompile(`^\s*(#|//|;).*$`)
)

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
			out = append(out, withoutVmessName(normalizeScheme(it)))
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

// withoutVmessName drops the #name some sources write after a legacy vmess
// link. The link itself is Base64, and its name is in there ("ps"), so a
// reader that decodes all of it can't use a link with one.
func withoutVmessName(s string) string {
	if !strings.HasPrefix(s, "vmess://") {
		return s
	}
	link, _, named := strings.Cut(s, "#")
	link = strings.TrimSpace(link)
	if !named {
		return s
	}
	if _, err := legacyVmessFields(link); err != nil {
		return s
	}
	return link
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
