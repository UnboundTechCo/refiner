package main

import (
	"slices"
	"testing"
)

func TestLegacyVmessLinksLoseTheirName(t *testing.T) {
	legacy := vmessLink(t, map[string]string{"add": "a.com", "port": "443", "id": testUUID, "net": "ws", "ps": "kept inside"})
	standard := "vmess://" + testUUID + "@a.com:443?type=ws#name"
	vless := "vless://" + testUUID + "@a.com:443?type=ws#name"
	allowed := map[string]struct{}{"vmess": {}, "vless": {}}
	for name, c := range map[string]struct{ line, want string }{
		"with a name":             {legacy + "#Some name | 1", legacy},
		"with an empty name":      {legacy + "#", legacy},
		"with a space before it":  {legacy + " #name", legacy},
		"with a big scheme":       {"VMESS" + legacy[len("vmess"):] + "#name", legacy},
		"without a name":          {legacy, legacy},
		"the standard vmess form": {standard, standard},
		"another scheme":          {vless, vless},
	} {
		t.Run(name, func(t *testing.T) {
			if got := parseAndFilterLines([]byte(c.line), allowed); !slices.Equal(got, []string{c.want}) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}
