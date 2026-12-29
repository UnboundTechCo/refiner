package main

import (
	"fmt"
	"os"
	"strings"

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
