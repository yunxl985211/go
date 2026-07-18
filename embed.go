package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"strings"
)

// Static assets are embedded at compile time so the resulting binary is
// self-contained. Note: Go's //:embed directive cannot traverse parent
// directories (no ".."), so the embed root lives here at the project root
// alongside main.go.

//go:embed data/*
var embeddedData embed.FS

// HTTPFingerprint is a single rule for identifying web tech.
// Mirrors the schema in data/http_fingerprints.json.
type HTTPFingerprint struct {
	Name         string            `json:"name"`
	Category     string            `json:"category"`
	HeaderMatch  map[string]string `json:"header_match,omitempty"`
	BodyRegex    string            `json:"body_regex,omitempty"`
	VersionRegex string            `json:"version_regex,omitempty"`
	Confidence   float64           `json:"confidence"`
}

// loadHTTPFingerprints reads and parses the embedded fingerprint file.
func loadHTTPFingerprints() ([]HTTPFingerprint, error) {
	b, err := embeddedData.ReadFile("data/http_fingerprints.json")
	if err != nil {
		return nil, fmt.Errorf("read http_fingerprints: %w", err)
	}
	var fps []HTTPFingerprint
	if err := json.Unmarshal(b, &fps); err != nil {
		return nil, fmt.Errorf("parse http_fingerprints: %w", err)
	}
	return fps, nil
}

// loadUserAgents reads the embedded UA list. The first entry is the
// identifying GOSM UA (used by default); the rest are optional alternates.
func loadUserAgents() ([]string, error) {
	b, err := embeddedData.ReadFile("data/user-agents.txt")
	if err != nil {
		return nil, fmt.Errorf("read user-agents: %w", err)
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out, nil
}
