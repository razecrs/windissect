package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// microsoftSymbols is Microsoft's public symbol server: always tried, last.
const microsoftSymbols = "https://msdl.microsoft.com/download/symbols"

// symbolServers is every server PDBs and historical binaries are fetched from, in the
// order they are tried. main resolves it once (resolveSymbolServers).
var symbolServers = []string{microsoftSymbols}

// settingsPath is the settings file the CLI, TUI and GUI share (src/settings.rs).
func settingsPath() string {
	var root string
	if runtime.GOOS == "windows" {
		root = os.Getenv("APPDATA")
	} else {
		root = os.Getenv("XDG_CONFIG_HOME")
		if root == "" || !filepath.IsAbs(root) {
			if home := os.Getenv("HOME"); home != "" {
				root = filepath.Join(home, ".config")
			}
		}
	}
	if root == "" {
		return ""
	}
	return filepath.Join(root, "Windissect", "settings.json")
}

// settingsServers reads "symbol_servers" from the shared settings; a missing or broken file
// gives none (the CLI's `windissect settings` reports a broken one).
func settingsServers() []string {
	path := settingsPath()
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var settings struct {
		SymbolServers []string `json:"symbol_servers"`
	}
	if json.Unmarshal(data, &settings) != nil {
		return nil
	}
	return settings.SymbolServers
}

// resolveSymbolServers orders the servers as the CLI does (src/settings.rs), with flags
// first: --symbol-server values, WINDISSECT_SYMBOL_SERVERS (";" or "," separated), the
// srv* entries of _NT_SYMBOL_PATH, settings.json's symbol_servers, then Microsoft's. Only
// http(s) URLs count; duplicates are dropped.
func resolveSymbolServers(flags []string) []string {
	var out []string
	add := func(raw string) {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		lower := strings.ToLower(u)
		if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "http://") {
			return
		}
		for _, have := range out {
			if strings.EqualFold(have, u) {
				return
			}
		}
		out = append(out, u)
	}
	for _, f := range flags {
		add(f)
	}
	for _, part := range strings.FieldsFunc(os.Getenv("WINDISSECT_SYMBOL_SERVERS"), func(r rune) bool {
		return r == ';' || r == ','
	}) {
		add(part)
	}
	for _, entry := range strings.Split(os.Getenv("_NT_SYMBOL_PATH"), ";") {
		lower := strings.ToLower(entry)
		if !strings.HasPrefix(lower, "srv*") && !strings.HasPrefix(lower, "symsrv*") {
			continue
		}
		for _, piece := range strings.Split(entry, "*") {
			if strings.Contains(piece, "://") {
				add(piece)
			}
		}
	}
	for _, s := range settingsServers() {
		add(s)
	}
	add(microsoftSymbols)
	return out
}
