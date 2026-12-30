package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSymbolServersOrderFlagsEnvSettingsMicrosoft(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Setenv("APPDATA", dir)
	} else {
		t.Setenv("XDG_CONFIG_HOME", dir)
	}
	if err := os.MkdirAll(filepath.Join(dir, "Windissect"), 0o755); err != nil {
		t.Fatal(err)
	}
	settings := `{"symbol_servers": ["https://settings.example/sym/", "ftp://ignored"], "theme": "dark"}`
	if err := os.WriteFile(filepath.Join(dir, "Windissect", "settings.json"), []byte(settings), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WINDISSECT_SYMBOL_SERVERS", "https://env.example; https://flag.example")
	t.Setenv("_NT_SYMBOL_PATH", `srv*C:\symbols*https://ntpath.example/symbols;C:\local`)

	got := resolveSymbolServers([]string{"https://flag.example/"})
	want := []string{
		"https://flag.example",
		"https://env.example",
		"https://ntpath.example/symbols",
		"https://settings.example/sym",
		microsoftSymbols,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("server %d: got %q, want %q (all: %v)", i, got[i], want[i], got)
		}
	}
}

func TestSymbolServersDefaultToMicrosoft(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("WINDISSECT_SYMBOL_SERVERS", "")
	t.Setenv("_NT_SYMBOL_PATH", "")
	got := resolveSymbolServers(nil)
	if len(got) != 1 || got[0] != microsoftSymbols {
		t.Fatalf("got %v, want only Microsoft's", got)
	}
}
