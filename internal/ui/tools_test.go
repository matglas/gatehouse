package ui

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultToolsIncludesOnlyGatehouse(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	tools := loadTools(false)
	if len(tools) != 1 {
		t.Fatalf("tools = %d, want 1: %+v", len(tools), tools)
	}
	if tools[0].Name != "gatehouse" || tools[0].URL != "/" || !tools[0].Current {
		t.Fatalf("first tool = %+v, want current gatehouse", tools[0])
	}
}

func TestToolsConfigOverridesAndNormalizes(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	path := filepath.Join(dir, "gatehouse", "tools.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"tools":[
	  {"name":"gatehouse","role":"human gate","url":"/"},
	  {"name":"other","role":"local tool","url":"http://localhost:8080/"},
	  {"name":"example","role":"remote tool","url":"https://example.com/"},
	  {"name":"bad","role":"bad","url":"javascript:alert(1)"}
	]}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	tools := loadTools(false)
	if len(tools) != 3 {
		t.Fatalf("tools = %d, want 3 (javascript rejected): %+v", len(tools), tools)
	}
	for _, tool := range tools {
		if tool.Name == "bad" {
			t.Fatal("javascript: URL was accepted")
		}
	}

	remote := loadTools(true)
	for _, tool := range remote {
		if tool.Name == "other" {
			t.Fatal("loopback tool link leaked into a remote session")
		}
	}
	if len(remote) != 2 {
		t.Fatalf("remote tools = %d, want gatehouse + example", len(remote))
	}
}

func TestToolsConfigAddsGatehouseWhenMissing(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	path := filepath.Join(dir, "gatehouse", "tools.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"tools":[{"name":"example","role":"remote tool","url":"https://example.com/"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	tools := loadTools(false)
	if len(tools) != 2 || tools[0].Name != "gatehouse" || !tools[0].Current {
		t.Fatalf("tools = %+v, want gatehouse inserted first", tools)
	}
}
