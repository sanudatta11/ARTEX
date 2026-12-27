package artexcli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDotenvKeysAllowlistAndPrecedence(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	content := `
# comment line
OPENAI_API_KEY="sk-from-file"
export AIMLAPI_API_KEY='aiml-from-file'
ARTEX_URL=http://127.0.0.1:9999
UNSAFE_VAR=should-not-load
`
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	// Ensure exported env var wins over file entry.
	t.Setenv("OPENAI_API_KEY", "sk-already-set")
	os.Unsetenv("AIMLAPI_API_KEY")
	os.Unsetenv("ARTEX_URL")
	os.Unsetenv("UNSAFE_VAR")
	t.Cleanup(func() {
		_ = os.Unsetenv("AIMLAPI_API_KEY")
		_ = os.Unsetenv("ARTEX_URL")
		_ = os.Unsetenv("UNSAFE_VAR")
	})

	if err := loadDotenvKeys(envPath, true); err != nil {
		t.Fatalf("loadDotenvKeys failed: %v", err)
	}
	if got := os.Getenv("OPENAI_API_KEY"); got != "sk-already-set" {
		t.Errorf("OPENAI_API_KEY = %q, want exported value to win", got)
	}
	if got := os.Getenv("AIMLAPI_API_KEY"); got != "aiml-from-file" {
		t.Errorf("AIMLAPI_API_KEY = %q, want aiml-from-file", got)
	}
	if got := os.Getenv("ARTEX_URL"); got != "http://127.0.0.1:9999" {
		t.Errorf("ARTEX_URL = %q, want http://127.0.0.1:9999", got)
	}
	if got := os.Getenv("UNSAFE_VAR"); got != "" {
		t.Errorf("UNSAFE_VAR leaked into env: %q", got)
	}

	// Missing implicit file is ignored; missing explicit file errors.
	if err := loadDotenvKeys(filepath.Join(dir, "missing.env"), false); err != nil {
		t.Errorf("implicit missing file should be ignored, got: %v", err)
	}
	if err := loadDotenvKeys(filepath.Join(dir, "missing.env"), true); err == nil {
		t.Errorf("explicit missing file should return error")
	}
}
