package artexcli

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestRunInteractivePromptBuildsConfig(t *testing.T) {
	input := strings.Join([]string{
		"bad target!",
		"example.com",
		"Find IDOR in invoices",
		"6", // rotate openuncensored,aimlapi
		"y", // wait
		"y", // report
		"high",
		"/tmp/out.sarif",
		"y", // confirm
		"",
	}, "\n")
	var out bytes.Buffer
	cfg, err := runInteractivePrompt(strings.NewReader(input), &out, &runConfig{mode: "goal"})
	if err != nil {
		t.Fatalf("runInteractivePrompt error: %v\noutput:\n%s", err, out.String())
	}
	if cfg.targetURL != "https://example.com" {
		t.Errorf("targetURL = %q, want https://example.com", cfg.targetURL)
	}
	if cfg.aim != "Find IDOR in invoices" || cfg.mode != "goal" {
		t.Errorf("aim/mode = %q/%q", cfg.aim, cfg.mode)
	}
	if !reflectEqualStrings(cfg.providers, []string{"openuncensored", "aimlapi"}) {
		t.Errorf("providers = %v, want [openuncensored aimlapi]", cfg.providers)
	}
	if !cfg.wait || !cfg.report || cfg.failOn != "high" || cfg.sarifOut != "/tmp/out.sarif" {
		t.Errorf("unexpected options: wait=%v report=%v failOn=%q sarifOut=%q", cfg.wait, cfg.report, cfg.failOn, cfg.sarifOut)
	}
	if !strings.Contains(out.String(), "Invalid target:") {
		t.Errorf("expected re-prompt on invalid target:\n%s", out.String())
	}
}

func TestRunInteractivePromptCancel(t *testing.T) {
	input := strings.Join([]string{
		"example.com",
		"",  // broad coverage
		"2", // aimlapi
		"n", // don't wait
		"n", // cancel
		"",
	}, "\n")
	var out bytes.Buffer
	_, err := runInteractivePrompt(strings.NewReader(input), &out, &runConfig{})
	if !errors.Is(err, errInteractiveCanceled) {
		t.Fatalf("err = %v, want errInteractiveCanceled", err)
	}
}
