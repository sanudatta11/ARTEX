package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestFindingsSARIFEmpty(t *testing.T) {
	raw, err := FindingsSARIF(nil, SARIFOptions{ToolVersion: "0.7.3", GeneratedAt: time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("FindingsSARIF failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("version = %v, want 2.1.0", doc["version"])
	}
	if doc["$schema"] != sarifSchemaURL {
		t.Fatalf("unexpected $schema: %v", doc["$schema"])
	}
	runs := doc["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("runs length = %d, want 1", len(runs))
	}
	run := runs[0].(map[string]any)
	if results := run["results"].([]any); len(results) != 0 {
		t.Fatalf("results length = %d, want 0", len(results))
	}
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "ARTEX" || driver["version"] != "0.7.3" {
		t.Fatalf("unexpected driver: %+v", driver)
	}
}

func TestFindingsSARIFMappingCVSSAndSanitization(t *testing.T) {
	fs := []*db.DBFinding{
		{
			ID:                 101,
			Name:               "OS Command Injection",
			VulnClass:          "CWE-78",
			Severity:           "high",
			Status:             "confirmed",
			VerificationStatus: "verified",
			PoELevel:           3,
			Summary:            "Input reached shell execution",
			CVSSVector:         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			TrafficBindings: []db.FindingTrafficBinding{
				{
					ID: 7,
					Snapshot: db.TrafficEvidenceSnapshot{
						Method: "POST",
						URL:    "https://admin:supersecret@example.com/api/run#frag",
						Status: 200,
					},
				},
			},
		},
		{
			ID:        102,
			Name:      "Verbose banner",
			VulnClass: "info_leak",
			Severity:  "low",
			Status:    "pending",
		},
	}

	raw, err := FindingsSARIF(fs, SARIFOptions{ToolVersion: "0.7.3", GeneratedAt: time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("FindingsSARIF failed: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "supersecret") {
		t.Fatalf("SARIF leaked URL credentials:\n%s", text)
	}
	if strings.Contains(text, "#frag") {
		t.Fatalf("SARIF retained URL fragment:\n%s", text)
	}

	var doc sarifLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	if doc.Runs[0].Tool.Driver.Version != "0.7.3" {
		t.Fatalf("tool.driver.version = %q, want 0.7.3", doc.Runs[0].Tool.Driver.Version)
	}
	if len(doc.Runs[0].Tool.Driver.Rules) != 2 {
		t.Fatalf("rules count = %d, want 2", len(doc.Runs[0].Tool.Driver.Rules))
	}
	if len(doc.Runs[0].Results) != 2 {
		t.Fatalf("results count = %d, want 2", len(doc.Runs[0].Results))
	}

	rules := doc.Runs[0].Tool.Driver.Rules
	first := doc.Runs[0].Results[0]
	if first.RuleID != "ARTEX/CWE-78" || first.Level != "error" {
		t.Fatalf("first result rule/level = %s/%s, want ARTEX/CWE-78/error", first.RuleID, first.Level)
	}
	if rules[first.RuleIndex].ID != first.RuleID {
		t.Fatalf("first result ruleIndex=%d points to %q, want %q", first.RuleIndex, rules[first.RuleIndex].ID, first.RuleID)
	}
	if rules[first.RuleIndex].HelpURI != "https://cwe.mitre.org/data/definitions/78.html" {
		t.Fatalf("CWE-78 helpUri = %q, want MITRE CWE URL", rules[first.RuleIndex].HelpURI)
	}
	if got := first.Properties["security-severity"]; got != "9.8" {
		t.Fatalf("security-severity = %v (%T), want string \"9.8\"", got, got)
	}
	if got := first.Locations[0].PhysicalLocation.ArtifactLocation.URI; got != "https://example.com/api/run" {
		t.Fatalf("location URI = %q, want sanitized URI", got)
	}
	fp := first.PartialFingerprints["primaryLocationLineHash"]
	if len(fp) != 64 {
		t.Fatalf("fingerprint length = %d, want 64 hex chars", len(fp))
	}

	// Same finding rendered again yields identical fingerprint.
	raw2, err := FindingsSARIF(fs, SARIFOptions{})
	if err != nil {
		t.Fatalf("second FindingsSARIF failed: %v", err)
	}
	var doc2 sarifLog
	_ = json.Unmarshal(raw2, &doc2)
	if doc2.Runs[0].Results[0].PartialFingerprints["primaryLocationLineHash"] != fp {
		t.Fatal("primaryLocationLineHash was not deterministic across runs")
	}

	// Fallback logical location and note level for unscored low finding.
	second := doc.Runs[0].Results[1]
	if second.Level != "note" {
		t.Fatalf("low finding level = %q, want note", second.Level)
	}
	if second.Properties["security-severity"] != "2.5" {
		t.Fatalf("low finding security-severity = %v, want 2.5", second.Properties["security-severity"])
	}
	if len(second.Locations) != 1 || len(second.Locations[0].LogicalLocations) != 1 {
		t.Fatalf("expected logical location fallback, got %+v", second.Locations)
	}
}
