package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cvss"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/knowledge"
)

const (
	sarifSchemaURL = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
	sarifVersion   = "2.1.0"
	sarifToolName  = "ARTEX"
)

// SARIFOptions configures optional metadata for SARIF v2.1.0 output.
type SARIFOptions struct {
	ToolVersion string
	GeneratedAt time.Time
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
	Results     []sarifResult     `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version,omitempty"`
	Rules   []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string          `json:"id"`
	Name                 string          `json:"name"`
	ShortDescription     sarifMessage    `json:"shortDescription"`
	HelpURI              string          `json:"helpUri,omitempty"`
	DefaultConfiguration sarifRuleConfig `json:"defaultConfiguration"`
	Properties           map[string]any  `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool   `json:"executionSuccessful"`
	EndTimeUTC          string `json:"endTimeUtc,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

// FindingsSARIF renders findings as an OASIS SARIF v2.1.0 document suitable for
// GitHub Code Scanning, GitLab, DefectDojo, and CI/CD security gates.
//
// Design safeguards:
//   - Raw HTTP request/response bodies and auth headers are never embedded.
//   - URL userinfo (user:pass@) is stripped before emitting artifact URIs.
//   - security-severity is always formatted as a string ("0.0"-"10.0").
//   - partialFingerprints.primaryLocationLineHash is deterministic across runs.
func FindingsSARIF(fs []*db.DBFinding, opts SARIFOptions) ([]byte, error) {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	ruleIndex := make(map[string]int)
	rules := make([]sarifRule, 0)
	results := make([]sarifResult, 0, len(items))

	for _, f := range items {
		if f == nil {
			continue
		}
		severity := db.NormalizeSeverity(f.Severity)
		cwe := knowledge.CanonicalCWE(f.VulnClass)
		ruleID := sarifRuleID(cwe, f.VulnClass)
		scoreStr, cvssVec, cvssScore, cvssRating := sarifSecuritySeverity(f.CVSSVector, severity)
		level := sarifLevel(severity)

		if idx, exists := ruleIndex[ruleID]; !exists {
			tags := []string{"security"}
			if cwe != "" {
				tags = append(tags, "external/cwe/"+strings.ToLower(cwe))
			}
			ruleIndex[ruleID] = len(rules)
			rules = append(rules, sarifRule{
				ID:   ruleID,
				Name: sarifRuleName(ruleID, f.VulnClass, cwe),
				ShortDescription: sarifMessage{
					Text: nz(strings.TrimSpace(f.VulnClass), nz(cwe, "Security finding")),
				},
				HelpURI:              sarifCWEHelpURI(cwe),
				DefaultConfiguration: sarifRuleConfig{Level: level},
				Properties: map[string]any{
					"security-severity": scoreStr,
					"tags":              tags,
				},
			})
		} else {
			// Escalate rule default level/severity if a higher-severity instance shares the rule.
			existing := &rules[idx]
			if sarifLevelRank(level) < sarifLevelRank(existing.DefaultConfiguration.Level) {
				existing.DefaultConfiguration.Level = level
			}
			if prev, ok := existing.Properties["security-severity"].(string); ok {
				if compareDecimalStrings(scoreStr, prev) > 0 {
					existing.Properties["security-severity"] = scoreStr
				}
			}
		}

		title := findingTitle(f)
		msgText := title
		if summary := strings.TrimSpace(f.Summary); summary != "" && summary != title {
			msgText = title + ": " + summary
		}

		targetURI := sarifTargetURI(f)
		var locations []sarifLocation
		if targetURI != "" {
			locations = []sarifLocation{{
				PhysicalLocation: &sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: targetURI},
				},
			}}
		} else {
			locations = []sarifLocation{{
				LogicalLocations: []sarifLogicalLocation{{
					Name:               title,
					FullyQualifiedName: fmt.Sprintf("artex/finding/%d", f.ID),
					Kind:               "resource",
				}},
			}}
		}

		props := map[string]any{
			"finding_id":          f.ID,
			"severity":            nz(severity, "info"),
			"status":              nz(f.Status, "pending"),
			"verification_status": nz(f.VerificationStatus, "unverified"),
			"poe_level":           f.PoELevel,
			"evidence_count":      len(f.TrafficBindings),
			"report_state":        nz(f.ReportState, "none"),
			"security-severity":   scoreStr,
		}
		if cwe != "" {
			props["cwe"] = cwe
		}
		if cvssVec != "" {
			props["cvss_vector"] = cvssVec
			props["cvss_score"] = cvssScore
			props["cvss_rating"] = cvssRating
		}

		results = append(results, sarifResult{
			RuleID:    ruleID,
			Level:     level,
			Message:   sarifMessage{Text: msgText},
			Locations: locations,
			PartialFingerprints: map[string]string{
				"primaryLocationLineHash": sarifFingerprint(ruleID, targetURI, title),
			},
			Properties: props,
		})
	}

	sort.Slice(rules, func(i, j int) bool {
		return rules[i].ID < rules[j].ID
	})
	rulePos := make(map[string]int, len(rules))
	for i, r := range rules {
		rulePos[r.ID] = i
	}
	for i := range results {
		results[i].RuleIndex = rulePos[results[i].RuleID]
	}

	inv := sarifInvocation{ExecutionSuccessful: true}
	if !opts.GeneratedAt.IsZero() {
		inv.EndTimeUTC = opts.GeneratedAt.UTC().Format(time.RFC3339)
	}

	doc := sarifLog{
		Schema:  sarifSchemaURL,
		Version: sarifVersion,
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:    sarifToolName,
					Version: strings.TrimSpace(opts.ToolVersion),
					Rules:   rules,
				},
			},
			Invocations: []sarifInvocation{inv},
			Results:     results,
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func sarifCWEHelpURI(cwe string) string {
	num, ok := strings.CutPrefix(strings.TrimSpace(cwe), "CWE-")
	if !ok || num == "" {
		return ""
	}
	for _, r := range num {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return "https://cwe.mitre.org/data/definitions/" + num + ".html"
}

func sarifRuleID(cwe, vulnClass string) string {
	if cwe != "" {
		return "ARTEX/" + cwe
	}
	slug := strings.ToLower(strings.TrimSpace(vulnClass))
	slug = unsafeFilenameChars.ReplaceAllString(slug, "-")
	slug = strings.Trim(slug, "-._")
	if slug == "" {
		return "ARTEX/finding"
	}
	return "ARTEX/" + slug
}

func sarifRuleName(ruleID, vulnClass, cwe string) string {
	if s := strings.TrimSpace(vulnClass); s != "" {
		return s
	}
	if cwe != "" {
		return cwe
	}
	return strings.TrimPrefix(ruleID, "ARTEX/")
}

func sarifLevel(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func sarifLevelRank(level string) int {
	switch level {
	case "error":
		return 0
	case "warning":
		return 1
	default:
		return 2
	}
}

func sarifSecuritySeverity(vector, severity string) (scoreStr, canonicalVec string, score float64, rating string) {
	if strings.TrimSpace(vector) != "" {
		if v, err := cvss.Parse(vector); err == nil {
			score = v.Score()
			return fmt.Sprintf("%.1f", score), v.String(), score, v.Rating()
		}
	}
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return "9.5", "", 0, ""
	case "high":
		return "7.5", "", 0, ""
	case "medium":
		return "5.0", "", 0, ""
	case "low":
		return "2.5", "", 0, ""
	default:
		return "0.0", "", 0, ""
	}
}

func compareDecimalStrings(a, b string) int {
	var fa, fb float64
	_, _ = fmt.Sscanf(a, "%f", &fa)
	_, _ = fmt.Sscanf(b, "%f", &fb)
	switch {
	case fa > fb:
		return 1
	case fa < fb:
		return -1
	default:
		return 0
	}
}

func sarifTargetURI(f *db.DBFinding) string {
	for _, b := range f.TrafficBindings {
		raw := strings.TrimSpace(b.Snapshot.URL)
		if raw == "" {
			continue
		}
		return sanitizeSARIFURI(raw)
	}
	return ""
}

// sanitizeSARIFURI strips credentials (userinfo) and fragments from a URL so
// exported SARIF files do not carry embedded secrets.
func sanitizeSARIFURI(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.User = nil
	u.Fragment = ""
	return u.String()
}

func sarifFingerprint(ruleID, targetURI, title string) string {
	sum := sha256.Sum256([]byte(ruleID + "\x00" + strings.TrimSpace(targetURI) + "\x00" + strings.TrimSpace(title)))
	return hex.EncodeToString(sum[:])
}
