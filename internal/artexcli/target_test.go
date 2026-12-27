package artexcli

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func TestNormalizeTarget(t *testing.T) {
	valid := []struct {
		raw  string
		want string
	}{
		{"example.com", "https://example.com"},
		{" example.com ", "https://example.com"},
		{"example.com:8080/app?x=1", "http://example.com:8080/app?x=1"},
		{"example.com:8443/app", "https://example.com:8443/app"},
		{"example.com:443", "https://example.com:443"},
		{"example.com:80/path", "http://example.com:80/path"},
		{"192.0.2.10", "http://192.0.2.10"},
		{"192.0.2.10:8080/path", "http://192.0.2.10:8080/path"},
		{"192.0.2.10:443/path", "https://192.0.2.10:443/path"},
		{"localhost:3000", "http://localhost:3000"},
		{"http://example.com/a?b=c", "http://example.com/a?b=c"},
		{"https://example.com", "https://example.com"},
		{"https://[2001:db8::1]:8443/x", "https://[2001:db8::1]:8443/x"},
	}
	for _, tc := range valid {
		t.Run("valid_"+tc.raw, func(t *testing.T) {
			got, err := normalizeTarget(tc.raw)
			if err != nil {
				t.Fatalf("normalizeTarget(%q) error: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("normalizeTarget(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}

	invalid := []string{
		"",
		"ftp://example.com",
		"http://",
		"example",
		"*.example.com",
		"exa mple.com",
		"http://user:pass@example.com",
		"user:pass@example.com",
		"example.com:99999",
		"example.com:0",
		"//example.com",
	}
	for _, raw := range invalid {
		t.Run("invalid_"+raw, func(t *testing.T) {
			if got, err := normalizeTarget(raw); err == nil {
				t.Fatalf("normalizeTarget(%q) = %q, want error", raw, got)
			}
		})
	}
}

func TestBroadCoverageRiskClasses(t *testing.T) {
	got := broadCoverageRiskClasses()
	if len(got) == 0 {
		t.Fatal("broadCoverageRiskClasses returned no classes")
	}
	seen := make(map[string]bool, len(got))
	for _, class := range got {
		if seen[class] {
			t.Fatalf("duplicate risk class %q", class)
		}
		seen[class] = true
	}
	for _, profile := range []string{"web_api", "auth_access", "recon_surface"} {
		classes, ok := db.CoverageProfileClasses(profile)
		if !ok {
			t.Fatalf("built-in profile %q missing", profile)
		}
		for _, class := range classes {
			if !seen[class] {
				t.Errorf("broad classes missing %q from profile %q", class, profile)
			}
		}
	}
	for _, androidOnly := range []string{"exported_component", "deeplink", "provider_access", "insecure_config", "hardcoded_secret"} {
		if seen[androidOnly] {
			t.Errorf("broad classes unexpectedly include Android-only class %q", androidOnly)
		}
	}
	for _, want := range []string{"route_discovery", "injection", "csrf_cors", "subdomain_asset", "port_service", "js_static_secrets"} {
		if !seen[want] {
			t.Errorf("broad classes missing %q", want)
		}
	}
}

func TestBuildGoal(t *testing.T) {
	broad := buildGoal("https://example.com", "")
	if !strings.HasPrefix(broad, "Target: https://example.com\n") {
		t.Fatalf("default goal does not start with target: %q", broad)
	}
	for _, phrase := range []string{"all open areas, possibilities, and attack vectors", "authentication", "authorization", "injection", "SSRF", "business logic"} {
		if !strings.Contains(broad, phrase) {
			t.Errorf("default goal missing %q: %q", phrase, broad)
		}
	}
	if n := utf8.RuneCountInString(broad); n < 80 {
		t.Fatalf("default goal length = %d runes, want >= 80", n)
	}

	aim := "Find IDOR in the billing endpoints"
	withAim := buildGoal("https://shop.example.com", aim)
	if !strings.HasPrefix(withAim, "Target: https://shop.example.com\n") {
		t.Fatalf("aim goal does not start with target: %q", withAim)
	}
	if !strings.Contains(withAim, "Objective: "+aim) {
		t.Fatalf("aim goal does not carry the aim: %q", withAim)
	}
	if n := utf8.RuneCountInString(buildGoal("https://x.co", "x")); n < 80 {
		t.Fatalf("short aim goal length = %d runes, want >= 80", n)
	}

	// The primary target must be the CLI target even when the aim mentions another URL.
	other := buildGoal("https://real.example", "also check https://other.example")
	if strings.Index(other, "https://real.example") > strings.Index(other, "https://other.example") {
		t.Fatalf("CLI target should appear before URLs in the aim: %q", other)
	}
}

func TestBroadCoverageRiskClassesMatchProfilesOrder(t *testing.T) {
	// Guard against accidental changes to ordering: the union should be the
	// stable profile order web_api -> auth_access -> recon_surface.
	want := []string{}
	for _, p := range []string{"web_api", "auth_access", "recon_surface"} {
		classes, _ := db.CoverageProfileClasses(p)
		for _, c := range classes {
			if !slices.Contains(want, c) {
				want = append(want, c)
			}
		}
	}
	if got := broadCoverageRiskClasses(); !reflect.DeepEqual(got, want) {
		t.Fatalf("broadCoverageRiskClasses() = %v, want %v", got, want)
	}
}
