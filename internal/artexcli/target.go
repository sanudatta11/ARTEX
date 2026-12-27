package artexcli

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
)

// broadCoverageProfiles are the built-in HTTP/network coverage profiles whose
// union backs a run with no AIM (all open areas, possibilities, and attack
// vectors). android_apk is intentionally left out: it targets APK artifacts,
// not a domain or URL.
var broadCoverageProfiles = []string{"web_api", "auth_access", "recon_surface"}

// broadCoverageRiskClasses returns the deduplicated union of the web_api,
// auth_access, and recon_surface risk classes, taken from the server's own
// profile definitions so the CLI cannot drift from them.
func broadCoverageRiskClasses() []string {
	seen := make(map[string]bool)
	out := make([]string, 0, 16)
	for _, profile := range broadCoverageProfiles {
		classes, ok := db.CoverageProfileClasses(profile)
		if !ok {
			continue
		}
		for _, class := range classes {
			if seen[class] {
				continue
			}
			seen[class] = true
			out = append(out, class)
		}
	}
	return out
}

// normalizeTarget validates a domain, IP address/host:port, or http(s) URL and
// returns the URL form used as the task's primary target. A bare host gets a
// scheme matching the server's own target parsing: https for domains (unless
// the port says otherwise), http for bare IPs and localhost.
func normalizeTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("target is required (a domain, IP address, or http(s) URL)")
	}
	if strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return "", errors.New("target must not contain spaces or control characters")
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", fmt.Errorf("invalid target URL: %v", err)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", errors.New("target URL must use http:// or https://")
		}
		if u.User != nil {
			return "", errors.New("target URL must not embed credentials")
		}
		if err := validateTargetHost(u); err != nil {
			return "", err
		}
		return raw, nil
	}

	u, err := url.Parse("https://" + raw)
	if err != nil {
		return "", fmt.Errorf("invalid target: %v", err)
	}
	if u.User != nil {
		return "", errors.New("target must not embed credentials (pass an http(s) URL without userinfo)")
	}
	if err := validateTargetHost(u); err != nil {
		return "", err
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	scheme := "https"
	switch {
	case port == "443" || port == "8443":
		scheme = "https"
	case port != "":
		scheme = "http"
	case net.ParseIP(host) != nil || host == "localhost":
		scheme = "http"
	}
	u.Scheme = scheme
	return u.String(), nil
}

func validateTargetHost(u *url.URL) error {
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return errors.New("target has no host")
	}
	if strings.Contains(host, "*") {
		return errors.New("target host must not contain wildcards")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("target port must be between 1 and 65535")
		}
	}
	if net.ParseIP(host) != nil || host == "localhost" {
		return nil
	}
	if !strings.Contains(host, ".") {
		return fmt.Errorf("target host %q is not a domain, IP address, or localhost", host)
	}
	if len(host) > 253 {
		return errors.New("target host is too long")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("invalid target host %q", host)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid target host %q", host)
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r >= 0x80:
			default:
				return fmt.Errorf("invalid target host %q", host)
			}
		}
	}
	return nil
}

// buildGoal turns the target and optional AIM into the task Goal sent to
// ARTEX. The target always comes first so the server seeds the initial
// exact-host operator scope from it. With no AIM the goal asks for broad
// coverage of all open areas, possibilities, and attack vectors; with an AIM
// the aim is carried verbatim inside the objective.
func buildGoal(targetURL, aim string) string {
	aim = strings.TrimSpace(aim)
	if aim == "" {
		return fmt.Sprintf("Target: %s\n"+
			"Objective: Maximize coverage of all open areas, possibilities, and attack vectors. "+
			"Discover and test the full external surface, including subdomains, ports and services, "+
			"routes and endpoints, JavaScript and static secrets, misconfigurations, authentication "+
			"and session management, authorization and access control, privilege escalation, CSRF/CORS, "+
			"injection, SSRF, and business logic flaws. Verify every weakness with evidence and report "+
			"what was tested and what remains uncovered.", targetURL)
	}
	return fmt.Sprintf("Target: %s\nObjective: %s\n"+
		"Validate this objective against the target, verify each finding with evidence, "+
		"and report what was tested and what remains open.", targetURL, aim)
}
