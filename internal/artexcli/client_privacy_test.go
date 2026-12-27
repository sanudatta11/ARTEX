package artexcli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRunPrivateDiagnostics(t *testing.T) {
	clearARTEXEnv(t)
	const token = "private-marker-credential"
	for _, tc := range []struct {
		name       string
		status     int
		body, want string
	}{
		{"boundary", 401, strings.Repeat("x", 1008) + token, "HTTP 401"},
		{"unknown", 500, `{"message":"private-marker-other"}`, "HTTP 500"},
		{"oversized", 502, strings.Repeat("x", maxAPIResponseBytes+1), "HTTP 502"},
		{"invalid success", 200, `{"id":1,"status":1e999}`, "decode ARTEX response"},
		{"redirect header", 302, "", "request to ARTEX failed"},
		{"invalid URL", 0, "", "invalid ARTEX server URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := "http://user:private-marker%zz@example.invalid"
			if tc.status != 0 {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if tc.status == 302 {
						w.Header().Set("Location", "https://example.invalid/private-marker%zz")
					}
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer srv.Close()
				endpoint = srv.URL
			}
			code, out, diag := runCLI(t, "example.com", "--url", endpoint, "--token", token)
			if code != 1 || !strings.Contains(diag, tc.want) || strings.Contains(out+diag, "private-marker") {
				t.Fatalf("unexpected diagnostic or leaked data (exit %d, expected %q)", code, tc.want)
			}
		})
	}
}
