package artexcli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

func clearARTEXEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"ARTEX_URL", "ARTEX_TOKEN", "ARTEX_USERNAME", "ARTEX_PASSWORD"} {
		t.Setenv(name, "")
	}
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Main(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func writeJSONResponse(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func createdTaskResponse(req createTaskRequest) map[string]any {
	return map[string]any{
		"id":                    "12",
		"name":                  req.Name,
		"description":           req.Description,
		"goal":                  req.Goal,
		"status":                "created",
		"task_mode":             req.TaskMode,
		"coverage_profile":      req.CoverageProfile,
		"coverage_risk_classes": req.CoverageRiskClasses,
	}
}

func TestRunNoAimCreatesBroadCoverageTask(t *testing.T) {
	clearARTEXEnv(t)
	var gotAuth, gotMethod, gotPath string
	var gotReq createTaskRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath, gotAuth = r.Method, r.URL.Path, r.Header.Get("Authorization")
		if r.Method != http.MethodPost || r.URL.Path != "/api/tasks" {
			http.NotFound(w, r)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("decode request: %v", err)
			writeJSONResponse(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
			return
		}
		writeJSONResponse(w, http.StatusCreated, createdTaskResponse(gotReq))
	}))
	defer srv.Close()

	code, stdout, stderr := runCLI(t, "example.com", "--token", "tok-secret", "--url", srv.URL)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/tasks" {
		t.Fatalf("request = %s %s, want POST /api/tasks", gotMethod, gotPath)
	}
	if gotAuth != "Bearer tok-secret" {
		t.Fatalf("Authorization = %q, want Bearer token", gotAuth)
	}
	if gotReq.TaskMode != "coverage" {
		t.Errorf("task_mode = %q, want coverage", gotReq.TaskMode)
	}
	if gotReq.CoverageProfile != "" {
		t.Errorf("coverage_profile = %q, want empty (broad classes)", gotReq.CoverageProfile)
	}
	if !reflectEqualStrings(gotReq.CoverageRiskClasses, broadCoverageRiskClasses()) {
		t.Errorf("coverage_risk_classes = %v, want broad union %v", gotReq.CoverageRiskClasses, broadCoverageRiskClasses())
	}
	if !strings.HasPrefix(gotReq.Goal, "Target: https://example.com\n") {
		t.Errorf("goal does not start with target: %q", gotReq.Goal)
	}
	if !strings.Contains(gotReq.Goal, "all open areas, possibilities, and attack vectors") {
		t.Errorf("goal does not request broad coverage: %q", gotReq.Goal)
	}
	if n := utf8.RuneCountInString(gotReq.Goal); n < 80 {
		t.Errorf("goal length = %d runes, want >= 80", n)
	}
	if strings.TrimSpace(gotReq.Description) == "" {
		t.Error("description is empty")
	}
	if !strings.Contains(stdout, "Created task #12") || !strings.Contains(stdout, "https://example.com") {
		t.Errorf("stdout missing created task details:\n%s", stdout)
	}
	if !strings.Contains(stdout, srv.URL+"/function/tasks/detail?id=12") {
		t.Errorf("stdout missing view URL:\n%s", stdout)
	}
	if strings.Contains(stdout+stderr, "tok-secret") {
		t.Errorf("token leaked in output:\nstdout=%s\nstderr=%s", stdout, stderr)
	}
	if strings.TrimSpace(stderr) != "" {
		t.Errorf("unexpected stderr: %s", stderr)
	}
}

func TestRunWithAimUsesGoalMode(t *testing.T) {
	clearARTEXEnv(t)
	var gotReq createTaskRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("decode request: %v", err)
		}
		writeJSONResponse(w, http.StatusCreated, createdTaskResponse(gotReq))
	}))
	defer srv.Close()

	aim := "Find IDOR in billing endpoints and prove it with evidence"
	code, stdout, stderr := runCLI(t, "--token", "tok", "--url", srv.URL,
		"https://shop.example.com/app", "--aim", aim)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr)
	}
	if gotReq.TaskMode != "goal" {
		t.Errorf("task_mode = %q, want goal", gotReq.TaskMode)
	}
	if len(gotReq.CoverageRiskClasses) != 0 || gotReq.CoverageProfile != "" {
		t.Errorf("aim run should not set coverage profile/classes: profile=%q classes=%v", gotReq.CoverageProfile, gotReq.CoverageRiskClasses)
	}
	if !strings.HasPrefix(gotReq.Goal, "Target: https://shop.example.com/app\n") {
		t.Errorf("goal does not start with target URL: %q", gotReq.Goal)
	}
	if !strings.Contains(gotReq.Goal, "Objective: "+aim) {
		t.Errorf("goal lost the AIM: %q", gotReq.Goal)
	}
	if n := utf8.RuneCountInString(gotReq.Goal); n < 80 {
		t.Errorf("goal length = %d runes, want >= 80", n)
	}
	if !strings.Contains(stdout, "mode: goal") {
		t.Errorf("stdout missing goal mode:\n%s", stdout)
	}
}

func TestDryRunPayloadAndValidation(t *testing.T) {
	clearARTEXEnv(t)

	code, stdout, stderr := runCLI(t, "http://example.com/path?x=1", "--dry-run")
	if code != 0 {
		t.Fatalf("dry-run exit = %d, stderr=%s", code, stderr)
	}
	var req createTaskRequest
	if err := json.Unmarshal([]byte(stdout), &req); err != nil {
		t.Fatalf("dry-run output is not JSON: %v\n%s", err, stdout)
	}
	if req.TaskMode != "coverage" || len(req.CoverageRiskClasses) == 0 {
		t.Fatalf("dry-run default request = %+v, want broad coverage", req)
	}
	if !strings.HasPrefix(req.Goal, "Target: http://example.com/path?x=1\n") {
		t.Fatalf("dry-run goal = %q", req.Goal)
	}

	code, stdout, stderr = runCLI(t, "example.com", "--mode", "coverage", "--profile", "auth_access", "--dry-run")
	if code != 0 {
		t.Fatalf("profile dry-run exit = %d, stderr=%s", code, stderr)
	}
	var profileReq createTaskRequest
	if err := json.Unmarshal([]byte(stdout), &profileReq); err != nil {
		t.Fatalf("profile dry-run output is not JSON: %v", err)
	}
	if profileReq.TaskMode != "coverage" || profileReq.CoverageProfile != "auth_access" || len(profileReq.CoverageRiskClasses) != 0 {
		t.Fatalf("profile dry-run request = %+v, want coverage_profile auth_access only", profileReq)
	}

	code, stdout, stderr = runCLI(t, "example.com", "--mode", "coverage", "--profile", "broad", "--dry-run")
	if code != 0 {
		t.Fatalf("broad profile dry-run exit = %d, stderr=%s", code, stderr)
	}
	var broadReq createTaskRequest
	if err := json.Unmarshal([]byte(stdout), &broadReq); err != nil {
		t.Fatalf("broad profile dry-run output is not JSON: %v", err)
	}
	if broadReq.CoverageProfile != "" || !reflectEqualStrings(broadReq.CoverageRiskClasses, broadCoverageRiskClasses()) {
		t.Fatalf("broad profile request = %+v, want broad risk classes", broadReq)
	}

	usageErrors := [][]string{
		{},
		{"one.example", "two.example", "--dry-run"},
		{"ftp://example.com", "--dry-run"},
		{"example.com", "--mode", "bogus", "--dry-run"},
		{"example.com", "--profile", "web_api", "--aim", "find bugs", "--dry-run"},
		{"example.com", "--mode", "coverage", "--profile", "bogus", "--dry-run"},
		{"example.com", "--poll", "0s", "--dry-run"},
		{"example.com", "--timeout", "-1", "--dry-run"},
	}
	for _, args := range usageErrors {
		code, _, stderr := runCLI(t, args...)
		if code != 2 {
			t.Errorf("args %v exit = %d, want 2; stderr=%s", args, code, stderr)
		}
	}

	code, _, stderr = runCLI(t, "--help")
	if code != 0 {
		t.Errorf("--help exit = %d, want 0; stderr=%s", code, stderr)
	}
	if !strings.Contains(stderr, "Usage: artex run <target> [flags]") || !strings.Contains(stderr, "ARTEX_TOKEN") {
		t.Errorf("--help output missing usage/env info:\n%s", stderr)
	}
}

func TestRunLoginFlowAndSecretRedaction(t *testing.T) {
	clearARTEXEnv(t)
	const password = "s3cret pass"
	var loginCalls, createCalls int
	var loginReq map[string]string
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth/login":
			loginCalls++
			if err := json.NewDecoder(r.Body).Decode(&loginReq); err != nil {
				t.Errorf("decode login: %v", err)
			}
			writeJSONResponse(w, http.StatusOK, map[string]string{"token": "jwt-login-token"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			createCalls++
			gotAuth = r.Header.Get("Authorization")
			var req createTaskRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode create: %v", err)
			}
			writeJSONResponse(w, http.StatusCreated, createdTaskResponse(req))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("ARTEX_URL", srv.URL)
	t.Setenv("ARTEX_PASSWORD", password)
	t.Setenv("ARTEX_USERNAME", "alice")
	code, stdout, stderr := runCLI(t, "example.com")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr)
	}
	if loginCalls != 1 || createCalls != 1 {
		t.Fatalf("loginCalls=%d createCalls=%d, want 1 each", loginCalls, createCalls)
	}
	if loginReq["username"] != "alice" || loginReq["password"] != password {
		t.Fatalf("login payload = %v, want username alice and the env password", loginReq)
	}
	if gotAuth != "Bearer jwt-login-token" {
		t.Fatalf("create Authorization = %q, want Bearer jwt-login-token", gotAuth)
	}
	if strings.Contains(stdout+stderr, password) || strings.Contains(stdout+stderr, "jwt-login-token") {
		t.Fatalf("credentials leaked in output:\nstdout=%s\nstderr=%s", stdout, stderr)
	}
}

func TestRunLoginErrorRedactsPassword(t *testing.T) {
	clearARTEXEnv(t)
	const password = "bad-s3cret"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusUnauthorized, map[string]string{"error": "wrong password " + password})
	}))
	defer srv.Close()
	t.Setenv("ARTEX_URL", srv.URL)
	t.Setenv("ARTEX_PASSWORD", password)
	code, stdout, stderr := runCLI(t, "example.com")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if strings.Contains(stdout+stderr, password) {
		t.Fatalf("password leaked in error output: %s", stderr)
	}
	if !strings.Contains(stderr, "[REDACTED]") {
		t.Fatalf("stderr missing redaction marker: %s", stderr)
	}
}

func TestRunAuthenticationRequired(t *testing.T) {
	clearARTEXEnv(t)
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.NotFound(w, r)
	}))
	defer srv.Close()
	code, _, stderr := runCLI(t, "example.com", "--url", srv.URL)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if requests != 0 {
		t.Fatalf("server received %d requests without credentials, want 0", requests)
	}
	if !strings.Contains(stderr, "ARTEX_TOKEN") || !strings.Contains(stderr, "ARTEX_PASSWORD") {
		t.Fatalf("stderr missing authentication guidance: %s", stderr)
	}
}

func TestRunRefusesRedirects(t *testing.T) {
	clearARTEXEnv(t)
	redirected := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected++
		writeJSONResponse(w, http.StatusOK, map[string]any{"id": "1"})
	}))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
	}))
	defer srv.Close()
	code, _, stderr := runCLI(t, "example.com", "--url", srv.URL, "--token", "tok-secret")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if redirected != 0 {
		t.Fatalf("redirect target received %d requests, want 0", redirected)
	}
	if !strings.Contains(stderr, "redirect") {
		t.Fatalf("stderr missing redirect refusal: %s", stderr)
	}
	if strings.Contains(stderr, "tok-secret") {
		t.Fatalf("token leaked in redirect error: %s", stderr)
	}
}

func TestRunAPIErrorRedactsToken(t *testing.T) {
	clearARTEXEnv(t)
	const token = "tok-leak-check"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]string{"error": "server echoed " + token})
	}))
	defer srv.Close()
	code, stdout, stderr := runCLI(t, "example.com", "--url", srv.URL, "--token", token)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if strings.Contains(stdout+stderr, token) {
		t.Fatalf("token leaked in API error: %s", stderr)
	}
	if !strings.Contains(stderr, "[REDACTED]") {
		t.Fatalf("stderr missing redaction marker: %s", stderr)
	}
}

func TestRunWaitSummarizesFindingsFrontierAndReport(t *testing.T) {
	clearARTEXEnv(t)
	var mu sync.Mutex
	var paths []string
	badAuth := false
	polls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		path := r.URL.Path
		if r.URL.RawQuery != "" {
			path += "?" + r.URL.RawQuery
		}
		paths = append(paths, path)
		if r.Header.Get("Authorization") != "Bearer tok" {
			badAuth = true
		}
		mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			writeJSONResponse(w, http.StatusCreated, map[string]any{
				"id": "7", "status": "created", "task_mode": "coverage",
				"goal": "Target: https://example.com", "description": "cli run",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/7":
			mu.Lock()
			polls++
			n := polls
			mu.Unlock()
			if n == 1 {
				writeJSONResponse(w, http.StatusOK, map[string]any{
					"id": "7", "status": "running", "task_mode": "coverage",
					"goals_total": 3, "goals_met": 1, "in_flight": 1,
					"findings": map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0},
				})
				return
			}
			writeJSONResponse(w, http.StatusOK, map[string]any{
				"id": "7", "status": "done", "task_mode": "coverage",
				"goals_total": 3, "goals_met": 2, "in_flight": 0,
				"findings": map[string]int{"critical": 0, "high": 1, "medium": 0, "low": 0},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings":
			writeJSONResponse(w, http.StatusOK, []map[string]any{{
				"id": "101", "finding_id": "501", "vulnclass": "injection",
				"name": "SQL Injection", "severity": "high", "status": "confirmed",
				"summary": "Login form bypasses authentication",
				"assets":  []map[string]string{{"id": "9", "type": "url", "label": "https://example.com/login"}},
			}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/7/coverage/frontier":
			writeJSONResponse(w, http.StatusOK, map[string]any{
				"task_mode": "coverage", "open_count": 2, "total_count": 10,
				"static_open_count": 2, "device_open_count": 0,
				"counts_by_state": map[string]int{"untested": 2, "verified_clean": 8},
				"top_uncovered": []map[string]any{{
					"surface": "https://example.com/login", "risk_area": "injection", "state": "untested",
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/7/outcome":
			writeJSONResponse(w, http.StatusOK, map[string]any{
				"task_id": 7, "status": "done", "wall_seconds": 42, "tool_calls": 9, "skill_misses": 2,
				"findings": map[string]int{"total": 1, "confirmed": 1, "open": 0, "high": 1},
				"retests":  map[string]int{"reproduced": 1, "fixed": 0, "inconclusive": 0},
				"tokens":   map[string]int{"input_tokens": 100, "output_tokens": 20, "cache_read_tokens": 30},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/report":
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			_, _ = io.WriteString(w, "# Report\n\nSQL Injection confirmed\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	code, stdout, stderr := runCLI(t, "example.com", "--url", srv.URL, "--token", "tok",
		"--wait", "--report", "--poll", "1ms")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr)
	}
	if badAuth {
		t.Error("a request was made without the bearer token")
	}
	for _, want := range []string{
		"Task #7 status: done",
		"Goals: 2/3 met",
		"Findings (1):",
		"[HIGH] SQL Injection (injection, confirmed)",
		"https://example.com/login",
		"Coverage frontier: 2 open of 10 cells",
		"injection @ https://example.com/login",
		"Outcome: confirmed 1, open 0, wall 42s",
		"Outcome detail: total 1, false positive 0, duplicate 0",
		"retests reproduced 1 fixed 0 inconclusive 0, skill misses 2, cache read/write 30/0",
		"--- Report ---",
		"# Report",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "task #7: status=running") || !strings.Contains(stderr, "task #7: status=done") {
		t.Errorf("stderr missing progress updates:\n%s", stderr)
	}
	joined := strings.Join(paths, "\n")
	for _, want := range []string{
		"/api/tasks",
		"/api/tasks/7",
		"/api/exploration/findings?task=7",
		"/api/tasks/7/coverage/frontier?limit=20",
		"/api/tasks/7/outcome",
		"/api/report?task=7",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("requests missing %q:\n%s", want, joined)
		}
	}
}

func TestRunWaitJSONSummary(t *testing.T) {
	clearARTEXEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			writeJSONResponse(w, http.StatusCreated, map[string]any{
				"id": "8", "status": "created", "task_mode": "goal",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/8":
			writeJSONResponse(w, http.StatusOK, map[string]any{
				"id": "8", "status": "done", "task_mode": "goal", "goals_total": 1, "goals_met": 1,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings":
			writeJSONResponse(w, http.StatusOK, []any{})
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/8/outcome":
			writeJSONResponse(w, http.StatusOK, map[string]any{"task_id": 8, "status": "done"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	code, stdout, stderr := runCLI(t, "example.com", "--url", srv.URL, "--token", "tok",
		"--wait", "--json", "--poll", "1ms")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr)
	}
	if strings.TrimSpace(stderr) != "" {
		t.Errorf("json mode should be quiet on stderr: %s", stderr)
	}
	if !strings.Contains(stdout, `"findings": []`) {
		t.Errorf("json summary findings should be an empty array, not null:\n%s", stdout)
	}
	var summary runSummary
	if err := json.Unmarshal([]byte(stdout), &summary); err != nil {
		t.Fatalf("stdout is not a valid summary JSON: %v\n%s", err, stdout)
	}
	if summary.Task.ID != "8" || summary.Task.Status != "done" {
		t.Fatalf("summary.task = %+v, want id 8 done", summary.Task)
	}
	if summary.Frontier != nil {
		t.Errorf("goal-mode summary should not include a frontier: %+v", summary.Frontier)
	}
	if len(summary.Findings) != 0 {
		t.Errorf("summary findings = %v, want empty", summary.Findings)
	}
}

func TestRunWaitFailedTaskExitsNonZero(t *testing.T) {
	clearARTEXEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			writeJSONResponse(w, http.StatusCreated, map[string]any{
				"id": "9", "status": "created", "task_mode": "goal",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/9":
			writeJSONResponse(w, http.StatusOK, map[string]any{
				"id": "9", "status": "failed", "task_mode": "goal",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings":
			writeJSONResponse(w, http.StatusOK, []any{})
		default:
			writeJSONResponse(w, http.StatusInternalServerError, map[string]string{"error": "outcome unavailable"})
		}
	}))
	defer srv.Close()

	code, stdout, stderr := runCLI(t, "example.com", "--url", srv.URL, "--token", "tok",
		"--wait", "--poll", "1ms")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stdout, "Task #9 status: failed") || !strings.Contains(stdout, "Findings: none") {
		t.Errorf("stdout missing failed-task summary:\n%s", stdout)
	}
	if !strings.Contains(stderr, "warning: task outcome unavailable") {
		t.Errorf("stderr missing non-fatal outcome warning:\n%s", stderr)
	}
}

func TestRunWaitTimeout(t *testing.T) {
	clearARTEXEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			writeJSONResponse(w, http.StatusCreated, map[string]any{
				"id": "11", "status": "created", "task_mode": "goal",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/11":
			writeJSONResponse(w, http.StatusOK, map[string]any{
				"id": "11", "status": "running", "task_mode": "goal",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	code, stdout, stderr := runCLI(t, "example.com", "--url", srv.URL, "--token", "tok",
		"--wait", "--poll", "5ms", "--wait-timeout", "30ms")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stdout, "Created task #11") {
		t.Errorf("stdout missing created task:\n%s", stdout)
	}
	if !strings.Contains(stderr, "wait timed out") || !strings.Contains(stderr, "task #11 is still running") {
		t.Errorf("stderr missing timeout message:\n%s", stderr)
	}
}

func TestRunWaitRetriesTransientPollError(t *testing.T) {
	clearARTEXEnv(t)
	polls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			writeJSONResponse(w, http.StatusCreated, map[string]any{
				"id": "13", "status": "created", "task_mode": "goal",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/13":
			polls++
			if polls == 1 {
				writeJSONResponse(w, http.StatusServiceUnavailable, map[string]string{"error": "temporary"})
				return
			}
			writeJSONResponse(w, http.StatusOK, map[string]any{
				"id": "13", "status": "done", "task_mode": "goal",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings":
			writeJSONResponse(w, http.StatusOK, []any{})
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/13/outcome":
			writeJSONResponse(w, http.StatusOK, map[string]any{"task_id": 13, "status": "done"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	code, stdout, stderr := runCLI(t, "example.com", "--url", srv.URL, "--token", "tok",
		"--wait", "--poll", "1ms")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr)
	}
	if !strings.Contains(stderr, "warning: poll failed") {
		t.Errorf("stderr missing transient poll warning:\n%s", stderr)
	}
	if !strings.Contains(stdout, "Task #13 status: done") {
		t.Errorf("stdout missing final summary:\n%s", stdout)
	}
}

func TestRunFailOnThresholdAndInvalidValue(t *testing.T) {
	clearARTEXEnv(t)
	code, _, stderr := runCLI(t, "example.com", "--fail-on", "extreme", "--dry-run")
	if code != 2 {
		t.Fatalf("invalid --fail-on exit code = %d, want 2; stderr=%s", code, stderr)
	}
	if !strings.Contains(stderr, "--fail-on") {
		t.Errorf("stderr missing --fail-on message: %s", stderr)
	}

	makeServer := func(findings []findingDTO) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
				writeJSONResponse(w, http.StatusCreated, map[string]any{"id": "21", "status": "created"})
			case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/21":
				writeJSONResponse(w, http.StatusOK, map[string]any{"id": "21", "status": "done"})
			case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings":
				writeJSONResponse(w, http.StatusOK, findings)
			case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/21/coverage/frontier":
				writeJSONResponse(w, http.StatusOK, map[string]any{"counts_by_state": map[string]int{}, "top_uncovered": []any{}})
			case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/21/outcome":
				writeJSONResponse(w, http.StatusOK, map[string]any{"task_id": 21, "status": "done"})
			default:
				http.NotFound(w, r)
			}
		}))
	}

	// Dismissed high finding + active low finding should pass --fail-on high.
	passSrv := makeServer([]findingDTO{
		{ID: "1", Name: "FP high", Severity: "high", Status: "false_positive"},
		{ID: "2", Name: "Dup critical", Severity: "critical", Status: "duplicate"},
		{ID: "3", Name: "Open low", Severity: "low", Status: "confirmed"},
	})
	defer passSrv.Close()
	code, _, stderr = runCLI(t, "example.com", "--url", passSrv.URL, "--token", "tok", "--fail-on", "high", "--poll", "1ms")
	if code != 0 {
		t.Fatalf("pass --fail-on high exit code = %d, want 0; stderr=%s", code, stderr)
	}

	// Confirmed critical finding should fail --fail-on high with exit code 3.
	failSrv := makeServer([]findingDTO{
		{ID: "4", Name: "Real crit", Severity: "critical", Status: "confirmed"},
	})
	defer failSrv.Close()
	code, stdout, stderr := runCLI(t, "example.com", "--url", failSrv.URL, "--token", "tok", "--fail-on", "high", "--poll", "1ms")
	if code != 3 {
		t.Fatalf("fail --fail-on high exit code = %d, want 3; stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "Real crit") {
		t.Errorf("stdout should still include summary before failing gate:\n%s", stdout)
	}
	if !strings.Contains(stderr, "policy gate failed") {
		t.Errorf("stderr missing policy gate message: %s", stderr)
	}
}

func TestRunSarifOutWritesFileEvenWhenFailOnTrips(t *testing.T) {
	clearARTEXEnv(t)
	var gotQuery string
	sarifPayload := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ARTEX","rules":[]}},"results":[]}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			writeJSONResponse(w, http.StatusCreated, map[string]any{"id": "42", "status": "created"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/42":
			writeJSONResponse(w, http.StatusOK, map[string]any{"id": "42", "status": "done"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings":
			writeJSONResponse(w, http.StatusOK, []findingDTO{{ID: "9", Name: "SQLi", Severity: "high", Status: "confirmed"}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/42/coverage/frontier":
			writeJSONResponse(w, http.StatusOK, map[string]any{"counts_by_state": map[string]int{}, "top_uncovered": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/42/outcome":
			writeJSONResponse(w, http.StatusOK, map[string]any{"task_id": 42, "status": "done"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings/export":
			gotQuery = r.URL.RawQuery
			w.Header().Set("Content-Type", "application/sarif+json; charset=utf-8")
			_, _ = io.WriteString(w, sarifPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	outPath := filepath.Join(t.TempDir(), "nested", "results.sarif")
	code, _, stderr := runCLI(t, "example.com", "--url", srv.URL, "--token", "tok",
		"--fail-on", "high", "--sarif-out", outPath, "--poll", "1ms")
	if code != 3 {
		t.Fatalf("exit code = %d, want 3; stderr=%s", code, stderr)
	}
	if !strings.Contains(gotQuery, "format=sarif") || !strings.Contains(gotQuery, "task_id=42") {
		t.Fatalf("unexpected export query: %q", gotQuery)
	}
	gotBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read SARIF output: %v", err)
	}
	if string(gotBytes) != sarifPayload {
		t.Fatalf("SARIF content = %q, want %q", string(gotBytes), sarifPayload)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat SARIF output: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("SARIF file mode = %o, want 0600", perm)
	}
}

func reflectEqualStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
