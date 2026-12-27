package artexcli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRunProviderPresetsCreateAndRotate(t *testing.T) {
	clearARTEXEnv(t)
	t.Setenv("OPENUNCENSORED_API_KEY", "ou-secret-key")
	t.Setenv("AIMLAPI_API_KEY", "aiml-secret-key")

	var savedProfiles []saveLLMProfileRequest
	var gotTaskReq createTaskRequest
	var nextID int64 = 10

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/llm/profiles":
			writeJSONResponse(w, http.StatusOK, map[string]any{"profiles": []llmProfileDTO{}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/llm/profiles":
			var req saveLLMProfileRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode save profile: %v", err)
			}
			savedProfiles = append(savedProfiles, req)
			nextID++
			writeJSONResponse(w, http.StatusOK, llmProfileDTO{
				ID:      nextID,
				Name:    req.Name,
				Format:  req.Format,
				BaseURL: req.BaseURL,
				Model:   req.Model,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			if err := json.NewDecoder(r.Body).Decode(&gotTaskReq); err != nil {
				t.Errorf("decode task: %v", err)
			}
			writeJSONResponse(w, http.StatusCreated, createdTaskResponse(gotTaskReq))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	code, stdout, stderr := runCLI(t, "example.com", "--url", srv.URL, "--token", "tok", "--provider", "ou,aiml")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr)
	}
	if len(savedProfiles) != 2 {
		t.Fatalf("savedProfiles count = %d, want 2", len(savedProfiles))
	}
	if savedProfiles[0].BaseURL != "https://api.openuncensored.com/v1" || savedProfiles[0].Model != "deepseek-v4.1-flash-1214-uncensored" {
		t.Errorf("unexpected openuncensored profile: %+v", savedProfiles[0])
	}
	if savedProfiles[1].BaseURL != "https://api.aimlapi.com/v1" || savedProfiles[1].Model != "aimlapi/deepseek-v4.1-flash-1214-uncensored" {
		t.Errorf("unexpected aimlapi profile: %+v", savedProfiles[1])
	}
	if len(gotTaskReq.LLMProfileIDs) != 2 || gotTaskReq.LLMProfileIDs[0] != 11 || gotTaskReq.LLMProfileIDs[1] != 12 {
		t.Errorf("task llm_profile_ids = %v, want [11 12]", gotTaskReq.LLMProfileIDs)
	}
	if !gotTaskReq.LLMRotate {
		t.Errorf("expected llm_rotate=true for multiple providers")
	}
	combined := stdout + stderr
	if strings.Contains(combined, "ou-secret-key") || strings.Contains(combined, "aiml-secret-key") {
		t.Fatalf("API key leaked in CLI output: %s", combined)
	}
}

func TestRunProviderReusesExistingProfileAndValidatesModel(t *testing.T) {
	clearARTEXEnv(t)

	// --model without --provider fails with exit code 2.
	code, _, stderr := runCLI(t, "example.com", "--model", "foo", "--dry-run")
	if code != 2 || !strings.Contains(stderr, "--model requires --provider") {
		t.Fatalf("got code=%d stderr=%q, want code=2 and --model error", code, stderr)
	}

	// --model with multiple providers fails with exit code 2.
	code, _, stderr = runCLI(t, "example.com", "--provider", "openuncensored,aimlapi", "--model", "foo", "--dry-run")
	if code != 2 || !strings.Contains(stderr, "single --provider") {
		t.Fatalf("got code=%d stderr=%q, want code=2 and single --provider error", code, stderr)
	}

	var gotTaskReq createTaskRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/llm/profiles":
			writeJSONResponse(w, http.StatusOK, map[string]any{
				"profiles": []llmProfileDTO{
					{ID: 7, Name: "aimlapi", Format: "openai", BaseURL: "https://api.aimlapi.com/v1", Model: "aimlapi/deepseek-v4.1-flash-1214-uncensored"},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			_ = json.NewDecoder(r.Body).Decode(&gotTaskReq)
			writeJSONResponse(w, http.StatusCreated, createdTaskResponse(gotTaskReq))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// No AIMLAPI_API_KEY needed when profile already exists on server.
	code, _, stderr = runCLI(t, "example.com", "--url", srv.URL, "--token", "tok", "--provider", "aimlapi")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr)
	}
	if len(gotTaskReq.LLMProfileIDs) != 1 || gotTaskReq.LLMProfileIDs[0] != 7 {
		t.Fatalf("task llm_profile_ids = %v, want [7]", gotTaskReq.LLMProfileIDs)
	}
	if gotTaskReq.LLMRotate {
		t.Fatalf("expected llm_rotate=false for single provider")
	}
}
