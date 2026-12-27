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
				ID:      flexID(nextID),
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

func TestRunOpenAIResponsesAndGeminiPresets(t *testing.T) {
	clearARTEXEnv(t)
	t.Setenv("OPENAI_API_KEY", "sk-oai-secret")
	t.Setenv("GEMINI_API_KEY", "gm-secret")

	var savedProfiles []saveLLMProfileRequest
	var gotTaskReq createTaskRequest
	var nextID int64 = 20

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
				ID:      flexID(nextID),
				Name:    req.Name,
				Format:  req.Format,
				BaseURL: req.BaseURL,
				Model:   req.Model,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			_ = json.NewDecoder(r.Body).Decode(&gotTaskReq)
			writeJSONResponse(w, http.StatusCreated, createdTaskResponse(gotTaskReq))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	code, stdout, stderr := runCLI(t, "example.com", "--url", srv.URL, "--token", "tok", "--provider", "openai-responses,gemini")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr)
	}
	if len(savedProfiles) != 2 {
		t.Fatalf("savedProfiles count = %d, want 2", len(savedProfiles))
	}
	if savedProfiles[0].Format != "openai-responses" || savedProfiles[0].BaseURL != "https://api.openai.com/v1" {
		t.Errorf("unexpected openai-responses profile: %+v", savedProfiles[0])
	}
	if savedProfiles[1].Format != "openai" || !strings.Contains(savedProfiles[1].BaseURL, "generativelanguage.googleapis.com") {
		t.Errorf("unexpected gemini profile: %+v", savedProfiles[1])
	}
	if !gotTaskReq.LLMRotate || len(gotTaskReq.LLMProfileIDs) != 2 {
		t.Errorf("expected rotated task with 2 profiles, got ids=%v rotate=%v", gotTaskReq.LLMProfileIDs, gotTaskReq.LLMRotate)
	}
	combined := stdout + stderr
	if strings.Contains(combined, "sk-oai-secret") || strings.Contains(combined, "gm-secret") {
		t.Fatalf("API key leaked in CLI output: %s", combined)
	}
}

func TestRunOpenAIPresetSetsMaxCompletionTokens(t *testing.T) {
	clearARTEXEnv(t)
	t.Setenv("OPENAI_API_KEY", "sk-oai-secret")

	var saved saveLLMProfileRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/llm/profiles":
			writeJSONResponse(w, http.StatusOK, map[string]any{
				"profiles": []map[string]any{
					{"id": "3", "name": "openai", "format": "openai", "base_url": "https://api.openai.com/v1", "model": "gpt-6.2-sol", "max_tokens_field": ""},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/llm/profiles":
			_ = json.NewDecoder(r.Body).Decode(&saved)
			writeJSONResponse(w, http.StatusOK, llmProfileDTO{ID: 3, Name: saved.Name, Format: saved.Format, BaseURL: saved.BaseURL, Model: saved.Model, MaxTokensField: saved.MaxTokensField})
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			var req createTaskRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			writeJSONResponse(w, http.StatusCreated, createdTaskResponse(req))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	code, _, stderr := runCLI(t, "example.com", "--url", srv.URL, "--token", "tok", "--provider", "openai")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr)
	}
	if saved.MaxTokensField != "max_completion_tokens" {
		t.Fatalf("expected max_tokens_field=max_completion_tokens, got %q", saved.MaxTokensField)
	}
}
