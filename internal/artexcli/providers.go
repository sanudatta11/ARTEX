package artexcli

import (
	"context"
	"fmt"
	"os"
	"strings"
)

type providerPreset struct {
	Name           string
	DisplayName    string
	Format         string
	BaseURL        string
	Model          string
	MaxTokensField string
	KeyEnvs        []string
	BaseURLEnv     string
	ModelEnv       string
}

var builtinProviderPresets = []providerPreset{
	{
		Name:        "openuncensored",
		DisplayName: "OpenUncensored",
		Format:      "openai",
		BaseURL:     "https://api.openuncensored.com/v1",
		Model:       "deepseek-v4.1-flash-1214-uncensored",
		KeyEnvs:     []string{"OPENUNCENSORED_API_KEY", "OU_API_KEY"},
		BaseURLEnv:  "OPENUNCENSORED_BASE_URL",
		ModelEnv:    "OPENUNCENSORED_MODEL",
	},
	{
		Name:        "aimlapi",
		DisplayName: "AI/ML API",
		Format:      "openai",
		BaseURL:     "https://api.aimlapi.com/v1",
		Model:       "aimlapi/deepseek-v4.1-flash-1214-uncensored",
		KeyEnvs:     []string{"AIMLAPI_API_KEY", "AIMLAPI_KEY"},
		BaseURLEnv:  "AIMLAPI_BASE_URL",
		ModelEnv:    "AIMLAPI_MODEL",
	},
	{
		Name:           "openai",
		DisplayName:    "OpenAI",
		Format:         "openai",
		BaseURL:        "https://api.openai.com/v1",
		Model:          "gpt-6.2-sol",
		MaxTokensField: "max_completion_tokens",
		KeyEnvs:        []string{"OPENAI_API_KEY"},
		BaseURLEnv:     "OPENAI_BASE_URL",
		ModelEnv:       "OPENAI_MODEL",
	},
	{
		Name:        "openai-responses",
		DisplayName: "OpenAI Responses",
		Format:      "openai-responses",
		BaseURL:     "https://api.openai.com/v1",
		Model:       "gpt-6.2-sol",
		KeyEnvs:     []string{"OPENAI_API_KEY"},
		BaseURLEnv:  "OPENAI_BASE_URL",
		ModelEnv:    "OPENAI_MODEL",
	},
	{
		Name:        "gemini",
		DisplayName: "Google Gemini",
		Format:      "openai",
		BaseURL:     "https://generativelanguage.googleapis.com/v1beta/openai/",
		Model:       "gemini-2.5-flash",
		KeyEnvs:     []string{"GEMINI_API_KEY", "GOOGLE_API_KEY"},
		BaseURLEnv:  "GEMINI_BASE_URL",
		ModelEnv:    "GEMINI_MODEL",
	},
}

func lookupProviderPreset(name string) (providerPreset, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "openuncensored", "ou":
		return builtinProviderPresets[0], true
	case "aimlapi", "aiml", "ai-ml-api":
		return builtinProviderPresets[1], true
	case "openai", "oai":
		return builtinProviderPresets[2], true
	case "openai-responses", "responses":
		return builtinProviderPresets[3], true
	case "gemini", "google":
		return builtinProviderPresets[4], true
	default:
		return providerPreset{}, false
	}
}

func parseProviderList(raw string) []string {
	var out []string
	seen := make(map[string]bool)
	for part := range strings.SplitSeq(raw, ",") {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, name)
	}
	return out
}

func firstEnv(names ...string) string {
	for _, name := range names {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return v
		}
	}
	return ""
}

// resolveProviderProfiles ensures each requested provider/profile name maps to
// a saved ARTEX LLM profile ID. Built-in presets (openuncensored/ou, aimlapi/aiml)
// are auto-created from environment variables when missing; unknown names match
// existing server profiles by name (case-insensitive).
func resolveProviderProfiles(ctx context.Context, client *apiClient, providers []string, modelOverride string) ([]int64, error) {
	existing, err := client.listLLMProfiles(ctx)
	if err != nil {
		return nil, fmt.Errorf("list LLM profiles: %w", err)
	}
	byName := make(map[string]llmProfileDTO, len(existing))
	for _, p := range existing {
		byName[strings.ToLower(strings.TrimSpace(p.Name))] = p
	}

	ids := make([]int64, 0, len(providers))
	for _, rawName := range providers {
		preset, isPreset := lookupProviderPreset(rawName)
		lookupName := strings.ToLower(strings.TrimSpace(rawName))
		if isPreset {
			lookupName = preset.Name
		}

		if p, ok := byName[lookupName]; ok {
			needModelUpdate := modelOverride != "" && !strings.EqualFold(strings.TrimSpace(p.Model), modelOverride)
			needFieldUpdate := isPreset && preset.MaxTokensField != "" && strings.TrimSpace(p.MaxTokensField) != preset.MaxTokensField
			if needModelUpdate || needFieldUpdate {
				if !isPreset {
					return nil, fmt.Errorf("profile %q uses model %q (cannot override with --model %q without a built-in preset)", p.Name, p.Model, modelOverride)
				}
				// Re-save preset profile with updated model or max_tokens_field when an API key is available.
				key := firstEnv(preset.KeyEnvs...)
				if key == "" {
					if needModelUpdate {
						return nil, fmt.Errorf("profile %q uses model %q; set %s to update it to %q", p.Name, p.Model, strings.Join(preset.KeyEnvs, " or "), modelOverride)
					}
					ids = append(ids, int64(p.ID))
					continue
				}
				baseURL := firstEnv(preset.BaseURLEnv)
				if baseURL == "" {
					baseURL = preset.BaseURL
				}
				model := p.Model
				if needModelUpdate {
					model = modelOverride
				}
				saved, err := client.saveLLMProfile(ctx, saveLLMProfileRequest{
					ID:             int64(p.ID),
					Name:           preset.Name,
					Format:         preset.Format,
					BaseURL:        baseURL,
					Model:          model,
					MaxTokensField: preset.MaxTokensField,
					APIKey:         key,
				})
				if err != nil {
					return nil, fmt.Errorf("update %s LLM profile: %w", preset.DisplayName, err)
				}
				ids = append(ids, int64(saved.ID))
				continue
			}
			ids = append(ids, int64(p.ID))
			continue
		}

		if !isPreset {
			return nil, fmt.Errorf("LLM provider/profile %q not found (built-in presets: openuncensored, aimlapi, openai, openai-responses, gemini)", rawName)
		}
		key := firstEnv(preset.KeyEnvs...)
		if key == "" {
			return nil, fmt.Errorf("%s profile not found on server; export %s to create it automatically", preset.DisplayName, strings.Join(preset.KeyEnvs, " or "))
		}
		baseURL := firstEnv(preset.BaseURLEnv)
		if baseURL == "" {
			baseURL = preset.BaseURL
		}
		model := strings.TrimSpace(modelOverride)
		if model == "" {
			model = firstEnv(preset.ModelEnv)
		}
		if model == "" {
			model = preset.Model
		}
		saved, err := client.saveLLMProfile(ctx, saveLLMProfileRequest{
			Name:           preset.Name,
			Format:         preset.Format,
			BaseURL:        baseURL,
			Model:          model,
			MaxTokensField: preset.MaxTokensField,
			APIKey:         key,
		})
		if err != nil {
			return nil, fmt.Errorf("create %s LLM profile: %w", preset.DisplayName, err)
		}
		byName[preset.Name] = saved
		ids = append(ids, int64(saved.ID))
	}
	return ids, nil
}
