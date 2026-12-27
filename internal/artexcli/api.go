package artexcli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

type createTaskRequest struct {
	Name                string   `json:"name,omitempty"`
	Description         string   `json:"description"`
	Goal                string   `json:"goal"`
	TaskMode            string   `json:"task_mode,omitempty"`
	CoverageProfile     string   `json:"coverage_profile,omitempty"`
	CoverageRiskClasses []string `json:"coverage_risk_classes,omitempty"`
	TimeoutSeconds      int      `json:"timeout_seconds,omitempty"`
	LLMProfileIDs       []int64  `json:"llm_profile_ids,omitempty"`
	LLMRotate           bool     `json:"llm_rotate,omitempty"`
}

type flexID int64

func (id *flexID) UnmarshalJSON(data []byte) error {
	s := string(data)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return err
		}
		if str == "" {
			*id = 0
			return nil
		}
		n, err := strconv.ParseInt(str, 10, 64)
		if err != nil {
			return err
		}
		*id = flexID(n)
		return nil
	}
	var n int64
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	*id = flexID(n)
	return nil
}

type llmProfileDTO struct {
	ID             flexID `json:"id"`
	Name           string `json:"name"`
	Format         string `json:"format"`
	BaseURL        string `json:"base_url,omitempty"`
	Model          string `json:"model"`
	MaxTokensField string `json:"max_tokens_field,omitempty"`
}

type saveLLMProfileRequest struct {
	ID             int64  `json:"id,omitempty"`
	Name           string `json:"name"`
	Format         string `json:"format"`
	BaseURL        string `json:"base_url,omitempty"`
	Model          string `json:"model"`
	MaxTokensField string `json:"max_tokens_field,omitempty"`
	APIKey         string `json:"api_key"`
}

type findingCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

type taskDTO struct {
	ID                  string        `json:"id"`
	Name                string        `json:"name"`
	Description         string        `json:"description"`
	Goal                string        `json:"goal"`
	Status              string        `json:"status"`
	CreatedAt           string        `json:"created_at"`
	CompletedAt         string        `json:"completed_at"`
	LastActivity        int64         `json:"last_activity_unix"`
	GoalsTotal          int           `json:"goals_total"`
	GoalsMet            int           `json:"goals_met"`
	InFlight            int           `json:"in_flight"`
	Findings            findingCounts `json:"findings"`
	Paused              bool          `json:"paused"`
	Queued              bool          `json:"queued"`
	CoverageEnabled     bool          `json:"coverage_enabled"`
	TaskMode            string        `json:"task_mode"`
	CoverageProfile     string        `json:"coverage_profile,omitempty"`
	CoverageRiskClasses []string      `json:"coverage_risk_classes,omitempty"`
}

type findingAssetDTO struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

type findingDTO struct {
	ID          string            `json:"id"`
	FindingID   string            `json:"finding_id,omitempty"`
	VulnClass   string            `json:"vulnclass"`
	Name        string            `json:"name"`
	Severity    string            `json:"severity"`
	Status      string            `json:"status"`
	Summary     string            `json:"summary"`
	Evidence    string            `json:"evidence,omitempty"`
	ReportState string            `json:"report_state,omitempty"`
	TaskID      string            `json:"task_id,omitempty"`
	TS          string            `json:"ts,omitempty"`
	Assets      []findingAssetDTO `json:"assets,omitempty"`
}

type frontierCell struct {
	Surface  string `json:"surface"`
	RiskArea string `json:"risk_area"`
	Vector   string `json:"vector,omitempty"`
	Actor    string `json:"actor,omitempty"`
	State    string `json:"state"`
}

type frontierReport struct {
	TaskMode        string         `json:"task_mode"`
	Profile         string         `json:"coverage_profile,omitempty"`
	RiskClasses     []string       `json:"coverage_risk_classes"`
	CountsByState   map[string]int `json:"counts_by_state"`
	OpenCount       int            `json:"open_count"`
	StaticOpenCount int            `json:"static_open_count"`
	DeviceOpenCount int            `json:"device_open_count"`
	TotalCount      int            `json:"total_count"`
	Capped          bool           `json:"capped,omitempty"`
	TopUncovered    []frontierCell `json:"top_uncovered"`
}

type outcomeFindings struct {
	Total         int `json:"total"`
	Confirmed     int `json:"confirmed"`
	Open          int `json:"open"`
	FalsePositive int `json:"false_positive"`
	Duplicate     int `json:"duplicate"`
	Critical      int `json:"critical"`
	High          int `json:"high"`
	Medium        int `json:"medium"`
	Low           int `json:"low"`
}

type outcomeRetests struct {
	Reproduced   int `json:"reproduced"`
	Fixed        int `json:"fixed"`
	Inconclusive int `json:"inconclusive"`
}

type outcomeTokens struct {
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
	CacheReadTokens  int `json:"cache_read_tokens"`
	CacheWriteTokens int `json:"cache_write_tokens"`
}

type outcomeReport struct {
	TaskID      int64           `json:"task_id"`
	Status      string          `json:"status"`
	CategoryID  int64           `json:"category_id"`
	CompanyID   int64           `json:"company_id"`
	Findings    outcomeFindings `json:"findings"`
	Retests     outcomeRetests  `json:"retests"`
	Tokens      outcomeTokens   `json:"tokens"`
	ToolCalls   int             `json:"tool_calls"`
	SkillMisses int             `json:"skill_misses"`
	WallSeconds int64           `json:"wall_seconds"`
}

type runSummary struct {
	Task     taskDTO         `json:"task"`
	Findings []findingDTO    `json:"findings"`
	Frontier *frontierReport `json:"frontier,omitempty"`
	Outcome  *outcomeReport  `json:"outcome,omitempty"`
	Report   string          `json:"report,omitempty"`
	Warnings []string        `json:"warnings,omitempty"`
}

func validTaskID(id string) bool {
	n, err := strconv.ParseInt(id, 10, 64)
	return err == nil && n > 0
}

func (c *apiClient) createTask(ctx context.Context, req createTaskRequest) (json.RawMessage, taskDTO, error) {
	var out taskDTO
	raw, err := c.doJSON(ctx, http.MethodPost, "/api/tasks", req, &out)
	if err != nil {
		return nil, taskDTO{}, err
	}
	if !validTaskID(out.ID) {
		return nil, taskDTO{}, fmt.Errorf("ARTEX create-task response has no valid task id")
	}
	return json.RawMessage(raw), out, nil
}

func (c *apiClient) getTask(ctx context.Context, id string) (taskDTO, error) {
	if !validTaskID(id) {
		return taskDTO{}, fmt.Errorf("invalid task id %q", id)
	}
	var out taskDTO
	if _, err := c.doJSON(ctx, http.MethodGet, "/api/tasks/"+url.PathEscape(id), nil, &out); err != nil {
		return taskDTO{}, err
	}
	return out, nil
}

func (c *apiClient) listTaskFindings(ctx context.Context, id string) ([]findingDTO, error) {
	if !validTaskID(id) {
		return nil, fmt.Errorf("invalid task id %q", id)
	}
	var out []findingDTO
	if _, err := c.doJSON(ctx, http.MethodGet, "/api/exploration/findings?task="+url.QueryEscape(id), nil, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []findingDTO{}
	}
	return out, nil
}

func (c *apiClient) getFrontier(ctx context.Context, id string) (*frontierReport, error) {
	if !validTaskID(id) {
		return nil, fmt.Errorf("invalid task id %q", id)
	}
	var out frontierReport
	if _, err := c.doJSON(ctx, http.MethodGet, "/api/tasks/"+url.PathEscape(id)+"/coverage/frontier?limit=20", nil, &out); err != nil {
		return nil, err
	}
	if out.TopUncovered == nil {
		out.TopUncovered = []frontierCell{}
	}
	return &out, nil
}

func (c *apiClient) getOutcome(ctx context.Context, id string) (*outcomeReport, error) {
	if !validTaskID(id) {
		return nil, fmt.Errorf("invalid task id %q", id)
	}
	var out outcomeReport
	if _, err := c.doJSON(ctx, http.MethodGet, "/api/tasks/"+url.PathEscape(id)+"/outcome", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *apiClient) getReport(ctx context.Context, id string) (string, error) {
	if !validTaskID(id) {
		return "", fmt.Errorf("invalid task id %q", id)
	}
	raw, err := c.doRaw(ctx, http.MethodGet, "/api/report?task="+url.QueryEscape(id), nil)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (c *apiClient) getFindingsSARIF(ctx context.Context, id string) ([]byte, error) {
	if !validTaskID(id) {
		return nil, fmt.Errorf("invalid task id %q", id)
	}
	return c.doRaw(ctx, http.MethodGet, "/api/exploration/findings/export?format=sarif&scope=filtered&task_id="+url.QueryEscape(id), nil)
}

func (c *apiClient) listLLMProfiles(ctx context.Context) ([]llmProfileDTO, error) {
	var resp struct {
		Profiles []llmProfileDTO `json:"profiles"`
	}
	if _, err := c.doJSON(ctx, http.MethodGet, "/api/llm/profiles", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Profiles, nil
}

func (c *apiClient) saveLLMProfile(ctx context.Context, req saveLLMProfileRequest) (llmProfileDTO, error) {
	var out llmProfileDTO
	if _, err := c.doJSON(ctx, http.MethodPost, "/api/llm/profiles", req, &out); err != nil {
		return llmProfileDTO{}, err
	}
	if out.ID <= 0 {
		return llmProfileDTO{}, fmt.Errorf("ARTEX save-profile response has no valid profile id")
	}
	return out, nil
}
