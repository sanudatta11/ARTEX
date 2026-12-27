package artexcli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Autumn-27/artex/db"
)

var errInteractiveCanceled = errors.New("canceled by user")

func isInteractiveTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	if fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	if nullInfo, err := os.Stat(os.DevNull); err == nil && os.SameFile(fi, nullInfo) {
		return false
	}
	return true
}

func promptLine(r *bufio.Reader, out io.Writer, label, defaultVal string) (string, error) {
	if defaultVal != "" {
		fmt.Fprintf(out, "%s [%s]: ", label, defaultVal)
	} else {
		fmt.Fprintf(out, "%s: ", label)
	}
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if errors.Is(err, io.EOF) && line == "" {
		return "", io.EOF
	}
	val := strings.TrimSpace(line)
	if val == "" {
		return defaultVal, nil
	}
	return val, nil
}

func promptYesNo(r *bufio.Reader, out io.Writer, label string, defaultYes bool) (bool, error) {
	hint := "Y/n"
	if !defaultYes {
		hint = "y/N"
	}
	for {
		fmt.Fprintf(out, "%s [%s]: ", label, hint)
		line, err := r.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return false, err
		}
		if errors.Is(err, io.EOF) && line == "" {
			return false, io.EOF
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans == "" {
			return defaultYes, nil
		}
		switch ans {
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		default:
			fmt.Fprintln(out, "  Please enter y or n.")
		}
	}
}

var interactiveProviderChoices = []struct {
	key   string
	value string
	label string
}{
	{"0", "", "Server default"},
	{"1", "openuncensored", "OpenUncensored (deepseek-v4.1-flash-1214-uncensored)"},
	{"2", "aimlapi", "AI/ML API (aimlapi/deepseek-v4.1-flash-1214-uncensored)"},
	{"3", "openai", "OpenAI API (or Pro/Business API credits)"},
	{"4", "openai-responses", "OpenAI Responses API"},
	{"5", "gemini", "Google Gemini (OpenAI-compatible)"},
	{"6", "openuncensored,aimlapi", "Rotate: openuncensored + aimlapi"},
}

func promptProvider(r *bufio.Reader, out io.Writer) ([]string, error) {
	fmt.Fprintln(out, "LLM provider:")
	for _, c := range interactiveProviderChoices {
		fmt.Fprintf(out, "  %s) %s\n", c.key, c.label)
	}
	ans, err := promptLine(r, out, "Choose provider number or name (comma-separated for rotation)", "0")
	if err != nil {
		return nil, err
	}
	for _, c := range interactiveProviderChoices {
		if ans == c.key {
			if c.value == "" {
				return nil, nil
			}
			return parseProviderList(c.value), nil
		}
	}
	return parseProviderList(ans), nil
}

// runInteractivePrompt walks an operator through creating an ARTEX run task
// using standard stdin/stderr prompts. Non-interactive flag invocations bypass this.
func runInteractivePrompt(in io.Reader, out io.Writer, base *runConfig) (*runConfig, error) {
	r := bufio.NewReader(in)
	fmt.Fprintln(out, "ARTEX Interactive Run")
	fmt.Fprintln(out, "---------------------")

	targetURL := base.targetURL
	for targetURL == "" {
		raw, err := promptLine(r, out, "Target (domain, IP[:port], or URL)", "")
		if err != nil {
			return nil, err
		}
		norm, err := normalizeTarget(raw)
		if err != nil {
			fmt.Fprintf(out, "  Invalid target: %v\n", err)
			continue
		}
		targetURL = norm
	}

	aim, err := promptLine(r, out, "AIM / goal (leave blank for broad coverage)", base.aim)
	if err != nil {
		return nil, err
	}
	mode := base.mode
	if aim == "" {
		mode = db.TaskModeCoverage
	} else if mode == "" || mode == db.TaskModeCoverage {
		mode = db.TaskModeGoal
	}

	providers := base.providers
	if len(providers) == 0 {
		providers, err = promptProvider(r, out)
		if err != nil {
			return nil, err
		}
	}

	wait := base.wait
	report := base.report
	failOn := base.failOn
	sarifOut := base.sarifOut
	if !wait {
		wait, err = promptYesNo(r, out, "Wait for task completion?", true)
		if err != nil {
			return nil, err
		}
	}
	if wait {
		if !report {
			report, err = promptYesNo(r, out, "Print Markdown report when finished?", true)
			if err != nil {
				return nil, err
			}
		}
		if failOn == "" {
			for {
				ans, err := promptLine(r, out, "Fail-on severity gate (none, critical, high, medium, low)", "none")
				if err != nil {
					return nil, err
				}
				ans = strings.ToLower(strings.TrimSpace(ans))
				if ans == "" || ans == "none" {
					failOn = ""
					break
				}
				if severityThresholdRank(ans) >= 0 {
					failOn = ans
					break
				}
				fmt.Fprintln(out, "  Enter none, critical, high, medium, or low.")
			}
		}
		if sarifOut == "" {
			sarifOut, err = promptLine(r, out, "Optional SARIF output file path", "")
			if err != nil {
				return nil, err
			}
		}
	}

	req := createTaskRequest{
		Name:           base.name,
		Description:    base.description,
		Goal:           buildGoal(targetURL, aim),
		TaskMode:       mode,
		TimeoutSeconds: base.timeout,
	}
	if req.Description == "" {
		req.Description = "ARTEX CLI run against " + targetURL
	}
	if mode == db.TaskModeCoverage {
		if base.profile != "" {
			req.CoverageProfile = base.profile
		} else {
			req.CoverageRiskClasses = broadCoverageRiskClasses()
		}
	}

	providerLabel := "server default"
	if len(providers) > 0 {
		providerLabel = strings.Join(providers, ", ")
		if len(providers) > 1 {
			providerLabel += " (rotate)"
		}
	}
	fmt.Fprintln(out)
	fmt.Fprintf(out, "Summary:\n  target:   %s\n  mode:     %s\n  provider: %s\n  wait:     %v (report=%v)\n", targetURL, mode, providerLabel, wait, report)
	if failOn != "" {
		fmt.Fprintf(out, "  fail-on:  %s\n", failOn)
	}
	if sarifOut != "" {
		fmt.Fprintf(out, "  sarif:    %s\n", sarifOut)
	}
	ok, err := promptYesNo(r, out, "Start task?", true)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errInteractiveCanceled
	}

	cfg := *base
	cfg.targetURL = targetURL
	cfg.aim = aim
	cfg.mode = mode
	cfg.providers = providers
	cfg.wait = wait
	cfg.report = report
	cfg.failOn = failOn
	cfg.sarifOut = sarifOut
	cfg.request = req
	return &cfg, nil
}
