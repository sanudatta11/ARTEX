// Package artexcli implements the `artex run` client subcommand: it creates an
// ARTEX task against a running server for a domain, IP address, or URL, with
// an optional AIM (goal) and a broad default that covers all open areas,
// possibilities, and attack vectors.
package artexcli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	defaultServerURL = "http://127.0.0.1:8787"
	defaultUsername  = "ARTEX"
	defaultPoll      = 5 * time.Second
	maxWaitErrors    = 3
)

type runConfig struct {
	targetURL   string
	aim         string
	mode        string
	profile     string
	name        string
	description string
	timeout     int
	wait        bool
	waitTimeout time.Duration
	poll        time.Duration
	report      bool
	json        bool
	dryRun      bool
	failOn      string
	sarifOut    string
	providers   []string
	model       string
	rotate      bool
	interactive bool
	serverURL   string
	token       string
	username    string
	password    string
	request     createTaskRequest
}

// Main runs the `artex run` subcommand (args are the arguments after "run")
// and returns the process exit code. It never prints credentials.
func Main(args []string, stdout, stderr io.Writer) int {
	cfg, err := parseRunConfig(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "artex run: %v\n", err)
		return 2
	}
	if cfg.interactive || cfg.targetURL == "" {
		if !isInteractiveTerminal(os.Stdin) && cfg.targetURL == "" {
			fmt.Fprintln(stderr, "artex run: target is required (a domain, IP address, or http(s) URL); run 'artex run --help' for usage")
			return 2
		}
		prompted, err := runInteractivePrompt(os.Stdin, stderr, cfg)
		if err != nil {
			if errors.Is(err, errInteractiveCanceled) {
				fmt.Fprintln(stderr, "artex run: canceled")
				return 0
			}
			fmt.Fprintf(stderr, "artex run: %v\n", err)
			return 2
		}
		cfg = prompted
	}
	if cfg.dryRun {
		if err := writeJSON(stdout, cfg.request); err != nil {
			fmt.Fprintf(stderr, "artex run: %v\n", err)
			return 1
		}
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	client, err := newAPIClient(cfg.serverURL, cfg.token)
	if err != nil {
		fmt.Fprintf(stderr, "artex run: %v\n", err)
		return 1
	}
	if client.token == "" {
		if cfg.password == "" {
			fmt.Fprintln(stderr, "artex run: authentication required: set ARTEX_TOKEN, or set ARTEX_PASSWORD (and optionally ARTEX_USERNAME, default ARTEX) to log in")
			return 1
		}
		if _, err := client.login(ctx, cfg.username, cfg.password); err != nil {
			fmt.Fprintf(stderr, "artex run: login failed: %v\n", err)
			return 1
		}
	}

	if len(cfg.providers) > 0 {
		profileIDs, err := resolveProviderProfiles(ctx, client, cfg.providers, cfg.model)
		if err != nil {
			fmt.Fprintf(stderr, "artex run: %v\n", err)
			return 1
		}
		cfg.request.LLMProfileIDs = profileIDs
		if cfg.rotate || len(profileIDs) > 1 {
			cfg.request.LLMRotate = true
		}
	}

	raw, created, err := client.createTask(ctx, cfg.request)
	if err != nil {
		fmt.Fprintf(stderr, "artex run: create task failed: %v\n", err)
		return 1
	}
	if !cfg.wait {
		if cfg.json {
			if err := writeJSON(stdout, raw); err != nil {
				fmt.Fprintf(stderr, "artex run: %v\n", err)
				return 1
			}
			return 0
		}
		printCreated(stdout, client.baseURL, cfg, created)
		return 0
	}
	if !cfg.json {
		printCreated(stdout, client.baseURL, cfg, created)
	}

	waitCtx := ctx
	var cancel context.CancelFunc
	if cfg.waitTimeout > 0 {
		waitCtx, cancel = context.WithTimeout(ctx, cfg.waitTimeout)
		defer cancel()
	}
	final, err := waitForTask(waitCtx, client, created, cfg.poll, stderr, !cfg.json)
	if err != nil {
		switch {
		case errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
			fmt.Fprintf(stderr, "artex run: wait timed out after %s; task #%s is still running on the server\n", cfg.waitTimeout, created.ID)
			return 1
		case errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled):
			fmt.Fprintf(stderr, "artex run: interrupted; task #%s continues on the server\n", created.ID)
			return 130
		default:
			fmt.Fprintf(stderr, "artex run: %v\n", err)
			return 1
		}
	}

	summary, err := collectSummary(ctx, client, final, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "artex run: %v\n", err)
		return 1
	}
	for _, warning := range summary.Warnings {
		fmt.Fprintf(stderr, "warning: %s\n", warning)
	}
	if cfg.json {
		if err := writeJSON(stdout, summary); err != nil {
			fmt.Fprintf(stderr, "artex run: %v\n", err)
			return 1
		}
	} else {
		printSummary(stdout, summary)
	}
	if final.Status != "done" {
		return 1
	}
	if cfg.sarifOut != "" {
		raw, err := client.getFindingsSARIF(ctx, final.ID)
		if err != nil {
			fmt.Fprintf(stderr, "artex run: SARIF export failed: %v\n", err)
			return 1
		}
		if err := writeFileAtomic(cfg.sarifOut, raw, 0o600); err != nil {
			fmt.Fprintf(stderr, "artex run: write SARIF file failed: %v\n", err)
			return 1
		}
		if !cfg.json {
			fmt.Fprintf(stderr, "SARIF report written to %s\n", cfg.sarifOut)
		}
	}
	if cfg.failOn != "" && findingsMeetSeverity(summary.Findings, cfg.failOn) {
		fmt.Fprintf(stderr, "artex run: policy gate failed: finding meets or exceeds --fail-on %s\n", cfg.failOn)
		return 3
	}
	return 0
}

func parseRunConfig(args []string, stderr io.Writer) (*runConfig, error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		aim           = fs.String("aim", "", "AIM/goal for this run; omit to target all open areas, possibilities, and attack vectors")
		mode          = fs.String("mode", "auto", "task mode: auto|goal|coverage|ctf (auto = goal with --aim, coverage without)")
		profile       = fs.String("profile", "", "coverage profile: web_api, auth_access, recon_surface, android_apk, or broad (default broad)")
		name          = fs.String("name", "", "optional task name")
		description   = fs.String("description", "", "optional task description (default: ARTEX CLI run against <target>)")
		timeout       = fs.Int("timeout", 0, "task timeout in seconds; 0 uses the server default")
		wait          = fs.Bool("wait", false, "wait for the task to finish and summarize findings and frontier")
		waitTimeout   = fs.Duration("wait-timeout", 0, "maximum time to wait with --wait; 0 waits until the task finishes")
		poll          = fs.Duration("poll", defaultPoll, "how often to poll task status with --wait")
		report        = fs.Bool("report", false, "print the Markdown report after waiting (implies --wait)")
		jsonOut       = fs.Bool("json", false, "print JSON output")
		failOn        = fs.String("fail-on", "", "exit 3 if any non-dismissed finding meets or exceeds severity (critical|high|medium|low; implies --wait)")
		sarifOut      = fs.String("sarif-out", "", "write task-scoped SARIF v2.1.0 report to this file after waiting (implies --wait)")
		providerFlag  = fs.String("provider", "", "LLM provider preset(s) or saved profile name(s), comma-separated (openuncensored|ou, aimlapi|aiml, openai, openai-responses, gemini)")
		modelFlag     = fs.String("model", "", "optional model override when using a single --provider")
		rotateFlag    = fs.Bool("rotate", false, "enable multi-LLM worker rotation (auto-enabled when multiple --provider values are given)")
		interactive   = fs.Bool("interactive", false, "prompt interactively for target, goal, provider, and output options")
		interactiveS  = fs.Bool("i", false, "shorthand for --interactive")
		envFileFlag   = fs.String("env-file", "", "load allowlisted ARTEX/LLM keys from a .env file (default: ARTEX_ENV_FILE or ./.env if present)")
		dryRun        = fs.Bool("dry-run", false, "print the task creation payload without contacting the server")
		serverURLFlag = fs.String("url", "", "ARTEX server URL (default http://127.0.0.1:8787 or ARTEX_URL)")
		tokenFlag     = fs.String("token", "", "ARTEX bearer token (prefer ARTEX_TOKEN; a flag is visible in the process list)")
		usernameFlag  = fs.String("username", "", "ARTEX login username (default ARTEX or ARTEX_USERNAME)")
		passwordFlag  = fs.String("password", "", "ARTEX login password, used when no token is set (prefer ARTEX_PASSWORD; a flag is visible in the process list)")
	)
	fs.Usage = func() {
		out := fs.Output()
		fmt.Fprintln(out, "Usage: artex run <target> [flags]")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Create an ARTEX task for a domain, IP address, or URL. With --aim the task works")
		fmt.Fprintln(out, "toward that goal; without --aim it runs coverage mode across all open areas,")
		fmt.Fprintln(out, "possibilities, and attack vectors.")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Flags:")
		fs.PrintDefaults()
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Environment:")
		fmt.Fprintln(out, "  ARTEX_URL        ARTEX server URL (default http://127.0.0.1:8787)")
		fmt.Fprintln(out, "  ARTEX_TOKEN      bearer token; when unset, ARTEX_USERNAME/ARTEX_PASSWORD log in")
		fmt.Fprintln(out, "  ARTEX_USERNAME   login username (default ARTEX)")
		fmt.Fprintln(out, "  ARTEX_PASSWORD   login password")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Examples:")
		fmt.Fprintln(out, "  artex run -i")
		fmt.Fprintln(out, "  artex run example.com --wait")
		fmt.Fprintln(out, "  artex run example.com --provider openuncensored --wait")
		fmt.Fprintln(out, "  artex run example.com --provider aimlapi --wait")
		fmt.Fprintln(out, "  artex run example.com --provider openuncensored,aimlapi --wait")
		fmt.Fprintln(out, "  artex run https://app.example.com --aim \"Find IDOR in billing endpoints\" --wait --report")
	}

	positional, err := parseArgs(args, fs)
	if err != nil {
		return nil, err
	}
	var targetURL string
	if len(positional) == 0 {
		if !*interactive && !*interactiveS && !isInteractiveTerminal(os.Stdin) {
			return nil, errors.New("target is required (a domain, IP address, or http(s) URL); run 'artex run --help' for usage")
		}
	} else {
		if len(positional) > 1 {
			return nil, fmt.Errorf("expected one target, got %d arguments; quote targets that contain spaces (they are rejected)", len(positional))
		}
		targetURL, err = normalizeTarget(positional[0])
		if err != nil {
			return nil, err
		}
	}
	aimValue := strings.TrimSpace(*aim)

	modeValue := strings.ToLower(strings.TrimSpace(*mode))
	if modeValue == "" || modeValue == "auto" {
		if aimValue == "" {
			modeValue = db.TaskModeCoverage
		} else {
			modeValue = db.TaskModeGoal
		}
	}
	if modeValue != db.TaskModeGoal && modeValue != db.TaskModeCoverage && modeValue != db.TaskModeCTF {
		return nil, fmt.Errorf("invalid --mode %q (valid: auto, goal, coverage, ctf)", *mode)
	}
	profileValue := strings.ToLower(strings.TrimSpace(*profile))
	broad := false
	if profileValue != "" {
		if modeValue != db.TaskModeCoverage {
			return nil, errors.New("--profile is only valid in coverage mode (omit --aim to default to coverage, or pass --mode coverage)")
		}
		if profileValue == "broad" {
			profileValue = ""
			broad = true
		} else if _, ok := db.CoverageProfileClasses(profileValue); !ok {
			return nil, fmt.Errorf("invalid --profile %q (valid: broad, %s)", *profile, strings.Join(db.CoverageProfileNames(), ", "))
		}
	} else if modeValue == db.TaskModeCoverage {
		broad = true
	}
	if *timeout < 0 {
		return nil, errors.New("--timeout must be zero or positive")
	}
	if *poll <= 0 {
		return nil, errors.New("--poll must be a positive duration")
	}
	if *waitTimeout < 0 {
		return nil, errors.New("--wait-timeout must be zero or positive")
	}
	failOnValue := strings.ToLower(strings.TrimSpace(*failOn))
	if failOnValue != "" && severityThresholdRank(failOnValue) < 0 {
		return nil, fmt.Errorf("invalid --fail-on %q (valid: critical, high, medium, low)", *failOn)
	}
	sarifOutValue := strings.TrimSpace(*sarifOut)
	providers := parseProviderList(*providerFlag)
	modelValue := strings.TrimSpace(*modelFlag)
	if modelValue != "" && len(providers) == 0 {
		return nil, errors.New("--model requires --provider (e.g. --provider aimlapi --model aimlapi/deepseek-v4.1-flash-1214-uncensored)")
	}
	if modelValue != "" && len(providers) > 1 {
		return nil, errors.New("--model can only be used with a single --provider")
	}
	descriptionValue := strings.TrimSpace(*description)
	if descriptionValue == "" && targetURL != "" {
		descriptionValue = "ARTEX CLI run against " + targetURL
	}
	req := createTaskRequest{
		Name:           strings.TrimSpace(*name),
		Description:    descriptionValue,
		Goal:           buildGoal(targetURL, aimValue),
		TaskMode:       modeValue,
		TimeoutSeconds: *timeout,
	}
	if modeValue == db.TaskModeCoverage {
		if broad {
			req.CoverageRiskClasses = broadCoverageRiskClasses()
		} else {
			req.CoverageProfile = profileValue
		}
	}

	envFilePath := strings.TrimSpace(*envFileFlag)
	explicitEnvFile := envFilePath != ""
	if !explicitEnvFile {
		envFilePath = strings.TrimSpace(os.Getenv("ARTEX_ENV_FILE"))
		explicitEnvFile = envFilePath != ""
	}
	if !explicitEnvFile {
		envFilePath = ".env"
	}
	if err := loadDotenvKeys(envFilePath, explicitEnvFile); err != nil {
		return nil, err
	}

	envOr := func(flagValue, envName string) string {
		if v := strings.TrimSpace(flagValue); v != "" {
			return v
		}
		return strings.TrimSpace(os.Getenv(envName))
	}
	serverURL := envOr(*serverURLFlag, "ARTEX_URL")
	if serverURL == "" {
		serverURL = defaultServerURL
	}
	username := envOr(*usernameFlag, "ARTEX_USERNAME")
	if username == "" {
		username = defaultUsername
	}
	password := *passwordFlag
	if password == "" {
		password = os.Getenv("ARTEX_PASSWORD")
	}

	return &runConfig{
		targetURL:   targetURL,
		aim:         aimValue,
		mode:        modeValue,
		profile:     profileValue,
		name:        req.Name,
		description: descriptionValue,
		timeout:     *timeout,
		wait:        *wait || *report || failOnValue != "" || sarifOutValue != "",
		waitTimeout: *waitTimeout,
		poll:        *poll,
		report:      *report,
		json:        *jsonOut,
		dryRun:      *dryRun,
		failOn:      failOnValue,
		sarifOut:    sarifOutValue,
		providers:   providers,
		model:       modelValue,
		rotate:      *rotateFlag,
		interactive: *interactive || *interactiveS,
		serverURL:   serverURL,
		token:       envOr(*tokenFlag, "ARTEX_TOKEN"),
		username:    username,
		password:    password,
		request:     req,
	}, nil
}

// parseArgs accepts flags before and after the positional target while still
// using the standard flag package for parsing and error messages.
func parseArgs(args []string, fs *flag.FlagSet) ([]string, error) {
	var flagArgs, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if len(arg) > 1 && arg[0] == '-' {
			flagArgs = append(flagArgs, arg)
			name := strings.TrimLeft(arg, "-")
			hasValue := false
			if idx := strings.IndexByte(name, '='); idx >= 0 {
				name = name[:idx]
				hasValue = true
			}
			f := fs.Lookup(name)
			if f == nil || hasValue {
				continue
			}
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	return positional, nil
}

func waitForTask(ctx context.Context, client *apiClient, initial taskDTO, interval time.Duration, stderr io.Writer, progress bool) (taskDTO, error) {
	current := initial
	failures := 0
	for {
		if !sleepContext(ctx, interval) {
			return current, ctx.Err()
		}
		next, err := client.getTask(ctx, current.ID)
		if err != nil {
			if ctx.Err() != nil {
				return current, ctx.Err()
			}
			failures++
			if failures >= maxWaitErrors {
				return current, err
			}
			if progress {
				fmt.Fprintf(stderr, "warning: poll failed: %v (retrying)\n", err)
			}
			continue
		}
		failures = 0
		if progress && taskChanged(current, next) {
			printProgress(stderr, next)
		}
		current = next
		if isTerminalStatus(current.Status) {
			return current, nil
		}
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func isTerminalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "done", "failed", "timeout":
		return true
	default:
		return false
	}
}

func taskChanged(a, b taskDTO) bool {
	return a.Status != b.Status ||
		a.GoalsMet != b.GoalsMet ||
		a.GoalsTotal != b.GoalsTotal ||
		a.InFlight != b.InFlight ||
		findingCount(b.Findings) != findingCount(a.Findings)
}

func findingCount(c findingCounts) int {
	return c.Critical + c.High + c.Medium + c.Low
}

func printProgress(w io.Writer, t taskDTO) {
	fmt.Fprintf(w, "task #%s: status=%s goals=%d/%d findings=%d\n",
		t.ID, t.Status, t.GoalsMet, t.GoalsTotal, findingCount(t.Findings))
}

func collectSummary(ctx context.Context, client *apiClient, final taskDTO, cfg *runConfig) (*runSummary, error) {
	summary := &runSummary{Task: final, Findings: []findingDTO{}}
	findings, err := client.listTaskFindings(ctx, final.ID)
	if err != nil {
		return nil, fmt.Errorf("load findings: %w", err)
	}
	summary.Findings = findings
	if final.TaskMode == db.TaskModeCoverage {
		if frontier, err := client.getFrontier(ctx, final.ID); err != nil {
			summary.Warnings = append(summary.Warnings, "coverage frontier unavailable: "+err.Error())
		} else {
			summary.Frontier = frontier
		}
	}
	if outcome, err := client.getOutcome(ctx, final.ID); err != nil {
		summary.Warnings = append(summary.Warnings, "task outcome unavailable: "+err.Error())
	} else {
		summary.Outcome = outcome
	}
	if cfg.report {
		report, err := client.getReport(ctx, final.ID)
		if err != nil {
			return nil, fmt.Errorf("load report: %w", err)
		}
		summary.Report = report
	}
	return summary, nil
}

func printCreated(w io.Writer, baseURL string, cfg *runConfig, t taskDTO) {
	fmt.Fprintf(w, "Created task #%s (status: %s, mode: %s)\n", t.ID, t.Status, t.TaskMode)
	fmt.Fprintf(w, "Target:  %s\n", cfg.targetURL)
	if t.CoverageProfile != "" {
		fmt.Fprintf(w, "Profile: %s\n", t.CoverageProfile)
	}
	if len(t.CoverageRiskClasses) > 0 {
		fmt.Fprintf(w, "Classes: %s\n", strings.Join(t.CoverageRiskClasses, ", "))
	}
	if goal := singleLine(t.Goal); goal != "" {
		fmt.Fprintf(w, "Goal:    %s\n", goal)
	}
	fmt.Fprintf(w, "View:    %s\n", viewURL(baseURL, t.ID))
}

func viewURL(baseURL, taskID string) string {
	return strings.TrimRight(baseURL, "/") + "/function/tasks/detail?id=" + url.QueryEscape(taskID)
}

func printSummary(w io.Writer, s *runSummary) {
	t := s.Task
	fmt.Fprintf(w, "Task #%s status: %s\n", t.ID, t.Status)
	fmt.Fprintf(w, "Goals: %d/%d met\n", t.GoalsMet, t.GoalsTotal)
	if len(s.Findings) == 0 {
		fmt.Fprintln(w, "Findings: none")
	} else {
		fmt.Fprintf(w, "Findings (%d):\n", len(s.Findings))
		for _, f := range s.Findings {
			severity := strings.ToUpper(strings.TrimSpace(f.Severity))
			if severity == "" {
				severity = "UNKNOWN"
			}
			meta := make([]string, 0, 2)
			if f.VulnClass != "" {
				meta = append(meta, f.VulnClass)
			}
			if f.Status != "" {
				meta = append(meta, f.Status)
			}
			line := "  - [" + severity + "] " + f.Name
			if len(meta) > 0 {
				line += " (" + strings.Join(meta, ", ") + ")"
			}
			if text := singleLine(f.Summary); text != "" {
				line += ": " + truncateRunes(text, 300)
			}
			if len(f.Assets) > 0 {
				labels := make([]string, 0, len(f.Assets))
				for _, a := range f.Assets {
					if a.Label != "" {
						labels = append(labels, a.Label)
					}
				}
				if len(labels) > 0 {
					line += " [" + strings.Join(labels, ", ") + "]"
				}
			}
			fmt.Fprintln(w, singleLine(line))
		}
	}
	if f := s.Frontier; f != nil {
		if f.OpenCount == 0 {
			fmt.Fprintf(w, "Coverage frontier: all %d cells closed\n", f.TotalCount)
		} else {
			fmt.Fprintf(w, "Coverage frontier: %d open of %d cells (static open %d, device open %d)\n",
				f.OpenCount, f.TotalCount, f.StaticOpenCount, f.DeviceOpenCount)
			for _, cell := range f.TopUncovered {
				line := "  - " + cell.RiskArea + " @ " + cell.Surface
				if cell.Vector != "" {
					line += " [vector=" + cell.Vector + "]"
				}
				if cell.Actor != "" {
					line += " [actor=" + cell.Actor + "]"
				}
				fmt.Fprintln(w, singleLine(line))
			}
		}
	}
	if o := s.Outcome; o != nil {
		fmt.Fprintf(w, "Outcome: confirmed %d, open %d, wall %ds, tool calls %d, tokens %d/%d\n",
			o.Findings.Confirmed, o.Findings.Open, o.WallSeconds, o.ToolCalls, o.Tokens.InputTokens, o.Tokens.OutputTokens)
		fmt.Fprintf(w, "Outcome detail: total %d, false positive %d, duplicate %d, severity critical %d high %d medium %d low %d, "+
			"retests reproduced %d fixed %d inconclusive %d, skill misses %d, cache read/write %d/%d\n",
			o.Findings.Total, o.Findings.FalsePositive, o.Findings.Duplicate,
			o.Findings.Critical, o.Findings.High, o.Findings.Medium, o.Findings.Low,
			o.Retests.Reproduced, o.Retests.Fixed, o.Retests.Inconclusive,
			o.SkillMisses, o.Tokens.CacheReadTokens, o.Tokens.CacheWriteTokens)
	}
	if s.Report != "" {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "--- Report ---")
		fmt.Fprintln(w)
		io.WriteString(w, s.Report)
		if !strings.HasSuffix(s.Report, "\n") {
			fmt.Fprintln(w)
		}
	}
}

func severityThresholdRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return -1
	}
}

// findingsMeetSeverity reports whether any non-dismissed finding meets or
// exceeds threshold (where critical is highest and low is lowest).
func findingsMeetSeverity(findings []findingDTO, threshold string) bool {
	maxRank := severityThresholdRank(threshold)
	if maxRank < 0 {
		return false
	}
	for _, f := range findings {
		if db.FindingStatusInvalidatesGoal(f.Status) {
			continue
		}
		rank := severityThresholdRank(f.Severity)
		if rank >= 0 && rank <= maxRank {
			return true
		}
	}
	return false
}

func writeFileAtomic(dest string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".artex-sarif-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func singleLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "..."
}
