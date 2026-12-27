package artexcli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
)

// allowedDotenvKeys restricts which keys `artex run` may load from a .env file
// so an unexpected file cannot alter unrelated process variables (PATH, etc.).
var allowedDotenvKeys = map[string]bool{
	"ARTEX_URL":               true,
	"ARTEX_TOKEN":             true,
	"ARTEX_USERNAME":          true,
	"ARTEX_PASSWORD":          true,
	"OPENUNCENSORED_API_KEY":  true,
	"OU_API_KEY":              true,
	"OPENUNCENSORED_BASE_URL": true,
	"OPENUNCENSORED_MODEL":    true,
	"AIMLAPI_API_KEY":         true,
	"AIMLAPI_KEY":             true,
	"AIMLAPI_BASE_URL":        true,
	"AIMLAPI_MODEL":           true,
	"OPENAI_API_KEY":          true,
	"OPENAI_BASE_URL":         true,
	"OPENAI_MODEL":            true,
	"GEMINI_API_KEY":          true,
	"GOOGLE_API_KEY":          true,
	"GEMINI_BASE_URL":         true,
	"GEMINI_MODEL":            true,
}

// loadDotenvKeys parses simple KEY=VALUE entries from path without executing
// shell syntax. Only allowlisted keys are loaded, and already-set environment
// variables always take precedence.
//
// When explicit is false and path does not exist, it returns nil.
func loadDotenvKeys(path string, explicit bool) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read env file %q: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if !allowedDotenvKeys[key] {
			continue
		}
		// Exported env vars always win over file entries.
		if _, alreadySet := os.LookupEnv(key); alreadySet {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) >= 2 {
			if (val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'') {
				val = val[1 : len(val)-1]
			}
		}
		if err := os.Setenv(key, val); err != nil {
			return fmt.Errorf("set %s from env file: %w", key, err)
		}
	}
	return scanner.Err()
}
