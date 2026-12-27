package artexcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	maxAPIResponseBytes = 4 << 20
	apiRequestTimeout   = 30 * time.Second
)

type apiClient struct {
	baseURL string
	token   string
	http    *http.Client
	secrets []string
}

func newAPIClient(rawURL, token string) (*apiClient, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, errors.New("ARTEX server URL is required (for example http://127.0.0.1:8787)")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid ARTEX server URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("ARTEX server URL must be an http:// or https:// URL with a host")
	}
	if u.User != nil {
		return nil, errors.New("ARTEX server URL must not embed credentials; use --token, --password, or ARTEX_TOKEN/ARTEX_PASSWORD")
	}
	c := &apiClient{
		baseURL: strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/"),
		token:   strings.TrimSpace(token),
		http: &http.Client{
			Timeout: apiRequestTimeout,
			// Never follow redirects so the Bearer token cannot leak to another origin.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	c.addSecret(c.token)
	return c, nil
}

func (c *apiClient) addSecret(secret string) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return
	}
	for _, existing := range c.secrets {
		if existing == secret {
			return
		}
	}
	c.secrets = append(c.secrets, secret)
}

func (c *apiClient) redact(s string) string {
	for _, secret := range c.secrets {
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
	}
	return s
}

func (c *apiClient) doRaw(ctx context.Context, method, path string, body any) ([]byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, r)
	if err != nil {
		return nil, errors.New(c.redact(err.Error()))
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request to ARTEX failed: %s", c.redact(err.Error()))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read ARTEX response: %s", c.redact(err.Error()))
	}
	if len(raw) > maxAPIResponseBytes {
		return nil, fmt.Errorf("ARTEX API response exceeded %d MiB", maxAPIResponseBytes>>20)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("ARTEX server returned redirect HTTP %d (redirects are refused to protect credentials)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ARTEX API HTTP %d: %s", resp.StatusCode, c.redact(apiErrorMessage(raw)))
	}
	return raw, nil
}

func (c *apiClient) doJSON(ctx context.Context, method, path string, body, out any) ([]byte, error) {
	raw, err := c.doRaw(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return nil, fmt.Errorf("decode ARTEX response: %w", err)
		}
	}
	return raw, nil
}

func (c *apiClient) login(ctx context.Context, username, password string) (string, error) {
	c.addSecret(password)
	var resp struct {
		Token string `json:"token"`
	}
	_, err := c.doJSON(ctx, http.MethodPost, "/api/auth/login", map[string]string{
		"username": username,
		"password": password,
	}, &resp)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(resp.Token) == "" {
		return "", errors.New("ARTEX login returned no token")
	}
	c.addSecret(resp.Token)
	c.token = resp.Token
	return resp.Token, nil
}

func apiErrorMessage(raw []byte) string {
	var payload struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &payload)
	msg := strings.TrimSpace(payload.Error)
	if msg == "" {
		msg = strings.TrimSpace(payload.Message)
	}
	if msg == "" {
		msg = strings.TrimSpace(string(raw))
	}
	if msg == "" {
		return "request failed"
	}
	msg = strings.Join(strings.Fields(msg), " ")
	if len(msg) > 1024 {
		msg = msg[:1024] + "..."
	}
	return msg
}
