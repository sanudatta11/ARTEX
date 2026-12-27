package artexcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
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
}

func newAPIClient(rawURL, token string) (*apiClient, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, errors.New("ARTEX server URL is required (for example http://127.0.0.1:8787)")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("invalid ARTEX server URL")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("ARTEX server URL must be an http:// or https:// URL with a host")
	}
	if u.User != nil {
		return nil, errors.New("ARTEX server URL must not embed credentials; use --token, --password, or ARTEX_TOKEN/ARTEX_PASSWORD")
	}
	return &apiClient{
		baseURL: strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/"),
		token:   strings.TrimSpace(token),
		http: &http.Client{
			Timeout: apiRequestTimeout,
			// Never follow redirects so the Bearer token cannot leak to another origin.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// Transport errors can include URLs or malformed redirect headers. Only
// expose local categories, even when the server controls the error text.
func transportError(err error) error {
	var dns *net.DNSError
	var network net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.As(err, &network) && network.Timeout():
		return errors.New("network timeout")
	case errors.As(err, &dns):
		return errors.New("DNS lookup failed")
	default:
		return errors.New("check the server address, connection and TLS settings")
	}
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
		return nil, errors.New("cannot construct ARTEX request")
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
		return nil, fmt.Errorf("request to ARTEX failed: %w", transportError(err))
	}
	defer resp.Body.Close()
	// Error bodies can contain credentials unknown to the client. Never
	// copy them into diagnostics, including warnings in JSON output.
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("ARTEX server returned redirect HTTP %d (redirects are refused to protect credentials)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ARTEX API HTTP %d: [REDACTED]", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read ARTEX response: %w", transportError(err))
	}
	if len(raw) > maxAPIResponseBytes {
		return nil, fmt.Errorf("ARTEX API response exceeded %d MiB", maxAPIResponseBytes>>20)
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
			return nil, errors.New("decode ARTEX response: invalid response format")
		}
	}
	return raw, nil
}

func (c *apiClient) login(ctx context.Context, username, password string) (string, error) {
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
	c.token = resp.Token
	return resp.Token, nil
}
