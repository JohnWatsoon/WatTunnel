package daemonctl

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	healthTimeout = 500 * time.Millisecond
	actionTimeout = 15 * time.Second
)

// Client speaks to a wattund control HTTP server (normally over a Unix domain socket).
type Client struct {
	baseURL string
	hc      *http.Client
}

// NewClient returns a Client talking to the Unix domain socket at sockPath.
func NewClient(sockPath string) *Client {
	dialer := &net.Dialer{Timeout: healthTimeout}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sockPath)
		},
		DisableKeepAlives: true,
	}
	return &Client{
		baseURL: "http://wattund",
		hc:      &http.Client{Transport: tr, Timeout: actionTimeout},
	}
}

// NewClientWithHTTP builds a Client backed by an arbitrary base URL and HTTP client (used in cross-platform tests).
func NewClientWithHTTP(baseURL string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{Timeout: actionTimeout}
	}
	return &Client{baseURL: strings.TrimRight(baseURL, "/"), hc: hc}
}

func (c *Client) doJSON(ctx context.Context, method, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var ar ActionResponse
		if json.Unmarshal(body, &ar) == nil && ar.Message != "" {
			return fmt.Errorf("daemon %s %s: %s", method, path, ar.Message)
		}
		return fmt.Errorf("daemon %s %s: status %d", method, path, resp.StatusCode)
	}
	if out != nil && len(body) > 0 {
		return json.Unmarshal(body, out)
	}
	return nil
}

// Health queries /v1/health with a fast timeout.
func (c *Client) Health() (HealthInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), healthTimeout)
	defer cancel()
	var h HealthInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/health", &h)
	return h, err
}

// Tunnels queries /v1/tunnels.
func (c *Client) Tunnels() (map[string]TunnelStatus, error) {
	ctx, cancel := context.WithTimeout(context.Background(), actionTimeout)
	defer cancel()
	var m map[string]TunnelStatus
	err := c.doJSON(ctx, http.MethodGet, "/v1/tunnels", &m)
	return m, err
}

func (c *Client) action(name, action string, now bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), actionTimeout)
	defer cancel()
	q := ""
	if now {
		q = "?now=1"
	}
	var ar ActionResponse
	return c.doJSON(ctx, http.MethodPost, "/v1/tunnels/"+url.PathEscape(name)+"/"+action+q, &ar)
}

func (c *Client) Start(name string) error             { return c.action(name, "start", false) }
func (c *Client) Stop(name string) error              { return c.action(name, "stop", false) }
func (c *Client) Restart(name string) error           { return c.action(name, "restart", false) }
func (c *Client) Enable(name string, now bool) error  { return c.action(name, "enable", now) }
func (c *Client) Disable(name string, now bool) error { return c.action(name, "disable", now) }

// Reload calls POST /v1/reload.
func (c *Client) Reload() error {
	ctx, cancel := context.WithTimeout(context.Background(), actionTimeout)
	defer cancel()
	var ar ActionResponse
	return c.doJSON(ctx, http.MethodPost, "/v1/reload", &ar)
}

// Logs calls GET /v1/logs/{name}?n=N.
func (c *Client) Logs(name string, n int) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), actionTimeout)
	defer cancel()
	var lr LogsResponse
	path := "/v1/logs/" + url.PathEscape(name)
	if n > 0 {
		path += "?n=" + strconv.Itoa(n)
	}
	err := c.doJSON(ctx, http.MethodGet, path, &lr)
	return lr.Lines, err
}
