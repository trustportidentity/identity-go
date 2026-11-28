package directory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const MaxBatchSize = 20000

// Record is one person normalized for TrustPort Directory (/api/v1/directory/imports).
type Record struct {
	ExternalID   string         `json:"external_id"`
	Username     string         `json:"username"`
	Email        string         `json:"email"`
	FirstName    string         `json:"first_name"`
	LastName     string         `json:"last_name"`
	Phone        string         `json:"phone,omitempty"`
	Status       string         `json:"status,omitempty"`
	PasswordHash string         `json:"password_hash,omitempty"`
	Attributes   map[string]any `json:"attributes,omitempty"`
}

// Rules control how TrustPort matches, normalizes, and applies a directory feed.
type Rules struct {
	Source            string   `json:"source"`
	Precedence        []string `json:"precedence,omitempty"`
	EmailDomain       string   `json:"email_domain,omitempty"`
	LegacyDomains     []string `json:"legacy_domains,omitempty"`
	RewriteAllDomains bool     `json:"rewrite_all_domains,omitempty"`
	MarkEmailVerified bool     `json:"mark_email_verified,omitempty"`
	ImportPasswords   bool     `json:"import_passwords,omitempty"`
	FullFeed          bool     `json:"full_feed,omitempty"`
	DisableLeavers    bool     `json:"disable_leavers,omitempty"`
}

// Summary counts intended directory import actions.
type Summary struct {
	Total     int `json:"total"`
	Create    int `json:"create"`
	Update    int `json:"update"`
	Link      int `json:"link"`
	Unchanged int `json:"unchanged"`
	Disable   int `json:"disable"`
	Review    int `json:"review"`
	Skip      int `json:"skip"`
}

// Item describes one planned record action.
type Item struct {
	Index      int    `json:"index"`
	ExternalID string `json:"external_id"`
	Email      string `json:"email,omitempty"`
	Username   string `json:"username,omitempty"`
	Action     string `json:"action"`
	UserID     string `json:"user_id,omitempty"`
	MatchedBy  string `json:"matched_by,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// ImportResult is returned by preview and apply calls.
type ImportResult struct {
	RunID     string  `json:"run_id"`
	Applied   bool    `json:"applied"`
	Summary   Summary `json:"summary"`
	PlanHash  string  `json:"plan_hash"`
	Items     []Item  `json:"items"`
	Truncated bool    `json:"items_truncated,omitempty"`
}

// Client calls TrustPort Directory and SCIM endpoints using a scoped machine bearer token.
type Client struct {
	baseURL     string
	bearerToken string
	tenantID    string
	httpClient  *http.Client
}

// ClientConfig configures a Directory/SCIM client.
type ClientConfig struct {
	BaseURL     string
	BearerToken string
	TenantID    string
	HTTPClient  *http.Client
}

// NewClient creates a TrustPort Directory/SCIM client.
func NewClient(cfg ClientConfig) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		return nil, fmt.Errorf("trustport directory: BaseURL is required")
	}
	if strings.TrimSpace(cfg.BearerToken) == "" {
		return nil, fmt.Errorf("trustport directory: BearerToken is required")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{
		baseURL:     base,
		bearerToken: strings.TrimSpace(cfg.BearerToken),
		tenantID:    strings.TrimSpace(cfg.TenantID),
		httpClient:  hc,
	}, nil
}

// PreviewImport computes a dry-run directory plan and returns its plan_hash.
func (c *Client) PreviewImport(ctx context.Context, records []Record, rules Rules) (*ImportResult, error) {
	return c.postImport(ctx, "preview", records, rules, "")
}

// ApplyImport executes an exact previously previewed plan identified by planHash.
func (c *Client) ApplyImport(ctx context.Context, records []Record, rules Rules, planHash string) (*ImportResult, error) {
	if strings.TrimSpace(planHash) == "" {
		return nil, fmt.Errorf("planHash is required for ApplyImport")
	}
	return c.postImport(ctx, "apply", records, rules, planHash)
}

// ApplyGuardrails bounds automatic application of a directory sync plan.
type ApplyGuardrails struct {
	// MaxDisableRatio aborts apply if Disable/Total exceeds this fraction (default 0.20).
	MaxDisableRatio float64
}

// PreviewAndApplySafe previews the batch, enforces leaver-disable guardrails, and applies using the exact plan_hash.
func (c *Client) PreviewAndApplySafe(ctx context.Context, records []Record, rules Rules, guard ApplyGuardrails) (*ImportResult, error) {
	preview, err := c.PreviewImport(ctx, records, rules)
	if err != nil {
		return nil, err
	}
	maxRatio := guard.MaxDisableRatio
	if maxRatio <= 0 {
		maxRatio = 0.20
	}
	if preview.Summary.Total > 0 && float64(preview.Summary.Disable)/float64(preview.Summary.Total) > maxRatio {
		return nil, fmt.Errorf("guardrail blocked apply: %d/%d disables exceeds maxDisableRatio %.2f",
			preview.Summary.Disable, preview.Summary.Total, maxRatio)
	}
	return c.ApplyImport(ctx, records, rules, preview.PlanHash)
}

// UndoImport rolls back a previously applied directory import run.
func (c *Client) UndoImport(ctx context.Context, runID string) error {
	return c.doJSON(ctx, http.MethodPost, "/api/v1/directory/imports/"+runID+"/undo", nil, nil)
}

func (c *Client) postImport(ctx context.Context, mode string, records []Record, rules Rules, planHash string) (*ImportResult, error) {
	if len(records) == 0 || len(records) > MaxBatchSize {
		return nil, fmt.Errorf("records length %d must be between 1 and %d", len(records), MaxBatchSize)
	}
	body := map[string]any{
		"mode":    mode,
		"rules":   rules,
		"records": records,
	}
	if planHash != "" {
		body["plan_hash"] = planHash
	}
	var out ImportResult
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/directory/imports", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, in any, out any) error {
	var bodyReader io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.tenantID != "" {
		req.Header.Set("X-Tenant-ID", c.tenantID)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request %s %s failed: %w", method, path, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("trustport %s %s returned %d: %s", method, path, resp.StatusCode, string(respBytes))
	}
	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}
