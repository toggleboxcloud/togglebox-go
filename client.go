// Package togglebox is a small client for the ToggleBox User API.
package togglebox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const DefaultBaseURL = "https://manage.togglebox.com"

// Client calls the User API with a personal access token (tbpat_...).
type Client struct {
	BaseURL string       // defaults to DefaultBaseURL
	Token   string       // personal access token
	HTTP    *http.Client // defaults to a client with a 30s timeout
}

var defaultHTTP = &http.Client{
	Timeout: 30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// Error is a refusal from the API. Most refusals arrive as HTTP 200 with
// status:false, so branch on Code, not HTTPStatus.
type Error struct {
	HTTPStatus int
	Code       string // error_code, e.g. quota_exceeded, owner_mismatch, rate_limited
	Messages   []string
}

func (e *Error) Error() string {
	msg := strings.Join(e.Messages, "; ")
	if msg == "" {
		msg = "request refused"
	}
	if e.Code != "" {
		return fmt.Sprintf("togglebox: %s: %s (HTTP %d)", e.Code, msg, e.HTTPStatus)
	}
	return fmt.Sprintf("togglebox: %s (HTTP %d)", msg, e.HTTPStatus)
}

type envelope struct {
	Status    *bool      `json:"status"`
	Error     stringList `json:"error"`
	ErrorCode string     `json:"error_code"`
	Message   string     `json:"message"` // some refusals explain themselves here, with error empty
}

// do sends one request. out is filled from the response body whenever it
// parses, even when an *Error is also returned. A non-*Error return means the
// outcome is unknown (transport failure), so an idempotent retry is safe.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	return c.doWithKey(ctx, method, path, query, body, out, "")
}

func (c *Client) doWithKey(ctx context.Context, method, path string, query url.Values, body, out any, key string) error {
	base := c.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	u := strings.TrimRight(base, "/") + "/api" + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	host := req.URL.Hostname()
	if req.URL.Scheme != "https" && host != "localhost" && !net.ParseIP(host).IsLoopback() {
		return fmt.Errorf("togglebox: API URL must use HTTPS outside loopback")
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTP
	if hc == nil {
		hc = defaultHTTP
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}

	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		if resp.StatusCode >= 500 {
			return fmt.Errorf("togglebox: HTTP %d", resp.StatusCode) // gateway error: outcome unknown
		}
		return &Error{HTTPStatus: resp.StatusCode, Messages: []string{"response is not JSON"}}
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("togglebox: decode %s %s: %w", method, path, err)
		}
	}
	if resp.StatusCode >= 300 || (env.Status != nil && !*env.Status) || len(env.Error) > 0 {
		if len(env.Error) == 0 && env.Message != "" {
			env.Error = stringList{env.Message}
		}
		return &Error{HTTPStatus: resp.StatusCode, Code: env.ErrorCode, Messages: env.Error}
	}
	return nil
}

// ErrNotFound means the object is gone: its read was refused and a successful
// list of its family does not contain it. The API has no not_found code, so a
// refused read alone never proves absence.
var ErrNotFound = errors.New("togglebox: not found")

// post sends a mutation and returns its operation handle.
func (c *Client) post(ctx context.Context, path string, body any) (Operation, error) {
	if body == nil {
		body = struct{}{}
	}
	var op Operation
	err := c.do(ctx, http.MethodPost, path, nil, body, &op)
	return op, err
}

// NewKey returns a random idempotency key.
func NewKey() string {
	b := make([]byte, 16)
	rand.Read(b)
	return "tbx-" + hex.EncodeToString(b)
}

// Int decodes a JSON number or numeric string; OpenNebula documents carry both.
type Int int

func (i *Int) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		return nil
	}
	f, err := strconv.ParseFloat(s, 64) // sizes can arrive as "10.0"
	if err != nil {
		return fmt.Errorf("not an integer: %s", b)
	}
	*i = Int(f)
	return nil
}

// listOf decodes a JSON array, or the values of a JSON object: PHP encodes a
// filtered array as an object.
func listOf[T any](b []byte) ([]T, error) {
	var list []T
	if len(b) > 0 && b[0] == '{' {
		var m map[string]T
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, err
		}
		for _, v := range m {
			list = append(list, v)
		}
		return list, nil
	}
	if len(b) > 0 && b[0] == '"' { // a bare string error
		var one T
		if err := json.Unmarshal(b, &one); err != nil {
			return nil, err
		}
		return []T{one}, nil
	}
	err := json.Unmarshal(b, &list)
	return list, err
}

type stringList []string

func (l *stringList) UnmarshalJSON(b []byte) (err error) {
	*l, err = listOf[string](b)
	return err
}
