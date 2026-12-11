package togglebox

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func serve(t *testing.T, h http.HandlerFunc) *Client {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &Client{BaseURL: srv.URL, Token: "tbpat_test"}
}

func TestListDecodesListMapAndStringNumbers(t *testing.T) {
	for _, vms := range []string{
		`[{"ID":"7","NAME":"a","STATE":"3","LCM_STATE":3,"external_ref":"r","ips":{"0":"10.0.0.1","2":"1.2.3.4"}}]`,
		`{"7":{"ID":7,"NAME":"a","STATE":3,"LCM_STATE":"3","external_ref":"r","ips":["10.0.0.1","1.2.3.4"]}}`,
	} {
		c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/service/10/vms" || r.URL.Query().Get("external_ref") != "r" {
				t.Errorf("unexpected request %s", r.URL)
			}
			if r.Header.Get("Authorization") != "Bearer tbpat_test" {
				t.Errorf("missing bearer token")
			}
			io.WriteString(w, `{"status":true,"error":[],"data":{},"vms":`+vms+`}`)
		})
		got, err := c.ListVMsByRef(context.Background(), 10, "r")
		if err != nil || len(got) != 1 || got[0].ID != 7 || !got[0].Running() || len(got[0].IPs) != 2 {
			t.Fatalf("got %+v, %v", got, err)
		}
	}
}

func TestRefusalIsError(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["idempotency_key"] != "key-12345" || body["correlation_id"] != "key-12345" {
			t.Errorf("destroy body = %v, %v", body, err)
		}
		io.WriteString(w, `{"status":false,"error_code":"owner_mismatch","error":["not yours"]}`)
	})
	_, err := c.DestroyVM(context.Background(), 10, 7, "vm", "r", "key-12345")
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Code != "owner_mismatch" {
		t.Fatalf("want owner_mismatch, got %v", err)
	}
}

func TestClientRefusesPlaintextOrigin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, base := range []string{"http://example.invalid", "http://LOCALHOST"} {
		c := &Client{BaseURL: base, Token: "tbpat_test"}
		_, err := c.GetVM(ctx, 10, 7)
		if err == nil || !strings.Contains(err.Error(), "must use HTTPS") {
			t.Errorf("%s: want HTTPS requirement, got %v", base, err)
		}
	}
}

func TestDefaultClientRefusesRedirect(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirected" {
			t.Error("followed redirect")
			return
		}
		http.Redirect(w, r, "/redirected", http.StatusFound)
	})
	_, err := c.GetVM(context.Background(), 10, 7)
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != http.StatusFound {
		t.Fatalf("want redirect response, got %v", err)
	}
}

func TestRateLimitIsError(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		io.WriteString(w, `{"status":false,"error_code":"rate_limited","error":["slow down"]}`)
	})
	_, err := c.CreateVM(context.Background(), 10, CreateVMRequest{IdempotencyKey: "key-12345"})
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != 429 || apiErr.Code != "rate_limited" {
		t.Fatalf("want rate_limited, got %v", err)
	}
}

func TestCreateSendsBodyAndWaitReturnsVMID(t *testing.T) {
	polls := 0
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/service/10/vms":
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			if body["idempotency_key"] != "key-12345" || body["sshkey"] != "ssh-ed25519 AAAA" || body["external_ref"] != "r" {
				t.Errorf("unexpected body %v", body)
			}
			io.WriteString(w, `{"status":true,"operation":"vm_create","operation_id":"vmprov_1","error":[]}`)
		case "/api/service/10/operation-status":
			polls++
			if polls == 1 { // a throttled poll must not end the wait
				w.WriteHeader(http.StatusTooManyRequests)
				io.WriteString(w, `{"status":false,"error_code":"rate_limited","error":["slow down"]}`)
				return
			}
			if polls == 2 {
				w.WriteHeader(http.StatusServiceUnavailable)
				io.WriteString(w, `{"status":false,"error":["try again"]}`)
				return
			}
			if polls == 3 {
				io.WriteString(w, `{"status":false,"operation_status":"unknown","error":["could not read status"]}`)
				return
			}
			io.WriteString(w, `{"status":true,"operation_status":"completed","destination_vmid":"42"}`)
		}
	})
	op, err := c.CreateVM(context.Background(), 10, CreateVMRequest{SSHKey: "ssh-ed25519 AAAA", ExternalRef: "r", IdempotencyKey: "key-12345"})
	if err != nil || op.OperationID != "vmprov_1" {
		t.Fatalf("create: %+v, %v", op, err)
	}
	st, err := c.WaitOperation(context.Background(), 10, op, time.Millisecond)
	if err != nil || st.DestinationVMID != 42 {
		t.Fatalf("wait: %+v, %v", st, err)
	}
}

func TestWaitReturnsInvalidOperationRefusal(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"status":false,"operation_status":"invalid","error_code":"access_denied","error":["denied"]}`)
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := c.WaitOperation(ctx, 10, Operation{Operation: "vm_create", OperationID: "vmprov_1"}, time.Second)
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Code != "access_denied" {
		t.Fatalf("want access_denied, got %v", err)
	}
}

func TestWaitReportsFailedOperation(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"status":false,"operation_status":"failed","error_code":"quota_exceeded","message":"no room"}`)
	})
	_, err := c.WaitOperation(context.Background(), 10, Operation{Operation: "vm_create", OperationID: "vmprov_1"}, time.Millisecond)
	if err == nil {
		t.Fatal("want error for failed operation")
	}
}
