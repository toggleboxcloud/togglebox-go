package togglebox

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestManagedLoadBalancer(t *testing.T) {
	ctx := context.Background()
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.Header.Get("Idempotency-Key") != "test-key-1" {
			t.Error("missing key")
		}
		raw, _ := io.ReadAll(r.Body)
		switch strings.TrimPrefix(r.URL.RequestURI(), "/api/service/1/") {
		case "managed-create-options?kind=loadbalancer":
			io.WriteString(w, `{"status":true,"offers":[{"region":"west","template_id":3}]}`)
		case "managed-loadbalancers":
			if strings.Contains(string(raw), "idempotency_key") || !strings.Contains(string(raw), `"external_ref":"ref"`) {
				t.Error(string(raw))
			}
			io.WriteString(w, `{"status":true,"operation_id":"vmprov_1"}`)
		case "vm/2/managed-loadbalancer/rules":
			if !strings.Contains(string(raw), `"config_generation":1,"desired_state":{"g":1,`) || !strings.Contains(string(raw), `"be":[{"b":0,"id":3,`) {
				t.Error(string(raw))
			}
			io.WriteString(w, `{"status":false,"error_code":"stale_generation"}`)
		case "vm/2/operation-status?operation=managed_operation&operation_id=mop_1":
			io.WriteString(w, `{"status":true,"operation_status":"succeeded"}`)
		case "vms?external_ref=ref":
			io.WriteString(w, `{"status":true}`)
		default:
			t.Errorf("unexpected route %s", r.URL)
		}
	})
	offers, err := c.LoadBalancerOffers(ctx, 1)
	if err != nil || len(offers) != 1 || offers[0].TemplateID != 3 {
		t.Fatal(offers, err)
	}
	op, err := c.CreateLoadBalancer(ctx, 1, LoadBalancerCreate{ExternalRef: "ref"}, "test-key-1")
	if err != nil || op.OperationID != "vmprov_1" {
		t.Fatal(op, err)
	}
	_, err = c.ApplyLoadBalancer(ctx, 1, 2, LoadBalancerConfig{Generation: 1, Backends: []LoadBalancerBackend{{VMID: 3}}}, "test-key-1")
	var api *Error
	if !errors.As(err, &api) || api.Code != "stale_generation" {
		t.Fatal(err)
	}
	st, err := c.GetManagedOperation(ctx, 1, 2, "mop_1")
	if err != nil || st.Status != "succeeded" {
		t.Fatal(st, err)
	}
	if _, err = c.ListVMsByRef(ctx, 1, "ref"); err == nil {
		t.Fatal("missing inventory treated as absence")
	}
}

func TestManagedInventory(t *testing.T) {
	for _, body := range []string{`{"status":true}`, `{"status":true,"managed_applications":null}`, `{"status":true,"managed_applications":[{}]}`, `{"status":false,"managed_applications":[]}`} {
		c := serve(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) })
		if _, err := c.ListManagedApplications(context.Background(), 1); err == nil {
			t.Fatalf("accepted %s", body)
		}
	}
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/service/1/managed-applications" {
			t.Error(r.URL.Path)
		}
		io.WriteString(w, `{"status":true,"managed_applications":[{"vmid":"5","application_id":"loadbalancer","canonical_hostname":"demo.example"}]}`)
	})
	apps, err := c.ListManagedApplications(context.Background(), 1)
	if err != nil || len(apps) != 1 || apps[0].VMID != 5 || apps[0].Hostname != "demo.example" {
		t.Fatal(apps, err)
	}
}
