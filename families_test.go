package togglebox

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRefusedReadIsNotFoundOnlyWhenListOmitsIt(t *testing.T) {
	listed := `[]`
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/service/10/private-network/5":
			io.WriteString(w, `{"status":false,"private_network":null,"error":["not found or access denied"]}`)
		case "/api/service/10/private-networks":
			io.WriteString(w, `{"status":true,"private_networks":`+listed+`}`)
		}
	})
	if _, err := c.GetNetwork(context.Background(), 10, 5); !errors.Is(err, ErrNotFound) {
		t.Fatalf("absent from list: want ErrNotFound, got %v", err)
	}
	listed = `[{"id":5,"name":"n"}]`
	var apiErr *Error
	if _, err := c.GetNetwork(context.Background(), 10, 5); !errors.As(err, &apiErr) {
		t.Fatalf("still listed: want the refusal, got %v", err)
	}
}

func TestDestroyedVMIsNotFound(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"status":true,"vm":{"ID":"7","NAME":"gone","STATE":"6","LCM_STATE":"0"}}`)
	})
	if _, err := c.GetVM(context.Background(), 10, 7); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a VM in state DONE: want ErrNotFound, got %v", err)
	}
}

func TestVMDecodesSingleNICAndListVersions(t *testing.T) {
	var vm VM
	if err := json.Unmarshal([]byte(`{"ID":"7","cpu":2,"memory":"2048","tags":["a"],"TEMPLATE":{"NIC":{"NIC_ID":"0","NETWORK_ID":"3","SECURITY_GROUPS":"0,9"}}}`), &vm); err != nil {
		t.Fatal(err)
	}
	if len(vm.Template.NICs) != 1 || vm.Template.NICs[0].NetworkID != 3 || vm.MemoryMB != 2048 {
		t.Fatalf("vm = %+v", vm)
	}
	var v vmSecurityGroups
	if err := json.Unmarshal([]byte(`{"group_versions":{"9":4},"attachment_versions":[8,1]}`), &v); err != nil || v.AttachmentVersions["1"] != 1 || v.GroupVersions["9"] != 4 {
		t.Fatalf("versions = %+v, %v", v, err)
	}
}

func TestListOfNull(t *testing.T) {
	list, err := listOf[VM]([]byte("null"))
	if err != nil || list != nil {
		t.Fatalf("null list = %v, %v", list, err)
	}
}

func TestSecurityGroupCreateSurvivesIndeterminate(t *testing.T) {
	eight := 8
	want := []SGRule{{Direction: "inbound", Protocol: "TCP", Port: "22", Source: "10.0.0.0/8"}, {Direction: "inbound", Protocol: "ICMP", ICMPType: &eight}}
	created := false
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			var body struct {
				CollectionVersion int              `json:"expected_collection_version"`
				IdempotencyKey    string           `json:"idempotency_key"`
				Rules             []map[string]any `json:"rules"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode create body: %v", err)
			}
			if body.CollectionVersion != 7 || body.IdempotencyKey == "" {
				t.Errorf("create body = %v", body)
			}
			if len(body.Rules) != 2 || body.Rules[0]["source"] != want[0].Source {
				t.Errorf("create rules = %+v, want source %q in the first rule", body.Rules, want[0].Source)
			}
			created = true
			io.WriteString(w, `{"status":false,"outcome":"indeterminate","error":["could not confirm"]}`)
		case r.URL.Path == "/api/service/10/security-groups":
			groups := `[{"id":1,"name":"web"}]`
			if created {
				groups = `[{"id":1,"name":"web"},{"id":2,"name":"web"}]`
			}
			io.WriteString(w, `{"status":true,"collection_version":7,"security_groups":`+groups+`}`)
		case r.URL.Path == "/api/service/10/security-group/2":
			io.WriteString(w, `{"status":true,"security_group":{"id":2,"name":"web","group_version":0,"rules_version":0,"rules":[{"protocol":"ICMP","rule_type":"INBOUND","network":"","range":"","icmp_type":"8"},{"protocol":"TCP","rule_type":"INBOUND","range":"22","icmp_type":""}]}}`)
		}
	})
	g, err := c.CreateSecurityGroup(context.Background(), 10, "web", want)
	if err != nil || g.ID != 2 || !SameRules(g.Rules, want) {
		t.Fatalf("got %+v, %v", g, err)
	}
}

func TestSecurityGroupReadsRuleSource(t *testing.T) {
	var g SecurityGroup
	err := json.Unmarshal([]byte(`{"rules":[
		{"protocol":"TCP","rule_type":"INBOUND","range":"22","icmp_type":"","ip":"198.51.100.0","size":"256"},
		{"protocol":"TCP","rule_type":"INBOUND","range":"80","icmp_type":"","ip":"10.0.0.5","size":"1"},
		{"protocol":"TCP","rule_type":"INBOUND","range":"443","icmp_type":"","ip":"192.168.0.1","size":"5"},
		{"protocol":"ALL","rule_type":"OUTBOUND","range":"","icmp_type":"","ip":"","size":""}]}`), &g)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range g.Rules {
		got = append(got, r.Source)
	}
	if want := []string{"198.51.100.0/24", "10.0.0.5", "192.168.0.1-192.168.0.5", ""}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("sources = %q, want %q", got, want)
	}
	config := []SGRule{
		{Direction: "inbound", Protocol: "TCP", Port: "22", Source: "198.51.100.7/24"},
		{Direction: "inbound", Protocol: "TCP", Port: "80", Source: "10.0.0.5/32"},
		{Direction: "inbound", Protocol: "TCP", Port: "443", Source: "192.168.0.1-192.168.0.5"},
		{Direction: "outbound", Protocol: "ALL"},
	}
	if !SameRules(g.Rules, config) {
		t.Fatal("equivalent sources reported as drift")
	}
	config[0].Source = "203.0.113.0/24"
	if SameRules(g.Rules, config) {
		t.Fatal("changed source not reported as drift")
	}
}

func TestCreateVolumeFindsTheNewOne(t *testing.T) {
	done := false
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			io.WriteString(w, `{"status":true,"operation":"volume_create","operation_id":"abc","execution_mode":"queued","outcome":"accepted"}`)
		case strings.HasSuffix(r.URL.Path, "/operation-status"):
			done = true
			io.WriteString(w, `{"status":true,"operation_status":"completed"}`)
		default:
			vols := `[{"volume_id":1,"name":"data"},{"volume_id":null,"name":"data","managed":true}]`
			if done {
				vols = `[{"volume_id":1,"name":"data"},{"volume_id":9,"name":"data","size_mb":2048,"persistent":true,"tags":[]}]`
			}
			io.WriteString(w, `{"status":true,"volumes":`+vols+`}`)
		}
	})
	v, err := c.CreateVolume(context.Background(), 10, "data", 2, time.Millisecond)
	if err != nil || v.ID != 9 || v.SizeMB != 2048 {
		t.Fatalf("got %+v, %v", v, err)
	}
}

func TestBackupSchedule(t *testing.T) {
	t.Run("recovers from failed operation when read matches", func(t *testing.T) {
		auto := 0
		conf := `[]`
		c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/service/10/vm/7/backup-schedule":
				if r.Method == http.MethodGet {
					io.WriteString(w, `{"status":true,"schedule":{"auto":`+strconv.Itoa(auto)+`,"conf":`+conf+`}}`)
					return
				}
				conf = `{"daily":1,"daily_number":3,"daily_hour":4,"weekly":0,"weekly_number":9,"monthly":0,"monthly_number":0}`
				io.WriteString(w, `{"status":true,"operation":"snapshot_schedule","operation_id":"op-set","vmid":7,"execution_mode":"queue"}`)
			case "/api/service/10/vm/7/backup-schedule/enable":
				auto = 1
				io.WriteString(w, `{"status":true,"operation":"snapshot_schedule","operation_id":"op-en","vmid":7,"execution_mode":"queue"}`)
			case "/api/service/10/vm/7/operation-status":
				io.WriteString(w, `{"status":true,"operation_status":"failed","error":["could not confirm"]}`)
			}
		})
		want := BackupSchedule{DailyCount: 3, DailyHour: 4}
		if err := c.SetBackupSchedule(context.Background(), 10, 7, want, time.Millisecond); err != nil {
			t.Fatalf("SetBackupSchedule: %v", err)
		}
		got, err := c.GetBackupSchedule(context.Background(), 10, 7)
		if err != nil || !got.Enabled || !got.Matches(want) || got.WeeklyCount != 0 {
			t.Fatalf("got %+v, %v", got, err)
		}
	})

	t.Run("fails when read never matches", func(t *testing.T) {
		c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/service/10/vm/7/backup-schedule":
				io.WriteString(w, `{"status":true,"schedule":{"auto":1,"conf":[]}}`)
			case "/api/service/10/vm/7/backup-schedule/disable":
				io.WriteString(w, `{"status":true,"operation":"snapshot_schedule","operation_id":"op-dis","vmid":7,"execution_mode":"queue"}`)
			case "/api/service/10/vm/7/operation-status":
				io.WriteString(w, `{"status":true,"operation_status":"failed"}`)
			}
		})
		if err := c.DisableBackupSchedule(context.Background(), 10, 7, time.Nanosecond); err == nil {
			t.Fatal("expected error when schedule never disables")
		}
	})
}

// TestIntegrationFamilies creates and removes one cheap object per family on a
// real service. No VM is created. Needs TOGGLEBOX_API_TOKEN, TOGGLEBOX_SERVICE_ID
// and TOGGLEBOX_VNET_TEMPLATE_ID; TOGGLEBOX_URL is optional.
func TestIntegrationFamilies(t *testing.T) {
	svcID, _ := strconv.Atoi(os.Getenv("TOGGLEBOX_SERVICE_ID"))
	vnetTpl, terr := strconv.Atoi(os.Getenv("TOGGLEBOX_VNET_TEMPLATE_ID"))
	if os.Getenv("TOGGLEBOX_API_TOKEN") == "" || svcID == 0 || terr != nil {
		t.Skip("set TOGGLEBOX_API_TOKEN, TOGGLEBOX_SERVICE_ID and TOGGLEBOX_VNET_TEMPLATE_ID")
	}
	c := &Client{BaseURL: os.Getenv("TOGGLEBOX_URL"), Token: os.Getenv("TOGGLEBOX_API_TOKEN")}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	name := "tf-acc-go-" + NewKey()[4:12]
	poll := 3 * time.Second

	if tpls, err := c.ListTemplates(ctx, svcID); err != nil || len(tpls) == 0 {
		t.Fatalf("templates: %d, %v", len(tpls), err)
	}

	t.Run("ssh key", func(t *testing.T) {
		key := SSHKey{Name: name, PublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMGAo0v/2P2Fl3TzgDEm6JZ6e1Hp4e+GUZjuh/o/L9x4 " + name}
		if err := c.AddSSHKey(ctx, svcID, key); err != nil {
			t.Fatal(err)
		}
		deleted := false
		t.Cleanup(func() {
			if !deleted {
				if err := c.DeleteSSHKey(context.Background(), svcID, name); err != nil {
					t.Errorf("clean up SSH key: %v", err)
				}
			}
		})
		got, err := c.GetSSHKey(ctx, svcID, name)
		t.Logf("read back %q, %v", got.PublicKey, err)
		if err := c.DeleteSSHKey(ctx, svcID, name); err != nil {
			t.Fatal(err)
		}
		deleted = true
		if _, err := c.GetSSHKey(ctx, svcID, name); !errors.Is(err, ErrNotFound) {
			t.Fatalf("after delete: %v", err)
		}
	})

	t.Run("security group", func(t *testing.T) {
		rules := []SGRule{{Direction: "inbound", Protocol: "TCP", Port: "22", Source: "10.0.0.0/8"}, {Direction: "outbound", Protocol: "ALL"}}
		g, err := c.CreateSecurityGroup(ctx, svcID, name, rules)
		if err != nil {
			t.Fatal(err)
		}
		id := int(g.ID)
		t.Cleanup(func() { c.DeleteSecurityGroup(context.Background(), svcID, id) })
		if !SameRules(g.Rules, rules) {
			t.Errorf("rules read back as %+v", g.Rules)
		}
		rules = rules[:1]
		if err := c.UpdateSecurityGroupRules(ctx, svcID, id, rules); err != nil {
			t.Fatal(err)
		}
		if err := c.RenameSecurityGroup(ctx, svcID, id, name+"-b"); err != nil {
			t.Fatal(err)
		}
		if g, err = c.GetSecurityGroup(ctx, svcID, id); err != nil || g.Name != name+"-b" || !SameRules(g.Rules, rules) {
			t.Fatalf("after update: %+v, %v", g, err)
		}
		if err := c.DeleteSecurityGroup(ctx, svcID, id); err != nil {
			t.Fatal(err)
		}
		if _, err := c.GetSecurityGroup(ctx, svcID, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("after delete: %v", err)
		}
	})

	t.Run("volume", func(t *testing.T) {
		v, err := c.CreateVolume(ctx, svcID, name, 1, poll)
		if err != nil {
			t.Fatal(err)
		}
		id := int(v.ID)
		deleted := false
		t.Cleanup(func() {
			if deleted {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			op, err := c.DeleteVolume(ctx, svcID, id)
			if err == nil {
				err = c.Settle(ctx, svcID, op, poll)
			}
			if err != nil {
				t.Errorf("clean up volume: %v", err)
			}
		})
		if err := c.RenameVolume(ctx, svcID, id, name+"-b"); err != nil {
			t.Fatal(err)
		}
		if err := c.SetVolumeTags(ctx, svcID, id, []string{"tf-acc"}); err != nil {
			t.Fatal(err)
		}
		if v, err = c.GetVolume(ctx, svcID, id); err != nil || v.Name != name+"-b" || len(v.Tags) != 1 || v.SizeMB != 1024 {
			t.Fatalf("after update: %+v, %v", v, err)
		}
		op, err := c.DeleteVolume(ctx, svcID, id)
		if err == nil {
			err = c.Settle(ctx, svcID, op, poll)
		}
		if err != nil {
			t.Fatal(err)
		}
		deleted = true
		if _, err := c.GetVolume(ctx, svcID, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("after delete: %v", err)
		}
	})

	t.Run("network and floating IP", func(t *testing.T) {
		id, err := c.CreateNetwork(ctx, svcID, CreateNetworkRequest{TemplateID: vnetTpl, Name: name, NetworkAddress: "10.123.45.0", NetworkMask: "255.255.255.0", Gateway: "10.123.45.1"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.DeleteNetwork(context.Background(), svcID, id) })
		if err := c.SetNetworkDNS(ctx, svcID, id, "9.9.9.9"); err != nil {
			t.Fatal(err)
		}
		n, err := c.GetNetwork(ctx, svcID, id)
		if err != nil || n.Name != name || n.DNS != "9.9.9.9" || len(n.AddressRanges) == 0 {
			t.Fatalf("network: %+v, %v", n, err)
		}
		t.Logf("network %+v", n)

		f, err := c.AllocateFloatingIP(ctx, svcID, id, name, poll)
		if err != nil {
			t.Fatal(err)
		}
		released := false
		t.Cleanup(func() {
			if released {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			op, err := c.ReleaseFloatingIP(ctx, svcID, int(f.ID))
			if err == nil {
				err = c.Settle(ctx, svcID, op, poll)
			}
			if err != nil {
				t.Errorf("clean up floating IP: %v", err)
			}
		})
		t.Logf("floating ip %+v", f)
		if err := c.SetFloatingIPLabel(ctx, svcID, int(f.ID), name+"-b"); err != nil {
			t.Fatal(err)
		}
		op, err := c.ReleaseFloatingIP(ctx, svcID, int(f.ID))
		if err == nil {
			err = c.Settle(ctx, svcID, op, poll)
		}
		if err != nil {
			t.Fatal(err)
		}
		released = true
		if _, err := c.GetFloatingIP(ctx, svcID, int(f.ID)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("floating ip after release: %v", err)
		}
		if err := c.DeleteNetwork(ctx, svcID, id); err != nil {
			t.Fatal(err)
		}
		if _, err := c.GetNetwork(ctx, svcID, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("network after delete: %v", err)
		}
	})
}
