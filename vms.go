package togglebox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// VM is the part of a VM row the API returns that callers need.
type VM struct {
	ManagedService *struct {
		Application string `json:"application_id"`
		VMID        Int    `json:"vm_id"`
	} `json:"managed_service"`
	ID          Int        `json:"ID"`
	Name        string     `json:"NAME"` // the name destroy must be confirmed with
	State       Int        `json:"STATE"`
	LCMState    Int        `json:"LCM_STATE"`
	ExternalRef string     `json:"external_ref"`
	STime       Int        `json:"STIME"` // creation time, Unix seconds
	IPs         stringList `json:"ips"`   // flat, public and private mixed
	Hostname    string     `json:"hostname"`
	CPU         Int        `json:"cpu"`
	MemoryMB    Int        `json:"memory"`
	Tags        stringList `json:"tags"` // the API adds location and OS tags of its own
	Template    struct {
		TemplateID Int            `json:"TEMPLATE_ID"`
		NICs       oneOrMany[NIC] `json:"NIC"`
	} `json:"TEMPLATE"`
}

// NIC is one network interface of a VM.
type NIC struct {
	ID             Int    `json:"NIC_ID"`
	NetworkID      Int    `json:"NETWORK_ID"`
	IP             string `json:"IP"`
	SecurityGroups string `json:"SECURITY_GROUPS"` // comma-separated IDs
}

// oneOrMany decodes an OpenNebula element that is an object when there is one
// and an array when there are several.
type oneOrMany[T any] []T

func (l *oneOrMany[T]) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '{' {
		var one T
		if err := json.Unmarshal(b, &one); err != nil {
			return err
		}
		*l = []T{one}
		return nil
	}
	return json.Unmarshal(b, (*[]T)(l))
}

// OpenNebula states.
const (
	StatePending  = 1
	StateHold     = 2
	StateActive   = 3
	StateDone     = 6 // destroyed; the single-VM read still returns the row
	StatePoweroff = 8
	StateCloning  = 10

	LCMRunning          = 3
	LCMShutdownPoweroff = 18
	LCMBootPoweroff     = 20
)

// Running reports whether the VM is booted (ACTIVE/RUNNING).
func (v VM) Running() bool { return v.State == StateActive && v.LCMState == LCMRunning }

type vmList []VM

func (l *vmList) UnmarshalJSON(b []byte) (err error) {
	*l, err = listOf[VM](b)
	return err
}

func svc(serviceID int) string { return "/service/" + strconv.Itoa(serviceID) }

// ListVMs returns every VM in a service.
func (c *Client) ListVMs(ctx context.Context, serviceID int) ([]VM, error) {
	var out struct {
		VMs vmList `json:"vms"`
	}
	err := c.do(ctx, http.MethodGet, svc(serviceID)+"/vms", url.Values{"fresh": {"1"}}, nil, &out)
	return out.VMs, err
}

// ListVMsByRef returns the VMs in a service whose external_ref equals ref
// exactly. The read is always fresh and excludes destroyed VMs.
func (c *Client) ListVMsByRef(ctx context.Context, serviceID int, ref string) ([]VM, error) {
	var out struct {
		VMs *vmList `json:"vms"`
	}
	err := c.do(ctx, http.MethodGet, svc(serviceID)+"/vms", url.Values{"external_ref": {ref}}, nil, &out)
	if err != nil {
		return nil, err
	}
	if out.VMs == nil {
		return nil, errors.New("togglebox: missing owner inventory")
	}
	return *out.VMs, nil
}

// GetVM reads one VM, or returns ErrNotFound for one that is destroyed or
// absent from the service.
func (c *Client) GetVM(ctx context.Context, serviceID, vmID int) (VM, error) {
	var out struct {
		VM VM `json:"vm"`
	}
	err := c.do(ctx, http.MethodGet, vmPath(serviceID, vmID), nil, nil, &out)
	if err != nil {
		return out.VM, c.gone(err, func() (bool, error) {
			vms, err := c.ListVMs(ctx, serviceID)
			return slices.ContainsFunc(vms, func(v VM) bool { return int(v.ID) == vmID }), err
		})
	}
	if out.VM.State == StateDone {
		return out.VM, ErrNotFound
	}
	return out.VM, nil
}

func vmPath(serviceID, vmID int) string { return svc(serviceID) + "/vm/" + strconv.Itoa(vmID) }

// gone turns a refused read into ErrNotFound when listed, a fresh list of the
// family, succeeds without the object. Anything else keeps the original error.
func (c *Client) gone(err error, listed func() (bool, error)) error {
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus == http.StatusTooManyRequests || apiErr.HTTPStatus >= 500 {
		return err
	}
	if found, lerr := listed(); lerr == nil && !found {
		return ErrNotFound
	}
	return err
}

// CreateVMRequest is the body of a VM create. IdempotencyKey is required:
// without it a retried create makes a second VM.
type CreateVMRequest struct {
	TemplateID      int    `json:"template_id"`
	Hostname        string `json:"hostname"`
	CPU             int    `json:"cpu"`
	Memory          int    `json:"memory"` // whole GB
	PrimaryDiskSize int    `json:"primary_disk_size,omitempty"`
	NetworkIDs      []int  `json:"network_ids,omitempty"`
	SSHKey          string `json:"sshkey,omitempty"`
	SecurityGroup   *int   `json:"sg,omitempty"` // security group for the NICs
	ExternalRef     string `json:"external_ref,omitempty"`
	// BootContext sets extra context variables (NAME -> value, no "$" in
	// values). Send a script base64-encoded as START_SCRIPT_BASE64.
	BootContext    map[string]string `json:"boot_context,omitempty"`
	IdempotencyKey string            `json:"idempotency_key"`
}

// Operation is the handle of a queued action.
type Operation struct {
	Operation     string `json:"operation"`      // vm_create, vm_destroy
	OperationID   string `json:"operation_id"`   // vmprov_...; empty for some direct actions
	ExecutionMode string `json:"execution_mode"` // queue, queued, durable or direct
	Outcome       string `json:"outcome"`        // accepted, succeeded, indeterminate, ...
	NetworkID     *Int   `json:"network_id"`     // set by a private network create
	VMID          Int    `json:"vmid"`           // set for VM actions, whose status is read on the VM
}

// CreateVM queues a VM create. The VM ID arrives later on the operation.
func (c *Client) CreateVM(ctx context.Context, serviceID int, r CreateVMRequest) (Operation, error) {
	if r.IdempotencyKey == "" {
		return Operation{}, errors.New("togglebox: CreateVM needs an IdempotencyKey")
	}
	var op Operation
	err := c.do(ctx, http.MethodPost, svc(serviceID)+"/vms", nil, r, &op)
	return op, err
}

// DestroyVM queues a destroy. name must be the VM's current name. With
// expectedRef set, the API refuses (owner_mismatch) unless the VM carries that
// external_ref.
func (c *Client) DestroyVM(ctx context.Context, serviceID, vmID int, name, expectedRef, idempotencyKey string) (Operation, error) {
	return c.destroyVM(ctx, serviceID, vmID, name, expectedRef, idempotencyKey, 0)
}

// DestroyVMPreservingVolumes queues a destroy that keeps the VM's persistent disks.
// It takes the same name and ownership confirmation as DestroyVM.
func (c *Client) DestroyVMPreservingVolumes(ctx context.Context, serviceID, vmID int, name, expectedRef, idempotencyKey string) (Operation, error) {
	return c.destroyVM(ctx, serviceID, vmID, name, expectedRef, idempotencyKey, 1)
}

func (c *Client) destroyVM(ctx context.Context, serviceID, vmID int, name, expectedRef, idempotencyKey string, preservePersistent int) (Operation, error) {
	body := map[string]any{"name": name, "preserve_persistent": preservePersistent, "idempotency_key": idempotencyKey, "correlation_id": idempotencyKey}
	if expectedRef != "" {
		body["expected_external_ref"] = expectedRef
	}
	var op Operation
	err := c.do(ctx, http.MethodPost, vmPath(serviceID, vmID)+"/destroy", nil, body, &op)
	return op, err
}

// Power actions for PowerVM.
const (
	PowerOn  = "poweron"
	Shutdown = "shutdown" // graceful; the VM ends powered off
)

// PowerVM queues a power action. The route has no ownership guard, so check
// the VM's external_ref first when that matters.
func (c *Client) PowerVM(ctx context.Context, serviceID, vmID int, action string) (Operation, error) {
	var op Operation
	err := c.do(ctx, http.MethodPost, vmPath(serviceID, vmID)+"/"+action, nil, struct{}{}, &op)
	return op, err
}

// OperationStatus is the state of a queued action.
type OperationStatus struct {
	Status          string `json:"operation_status"` // accepted, running, completed, failed, unknown
	Message         string `json:"message"`
	ErrorCode       string `json:"error_code"`
	DestinationVMID Int    `json:"destination_vmid"` // the created VM, once known
}

// GetOperation reads a service-scoped operation's status.
func (c *Client) GetOperation(ctx context.Context, serviceID int, op Operation) (OperationStatus, error) {
	return c.getOperation(ctx, svc(serviceID), op)
}

func (c *Client) getOperation(ctx context.Context, scope string, op Operation) (OperationStatus, error) {
	var st OperationStatus
	q := url.Values{"operation": {op.Operation}, "operation_id": {op.OperationID}}
	err := c.do(ctx, http.MethodGet, scope+"/operation-status", q, nil, &st)
	var apiErr *Error
	// Failed operations and unavailable status reads can return status:false.
	if errors.As(err, &apiErr) && apiErr.HTTPStatus == http.StatusOK && (st.Status == "failed" || st.Status == "unknown") {
		err = nil
	}
	return st, err
}

// WaitOperation polls until the operation completes, fails or ctx ends. It
// returns an error unless the operation completed.
func (c *Client) WaitOperation(ctx context.Context, serviceID int, op Operation, interval time.Duration) (OperationStatus, error) {
	return c.wait(ctx, svc(serviceID), op, interval)
}

// Settle waits for whatever a mutation returned. Direct actions and ones the
// API already reports as succeeded return at once. An action on a VM is polled
// on that VM's status route, which is the only place it publishes status.
func (c *Client) Settle(ctx context.Context, serviceID int, op Operation, interval time.Duration) error {
	if op.OperationID == "" || op.ExecutionMode == "direct" || op.Outcome == "succeeded" {
		return nil
	}
	scope := svc(serviceID)
	if op.VMID > 0 && op.Operation != "vm_create" && op.Operation != "vm_destroy" {
		scope = vmPath(serviceID, int(op.VMID))
	}
	_, err := c.wait(ctx, scope, op, interval)
	return err
}

func (c *Client) wait(ctx context.Context, scope string, op Operation, interval time.Duration) (OperationStatus, error) {
	for {
		st, err := c.getOperation(ctx, scope, op)
		var apiErr *Error
		switch {
		// A throttled or failing read says nothing about the operation: keep polling.
		case errors.As(err, &apiErr) && apiErr.HTTPStatus != http.StatusTooManyRequests && apiErr.HTTPStatus < 500:
			return st, err
		case err != nil:
		case st.Status == "completed":
			return st, nil
		case st.Status == "failed":
			return st, fmt.Errorf("togglebox: %s %s %s: %s %s", op.Operation, op.OperationID, st.Status, st.ErrorCode, st.Message)
		}
		// Transport errors and accepted, running or unknown status: keep polling.
		select {
		case <-ctx.Done():
			return st, ctx.Err()
		case <-time.After(interval):
		}
	}
}

// SetHostname changes a VM's hostname and its NAME.
func (c *Client) SetHostname(ctx context.Context, serviceID, vmID int, hostname string) (Operation, error) {
	return c.post(ctx, vmPath(serviceID, vmID)+"/hostname", map[string]any{"hostname": hostname})
}

// ResizeVM changes CPU count and memory (whole GB).
func (c *Client) ResizeVM(ctx context.Context, serviceID, vmID, cpu, memoryGB int) (Operation, error) {
	return c.post(ctx, vmPath(serviceID, vmID)+"/resize", map[string]any{"cpu": cpu, "memory_gb": memoryGB})
}

// SetVMTags replaces a VM's tags.
func (c *Client) SetVMTags(ctx context.Context, serviceID, vmID int, tags []string) (Operation, error) {
	return c.post(ctx, vmPath(serviceID, vmID)+"/tags", map[string]any{"tags": strings.Join(tags, ",")})
}

// Disk is one disk attached to a VM. ImageID is the volume it came from.
type Disk struct {
	ID      Int `json:"disk_id"`
	ImageID Int `json:"image_id"`
	SizeGB  Int `json:"size_gb"`
}

// ListDisks returns a VM's disks and its boot disk ID.
func (c *Client) ListDisks(ctx context.Context, serviceID, vmID int) (disks []Disk, bootDiskID int, err error) {
	var out struct {
		Boot  Int    `json:"boot_disk_id"`
		Disks []Disk `json:"disks"`
	}
	err = c.do(ctx, http.MethodGet, vmPath(serviceID, vmID)+"/disks", nil, nil, &out)
	return out.Disks, int(out.Boot), err
}

// ResizeDisk grows one disk of a VM.
func (c *Client) ResizeDisk(ctx context.Context, serviceID, vmID, diskID, sizeGB int) (Operation, error) {
	return c.post(ctx, vmPath(serviceID, vmID)+"/disks/"+strconv.Itoa(diskID)+"/resize", map[string]any{"size_gb": sizeGB})
}

// DetachDisk detaches a disk. A non-persistent disk is destroyed with its data.
func (c *Client) DetachDisk(ctx context.Context, serviceID, vmID, diskID int) (Operation, error) {
	return c.post(ctx, vmPath(serviceID, vmID)+"/disks/"+strconv.Itoa(diskID)+"/detach", nil)
}

// BackupSchedule is a VM's automatic backup policy. Hours and the weekday are
// UTC; weekday 0 is Sunday. A count of 0 turns that tier off.
type BackupSchedule struct {
	Enabled      bool `json:"-"`
	DailyOn      Int  `json:"daily"` // read only: a tier that is off keeps its old count
	WeeklyOn     Int  `json:"weekly"`
	MonthlyOn    Int  `json:"monthly"`
	MonthlyCount Int  `json:"monthly_number"`
	WeeklyCount  Int  `json:"weekly_number"`
	DailyCount   Int  `json:"daily_number"`
	DailyHour    Int  `json:"daily_hour"`
	WeeklyDOW    Int  `json:"weekly_dow"`
	WeeklyHour   Int  `json:"weekly_hour"`
}

// GetBackupSchedule reads a VM's backup policy.
func (c *Client) GetBackupSchedule(ctx context.Context, serviceID, vmID int) (BackupSchedule, error) {
	var out struct {
		Schedule struct {
			Auto Int             `json:"auto"`
			Conf json.RawMessage `json:"conf"`
		} `json:"schedule"`
	}
	err := c.do(ctx, http.MethodGet, vmPath(serviceID, vmID)+"/backup-schedule", nil, nil, &out)
	var s BackupSchedule
	if len(out.Schedule.Conf) > 0 && out.Schedule.Conf[0] == '{' { // conf is [] or false when never set
		if derr := json.Unmarshal(out.Schedule.Conf, &s); derr != nil && err == nil {
			err = derr
		}
	}
	s.Enabled = out.Schedule.Auto == 1
	for _, tier := range []struct{ on, count *Int }{{&s.DailyOn, &s.DailyCount}, {&s.WeeklyOn, &s.WeeklyCount}, {&s.MonthlyOn, &s.MonthlyCount}} {
		if *tier.on == 0 {
			*tier.count = 0
		}
	}
	return s, err
}

// Matches reports whether two policies keep the same backups at the same
// times. The hour and weekday of a tier that is off do not count.
func (s BackupSchedule) Matches(o BackupSchedule) bool {
	return s.DailyCount == o.DailyCount && s.WeeklyCount == o.WeeklyCount && s.MonthlyCount == o.MonthlyCount &&
		(s.DailyCount == 0 || s.DailyHour == o.DailyHour) &&
		(s.WeeklyCount == 0 || (s.WeeklyHour == o.WeeklyHour && s.WeeklyDOW == o.WeeklyDOW))
}

// scheduleStep sends one schedule change and waits until a read shows it. The
// operation's own verdict is not trusted: it can report failure ("could not
// confirm") for a change that was saved.
func (c *Client) scheduleStep(ctx context.Context, serviceID, vmID int, path string, body any, interval time.Duration, done func(BackupSchedule) bool) error {
	op, err := c.post(ctx, vmPath(serviceID, vmID)+path, body)
	if err == nil {
		err = c.Settle(ctx, serviceID, op, interval)
	}
	for tries := 0; ; tries++ {
		now, rerr := c.GetBackupSchedule(ctx, serviceID, vmID)
		if rerr == nil && done(now) {
			return nil
		}
		if tries == 20 {
			return errors.Join(fmt.Errorf("togglebox: the backup schedule of VM %d did not change", vmID), err, rerr)
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		case <-time.After(interval):
		}
	}
}

// SetBackupSchedule turns automatic backups on and writes the policy. The API
// refuses a policy for a VM whose automatic backups are off, so on comes first.
func (c *Client) SetBackupSchedule(ctx context.Context, serviceID, vmID int, s BackupSchedule, interval time.Duration) error {
	now, err := c.GetBackupSchedule(ctx, serviceID, vmID)
	if err != nil {
		return err
	}
	if !now.Enabled {
		if err := c.scheduleStep(ctx, serviceID, vmID, "/backup-schedule/enable", nil, interval, func(b BackupSchedule) bool { return b.Enabled }); err != nil {
			return err
		}
	}
	on := func(n Int) int {
		if n > 0 {
			return 1
		}
		return 0
	}
	body := map[string]any{
		"monthly_enabled": on(s.MonthlyCount), "monthly_count": s.MonthlyCount,
		"weekly_enabled": on(s.WeeklyCount), "weekly_count": s.WeeklyCount,
		"daily_enabled": on(s.DailyCount), "daily_count": s.DailyCount,
		"daily_hour": s.DailyHour, "weekly_dow": s.WeeklyDOW, "weekly_hour": s.WeeklyHour,
	}
	return c.scheduleStep(ctx, serviceID, vmID, "/backup-schedule", body, interval, func(b BackupSchedule) bool { return b.Enabled && b.Matches(s) })
}

// DisableBackupSchedule turns automatic backups off and drops the stored policy.
func (c *Client) DisableBackupSchedule(ctx context.Context, serviceID, vmID int, interval time.Duration) error {
	return c.scheduleStep(ctx, serviceID, vmID, "/backup-schedule/disable", nil, interval, func(b BackupSchedule) bool { return !b.Enabled })
}
