package togglebox

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"
)

// FloatingIP is a customer-owned floating address. Managed ones have ID 0.
type FloatingIP struct {
	ID        Int    `json:"floating_ip_id"`
	Label     string `json:"label"`
	State     string `json:"state"`
	Address   string `json:"address"`
	NetworkID Int    `json:"network_id"`
	Managed   bool   `json:"managed"`
	Attached  []struct {
		VMID  Int `json:"vm_id"`
		NICID Int `json:"nic_id"`
	} `json:"attached_vms"`
}

func fipPath(serviceID, id int) string {
	return svc(serviceID) + "/floating-ips/" + strconv.Itoa(id)
}

// ListFloatingIPs returns the service's floating IPs.
func (c *Client) ListFloatingIPs(ctx context.Context, serviceID int) ([]FloatingIP, error) {
	var out struct {
		IPs []FloatingIP `json:"floating_ips"`
	}
	err := c.do(ctx, http.MethodGet, svc(serviceID)+"/floating-ips", nil, nil, &out)
	return out.IPs, err
}

// GetFloatingIP reads one floating IP, or returns ErrNotFound.
func (c *Client) GetFloatingIP(ctx context.Context, serviceID, id int) (FloatingIP, error) {
	var out struct {
		IP FloatingIP `json:"floating_ip"`
	}
	err := c.do(ctx, http.MethodGet, fipPath(serviceID, id), nil, nil, &out)
	if err != nil {
		return out.IP, c.gone(err, func() (bool, error) {
			list, err := c.ListFloatingIPs(ctx, serviceID)
			return slices.ContainsFunc(list, func(f FloatingIP) bool { return int(f.ID) == id }), err
		})
	}
	return out.IP, nil
}

// AllocateFloatingIP allocates an address on a network and waits for it. The
// new address is the one with this label that was not listed before.
func (c *Client) AllocateFloatingIP(ctx context.Context, serviceID, networkID int, label string, interval time.Duration) (FloatingIP, error) {
	before, err := c.ListFloatingIPs(ctx, serviceID)
	if err != nil {
		return FloatingIP{}, err
	}
	op, err := c.post(ctx, svc(serviceID)+"/floating-ips", map[string]any{"network_id": networkID, "label": label, "idempotency_key": NewKey()})
	if err != nil {
		return FloatingIP{}, err
	}
	if err := c.Settle(ctx, serviceID, op, interval); err != nil {
		return FloatingIP{}, err
	}
	after, err := c.ListFloatingIPs(ctx, serviceID)
	if err != nil {
		return FloatingIP{}, err
	}
	for _, f := range after {
		if f.Label == label && !f.Managed && !slices.ContainsFunc(before, func(b FloatingIP) bool { return b.ID == f.ID }) {
			return f, nil
		}
	}
	return FloatingIP{}, errors.New("togglebox: floating IP allocate completed but the address is not listed")
}

// SetFloatingIPLabel renames a floating IP.
func (c *Client) SetFloatingIPLabel(ctx context.Context, serviceID, id int, label string) error {
	_, err := c.post(ctx, fipPath(serviceID, id)+"/update", map[string]any{"label": label})
	return err
}

// ReleaseFloatingIP queues the release; attached VMs are detached first.
func (c *Client) ReleaseFloatingIP(ctx context.Context, serviceID, id int) (Operation, error) {
	return c.post(ctx, fipPath(serviceID, id)+"/delete", nil)
}

// AttachFloatingIP queues attaching the address to a NIC on its own network.
func (c *Client) AttachFloatingIP(ctx context.Context, serviceID, id, vmID, nicID int) (Operation, error) {
	return c.post(ctx, fipPath(serviceID, id)+"/attach", map[string]any{"vm_id": vmID, "nic_id": nicID})
}

// DetachFloatingIP queues detaching the address from a VM.
func (c *Client) DetachFloatingIP(ctx context.Context, serviceID, id, vmID int) (Operation, error) {
	return c.post(ctx, fipPath(serviceID, id)+"/detach", map[string]any{"vm_id": vmID})
}
