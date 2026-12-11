package togglebox

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"
)

// Volume is a standalone disk image. Managed applications' data disks are
// listed with ID 0 and Managed set; no volume route accepts them.
type Volume struct {
	ID         Int        `json:"volume_id"`
	Name       string     `json:"name"`
	Managed    bool       `json:"managed"`
	StateName  string     `json:"state_name"` // READY, USED, LOCKED, ...
	Type       string     `json:"type_str"`   // "DATABLOCK (Data Volume)"
	Persistent bool       `json:"persistent"`
	SizeMB     Int        `json:"size_mb"`
	RunningVMs Int        `json:"running_vms"`
	Tags       stringList `json:"tags"`
}

func volPath(serviceID, id int) string { return svc(serviceID) + "/volume/" + strconv.Itoa(id) }

// ListVolumes returns the service's volumes.
func (c *Client) ListVolumes(ctx context.Context, serviceID int) ([]Volume, error) {
	var out struct {
		Volumes []Volume `json:"volumes"`
	}
	err := c.do(ctx, http.MethodGet, svc(serviceID)+"/volumes", nil, nil, &out)
	return out.Volumes, err
}

// GetVolume reads one volume from the list, or returns ErrNotFound. The detail
// route omits tags, so the list is the read.
func (c *Client) GetVolume(ctx context.Context, serviceID, id int) (Volume, error) {
	list, err := c.ListVolumes(ctx, serviceID)
	if err != nil {
		return Volume{}, err
	}
	for _, v := range list {
		if int(v.ID) == id && !v.Managed {
			return v, nil
		}
	}
	return Volume{}, ErrNotFound
}

// CreateVolume creates a persistent data volume and waits for it. The create
// answers with an operation only, so the new volume is the one with this name
// that was not listed before.
func (c *Client) CreateVolume(ctx context.Context, serviceID int, name string, sizeGB int, interval time.Duration) (Volume, error) {
	before, err := c.ListVolumes(ctx, serviceID)
	if err != nil {
		return Volume{}, err
	}
	op, err := c.post(ctx, svc(serviceID)+"/volumes", map[string]any{"name": name, "size_gb": sizeGB, "type": "DATABLOCK", "persistent": true})
	if err != nil {
		return Volume{}, err
	}
	if err := c.Settle(ctx, serviceID, op, interval); err != nil {
		return Volume{}, err
	}
	after, err := c.ListVolumes(ctx, serviceID)
	if err != nil {
		return Volume{}, err
	}
	for _, v := range after {
		if v.Name == name && !v.Managed && !slices.ContainsFunc(before, func(b Volume) bool { return b.ID == v.ID }) {
			return v, nil
		}
	}
	return Volume{}, errors.New("togglebox: volume create completed but the volume is not listed")
}

// RenameVolume renames a volume.
func (c *Client) RenameVolume(ctx context.Context, serviceID, id int, name string) error {
	_, err := c.post(ctx, volPath(serviceID, id)+"/rename", map[string]any{"name": name})
	return err
}

// SetVolumeTags replaces a volume's tags.
func (c *Client) SetVolumeTags(ctx context.Context, serviceID, id int, tags []string) error {
	if tags == nil {
		tags = []string{}
	}
	_, err := c.post(ctx, volPath(serviceID, id)+"/tags", map[string]any{"tags": tags})
	return err
}

// DeleteVolume queues a volume delete.
func (c *Client) DeleteVolume(ctx context.Context, serviceID, id int) (Operation, error) {
	return c.post(ctx, volPath(serviceID, id)+"/delete", nil)
}

// AttachVolume queues attaching a volume to a VM. The disk appears in
// ListDisks with ImageID equal to the volume ID.
func (c *Client) AttachVolume(ctx context.Context, serviceID, id, vmID int) (Operation, error) {
	return c.post(ctx, volPath(serviceID, id)+"/attach", map[string]any{"vm_id": vmID})
}
