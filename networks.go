package togglebox

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
)

// AddressRange is one address range of a private network.
type AddressRange struct {
	ID             Int    `json:"ar_id"`
	Type           string `json:"type"`
	IP             string `json:"ip"`
	IPEnd          string `json:"ip_end"`
	Size           Int    `json:"size"`
	NetworkAddress string `json:"network_address"`
	NetworkMask    string `json:"network_mask"`
	Gateway        string `json:"gateway"`
}

// Network is a private network.
type Network struct {
	ID            Int            `json:"id"`
	Name          string         `json:"name"`
	DNS           string         `json:"dns"`
	Method        string         `json:"method"`
	AddressRanges []AddressRange `json:"address_ranges"`
}

// CreateNetworkRequest is the body of a private network create.
type CreateNetworkRequest struct {
	TemplateID     int    `json:"template_id"` // network template; no route lists these
	Name           string `json:"name"`
	NetworkAddress string `json:"network_address"`
	NetworkMask    string `json:"network_mask"`
	Gateway        string `json:"gateway"`
	DNS            string `json:"dns,omitempty"`
	Method         string `json:"method,omitempty"`
}

func netPath(serviceID, id int) string {
	return svc(serviceID) + "/private-network/" + strconv.Itoa(id)
}

// ListNetworks returns the service's private networks.
func (c *Client) ListNetworks(ctx context.Context, serviceID int) ([]Network, error) {
	var out struct {
		Networks []Network `json:"private_networks"`
	}
	err := c.do(ctx, http.MethodGet, svc(serviceID)+"/private-networks", nil, nil, &out)
	return out.Networks, err
}

// GetNetwork reads one private network, or returns ErrNotFound.
func (c *Client) GetNetwork(ctx context.Context, serviceID, id int) (Network, error) {
	var out struct {
		Network Network `json:"private_network"`
	}
	err := c.do(ctx, http.MethodGet, netPath(serviceID, id), nil, nil, &out)
	if err != nil {
		return out.Network, c.gone(err, func() (bool, error) {
			list, err := c.ListNetworks(ctx, serviceID)
			return slices.ContainsFunc(list, func(n Network) bool { return int(n.ID) == id }), err
		})
	}
	return out.Network, nil
}

// CreateNetwork creates a private network and returns its ID. The service
// runs one network create at a time.
func (c *Client) CreateNetwork(ctx context.Context, serviceID int, r CreateNetworkRequest) (int, error) {
	op, err := c.post(ctx, svc(serviceID)+"/private-networks", r)
	if err != nil {
		return 0, err
	}
	if op.NetworkID == nil {
		return 0, errors.New("togglebox: network create returned no network_id")
	}
	return int(*op.NetworkID), nil
}

// SetNetworkDNS replaces the DNS servers (space-separated).
func (c *Client) SetNetworkDNS(ctx context.Context, serviceID, id int, dns string) error {
	_, err := c.post(ctx, netPath(serviceID, id)+"/dns", map[string]any{"dns": dns})
	return err
}

// SetNetworkMethod sets the guest addressing method: static, dhcp or skip.
func (c *Client) SetNetworkMethod(ctx context.Context, serviceID, id int, method string) error {
	_, err := c.post(ctx, netPath(serviceID, id)+"/method", map[string]any{"method": method})
	return err
}

// DeleteNetwork deletes a private network. It is refused while a NIC or a
// floating IP still uses it.
func (c *Client) DeleteNetwork(ctx context.Context, serviceID, id int) error {
	_, err := c.post(ctx, netPath(serviceID, id)+"/delete", nil)
	return err
}
