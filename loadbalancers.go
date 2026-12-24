package togglebox

import (
	"context"
	"errors"
	"net/url"
	"regexp"
)

type LoadBalancerOffer struct {
	TemplateID Int    `json:"template_id"`
	Region     string `json:"region"`
	Release    string `json:"release_id"`
}

type LoadBalancerCreate struct {
	TemplateID  Int                `json:"template_id"`
	Tier        string             `json:"managed_loadbalancer_tier"`
	Label       string             `json:"managed_hostname_label"`
	NetworkID   int                `json:"customer_private_vnet_id"`
	Members     int                `json:"managed_loadbalancer_member_count"`
	ExternalRef string             `json:"external_ref"`
	Desired     LoadBalancerConfig `json:"desired_state"`
}

type LoadBalancerConfig struct {
	Generation int                   `json:"g,omitempty"`
	Balance    string                `json:"bal"`
	Sticky     int                   `json:"st"`
	Health     LoadBalancerHealth    `json:"hc"`
	Rules      []LoadBalancerRule    `json:"fr"`
	Allow      []string              `json:"al"`
	Backends   []LoadBalancerBackend `json:"be"`
}

type LoadBalancerHealth struct {
	Protocol   string  `json:"pr"`
	Port       int     `json:"po"`
	Path       string  `json:"pa"`
	IntervalMS int     `json:"iv"`
	Rise       int     `json:"ri"`
	Fall       int     `json:"fa"`
	Host       *string `json:"ho"`
}

type LoadBalancerRule struct {
	Port           int    `json:"ep"`
	Protocol       string `json:"pr"`
	TargetPort     int    `json:"tp"`
	TargetProtocol string `json:"tpr"`
	Redirect       int    `json:"re"`
	Proxy          int    `json:"pp"`
	WAF            int    `json:"w"`
}

type LoadBalancerBackend struct {
	ID     int    `json:"b"`
	VMID   int    `json:"id"`
	IP     string `json:"ip"`
	Weight int    `json:"w"`
	Backup int    `json:"bk"`
}

type LoadBalancer struct {
	ExternalRef     string             `json:"external_ref"`
	Desired         LoadBalancerConfig `json:"desired"`
	LastApplyFailed bool               `json:"last_apply_failed"`
	Observed        *struct {
		Generation Int    `json:"generation"`
		Serving    bool   `json:"loadbalancer_serving"`
		Backends   string `json:"backends"`
	} `json:"observed"`
}

type LoadBalancerHA struct {
	Members      int    `json:"member_count"`
	Address      string `json:"service_address"`
	FloatingIPv4 string `json:"floating_ipv4"`
}

func (c *Client) LoadBalancerOffers(ctx context.Context, serviceID int) ([]LoadBalancerOffer, error) {
	var out struct {
		Status bool                `json:"status"`
		Offers []LoadBalancerOffer `json:"offers"`
	}
	err := c.do(ctx, "GET", svc(serviceID)+"/managed-create-options", url.Values{"kind": {"loadbalancer"}}, nil, &out)
	if err == nil && (!out.Status || out.Offers == nil) {
		err = errors.New("togglebox: missing load balancer offers")
	}
	return out.Offers, err
}

var managedKey = regexp.MustCompile(`^[A-Za-z0-9._:-]{8,128}$`)

func (c *Client) managedPost(ctx context.Context, path, key string, body any) (Operation, error) {
	var op Operation
	if !managedKey.MatchString(key) {
		return op, errors.New("togglebox: invalid idempotency key")
	}
	err := c.doWithKey(ctx, "POST", path, nil, body, &op, key)
	if err == nil && op.OperationID == "" {
		err = errors.New("togglebox: missing operation handle")
	}
	return op, err
}

func (c *Client) CreateLoadBalancer(ctx context.Context, serviceID int, r LoadBalancerCreate, key string) (Operation, error) {
	return c.managedPost(ctx, svc(serviceID)+"/managed-loadbalancers", key, r)
}

func (c *Client) GetLoadBalancer(ctx context.Context, serviceID, vmID int) (LoadBalancer, error) {
	var out struct {
		LB LoadBalancer `json:"loadbalancer"`
	}
	err := c.do(ctx, "GET", vmPath(serviceID, vmID)+"/managed-loadbalancer", nil, nil, &out)
	return out.LB, err
}

func (c *Client) GetLoadBalancerHA(ctx context.Context, serviceID, vmID int) (LoadBalancerHA, error) {
	var out struct {
		HA LoadBalancerHA `json:"ha"`
	}
	err := c.do(ctx, "GET", vmPath(serviceID, vmID)+"/managed-loadbalancer/ha", nil, nil, &out)
	return out.HA, err
}

func (c *Client) ApplyLoadBalancer(ctx context.Context, serviceID, vmID int, state LoadBalancerConfig, key string) (Operation, error) {
	return c.managedPost(ctx, vmPath(serviceID, vmID)+"/managed-loadbalancer/rules", key, map[string]any{"config_generation": state.Generation, "desired_state": state})
}

func (c *Client) GetManagedOperation(ctx context.Context, serviceID, vmID int, id string) (OperationStatus, error) {
	return c.getOperation(ctx, vmPath(serviceID, vmID), Operation{Operation: "managed_operation", OperationID: id})
}

// ManagedApplication is a registry binding, which can outlive its VM during teardown.
type ManagedApplication struct {
	VMID        Int    `json:"vmid"`
	Application string `json:"application_id"`
	Hostname    string `json:"canonical_hostname"`
}

func (c *Client) ListManagedApplications(ctx context.Context, serviceID int) ([]ManagedApplication, error) {
	var out struct {
		Status       bool                 `json:"status"`
		Applications []ManagedApplication `json:"managed_applications"`
	}
	if err := c.do(ctx, "GET", svc(serviceID)+"/managed-applications", nil, nil, &out); err != nil {
		return nil, err
	}
	if !out.Status || out.Applications == nil {
		return nil, errors.New("togglebox: missing managed application inventory")
	}
	for _, app := range out.Applications {
		if app.Application == "" {
			return nil, errors.New("togglebox: malformed managed application")
		}
	}
	return out.Applications, nil
}
