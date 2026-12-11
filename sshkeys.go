package togglebox

import (
	"context"
	"net/http"
)

// SSHKey is a saved public key. The name is its identity.
type SSHKey struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
}

// ListSSHKeys returns the account's saved keys.
func (c *Client) ListSSHKeys(ctx context.Context, serviceID int) ([]SSHKey, error) {
	var out struct {
		Keys []SSHKey `json:"ssh_keys"`
	}
	err := c.do(ctx, http.MethodGet, svc(serviceID)+"/ssh-keys", nil, nil, &out)
	return out.Keys, err
}

// GetSSHKey finds a saved key by name, or returns ErrNotFound.
func (c *Client) GetSSHKey(ctx context.Context, serviceID int, name string) (SSHKey, error) {
	keys, err := c.ListSSHKeys(ctx, serviceID)
	if err != nil {
		return SSHKey{}, err
	}
	for _, k := range keys {
		if k.Name == name {
			return k, nil
		}
	}
	return SSHKey{}, ErrNotFound
}

// AddSSHKey saves a public key.
func (c *Client) AddSSHKey(ctx context.Context, serviceID int, k SSHKey) error {
	_, err := c.post(ctx, svc(serviceID)+"/ssh-keys", k)
	return err
}

// DeleteSSHKey removes a saved key.
func (c *Client) DeleteSSHKey(ctx context.Context, serviceID int, name string) error {
	_, err := c.post(ctx, svc(serviceID)+"/ssh-keys/delete", map[string]any{"name": name})
	return err
}
