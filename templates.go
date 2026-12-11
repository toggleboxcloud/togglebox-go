package togglebox

import (
	"context"
	"net/http"
)

// Template is one entry of the VM template catalog.
type Template struct {
	ID       Int    `json:"id"`
	Name     string `json:"name"`     // e.g. "Dallas - AlmaLinux 10"
	Location string `json:"location"` // e.g. "Dallas"
	Type     string `json:"type"`     // OS, CP, ...
}

// ListTemplates returns the templates a VM can be created from.
func (c *Client) ListTemplates(ctx context.Context, serviceID int) ([]Template, error) {
	var out struct {
		Selector struct {
			Templates []Template `json:"templates"`
		} `json:"selector"`
	}
	err := c.do(ctx, http.MethodGet, svc(serviceID)+"/template-selector", nil, nil, &out)
	return out.Selector.Templates, err
}
