package togglebox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// SGRule is one security group rule, in the shape the API accepts.
type SGRule struct {
	Direction string `json:"direction"`           // inbound or outbound
	Protocol  string `json:"protocol"`            // TCP, UDP, ALL, ICMP, ICMPv6, IPSEC
	Source    string `json:"source,omitempty"`    // IP, CIDR or first-last range; empty is any
	Port      string `json:"port,omitempty"`      // "22" or "1000:2000"; TCP and UDP only
	ICMPType  *int   `json:"icmp_type,omitempty"` // ICMP and ICMPv6 only
}

// SecurityGroup is a security group and its rules.
//
// The detail route does not return a rule's source, so Rules read back with
// Source empty whatever was written.
type SecurityGroup struct {
	ID           Int      `json:"id"`
	Name         string   `json:"name"`
	Rules        []SGRule `json:"-"`
	GroupVersion Int      `json:"group_version"`
	RulesVersion Int      `json:"rules_version"`
}

func (g *SecurityGroup) UnmarshalJSON(b []byte) error {
	type plain SecurityGroup
	var raw struct {
		plain
		Rules []struct {
			Protocol string `json:"protocol"`
			RuleType string `json:"rule_type"`
			Range    string `json:"range"`
			ICMPType string `json:"icmp_type"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	*g = SecurityGroup(raw.plain)
	for _, r := range raw.Rules {
		rule := SGRule{Direction: strings.ToLower(r.RuleType), Protocol: r.Protocol, Port: r.Range}
		if n, err := strconv.Atoi(r.ICMPType); err == nil {
			rule.ICMPType = &n
		}
		g.Rules = append(g.Rules, rule)
	}
	return nil
}

func sgPath(serviceID, id int) string {
	return svc(serviceID) + "/security-group/" + strconv.Itoa(id)
}

type sgCollection struct {
	Groups            []SecurityGroup `json:"security_groups"`
	CollectionVersion Int             `json:"collection_version"`
}

func (c *Client) sgList(ctx context.Context, serviceID int) (sgCollection, error) {
	var out sgCollection
	err := c.do(ctx, http.MethodGet, svc(serviceID)+"/security-groups", nil, nil, &out)
	return out, err
}

// ListSecurityGroups returns the service's security groups without rules.
func (c *Client) ListSecurityGroups(ctx context.Context, serviceID int) ([]SecurityGroup, error) {
	out, err := c.sgList(ctx, serviceID)
	return out.Groups, err
}

// GetSecurityGroup reads one group with its rules, or returns ErrNotFound.
func (c *Client) GetSecurityGroup(ctx context.Context, serviceID, id int) (SecurityGroup, error) {
	var out struct {
		Group SecurityGroup `json:"security_group"`
	}
	err := c.do(ctx, http.MethodGet, sgPath(serviceID, id), nil, nil, &out)
	if err != nil {
		return out.Group, c.gone(err, func() (bool, error) {
			list, err := c.ListSecurityGroups(ctx, serviceID)
			return slices.ContainsFunc(list, func(g SecurityGroup) bool { return int(g.ID) == id }), err
		})
	}
	return out.Group, nil
}

// sgPost sends a version-checked change. The API can answer "indeterminate"
// for a change that did apply, so that outcome is left to the caller to settle
// with a read: it returns indeterminate true and no error.
func (c *Client) sgPost(ctx context.Context, path string, body map[string]any) (indeterminate bool, err error) {
	body["idempotency_key"] = NewKey()
	op, err := c.post(ctx, path, body)
	if err != nil && op.Outcome == "indeterminate" {
		return true, nil
	}
	return false, err
}

// SameRules reports whether two rule sets match, ignoring order and Source
// (which reads cannot return).
func SameRules(a, b []SGRule) bool {
	key := func(rules []SGRule) string {
		keys := make([]string, len(rules))
		for i, r := range rules {
			icmp := ""
			if r.ICMPType != nil {
				icmp = strconv.Itoa(*r.ICMPType)
			}
			keys[i] = strings.Join([]string{strings.ToLower(r.Direction), strings.ToUpper(r.Protocol), r.Port, icmp}, "|")
		}
		sort.Strings(keys)
		return strings.Join(keys, "\n")
	}
	return key(a) == key(b)
}

// CreateSecurityGroup creates a group and returns it.
func (c *Client) CreateSecurityGroup(ctx context.Context, serviceID int, name string, rules []SGRule) (SecurityGroup, error) {
	before, err := c.sgList(ctx, serviceID)
	if err != nil {
		return SecurityGroup{}, err
	}
	if rules == nil {
		rules = []SGRule{}
	}
	if _, err := c.sgPost(ctx, svc(serviceID)+"/security-groups", map[string]any{
		"name": name, "rules": rules, "expected_collection_version": before.CollectionVersion,
	}); err != nil {
		return SecurityGroup{}, err
	}
	after, err := c.ListSecurityGroups(ctx, serviceID)
	if err != nil {
		return SecurityGroup{}, err
	}
	for _, g := range after {
		if g.Name == name && !slices.ContainsFunc(before.Groups, func(b SecurityGroup) bool { return b.ID == g.ID }) {
			return c.GetSecurityGroup(ctx, serviceID, int(g.ID))
		}
	}
	return SecurityGroup{}, errors.New("togglebox: security group create did not produce a group named " + name)
}

// UpdateSecurityGroupRules replaces the group's whole rule set.
func (c *Client) UpdateSecurityGroupRules(ctx context.Context, serviceID, id int, rules []SGRule) error {
	g, err := c.GetSecurityGroup(ctx, serviceID, id)
	if err != nil {
		return err
	}
	if rules == nil {
		rules = []SGRule{}
	}
	unsure, err := c.sgPost(ctx, sgPath(serviceID, id)+"/update", map[string]any{
		"rules": rules, "expected_group_version": g.GroupVersion, "desired_rules_version": g.RulesVersion,
	})
	if err != nil || !unsure {
		return err
	}
	now, err := c.GetSecurityGroup(ctx, serviceID, id)
	if err != nil {
		return err
	}
	if now.RulesVersion == g.RulesVersion || !SameRules(now.Rules, rules) {
		return errors.New("togglebox: security group update was not applied")
	}
	return nil
}

// RenameSecurityGroup renames a group.
func (c *Client) RenameSecurityGroup(ctx context.Context, serviceID, id int, name string) error {
	g, err := c.GetSecurityGroup(ctx, serviceID, id)
	if err != nil {
		return err
	}
	unsure, err := c.sgPost(ctx, sgPath(serviceID, id)+"/rename", map[string]any{"name": name, "expected_group_version": g.GroupVersion})
	if err != nil || !unsure {
		return err
	}
	if now, err := c.GetSecurityGroup(ctx, serviceID, id); err != nil || now.Name != name {
		return errors.Join(errors.New("togglebox: security group rename was not applied"), err)
	}
	return nil
}

// DeleteSecurityGroup deletes a group.
func (c *Client) DeleteSecurityGroup(ctx context.Context, serviceID, id int) error {
	g, err := c.GetSecurityGroup(ctx, serviceID, id)
	if err != nil {
		return err
	}
	unsure, err := c.sgPost(ctx, sgPath(serviceID, id)+"/delete", map[string]any{"expected_group_version": g.GroupVersion})
	if err != nil || !unsure {
		return err
	}
	if _, err := c.GetSecurityGroup(ctx, serviceID, id); !errors.Is(err, ErrNotFound) {
		return errors.Join(errors.New("togglebox: security group delete was not applied"), err)
	}
	return nil
}

// versionMap is ID -> version. PHP sends a list when the IDs happen to run 0..n.
type versionMap map[string]Int

func (m *versionMap) UnmarshalJSON(b []byte) error {
	*m = versionMap{}
	if len(b) > 0 && b[0] == '[' {
		var list []Int
		if err := json.Unmarshal(b, &list); err != nil {
			return err
		}
		for i, v := range list {
			(*m)[strconv.Itoa(i)] = v
		}
		return nil
	}
	return json.Unmarshal(b, (*map[string]Int)(m))
}

// vmSecurityGroups is the per-VM attachment read.
type vmSecurityGroups struct {
	GroupVersions      versionMap `json:"group_versions"`
	AttachmentVersions versionMap `json:"attachment_versions"`
}

// SetVMSecurityGroup attaches (or, with attach false, detaches) a group on one
// NIC of a VM. Read the result from the VM's NIC.SecurityGroups.
func (c *Client) SetVMSecurityGroup(ctx context.Context, serviceID, vmID, nicID, sgID int, attach bool) (Operation, error) {
	var cur vmSecurityGroups
	base := vmPath(serviceID, vmID) + "/security-groups"
	if err := c.do(ctx, http.MethodGet, base, nil, nil, &cur); err != nil {
		return Operation{}, err
	}
	action := "/detach"
	if attach {
		action = "/attach"
	}
	return c.post(ctx, base+action, map[string]any{
		"sg_id": sgID, "nic_id": nicID, "idempotency_key": NewKey(),
		"expected_group_version":      cur.GroupVersions[strconv.Itoa(sgID)],
		"expected_attachment_version": cur.AttachmentVersions[strconv.Itoa(nicID)],
	})
}
