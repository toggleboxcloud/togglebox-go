# togglebox-go

Go client for the ToggleBox User API. It covers what the
[Fleeting plugin](https://github.com/toggleboxcloud/fleeting-plugin-togglebox)
and the [Terraform provider](https://github.com/toggleboxcloud/terraform-provider-togglebox)
call: VMs (list, read, create, destroy, power, hostname, resize, tags, disks,
backup schedule), templates, private networks, volumes, SSH keys, floating IPs
and security groups, plus polling of queued operations. It has no dependencies
outside the standard library.

Create a personal access token (`tbpat_...`) at
<https://manage.togglebox.com/userapi&action=tokens>. The API reference is at
<https://manage.togglebox.com/userapi>. The client calls
`https://manage.togglebox.com` unless `BaseURL` is set.

```go
c := &togglebox.Client{Token: os.Getenv("TOGGLEBOX_API_TOKEN")}

op, err := c.CreateVM(ctx, serviceID, togglebox.CreateVMRequest{
	TemplateID:     288, // your ID for "Dallas - Debian 12", from c.ListTemplates
	Hostname:       "worker-1",
	CPU:            2,
	Memory:         4, // GB
	SSHKey:         "ssh-ed25519 AAAA...",
	ExternalRef:    "myfleet",
	IdempotencyKey: "myfleet:worker-1",
})
if err != nil {
	return err
}
st, err := c.WaitOperation(ctx, serviceID, op, 5*time.Second)
if err != nil {
	return err
}
id := int(st.DestinationVMID)
vm, err := c.GetVM(ctx, serviceID, id)
if err != nil {
	return err
}
_, err = c.DestroyVM(ctx, serviceID, id, vm.Name, "myfleet", "myfleet:destroy:worker-1")
return err
```

Template IDs change when ToggleBox publishes a new build. `ListTemplates`
returns the current ones; the same list from a shell:

```shell
curl -sS -H "Authorization: Bearer $TOGGLEBOX_API_TOKEN" \
  https://manage.togglebox.com/api/service/1234/template-selector \
  | jq -r '.selector.templates[] | "\(.id)\t\(.name)"'
```

Things to know:

- **Refusals are `*togglebox.Error`.** Most arrive as HTTP 200 with
  `status:false`, so branch on `Code` (`quota_exceeded`, `owner_mismatch`,
  `rate_limited`, ...). Any other error is a transport failure with an unknown
  outcome.
- **Always send an idempotency key on create.** Repeating a create with the
  same key returns the same operation. Without a key a retry makes a second VM.
- **Destroy is guarded.** It needs the VM's current name, and with
  `expectedRef` set the API refuses a VM that does not carry that reference.

- **A missing object is `togglebox.ErrNotFound`.** The API has no not-found
  code, so a refused read is checked against a list of the same family before
  it is called missing. A destroyed VM also counts.
- **`Settle` waits for whatever a mutation returned**: nothing for a direct
  action, the right status route for a queued one.

`go test ./...` runs against a local fake server. `TestIntegrationFamilies`
runs against a real service when `TOGGLEBOX_API_TOKEN`, `TOGGLEBOX_SERVICE_ID`
and `TOGGLEBOX_VNET_TEMPLATE_ID` are set; it creates and removes one SSH key,
security group, volume, private network and floating IP, and no VM.

## Releasing

A release is an annotated `vX.Y.Z` or `vX.Y.Z-beta.N` tag pushed from `main`:

```shell
git tag -a v0.2.0 -m "v0.2.0" && git push origin v0.2.0
```

CI tests the tag and creates the GitHub release; a tag containing `-` becomes
a prerelease. Tags are never moved or reused, because the Go module proxy
caches them. A bad release is fixed by the next tag. The Fleeting plugin and
the Terraform provider pin this module in `go.mod`, so release here first.

## License

MIT
