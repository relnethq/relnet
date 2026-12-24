package control_test

import (
	"context"
	"testing"

	"relnet/internal/control"
)

// With SingleNetwork (what `relnet control` runs), the first network is
// created and any other is refused with 409 network_limit; deleting it
// frees the slot again.
func TestSingleNetwork(t *testing.T) {
	e := newEnv(t, func(c *control.Config) { c.SingleNetwork = true })
	ctx := context.Background()
	if _, err := e.admin.CreateNetwork(ctx, "lab"); err != nil {
		t.Fatalf("first network: %v", err)
	}
	_, err := e.admin.CreateNetwork(ctx, "prod")
	wantCode(t, err, "network_limit")
	// Same name: still the limit, not a name conflict.
	_, err = e.admin.CreateNetwork(ctx, "lab")
	wantCode(t, err, "network_limit")
	if err := e.admin.DeleteNetwork(ctx, "lab"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.admin.CreateNetwork(ctx, "prod"); err != nil {
		t.Fatalf("after delete: %v", err)
	}
}
