package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// M5.1 (docs/PROTOCOL-M51.md): someone taken out of the ACL's members
// loses their SSO machines' access. Without confirmation the change is
// refused (409 members_have_nodes) and the laptop keeps working; with
// ?disable_nodes=true the laptop is disabled and cut within cutWithin,
// while it stays registered; enable is refused until she is a member
// again.
func TestM51DisableExMember(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newM5(t, m5SSO)
	m.network("lab", "grants")
	db := m.up5("db", m.authKey("lab", "db"), m5Opts{})
	db.listen(5432)
	with := m5ACL{
		TagOwners: labTags(),
		Members:   []string{"user:alice@example.com"},
		Rules:     []aclRule{{ID: "alice-db", Src: []string{"user:alice@example.com"}, Dst: []string{"tag:db"}, Ports: []int{5432}}},
	}
	m.putACL("lab", with)
	lap := m.enroll5("laptop", newBrowser(t), m5Opts{})
	conn := lap.connect(db.node, 5432)

	without := with
	without.Members = []string{}
	doc, err := json.Marshal(without)
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.admin.PutACL(ctx, "lab", doc, 0)
	var ae *cc.Error
	if !errors.As(err, &ae) || ae.Code != "members_have_nodes" || len(ae.NodesToDisable) != 1 ||
		ae.NodesToDisable[0].User != "user:alice@example.com" || ae.NodesToDisable[0].Nodes[0].Name != "laptop" {
		t.Fatalf("PUT without confirmation: %v (%+v)", err, ae)
	}
	if echo(conn) != nil {
		t.Fatal("a refused ACL change cut the laptop")
	}

	if _, err := m.admin.PutACLWith(ctx, "lab", doc, 0, true); err != nil {
		t.Fatalf("PUT ?disable_nodes=true: %v", err)
	}
	took := lap.eventuallyUnreachableNode(db.node, 5432, cutWithin)
	t.Logf("laptop lost db:5432 %s after the ACL change", took.Round(time.Millisecond))
	waitCut(t, conn, "laptop → db:5432 after alice left members")
	n, err := m.admin.GetNode(ctx, "lab", "laptop")
	if err != nil || n.Disabled == nil || n.Disabled.Reason != "member_removed" {
		t.Fatalf("laptop: %+v %v", n, err)
	}
	if _, err := m.admin.EnableNode(ctx, "lab", "laptop"); !errors.As(err, &ae) || ae.Code != "not_member" {
		t.Fatalf("enable while not a member: %v", err)
	}
}
