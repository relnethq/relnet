package e2e

import (
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// M2b access (+ A2 + B2 + C2): grants are enforced by the dataplane, are
// one-way, and expiry/revocation cut open connections, also when the
// control server is unreachable (local fail-closed timers).

const grantTTL = 2 * time.Minute

// grantsLab is a network under policy grants with nodes a and b, a serving
// 8080 and 22, b serving 8080, and the grant node:b → node:a:[8080].
func grantsLab(t *testing.T) (e *env, a, b *node, acc *cc.Access) {
	t.Helper()
	e = newControl(t)
	e.network("lab", "grants")
	key := e.authKey("lab")
	a, b = e.up("a", key), e.up("b", key)
	a.listen(8080)
	a.listen(22)
	b.listen(8080)
	acc = e.grant("lab", cc.AccessCreate{Subject: "node:b", Target: "node:a", Ports: []int{8080}, TTL: "2m"})
	return e, a, b, acc
}

// TestM2bGrantPorts: b→a:8080 is allowed, b→a:22 is not, and the grant
// does not let a open connections to b.
func TestM2bGrantPorts(t *testing.T) {
	_, a, b, _ := grantsLab(t)
	b.connect(a, 8080)
	b.blocked(a, 22)
	a.blocked(b, 8080)
}

// TestM2bExpiryCutsOpenConnection: when the grant expires (shared fake
// clock + sweep) the open connection is cut and new ones fail.
func TestM2bExpiryCutsOpenConnection(t *testing.T) {
	e, a, b, _ := grantsLab(t)
	conn := b.connect(a, 8080)
	e.clk.Advance(grantTTL + time.Second)
	e.sweep()
	waitCut(t, conn, "grant expiry")
	b.eventuallyBlocked(a, 8080)
}

// TestM2bRevokeCutsOpenConnection: revoking the grant cuts the open
// connection and new ones fail.
func TestM2bRevokeCutsOpenConnection(t *testing.T) {
	e, a, b, acc := grantsLab(t)
	conn := b.connect(a, 8080)
	e.revoke("lab", acc.ID)
	waitCut(t, conn, "revoke")
	b.eventuallyBlocked(a, 8080)
}

// TestM2bLocalExpiryWithControlDown: with the control server unreachable,
// the agents still drop the grant when it expires (local timers on the
// shared clock and filter rule expiry), so nothing depends on the server
// to fail closed.
func TestM2bLocalExpiryWithControlDown(t *testing.T) {
	e, a, b, _ := grantsLab(t)
	conn := b.connect(a, 8080)
	e.setDown(true)
	e.clk.Advance(grantTTL + time.Second)
	waitCut(t, conn, "local expiry, control down")
	b.eventuallyBlocked(a, 8080)
}

// TestM2bJoinKeySeesOnlyTarget: an identity (agent:bot) that joins with an
// access join key reaches only its target on the granted port, even in an
// open network where the other nodes form a full mesh (P2).
func TestM2bJoinKeySeesOnlyTarget(t *testing.T) {
	e := newControl(t)
	e.network("lab", "open")
	key := e.authKey("lab")
	a, c := e.up("a", key), e.up("c", key)
	a.listen(8080)
	a.listen(22)
	c.listen(8080)
	acc := e.grant("lab", cc.AccessCreate{Subject: "agent:bot", Target: "node:a", Ports: []int{8080}, TTL: "1h"})
	if acc.JoinKey == "" {
		t.Fatal("identity grant returned no join_key")
	}
	bot := e.up("", acc.JoinKey)
	bot.name = "bot"

	c.connect(a, 22) // the open mesh between normal nodes is untouched
	bot.connect(a, 8080)
	bot.blocked(a, 22)
	bot.blocked(c, 8080)
	if len(acc.TargetIPs) != 1 || acc.TargetIPs[0] != a.IP().String() {
		t.Errorf("access target_ips %v, want [%s]", acc.TargetIPs, a.IP())
	}
}
