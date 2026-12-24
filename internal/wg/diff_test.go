package wg

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func key(b byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = b
	}
	return k
}

func hexKey(b byte) string {
	return strings.Repeat(string("0123456789abcdef"[b>>4])+string("0123456789abcdef"[b&0xf]), 32)
}

func pfx(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

var (
	ep1 = netip.MustParseAddrPort("192.0.2.1:51820")
	ep2 = netip.MustParseAddrPort("192.0.2.2:51820")
	ep3 = netip.MustParseAddrPort("198.51.100.7:4000")
)

func baseConfig() Config {
	return Config{
		PrivateKey: key(0xaa),
		ListenPort: 51820,
		Peers: []Peer{
			{PublicKey: key(0x02), Endpoint: ep2, AllowedIPs: pfx("100.64.0.2/32"), Keepalive: 25 * time.Second},
			{PublicKey: key(0x01), Endpoint: ep1, AllowedIPs: pfx("100.64.0.1/32"), Keepalive: 25 * time.Second},
		},
	}
}

func TestUAPIGoldenFirstApply(t *testing.T) {
	c := baseConfig()
	got := uapiSet(c, computeDelta(nil, c))
	want := "private_key=" + hexKey(0xaa) + "\n" +
		"listen_port=51820\n" +
		"public_key=" + hexKey(0x01) + "\n" +
		"endpoint=192.0.2.1:51820\n" +
		"persistent_keepalive_interval=25\n" +
		"replace_allowed_ips=true\n" +
		"allowed_ip=100.64.0.1/32\n" +
		"public_key=" + hexKey(0x02) + "\n" +
		"endpoint=192.0.2.2:51820\n" +
		"persistent_keepalive_interval=25\n" +
		"replace_allowed_ips=true\n" +
		"allowed_ip=100.64.0.2/32\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if strings.Contains(got, "replace_peers") {
		t.Fatal("replace_peers must never be used")
	}
}

func TestUAPIGoldenAddRemoveChange(t *testing.T) {
	prev := baseConfig()
	next := baseConfig()
	// peer 1 removed, peer 2 gets a new allowed IP (endpoint unchanged),
	// peer 3 added without endpoint and without keepalive.
	next.Peers = []Peer{
		{PublicKey: key(0x02), Endpoint: ep2, AllowedIPs: pfx("100.64.0.9/32", "100.64.0.2/32"), Keepalive: 25 * time.Second},
		{PublicKey: key(0x03), AllowedIPs: pfx("100.64.0.3/32")},
	}
	got := uapiSet(next, computeDelta(&prev, next))
	want := "public_key=" + hexKey(0x01) + "\n" +
		"remove=true\n" +
		"public_key=" + hexKey(0x02) + "\n" +
		"replace_allowed_ips=true\n" +
		"allowed_ip=100.64.0.2/32\n" +
		"allowed_ip=100.64.0.9/32\n" +
		"public_key=" + hexKey(0x03) + "\n" +
		"replace_allowed_ips=true\n" +
		"allowed_ip=100.64.0.3/32\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestUAPIEndpointOnlyWhenChanged(t *testing.T) {
	prev := baseConfig()
	next := baseConfig()
	next.Peers[1].Endpoint = ep3              // peer 1: new endpoint
	next.Peers[0].Endpoint = netip.AddrPort{} // peer 2: endpoint now unknown → leave the device's one
	next.Peers[0].Keepalive = 0               // keepalive off must be sent explicitly
	got := uapiSet(next, computeDelta(&prev, next))
	want := "public_key=" + hexKey(0x01) + "\n" +
		"endpoint=198.51.100.7:4000\n" +
		"public_key=" + hexKey(0x02) + "\n" +
		"persistent_keepalive_interval=0\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestUAPINoChangeIsEmpty(t *testing.T) {
	prev := baseConfig()
	next := baseConfig()
	// Reordered peers and allowed IPs are not a change.
	next.Peers[0], next.Peers[1] = next.Peers[1], next.Peers[0]
	d := computeDelta(&prev, next)
	if !d.empty() {
		t.Fatalf("expected empty delta, got %+v (%q)", d, uapiSet(next, d))
	}
}

func TestUAPIDeviceChanges(t *testing.T) {
	prev := baseConfig()
	next := baseConfig()
	next.ListenPort = 4242
	got := uapiSet(next, computeDelta(&prev, next))
	if got != "listen_port=4242\n" {
		t.Fatalf("got %q", got)
	}
}

func TestValidate(t *testing.T) {
	bad := []func(*Config){
		func(c *Config) { c.ListenPort = 70000 },
		func(c *Config) { c.Peers[1].PublicKey = c.Peers[0].PublicKey },
		func(c *Config) { c.Peers[0].PublicKey = [32]byte{} },
		func(c *Config) { c.Peers[0].Endpoint = netip.MustParseAddrPort("0.0.0.0:1") },
		func(c *Config) { c.Peers[0].AllowedIPs = pfx("100.64.0.2/24") },
		func(c *Config) { c.Peers[0].Keepalive = -time.Second },
	}
	for i, mut := range bad {
		c := baseConfig()
		mut(&c)
		if err := validate(c); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}
	if err := validate(baseConfig()); err != nil {
		t.Fatal(err)
	}
}

func TestParseUAPIGetSkipsPrivateKey(t *testing.T) {
	in := "private_key=" + hexKey(0xaa) + "\nlisten_port=51820\n" +
		"public_key=" + hexKey(0x01) + "\npreshared_key=" + hexKey(0) + "\nprotocol_version=1\n" +
		"endpoint=192.0.2.1:51820\nlast_handshake_time_sec=1700000000\nlast_handshake_time_nsec=5\n" +
		"tx_bytes=10\nrx_bytes=20\npersistent_keepalive_interval=25\nallowed_ip=100.64.0.1/32\n" +
		"public_key=" + hexKey(0x02) + "\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n" +
		"errno=0\n"
	ps, err := parseUAPIGet(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 2 {
		t.Fatalf("got %d peers", len(ps))
	}
	p := ps[0]
	if p.PublicKey != key(1) || p.Endpoint != ep1 || p.LastHandshake != time.Unix(1700000000, 5) ||
		p.TxBytes != 10 || p.RxBytes != 20 || p.Keepalive != 25*time.Second || len(p.AllowedIPs) != 1 {
		t.Fatalf("bad peer %+v", p)
	}
	if !ps[1].LastHandshake.IsZero() {
		t.Fatal("zero handshake must stay zero")
	}
}
