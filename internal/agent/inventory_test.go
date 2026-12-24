package agent

// M7 F0 (PROTOCOL-M7 "Inventario"): what the agent reports in register
// and its first PATCH /v1/self.

import (
	"encoding/json"
	"testing"
	"time"

	"relnet/internal/buildinfo"
	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
)

func TestM7RegisterInventory(t *testing.T) {
	for _, c := range []struct {
		name string
		o    func(string) Options
		snat *bool
	}{
		{"plain node: no snat_routes", func(u string) Options { return Options{ControlURL: u, AuthKey: "rla_x"} }, nil},
		{"router (M6 options: SNAT)", routerOpts, func() *bool { b := true; return &b }()},
		{"router keeping the source", func(u string) Options { o := routerOpts(u); o.SNAT = false; return o },
			func() *bool { b := false; return &b }()},
		{"router, new flag only", func(u string) Options { o := routerOpts(u); o.SNAT, o.SNATSubnetRoutes = false, true; return o },
			func() *bool { b := true; return &b }()},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newStub(t)
			newNode(t, c.o(s.hs.URL)).start(fake.New(epoch), withSysInfo(func() string { return "linux/amd64 · Test 1 · 6.8.0" }),
				withForwarder(newLoggingForwarder(&events{})))
			eventually(t, 2*time.Second, "registered", func() bool { return s.node().PublicKey != "" })
			s.mu.Lock()
			body := s.registers[0]
			s.mu.Unlock()
			var reg cc.RegisterRequest
			if err := json.Unmarshal([]byte(body), &reg); err != nil {
				t.Fatal(err)
			}
			if reg.AgentVersion != buildinfo.Version() || reg.OS != "linux/amd64 · Test 1 · 6.8.0" {
				t.Fatalf("register version %q os %q", reg.AgentVersion, reg.OS)
			}
			if (reg.SNATRoutes == nil) != (c.snat == nil) || (c.snat != nil && *reg.SNATRoutes != *c.snat) {
				t.Fatalf("snat_routes %v, want %v", reg.SNATRoutes, c.snat)
			}
		})
	}
}
