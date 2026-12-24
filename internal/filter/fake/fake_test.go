package fake

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"relnet/internal/filter"
)

// The fake keeps M5's forwarding fields (Dst, Internet) and copies what it
// records.
func TestRecordsForwardRules(t *testing.T) {
	var f Filter
	self := netip.MustParseAddr("100.64.0.1")
	rules := []filter.Rule{
		{Src: netip.MustParseAddr("100.64.0.2"), Ports: []uint16{5432}, Dst: netip.MustParsePrefix("10.20.0.5/32")},
		{Src: netip.MustParseAddr("100.64.0.3"), All: true, Internet: true},
		{Src: netip.MustParseAddr("100.64.0.4"), Ports: []uint16{22}},
	}
	if err := f.Set(self, rules); err != nil {
		t.Fatal(err)
	}
	rules[0].Ports[0] = 1
	last, ok := f.Last()
	if !ok || len(last.Rules) != 3 || last.Rules[0].Ports[0] != 5432 ||
		last.Rules[0].Dst != netip.MustParsePrefix("10.20.0.5/32") || !last.Rules[1].Internet || last.Rules[2].Dst.IsValid() {
		t.Fatalf("recorded %+v", last)
	}
	f.Err = errors.New("boom")
	if err := f.Set(self, nil); err == nil || len(f.Calls()) != 2 {
		t.Fatal("Err not returned or call not recorded")
	}
}

// M6: SetSelf records both addresses; Set records Self6 with V4 only;
// LANIngress records copies and its remove func.
func TestSetSelfAndLANIngress(t *testing.T) {
	var f Filter
	self := filter.Self{V4: netip.MustParseAddr("100.64.0.1"), V6: netip.MustParseAddr("fd8a:1b2c:3d4e:7::6440:1")}
	if err := f.SetSelf(self, []filter.Rule{{Src: netip.MustParseAddr("fd8a:1b2c:3d4e:7::6440:2"), Ports: []uint16{22}}}); err != nil {
		t.Fatal(err)
	}
	last, _ := f.Last()
	if last.Self != self.V4 || last.Self6 != self || last.Rules[0].Src.Is4() {
		t.Fatalf("SetSelf recorded %+v", last)
	}
	_ = f.Set(self.V4, nil)
	if last, _ = f.Last(); last.Self6.V6.IsValid() || last.Self6.V4 != self.V4 {
		t.Fatalf("Set recorded %+v", last)
	}

	var l LANIngress
	li, remove, err := l.New()(context.Background(), nil, "relnet0", nil)
	if err != nil {
		t.Fatal(err)
	}
	rules := []filter.Rule{{FromLAN: true, SrcPrefix: netip.MustParsePrefix("10.20.0.7/32"), Src: netip.MustParseAddr("100.64.0.3"), Ports: []uint16{514}}}
	if err := li.Set(rules); err != nil {
		t.Fatal(err)
	}
	rules[0].Ports[0] = 1
	l.Err = errors.New("boom")
	if err := li.Set(nil); err == nil {
		t.Fatal("Err not returned")
	}
	if s := l.Sets(); len(s) != 2 || s[0][0].Ports[0] != 514 || !s[0][0].FromLAN {
		t.Fatalf("sets %+v", s)
	}
	if l.Removed() {
		t.Fatal("removed before remove")
	}
	_ = remove()
	if !l.Removed() {
		t.Fatal("remove not recorded")
	}
}

// M7: Site records its rules (copied, with SrcPrefix/DstPrefix/KeepSrc)
// and the MSS clamp; the remove func is reported; Err is returned.
func TestSite(t *testing.T) {
	var s Site
	site, remove, err := s.New()(context.Background(), nil, "relnet0", nil)
	if err != nil {
		t.Fatal(err)
	}
	in := []filter.Rule{{Src: netip.MustParseAddr("100.64.0.2"), SrcPrefix: netip.MustParsePrefix("10.1.0.0/24"),
		Dst: netip.MustParsePrefix("10.2.0.0/24"), Ports: []uint16{443}, KeepSrc: true,
		DstPrefix: netip.MustParsePrefix("10.2.0.0/24")}}
	if err := site.Set(in, true); err != nil {
		t.Fatal(err)
	}
	in[0].Ports[0] = 1
	got := s.Sets()
	if len(got) != 1 || !got[0].ClampMSS || got[0].Rules[0].Ports[0] != 443 || !got[0].Rules[0].KeepSrc ||
		got[0].Rules[0].SrcPrefix != netip.MustParsePrefix("10.1.0.0/24") {
		t.Fatalf("sets %+v", got)
	}
	s.Err = errors.New("boom")
	if err := site.Set(nil, false); err == nil || len(s.Sets()) != 2 {
		t.Fatal("Err ignored or call not recorded")
	}
	if s.Removed() {
		t.Fatal("removed before remove")
	}
	_ = remove()
	if !s.Removed() {
		t.Fatal("remove not recorded")
	}
}
