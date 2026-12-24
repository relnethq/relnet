package agent

import (
	"net/netip"
	"slices"
	"testing"
)

// Audit 1.4 (A1): a compromised control must not route public address
// space of a node through a peer of its choosing with site_routes or
// return_routes. Without -accept-routes: return routes only inside the
// private ranges, site routes only on a subnet router and only private.
func TestAudit14_SiteReturnRoutesNeedOptIn(t *testing.T) {
	big := []string{"1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/3"}
	bigRet := []string{"128.0.0.0/3", "160.0.0.0/5", "192.0.0.0/9", "193.0.0.0/8", "194.0.0.0/7", "196.0.0.0/6", "208.0.0.0/4", "2001:db9::/32"}
	installed := func(id identity, site, ret []string) *desired {
		t.Helper()
		m := v6Map(peer(2, "100.64.0.2", all, all, withIP6, withSiteRoutes(site...), withReturn(ret...)))
		d, err := translate(m, id, now, firstEP)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	public := func(d *desired) []netip.Prefix {
		var out []netip.Prefix
		for _, p := range slices.Concat(d.Routes, d.Config.Peers[0].AllowedIPs) {
			if !insideAny(p, lanRanges) {
				out = append(out, p)
			}
		}
		return out
	}

	t.Run("plain client: nothing public, no site routes", func(t *testing.T) {
		d := installed(tid, append(big, "10.9.0.0/24"), append(bigRet, "10.1.0.0/24", "fd10:1::/64"))
		if p := public(d); len(p) != 0 {
			t.Fatalf("public prefixes installed without -accept-routes: %v", p)
		}
		if len(d.Site) != 0 {
			t.Fatalf("site routes on a node that is not a router: %v", d.Site)
		}
		// The legitimate return routes (private, IPv4 and ULA) stay.
		if want := pfxs("10.1.0.0/24", "fd10:1::/64"); !slices.Equal(d.Return, want) {
			t.Fatalf("return %v, want %v", d.Return, want)
		}
		if len(d.Refused) != len(big)+1+len(bigRet) {
			t.Fatalf("refused %v", d.Refused)
		}
	})
	t.Run("subnet router: private site routes only", func(t *testing.T) {
		id := tid
		id.Router = true
		d := installed(id, append(big, "10.9.0.0/24"), bigRet)
		if p := public(d); len(p) != 0 {
			t.Fatalf("public prefixes installed on a router without -accept-routes: %v", p)
		}
		if want := pfxs("10.9.0.0/24"); !slices.Equal(d.Site, want) {
			t.Fatalf("site %v, want %v", d.Site, want)
		}
	})
	t.Run("-accept-routes: the owner takes the control's routes", func(t *testing.T) {
		id := tid
		id.AcceptRoutes = true
		d := installed(id, []string{"198.18.0.0/24"}, []string{"203.0.114.0/24"})
		if len(d.Refused) != 0 || len(d.Site) != 1 || len(d.Return) != 1 {
			t.Fatalf("site %v return %v refused %v", d.Site, d.Return, d.Refused)
		}
	})
}
