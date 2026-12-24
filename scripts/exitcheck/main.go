// Command exitcheck is the macOS check of the exit-node client,
// run by scripts/check-exit-macos.sh as root on a
// real Mac. It uses relnet's own code: a utun from wg.OpenTUN, the routes
// of netcfg.SetExit and the sockets of sockopt.Bypass. The utun has no
// peer behind it, so whatever the routes send into it is dropped: that is
// how the checks tell "through the exit node" from "direct".
//
//	exitcheck -control host:port [-udp ip:53] [-v6 [ipv6]:port] [-wifi]
//
// Lab tool, not part of the relnet binary.
package main

import (
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"relnet/internal/dnscfg"
	"relnet/internal/execx"
	"relnet/internal/netcfg"
	"relnet/internal/sockopt"
	"relnet/internal/wg"
)

var (
	fails       int
	dnsIntoUtun atomic.Int64
)

func check(name string, ok bool, detail string) {
	res := "PASS"
	if !ok {
		res = "FAIL"
		fails++
	}
	fmt.Printf("%-4s %-62s %s\n", res, name, detail)
}

func info(name, detail string) { fmt.Printf("%-4s %-62s %s\n", "info", name, detail) }

func routeGet(args ...string) (iface string, flags string) {
	out, _ := exec.Command("route", append([]string{"-n", "get"}, args...)...).CombinedOutput()
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "interface:" {
			iface = f[1]
		}
		if len(f) >= 2 && f[0] == "flags:" {
			flags = f[1]
		}
	}
	if iface == "" && flags == "" {
		return "", strings.TrimSpace(string(out))
	}
	return iface, flags
}

func table() []string {
	var out []string
	for _, fam := range []string{"inet", "inet6"} {
		b, _ := exec.Command("netstat", "-rn", "-f", fam).Output()
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			// Cloned host entries (ARP/ND, flag W) and link-local come and go.
			if len(f) < 3 || strings.Contains(f[2], "W") || strings.Contains(l, "fe80:") {
				continue
			}
			out = append(out, l)
		}
	}
	slices.Sort(out)
	return out
}

func dialTCP(addr string, b sockopt.Bypass) (string, error) {
	d := net.Dialer{Timeout: 4 * time.Second, Control: b}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	return c.LocalAddr().String(), nil
}

// dnsUDP sends a DNS query for example.com from a dual-stack socket (like
// pathbind's) and waits for the answer.
func dnsUDP(server string, b sockopt.Bypass, pc net.PacketConn) error {
	if pc == nil {
		lc := net.ListenConfig{Control: b}
		var err error
		if pc, err = lc.ListenPacket(context.Background(), "udp", ":0"); err != nil {
			return err
		}
		defer pc.Close()
	}
	id := make([]byte, 2)
	_, _ = rand.Read(id)
	q := append(id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
	ua, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return err
	}
	if _, err := pc.WriteTo(q, ua); err != nil {
		return err
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		return err
	}
	if n < 2 || buf[0] != id[0] || buf[1] != id[1] {
		return fmt.Errorf("bad answer")
	}
	return nil
}

func globalV6() bool {
	ifs, _ := net.Interfaces()
	for _, ifi := range ifs {
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				ip, _ := netip.AddrFromSlice(n.IP)
				if ip.Is6() && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
					return true
				}
			}
		}
	}
	return false
}

func main() {
	control := flag.String("control", "1.1.1.1:443", "a TCP ip:port reachable from this Mac (your relnet control; an IP: with the exit on, names resolve through the dead utun)")
	udp := flag.String("udp", "1.1.1.1:53", "a DNS server for the UDP check")
	v6 := flag.String("v6", "[2606:4700:4700::1111]:443", "an IPv6 TCP host:port (only if the Mac has global IPv6)")
	wifi := flag.Bool("wifi", false, "pause for a Wi-Fi network change and check again")
	flag.Parse()
	if runtime.GOOS != "darwin" || os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "exitcheck: macOS, as root")
		os.Exit(2)
	}
	ctx := context.Background()
	phys, _ := routeGet("default")
	gw := ""
	if out, err := exec.Command("route", "-n", "get", "default").Output(); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			if f := strings.Fields(l); len(f) == 2 && f[0] == "gateway:" {
				gw = f[1]
			}
		}
	}
	info("default route", fmt.Sprintf("%s via %s", phys, gw))
	bypass := sockopt.New(netcfg.ExitMark)
	check("sockopt.New gives a Bypass", bypass != nil, "")
	before := table()

	tdev, ifname, err := wg.OpenTUN("utun", 1280)
	if err != nil {
		fmt.Fprintln(os.Stderr, "exitcheck: utun:", err)
		os.Exit(1)
	}
	go func() { // drain: nothing behind the utun answers
		bufs := [][]byte{make([]byte, 2048)}
		sizes := []int{0}
		for {
			if _, err := tdev.Read(bufs, sizes, 16); err != nil {
				return
			}
			// DNS to the utun's own address that went INTO the utun
			// instead of being delivered locally (the packet is at the
			// offset passed to Read, 16).
			if p := bufs[0][16 : 16+sizes[0]]; len(p) >= 24 && p[0]>>4 == 4 && p[9] == 17 &&
				[4]byte(p[16:20]) == [4]byte{100, 127, 255, 253} && p[22] == 0 && p[23] == 53 {
				dnsIntoUtun.Add(1)
			}
		}
	}()
	nc := netcfg.New(execx.New())
	must := func(what string, err error) {
		check(what, err == nil, fmt.Sprint(err))
		if err != nil {
			_ = nc.Down(ctx, ifname)
			_ = tdev.Close()
			os.Exit(1)
		}
	}
	must("netcfg Up "+ifname, nc.Up(ctx, ifname, netip.MustParsePrefix("100.127.255.253/32"), 1280))

	// Before: everything direct.
	_, err = dialTCP(*control, nil)
	check("before: plain TCP to "+*control, err == nil, fmt.Sprint(err))

	t0 := time.Now()
	must("SetExit on", nc.SetExit(ctx, ifname, true, netcfg.ExitMark))
	info("SetExit on took", time.Since(t0).String())
	for _, l := range table() {
		if strings.Contains(l, ifname) || strings.Contains(l, "0/1") || strings.Contains(l, "::/1") || strings.Contains(l, "8000::/1") {
			info("table", l)
		}
	}
	i, _ := routeGet("1.1.1.1")
	check("exit on: route get 1.1.1.1 goes to the utun", i == ifname, i)
	if globalV6() {
		i, fl := routeGet("-inet6", "2606:4700:4700::1111")
		check("exit on: route get global IPv6 goes to the utun or is rejected", i == ifname || strings.Contains(fl, "REJECT"), i+" "+fl)
	}
	if gw != "" {
		i, _ = routeGet(gw)
		check("exit on: the LAN gateway stays on "+phys, i == phys, i)
	}
	i, _ = routeGet("-ifscope", phys, "1.1.1.1")
	check("exit on: route get -ifscope "+phys+" 1.1.1.1 (bound sockets)", i == phys, i)
	time.Sleep(time.Second) // configd applies the primary service
	check("exit on: configd primary interface is the utun", primaryInterface() == ifname, primaryInterface())
	info("exit on: default routes", defaultRoutes())

	la, err := dialTCP(*control, bypass)
	check("exit on: TCP to the control WITH Bypass (IP_BOUND_IF)", err == nil, la+" "+fmt.Sprint(err))
	_, err = dialTCP(*control, nil)
	check("exit on: TCP to the control without Bypass is lost in the utun", err != nil, fmt.Sprint(err))
	err = dnsUDP(*udp, bypass, nil)
	check("exit on: dual-stack UDP (pathbind-like) WITH Bypass", err == nil, fmt.Sprint(err))
	err = dnsUDP(*udp, nil, nil)
	check("exit on: UDP without Bypass is lost in the utun", err != nil, fmt.Sprint(err))
	if globalV6() {
		_, err = dialTCP(*v6, nil)
		check("exit on: plain IPv6 TCP is blocked (Q19)", err != nil, fmt.Sprint(err))
		la, err = dialTCP(*v6, bypass)
		check("exit on: IPv6 TCP WITH Bypass (IPV6_BOUND_IF)", err == nil, la+" "+fmt.Sprint(err))
	} else {
		info("IPv6", "no global IPv6 on this Mac: IPv6 checks skipped")
	}

	dnsThroughExit(ctx, ifname)

	if *wifi {
		lc := net.ListenConfig{Control: bypass}
		old, err := lc.ListenPacket(ctx, "udp", ":0")
		if err == nil {
			defer old.Close()
		}
		fmt.Println("\nChange Wi-Fi network now (or Wi-Fi <-> Ethernet), wait until connected, then press Enter.")
		_, _ = fmt.Scanln()
		phys2, _ := routeGet("default")
		info("after the change: default route", phys2)
		i, _ = routeGet("1.1.1.1")
		check("after the change: Internet still to the utun", i == ifname, i)
		check("after the change: configd primary is still the utun", primaryInterface() == ifname, primaryInterface())
		info("after the change: default routes", defaultRoutes())
		_, err = dialTCP(*control, bypass)
		check("after the change: new TCP socket WITH Bypass", err == nil, fmt.Sprint(err))
		err = dnsUDP(*udp, bypass, nil)
		check("after the change: new UDP socket WITH Bypass", err == nil, fmt.Sprint(err))
		if old != nil {
			err = dnsUDP(*udp, nil, old)
			info("after the change: UDP socket bound BEFORE the change", fmt.Sprint(err)+" (relnet keeps this one until restart)")
		}
	}

	must("SetExit off", nc.SetExit(ctx, ifname, false, netcfg.ExitMark))
	i, _ = routeGet("1.1.1.1")
	check("exit off: route get 1.1.1.1 back to "+phys, i == phys, i)
	_, err = dialTCP(*control, nil)
	check("exit off: plain TCP to the control", err == nil, fmt.Sprint(err))

	// On again, then Down as relnet down does (teardown).
	must("SetExit on (again)", nc.SetExit(ctx, ifname, true, netcfg.ExitMark))
	must("netcfg Down (exit on)", nc.Down(ctx, ifname))
	_ = tdev.Close()
	time.Sleep(500 * time.Millisecond)
	after := table()
	var diff []string
	for _, l := range before {
		if !slices.Contains(after, l) {
			diff = append(diff, "- "+l)
		}
	}
	for _, l := range after {
		if !slices.Contains(before, l) {
			diff = append(diff, "+ "+l)
		}
	}
	check("routing table after Down equals before", len(diff) == 0, strings.Join(diff, " | "))
	fmt.Printf("\n%d FAIL\n", fails)
	if fails > 0 {
		os.Exit(1)
	}
}

// primaryInterface is configd's PrimaryInterface (State:/Network/Global/IPv4).
func primaryInterface() string {
	c := exec.Command("scutil")
	c.Stdin = strings.NewReader("show State:/Network/Global/IPv4\n")
	out, _ := c.Output()
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) == 3 && f[0] == "PrimaryInterface" {
			return f[2]
		}
	}
	return ""
}

// defaultRoutes lists the IPv4 default routes (netstat), scoped ones too.
func defaultRoutes() string {
	b, _ := exec.Command("netstat", "-rn", "-f", "inet").Output()
	var d []string
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 4 && f[0] == "default" {
			d = append(d, f[1]+" "+f[2]+" "+f[3])
		}
	}
	return strings.Join(d, " | ")
}

// firstResolver is the nameserver of scutil --dns "resolver #1".
func firstResolver() string {
	out, _ := exec.Command("scutil", "--dns").Output()
	in := false
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "resolver #") {
			in = strings.HasPrefix(l, "resolver #1")
			continue
		}
		if f := strings.Fields(l); in && len(f) == 3 && strings.HasPrefix(f[0], "nameserver[0]") {
			return f[2]
		}
	}
	return ""
}

// dnsThroughExit (M6 D2, SP5 on macOS): dnscfg's Default resolver lives in
// the same configd service as the exit (relnetexit-<if>), which is primary,
// so it becomes the system's default resolver. A DNS server on the utun's
// own address stands for the agent's resolver.
func dnsThroughExit(ctx context.Context, ifname string) {
	// The agent's mesh IP does not work for this Mac's own queries (they go
	// INTO the utun): informative only; relnet uses the loopback twin.
	dnsVariant(ctx, ifname, "dns (utun IP, info)", netip.MustParseAddrPort("100.127.255.253:53"), false)
	info("dns (utun IP, info): queries that went INTO the utun", fmt.Sprint(dnsIntoUtun.Load()))
	lo := netip.MustParseAddrPort("127.0.0.1:53")
	if c, err := net.ListenPacket("udp4", lo.String()); err == nil {
		c.Close()
	} else {
		lo = netip.MustParseAddrPort("127.0.0.1:5399") // something has :53 on loopback
	}
	dnsVariant(ctx, ifname, "dns (loopback "+lo.String()+")", lo, true)
}

// dnsVariant: the resolver (a fake answering 192.0.2.53) on srv.
func dnsVariant(ctx context.Context, ifname, tag string, srv netip.AddrPort, must bool) {
	const answer = "192.0.2.53"
	pc, err := net.ListenPacket("udp4", srv.String())
	if err != nil {
		check(tag+": listen on "+srv.String(), false, err.Error())
		return
	}
	defer pc.Close()
	var seen atomic.Int64
	go func() {
		buf := make([]byte, 1500)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			seen.Add(1)
			if r := dnsAnswer(buf[:n], netip.MustParseAddr(answer)); r != nil {
				_, _ = pc.WriteTo(r, a)
			}
		}
	}()
	dc, err := dnscfg.New(execx.New(), "/")
	if err != nil {
		check(tag+": dnscfg.New", false, err.Error())
		return
	}
	before := firstResolver()
	err = dc.Set(ctx, dnscfg.Settings{Iface: ifname, Server: srv, Domains: []string{"relnetcheck"}, Default: true})
	check(tag+": dnscfg Set Default", err == nil, fmt.Sprint(err))
	time.Sleep(2 * time.Second)
	check(tag+": resolver #1 is the relnet resolver", firstResolver() == srv.Addr().String(), firstResolver())
	ok := 0
	for range 20 {
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		a, err := net.DefaultResolver.LookupHost(cctx, fmt.Sprintf("rn%x.example.com", b))
		cancel()
		if err == nil && slices.Contains(a, answer) {
			ok++
		}
	}
	if must {
		check(tag+": 20 random names answered by the relnet resolver", ok == 20, fmt.Sprintf("%d/20, %d queries seen", ok, seen.Load()))
	} else {
		info(tag+": random names answered", fmt.Sprintf("%d/20, %d queries seen", ok, seen.Load()))
	}
	err = dc.Clear(ctx)
	check(tag+": dnscfg Clear", err == nil, fmt.Sprint(err))
	time.Sleep(2 * time.Second)
	check(tag+": resolver #1 back to "+before, firstResolver() == before, firstResolver())
}

// dnsAnswer answers an A query with ip (any name), nil if q is not one.
func dnsAnswer(q []byte, ip netip.Addr) []byte {
	if len(q) < 12 {
		return nil
	}
	off := 12
	for off < len(q) && q[off] != 0 {
		off += 1 + int(q[off])
	}
	if off+5 > len(q) {
		return nil
	}
	r := append([]byte{}, q[:off+5]...)
	r[2], r[3] = 0x84|(q[2]&1), 0x80
	r[6], r[7], r[8], r[9], r[10], r[11] = 0, 0, 0, 0, 0, 0
	if q[off+1] == 0 && q[off+2] == 1 { // type A
		r[7] = 1
		r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4)
		r = append(r, ip.AsSlice()...)
	}
	return r
}
