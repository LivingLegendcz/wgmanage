package fwcheck

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

// recording is what a kernel answered (testdata/*.json.gz, made by TestLive on
// a machine with a real firewall).
type recording struct{ Dumps []recordedDump }
type recordedDump struct {
	Type     uint16
	Family   byte
	Attrs    []byte
	Messages []message
}

func (r *recording) dump(t uint16, fam byte, attrs []byte) ([]message, error) {
	for _, d := range r.Dumps {
		if d.Type == t && d.Family == fam && bytes.Equal(d.Attrs, attrs) {
			return d.Messages, nil
		}
	}
	return nil, errors.New("not recorded")
}

func fixture(t *testing.T, name string) *Ruleset {
	t.Helper()
	f, err := os.Open("testdata/" + name + ".json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recording{}
	if err := json.NewDecoder(z).Decode(rec); err != nil {
		t.Fatal(err)
	}
	rs, err := load(rec)
	if err != nil {
		t.Fatal(err)
	}
	index := map[string]int{"lo": 1, "wg0": 8, "eth0": 9}
	rs.ifindex = func(n string) (int, bool) { i, ok := index[n]; return i, ok }
	return rs
}

func testQuery() Query {
	return Query{
		Iface: "wg0", WAN: "eth0", Subnet: netip.MustParsePrefix("10.10.0.0/24"), ListenPort: 51820,
		Forwarding: true, NeedInternet: true,
		Panel: netip.MustParseAddrPort("10.10.0.1:443"),
		Peers: []PeerQuery{
			{ID: "admin", Addr: netip.MustParseAddr("10.10.0.2"), Admin: true},
			{ID: "admin2", Addr: netip.MustParseAddr("10.10.0.4"), Admin: true},
			{ID: "user", Addr: netip.MustParseAddr("10.10.0.3")},
		},
		Services: []ServiceQuery{{ID: "printer", Target: netip.MustParseAddrPort("10.10.0.5:9100")}},
	}
}

func (r Report) check(id string) Check {
	for _, c := range r.Checks {
		if c.ID == id {
			return c
		}
	}
	return Check{}
}

func wantResult(t *testing.T, what string, got, want Result) {
	t.Helper()
	if got != want {
		t.Errorf("%s: got %s, want %s", what, got, want)
	}
}

func (r Report) panelFor(id string) PanelPeer {
	for _, p := range r.Panel.Peers {
		if p.ID == id {
			return p
		}
	}
	return PanelPeer{}
}

// firewalld as it often is on a new server: the port and the panel are open,
// but wg0 is in no zone. Peers reach the server and not each other.
func TestFirewalldInterfaceWithoutZone(t *testing.T) {
	r := fixture(t, "firewalld-server").Report(testQuery())
	if r.Backend != "firewalld" || r.Zone != "public" || !r.ZoneDefault {
		t.Errorf("backend %s zone %s default %v", r.Backend, r.Zone, r.ZoneDefault)
	}
	wantResult(t, "wg port", r.check("wg_port").Result, Allowed)
	p := r.check("peers")
	wantResult(t, "peers", p.Result, Blocked)
	// Not into public: forwarding there would also let the outside in.
	if p.Level != LevelWarn || len(p.Fix) == 0 || p.Fix[0] != "sudo firewall-cmd --permanent --new-zone=wireguard" ||
		!slices.Contains(p.Fix, "sudo firewall-cmd --permanent --zone=wireguard --change-interface=wg0") {
		t.Errorf("peers: level %s fix %q", p.Level, p.Fix)
	}
	wantResult(t, "inbound", r.check("inbound").Result, Blocked)
	wantResult(t, "printer", r.Services[0].Result, Blocked)
	i := r.check("internet")
	wantResult(t, "internet", i.Result, Allowed)
	wantResult(t, "nat", i.NAT, Blocked)

	// The rich rule lets in one of two admins.
	wantResult(t, "panel admin", r.panelFor("admin").Firewall, Allowed)
	a2 := r.panelFor("admin2")
	wantResult(t, "panel admin2", a2.Firewall, Blocked)
	if a2.Level != LevelWarn || len(a2.Fix) != 2 || !strings.Contains(a2.Fix[0], "source address=10.10.0.4 ") {
		t.Errorf("admin2: %+v", a2)
	}
	if u := r.panelFor("user"); u.Level != LevelInfo || u.FixConfig != "10.10.0.3/32" {
		t.Errorf("a peer kept out on both sides is no problem: %+v", u)
	}
}

// wg0 added to public with forwarding (what this check used to suggest):
// peers reach each other, but so does everything that arrives on eth0.
func TestFirewalldFixed(t *testing.T) {
	for _, f := range []string{"firewalld-fixed", "firewalld-shared"} {
		r := fixture(t, f).Report(testQuery())
		if r.Zone != "public" || r.ZoneDefault {
			t.Errorf("%s: zone %s default %v", f, r.Zone, r.ZoneDefault)
		}
		in := r.check("inbound")
		wantResult(t, f+" inbound", in.Result, Allowed)
		if in.Level != LevelWarn || len(in.Fix) == 0 || in.Fix[0] != "sudo firewall-cmd --permanent --new-zone=wireguard" {
			t.Errorf("%s inbound: %+v", f, in)
		}
		wantResult(t, f+" peers", r.check("peers").Result, Allowed)
	}
}

// TestFirewalldOwnZone: the rules after running the suggested commands of
// firewalld-shared on a real firewalld (2.1). Everything works, nothing gets
// in from outside, and only the admins reach the panel.
func TestFirewalldOwnZone(t *testing.T) {
	r := fixture(t, "firewalld-own-zone").Report(testQuery())
	if r.Zone != WireguardZone || r.ZoneDefault {
		t.Errorf("zone %s default %v", r.Zone, r.ZoneDefault)
	}
	// Recorded before the policy got its rejects: peers reach local networks.
	if l := r.check("local_nets"); l.Result != Allowed || l.Level != LevelWarn || len(l.Fix) != 6 ||
		l.Fix[4] != "sudo firewall-cmd --permanent --policy=wireguard-out --add-rich-rule='rule family=ipv4 destination address=169.254.0.0/16 reject'" {
		t.Errorf("local_nets: %+v", l)
	}
	for _, c := range r.Checks {
		want := Allowed
		switch c.ID {
		case "inbound":
			want = Blocked
		case "local_nets":
			continue
		}
		if c.Result != want || c.Level != LevelOK || len(c.Fix) != 0 {
			t.Errorf("%+v", c)
		}
	}
	wantResult(t, "nat", r.check("internet").NAT, Allowed)
	wantResult(t, "printer", r.Services[0].Result, Allowed)
	wantResult(t, "panel admin", r.panelFor("admin").Firewall, Allowed)
	wantResult(t, "panel admin2", r.panelFor("admin2").Firewall, Allowed)
	wantResult(t, "panel user", r.panelFor("user").Firewall, Blocked)
}

func TestFirewalldFixedOld(t *testing.T) {
	r := fixture(t, "firewalld-fixed").Report(testQuery())
	for _, c := range r.Checks {
		if c.ID == "inbound" || c.ID == "local_nets" {
			continue
		}
		if c.Result != Allowed || c.Level != LevelOK || len(c.Fix) != 0 {
			t.Errorf("%+v", c)
		}
	}
	wantResult(t, "nat", r.check("internet").NAT, Allowed)
	wantResult(t, "printer", r.Services[0].Result, Allowed)
}

// The report must not tell anything about the rest of the firewall: the
// fixture also opens SSH and other services.
func TestReportHidesOtherRules(t *testing.T) {
	for _, f := range []string{"firewalld-server", "firewalld-fixed", "firewalld-shared", "firewalld-own-zone", "iptables-nft", "nftables"} {
		b, err := json.Marshal(fixture(t, f).Report(testQuery()))
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"ssh", "8443", "8080", "198.51.100", "banned", "ufw-", "eth0", ":22", " 22", ":80", "port=80", "dhcp", "filter_"} {
			if strings.Contains(string(b), s) {
				t.Errorf("%s: report contains %q: %s", f, s, b)
			}
		}
	}
}

// Rules of iptables-nft with the extensions ufw uses. Peer .2 may reach
// ports 9000-9200 of other peers, .3 may not.
func TestIptablesNft(t *testing.T) {
	rs := fixture(t, "iptables-nft")
	r := rs.Report(testQuery())
	if r.Backend != "nftables" || r.Zone != "" {
		t.Errorf("backend %s zone %q", r.Backend, r.Zone)
	}
	wantResult(t, "wg port", r.check("wg_port").Result, Allowed)
	wantResult(t, "peers", r.check("peers").Result, Partial)
	wantResult(t, "nat", r.check("internet").NAT, Allowed)
	wantResult(t, "panel admin", r.panelFor("admin").Firewall, Allowed)
	wantResult(t, "panel admin2", r.panelFor("admin2").Firewall, Blocked)
	if f := r.panelFor("admin2").Fix; f != nil {
		t.Errorf("no firewall-cmd without firewalld: %q", f)
	}
	fwd := func(src string, port uint16) Result {
		return rs.Check(Packet{In: "wg0", Out: "wg0", Src: netip.MustParsePrefix(src), Dst: netip.MustParsePrefix("10.10.0.5/32"), Proto: 6, DstPort: port})
	}
	wantResult(t, ".2 to 9100", fwd("10.10.0.2/32", 9100), Allowed)
	wantResult(t, ".2 to 9201", fwd("10.10.0.2/32", 9201), Blocked)
	wantResult(t, ".3 to 9100", fwd("10.10.0.3/32", 9100), Blocked)
	in := func(port uint16) Result {
		return rs.Check(Packet{In: "wg0", Src: netip.MustParsePrefix("10.10.0.3/32"), Proto: 6, DstPort: port})
	}
	wantResult(t, "multiport single", in(80), Allowed)
	wantResult(t, "multiport range", in(8050), Allowed)
	wantResult(t, "multiport miss", in(8101), Blocked)
}

// Handwritten nftables: verdict maps, interval sets, concatenations, masks.
func TestNftables(t *testing.T) {
	rs := fixture(t, "nftables")
	r := rs.Report(testQuery())
	wantResult(t, "wg port", r.check("wg_port").Result, Allowed)
	wantResult(t, "printer", r.Services[0].Result, Partial) // .3 is banned
	wantResult(t, "panel admin", r.panelFor("admin").Firewall, Allowed)
	wantResult(t, "panel admin2", r.panelFor("admin2").Firewall, Allowed)
	wantResult(t, "panel user", r.panelFor("user").Firewall, Blocked)
}

func TestLegacyIptablesIsNeverCertain(t *testing.T) {
	rs := fixture(t, "firewalld-fixed")
	rs.LegacyIPTables = true
	wantResult(t, "peers", rs.Report(testQuery()).check("peers").Result, Unknown)
}

// A condition this package does not know must not turn into "allowed" or
// "blocked".
func TestUnknownExpression(t *testing.T) {
	key := chainKey{tableKey{1, "t"}, "in"}
	build := func(drop bool, code int32) *Ruleset {
		c := &chain{key: key, base: true, hook: 1, typ: "filter", drop: drop,
			rule: []rule{{{name: "brandnew"}, {name: "immediate", data: attributes{2: verdictAttr(code)}}}}}
		return &Ruleset{chains: map[chainKey]*chain{key: c}, bases: []*chain{c}, sets: map[setKey]*set{}, ifindex: ifindex}
	}
	p := Packet{In: "wg0", Proto: 6, DstPort: 1}
	wantResult(t, "unknown drop", build(false, nfDrop).Check(p), Unknown)
	wantResult(t, "unknown accept", build(true, nfAccept).Check(p), Unknown)
	wantResult(t, "unknown accept, policy accept", build(false, nfAccept).Check(p), Allowed)
}

func verdictAttr(code int32) []byte {
	be := []byte{byte(code >> 24), byte(code >> 16), byte(code >> 8), byte(code)}
	code4 := append([]byte{8, 0, 1, 0}, be...)
	return append([]byte{12, 0, 2, 0}, code4...)
}

func TestValueRange(t *testing.T) {
	v := value{data: []byte{10, 0}, known: []byte{0xff, 0}, opaque: []byte{0, 0}}
	for _, c := range []struct {
		lo, hi []byte
		want   tri
	}{
		{[]byte{10, 0}, []byte{10, 255}, yes},
		{[]byte{10, 5}, []byte{10, 9}, maybe},
		{[]byte{11, 0}, []byte{12, 0}, no},
	} {
		if got := v.inRange(c.lo, c.hi); got != c.want {
			t.Errorf("%v-%v: got %d, want %d", c.lo, c.hi, got, c.want)
		}
	}
}

func TestDefaultRoute(t *testing.T) {
	const f = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"eth1\t00000000\t0101A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0\n" +
		"eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"wg0\t00000A0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
	if got := defaultRoute(strings.NewReader(f)); got != "eth0" {
		t.Errorf("got %q", got)
	}
}
