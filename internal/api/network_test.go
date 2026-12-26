package api_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/api"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

// networkServer has a router at 127.0.0.2 (so that a test can listen there)
// with a LAN behind it, a phone, and a peer that routes everything.
func networkServer(t *testing.T, mgr *mockManager) (*httptest.Server, *store.PeerStore) {
	t.Helper()
	t.Cleanup(api.ProbeThroughLoopback())
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/peers.yaml", []byte(`interfaces:
  wg0:
    name: wg0
    subnet: "127.0.0.0/24"
    listen_port: 51820
    endpoint: "vpn.test.example.com:51820"
    peers:
      - {id: router, name: router, public_key: R, allowed_ips: "127.0.0.2/32, 192.168.50.0/24", enabled: true, device: router}
      - {id: phone, name: phone, public_key: P, allowed_ips: "127.0.0.3/32", enabled: true}
      - {id: exit, name: exit, public_key: E, allowed_ips: "127.0.0.4/32, 0.0.0.0/0", enabled: true}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	peers := store.NewPeerStore(dir)
	secrets, err := store.NewSecretStore(dir, testMaster)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(api.NewServer(api.Options{
		Peers: peers, Secrets: secrets, Tokens: store.NewTokenStore(dir), Mgr: mgr,
		Recon: wg.NewReconciler(mgr, peers, secrets, dir), APIKey: testAPIKey, MasterSecret: testMaster,
		PanelAddr: "127.0.0.1:443",
	}).Handler())
	t.Cleanup(ts.Close)
	return ts, peers
}

func call(t *testing.T, ts *httptest.Server, method, path, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, ts.URL+"/api/v1/interfaces/wg0"+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testAPIKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func serviceStates(t *testing.T, ts *httptest.Server) map[string]string {
	t.Helper()
	code, out := call(t, ts, "GET", "/network", "")
	if code != 200 {
		t.Fatalf("network: %d %v", code, out)
	}
	m := map[string]string{}
	for _, s := range out["services"].([]any) {
		s := s.(map[string]any)
		m[s["name"].(string)] = s["state"].(string)
	}
	return m
}

func TestNetworkServices(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skip("cannot listen on 127.0.0.2:", err)
	}
	defer ln.Close()
	// The "printer" would print every byte it gets.
	got := make(chan int, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b, _ := io.ReadAll(c)
			c.Close()
			got <- len(b)
		}
	}()
	free, _ := net.Listen("tcp", "127.0.0.2:0")
	closed := free.Addr().(*net.TCPAddr).Port
	free.Close()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)

	mgr := &mockManager{addedPeers: map[string]wg.PeerConfig{}, stats: []wg.PeerStats{
		{PublicKey: "R", LastHandshake: time.Now()},
		{PublicKey: "HAND", LastHandshake: time.Now(), AllowedIPs: []string{"127.0.0.9/32", "10.99.0.0/24"}},
	}}
	ts, peers := networkServer(t, mgr)

	for _, b := range []string{
		`{"name":"Printer, 2nd floor","type":"printer","peer_id":"router","port":` + port + `}`,
		`{"name":"closed","peer_id":"router","port":` + strconv.Itoa(closed) + `}`,
		`{"name":"behind phone","peer_id":"phone","port":80}`,
		`{"name":"no port","peer_id":"router","address":"192.168.50.7"}`,
		`{"name":"two ports","peer_id":"router","ports":[` + port + `,` + strconv.Itoa(closed) + `,` + port + `]}`,
	} {
		if code, out := call(t, ts, "POST", "/services", b); code != 200 || out["id"] == "" {
			t.Fatalf("add %s: %d %v", b, code, out)
		}
	}
	want := map[string]string{"Printer, 2nd floor": "open", "closed": "closed", "behind phone": "peer_offline", "no port": "unchecked", "two ports": "partial"}
	st := serviceStates(t, ts)
	for k, v := range want {
		if st[k] != v {
			t.Errorf("%s: got %s, want %s", k, st[k], v)
		}
	}
	select {
	case n := <-got:
		if n != 0 {
			t.Errorf("the check sent %d bytes, a printer would print them", n)
		}
	case <-time.After(3 * time.Second):
		t.Error("the check did not close its connection")
	}
	// A second look within a minute does not bother the device again.
	serviceStates(t, ts)
	select {
	case <-got:
		t.Error("service checked again although the result is fresh")
	case <-time.After(100 * time.Millisecond):
	}

	_, out := call(t, ts, "GET", "/network", "")
	// One row, the state of each port, a port given twice counted once.
	two, _ := json.Marshal(out["services"].([]any)[4].(map[string]any)["checks"])
	if want := fmt.Sprintf(`[{"port":%s,"state":"open"},{"port":%d,"state":"closed"}]`, port, closed); string(two) != want {
		t.Errorf("checks of two ports: got %s, want %s", two, want)
	}
	var hand map[string]any
	for _, p := range out["peers"].([]any) {
		if p := p.(map[string]any); p["unmanaged"] == true {
			hand = p
		}
	}
	if hand == nil || hand["address"] != "127.0.0.9" || hand["online"] != true {
		t.Errorf("hand-configured peer: %v", hand)
	}

	// Deleting the peer deletes what was reachable through it.
	if err := peers.DeletePeer("wg0", "router"); err != nil {
		t.Fatal(err)
	}
	if st := serviceStates(t, ts); len(st) != 1 || st["behind phone"] == "" {
		t.Errorf("services after deleting the router: %v", st)
	}
}

func TestServiceValidation(t *testing.T) {
	ts, _ := networkServer(t, &mockManager{addedPeers: map[string]wg.PeerConfig{}})
	for _, b := range []string{
		`{"name":"","peer_id":"router"}`,
		`{"name":"x","peer_id":"nobody"}`,
		`{"name":"x","peer_id":"router","type":"toaster"}`,
		`{"name":"x","peer_id":"router","port":70000}`,
		`{"name":"x","peer_id":"router","ports":[80,0]}`,
		`{"name":"x","peer_id":"router","ports":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21]}`,
		`{"name":"x","peer_id":"router","address":"printer.example.com"}`,
		// Never outside the VPN: the server itself, the cloud's metadata
		// service, or anything "routed" by a peer's default route.
		`{"name":"x","peer_id":"router","address":"127.0.0.1","port":22}`,
		`{"name":"x","peer_id":"exit","address":"169.254.169.254","port":80}`,
	} {
		if code, out := call(t, ts, "POST", "/services", b); code != 400 {
			t.Errorf("%s: got %d %v, want 400", b, code, out)
		}
	}
	code, out := call(t, ts, "POST", "/services", `{"name":"nas","peer_id":"router","address":"192.168.50.7","port":445}`)
	if code != 200 {
		t.Fatalf("add: %d %v", code, out)
	}
	id := out["id"].(string)
	if code, _ := call(t, ts, "PATCH", "/services/"+id, `{"peer_id":"phone"}`); code != 400 {
		t.Errorf("moving to a peer that does not route the address: got %d", code)
	}
	if code, out := call(t, ts, "PATCH", "/services/"+id, `{"name":"NAS","address":"","port":0}`); code != 200 || out["name"] != "NAS" || out["port"] != nil {
		t.Errorf("patch: %d %v", code, out)
	}
	if code, _ := call(t, ts, "DELETE", "/services/"+id, ""); code != 200 {
		t.Errorf("delete: %d", code)
	}
	if code, _ := call(t, ts, "DELETE", "/services/"+id, ""); code != 404 {
		t.Errorf("delete twice: %d", code)
	}
}

// A service stored before services could have more ports keeps its port, and
// the file stays readable for the older version (port = the first one).
func TestServicePortsStorage(t *testing.T) {
	ts, peers := networkServer(t, &mockManager{addedPeers: map[string]wg.PeerConfig{}})
	file := peers.Path()
	b, _ := os.ReadFile(file)
	b = append(b, "    services:\n      - {id: old, name: Printer, type: printer, peer_id: router, port: 9100}\n"...)
	if err := os.WriteFile(file, b, 0o644); err != nil {
		t.Fatal(err)
	}
	ports := func() string {
		_, out := call(t, ts, "GET", "/network", "")
		s := out["services"].([]any)[0].(map[string]any)
		return fmt.Sprintf("%v %v %v", s["ports"], s["port"], s["target"])
	}
	if got := ports(); got != "[9100] 9100 127.0.0.2:9100" {
		t.Errorf("old service: %s", got)
	}
	if code, out := call(t, ts, "PATCH", "/services/old", `{"ports":[9100,515]}`); code != 200 {
		t.Fatalf("patch: %d %v", code, out)
	}
	call(t, ts, "PATCH", "/services/old", `{"name":"Printer 2"}`) // leaves the ports
	if got := ports(); got != "[9100 515] 9100 127.0.0.2:9100, 515" {
		t.Errorf("two ports: %s", got)
	}
	if b, _ = os.ReadFile(file); !strings.Contains(string(b), "port: 9100\n") || !strings.Contains(string(b), "more_ports:") {
		t.Errorf("stored file:\n%s", b)
	}
}

func TestPeerDevice(t *testing.T) {
	ts, peers := networkServer(t, &mockManager{addedPeers: map[string]wg.PeerConfig{}})
	if code, _ := call(t, ts, "PATCH", "/peers/phone", `{"device":"phone"}`); code != 200 {
		t.Errorf("set device: %d", code)
	}
	if code, _ := call(t, ts, "PATCH", "/peers/phone", `{"device":"<b>"}`); code != 400 {
		t.Errorf("unknown device: %d", code)
	}
	pf, _ := peers.Load()
	if d := pf.Interfaces["wg0"].Peers[1].Device; d != "phone" {
		t.Errorf("stored device %q", d)
	}
}

// Whether the rules are readable depends on the machine; either way the
// answer is a 200 that says so.
func TestFirewallEndpoint(t *testing.T) {
	ts, _ := networkServer(t, &mockManager{addedPeers: map[string]wg.PeerConfig{}})
	code, out := call(t, ts, "GET", "/firewall", "")
	if _, ok := out["available"].(bool); code != 200 || !ok {
		t.Errorf("firewall: %d %v", code, out)
	}
}
