package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/api"
	"github.com/LivingLegendcz/wgmanage/internal/model"
	"github.com/LivingLegendcz/wgmanage/internal/store"
	"github.com/LivingLegendcz/wgmanage/internal/wg"
)

// A disabled peer whose address another active peer now uses cannot be
// enabled (API enable and PATCH enabled=true).
func TestEnableRefusesOverlappingAddress(t *testing.T) {
	e := newEnv(t, nil)
	a := e.addPeer(t, `{"name":"alice"}`)
	b := e.addPeer(t, `{"name":"bob"}`)
	e.do(t, "POST", "/api/v1/interfaces/wg0/peers/"+b.ID+"/disable", "")
	// Hand edit of peers.yaml: bob gets alice's address while disabled.
	if err := e.peers.UpdatePeer("wg0", b.ID, func(p *model.Peer) error { p.AllowedIPs = a.AllowedIPs; return nil }); err != nil {
		t.Fatal(err)
	}
	resp, body := e.do(t, "POST", "/api/v1/interfaces/wg0/peers/"+b.ID+"/enable", "")
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), "overlaps") {
		t.Fatalf("enable: want 409 overlap, got %d %s", resp.StatusCode, body)
	}
	resp, _ = e.do(t, "PATCH", "/api/v1/interfaces/wg0/peers/"+b.ID, `{"enabled":true}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("patch enable: want 409, got %d", resp.StatusCode)
	}
	pf, _ := e.peers.Load()
	if p := wg.FindPeer(pf.Interfaces["wg0"], b.ID); p.Enabled {
		t.Fatal("overlapping peer was enabled")
	}
}

// The peer list reports overlapping (not configured) and idle peers.
func TestListReportsConflictAndIdle(t *testing.T) {
	var act *store.ActivityStore
	e := newEnv(t, func(o *api.Options) {
		act = store.NewActivityStore(o.Recon.DataDir())
		o.Activity, o.IdleAfter = act, 30*24*time.Hour
	})
	a := e.addPeer(t, `{"name":"alice"}`)
	b := e.addPeer(t, `{"name":"bob"}`)
	e.peers.UpdatePeer("wg0", b.ID, func(p *model.Peer) error { p.AllowedIPs = a.AllowedIPs; return nil })
	e.peers.UpdatePeer("wg0", a.ID, func(p *model.Peer) error { p.CreatedAt = time.Now().Add(-90 * 24 * time.Hour); return nil })
	act.Record(nil, nil, time.Now().Add(-60*24*time.Hour)) // tracking started 60 days ago

	resp, body := e.do(t, "GET", "/api/v1/interfaces/wg0/peers", "")
	if resp.StatusCode != 200 {
		t.Fatalf("list: %d %s", resp.StatusCode, body)
	}
	var list []struct {
		ID         string `json:"id"`
		Idle       bool   `json:"idle"`
		IPConflict string `json:"ip_conflict"`
	}
	json.Unmarshal(body, &list)
	got := map[string]int{}
	for i, p := range list {
		got[p.ID] = i
	}
	if pa := list[got[a.ID]]; !pa.Idle || pa.IPConflict != "" {
		t.Errorf("alice: %+v", pa)
	}
	if pb := list[got[b.ID]]; pb.Idle || !strings.Contains(pb.IPConflict, "alice") {
		t.Errorf("bob (created now, overlapping alice): %+v", pb)
	}
}

// A peer that brought its own public key gets a config template without
// the private key.
func TestConfigTemplateForClientKey(t *testing.T) {
	e := newEnv(t, nil)
	_, pub := clientKey(t)
	p := e.addPeer(t, `{"name":"router","public_key":"`+pub+`"}`)
	resp, body := e.do(t, "GET", "/api/v1/interfaces/wg0/peers/"+p.ID+"/config", "")
	if resp.StatusCode != 200 {
		t.Fatalf("config: %d %s", resp.StatusCode, body)
	}
	conf := string(body)
	if !strings.Contains(conf, "PrivateKey = "+wg.TemplatePrivateKey) || !strings.Contains(conf, "PresharedKey = ") ||
		!strings.Contains(conf, p.AllowedIPs) || !strings.Contains(conf, pub) {
		t.Fatalf("template:\n%s", conf)
	}

	// Server-generated keys still give the real config.
	q := e.addPeer(t, `{"name":"phone"}`)
	_, body = e.do(t, "GET", "/api/v1/interfaces/wg0/peers/"+q.ID+"/config", "")
	if strings.Contains(string(body), wg.TemplatePrivateKey) {
		t.Fatal("server-key peer got a template")
	}
}
