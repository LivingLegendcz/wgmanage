package fwcheck

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"
)

// recorder keeps the kernel's answers so that a real rule set can be used
// as a fixture.
type recorder struct {
	src source
	rec *recording
}

func (r recorder) dump(t uint16, fam byte, attrs []byte) ([]message, error) {
	m, err := r.src.dump(t, fam, attrs)
	if err == nil {
		r.rec.Dumps = append(r.rec.Dumps, recordedDump{Type: t, Family: fam, Attrs: attrs, Messages: m})
	}
	return m, err
}

// TestLive prints the report for the rules of the running kernel (and
// records them with WGM_FW_RECORD=file). Only on request:
//
//	WGM_FW_LIVE=wg0 go test -run TestLive -v ./internal/fwcheck
//
// WGM_FW_QUERY=file.json replaces the whole query.
func TestLive(t *testing.T) {
	iface := os.Getenv("WGM_FW_LIVE")
	if iface == "" {
		t.Skip("WGM_FW_LIVE not set")
	}
	rs, err := Read()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	rec := &recording{}
	if rs, err = load(recorder{rs.src, rec}); err != nil {
		t.Fatal(err)
	}
	q := testQuery()
	q.Iface, q.WAN, q.Forwarding = iface, DefaultRouteInterface(), Forwarding(iface, false)
	if p := os.Getenv("WGM_FW_PANEL"); p != "" {
		q.Panel = netip.MustParseAddrPort(p)
	}
	if f := os.Getenv("WGM_FW_QUERY"); f != "" { // a whole Query as JSON
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		q = Query{}
		if err := json.Unmarshal(b, &q); err != nil {
			t.Fatal(err)
		}
	}
	out, _ := json.MarshalIndent(rs.Report(q), "", "  ")
	t.Logf("%s", out)
	if f := os.Getenv("WGM_FW_RECORD"); f != "" {
		b, err := json.Marshal(rec) // gzip it into testdata/
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
