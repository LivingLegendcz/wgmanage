package i18n

import (
	"strings"
	"testing"
	"time"
)

// Every message exists in every supported language, and the translations
// keep the same format verbs as English (a missing %s would print
// "%!(EXTRA …)", an extra one "%!s(MISSING)").
func TestCatalogComplete(t *testing.T) {
	for _, key := range Keys() {
		en := messages[key][EN]
		for _, l := range Supported {
			s := messages[key][l]
			if s == "" {
				t.Errorf("%s: missing %s translation", key, l)
				continue
			}
			if a, b := strings.Count(en, "%"), strings.Count(s, "%"); a != b {
				t.Errorf("%s [%s]: %d format verbs, English has %d", key, l, b, a)
			}
		}
	}
}

func TestParse(t *testing.T) {
	for in, want := range map[string]Lang{"cs": CS, "cs-CZ": CS, "ZH_hans": ZH, " es ": ES, "pl;q=0.8": PL, "en-GB": EN} {
		if got, ok := Parse(in); !ok || got != want {
			t.Errorf("Parse(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "de", "xx", "c"} {
		if _, ok := Parse(in); ok {
			t.Errorf("Parse(%q) accepted", in)
		}
	}
}

func TestDefaultAndFallback(t *testing.T) {
	defer SetDefault(EN)
	if Default() != EN {
		t.Fatalf("default is %q, want en", Default())
	}
	if got := T("", "claim.brand"); got != "VPN access" {
		t.Errorf("empty language: %q", got)
	}
	SetDefault(CS)
	if got := T("", "claim.brand"); got != "VPN přístup" {
		t.Errorf("server default cs: %q", got)
	}
	SetDefault("de") // ignored
	if Default() != CS {
		t.Errorf("unsupported default changed the language to %q", Default())
	}
	if got := T(ZH, "claim.sub", "x"); !strings.Contains(got, "x") {
		t.Errorf("args not formatted: %q", got)
	}
	if got := T(EN, "no.such.key"); got != "no.such.key" {
		t.Errorf("missing key: %q", got)
	}
	ts := time.Date(2026, 3, 4, 5, 6, 0, 0, time.Local)
	for l, want := range map[Lang]string{EN: "4 Mar 2026 05:06", CS: "4. 3. 2026 05:06", ZH: "2026-03-04 05:06"} {
		if got := FormatTime(l, ts); got != want {
			t.Errorf("FormatTime(%s) = %q, want %q", l, got, want)
		}
	}
}
