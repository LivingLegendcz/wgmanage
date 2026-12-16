package web

import (
	"regexp"
	"strings"
	"testing"
)

// The admin UI catalog (static/i18n.js) has the same keys in every language
// block, and every language in LANGS has a block.
func TestAdminCatalogComplete(t *testing.T) {
	b, err := staticFiles.ReadFile("static/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	start := strings.Index(src, "const I18N = {")
	end := strings.Index(src[start:], "\n};")
	if start < 0 || end < 0 {
		t.Fatal("I18N catalog not found")
	}
	body := src[start : start+end]
	blockRe := regexp.MustCompile(`(?m)^  ([a-z]{2}): \{$`)
	keyRe := regexp.MustCompile(`'([a-z_][a-z_.0-9]*)':`)
	idx := blockRe.FindAllStringSubmatchIndex(body, -1)
	keys := map[string]map[string]bool{}
	for i, m := range idx {
		lang := body[m[2]:m[3]]
		stop := len(body)
		if i+1 < len(idx) {
			stop = idx[i+1][0]
		}
		keys[lang] = map[string]bool{}
		for _, k := range keyRe.FindAllStringSubmatch(body[m[1]:stop], -1) {
			keys[lang][k[1]] = true
		}
	}
	langsRe := regexp.MustCompile(`\['([a-z]{2})', '[^']+'\]`)
	langs := langsRe.FindAllStringSubmatch(src, -1)
	if len(langs) < 5 {
		t.Fatalf("LANGS has %d languages", len(langs))
	}
	en := keys["en"]
	if len(en) < 100 {
		t.Fatalf("English catalog has only %d keys", len(en))
	}
	for _, l := range langs {
		got, ok := keys[l[1]]
		if !ok {
			t.Errorf("language %s has no catalog block", l[1])
			continue
		}
		for k := range en {
			if !got[k] {
				t.Errorf("%s: missing key %s", l[1], k)
			}
		}
		for k := range got {
			if !en[k] {
				t.Errorf("%s: key %s is not in English", l[1], k)
			}
		}
	}
}
