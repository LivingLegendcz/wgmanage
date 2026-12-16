// Package i18n holds the translations of the texts wgmanage shows to people:
// the public claim pages, the messages sent by e-mail and Threema, the route
// mode explanations and the comments in generated client configs.
//
// The admin web UI has its own catalog in internal/web/static/i18n.js.
package i18n

import (
	"fmt"
	"strings"
	"sync/atomic"
)

// Lang is a supported UI language (a lowercase ISO 639-1 code).
type Lang string

const (
	EN Lang = "en"
	CS Lang = "cs"
	PL Lang = "pl"
	ES Lang = "es"
	ZH Lang = "zh"
)

// Supported lists the languages in the order a language switcher shows them.
var Supported = []Lang{EN, CS, PL, ES, ZH}

// Names are the languages' own names, for a language switcher.
var Names = map[Lang]string{
	EN: "English",
	CS: "Čeština",
	PL: "Polski",
	ES: "Español",
	ZH: "中文",
}

// Parse accepts a language code such as "cs", "cs-CZ", "zh_Hans" or "ZH-cn"
// and returns the supported language it names.
func Parse(s string) (Lang, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.IndexAny(s, "-_;"); i >= 0 {
		s = s[:i]
	}
	for _, l := range Supported {
		if string(l) == s {
			return l, true
		}
	}
	return "", false
}

// Codes returns the supported codes joined for error messages ("en, cs, …").
func Codes() string {
	parts := make([]string, len(Supported))
	for i, l := range Supported {
		parts[i] = string(l)
	}
	return strings.Join(parts, ", ")
}

var def atomic.Value // Lang

func init() { def.Store(EN) }

// SetDefault sets the server-wide language (config server.language): it is
// used when a request does not ask for one. Unknown values are ignored.
func SetDefault(l Lang) {
	if _, ok := Parse(string(l)); ok {
		def.Store(l)
	}
}

// Default returns the server-wide language (English unless configured).
func Default() Lang { return def.Load().(Lang) }

// Or returns l when it is supported, otherwise the default language.
func Or(l Lang) Lang {
	if p, ok := Parse(string(l)); ok {
		return p
	}
	return Default()
}

// T returns the text for key in language l, formatted with args like
// fmt.Sprintf. A missing translation falls back to English, a missing key to
// the key itself (so a typo is visible instead of an empty string).
func T(l Lang, key string, args ...any) string {
	m, ok := messages[key]
	if !ok {
		return key
	}
	s := m[Or(l)]
	if s == "" {
		s = m[EN]
	}
	if len(args) > 0 {
		return fmt.Sprintf(s, args...)
	}
	return s
}

// Keys returns all message keys (for tests).
func Keys() []string {
	out := make([]string, 0, len(messages))
	for k := range messages {
		out = append(out, k)
	}
	return out
}

// Has reports whether key has a translation in l (for tests).
func Has(l Lang, key string) bool { return messages[key][l] != "" }
