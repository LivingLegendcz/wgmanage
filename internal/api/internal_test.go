package api

import "testing"

func TestLogPathMasksClaimTokens(t *testing.T) {
	cases := map[string]string{
		"/claim/abcdef":          "/claim/***",
		"/claim/abcdef/download": "/claim/***/download",
		"/api/v1/interfaces":     "/api/v1/interfaces",
	}
	for in, want := range cases {
		if got := logPath(in); got != want {
			t.Errorf("logPath(%q) = %q, want %q", in, got, want)
		}
	}
}
