package server

import "testing"

func TestMentionsHost(t *testing.T) {
	cases := []struct {
		text, host string
		want       bool
	}{
		{`{"evidence":"GET http://web.demo.local:8099/.env returned 200"}`, "web.demo.local", true},
		{`{"evidence":"GET http://web.demo.local:8099/.env returned 200"}`, "demo.local", false},
		{`{"evidence":"curl http://demo.local/"}`, "demo.local", true},
		{`{"evidence":"curl http://127.0.0.1:8099/admin"}`, "127.0.0.1", true},
		{`{"evidence":"host web.demo.local."}`, "web.demo.local", true},
		{`{"evidence":"nothing here"}`, "web.demo.local", false},
	}
	for _, tc := range cases {
		if got := mentionsHost(tc.text, tc.host); got != tc.want {
			t.Errorf("mentionsHost(%q, %q) = %v, want %v", tc.text, tc.host, got, tc.want)
		}
	}
}
