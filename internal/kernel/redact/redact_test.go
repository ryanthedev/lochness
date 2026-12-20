package redact

import (
	"strings"
	"testing"
)

func TestStripUserinfoAndURL(t *testing.T) {
	for _, tc := range []struct{ raw, stripped, shown string }{
		{"http://host:8080/", "http://host:8080/", "http://host:8080/"}, // no '@': unchanged
		{"", "", ""},
		{"http://admin:pw/x@host", "http://host", "http://[redacted]@host"},
		{"http://admin:pw?x@host", "http://host", "http://[redacted]@host"},
		{"http://admin:pw#x@host", "http://host", "http://[redacted]@host"},
		{"http://admin:p@w@host:9", "http://host:9", "http://[redacted]@host:9"}, // the last '@' ends it
		{"http://admin:p%zz@host", "http://host", "http://[redacted]@host"},
		{"HTTPS://admin@host", "HTTPS://host", "HTTPS://[redacted]@host"},
		{"svn+ssh.1-x://a:b@h", "svn+ssh.1-x://h", "svn+ssh.1-x://[redacted]@h"},
		{"admin:pw@host", "host", "[redacted]@host"},     // no scheme
		{"admin:pw://x@host", "host", "[redacted]@host"}, // a ':' is no scheme
		{"1http://a@h", "h", "[redacted]@h"},             // a scheme starts with a letter
		{"://a@h", "h", "[redacted]@h"},                  // an empty scheme
		{"ht_tp://a@h", "h", "[redacted]@h"},             // '_' is no scheme character
		{"http:///admin:pw@host", "http://host", "http://[redacted]@host"},
		{"http://a:b@", "http://", "http://[redacted]@"},
		{"@", "", "[redacted]@"},
	} {
		got, had := StripUserinfo(tc.raw)
		if want := strings.Contains(tc.raw, "@"); got != tc.stripped || had != want {
			t.Errorf("StripUserinfo(%q) = %q, %v; want %q, %v", tc.raw, got, had, tc.stripped, want)
		}
		if got := URL(tc.raw); got != tc.shown {
			t.Errorf("URL(%q) = %q, want %q", tc.raw, got, tc.shown)
		}
	}
}
