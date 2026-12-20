package redact

import "strings"

// Marker stands in for a removed secret.
const Marker = "[redacted]"

// StripUserinfo returns raw without anything that could be URL user info,
// and whether it removed anything. User info always ends at an '@', so the
// text after raw's last '@' holds none of it; everything before that '@'
// is dropped but a leading scheme ("http://"). This holds when raw is no
// valid URL too, as when a password holds an unescaped '/', '?' or '#'
// and a URL parser would take part of it for the port or the path.
func StripUserinfo(raw string) (string, bool) {
	i := strings.LastIndexByte(raw, '@')
	if i < 0 {
		return raw, false
	}
	return scheme(raw[:i]) + raw[i+1:], true
}

// URL returns the user-supplied URL raw fit for a log line or an error:
// unchanged when it holds no '@', else with everything that could be user
// info replaced by Marker ("http://admin:pw/x@host" becomes
// "http://[redacted]@host").
func URL(raw string) string {
	i := strings.LastIndexByte(raw, '@')
	if i < 0 {
		return raw
	}
	return scheme(raw[:i]) + Marker + raw[i:]
}

// scheme is s's leading "scheme://" (RFC 3986: a letter, then letters,
// digits, '+', '-' or '.'), or "" when s has none. A scheme holds no ':'
// and comes before the "//" that user info follows, so it is never part of
// the user info.
func scheme(s string) string {
	name, _, ok := strings.Cut(s, "://")
	if !ok || name == "" || !isAlpha(name[0]) {
		return ""
	}
	for _, c := range []byte(name) {
		if !isAlpha(c) && !('0' <= c && c <= '9') && c != '+' && c != '-' && c != '.' {
			return ""
		}
	}
	return name + "://"
}

func isAlpha(c byte) bool { return 'a' <= c|0x20 && c|0x20 <= 'z' }
