package strictjson

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

type obj struct {
	A string `json:"a"`
}

// DW-16.1: one value, white space after it allowed; unknown fields and
// anything else after it refused, the trailing bytes never echoed.
func TestP5_DW_16_1_Decode(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want error // nil: decodes; ErrTrailing; errAny: some json error
	}{
		{`{"a":"x"}`, nil},
		{" \t{\"a\":\"x\"} \r\n\t ", nil},
		{`{"a":"x"} {}`, ErrTrailing},
		{`{"a":"x"}}`, ErrTrailing},
		{`{"a":"x"}]`, ErrTrailing},
		{`{"a":"x"}secret`, ErrTrailing},
		{`{"a":"x"}"s"`, ErrTrailing},
		{`{"a":"x"} 1`, ErrTrailing},
		{``, io.EOF},
		{`   `, io.EOF},
		{`{"a":"x","b":1}`, errAny},
		{`{"a":`, errAny},
		{`[1]`, errAny},
	} {
		var v obj
		err := Decode([]byte(tc.in), &v)
		switch {
		case tc.want == nil && (err != nil || v.A != "x"):
			t.Errorf("%q: %v, %+v", tc.in, err, v)
		case tc.want == errAny && (err == nil || errors.Is(err, ErrTrailing)):
			t.Errorf("%q: %v, want a decode error", tc.in, err)
		case tc.want != nil && tc.want != errAny && err != tc.want:
			t.Errorf("%q: %v, want %v", tc.in, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("%q: error %q echoes the data", tc.in, err)
		}
	}
}

var errAny = errors.New("any decode error")

// A decode into a non-pointer is json's own error, returned as is.
func TestDecodeErrorUnwrapped(t *testing.T) {
	var v obj
	err := Decode([]byte(`{"a":"x"}`), v)
	var ie *json.InvalidUnmarshalError
	if !errors.As(err, &ie) || err.Error() != ie.Error() {
		t.Fatalf("err %v", err)
	}
}
