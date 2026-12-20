package core

import (
	"errors"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// validator answers Validate with err.
type validator struct{ err error }

func (v validator) Validate() error { return v.err }

// checkRequest names the op, checks the fields before the disco key, and
// keeps both sentinels reachable through errors.Is.
func TestP5_DW_3_2_CheckRequest(t *testing.T) {
	disco := keys.DiscoPublicFromRaw32([32]byte{3, 1})
	tooLong := errors.New("hostname too long")
	for _, tc := range []struct {
		name    string
		v       validator
		disco   keys.DiscoPublic
		want    string // "" means nil
		noDisco bool
	}{
		{"valid", validator{}, disco, "", false},
		{"invalid fields", validator{tooLong}, disco, "core: map stream: invalid request: hostname too long", false},
		{"invalid fields before zero disco", validator{tooLong}, keys.DiscoPublic{}, "core: map stream: invalid request: hostname too long", false},
		{"zero disco key", validator{}, keys.DiscoPublic{}, "core: map stream: invalid request: zero disco key", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkRequest("map stream", tc.v, tc.disco)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("checkRequest = %v, want nil", err)
				}
				return
			}
			if err == nil || err.Error() != tc.want {
				t.Fatalf("checkRequest = %v, want %q", err, tc.want)
			}
			if !errors.Is(err, ErrInvalidRequest) || errors.Is(err, ErrNoDiscoKey) != tc.noDisco {
				t.Fatalf("errors.Is(ErrInvalidRequest) %v, errors.Is(ErrNoDiscoKey) %v, want true, %v",
					errors.Is(err, ErrInvalidRequest), errors.Is(err, ErrNoDiscoKey), tc.noDisco)
			}
			if errors.Is(err, tooLong) {
				t.Fatal("the Validate cause is wrapped; it is formatted, not wrapped, on main")
			}
		})
	}
}
