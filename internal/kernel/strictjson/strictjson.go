package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// ErrTrailing is returned when data holds more than white space after the
// value. It never carries the trailing bytes (a key file's could be
// secret).
var ErrTrailing = errors.New("data after the JSON value")

// Decode decodes data into v, refusing unknown object fields, and then
// refuses anything after the value but white space (ErrTrailing), a
// second value or a stray '}' or ']' included. A decode error is
// encoding/json's own, unwrapped (io.EOF for empty data).
func Decode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrTrailing
	}
	return nil
}
