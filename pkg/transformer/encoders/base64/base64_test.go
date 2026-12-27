package base64

import (
	"bytes"
	"testing"
)

func TestByteDeconstruct(t *testing.T) {
	for _, tc := range []struct {
		name, encoded string
		want          []byte
	}{
		{"empty", "", []byte{}},
		{"padded", "YQ==", []byte("a")},
		{"unpadded multiple of three", "YWJj", []byte("abc")},
		{"binary", "AP/+AQ==", []byte{0, 255, 254, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decoded, err := NewEncoder(BYTE).Deconstruct([]byte(tc.encoded), nil)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := decoded.([]byte)
			if !ok {
				t.Fatalf("decoded type %T, want []byte", decoded)
			}
			if !bytes.Equal(got, tc.want) || len(got) != len(tc.want) {
				t.Fatalf("decoded %x, want %x", got, tc.want)
			}
		})
	}
	if _, err := NewEncoder(BYTE).Deconstruct([]byte("!invalid"), nil); err == nil {
		t.Fatal("invalid Base64 accepted")
	}
}
