package core

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/solana-foundation/solana-go/v2"
)

func TestDecodeSignatureBase64(t *testing.T) {
	var want solana.Signature
	for i := range want[:SignatureLength-1] {
		want[i] = byte(i + 1)
	}
	canonical := base64.StdEncoding.EncodeToString(want[:])

	t.Run("canonical", func(t *testing.T) {
		got, err := DecodeSignatureBase64(canonical, "test")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != want {
			t.Errorf("got %v, want %v", got, want)
		}
	})

	refused := []struct {
		name    string
		encoded string
	}{
		{"trailing bits set", strings.TrimSuffix(canonical, "AA==") + "AB=="},
		{"padding dropped", strings.TrimSuffix(canonical, "==")},
		{"newline inside", canonical[:44] + "\n" + canonical[44:]},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeSignatureBase64(tc.encoded, "test")
			if code, _ := CodeOf(err); code != CodeSerializationError {
				t.Fatalf("expected CodeSerializationError, got %v (err: %v)", code, err)
			}
		})
	}
}
