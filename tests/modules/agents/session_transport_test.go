package agents_test

import (
	"crypto/tls"
	"testing"

	"github.com/codify-studios/swellfin/internal/modules/agents"
)

func TestAgentTransportInfo(t *testing.T) {
	tests := []struct {
		name   string
		group  tls.CurveID
		hybrid bool
	}{
		{"X25519", tls.X25519, false},
		{"P-256", tls.CurveP256, false},
		{"X25519 ML-KEM", tls.X25519MLKEM768, true},
		{"P-256 ML-KEM", tls.SecP256r1MLKEM768, true},
		{"P-384 ML-KEM", tls.SecP384r1MLKEM1024, true},
		{"ML-KEM only", tls.MLKEM1024, false},
		{"unknown group", tls.CurveID(65535), false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := agents.TransportInfo(
				&tls.ConnectionState{
					Version: tls.VersionTLS13,
					CurveID: test.group,
				},
			)

			if result.TLSVersion != tls.VersionTLS13 ||
				result.KeyExchangeGroup != uint16(test.group) ||
				result.HybridKeyExchange != test.hybrid {
				t.Fatal("unexpected transport information")
			}
		})
	}
}
