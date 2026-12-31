package protocol_test

import (
	"errors"
	"testing"

	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
)

func TestNegotiateVersion(t *testing.T) {
	tests := []struct {
		name    string
		offered []protocol.Version
		want    protocol.Version
		wantErr error
	}{
		{
			name:    "supported version",
			offered: []protocol.Version{protocol.Version1},
			want:    protocol.Version1,
		},
		{
			name:    "mixed versions",
			offered: []protocol.Version{3, 2, protocol.Version1},
			want:    protocol.Version1,
		},
		{
			name:    "unordered versions",
			offered: []protocol.Version{2, protocol.Version1, 3},
			want:    protocol.Version1,
		},
		{
			name:    "maximum number of versions",
			offered: []protocol.Version{8, 7, 6, 5, 4, 3, 2, 1},
			want:    protocol.Version1,
		},
		{
			name:    "unsupported version",
			offered: []protocol.Version{2, 3},
			wantErr: protocol.ErrUnsupportedVersion,
		},
		{
			name:    "missing versions",
			wantErr: protocol.ErrInvalidVersionOffer,
		},
		{
			name:    "empty versions",
			offered: []protocol.Version{},
			wantErr: protocol.ErrInvalidVersionOffer,
		},
		{
			name:    "zero version",
			offered: []protocol.Version{0},
			wantErr: protocol.ErrInvalidVersionOffer,
		},
		{
			name:    "mixed valid and zero version",
			offered: []protocol.Version{protocol.Version1, 0},
			wantErr: protocol.ErrInvalidVersionOffer,
		},
		{
			name:    "duplicate supported version",
			offered: []protocol.Version{protocol.Version1, protocol.Version1},
			wantErr: protocol.ErrInvalidVersionOffer,
		},
		{
			name:    "duplicate unsupported version",
			offered: []protocol.Version{protocol.Version1, 2, 2},
			wantErr: protocol.ErrInvalidVersionOffer,
		},
		{
			name:    "too many versions",
			offered: []protocol.Version{1, 2, 3, 4, 5, 6, 7, 8, 9},
			wantErr: protocol.ErrInvalidVersionOffer,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := protocol.NegotiateVersion(tt.offered)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf(
					"expected error %v, got %v",
					tt.wantErr,
					err,
				)
			}

			if got != tt.want {
				t.Errorf(
					"expected version %d, got %d",
					tt.want,
					got,
				)
			}
		})
	}
}

func TestSupportedVersions(t *testing.T) {
	versions := protocol.SupportedVersions()

	if len(versions) == 0 {
		t.Fatal("expected supported versions")
	}

	if !protocol.IsSupportedVersion(protocol.CurrentVersion) {
		t.Fatal("current version must be supported")
	}

	if protocol.IsSupportedVersion(0) {
		t.Fatal("zero version must not be supported")
	}

	if protocol.IsSupportedVersion(65535) {
		t.Fatal("unknown version must not be supported")
	}

	// Changing the returned slice must not change
	// the supported versions of the implementation.
	versions[0] = 0

	if !protocol.IsSupportedVersion(protocol.Version1) {
		t.Fatal("supported versions were modified externally")
	}
}
