package encryption_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

func TestEnvelopeRoundTripAndIsolation(t *testing.T) {
	ctx := context.Background()

	provider := testLocal(
		t,
		"test-key",
		1,
		testKeyEntry(t, 1),
	)

	service := testService(t, provider)
	binding := testBinding()

	value := []byte{0, 1, 2, 255, 10, 0}

	first, err := service.Seal(
		ctx,
		binding,
		value,
	)
	if err != nil {
		t.Fatal(err)
	}

	second, err := service.Seal(
		ctx,
		binding,
		value,
	)
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(first.Ciphertext, second.Ciphertext) ||
		bytes.Equal(
			first.WrappedKey.Ciphertext,
			second.WrappedKey.Ciphertext,
		) {
		t.Fatal("encryption did not randomize ciphertext")
	}

	opened, err := service.Open(
		ctx,
		binding,
		first,
	)
	if err != nil || !bytes.Equal(opened, value) {
		t.Fatal("round trip failed", err)
	}

	clear(opened)

	tests := map[string]func(*encryption.Binding){
		"workspace": func(b *encryption.Binding) {
			b.WorkspaceID = uuid.New()
		},
		"environment": func(b *encryption.Binding) {
			b.EnvironmentID = uuid.New()
		},
		"scope": func(b *encryption.Binding) {
			b.EnvironmentID = uuid.Nil
		},
		"secret": func(b *encryption.Binding) {
			b.SecretID = uuid.New()
		},
		"version": func(b *encryption.Binding) {
			b.VersionID = uuid.New()
		},
	}

	for name, modify := range tests {
		t.Run(name, func(t *testing.T) {
			other := binding
			modify(&other)

			got, err := service.Open(
				ctx,
				other,
				first,
			)
			if err == nil || got != nil {
				t.Fatal("cross-context decryption succeeded")
			}
		})
	}

	t.Run("bad value ciphertext", func(t *testing.T) {
		tampered := first

		tampered.Ciphertext = bytes.Clone(
			first.Ciphertext,
		)

		tampered.Ciphertext[len(tampered.Ciphertext)-1] ^= 1

		got, err := service.Open(
			ctx,
			binding,
			tampered,
		)

		if !errors.Is(err, encryption.ErrDecryption) ||
			got != nil {
			t.Fatal("tampered ciphertext accepted")
		}
	})

	t.Run("bad wrapped key", func(t *testing.T) {
		tampered := first

		tampered.WrappedKey.Ciphertext = bytes.Clone(
			first.WrappedKey.Ciphertext,
		)

		tampered.WrappedKey.Ciphertext[0] ^= 1

		got, err := service.Open(
			ctx,
			binding,
			tampered,
		)

		if !errors.Is(err, encryption.ErrDecryption) ||
			got != nil {
			t.Fatal("tampered wrapped key accepted")
		}
	})

	t.Run("unknown format", func(t *testing.T) {
		tampered := first
		tampered.FormatVersion++

		_, err := service.Open(
			ctx,
			binding,
			tampered,
		)

		if !errors.Is(err, encryption.ErrInvalidEnvelope) {
			t.Fatal("unknown format accepted")
		}
	})

	t.Run("unknown algorithm", func(t *testing.T) {
		tampered := first
		tampered.Algorithm = "unknown"

		_, err := service.Open(
			ctx,
			binding,
			tampered,
		)

		if !errors.Is(err, encryption.ErrInvalidEnvelope) {
			t.Fatal("unknown algorithm accepted")
		}
	})

	t.Run("unknown provider", func(t *testing.T) {
		tampered := first
		tampered.WrappedKey.Ref.Provider = "unknown"

		_, err := service.Open(
			ctx,
			binding,
			tampered,
		)

		if !errors.Is(err, encryption.ErrKeyUnavailable) {
			t.Fatal("unknown provider accepted")
		}
	})

	t.Run("unknown wrapping version", func(t *testing.T) {
		tampered := first
		tampered.WrappedKey.Version++

		_, err := service.Open(
			ctx,
			binding,
			tampered,
		)

		if !errors.Is(err, encryption.ErrKeyUnavailable) {
			t.Fatal("unknown wrapping key accepted")
		}
	})

	t.Run("swap wrapped data key", func(t *testing.T) {
		tampered := first
		tampered.WrappedKey = second.WrappedKey

		_, err := service.Open(
			ctx,
			binding,
			tampered,
		)

		if !errors.Is(err, encryption.ErrDecryption) {
			t.Fatal("mismatched data key accepted")
		}
	})

	t.Run("workspace scope and empty value", func(t *testing.T) {
		workspace := binding
		workspace.EnvironmentID = uuid.Nil

		empty, err := service.Seal(
			ctx,
			workspace,
			nil,
		)
		if err != nil {
			t.Fatal(err)
		}

		got, err := service.Open(
			ctx,
			workspace,
			empty,
		)

		if err != nil || len(got) != 0 {
			t.Fatal("empty value failed")
		}
	})

	t.Run("size and context", func(t *testing.T) {
		_, err := service.Seal(
			ctx,
			binding,
			make([]byte, encryption.MaxSecretBytes+1),
		)

		if !errors.Is(err, encryption.ErrInvalidValue) {
			t.Fatal("oversized value accepted")
		}

		_, err = service.Seal(
			ctx,
			encryption.Binding{},
			nil,
		)

		if !errors.Is(err, encryption.ErrInvalidContext) {
			t.Fatal("invalid context accepted")
		}

		canceled, cancel := context.WithCancel(ctx)
		cancel()

		_, err = service.Seal(
			canceled,
			binding,
			nil,
		)

		if !errors.Is(err, context.Canceled) {
			t.Fatal("cancellation ignored")
		}
	})
}

func TestEnvelopeKeyRotation(t *testing.T) {
	ctx := context.Background()
	binding := testBinding()

	oldKey := testKeyEntry(t, 1)
	newKey := testKeyEntry(t, 2)

	old := testService(
		t,
		testLocal(t, "test-key", 1, oldKey),
	)

	value := []byte("rotation test")

	envelope, err := old.Seal(
		ctx,
		binding,
		value,
	)
	if err != nil {
		t.Fatal(err)
	}

	rotated := testService(
		t,
		testLocal(
			t,
			"test-key",
			2,
			oldKey,
			newKey,
		),
	)

	replaced, err := rotated.Rewrap(
		ctx,
		binding,
		envelope,
	)
	if err != nil {
		t.Fatal(err)
	}

	if replaced.WrappedKey.Version != 2 ||
		!bytes.Equal(
			replaced.Ciphertext,
			envelope.Ciphertext,
		) ||
		bytes.Equal(
			replaced.WrappedKey.Ciphertext,
			envelope.WrappedKey.Ciphertext,
		) {
		t.Fatal("rewrap did not preserve encrypted value")
	}

	retired := testService(
		t,
		testLocal(t, "test-key", 2, newKey),
	)

	for _, service := range []*encryption.Service{
		rotated,
		retired,
	} {
		got, err := service.Open(
			ctx,
			binding,
			replaced,
		)

		if err != nil ||
			!bytes.Equal(got, value) {
			t.Fatal("rotated record not decryptable", err)
		}

		clear(got)
	}

	_, err = retired.Open(
		ctx,
		binding,
		envelope,
	)

	if !errors.Is(err, encryption.ErrKeyUnavailable) {
		t.Fatal("retired key unexpectedly available")
	}

	other := testLocal(
		t,
		"other-key",
		1,
		testKeyEntry(t, 1),
	)

	migrator := testService(
		t,
		other,
		testLocal(t, "test-key", 2, newKey),
	)

	migrated, err := migrator.Rewrap(
		ctx,
		binding,
		replaced,
	)
	if err != nil {
		t.Fatal(err)
	}

	got, err := testService(t, other).Open(
		ctx,
		binding,
		migrated,
	)

	if err != nil ||
		!bytes.Equal(got, value) {
		t.Fatal("provider migration failed", err)
	}

	clear(got)
}
