package openbao_test

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/codify-studios/swellfin/internal/integrations/openbao"
)

// TestOpenBaoIntegration runs only against an explicitly
// configured, dedicated OpenBao test instance.
func TestOpenBaoIntegration(t *testing.T) {
	address := os.Getenv(
		"SWELLFIN_TEST_OPENBAO_ADDRESS",
	)

	if address == "" {
		t.Skip(
			"dedicated OpenBao TLS test instance not configured",
		)
	}

	cfg := openbao.Config{
		Address:    address,
		InstanceID: "integration",

		Mount: os.Getenv(
			"SWELLFIN_TEST_OPENBAO_MOUNT",
		),

		KeyName: os.Getenv(
			"SWELLFIN_TEST_OPENBAO_KEY",
		),

		Namespace: os.Getenv(
			"SWELLFIN_TEST_OPENBAO_NAMESPACE",
		),

		TokenFile: os.Getenv(
			"SWELLFIN_TEST_OPENBAO_TOKEN_FILE",
		),

		CAFile: os.Getenv(
			"SWELLFIN_TEST_OPENBAO_CA_FILE",
		),
	}

	ctx := context.Background()

	provider, err := openbao.New(
		ctx,
		cfg,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()

	service := testService(t, provider)
	binding := testBinding()

	value := []byte(
		"disposable integration test",
	)

	envelope, err := service.Seal(
		ctx,
		binding,
		value,
	)
	if err != nil {
		t.Fatal(err)
	}

	rewrapped, err := service.Rewrap(
		ctx,
		binding,
		envelope,
	)
	if err != nil {
		t.Fatal(err)
	}

	got, err := service.Open(
		ctx,
		binding,
		rewrapped,
	)

	if err != nil ||
		!bytes.Equal(got, value) {
		t.Fatal("live OpenBao round trip failed", err)
	}

	clear(got)

	other := binding
	other.VersionID = testBinding().VersionID

	got, err = service.Open(
		ctx,
		other,
		rewrapped,
	)

	if err == nil || got != nil {
		t.Fatal("live OpenBao accepted foreign context")
	}
}
