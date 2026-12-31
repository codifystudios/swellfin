package targets_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/codify-studios/swellfin/internal/modules/targets"
)

func TestProviderCatalog(t *testing.T) {
	providers := targets.Providers()

	if len(providers) != 2 {
		t.Fatalf("expected 2 providers, got %d", len(providers))
	}

	seen := make(map[targets.Provider]bool)

	for _, provider := range providers {
		if seen[provider.ID] {
			t.Fatalf("duplicate provider: %s", provider.ID)
		}

		seen[provider.ID] = true

		if provider.Name == "" || provider.Description == "" {
			t.Fatalf("missing metadata for provider %s", provider.ID)
		}
	}

	if !seen[targets.ProviderDocker] || !seen[targets.ProviderPodman] {
		t.Fatal("expected Docker and Podman providers")
	}

	providers[0].ID = "modified"

	if !targets.SupportedProvider(targets.ProviderDocker) {
		t.Fatal("provider catalog was unexpectedly mutated")
	}

	for _, provider := range []targets.Provider{
		"",
		"unknown",
		"compose",
		"kubernetes",
		"Docker",
		"docker ",
	} {
		if targets.SupportedProvider(provider) {
			t.Errorf("unexpected supported provider: %q", provider)
		}
	}
}

func TestValidateTargetCreateInput(t *testing.T) {
	for _, provider := range []targets.Provider{targets.ProviderDocker, targets.ProviderPodman} {
		t.Run(string(provider), func(t *testing.T) {
			result, err := targets.CreateInput{
				Name:        "  Test target  ",
				Slug:        "  TEST-TARGET  ",
				Description: "  Test description  ",
				Provider:    provider,
			}.Normalize()
			if err != nil {
				t.Fatal(err)
			}

			want := targets.CreateInput{
				Name:        "Test target",
				Slug:        "test-target",
				Description: "Test description",
				Provider:    provider,
			}

			if result != want {
				t.Fatalf("got %+v, want %+v", result, want)
			}
		})
	}

	_, err := targets.CreateInput{
		Name:     "Target",
		Slug:     "target",
		Provider: "kubernetes",
	}.Normalize()
	if !errors.Is(err, targets.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
}

func TestValidateTargetUpdateInput(t *testing.T) {
	valid := targets.UpdateInput{
		Name:        strings.Repeat("a", 120),
		Slug:        strings.Repeat("b", 63),
		Description: strings.Repeat("c", 1000),
	}

	if _, err := valid.Normalize(); err != nil {
		t.Fatalf("valid boundary values rejected: %v", err)
	}

	tests := []struct {
		name  string
		input targets.UpdateInput
	}{
		{"empty name", targets.UpdateInput{Name: " ", Slug: "valid"}},
		{"long name", targets.UpdateInput{Name: strings.Repeat("é", 61), Slug: "valid"}},
		{"empty slug", targets.UpdateInput{Name: "Valid"}},
		{"long slug", targets.UpdateInput{Name: "Valid", Slug: strings.Repeat("a", 64)}},
		{"invalid slug", targets.UpdateInput{Name: "Valid", Slug: "not_valid"}},
		{"leading hyphen", targets.UpdateInput{Name: "Valid", Slug: "-invalid"}},
		{"repeated hyphen", targets.UpdateInput{Name: "Valid", Slug: "not--valid"}},
		{"long description", targets.UpdateInput{Name: "Valid", Slug: "valid", Description: strings.Repeat("a", 1001)}},
		{"null in name", targets.UpdateInput{Name: "invalid\x00", Slug: "valid"}},
		{"null in description", targets.UpdateInput{Name: "Valid", Slug: "valid", Description: "invalid\x00"}},
		{"invalid UTF-8 name", targets.UpdateInput{Name: string([]byte{0xff}), Slug: "valid"}},
		{"invalid UTF-8 description", targets.UpdateInput{Name: "Valid", Slug: "valid", Description: string([]byte{0xff})}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.input.Normalize()

			if !errors.Is(err, targets.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput, got %v", err)
			}
		})
	}
}
