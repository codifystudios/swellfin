package projects_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/codify-studios/swellfin/internal/modules/projects"
)

func TestValidateCreateInput(t *testing.T) {
	t.Run("normalizes input", func(t *testing.T) {
		input := projects.CreateInput{
			Name:        "  My Backend  ",
			Slug:        "  My-Backend  ",
			Description: "  Backend service  ",
		}

		result, err := input.Normalize()
		if err != nil {
			t.Fatal(err)
		}

		expected := projects.CreateInput{
			Name:        "My Backend",
			Slug:        "my-backend",
			Description: "Backend service",
		}

		if result != expected {
			t.Errorf("expected %+v, got %+v", expected, result)
		}
	})

	t.Run("accepts empty description", func(t *testing.T) {
		_, err := projects.CreateInput{
			Name: "Backend",
			Slug: "backend",
		}.Normalize()
		if err != nil {
			t.Fatal(err)
		}
	})

	tests := []struct {
		name  string
		input projects.CreateInput
	}{
		{
			name: "empty name",
			input: projects.CreateInput{
				Slug: "backend",
			},
		},
		{
			name: "name too long",
			input: projects.CreateInput{
				Name: strings.Repeat("a", 121),
				Slug: "backend",
			},
		},
		{
			name: "empty slug",
			input: projects.CreateInput{
				Name: "Backend",
			},
		},
		{
			name: "slug too long",
			input: projects.CreateInput{
				Name: "Backend",
				Slug: strings.Repeat("a", 64),
			},
		},
		{
			name: "slug with spaces",
			input: projects.CreateInput{
				Name: "Backend",
				Slug: "my backend",
			},
		},
		{
			name: "invalid slug characters",
			input: projects.CreateInput{
				Name: "Backend",
				Slug: "my_backend",
			},
		},
		{
			name: "leading hyphen",
			input: projects.CreateInput{
				Name: "Backend",
				Slug: "-backend",
			},
		},
		{
			name: "trailing hyphen",
			input: projects.CreateInput{
				Name: "Backend",
				Slug: "backend-",
			},
		},
		{
			name: "consecutive hyphens",
			input: projects.CreateInput{
				Name: "Backend",
				Slug: "my--backend",
			},
		},
		{
			name: "description too long",
			input: projects.CreateInput{
				Name:        "Backend",
				Slug:        "backend",
				Description: strings.Repeat("a", 1001),
			},
		},
		{
			name: "invalid UTF-8",
			input: projects.CreateInput{
				Name: string([]byte{0xff}),
				Slug: "backend",
			},
		},
		{
			name: "null byte",
			input: projects.CreateInput{
				Name: "Back\x00end",
				Slug: "backend",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := test.input.Normalize()

			if !errors.Is(err, projects.ErrInvalidInput) {
				t.Fatalf(
					"expected invalid input, got %v",
					err,
				)
			}
		})
	}
}
