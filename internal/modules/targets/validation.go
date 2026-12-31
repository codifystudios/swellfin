package targets

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

var slugPattern = regexp.MustCompile(
	`^[a-z0-9]+(-[a-z0-9]+)*$`,
)

// Normalize trims the input and checks it against the rules for a new target.
func (input CreateInput) Normalize() (CreateInput, error) {
	metadata, err := UpdateInput{
		Name:        input.Name,
		Slug:        input.Slug,
		Description: input.Description,
	}.Normalize()
	if err != nil {
		return CreateInput{}, err
	}

	if !SupportedProvider(input.Provider) {
		return CreateInput{}, fmt.Errorf(
			"%w: unsupported provider",
			ErrInvalidInput,
		)
	}

	return CreateInput{
		Name:        metadata.Name,
		Slug:        metadata.Slug,
		Description: metadata.Description,
		Provider:    input.Provider,
	}, nil
}

// Normalize trims the input and checks it against the rules for a target.
func (input UpdateInput) Normalize() (UpdateInput, error) {
	input.Name = strings.TrimSpace(input.Name)
	input.Slug = strings.ToLower(strings.TrimSpace(input.Slug))
	input.Description = strings.TrimSpace(input.Description)

	if !utf8.ValidString(input.Name) ||
		!utf8.ValidString(input.Description) ||
		strings.ContainsRune(input.Name, 0) ||
		strings.ContainsRune(input.Description, 0) {
		return UpdateInput{}, fmt.Errorf(
			"%w: invalid text",
			ErrInvalidInput,
		)
	}

	if input.Name == "" || len(input.Name) > 120 {
		return UpdateInput{}, fmt.Errorf(
			"%w: name must contain between 1 and 120 bytes",
			ErrInvalidInput,
		)
	}

	if len(input.Slug) > 63 ||
		!slugPattern.MatchString(input.Slug) {
		return UpdateInput{}, fmt.Errorf(
			"%w: invalid slug",
			ErrInvalidInput,
		)
	}

	if len(input.Description) > 1000 {
		return UpdateInput{}, fmt.Errorf(
			"%w: description is too long",
			ErrInvalidInput,
		)
	}

	return input, nil
}
