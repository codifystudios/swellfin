package environments

import (
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

type Summary struct {
	ID                 string     `json:"id"`
	WorkspaceID        string     `json:"workspaceId"`
	ProjectID          string     `json:"projectId"`
	DeploymentTargetID *string    `json:"deploymentTargetId"`
	Name               string     `json:"name"`
	Slug               string     `json:"slug"`
	Description        string     `json:"description"`
	CreatedAt          time.Time  `json:"createdAt"`
	UpdatedAt          time.Time  `json:"updatedAt"`
	ArchivedAt         *time.Time `json:"archivedAt"`
}

type CreateInput struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description"`
}

type UpdateInput struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description"`
}

type DeleteInput struct {
	ConfirmationSlug string `json:"confirmationSlug"`
}

type UpdateResult struct {
	Environment Summary
	Changed     bool
}

type LifecycleResult struct {
	Environment Summary
	Changed     bool
}

type BindingResult struct {
	Environment Summary
	Changed     bool
}

type DeleteResult struct {
	WorkspaceID   string `json:"workspaceId"`
	ProjectID     string `json:"projectId"`
	EnvironmentID string `json:"environmentId"`
}

type ListResponse struct {
	Environments []Summary `json:"environments"`
}

var slugPattern = regexp.MustCompile(
	`^[a-z0-9]+(-[a-z0-9]+)*$`,
)

// Normalize trims the input and checks it against the rules for an environment.
func (input CreateInput) Normalize() (CreateInput, error) {
	input.Name = strings.TrimSpace(input.Name)
	input.Slug = strings.ToLower(
		strings.TrimSpace(input.Slug),
	)
	input.Description = strings.TrimSpace(
		input.Description,
	)

	if !utf8.ValidString(input.Name) ||
		!utf8.ValidString(input.Description) ||
		strings.ContainsRune(input.Name, 0) ||
		strings.ContainsRune(input.Description, 0) {
		return CreateInput{}, fmt.Errorf(
			"%w: invalid text",
			ErrInvalidInput,
		)
	}

	if input.Name == "" || len(input.Name) > 120 {
		return CreateInput{}, fmt.Errorf(
			"%w: name must contain between 1 and 120 bytes",
			ErrInvalidInput,
		)
	}

	if len(input.Slug) > 63 ||
		!slugPattern.MatchString(input.Slug) {
		return CreateInput{}, fmt.Errorf(
			"%w: invalid slug",
			ErrInvalidInput,
		)
	}

	if len(input.Description) > 1000 {
		return CreateInput{}, fmt.Errorf(
			"%w: description is too long",
			ErrInvalidInput,
		)
	}

	return input, nil
}
