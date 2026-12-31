package environments_test

import (
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/principal"
)

func asUser(id uuid.UUID) principal.Principal { return principal.User(id) }
