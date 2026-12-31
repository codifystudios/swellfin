package app

import (
	"context"

	"github.com/codify-studios/swellfin/internal/app/keyproviders"
	"github.com/codify-studios/swellfin/internal/platform/config"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

func newSecretEncryption(
	ctx context.Context,
	cfg config.SecretsConfig,
) (*encryption.Service, func(), error) {
	return keyproviders.Open(ctx, cfg)
}
