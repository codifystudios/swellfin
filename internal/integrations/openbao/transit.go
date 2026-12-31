package openbao

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"

	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

// The derived-key context remains stable across Transit key
// versions, allowing server-side rewrap without changing
// the encrypted secret value.
func (p *Provider) bindingContext(
	binding []byte,
) string {
	data := []byte(
		"swellfin/openbao-transit-wrap/v1\x00",
	)

	data = append(data, p.ref.KeyID...)
	data = append(data, 0)
	data = append(data, binding...)

	digest := sha256.Sum256(data)

	return base64.StdEncoding.EncodeToString(
		digest[:],
	)
}

func (p *Provider) Wrap(
	ctx context.Context,
	dek []byte,
	binding []byte,
) (encryption.WrappedKey, error) {
	if len(dek) != encryption.KeyBytes ||
		len(binding) == 0 {
		return encryption.WrappedKey{}, encryption.ErrInvalidEnvelope
	}

	request := struct {
		Plaintext string `json:"plaintext"`
		Context   string `json:"context"`
	}{
		Plaintext: base64.StdEncoding.EncodeToString(dek),
		Context:   p.bindingContext(binding),
	}

	var result struct {
		Ciphertext string `json:"ciphertext"`
	}

	err := p.call(
		ctx,
		http.MethodPost,
		"encrypt",
		request,
		&result,
	)
	if err != nil {
		return encryption.WrappedKey{}, err
	}

	return p.parseWrapped(result.Ciphertext)
}

func (p *Provider) Unwrap(
	ctx context.Context,
	wrapped encryption.WrappedKey,
	binding []byte,
) ([]byte, error) {
	if err := p.validateWrapped(
		wrapped,
		binding,
	); err != nil {
		return nil, err
	}

	request := struct {
		Ciphertext string `json:"ciphertext"`
		Context    string `json:"context"`
	}{
		Ciphertext: string(wrapped.Ciphertext),
		Context:    p.bindingContext(binding),
	}

	var result struct {
		Plaintext string `json:"plaintext"`
	}

	err := p.call(
		ctx,
		http.MethodPost,
		"decrypt",
		request,
		&result,
	)
	if err != nil {
		return nil, err
	}

	dek, err := base64.StdEncoding.
		Strict().
		DecodeString(result.Plaintext)

	if err != nil || len(dek) != encryption.KeyBytes {
		clear(dek)

		return nil, encryption.ErrDecryption
	}

	return dek, nil
}

func (p *Provider) Rewrap(
	ctx context.Context,
	wrapped encryption.WrappedKey,
	binding []byte,
) (encryption.WrappedKey, error) {
	if err := p.validateWrapped(
		wrapped,
		binding,
	); err != nil {
		return encryption.WrappedKey{}, err
	}

	request := struct {
		Ciphertext string `json:"ciphertext"`
		Context    string `json:"context"`
	}{
		Ciphertext: string(wrapped.Ciphertext),
		Context:    p.bindingContext(binding),
	}

	var result struct {
		Ciphertext string `json:"ciphertext"`
	}

	err := p.call(
		ctx,
		http.MethodPost,
		"rewrap",
		request,
		&result,
	)
	if err != nil {
		return encryption.WrappedKey{}, err
	}

	updated, err := p.parseWrapped(
		result.Ciphertext,
	)

	if err != nil ||
		updated.Version < wrapped.Version {
		return encryption.WrappedKey{}, encryption.ErrInvalidEnvelope
	}

	return updated, nil
}

func (p *Provider) parseWrapped(
	value string,
) (encryption.WrappedKey, error) {
	if len(value) > encryption.MaxWrappedKeyBytes {
		return encryption.WrappedKey{}, encryption.ErrInvalidEnvelope
	}

	parts := strings.SplitN(value, ":", 3)

	if len(parts) != 3 ||
		parts[0] != "vault" ||
		!strings.HasPrefix(parts[1], "v") {
		return encryption.WrappedKey{}, encryption.ErrInvalidEnvelope
	}

	version, err := strconv.ParseUint(
		strings.TrimPrefix(parts[1], "v"),
		10,
		32,
	)

	if err != nil ||
		version == 0 ||
		"v"+strconv.FormatUint(version, 10) != parts[1] {
		return encryption.WrappedKey{}, encryption.ErrInvalidEnvelope
	}

	raw, err := base64.StdEncoding.
		Strict().
		DecodeString(parts[2])

	if err != nil ||
		len(raw) != encryption.KeyBytes+encryption.GCMOverhead {
		return encryption.WrappedKey{}, encryption.ErrInvalidEnvelope
	}

	return encryption.WrappedKey{
		Ref:        p.ref,
		Version:    uint32(version),
		Ciphertext: []byte(value),
	}, nil
}

func (p *Provider) validateWrapped(
	wrapped encryption.WrappedKey,
	binding []byte,
) error {
	if wrapped.Ref != p.ref ||
		len(binding) == 0 ||
		len(wrapped.Ciphertext) > encryption.MaxWrappedKeyBytes {
		return encryption.ErrInvalidEnvelope
	}

	parsed, err := p.parseWrapped(
		string(wrapped.Ciphertext),
	)

	if err != nil ||
		parsed.Version != wrapped.Version {
		return encryption.ErrInvalidEnvelope
	}

	return nil
}
