package openbao

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

// Do not return or log remote response bodies, token contents,
// request bodies, network error URLs or JSON decoding errors.
// They may contain sensitive material.
func (p *Provider) call(
	ctx context.Context,
	method string,
	operation string,
	input any,
	output any,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	tokenData, err := encryption.ReadPrivateFile(
		p.tokenFile,
		maxTokenBytes,
	)
	if err != nil {
		return encryption.ErrProviderUnavailable
	}
	defer clear(tokenData)

	token := strings.TrimSpace(
		string(tokenData),
	)

	if token == "" ||
		strings.ContainsAny(token, " \t\r\n") {
		return encryption.ErrProviderUnavailable
	}

	var body []byte

	if input != nil {
		body, err = json.Marshal(input)
		if err != nil {
			return encryption.ErrProviderUnavailable
		}
		defer clear(body)
	}

	endpoint := p.base +
		"/v1/" +
		p.mount +
		"/" +
		operation +
		"/" +
		p.keyName

	req, err := http.NewRequestWithContext(
		ctx,
		method,
		endpoint,
		bytes.NewReader(body),
	)
	if err != nil {
		return encryption.ErrProviderUnavailable
	}

	req.Header.Set("X-Vault-Token", token)
	req.Header.Set("Accept", "application/json")

	if p.namespace != "" {
		req.Header.Set(
			"X-Vault-Namespace",
			p.namespace,
		)
	}

	if input != nil {
		req.Header.Set(
			"Content-Type",
			"application/json",
		)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		return encryption.ErrProviderUnavailable
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return encryption.ErrProviderUnavailable
	}

	response, err := io.ReadAll(
		io.LimitReader(
			resp.Body,
			maxBaoResponseBytes+1,
		),
	)
	defer clear(response)

	if err != nil ||
		len(response) > maxBaoResponseBytes {
		return encryption.ErrProviderUnavailable
	}

	var result struct {
		Data json.RawMessage `json:"data"`
	}

	if err := json.Unmarshal(
		response,
		&result,
	); err != nil {
		return encryption.ErrProviderUnavailable
	}
	defer clear(result.Data)

	if len(result.Data) == 0 ||
		string(result.Data) == "null" {
		return encryption.ErrProviderUnavailable
	}

	if err := json.Unmarshal(
		result.Data,
		output,
	); err != nil {
		return encryption.ErrProviderUnavailable
	}

	return nil
}
