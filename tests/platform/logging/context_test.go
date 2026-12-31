package logging_test

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/logging"
)

func TestRequestID(t *testing.T) {
	ctx := context.Background()

	if logging.RequestID(ctx) != uuid.Nil {
		t.Error("expected empty request ID")
	}

	id := uuid.New()

	requestCtx := logging.WithRequestID(ctx, id)

	if logging.RequestID(requestCtx) != id {
		t.Error("unexpected request ID")
	}

	if logging.RequestID(ctx) != uuid.Nil {
		t.Error("original context was modified")
	}
}

func TestContextHandler(t *testing.T) {
	var output bytes.Buffer

	logger, err := logging.New(&output, logging.Options{
		Level:  "debug",
		Format: "json",
	})
	if err != nil {
		t.Fatal(err)
	}

	logger = logger.With(
		"service", "swellfin",
	)

	id := uuid.New()

	ctx := logging.WithRequestID(
		context.Background(),
		id,
	)

	logger.InfoContext(ctx, "test message")

	var result struct {
		RequestID string `json:"request_id"`
		Service   string `json:"service"`
	}

	if err := json.Unmarshal(output.Bytes(), &result); err != nil {
		t.Fatal(err)
	}

	if result.RequestID != id.String() {
		t.Errorf(
			"expected request ID %s, got %s",
			id,
			result.RequestID,
		)
	}

	if result.Service != "swellfin" {
		t.Error("existing logger attribute is missing")
	}
}
