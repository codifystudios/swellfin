-- +goose Up
-- Browser sessions of the dashboard. Only the SHA-256 hash of a token is stored.
CREATE TABLE "sessions" (
  "token_hash" bytea NOT NULL,
  "data" bytea NOT NULL,
  "expires_at" timestamptz NOT NULL,
  PRIMARY KEY ("token_hash")
);
CREATE INDEX "sessions_expires_at" ON "sessions" ("expires_at");
