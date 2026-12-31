-- +goose Up
-- Create "service_tokens" table
CREATE TABLE "service_tokens" ("id" uuid NOT NULL, "name" character varying NOT NULL, "role" character varying NOT NULL, "token_hash" bytea NOT NULL, "created_by" uuid NOT NULL, "created_at" timestamptz NOT NULL, "expires_at" timestamptz NOT NULL, "revoked_at" timestamptz NULL, "workspace_id" uuid NOT NULL, PRIMARY KEY ("id"), CONSTRAINT "service_tokens_workspaces_service_tokens" FOREIGN KEY ("workspace_id") REFERENCES "workspaces" ("id") ON UPDATE NO ACTION ON DELETE RESTRICT, CONSTRAINT "service_token_expiration" CHECK ((expires_at > created_at) AND (expires_at <= (created_at + '8760:00:00'::interval))), CONSTRAINT "service_token_hash_length" CHECK (octet_length(token_hash) = 32), CONSTRAINT "service_token_revoked_at" CHECK ((revoked_at IS NULL) OR (revoked_at >= created_at)));
-- Create index "servicetoken_token_hash" to table: "service_tokens"
CREATE UNIQUE INDEX "servicetoken_token_hash" ON "service_tokens" ("token_hash");
-- Create index "servicetoken_workspace_id_created_at" to table: "service_tokens"
CREATE INDEX "servicetoken_workspace_id_created_at" ON "service_tokens" ("workspace_id", "created_at");
