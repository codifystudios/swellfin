-- +goose Up
-- Modify "service_tokens" table
ALTER TABLE "service_tokens" ALTER COLUMN "created_by" DROP NOT NULL;
