-- +goose Up
-- Modify "agent_commands" table
ALTER TABLE "agent_commands" ADD CONSTRAINT "agent_command_error_code_length" CHECK (char_length((error_code)::text) <= 64);
-- Modify "agents" table
ALTER TABLE "agents" ADD CONSTRAINT "agent_version_length" CHECK (char_length((agent_version)::text) <= 64);
-- Modify "audit_events" table
ALTER TABLE "audit_events" ADD CONSTRAINT "audit_event_action_length" CHECK ((char_length((action)::text) >= 1) AND (char_length((action)::text) <= 120)), ADD CONSTRAINT "audit_event_actor_type_valid" CHECK ((actor_type)::text = ANY ((ARRAY['user'::character varying, 'system'::character varying, 'service'::character varying])::text[])), ADD CONSTRAINT "audit_event_outcome_valid" CHECK ((outcome)::text = ANY ((ARRAY['success'::character varying, 'denied'::character varying, 'failure'::character varying])::text[])), ADD CONSTRAINT "audit_event_resource_type_length" CHECK ((char_length((resource_type)::text) >= 1) AND (char_length((resource_type)::text) <= 64));
-- Modify "deployment_targets" table
ALTER TABLE "deployment_targets" ADD CONSTRAINT "deployment_target_description_length" CHECK (char_length((description)::text) <= 1000), ADD CONSTRAINT "deployment_target_name_length" CHECK ((char_length((name)::text) >= 1) AND (char_length((name)::text) <= 120)), ADD CONSTRAINT "deployment_target_provider_valid" CHECK ((provider)::text = ANY ((ARRAY['docker'::character varying, 'podman'::character varying])::text[])), ADD CONSTRAINT "deployment_target_slug_length" CHECK ((char_length((slug)::text) >= 1) AND (char_length((slug)::text) <= 63));
-- Modify "environments" table
ALTER TABLE "environments" ADD CONSTRAINT "environment_description_length" CHECK (char_length((description)::text) <= 1000), ADD CONSTRAINT "environment_name_length" CHECK ((char_length((name)::text) >= 1) AND (char_length((name)::text) <= 120)), ADD CONSTRAINT "environment_slug_length" CHECK ((char_length((slug)::text) >= 1) AND (char_length((slug)::text) <= 63));
-- Modify "operations" table
ALTER TABLE "operations" ADD CONSTRAINT "operation_error_code_length" CHECK (char_length((error_code)::text) <= 80), ADD CONSTRAINT "operation_idempotency_key_length" CHECK ((char_length((idempotency_key)::text) >= 1) AND (char_length((idempotency_key)::text) <= 128)), ADD CONSTRAINT "operation_kind_length" CHECK ((char_length((kind)::text) >= 1) AND (char_length((kind)::text) <= 80));
-- Modify "projects" table
ALTER TABLE "projects" ADD CONSTRAINT "project_description_length" CHECK (char_length((description)::text) <= 1000), ADD CONSTRAINT "project_name_length" CHECK ((char_length((name)::text) >= 1) AND (char_length((name)::text) <= 120)), ADD CONSTRAINT "project_slug_length" CHECK ((char_length((slug)::text) >= 1) AND (char_length((slug)::text) <= 63));
-- Modify "secret_versions" table
ALTER TABLE "secret_versions" ADD CONSTRAINT "secret_version_algorithm_length" CHECK ((char_length((algorithm)::text) >= 1) AND (char_length((algorithm)::text) <= 64)), ADD CONSTRAINT "secret_version_key_id_length" CHECK ((char_length((key_id)::text) >= 1) AND (char_length((key_id)::text) <= 512)), ADD CONSTRAINT "secret_version_key_provider_length" CHECK ((char_length((key_provider)::text) >= 1) AND (char_length((key_provider)::text) <= 64));
-- Modify "service_tokens" table
ALTER TABLE "service_tokens" ADD CONSTRAINT "service_token_name_length" CHECK ((char_length((name)::text) >= 1) AND (char_length((name)::text) <= 120)), ADD CONSTRAINT "service_token_role_valid" CHECK ((role)::text = ANY ((ARRAY['owner'::character varying, 'admin'::character varying, 'member'::character varying, 'viewer'::character varying])::text[]));
-- Modify "users" table
ALTER TABLE "users" ADD CONSTRAINT "user_display_name_length" CHECK ((char_length((display_name)::text) >= 1) AND (char_length((display_name)::text) <= 120)), ADD CONSTRAINT "user_email_length" CHECK ((char_length((email)::text) >= 1) AND (char_length((email)::text) <= 254)), ADD CONSTRAINT "user_password_hash_present" CHECK ((password_hash)::text <> ''::text);
-- Modify "workspace_memberships" table
ALTER TABLE "workspace_memberships" ADD CONSTRAINT "workspace_membership_role_valid" CHECK ((role)::text = ANY ((ARRAY['owner'::character varying, 'admin'::character varying, 'member'::character varying, 'viewer'::character varying])::text[]));
-- Modify "workspaces" table
ALTER TABLE "workspaces" ADD CONSTRAINT "workspace_name_length" CHECK ((char_length((name)::text) >= 1) AND (char_length((name)::text) <= 120)), ADD CONSTRAINT "workspace_slug_length" CHECK ((char_length((slug)::text) >= 1) AND (char_length((slug)::text) <= 63));
