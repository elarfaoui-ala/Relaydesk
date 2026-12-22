-- Relaydesk initial trust-boundary slice.
--
-- The runtime connects as relaydesk_app (NOSUPERUSER NOBYPASSRLS). Migrations
-- run as the database owner. Every tenant table uses FORCE ROW LEVEL SECURITY,
-- and the application role has SELECT only: no direct writes yet.
--
-- This slice proves fail-closed reads and constraints. Membership write RPCs
-- (create organization, invite, accept) are the next slice.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'relaydesk_app') THEN
    CREATE ROLE relaydesk_app LOGIN PASSWORD 'relaydesk_app' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
END $$;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email text NOT NULL UNIQUE CHECK (position('@' in email) > 1),
  full_name text NOT NULL CHECK (char_length(trim(full_name)) > 0),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS organizations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL CHECK (char_length(trim(name)) > 0),
  created_by uuid NOT NULL REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS memberships (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
  status text NOT NULL CHECK (status IN ('invited', 'active')),
  created_at timestamptz NOT NULL DEFAULT now(),
  accepted_at timestamptz,
  UNIQUE (organization_id, user_id),
  CHECK ((status = 'active' AND accepted_at IS NOT NULL) OR (status = 'invited' AND accepted_at IS NULL))
);

CREATE INDEX IF NOT EXISTS memberships_user_id_idx ON memberships(user_id);
CREATE INDEX IF NOT EXISTS memberships_org_id_idx ON memberships(organization_id);

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE ROW LEVEL SECURITY;
ALTER TABLE memberships FORCE ROW LEVEL SECURITY;

-- Re-runnable during local development.
DROP POLICY IF EXISTS users_self_select ON users;
DROP POLICY IF EXISTS organizations_member_select ON organizations;
DROP POLICY IF EXISTS memberships_self_select ON memberships;

-- Users can only read their own profile.
CREATE POLICY users_self_select ON users
  FOR SELECT
  USING (id = NULLIF(current_setting('app.current_user', true), '')::uuid);

-- Organizations are visible only to active members.
CREATE POLICY organizations_member_select ON organizations
  FOR SELECT
  USING (
    EXISTS (
      SELECT 1 FROM memberships m
      WHERE m.organization_id = organizations.id
        AND m.user_id = NULLIF(current_setting('app.current_user', true), '')::uuid
        AND m.status = 'active'
    )
  );

-- Memberships are visible only to the owning user.
-- SELECT-only on purpose: no self-service privilege escalation.
CREATE POLICY memberships_self_select ON memberships
  FOR SELECT
  USING (user_id = NULLIF(current_setting('app.current_user', true), '')::uuid);

GRANT USAGE ON SCHEMA public TO relaydesk_app;
GRANT SELECT ON users, organizations, memberships TO relaydesk_app;
