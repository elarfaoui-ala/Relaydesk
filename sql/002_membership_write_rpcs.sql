-- Narrow membership write RPCs.
--
-- Direct table access remains SELECT-only for relaydesk_app under FORCE RLS.
-- SECURITY DEFINER functions run as relaydesk_rpc (BYPASSRLS, NOSUPERUSER) so
-- onboarding can cross the membership boundary once, under explicit checks:
-- create an organization, invite a member by email, accept your own invite.
-- No dynamic SQL; search_path is pinned to pg_catalog, public.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'relaydesk_rpc') THEN
    CREATE ROLE relaydesk_rpc NOLOGIN BYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
  END IF;
END $$;

GRANT USAGE ON SCHEMA public TO relaydesk_rpc;
GRANT SELECT ON users TO relaydesk_rpc;
GRANT SELECT, INSERT, UPDATE ON organizations, memberships TO relaydesk_rpc;

CREATE OR REPLACE FUNCTION current_user_id() RETURNS uuid
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
  SELECT NULLIF(current_setting('app.current_user', true), '')::uuid
$$;

CREATE OR REPLACE FUNCTION create_organization(p_name text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_user uuid := current_user_id();
  v_org uuid;
BEGIN
  IF v_user IS NULL OR char_length(trim(coalesce(p_name, ''))) = 0 THEN
    RAISE EXCEPTION 'invalid organization request' USING ERRCODE = '22023';
  END IF;

  INSERT INTO organizations (name, created_by) VALUES (trim(p_name), v_user)
    RETURNING id INTO v_org;

  INSERT INTO memberships (organization_id, user_id, role, status, accepted_at)
    VALUES (v_org, v_user, 'owner', 'active', now());

  RETURN v_org;
END;
$$;

CREATE OR REPLACE FUNCTION invite_member(p_organization_id uuid, p_email text, p_role text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_actor uuid := current_user_id();
  v_target uuid;
  v_membership uuid;
BEGIN
  IF v_actor IS NULL OR p_role NOT IN ('admin', 'member') THEN
    RAISE EXCEPTION 'invalid invitation request' USING ERRCODE = '22023';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM memberships
    WHERE organization_id = p_organization_id
      AND user_id = v_actor
      AND status = 'active'
      AND role = 'owner'
  ) THEN
    RAISE EXCEPTION 'only an organization owner can invite members' USING ERRCODE = '42501';
  END IF;

  SELECT id INTO v_target FROM users
   WHERE lower(email) = lower(trim(coalesce(p_email, '')));
  IF v_target IS NULL THEN
    RAISE EXCEPTION 'user not found' USING ERRCODE = '22023';
  END IF;

  INSERT INTO memberships (organization_id, user_id, role, status)
    VALUES (p_organization_id, v_target, p_role, 'invited')
    RETURNING id INTO v_membership;

  RETURN v_membership;
END;
$$;

CREATE OR REPLACE FUNCTION accept_invitation(p_membership_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
  IF current_user_id() IS NULL THEN
    RAISE EXCEPTION 'identity required' USING ERRCODE = '42501';
  END IF;

  UPDATE memberships
     SET status = 'active', accepted_at = now()
   WHERE id = p_membership_id
     AND user_id = current_user_id()
     AND status = 'invited';

  IF NOT FOUND THEN
    RAISE EXCEPTION 'invitation not found' USING ERRCODE = '22023';
  END IF;
END;
$$;

ALTER FUNCTION current_user_id() OWNER TO relaydesk_rpc;
ALTER FUNCTION create_organization(text) OWNER TO relaydesk_rpc;
ALTER FUNCTION invite_member(uuid, text, text) OWNER TO relaydesk_rpc;
ALTER FUNCTION accept_invitation(uuid) OWNER TO relaydesk_rpc;

REVOKE ALL ON FUNCTION current_user_id() FROM PUBLIC;
REVOKE ALL ON FUNCTION create_organization(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION invite_member(uuid, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION accept_invitation(uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION current_user_id() TO relaydesk_app;
GRANT EXECUTE ON FUNCTION create_organization(text) TO relaydesk_app;
GRANT EXECUTE ON FUNCTION invite_member(uuid, text, text) TO relaydesk_app;
GRANT EXECUTE ON FUNCTION accept_invitation(uuid) TO relaydesk_app;
