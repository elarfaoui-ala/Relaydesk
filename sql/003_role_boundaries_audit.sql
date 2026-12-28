-- Organization audit log and role-boundary write RPCs.
--
-- relaydesk_app stays SELECT-only on tables and calls narrow SECURITY DEFINER
-- functions owned by relaydesk_rpc. Every successful membership write emits an
-- audit row in the same transaction. Audit rows cannot be updated or deleted.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'relaydesk_rpc') THEN
    CREATE ROLE relaydesk_rpc NOLOGIN BYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
  END IF;
END $$;

ALTER TABLE memberships ADD COLUMN IF NOT EXISTS revoked_at timestamptz;

ALTER TABLE memberships DROP CONSTRAINT IF EXISTS memberships_check;
ALTER TABLE memberships DROP CONSTRAINT IF EXISTS memberships_status_check;
ALTER TABLE memberships DROP CONSTRAINT IF EXISTS memberships_status_timestamps_check;

ALTER TABLE memberships ADD CONSTRAINT memberships_status_check
  CHECK (status IN ('invited', 'active', 'revoked'));

ALTER TABLE memberships ADD CONSTRAINT memberships_status_timestamps_check
  CHECK (
    (status = 'invited' AND accepted_at IS NULL AND revoked_at IS NULL) OR
    (status = 'active' AND accepted_at IS NOT NULL AND revoked_at IS NULL) OR
    (status = 'revoked' AND revoked_at IS NOT NULL)
  );

CREATE TABLE IF NOT EXISTS organization_audit_log (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  actor_user_id uuid NOT NULL REFERENCES users(id),
  action text NOT NULL CHECK (
    action IN (
      'organization_created',
      'member_invited',
      'invitation_accepted',
      'invitation_revoked',
      'member_role_changed',
      'member_revoked'
    )
  ),
  subject_user_id uuid NOT NULL REFERENCES users(id),
  details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object'),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS organization_audit_log_org_idx
  ON organization_audit_log(organization_id, created_at);

ALTER TABLE organization_audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE organization_audit_log FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS organization_audit_log_active_member_select ON organization_audit_log;
CREATE POLICY organization_audit_log_active_member_select ON organization_audit_log
  FOR SELECT
  USING (
    EXISTS (
      SELECT 1 FROM memberships m
      WHERE m.organization_id = organization_audit_log.organization_id
        AND m.user_id = NULLIF(current_setting('app.current_user', true), '')::uuid
        AND m.status = 'active'
    )
  );

GRANT SELECT ON organization_audit_log TO relaydesk_app;
GRANT INSERT ON organization_audit_log TO relaydesk_rpc;

CREATE OR REPLACE FUNCTION prevent_audit_log_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  RAISE EXCEPTION 'organization_audit_log is append-only' USING ERRCODE = '42501';
END;
$$;

DROP TRIGGER IF EXISTS organization_audit_log_append_only ON organization_audit_log;
CREATE TRIGGER organization_audit_log_append_only
  BEFORE UPDATE OR DELETE ON organization_audit_log
  FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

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

  INSERT INTO organization_audit_log (organization_id, actor_user_id, action, subject_user_id, details)
    VALUES (v_org, v_user, 'organization_created', v_user, jsonb_build_object('name', trim(p_name)));

  RETURN v_org;
END;
$$;

CREATE OR REPLACE FUNCTION invite_member(p_organization_id uuid, p_email text, p_role text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_actor uuid := current_user_id();
  v_target uuid;
  v_existing_id uuid;
  v_existing_status text;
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

  SELECT id, status INTO v_existing_id, v_existing_status
    FROM memberships
   WHERE organization_id = p_organization_id AND user_id = v_target
   FOR UPDATE;

  IF FOUND AND v_existing_status <> 'revoked' THEN
    RAISE EXCEPTION 'membership already exists' USING ERRCODE = '23505';
  END IF;

  IF FOUND THEN
    UPDATE memberships
       SET role = p_role, status = 'invited', accepted_at = NULL, revoked_at = NULL
     WHERE id = v_existing_id
     RETURNING id INTO v_membership;
  ELSE
    INSERT INTO memberships (organization_id, user_id, role, status)
      VALUES (p_organization_id, v_target, p_role, 'invited')
      RETURNING id INTO v_membership;
  END IF;

  INSERT INTO organization_audit_log (organization_id, actor_user_id, action, subject_user_id, details)
    VALUES (p_organization_id, v_actor, 'member_invited', v_target, jsonb_build_object('role', p_role));

  RETURN v_membership;
END;
$$;

CREATE OR REPLACE FUNCTION accept_invitation(p_membership_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_actor uuid := current_user_id();
  v_org uuid;
  v_role text;
BEGIN
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'identity required' USING ERRCODE = '42501';
  END IF;

  UPDATE memberships
     SET status = 'active', accepted_at = now()
   WHERE id = p_membership_id
     AND user_id = v_actor
     AND status = 'invited'
  RETURNING organization_id, role INTO v_org, v_role;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'invitation not found' USING ERRCODE = '22023';
  END IF;

  INSERT INTO organization_audit_log (organization_id, actor_user_id, action, subject_user_id, details)
    VALUES (v_org, v_actor, 'invitation_accepted', v_actor, jsonb_build_object('role', v_role));
END;
$$;

CREATE OR REPLACE FUNCTION change_membership_role(
  p_organization_id uuid, p_target_user_id uuid, p_new_role text
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_actor uuid := current_user_id();
  v_target_role text;
  v_target_status text;
BEGIN
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'identity required' USING ERRCODE = '42501';
  END IF;

  IF p_new_role IS NULL OR p_new_role NOT IN ('admin', 'member') THEN
    RAISE EXCEPTION 'role must be admin or member' USING ERRCODE = '22023';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM memberships
    WHERE organization_id = p_organization_id
      AND user_id = v_actor
      AND status = 'active'
      AND role = 'owner'
  ) THEN
    RAISE EXCEPTION 'only an organization owner can change roles' USING ERRCODE = '42501';
  END IF;

  SELECT role, status INTO v_target_role, v_target_status
    FROM memberships
   WHERE organization_id = p_organization_id AND user_id = p_target_user_id
   FOR UPDATE;

  IF NOT FOUND OR v_target_status <> 'active' THEN
    RAISE EXCEPTION 'active membership not found' USING ERRCODE = '22023';
  END IF;

  IF v_target_role = 'owner' OR v_target_role = p_new_role THEN
    RAISE EXCEPTION 'invalid role transition' USING ERRCODE = '22023';
  END IF;

  UPDATE memberships SET role = p_new_role
   WHERE organization_id = p_organization_id AND user_id = p_target_user_id;

  INSERT INTO organization_audit_log (organization_id, actor_user_id, action, subject_user_id, details)
    VALUES (
      p_organization_id, v_actor, 'member_role_changed', p_target_user_id,
      jsonb_build_object('old_role', v_target_role, 'new_role', p_new_role)
    );
END;
$$;

CREATE OR REPLACE FUNCTION revoke_membership(p_organization_id uuid, p_target_user_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_actor uuid := current_user_id();
  v_target_role text;
  v_target_status text;
  v_action text;
BEGIN
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'identity required' USING ERRCODE = '42501';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM memberships
    WHERE organization_id = p_organization_id
      AND user_id = v_actor
      AND status = 'active'
      AND role = 'owner'
  ) THEN
    RAISE EXCEPTION 'only an organization owner can revoke memberships' USING ERRCODE = '42501';
  END IF;

  SELECT role, status INTO v_target_role, v_target_status
    FROM memberships
   WHERE organization_id = p_organization_id AND user_id = p_target_user_id
   FOR UPDATE;

  IF NOT FOUND OR v_target_status = 'revoked' THEN
    RAISE EXCEPTION 'revocable membership not found' USING ERRCODE = '22023';
  END IF;

  IF v_target_role = 'owner' THEN
    RAISE EXCEPTION 'cannot revoke an owner membership' USING ERRCODE = '22023';
  END IF;

  UPDATE memberships SET status = 'revoked', revoked_at = now()
   WHERE organization_id = p_organization_id AND user_id = p_target_user_id;

  v_action := CASE WHEN v_target_status = 'invited' THEN 'invitation_revoked' ELSE 'member_revoked' END;

  INSERT INTO organization_audit_log (organization_id, actor_user_id, action, subject_user_id, details)
    VALUES (
      p_organization_id, v_actor, v_action, p_target_user_id,
      jsonb_build_object('previous_status', v_target_status, 'role', v_target_role)
    );
END;
$$;

ALTER FUNCTION prevent_audit_log_mutation() OWNER TO relaydesk_rpc;
ALTER FUNCTION create_organization(text) OWNER TO relaydesk_rpc;
ALTER FUNCTION invite_member(uuid, text, text) OWNER TO relaydesk_rpc;
ALTER FUNCTION accept_invitation(uuid) OWNER TO relaydesk_rpc;
ALTER FUNCTION change_membership_role(uuid, uuid, text) OWNER TO relaydesk_rpc;
ALTER FUNCTION revoke_membership(uuid, uuid) OWNER TO relaydesk_rpc;

REVOKE ALL ON FUNCTION prevent_audit_log_mutation() FROM PUBLIC;
REVOKE ALL ON FUNCTION create_organization(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION invite_member(uuid, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION accept_invitation(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION change_membership_role(uuid, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION revoke_membership(uuid, uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION create_organization(text) TO relaydesk_app;
GRANT EXECUTE ON FUNCTION invite_member(uuid, text, text) TO relaydesk_app;
GRANT EXECUTE ON FUNCTION accept_invitation(uuid) TO relaydesk_app;
GRANT EXECUTE ON FUNCTION change_membership_role(uuid, uuid, text) TO relaydesk_app;
GRANT EXECUTE ON FUNCTION revoke_membership(uuid, uuid) TO relaydesk_app;
