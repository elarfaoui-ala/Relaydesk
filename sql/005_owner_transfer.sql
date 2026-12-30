-- Atomic organization ownership transfer and single-active-owner invariant.
--
-- relaydesk_app remains SELECT-only on tables and gains EXECUTE only on
-- transfer_ownership. Ownership moves from the current active owner to an
-- active admin/member in one transaction: the previous owner becomes admin,
-- the target becomes owner, and an audit row is written in the same commit.

CREATE UNIQUE INDEX IF NOT EXISTS memberships_single_active_owner_idx
  ON memberships (organization_id)
  WHERE role = 'owner' AND status = 'active';

ALTER TABLE organization_audit_log DROP CONSTRAINT IF EXISTS organization_audit_log_action_check;
ALTER TABLE organization_audit_log ADD CONSTRAINT organization_audit_log_action_check
  CHECK (
    action IN (
      'organization_created',
      'member_invited',
      'invitation_accepted',
      'invitation_revoked',
      'member_role_changed',
      'member_revoked',
      'ownership_transferred'
    )
  );

CREATE OR REPLACE FUNCTION transfer_ownership(
  p_organization_id uuid, p_target_user_id uuid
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

  -- Serialize ownership transfers per organization. Checking actor ownership
  -- AFTER acquiring this lock guarantees Read Committed observes any transfer
  -- that committed while we were waiting on the lock.
  PERFORM 1 FROM organizations WHERE id = p_organization_id FOR UPDATE;

  IF NOT EXISTS (
    SELECT 1 FROM memberships
    WHERE organization_id = p_organization_id
      AND user_id = v_actor
      AND status = 'active'
      AND role = 'owner'
  ) THEN
    RAISE EXCEPTION 'only the active organization owner can transfer ownership' USING ERRCODE = '42501';
  END IF;

  IF p_target_user_id IS NULL OR p_target_user_id = v_actor THEN
    RAISE EXCEPTION 'target user must differ from current owner' USING ERRCODE = '22023';
  END IF;

  -- Lock target row to serialize with concurrent revocations/role changes.
  -- FOR UPDATE returns the latest committed row version after any wait.
  SELECT role, status INTO v_target_role, v_target_status
    FROM memberships
   WHERE organization_id = p_organization_id AND user_id = p_target_user_id
   FOR UPDATE;

  IF NOT FOUND OR v_target_status <> 'active' OR v_target_role NOT IN ('admin', 'member') THEN
    RAISE EXCEPTION 'target must be an active admin or member' USING ERRCODE = '22023';
  END IF;

  -- Demote then promote inside one transaction: other transactions only see
  -- committed snapshots (never zero or two owners), and sequential UPDATEs do
  -- not collide with memberships_single_active_owner_idx.
  UPDATE memberships SET role = 'admin'
   WHERE organization_id = p_organization_id AND user_id = v_actor;

  UPDATE memberships SET role = 'owner'
   WHERE organization_id = p_organization_id AND user_id = p_target_user_id;

  INSERT INTO organization_audit_log (organization_id, actor_user_id, action, subject_user_id, details)
    VALUES (
      p_organization_id, v_actor, 'ownership_transferred', p_target_user_id,
      jsonb_build_object('previous_owner_new_role', 'admin')
    );
END;
$$;

ALTER FUNCTION transfer_ownership(uuid, uuid) OWNER TO relaydesk_rpc;
REVOKE ALL ON FUNCTION transfer_ownership(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION transfer_ownership(uuid, uuid) TO relaydesk_app;
