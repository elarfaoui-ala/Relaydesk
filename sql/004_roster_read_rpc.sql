-- Tenant-scoped roster read for the web UI.
--
-- memberships rows are only self-visible under RLS (ADR 0001) to avoid a
-- self-referencing policy. This RPC gives active organization members a
-- bounded roster view without widening table SELECT policies. It runs as
-- relaydesk_rpc (BYPASSRLS) but enforces active-membership authorization
-- explicitly and returns no rows for non-members.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'relaydesk_rpc') THEN
    CREATE ROLE relaydesk_rpc NOLOGIN BYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
  END IF;
END $$;

CREATE OR REPLACE FUNCTION list_organization_members(p_organization_id uuid)
RETURNS TABLE (
  membership_id uuid,
  user_id uuid,
  email text,
  full_name text,
  role text,
  status text,
  accepted_at timestamptz,
  revoked_at timestamptz
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_actor uuid := current_user_id();
BEGIN
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'identity required' USING ERRCODE = '42501';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM memberships m
    WHERE m.organization_id = p_organization_id
      AND m.user_id = v_actor
      AND m.status = 'active'
  ) THEN
    -- No existence leak: non-members and unknown orgs both return an empty set.
    RETURN;
  END IF;

  RETURN QUERY
  SELECT m.id, u.id, u.email, u.full_name, m.role, m.status, m.accepted_at, m.revoked_at
    FROM memberships m
    JOIN users u ON u.id = m.user_id
   WHERE m.organization_id = p_organization_id
   ORDER BY
     CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END,
     CASE m.status WHEN 'active' THEN 0 WHEN 'invited' THEN 1 ELSE 2 END,
     u.email;
END;
$$;

ALTER FUNCTION list_organization_members(uuid) OWNER TO relaydesk_rpc;
REVOKE ALL ON FUNCTION list_organization_members(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION list_organization_members(uuid) TO relaydesk_app;
