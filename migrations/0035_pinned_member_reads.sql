-- rbac_group_members runs its statements by EXECUTE, each parsed as it runs, by its caller's
-- search_path, as plpgsql parses every statement it runs. Their unnest and array_agg are pg_catalog's
-- of any array or element, which an overload of text's own in any schema on that path, one named
-- after pg_catalog too, is taken over, so a role that may create in such a schema could hand every
-- check, list and change other members of a group, or none. They now name pg_catalog's, as the
-- package's other functions do. unnest of two arrays in FROM stays as it is: PostgreSQL expands only
-- that spelling into one pg_catalog.unnest for each array. Replacing it keeps its owner and who may
-- execute it, and takes no lock on the tables.
CREATE OR REPLACE FUNCTION rbac_group_members(tenant text, groups text[], at timestamptz, principals text[], standing boolean)
    RETURNS TABLE (group_id text, principal text, guest boolean) LANGUAGE plpgsql STABLE PARALLEL RESTRICTED
    SET enable_seqscan = off AS $$
DECLARE
    places CONSTANT text := ' FROM (SELECT DISTINCT id COLLATE "C" AS id FROM pg_catalog.unnest($2::text[]) AS u(id)) g CROSS JOIN LATERAL (
          SELECT p.group_id, p.principal FROM rbac_members p
          WHERE p.tenant = $1 AND p.group_id = g.id AND p.principal NOT LIKE ''group:%''
            AND (p.expires_at IS NULL OR p.expires_at > $3) AND ($4 IS NULL OR p.principal = ANY ($4))
          ORDER BY p.principal, p.source) m';
    ids  text[];
    keys text[];
BEGIN
    -- Planning the query costs more than finding no groups.
    IF coalesce(pg_catalog.cardinality(groups), 0) = 0 THEN
        RETURN;
    END IF;
    IF standing IS NOT TRUE THEN
        RETURN QUERY EXECUTE 'SELECT m.group_id::text, m.principal::text, NULL::boolean' || places
            USING tenant, groups, at, principals;
        RETURN;
    END IF;
    EXECUTE 'SELECT pg_catalog.array_agg(m.group_id), pg_catalog.array_agg(m.principal)' || places
        INTO ids, keys USING tenant, groups, at, principals;
    RETURN QUERY EXECUTE 'SELECT u.g, u.p, s.guest FROM unnest($2::text[], $3::text[]) AS u(g, p)
        JOIN (SELECT principal, guest FROM rbac_memberships WHERE tenant = $1 AND principal = ANY ($3::text[])
          AND NOT suspended AND (expires_at IS NULL OR expires_at > $4) OFFSET 0) s ON s.principal = u.p COLLATE "C"'
        USING tenant, ids, keys, at;
END $$;
