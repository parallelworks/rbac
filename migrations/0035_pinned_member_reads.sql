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

-- rbac_as_of_views, which Migrate runs on the package's schema alone and an administrator runs by
-- hand, as AsOf's error says, on its own search_path, compared an oid with a regclass and with an
-- integer, and read history's columns by a name with jsonb's ? and ->>: pg_catalog has none of
-- those operators exact in both types, so an overload of one in any schema on that path, one named
-- after pg_catalog too, ran as the administrator, and could have the views read another column of
-- history as a principal, or find no views to remake. It now casts each to the types of
-- pg_catalog's operator, or names that, and the views it makes name pg_catalog's max. It takes no
-- search_path of its own, as it makes the views beside the schema first on its caller's. Replacing
-- it keeps its owner, who may execute it and the views it made, and takes no lock on them.
CREATE OR REPLACE FUNCTION rbac_as_of_views() RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    here     pg_catalog.text := pg_catalog.current_schema();
    history  pg_catalog.text := pg_catalog.format('%I.rbac_history', pg_catalog.current_schema());
    me       pg_catalog.oid := (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER);
    tables   CONSTANT pg_catalog.text[] := '{rbac_grants,rbac_roles,rbac_denies,rbac_eligibilities,rbac_memberships,rbac_groups,rbac_members}';
    -- As AsOf sets them: the time is written in UTC with its era and read back by the format it was
    -- written in, whatever the reader's DateStyle and TimeZone.
    at       CONSTANT pg_catalog.text := $q$pg_catalog.to_timestamp(pg_catalog.current_setting('rbac.as_of'), 'YYYY-MM-DD HH24:MI:SS.US TZH BC')$q$;
    tenant   CONSTANT pg_catalog.text := $q$pg_catalog.current_setting('rbac.as_of_tenant')$q$;
    cluster  CONSTANT pg_catalog.text := $q$pg_catalog.current_setting('rbac.as_of_cluster')::pg_catalog.int8$q$;
    -- Of history, %1$s, the versions of the entity %2$L in the tenant %5$s that are each one's row's
    -- last counted by the time %3$s, by the cluster %4$s reading them: byTime's later, writtenLater
    -- and byCommit, each naming a later version's entity as h's own, as PruneHistory's do (above).
    last     CONSTANT pg_catalog.text := $q$h.tenant = %5$s AND h.entity = %2$L
          AND h.op NOT IN ('delete', 'expire') AND h.effective_at <= %3$s
          AND (h.txid, h.cluster) IS DISTINCT FROM (pg_catalog.pg_current_xact_id_if_assigned(), %4$s)
          AND CASE WHEN (SELECT CASE WHEN l.id > h.id AND ((l.txid = h.txid AND l.cluster IS NOT DISTINCT FROM h.cluster) OR (l.txid, l.cluster) IS DISTINCT FROM (pg_catalog.pg_current_xact_id_if_assigned(), %4$s)
            AND coalesce((SELECT pg_catalog.max(c.effective_at) FROM %1$s c WHERE c.entity = 'commit' AND c.txid = l.txid
                AND c.cluster IS NOT DISTINCT FROM l.cluster),
              l.effective_at) <= %3$s) THEN l.id
            ELSE (SELECT n.id FROM %1$s n WHERE n.tenant = h.tenant AND n.entity = h.entity AND n.key = h.key AND n.id > h.id
              AND n.effective_at <= %3$s AND ((n.txid = h.txid AND n.cluster IS NOT DISTINCT FROM h.cluster) OR (n.txid, n.cluster) IS DISTINCT FROM (pg_catalog.pg_current_xact_id_if_assigned(), %4$s)
            AND coalesce((SELECT pg_catalog.max(c.effective_at) FROM %1$s c WHERE c.entity = 'commit' AND c.txid = n.txid
                AND c.cluster IS NOT DISTINCT FROM n.cluster),
              n.effective_at) <= %3$s)
                AND (n.effective_at, n.id) > (h.effective_at, h.id)
              ORDER BY n.effective_at, n.id LIMIT 1) END
            FROM (SELECT n.id, n.txid, n.effective_at, n.cluster FROM %1$s n
              WHERE n.tenant = h.tenant AND n.entity = h.entity AND n.key = h.key AND n.effective_at <= %3$s
                AND (n.effective_at, n.id) > (h.effective_at, h.id)
              ORDER BY n.effective_at DESC, n.id DESC LIMIT 1) l) IS NOT NULL THEN false
            ELSE (SELECT CASE WHEN c.at IS NULL THEN NOT EXISTS (SELECT FROM %1$s n WHERE n.tenant = h.tenant AND n.entity = h.entity AND n.key = h.key AND n.id > h.id
              AND n.effective_at <= %3$s AND ((n.txid = h.txid AND n.cluster IS NOT DISTINCT FROM h.cluster) OR (n.txid, n.cluster) IS DISTINCT FROM (pg_catalog.pg_current_xact_id_if_assigned(), %4$s)
            AND coalesce((SELECT pg_catalog.max(c.effective_at) FROM %1$s c WHERE c.entity = 'commit' AND c.txid = n.txid
                AND c.cluster IS NOT DISTINCT FROM n.cluster),
              n.effective_at) <= %3$s)) ELSE c.at <= %3$s END
            FROM (SELECT pg_catalog.max(c.effective_at) AS at FROM %1$s c WHERE c.entity = 'commit' AND c.txid = h.txid
              AND c.cluster IS NOT DISTINCT FROM h.cluster) c) END$q$;
    -- Whether h counts by the time: byTime's counts.
    counts   CONSTANT pg_catalog.text := $q$h.effective_at <= %3$s AND (h.txid, h.cluster) IS DISTINCT FROM (pg_catalog.pg_current_xact_id_if_assigned(), %4$s)
            AND coalesce((SELECT pg_catalog.max(c.effective_at) FROM %1$s c WHERE c.entity = 'commit' AND c.txid = h.txid
                AND c.cluster IS NOT DISTINCT FROM h.cluster),
              h.effective_at) <= %3$s$q$;
    named    pg_catalog.text;
    made     pg_catalog.oid[];
    views    pg_catalog.oid;
    e        record;
    selected pg_catalog.text;
    reader   pg_catalog.text;
BEGIN
    -- Those made before, whatever their schema and the package's are named now: the role's, outside
    -- every session's temporary schema (above).
    made := ARRAY(SELECT DISTINCT v.relnamespace FROM pg_catalog.pg_depend d
        JOIN pg_catalog.pg_rewrite w ON w.oid = d.objid
        JOIN pg_catalog.pg_class v ON v.oid = w.ev_class
        WHERE d.classid = 'pg_catalog.pg_rewrite'::pg_catalog.regclass::pg_catalog.oid
          AND d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass::pg_catalog.oid
          AND d.refobjid = history::pg_catalog.regclass::pg_catalog.oid AND v.relkind = 'v' AND v.relname = ANY (tables)
          AND v.relowner = me AND NOT pg_catalog.pg_is_other_temp_schema(v.relnamespace)
          AND v.relnamespace <> pg_catalog.pg_my_temp_schema());
    IF pg_catalog.cardinality(made) > 1 THEN
        RAISE EXCEPTION 'views named as the package''s tables read % in several schemas: %', history, made::pg_catalog.regnamespace[]
            USING ERRCODE = 'duplicate_schema';
    END IF;
    views := made[1];
    IF views IS NULL THEN
        IF pg_catalog.octet_length(here) > 57 THEN
            RAISE EXCEPTION 'schema % is named in % bytes, too many for the schema of AsOf''s views, named as it with _as_of after, in at most 63',
                here, pg_catalog.octet_length(here)
                USING ERRCODE = 'name_too_long', HINT = 'Rename it to a name of at most 57 bytes, and set the search_path to that.';
        END IF;
        named := here || '_as_of';
        views := pg_catalog.to_regnamespace(pg_catalog.quote_ident(named));
        IF views IS NULL THEN
            BEGIN
                EXECUTE pg_catalog.format('CREATE SCHEMA %I', named);
            EXCEPTION WHEN insufficient_privilege THEN
                RAISE EXCEPTION 'the role % may not make schema % for AsOf''s views, which takes CREATE on the database', CURRENT_USER, named
                    USING ERRCODE = 'insufficient_privilege',
                    HINT = pg_catalog.format('Have a superuser run CREATE SCHEMA %I AUTHORIZATION %I, and migrate again.', named, CURRENT_USER);
            END;
            views := pg_catalog.to_regnamespace(pg_catalog.quote_ident(named));
        END IF;
    END IF;
    -- Made here, made for the role or made by an earlier migration, it is checked alike: where the
    -- views are made already, it holds them, the role's, and nothing else.
    IF (SELECT n.nspowner FROM pg_catalog.pg_namespace n WHERE n.oid = views) <> me
        OR EXISTS (SELECT FROM pg_catalog.aclexplode((SELECT n.nspacl FROM pg_catalog.pg_namespace n WHERE n.oid = views)) a
                   WHERE a.privilege_type = 'CREATE' AND a.grantee <> me)
        OR EXISTS (SELECT FROM pg_catalog.pg_depend d
                   WHERE d.refclassid = 'pg_catalog.pg_namespace'::pg_catalog.regclass::pg_catalog.oid AND d.refobjid = views
                     AND d.classid <> 'pg_catalog.pg_default_acl'::pg_catalog.regclass::pg_catalog.oid
                     AND NOT (made[1] IS NOT NULL AND d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass::pg_catalog.oid
                       AND d.objid IN (SELECT v.oid FROM pg_catalog.pg_class v
                         WHERE v.relnamespace = views AND v.relkind = 'v' AND v.relowner = me AND v.relname = ANY (tables)))) THEN
        RAISE EXCEPTION 'schema % is not one to make AsOf''s views in: it holds something other than them, is another role''s than %, or another may create in it',
            views::pg_catalog.regnamespace, CURRENT_USER
            USING ERRCODE = 'invalid_schema_definition',
            HINT = 'Make it empty, AUTHORIZATION the role that migrates, with CREATE granted to no other, as by that role''s default privileges.';
    END IF;
    FOR e IN SELECT * FROM (VALUES
        ('rbac_grants', 'grant', '{"tenant": "tenant", "principal": "principal", "role": "role", "scope": "scope"}'),
        ('rbac_roles', 'role', '{"tenant": "tenant", "id": "key"}'),
        ('rbac_denies', 'deny', '{"tenant": "tenant", "scope": "scope"}'),
        ('rbac_eligibilities', 'eligibility', '{"tenant": "tenant", "principal": "principal", "role": "role", "scope": "scope"}'),
        ('rbac_memberships', 'membership', '{"tenant": "tenant", "principal": "key"}'),
        ('rbac_groups', 'group', '{"tenant": "tenant", "id": "key"}'),
        ('rbac_members', 'member', '{"tenant": "tenant", "group_id": "group_id", "principal": "principal"}')
    ) AS t(name, entity, copied) LOOP
        -- Each column as its row's version holds it, or as history copied it beside the version.
        selected := (SELECT pg_catalog.string_agg(CASE
                WHEN e.name = 'rbac_denies' AND a.attname = 'principals'
                    THEN pg_catalog.format($q$%I.rbac_text_array(h.after -> 'principals') COLLATE "C" AS principals$q$, here)
                WHEN a.attname = 'expires_at'
                    THEN $q$CASE r.expires_at WHEN 'infinity' THEN NULL WHEN '-infinity' THEN pg_catalog.timestamptz 'epoch' ELSE r.expires_at END AS expires_at$q$
                WHEN e.copied::pg_catalog.jsonb OPERATOR(pg_catalog.?) a.attname::pg_catalog.text
                    THEN pg_catalog.format('h.%I AS %I', e.copied::pg_catalog.jsonb OPERATOR(pg_catalog.->>) a.attname::pg_catalog.text, a.attname)
                ELSE pg_catalog.format('r.%I', a.attname) END, ', ' ORDER BY a.attnum)
            FROM pg_catalog.pg_attribute a
            WHERE a.attrelid = pg_catalog.format('%I.%I', here, e.name)::pg_catalog.regclass::pg_catalog.oid AND a.attnum > 0 AND NOT a.attisdropped);
        EXECUTE pg_catalog.format('CREATE OR REPLACE VIEW %s.%I WITH (security_invoker = true) AS ', views::pg_catalog.regnamespace, e.name)
            || pg_catalog.format(CASE WHEN e.entity = 'role' THEN
                $q$SELECT %6$s FROM (SELECT DISTINCT ON (h.key) h.* FROM %1$s h
                    WHERE h.tenant = %5$s AND h.entity = %2$L AND $q$ || counts || $q$
                    ORDER BY h.key, h.id DESC) h, LATERAL pg_catalog.jsonb_populate_record(NULL::%7$s, h.after) r
                WHERE h.op NOT IN ('delete', 'expire')$q$
            ELSE
                $q$SELECT %6$s FROM %1$s h, LATERAL pg_catalog.jsonb_populate_record(NULL::%7$s, h.after) r
                WHERE $q$ || last
            END, history, e.entity, at, cluster, tenant, selected, pg_catalog.format('%I.%I', here, e.name));
    END LOOP;
    -- Whoever may read history may read it through the views, as the role migrating, their owner,
    -- does already: one that may also use the package's schema, without which it reads no history,
    -- as the views name history by its oid, and USAGE isn't asked of a name never looked up.
    FOR reader IN SELECT DISTINCT CASE WHEN a.grantee = 0::pg_catalog.oid THEN 'PUBLIC' ELSE pg_catalog.quote_ident(r.rolname) END
        FROM pg_catalog.aclexplode((SELECT c.relacl FROM pg_catalog.pg_class c WHERE c.oid = history::pg_catalog.regclass::pg_catalog.oid)) a
        LEFT JOIN pg_catalog.pg_roles r ON r.oid = a.grantee
        WHERE a.privilege_type = 'SELECT' AND a.grantee <> me
          AND CASE WHEN a.grantee = 0::pg_catalog.oid
            THEN EXISTS (SELECT FROM pg_catalog.aclexplode((SELECT n.nspacl FROM pg_catalog.pg_namespace n WHERE n.nspname = here)) s
                         WHERE s.grantee = 0::pg_catalog.oid AND s.privilege_type = 'USAGE')
            ELSE pg_catalog.has_schema_privilege(a.grantee, (SELECT n.oid FROM pg_catalog.pg_namespace n WHERE n.nspname = here), 'USAGE') END LOOP
        EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %s TO %s', views::pg_catalog.regnamespace, reader);
        EXECUTE pg_catalog.format('GRANT SELECT ON ALL TABLES IN SCHEMA %s TO %s', views::pg_catalog.regnamespace, reader);
    END LOOP;
END $$;
