package rbac

import (
	"context"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// The package's statements name its tables and functions unqualified, so that AsOf's views stand
// in for the tables by the search_path, and find them by the session's path: a schema it names
// before the package's, or the session's temporary schema, which a path searches first unless it
// names it, holding a table or function of the same name has it read and written in their place.
// An empty rbac_denies there lifted every deny from a change, which granted what a deny on its
// scope removed from its actor, into the package's rbac_grants. So a change checks, in its first
// statement before its transaction and its first in it, that the session finds every table and
// function its statements name in one schema, not the session's temporary one, and refuses
// otherwise (shadowsSQL). A schema after the package's is never read, and isn't refused.

// shadowTables are the package's tables a change's statements name, and rbac_group_members, which
// they call, by their caller's search_path.
var shadowTables = []string{
	"rbac_grants", "rbac_denies", "rbac_eligibilities", "rbac_expired", "rbac_groups",
	"rbac_history", "rbac_members", "rbac_memberships", "rbac_roles",
}

// shadowFunctions are the package's functions a change's statements call, each by name and the
// oids of its arguments' types, which are pg_catalog's own and so fixed, and by its signature: a
// call naming a type for each argument takes the function of that very signature found first on
// the search_path.
var shadowFunctions = []struct{ name, args, signature string }{
	{"rbac_tenant_keys", "25 1009", "rbac_tenant_keys(pg_catalog.text, pg_catalog.text[])"},
	{"rbac_group_members", "25 1009 1184 1009 16", "rbac_group_members(pg_catalog.text, pg_catalog.text[], pg_catalog.timestamptz, pg_catalog.text[], pg_catalog.bool)"},
	{"rbac_changes_grants", "1009", "rbac_changes_grants(pg_catalog.text[])"},
	{"rbac_expired_through", "1184", "rbac_expired_through(pg_catalog.timestamptz)"},
}

// shadowsSQL is SQL for the package's tables and functions that the session's search_path finds
// apart, each as its name, its schema's name in UTF-8 as hex, which no client_encoding converts, and
// whether that is the session's temporary schema; or NULL where it finds every one in one schema,
// not the temporary one. Each table is found by to_regclass, as a statement finds it, and each
// function as the one of its signature in the schema the tables are in, which must be the only one
// of its name the path finds (to_regproc): found among every schema holding one, its cost would
// grow with the installations in the database. Only where it isn't are the others of its name read,
// and one in a schema the path names before it, of its very signature, of its parameters and more
// defaulted, or variadic, whose last parameter's elements stand for the package's last parameters,
// found apart: a call naming the package's parameters alone takes the one the path finds first of
// any, as each takes those very argument types, though the package's of its own signature is still
// visible (pg_function_is_visible). One of rbac_expired_through(VARIADIC timestamptz[]) was so called
// in place of the package's, and DeleteExpired recorded no time it deleted by, unrefused. Else the
// one to_regprocedure finds by the signature, where the tables' schema holds none. Neither costs a
// read of a catalog's rows by name on a session that finds the package's alone: a schema's name is
// read only for a refusal.
var shadowsSQL = shadowsQuery(false)

// pruneShadowsSQL is shadowsSQL for PruneHistory, which names history by the current schema, and
// the package's other tables nowhere: so with the current schema among what must be found in one
// schema, as a schema named before the package's would be, but none in the session's temporary
// schema, where no table of its stands in for history.
var pruneShadowsSQL = shadowsQuery(true)

// shadowsQuery is shadowsSQL, for a prune where prune.
func shadowsQuery(prune bool) string {
	tables := make([]string, len(shadowTables))
	for i, t := range shadowTables {
		tables[i] = "pg_catalog.to_regclass('" + t + "')"
	}
	functions := make([]string, len(shadowFunctions))
	for i, f := range shadowFunctions {
		functions[i] = "('" + f.name + "', '" + f.args + "', '" + f.signature + "', " + strconv.Itoa(strings.Count(f.args, " ")+1) + ")"
	}
	current, temporary := "", ""
	if prune {
		current = `
	  UNION ALL SELECT '` + currentSchema + `', n.oid FROM pg_catalog.pg_namespace n WHERE n.nspname OPERATOR(pg_catalog.=) pg_catalog.current_schema()`
		temporary = ` AND c.relnamespace OPERATOR(pg_catalog.<>) pg_catalog.pg_my_temp_schema()`
	}
	return `(WITH o AS MATERIALIZED (
	  SELECT c.relname::pg_catalog.text AS name, c.relnamespace AS ns FROM pg_catalog.pg_class c
	  WHERE c.oid OPERATOR(pg_catalog.=) ANY (ARRAY[` + strings.Join(tables, ", ") + `]::pg_catalog.oid[])` + temporary + current + `
	  UNION ALL
	  SELECT f.name, CASE WHEN p.oid IS NOT NULL AND pg_catalog.to_regproc(f.name)::pg_catalog.oid OPERATOR(pg_catalog.=) p.oid THEN p.pronamespace
	    ELSE coalesce((SELECT q.pronamespace FROM pg_catalog.pg_proc q JOIN pg_catalog.pg_namespace s ON s.oid OPERATOR(pg_catalog.=) q.pronamespace
	        WHERE q.proname OPERATOR(pg_catalog.=) f.name::pg_catalog.name AND q.oid OPERATOR(pg_catalog.<>) p.oid
	          AND q.pronamespace OPERATOR(pg_catalog.<>) pg_catalog.pg_my_temp_schema()
	          AND (q.proargtypes OPERATOR(pg_catalog.=) f.args::pg_catalog.oidvector
	            OR q.pronargs OPERATOR(pg_catalog.-) q.pronargdefaults OPERATOR(pg_catalog.<=) f.n
	              AND pg_catalog.starts_with(q.proargtypes::pg_catalog.text, f.args OPERATOR(pg_catalog.||) ' ')
	            OR q.provariadic OPERATOR(pg_catalog.<>) 0::pg_catalog.oid AND q.pronargs OPERATOR(pg_catalog.<=) f.n
	              AND NOT EXISTS (SELECT FROM pg_catalog.generate_series(0, f.n OPERATOR(pg_catalog.-) 1) AS a(i)
	                WHERE (pg_catalog.string_to_array(f.args, ' ')::pg_catalog.oid[])[a.i OPERATOR(pg_catalog.+) 1] OPERATOR(pg_catalog.<>)
	                  CASE WHEN a.i OPERATOR(pg_catalog.<) (q.pronargs OPERATOR(pg_catalog.-) 1) THEN q.proargtypes[a.i] ELSE q.provariadic END))
	          AND pg_catalog.array_position(pg_catalog.current_schemas(true), s.nspname) OPERATOR(pg_catalog.<)
	            pg_catalog.array_position(pg_catalog.current_schemas(true), (SELECT h.nspname FROM pg_catalog.pg_namespace h
	              WHERE h.oid OPERATOR(pg_catalog.=) p.pronamespace))
	        ORDER BY pg_catalog.array_position(pg_catalog.current_schemas(true), s.nspname) LIMIT 1), p.pronamespace,
	      (SELECT q.pronamespace FROM pg_catalog.pg_proc q WHERE q.oid OPERATOR(pg_catalog.=) pg_catalog.to_regprocedure(f.signature)::pg_catalog.oid)) END
	  FROM (VALUES ` + strings.Join(functions, ", ") + `) AS f(name, args, signature, n)
	  LEFT JOIN pg_catalog.pg_proc p ON p.proname OPERATOR(pg_catalog.=) f.name::pg_catalog.name
	    AND p.proargtypes OPERATOR(pg_catalog.=) f.args::pg_catalog.oidvector
	    AND p.pronamespace OPERATOR(pg_catalog.=) (SELECT c.relnamespace FROM pg_catalog.pg_class c
	      WHERE c.oid OPERATOR(pg_catalog.=) pg_catalog.to_regclass('rbac_grants')::pg_catalog.oid))
	SELECT CASE WHEN (SELECT pg_catalog.count(DISTINCT o.ns) OPERATOR(pg_catalog.<=) 1
	    AND NOT coalesce(pg_catalog.bool_or(o.ns OPERATOR(pg_catalog.=) pg_catalog.pg_my_temp_schema()), false) FROM o WHERE o.ns IS NOT NULL) THEN NULL
	  ELSE (SELECT pg_catalog.array_agg(o.name OPERATOR(pg_catalog.||) ' '
	      OPERATOR(pg_catalog.||) pg_catalog.encode(pg_catalog.convert_to(n.nspname::pg_catalog.text, 'UTF8'), 'hex')
	      OPERATOR(pg_catalog.||) ' ' OPERATOR(pg_catalog.||) (o.ns OPERATOR(pg_catalog.=) pg_catalog.pg_my_temp_schema())::pg_catalog.text)
	    FROM o JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) o.ns) END)`
}

// currentSchema names the current schema among what shadowsSQL finds, for a prune.
const currentSchema = "current_schema()"

// shadowed refuses a change on a session whose search_path finds the package's tables and
// functions apart (shadowsSQL), naming each not found where the most of them are, and its schema.
func shadowed(found []string) error {
	type place struct {
		schema string
		temp   bool
	}
	where, count := map[string]place{}, map[place]int{}
	for _, f := range found {
		name, rest, _ := strings.Cut(f, " ")
		named, temp, _ := strings.Cut(rest, " ")
		schema, _ := hex.DecodeString(named)
		p := place{string(schema), temp == "true"}
		where[name] = p
		count[p]++
	}
	var home place
	for p, n := range count {
		if !p.temp && (n > count[home] || n == count[home] && p.schema < home.schema) {
			home = p
		}
	}
	var apart []string
	for _, name := range slices.Sorted(maps.Keys(where)) {
		switch p := where[name]; {
		case p == home:
		case p.temp:
			apart = append(apart, name+" in the session's temporary schema")
		case name == currentSchema:
			apart = append(apart, "history, by the current schema, in schema "+pgx.Identifier{p.schema}.Sanitize())
		default:
			apart = append(apart, name+" in schema "+pgx.Identifier{p.schema}.Sanitize())
		}
	}
	return fmt.Errorf("%w: the session's search_path finds %s, apart from the package's other tables and functions in schema %s, which a change would read and write in their place: name the package's schema first on the search_path of every session the package's statements run in",
		ErrInvalid, strings.Join(apart, ", "), pgx.Identifier{home.schema}.Sanitize())
}

// shadowsOn refuses q's session where it finds the package's tables and functions apart, in a
// statement of its own, for a change whose statements didn't check (shadowsChecked), or with sql
// pruneShadowsSQL, for PruneHistory.
func shadowsOn(ctx context.Context, q DB, sql string) error {
	var found []string
	if err := q.QueryRow(ctx, `SELECT `+sql).Scan(&found); err != nil {
		return err
	}
	if found != nil {
		return shadowed(found)
	}
	return nil
}

// batchMode is how a call's batch reads (plannedStepsOf): as of a time where past; and where
// shadows is set, as for a change's first statement, it checks first that the session finds the
// package's tables and functions in one schema, which clears it.
type batchMode struct {
	past    bool
	shadows *bool
}

func (a *Authorizer) batchMode() batchMode {
	m := batchMode{past: a.asOf}
	if a.shadows != nil && *a.shadows {
		m.shadows = a.shadows
	}
	return m
}

// forChange returns a for one change, as still does, whose first statement checks that the session
// finds the package's tables and functions in one schema (guarded).
func (a *Authorizer) forChange() *Authorizer {
	return a.still().guarded()
}

// guarded returns a copy of a whose first statement, and its transaction's first (shadowsChecked),
// check that the session finds the package's tables and functions in one schema, as every change's
// do. But as of a time, where the views stand in for the tables by the search_path, as they must,
// and every change is refused all the same (writable).
func (a *Authorizer) guarded() *Authorizer {
	if a.asOf {
		return a
	}
	b := *a
	pending := true
	b.shadows = &pending
	return &b
}

// shadowsChecked is fn, a change's transaction, checking again with its first batch that the
// session finds the package's tables and functions in one schema: on a pool, the statements
// before the transaction ran on another connection, whose search_path a host can set otherwise.
// Where no batch of fn's checked, it checks before the transaction ends, so a refusal rolls back
// what fn wrote.
func (a *Authorizer) shadowsChecked(ctx context.Context, fn func(pgx.Tx) error) func(pgx.Tx) error {
	if a.shadows == nil {
		return fn
	}
	return func(tx pgx.Tx) error {
		*a.shadows = true
		if err := fn(tx); err != nil {
			return err
		}
		if *a.shadows {
			return shadowsOn(ctx, tx, shadowsSQL)
		}
		return nil
	}
}
