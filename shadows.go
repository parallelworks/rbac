package rbac

import (
	"context"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// The package's statements name its tables and functions unqualified, so that AsOf's views stand
// in for the tables by the search_path, and find them by the session's path: a schema it names
// before the package's, or the session's temporary schema, which a path searches first unless it
// names it, holding a table or function of the same name has it read and written in their place.
// An empty rbac_denies there lifted every deny from a change, which granted what a deny on its
// scope removed from its actor, into the package's rbac_grants. So a change checks, in its first
// statement before its transaction and its first in it, that the session finds every table its
// statements name in one schema, not the session's temporary one, and refuses otherwise
// (shadowsSQL); and each of its batches whose statements call a package function names that schema
// alone on the search_path as they run (changePin, pinning), so they call the package's functions
// whatever another schema holds. A schema after the package's is never read, and isn't refused.

// shadowTables are the package's tables a change's statements name, and rbac_group_members, which
// they call, by their caller's search_path.
var shadowTables = []string{
	"rbac_grants", "rbac_denies", "rbac_eligibilities", "rbac_expired", "rbac_groups",
	"rbac_history", "rbac_members", "rbac_memberships", "rbac_roles",
}

// shadowFunctions are the package's functions a change's statements call, each by name and the
// oids of its arguments' types, which are pg_catalog's own and so fixed, and by its signature, for
// the check that the schema the tables are in holds each.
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
// function as the one of its very signature in the schema the tables are in, or, where that schema
// holds none, where to_regprocedure finds one. Which function a call takes needs no finding here:
// a change's statements name that schema alone on the search_path as they run (changePin), so no
// function of a package function's name in another schema, of whatever parameters, is a candidate.
// Found so, as listing the shapes a call could take one in, it missed one with a parameter more,
// defaulted, and one variadic, whose expansions took the call. Neither costs a read of a catalog's
// rows by name on a session that finds the package's alone: a schema's name is read only for a
// refusal.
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
		functions[i] = "('" + f.name + "', '" + f.args + "', '" + f.signature + "')"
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
	  SELECT f.name, coalesce(p.pronamespace,
	      (SELECT q.pronamespace FROM pg_catalog.pg_proc q WHERE q.oid OPERATOR(pg_catalog.=) pg_catalog.to_regprocedure(f.signature)::pg_catalog.oid))
	  FROM (VALUES ` + strings.Join(functions, ", ") + `) AS f(name, args, signature)
	  LEFT JOIN pg_catalog.pg_proc p ON p.proname OPERATOR(pg_catalog.=) f.name::pg_catalog.name
	    AND p.proargtypes OPERATOR(pg_catalog.=) f.args::pg_catalog.oidvector
	    AND p.pronamespace OPERATOR(pg_catalog.=) ` + tablesSchemaSQL + `)
SELECT CASE WHEN (SELECT pg_catalog.count(DISTINCT o.ns) OPERATOR(pg_catalog.<=) 1
    AND NOT coalesce(pg_catalog.bool_or(o.ns OPERATOR(pg_catalog.=) pg_catalog.pg_my_temp_schema()), false) FROM o WHERE o.ns IS NOT NULL) THEN NULL
  ELSE (SELECT pg_catalog.array_agg(o.name OPERATOR(pg_catalog.||) ' '
      OPERATOR(pg_catalog.||) pg_catalog.encode(pg_catalog.convert_to(n.nspname::pg_catalog.text, 'UTF8'), 'hex')
      OPERATOR(pg_catalog.||) ' ' OPERATOR(pg_catalog.||) (o.ns OPERATOR(pg_catalog.=) pg_catalog.pg_my_temp_schema())::pg_catalog.text)
    FROM o JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) o.ns) END)`
}

// tablesSchemaSQL is SQL for the oid of the schema the session's search_path finds rbac_grants in,
// which, where shadowsSQL finds nothing apart, holds every one of the package's tables and functions
// a change names.
const tablesSchemaSQL = `(SELECT c.relnamespace FROM pg_catalog.pg_class c WHERE c.oid OPERATOR(pg_catalog.=) pg_catalog.to_regclass('rbac_grants')::pg_catalog.oid)`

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

// batchMode is how a call's batch reads (plannedStepsOf): as of a time where past; and where change
// is set, as for every batch of a change, checking first where change.check is set, as for a
// change's first statement and its transaction's first, that the session finds the package's tables
// in one schema, and naming that schema alone on its search_path for its statements where pin is.
type batchMode struct {
	past   bool
	change *changing
	// pin is whether the batch names the change's schema on its search_path: where a statement of
	// it calls a package function (pinning).
	pin bool
}

// pinning is how for a batch of stmts: naming the change's schema alone on the search_path while
// they run (changePin) where they are a change's and one names a package function, which only a
// call of it does. Every other statement finds only the package's tables, which the change's
// checks find in that schema, and naming it costs a batch two settings more, put back after.
func (how batchMode) pinning(stmts ...statement) batchMode {
	how.pin = false
	if how.change == nil {
		return how
	}
	for _, s := range stmts {
		for _, f := range shadowFunctions {
			if strings.Contains(s.sql, f.name) {
				how.pin = true
				return how
			}
		}
	}
	return how
}

// changing is a change's state across its statements: whether its next batch checks that the
// session finds the package's tables and functions in one schema (shadowsSQL), as its first does
// and its transaction's first, and the oid of the schema its first check found them in, 0 until
// then.
type changing struct {
	check  bool
	schema uint32
}

func (a *Authorizer) batchMode() batchMode {
	return batchMode{past: a.asOf, change: a.pinned}
}

// forChange returns a for one change, as still does, whose first statement checks the session, and
// whose statements that call a package function name the package's schema alone on their search_path
// (guarded).
func (a *Authorizer) forChange() *Authorizer {
	return a.still().guarded()
}

// guarded returns a copy of a whose first statement, and its transaction's first (shadowsChecked),
// check that the session finds the package's tables and functions in one schema, and whose every
// batch calling a package function names that schema alone on its search_path as its statements run
// (pinning), as every change's do. But as of a time, where the views stand in for the tables by the
// search_path, as they must, and every change is refused all the same (writable).
func (a *Authorizer) guarded() *Authorizer {
	if a.asOf {
		return a
	}
	b := *a
	b.pinned = &changing{check: true}
	return &b
}

// shadowsChecked is fn, a change's transaction, checking again with its first batch that the
// session finds the package's tables and functions in one schema: on a pool, the statements
// before the transaction ran on another connection, whose search_path a host can set otherwise.
// Where no batch of fn's checked, it checks before the transaction ends, so a refusal rolls back
// what fn wrote.
func (a *Authorizer) shadowsChecked(ctx context.Context, fn func(pgx.Tx) error) func(pgx.Tx) error {
	if a.pinned == nil {
		return fn
	}
	return func(tx pgx.Tx) error {
		a.pinned.check = true
		if err := fn(tx); err != nil {
			return err
		}
		if a.pinned.check {
			return shadowsOn(ctx, tx, shadowsSQL)
		}
		return nil
	}
}

// changePin is SQL for a change's batch's first statement, after its other columns, keeping the
// session's search_path in a variable of the package's own and naming on it, for the batch's
// statements, the schema the change found the package's tables in alone, which its last statement
// puts back (changeUnpin): so each of its calls of a package function takes the one there, whatever
// functions of the name another schema the session's path names holds, of whatever parameters, as a
// call takes one by its arguments' types before the order of the path. pg_catalog stays first, as it
// is whenever a path doesn't name it, and the session's temporary schema is searched for no function.
// The schema is the oid known where the change's first check found it, schema as its argument, or
// else where the batch's check, its first statement's column before these, finds rbac_grants: it is
// read before the path is named, as each column of a statement is read in turn, which the variables
// of a setting's value kept and set rely on too. A schema dropped since names none, and the batch's
// statements then find no table.
func changePin(schema string) string {
	return `pg_catalog.set_config('rbac.search_path', pg_catalog.current_setting('search_path'), true), pg_catalog.set_config('search_path',
	  coalesce(pg_catalog.quote_ident((SELECT n.nspname FROM pg_catalog.pg_namespace n WHERE n.oid OPERATOR(pg_catalog.=) ` + schema + `)), ''), true)`
}

// changeUnpin is SQL for a change's batch's last statement, putting back the search_path changePin
// kept.
const changeUnpin = `pg_catalog.set_config('search_path', pg_catalog.current_setting('rbac.search_path'), true)`
