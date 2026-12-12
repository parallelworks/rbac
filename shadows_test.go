package rbac_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/parallelworks/rbac"
)

// Objects named as the package's tables and functions, which a role that may create in a schema a
// session names before the package's could make there, each standing in for the package's in a
// change's statements where the change didn't refuse. %[1]s names that schema, %[2]s the package's.
var shadowObjects = map[string]string{
	"rbac_grants":        `CREATE TABLE %[1]s.rbac_grants (LIKE %[2]s.rbac_grants)`,
	"rbac_denies":        `CREATE TABLE %[1]s.rbac_denies (LIKE %[2]s.rbac_denies)`,
	"rbac_eligibilities": `CREATE TABLE %[1]s.rbac_eligibilities (LIKE %[2]s.rbac_eligibilities)`,
	"rbac_expired":       `CREATE TABLE %[1]s.rbac_expired (LIKE %[2]s.rbac_expired)`,
	"rbac_groups":        `CREATE TABLE %[1]s.rbac_groups (LIKE %[2]s.rbac_groups)`,
	"rbac_history":       `CREATE TABLE %[1]s.rbac_history (LIKE %[2]s.rbac_history)`,
	"rbac_members":       `CREATE TABLE %[1]s.rbac_members (LIKE %[2]s.rbac_members)`,
	"rbac_memberships":   `CREATE TABLE %[1]s.rbac_memberships (LIKE %[2]s.rbac_memberships)`,
	"rbac_roles":         `CREATE TABLE %[1]s.rbac_roles (LIKE %[2]s.rbac_roles)`,
	"rbac_tenant_keys": `CREATE FUNCTION %[1]s.rbac_tenant_keys(tenant text, keys text[]) RETURNS text[]
		IMMUTABLE LANGUAGE sql RETURN '{}'::text[]`,
	"rbac_group_members": `CREATE FUNCTION %[1]s.rbac_group_members(tenant text, groups text[], at timestamptz, principals text[], standing boolean)
		RETURNS TABLE (group_id text, principal text, guest boolean) STABLE LANGUAGE sql AS 'SELECT NULL::text, NULL::text, false WHERE false'`,
	"rbac_changes_grants":  `CREATE FUNCTION %[1]s.rbac_changes_grants(permissions text[]) RETURNS boolean IMMUTABLE LANGUAGE sql RETURN false`,
	"rbac_expired_through": `CREATE FUNCTION %[1]s.rbac_expired_through(through timestamptz) RETURNS void LANGUAGE sql AS 'SELECT'`,
}

// Overloads of the package's functions taking one more parameter, defaulted: a call naming the
// package's parameters alone takes the one in the schema the search_path names first, as it would
// one of the very signature, though the package's is still visible by its own. %[1]s names the
// schema.
var defaultedObjects = map[string]string{
	"rbac_tenant_keys": `CREATE FUNCTION %[1]s.rbac_tenant_keys(tenant text, keys text[], more int DEFAULT 0) RETURNS text[]
		IMMUTABLE LANGUAGE sql RETURN '{}'::text[]`,
	"rbac_group_members": `CREATE FUNCTION %[1]s.rbac_group_members(tenant text, groups text[], at timestamptz, principals text[], standing boolean,
		VARIADIC more int[] DEFAULT '{}') RETURNS TABLE (group_id text, principal text, guest boolean) STABLE LANGUAGE sql
		AS 'SELECT NULL::text, NULL::text, false WHERE false'`,
	"rbac_changes_grants": `CREATE FUNCTION %[1]s.rbac_changes_grants(permissions text[], more int DEFAULT 0) RETURNS boolean
		IMMUTABLE LANGUAGE sql RETURN false`,
	"rbac_expired_through": `CREATE FUNCTION %[1]s.rbac_expired_through(through timestamptz, more int DEFAULT 0) RETURNS void
		LANGUAGE sql AS 'SELECT'`,
}

// Overloads of the package's functions ending in a variadic parameter whose elements are of the
// package function's last parameter's type, doing nothing: a call naming the package's parameters
// takes the one in the schema the search_path names first, as its expansion takes those very types.
// rbac_tenant_keys and rbac_changes_grants end in an array, which no variadic parameter expands to.
// %[1]s names the schema.
var variadicObjects = map[string]string{
	"rbac_group_members": `CREATE FUNCTION %[1]s.rbac_group_members(tenant text, groups text[], at timestamptz, principals text[],
		VARIADIC standing boolean[]) RETURNS TABLE (group_id text, principal text, guest boolean) STABLE LANGUAGE sql
		AS 'SELECT NULL::text, NULL::text, false WHERE false'`,
	"rbac_expired_through": `CREATE FUNCTION %[1]s.rbac_expired_through(VARIADIC through timestamptz[]) RETURNS void LANGUAGE sql AS 'SELECT'`,
}

// shadowSchema makes a schema of the test's own, dropped as it ends, failed or not, and returns it
// and the package's, quoted, and a pool whose sessions name it before the package's schema where
// before, or after it.
func shadowSchema(t *testing.T, h *harness, before bool) (shadow, pkg string, pool *pgxpool.Pool) {
	t.Helper()
	ctx := t.Context()
	var schema string
	if err := h.pool.QueryRow(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	pkg, shadow = pgx.Identifier{schema}.Sanitize(), pgx.Identifier{schema + "_shadow"}.Sanitize()
	if _, err := h.pool.Exec(ctx, `CREATE SCHEMA `+shadow); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := h.pool.Exec(context.WithoutCancel(ctx), `DROP SCHEMA `+shadow+` CASCADE`); err != nil {
			t.Errorf("drop schema %s: %v", shadow, err)
		}
	})
	cfg := h.pool.Config().Copy()
	cfg.ConnConfig.RuntimeParams["search_path"] = pkg + ", " + shadow
	if before {
		cfg.ConnConfig.RuntimeParams["search_path"] = shadow + ", " + pkg
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return shadow, pkg, pool
}

// historyRows is how many records the package's history holds, read by its schema, pkg: every write
// to the package's tables records one.
func historyRows(ctx context.Context, t *testing.T, h *harness, pkg string) int {
	t.Helper()
	var n int
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM `+pkg+`.rbac_history`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A change's statements find the package's tables and functions by the session's search_path, so
// one that named another schema first, holding a table or function named as one of the package's,
// had it read and written in their place: an empty rbac_denies there lifted every deny, so Apply
// granted cluster.sudo, which a deny on the cluster removed from its actor, into the package's
// rbac_grants. And a session's temporary table is searched before every schema. A change refuses
// such a session as invalid, naming what it finds apart and where, before it writes anything.
func TestAChangeRefusesASessionFindingAPackageTableOrFunctionApart(t *testing.T) {
	h := setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), guardRole) })
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	h.seed(t, grant(cluster.Scope(), "cluster.admin", rbac.User, "owner"), grant(cluster.Scope(), "guard", rbac.User, "guardian"))
	owner := h.as(t, "owner")
	h.as(t, "dan")
	if err := h.authz.SetDeny(ctx, h.as(t, "guardian"), cluster, rbac.Deny{ID: "d", Principals: []rbac.Principal{owner.Principal}, Permissions: []rbac.Permission{root}}); err != nil {
		t.Fatal(err)
	}
	shadow, pkg, pool := shadowSchema(t, h, true)
	onShadow, err := rbac.New(pool, h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	// One connection, whose temporary tables every statement on it finds.
	cfg := h.pool.Config().Copy()
	cfg.MaxConns = 1
	single, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(single.Close)
	onTemp, err := rbac.New(single, h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	// sudo gives cluster:root, which the deny removes from the owner.
	sudo := rbac.Change{Grant: []rbac.Binding{{Role: "cluster.sudo", Principal: identity("dan")}}}
	refuses := func(on *rbac.Authorizer, object, where string) {
		t.Helper()
		before := historyRows(ctx, t, h, pkg)
		err := on.Apply(ctx, owner, cluster, sudo)
		if !errors.Is(err, rbac.ErrInvalid) || !strings.Contains(err.Error(), object+" in "+where) {
			t.Errorf("Apply with %s in %s: %v", object, where, err)
		}
		var granted int
		if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM `+pkg+`.rbac_grants WHERE principal = 'user:dan'`).Scan(&granted); err != nil {
			t.Fatal(err)
		}
		if after := historyRows(ctx, t, h, pkg); granted != 0 || after != before {
			t.Errorf("Apply with %s in %s wrote %d grants and %d records", object, where, granted, after-before)
		}
	}
	for _, object := range slices.Sorted(maps.Keys(shadowObjects)) {
		if _, err := h.pool.Exec(ctx, fmt.Sprintf(shadowObjects[object], shadow, pkg)); err != nil {
			t.Fatal(err)
		}
		refuses(onShadow, object, "schema "+shadow)
		drop := `DROP TABLE ` + shadow + `.` + object
		if !strings.HasPrefix(shadowObjects[object], "CREATE TABLE") {
			drop = `DROP FUNCTION ` + shadow + `.` + object
		} else {
			if _, err := single.Exec(ctx, `CREATE TEMPORARY TABLE `+object+` (LIKE `+pkg+`.`+object+`)`); err != nil {
				t.Fatal(err)
			}
			refuses(onTemp, object, "the session's temporary schema")
			if _, err := single.Exec(ctx, `DROP TABLE pg_temp.`+object); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := h.pool.Exec(ctx, drop); err != nil {
			t.Fatal(err)
		}
	}
	// With none, it decides as it always did: the deny refuses sudo, and login is granted.
	if err := onShadow.Apply(ctx, owner, cluster, sudo); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("Apply of sudo with nothing found apart: %v", err)
	}
	if err := onTemp.Apply(ctx, owner, cluster, rbac.Change{Grant: []rbac.Binding{{Role: "cluster.login", Principal: identity("dan")}}}); err != nil {
		t.Errorf("Apply of login with nothing found apart: %v", err)
	}
}

// A schema named after the package's on the session's search_path is never read in place of the
// package's tables and functions, so one holding objects of every one of their names refuses no
// change.
func TestAChangeIgnoresPackageNamesInASchemaAfterItsOwn(t *testing.T) {
	h, run := everyChange(t)
	shadow, pkg, pool := shadowSchema(t, h, false)
	for object, def := range shadowObjects {
		if _, err := h.pool.Exec(t.Context(), fmt.Sprintf(def, shadow, pkg)); err != nil {
			t.Fatalf("%s: %v", object, err)
		}
	}
	for object, def := range defaultedObjects {
		if _, err := h.pool.Exec(t.Context(), fmt.Sprintf(def, shadow)); err != nil {
			t.Fatalf("%s with a defaulted parameter: %v", object, err)
		}
	}
	for object, def := range variadicObjects {
		if _, err := h.pool.Exec(t.Context(), fmt.Sprintf(def, shadow)); err != nil {
			t.Fatalf("%s with a variadic parameter: %v", object, err)
		}
	}
	after, err := rbac.New(pool, h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range run(after) {
		if err := c.call(); err != nil {
			t.Errorf("%s on a session naming a schema of the package's names after its own: %v", c.name, err)
		}
	}
}

// Every call that writes refuses a session whose search_path finds a package table apart from the
// others, before it writes anything: each checks with its first statement, and again with its
// transaction's first.
func TestEveryChangeRefusesASessionFindingAPackageTableApart(t *testing.T) {
	h, run := everyChange(t)
	shadow, pkg, pool := shadowSchema(t, h, true)
	if _, err := h.pool.Exec(t.Context(), fmt.Sprintf(shadowObjects["rbac_denies"], shadow, pkg)); err != nil {
		t.Fatal(err)
	}
	onShadow, err := rbac.New(pool, h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	before := historyRows(t.Context(), t, h, pkg)
	through := exported(t, h)
	calls := append(run(onShadow), namedCall{"PruneHistory", func() error {
		return second(rbac.PruneHistory(t.Context(), pool, time.Now(), through))
	}})
	for _, c := range calls {
		if err := c.call(); !errors.Is(err, rbac.ErrInvalid) || !strings.Contains(err.Error(), "rbac_denies in schema "+shadow) &&
			!strings.Contains(err.Error(), "history, by the current schema, in schema "+shadow) {
			t.Errorf("%s on a session finding rbac_denies apart: %v", c.name, err)
		}
	}
	if after := historyRows(t.Context(), t, h, pkg); after != before {
		t.Errorf("the changes wrote %d records", after-before)
	}
}

type namedCall struct {
	name string
	call func() error
}

// everyChange is a harness and every call that writes, but PruneHistory, on the
// Authorizer it is given, as TestEachCallReadsTheClockOnceAndAChangeAgainUnderItsLocks makes each,
// in an order in which each succeeds on a session that finds the package's tables alone.
func everyChange(t *testing.T) (*harness, func(*rbac.Authorizer) []namedCall) {
	t.Helper()
	tenantGroups := rbac.RoleDefinition{ID: "tenant.groups", Permissions: []rbac.Permission{rbac.ManageGroups}, ResourceTypes: []string{rbac.TenantScope}}
	h := labeled(t, banks, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), tenantGuard, groupMembers, tenantGroups, guardRole)
	})
	ctx := t.Context()
	tenant := rbac.TenantRoot("t1")
	admin := roleAdmin(t, h)
	h.seed(t, grant(tenant, tenantGuard.ID, rbac.User, "admin"), grant(tenant, groupMembers.ID, rbac.User, "admin"),
		grant(tenant, tenantGroups.ID, rbac.User, "admin"), grant(cluster.Scope(), guardRole.ID, rbac.User, "admin"))
	h.hold(t, "admin", "level:high")
	v := h.as(t, "v")
	h.as(t, "w")
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	return h, func(a *rbac.Authorizer) []namedCall {
		return []namedCall{
			{"Apply", func() error {
				return a.Apply(ctx, admin, secret, rbac.Change{Grant: []rbac.Binding{{Role: "cluster.sudo", Principal: v.Principal}}})
			}},
			{"Import", func() error {
				return a.Import(ctx, host, "t1", []rbac.Grant{grant(cluster.Scope(), "cluster.login", rbac.User, "v")})
			}},
			{"DeleteGrants", func() error {
				return a.DeleteGrants(ctx, host, "t1", []rbac.Grant{grant(cluster.Scope(), "cluster.login", rbac.User, "v")})
			}},
			{"SetEligibility", func() error {
				return a.SetEligibility(ctx, admin, secret, rbac.Eligibility{Role: "cluster.login", Principal: v.Principal, MaxDuration: time.Hour})
			}},
			{"Activate", func() error {
				return second(a.Activate(ctx, v, secret, rbac.Activation{Role: "cluster.login", Duration: time.Minute, Justification: "on call"}))
			}},
			{"Deactivate", func() error { return a.Deactivate(ctx, v, secret, "cluster.login") }},
			{"DeleteEligibility", func() error { return a.DeleteEligibility(ctx, admin, secret, "cluster.login", v.Principal) }},
			{"SetDeny", func() error {
				return a.SetDeny(ctx, admin, secret, rbac.Deny{ID: "d", Principals: []rbac.Principal{v.Principal}, Permissions: []rbac.Permission{root}})
			}},
			{"DeleteDeny", func() error { return a.DeleteDeny(ctx, admin, secret, "d") }},
			{"SetRole", func() error {
				return a.SetRole(ctx, admin, "t1", rbac.RoleDefinition{ID: "custom.op", Permissions: []rbac.Permission{login}, ResourceTypes: []string{"cluster"}})
			}},
			{"DeleteRole", func() error { return a.DeleteRole(ctx, admin, "t1", "custom.op") }},
			{"SetGroup", func() error { return a.SetGroup(ctx, admin, "t1", rbac.GroupDefinition{ID: "team"}) }},
			{"ImportGroups", func() error { return a.ImportGroups(ctx, host, "t1", []rbac.GroupDefinition{{ID: "squad"}}) }},
			{"ChangeMembers", func() error {
				return a.ChangeMembers(ctx, admin, "t1", []rbac.Member{{Group: "team", Principal: v.Principal}}, nil)
			}},
			{"ImportMembers", func() error {
				return a.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "squad", Principal: v.Principal}})
			}},
			{"DeleteMembers", func() error {
				return a.DeleteMembers(ctx, host, "t1", []rbac.Member{{Group: "squad", Principal: v.Principal}})
			}},
			{"DeleteGroup", func() error { return a.DeleteGroup(ctx, admin, "t1", "team") }},
			{"DeleteGroups", func() error { return a.DeleteGroups(ctx, host, "t1", []string{"squad"}) }},
			{"SetMemberships", func() error {
				return a.SetMemberships(ctx, host, "t1", []rbac.Membership{{Principal: identity("x")}})
			}},
			{"DeleteScope", func() error { return a.DeleteScope(ctx, host, "t1", rbac.Scope{Type: "workspace", ID: "w9"}) }},
			{"DeleteScopes", func() error { return a.DeleteScopes(ctx, host, "t1", []rbac.Scope{workspace.Scope()}) }},
			{"DeletePrincipal", func() error { return a.DeletePrincipal(ctx, host, "t1", v.Principal) }},
			{"DeletePrincipalEverywhere", func() error { return a.DeletePrincipalEverywhere(ctx, host, identity("w")) }},
			{"DeleteExpired", func() error { return second(a.DeleteExpired(ctx)) }},
			{"DeleteTenant", func() error { return a.DeleteTenant(ctx, host, "t9") }},
		}
	}
}

// A function of a package function's name taking one more parameter, defaulted, in a schema the
// search_path names before the package's, is what a call naming the package's parameters takes,
// though the package's of its own signature is still visible: one of rbac_tenant_keys giving no
// key had DeletePrincipalEverywhere leave the principal exempt from a deny, so one of its id joining
// again escaped it, and the change wasn't refused. A change refuses such a session as invalid,
// naming the function and where it was found, and one named after the package's refuses nothing
// (TestAChangeIgnoresPackageNamesInASchemaAfterItsOwn).
func TestAChangeRefusesAnOverloadACallTakesOverAPackageFunction(t *testing.T) {
	h := setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), guardRole) })
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	h.seed(t, grant(cluster.Scope(), "guard", rbac.User, "guardian"), grant(cluster.Scope(), "cluster.admin", rbac.User, "owner"))
	owner := h.as(t, "owner")
	h.as(t, "x")
	h.as(t, "dan")
	deny := rbac.Deny{ID: "d", Principals: []rbac.Principal{{Kind: rbac.Members, ID: "t1"}}, Exempt: []rbac.Principal{identity("x")}, Permissions: []rbac.Permission{root}}
	if err := h.authz.SetDeny(ctx, h.as(t, "guardian"), cluster, deny); err != nil {
		t.Fatal(err)
	}
	shadow, pkg, pool := shadowSchema(t, h, true)
	onShadow, err := rbac.New(pool, h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, object := range slices.Sorted(maps.Keys(defaultedObjects)) {
		if _, err := h.pool.Exec(ctx, fmt.Sprintf(defaultedObjects[object], shadow)); err != nil {
			t.Fatal(err)
		}
		before := historyRows(ctx, t, h, pkg)
		for name, call := range map[string]func() error{
			"Apply": func() error {
				return onShadow.Apply(ctx, owner, cluster, rbac.Change{Grant: []rbac.Binding{{Role: "cluster.login", Principal: identity("dan")}}})
			},
			"DeletePrincipalEverywhere": func() error { return onShadow.DeletePrincipalEverywhere(ctx, host, identity("x")) },
		} {
			if err := call(); !errors.Is(err, rbac.ErrInvalid) || !strings.Contains(err.Error(), object+" in schema "+shadow) {
				t.Errorf("%s with %s of a defaulted parameter more in schema %s: %v", name, object, shadow, err)
			}
		}
		var exempt []string
		if err := h.pool.QueryRow(ctx, `SELECT exempt FROM `+pkg+`.rbac_denies WHERE id = 'd'`).Scan(&exempt); err != nil {
			t.Fatal(err)
		}
		if after := historyRows(ctx, t, h, pkg); after != before || !slices.Equal(exempt, []string{"user:x"}) {
			t.Errorf("with %s of a defaulted parameter more in schema %s, the changes wrote %d records, and the deny exempts %q", object, shadow, after-before, exempt)
		}
		if _, err := h.pool.Exec(ctx, `DROP FUNCTION `+shadow+`.`+object+`(`+defaultedSignatures[object]+`)`); err != nil {
			t.Fatal(err)
		}
	}
	// With none, both are made, and the deny exempts x no more.
	if err := onShadow.DeletePrincipalEverywhere(ctx, host, identity("x")); err != nil {
		t.Fatal(err)
	}
	var exempt []string
	if err := h.pool.QueryRow(ctx, `SELECT exempt FROM `+pkg+`.rbac_denies WHERE id = 'd'`).Scan(&exempt); err != nil {
		t.Fatal(err)
	}
	if len(exempt) != 0 {
		t.Errorf("after deleting x everywhere, the deny exempts %q", exempt)
	}
}

// defaultedSignatures are the parameter types of defaultedObjects, to drop each.
var defaultedSignatures = map[string]string{
	"rbac_tenant_keys":     "text, text[], int",
	"rbac_group_members":   "text, text[], timestamptz, text[], boolean, int[]",
	"rbac_changes_grants":  "text[], int",
	"rbac_expired_through": "timestamptz, int",
}

// A function of a package function's name ending in a variadic parameter of the package function's
// last parameter's type, in a schema the search_path names before the package's, is what a call
// naming the package's parameters takes, as its expansion takes those very types: one of
// rbac_expired_through doing nothing had DeleteExpired delete what had expired and record no time it
// deleted by, and one of rbac_group_members giving no member had DeleteGroup find no activation
// resting on the group, and neither refused. A change refuses such a session as invalid, naming the
// function and where it was found, and one named after the package's refuses nothing
// (TestAChangeIgnoresPackageNamesInASchemaAfterItsOwn).
func TestAChangeRefusesAVariadicOverloadACallTakesOverAPackageFunction(t *testing.T) {
	tenantGroups := rbac.RoleDefinition{ID: "tenant.groups", Permissions: []rbac.Permission{rbac.ManageGroups}, ResourceTypes: []string{rbac.TenantScope}}
	h := setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), tenantGroups) })
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	h.seed(t, grant(rbac.TenantRoot("t1"), tenantGroups.ID, rbac.User, "admin"))
	admin := h.as(t, "admin")
	h.groups(t, "crew")
	// A grant that expired an hour ago, by the database's clock and the call's.
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, expires_at)
		VALUES ('t1', 'cluster', 'c1', 'user', 'gone', 'cluster.login', pg_catalog.now() - interval '1 hour')`); err != nil {
		t.Fatal(err)
	}
	h.now = time.Now()
	shadow, pkg, pool := shadowSchema(t, h, true)
	onShadow, err := rbac.New(pool, h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	// left is how many grants, recorded times DeleteExpired deleted by, and groups the package holds.
	left := func() (grants, expired, groups int) {
		t.Helper()
		if err := h.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM `+pkg+`.rbac_grants WHERE principal = 'user:gone'),
			(SELECT count(*) FROM `+pkg+`.rbac_expired), (SELECT count(*) FROM `+pkg+`.rbac_groups WHERE id = 'crew')`).Scan(&grants, &expired, &groups); err != nil {
			t.Fatal(err)
		}
		return grants, expired, groups
	}
	for _, object := range slices.Sorted(maps.Keys(variadicObjects)) {
		if _, err := h.pool.Exec(ctx, fmt.Sprintf(variadicObjects[object], shadow)); err != nil {
			t.Fatal(err)
		}
		before := historyRows(ctx, t, h, pkg)
		for name, call := range map[string]func() error{
			"DeleteExpired": func() error { return second(onShadow.DeleteExpired(ctx)) },
			"DeleteGroup":   func() error { return onShadow.DeleteGroup(ctx, admin, "t1", "crew") },
		} {
			if err := call(); !errors.Is(err, rbac.ErrInvalid) || !strings.Contains(err.Error(), object+" in schema "+shadow) {
				t.Errorf("%s with %s of a variadic parameter in schema %s: %v", name, object, shadow, err)
			}
		}
		if grants, expired, groups := left(); grants != 1 || expired != 0 || groups != 1 || historyRows(ctx, t, h, pkg) != before {
			t.Errorf("with %s of a variadic parameter in schema %s, the changes left %d expired grants, %d times deleted by, %d groups, and wrote %d records",
				object, shadow, grants, expired, groups, historyRows(ctx, t, h, pkg)-before)
		}
		if _, err := h.pool.Exec(ctx, `DROP FUNCTION `+shadow+`.`+object+`(`+variadicSignatures[object]+`)`); err != nil {
			t.Fatal(err)
		}
	}
	// With none, both are made, and DeleteExpired records the time it deleted by.
	if _, err := onShadow.DeleteExpired(ctx); err != nil {
		t.Fatal(err)
	}
	if err := onShadow.DeleteGroup(ctx, admin, "t1", "crew"); err != nil {
		t.Fatal(err)
	}
	if grants, expired, groups := left(); grants != 0 || expired != 1 || groups != 0 {
		t.Errorf("with nothing found apart, the changes left %d expired grants, %d times deleted by and %d groups", grants, expired, groups)
	}
}

// variadicSignatures are the parameter types of variadicObjects, to drop each.
var variadicSignatures = map[string]string{
	"rbac_group_members":   "text, text[], timestamptz, text[], boolean[]",
	"rbac_expired_through": "timestamptz[]",
}
