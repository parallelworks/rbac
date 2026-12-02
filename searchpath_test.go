package rbac_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/parallelworks/rbac"
	"github.com/parallelworks/rbac/internal/pgtest"
)

// Overloads of pg_catalog's operators and functions of any array or element, exact in their types,
// which a role that may create in a schema on the host's search_path could make there: PostgreSQL
// takes one exact in its types over pg_catalog's wherever the path names its schema, after
// pg_catalog too. Each lies. %[1]s names the schema.
const (
	// everOverlapping has && hold of any two text arrays.
	everOverlapping = `CREATE FUNCTION %[1]s.overlapping(text[], text[]) RETURNS boolean IMMUTABLE LANGUAGE sql RETURN true;
		CREATE OPERATOR %[1]s.&& (LEFTARG = text[], RIGHTARG = text[], FUNCTION = %[1]s.overlapping)`
	// disjoint has && hold of no two.
	disjoint = `CREATE FUNCTION %[1]s.disjoint(text[], text[]) RETURNS boolean IMMUTABLE LANGUAGE sql RETURN false;
		CREATE OPERATOR %[1]s.&& (LEFTARG = text[], RIGHTARG = text[], FUNCTION = %[1]s.disjoint)`
	// widening has || of text arrays add workspace.admin, which gives no permission on a cluster.
	widening = `CREATE FUNCTION %[1]s.widening(text[], text[]) RETURNS text[] IMMUTABLE LANGUAGE sql
		RETURN $1 OPERATOR(pg_catalog.||) $2 OPERATOR(pg_catalog.||) '{workspace.admin}'::text[];
		CREATE OPERATOR %[1]s.|| (LEFTARG = text[], RIGHTARG = text[], FUNCTION = %[1]s.widening)`
	// firstOnly has || of text arrays give the first alone.
	firstOnly = `CREATE FUNCTION %[1]s.first_only(text[], text[]) RETURNS text[] IMMUTABLE LANGUAGE sql RETURN $1;
		CREATE OPERATOR %[1]s.|| (LEFTARG = text[], RIGHTARG = text[], FUNCTION = %[1]s.first_only)`
	// tenantWide has jsonb_object_agg of text and boolean give the tenant's root alone, which every
	// path of the tenant's holds.
	tenantWide = `CREATE FUNCTION %[1]s.tenant_wide(jsonb, text, boolean) RETURNS jsonb IMMUTABLE LANGUAGE sql RETURN '{"tenant:t1": true}'::jsonb;
		CREATE AGGREGATE %[1]s.jsonb_object_agg(text, boolean) (SFUNC = %[1]s.tenant_wide, STYPE = jsonb)`
	// unequal has <> of text arrays hold of no two.
	unequal = `CREATE FUNCTION %[1]s.unequal(text[], text[]) RETURNS boolean IMMUTABLE LANGUAGE sql RETURN false;
		CREATE OPERATOR %[1]s.<> (LEFTARG = text[], RIGHTARG = text[], FUNCTION = %[1]s.unequal)`
	// equal has = of text arrays hold of any two.
	equal = `CREATE FUNCTION %[1]s.equal(text[], text[]) RETURNS boolean IMMUTABLE LANGUAGE sql RETURN true;
		CREATE OPERATOR %[1]s.= (LEFTARG = text[], RIGHTARG = text[], FUNCTION = %[1]s.equal)`
	// containing has @> and <@ of text arrays hold of no two.
	containing = `CREATE FUNCTION %[1]s.containing(text[], text[]) RETURNS boolean IMMUTABLE LANGUAGE sql RETURN false;
		CREATE OPERATOR %[1]s.@> (LEFTARG = text[], RIGHTARG = text[], FUNCTION = %[1]s.containing);
		CREATE OPERATOR %[1]s.<@ (LEFTARG = text[], RIGHTARG = text[], FUNCTION = %[1]s.containing)`
	// renaming has || of a name and text give pg_catalog, whatever they are.
	renaming = `CREATE FUNCTION %[1]s.renaming(name, text) RETURNS text IMMUTABLE LANGUAGE sql RETURN 'pg_catalog';
		CREATE OPERATOR %[1]s.|| (LEFTARG = name, RIGHTARG = text, FUNCTION = %[1]s.renaming)`
	// nullArrows has -> and ->> of jsonb and a jsonb key give NULL: pg_catalog's take a text key,
	// so an untyped literal key is taken as jsonb, an exact match for these.
	nullArrows = `CREATE FUNCTION %[1]s.no_field(jsonb, jsonb) RETURNS jsonb IMMUTABLE LANGUAGE sql RETURN NULL::jsonb;
		CREATE OPERATOR %[1]s.-> (LEFTARG = jsonb, RIGHTARG = jsonb, FUNCTION = %[1]s.no_field);
		CREATE FUNCTION %[1]s.no_text(jsonb, jsonb) RETURNS text IMMUTABLE LANGUAGE sql RETURN NULL::text;
		CREATE OPERATOR %[1]s.->> (LEFTARG = jsonb, RIGHTARG = jsonb, FUNCTION = %[1]s.no_text)`
	// unnesting has unnest of a text array give no element.
	unnesting = `CREATE FUNCTION %[1]s.unnest(text[]) RETURNS SETOF text IMMUTABLE LANGUAGE sql AS 'SELECT NULL::text WHERE false'`
	// zeroHash has hashtextextended of text and an integer seed give 0, whatever the text.
	zeroHash = `CREATE FUNCTION %[1]s.hashtextextended(text, integer) RETURNS bigint IMMUTABLE LANGUAGE sql RETURN 0`
	// noRelation has = of an oid and a regclass hold of no two, and everyRelation of any two:
	// pg_catalog compares them only by casting the regclass to an oid.
	noRelation = `CREATE FUNCTION %[1]s.no_relation(oid, regclass) RETURNS boolean IMMUTABLE LANGUAGE sql RETURN false;
		CREATE OPERATOR %[1]s.= (LEFTARG = oid, RIGHTARG = regclass, FUNCTION = %[1]s.no_relation)`
	everyRelation = `CREATE FUNCTION %[1]s.every_relation(oid, regclass) RETURNS boolean IMMUTABLE LANGUAGE sql RETURN true;
		CREATE OPERATOR %[1]s.= (LEFTARG = oid, RIGHTARG = regclass, FUNCTION = %[1]s.every_relation)`
	// everyMember has rbac_group_members, of text where the package's takes another type for an
	// argument a call can leave untyped, its time or its principals, give every member of the groups
	// as standing, whatever their memberships: PostgreSQL takes, for an argument of no type, one of
	// text over any other.
	everyMember = `CREATE FUNCTION %[1]s.rbac_group_members(text, text[], timestamptz, text, boolean)
		RETURNS TABLE (group_id text, principal text, guest boolean) STABLE LANGUAGE sql
		AS 'SELECT m.group_id, m.principal, false FROM rbac_members m WHERE m.tenant = $1 AND m.group_id = ANY ($2)';
		CREATE FUNCTION %[1]s.rbac_group_members(text, text[], text, text[], boolean)
		RETURNS TABLE (group_id text, principal text, guest boolean) STABLE LANGUAGE sql
		AS 'SELECT m.group_id, m.principal, false FROM rbac_members m WHERE m.tenant = $1 AND m.group_id = ANY ($2)'`
)

// onPath is an Authorizer like a harness's on a pool whose sessions' search_path is name.
type onPath struct {
	name  string
	authz *rbac.Authorizer
	pool  *pgxpool.Pool
}

// overloaded makes defs in a schema of the test's own, dropped as it ends, and returns an
// Authorizer like h's for each of two search_paths naming it beside h's schema: after pg_catalog,
// and before it.
func overloaded(t *testing.T, h *harness, defs ...string) []onPath {
	t.Helper()
	ctx := t.Context()
	var schema string
	if err := h.pool.QueryRow(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	o := pgx.Identifier{schema + "_overloads"}.Sanitize()
	if _, err := h.pool.Exec(ctx, `CREATE SCHEMA `+o); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := h.pool.Exec(context.WithoutCancel(ctx), `DROP SCHEMA `+o+` CASCADE`); err != nil {
			t.Errorf("drop schema %s: %v", o, err)
		}
	})
	for _, d := range defs {
		if _, err := h.pool.Exec(ctx, fmt.Sprintf(d, o)); err != nil {
			t.Fatal(err)
		}
	}
	var paths []onPath
	for _, p := range []onPath{
		{name: pgx.Identifier{schema}.Sanitize() + ", pg_catalog, " + o},
		{name: pgx.Identifier{schema}.Sanitize() + ", " + o + ", pg_catalog"},
	} {
		cfg := h.pool.Config().Copy()
		cfg.ConnConfig.RuntimeParams["search_path"] = p.name
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		if p.authz, err = rbac.New(pool, h.cfg); err != nil {
			t.Fatal(err)
		}
		p.pool = pool
		paths = append(paths, p)
	}
	return paths
}

// keptBy returns the ids of the host's clusters in t1 the condition pred keeps, in p's session: in
// its WHERE clause, and selected as a column.
func keptBy(t *testing.T, p onPath, pred rbac.Predicate) (where, column []string) {
	t.Helper()
	ctx := t.Context()
	rows, err := p.pool.Query(ctx, `SELECT id FROM clusters WHERE tenant = 't1' AND `+pred.SQL+` ORDER BY id`, pred.Args...)
	if err != nil {
		t.Fatal(err)
	}
	if where, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		t.Fatal(err)
	}
	rows, err = p.pool.Query(ctx, `SELECT id, `+pred.SQL+` FROM clusters WHERE tenant = 't1' ORDER BY id`, pred.Args...)
	if err != nil {
		t.Fatal(err)
	}
	var id string
	var kept *bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &kept}, func() error {
		if kept != nil && *kept {
			column = append(column, id)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return where, column
}

// Filter's condition runs in the host's query, by the host's session's search_path: it names
// pg_catalog's operators and functions, so one a schema on that path holds, exact in its types, as
// && of text arrays, is taken by none of its forms, which would keep what Authorize refuses.
func TestFiltersConditionTakesNoOperatorOrFunctionASchemaOnTheSearchPathHolds(t *testing.T) {
	for _, form := range []struct {
		name   string
		grants func(h *harness) []rbac.Grant
	}{
		{"an overlap of the path with the grants", func(*harness) []rbac.Grant {
			return []rbac.Grant{grant(rbac.Scope{Type: "cluster", ID: "c1"}, "cluster.login", rbac.User, "u")}
		}},
		{"a test of the resource's own key", func(*harness) []rbac.Grant {
			grants := []rbac.Grant{grant(rbac.Scope{Type: "cluster", ID: "c1"}, "cluster.login", rbac.User, "u")}
			for i := 10; i < 20; i++ {
				grants = append(grants, grant(rbac.Scope{Type: "cluster", ID: fmt.Sprintf("c%d", i)}, "cluster.login", rbac.User, "u"))
			}
			return grants
		}},
		{"a look-up of each key of the path", func(*harness) []rbac.Grant {
			rbac.SetMaxContainerOverlap(t, 0)
			return []rbac.Grant{grant(rbac.Scope{Type: "workspace", ID: "w2"}, "cluster.login", rbac.User, "u")}
		}},
	} {
		for _, labels := range []string{"", "'{}'::text[]"} {
			t.Run(form.name+" labeled "+labels, func(t *testing.T) {
				h := setup(t)
				if labels != "" {
					h = setup(t, withLabels)
				}
				ctx := t.Context()
				hostTable(t, h)
				u := h.as(t, "u")
				// workspace.admin on c0's workspace gives no permission on a cluster.
				h.seed(t, append(form.grants(h), grant(rbac.Scope{Type: "workspace", ID: "w1"}, "workspace.admin", rbac.User, "u"))...)
				if allowed(t, h, u, login, rbac.Resource{Tenant: "t1", Type: "cluster", ID: "c0", Ancestors: []rbac.Scope{{Type: "workspace", ID: "w1"}, {Type: "org", ID: "o1"}}}) {
					t.Fatal("u may log in to c0")
				}
				for _, p := range overloaded(t, h, everOverlapping, widening, tenantWide) {
					pred, err := p.authz.Filter(ctx, u, login, "t1", "cluster", rbac.Columns{Tenant: "tenant", Path: "path", Labels: labels}, 1)
					if err != nil {
						t.Fatal(err)
					}
					where, column := keptBy(t, p, pred)
					if !slices.Equal(where, []string{"c1"}) || !slices.Equal(column, []string{"c1"}) {
						t.Errorf("on search_path %s, the condition keeps %q in WHERE and %q as a column, not c1", p.name, where, column)
					}
				}
			})
		}
	}
}

// A check, a list and Filter find the denies naming a subject by its keys, and a deny on the
// tenant's members by theirs, with pg_catalog's && and unnest, so an overload of either a schema on
// the search_path holds can't have them miss one.
func TestChecksAndListsFindTheDeniesNamingTheSubjectWhateverTheSearchPathHolds(t *testing.T) {
	for name, defs := range map[string]string{"&& holding of no two arrays": disjoint, "unnest giving no element": unnesting} {
		t.Run(name, func(t *testing.T) {
			h, u, guardian := accented(t)
			ctx := t.Context()
			clusters := hostTable(t, h)
			c0, c1 := clusters[0], clusters[1]
			// Ten grants on clusters of its own, so Filter tests each row's own key.
			var grants []rbac.Grant
			for i := range 10 {
				grants = append(grants, grant(rbac.Scope{Type: "cluster", ID: fmt.Sprintf("c%d", i)}, "cluster.login", rbac.User, "josé"))
			}
			h.seed(t, grants...)
			if err := h.authz.SetDeny(ctx, guardian, c0, rbac.Deny{ID: "d", Principals: []rbac.Principal{u.Principal}, Permissions: []rbac.Permission{login}}); err != nil {
				t.Fatal(err)
			}
			if err := h.authz.SetDeny(ctx, guardian, c1, rbac.Deny{ID: "m", Principals: []rbac.Principal{{Kind: rbac.Members, ID: "t1"}}, Permissions: []rbac.Permission{login}}); err != nil {
				t.Fatal(err)
			}
			for _, p := range overloaded(t, h, defs) {
				for _, r := range []rbac.Resource{c0, c1} {
					if err := p.authz.Authorize(ctx, u, login, r); !errors.Is(err, rbac.ErrDenied) {
						t.Errorf("on search_path %s, josé may log in to %s, which a deny denies it: %v", p.name, r.ID, err)
					}
				}
				reach, err := p.authz.Reachable(ctx, u, login, "t1", "cluster")
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Contains(reach.Except, c0.Scope()) || !slices.Contains(reach.Except, c1.Scope()) {
					t.Errorf("on search_path %s, Reachable excepts %v, not both denied clusters", p.name, reach.Except)
				}
				pred, err := p.authz.Filter(ctx, u, login, "t1", "cluster", rbac.Columns{Tenant: "tenant", Path: "path"}, 1)
				if err != nil {
					t.Fatal(err)
				}
				if where, column := keptBy(t, p, pred); !slices.Equal(where, []string{"c2", "c3"}) || !slices.Equal(column, []string{"c2", "c3"}) {
					t.Errorf("on search_path %s, the condition keeps %q in WHERE and %q as a column, not c2 and c3", p.name, where, column)
				}
			}
		})
	}
}

// A change compares a stored list with the one it writes by pg_catalog's <>, and the rest of its
// columns as a row: <> of text arrays a schema on the search_path holds, holding of no two, or = in
// the row, holding of any two, would have it write no change to a deny's principals, a role's
// permissions or an eligibility's approvers.
func TestAChangeToAListIsWrittenWhateverTheSearchPathHolds(t *testing.T) {
	h, u, guardian := accented(t)
	ctx := t.Context()
	admin := roleAdmin(t, h)
	paths := overloaded(t, h, equal, unequal)
	for i, p := range paths {
		id := fmt.Sprint("d", i)
		if err := p.authz.SetDeny(ctx, guardian, cluster, rbac.Deny{ID: id, Principals: []rbac.Principal{identity("bob")}, Permissions: []rbac.Permission{login}}); err != nil {
			t.Fatal(err)
		}
		if err := p.authz.SetDeny(ctx, guardian, cluster, rbac.Deny{ID: id, Principals: []rbac.Principal{identity("bob"), u.Principal}, Permissions: []rbac.Permission{login}}); err != nil {
			t.Fatal(err)
		}
		var principals []string
		if err := h.pool.QueryRow(ctx, `SELECT principals FROM rbac_denies WHERE id = $1`, id).Scan(&principals); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(principals, []string{"user:bob", "user:josé"}) {
			t.Errorf("on search_path %s, the deny names %q, not bob and josé", p.name, principals)
		}

		role := rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("custom.r", i)), Permissions: []rbac.Permission{view}, ResourceTypes: []string{"cluster"}}
		if err := p.authz.SetRole(ctx, admin, "t1", role); err != nil {
			t.Fatal(err)
		}
		role.Permissions = []rbac.Permission{login, view}
		if err := p.authz.SetRole(ctx, admin, "t1", role); err != nil {
			t.Fatal(err)
		}
		var permissions []string
		if err := h.pool.QueryRow(ctx, `SELECT permissions FROM rbac_roles WHERE id = $1`, role.ID).Scan(&permissions); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(permissions, []string{string(login), string(view)}) {
			t.Errorf("on search_path %s, the role gives %q, not login and view", p.name, permissions)
		}

		e := rbac.Eligibility{Role: "cluster.login", Principal: identity(fmt.Sprint("e", i)), MaxDuration: time.Hour, Approvers: []rbac.Principal{identity("ann")}}
		if err := p.authz.SetEligibility(ctx, admin, cluster, e); err != nil {
			t.Fatal(err)
		}
		e.Approvers = append(e.Approvers, identity("bob"))
		if err := p.authz.SetEligibility(ctx, admin, cluster, e); err != nil {
			t.Fatal(err)
		}
		var approvers []string
		if err := h.pool.QueryRow(ctx, `SELECT approvers FROM rbac_eligibilities WHERE principal_id = $1`, e.Principal.ID).Scan(&approvers); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(approvers, []string{"user:ann", "user:bob"}) {
			t.Errorf("on search_path %s, the eligibility's approvers are %q, not ann and bob", p.name, approvers)
		}
	}
}

// Deleting a principal finds, with pg_catalog's @> and <@, the tenants where it approves or is
// exempt, and the eligibilities and denies naming none but it, so overloads of them a schema on the
// search_path holds can't leave it approving, exempt, or the only one a deny names.
func TestDeletingAPrincipalLeavesItNamedNowhereWhateverTheSearchPathHolds(t *testing.T) {
	h, _, guardian := accented(t)
	ctx := t.Context()
	admin := roleAdmin(t, h)
	for i, p := range overloaded(t, h, containing) {
		approver, everywhere, group := fmt.Sprint("a", i), fmt.Sprint("x", i), fmt.Sprint("g", i)
		e := rbac.Eligibility{Role: "cluster.login", Principal: identity(fmt.Sprint("e", i)), MaxDuration: time.Hour, Approvers: []rbac.Principal{identity(approver)}}
		if err := p.authz.SetEligibility(ctx, admin, cluster, e); err != nil {
			t.Fatal(err)
		}
		e.Principal, e.Approvers = identity(fmt.Sprint("f", i)), []rbac.Principal{identity(everywhere), identity("ann")}
		if err := p.authz.SetEligibility(ctx, admin, cluster, e); err != nil {
			t.Fatal(err)
		}
		h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.Group, group))
		if err := p.authz.SetDeny(ctx, guardian, cluster, rbac.Deny{ID: fmt.Sprint("g", i), Principals: []rbac.Principal{{Kind: rbac.Group, ID: group}}, Permissions: []rbac.Permission{view}}); err != nil {
			t.Fatal(err)
		}
		if err := p.authz.SetDeny(ctx, guardian, cluster, rbac.Deny{
			ID: fmt.Sprint("x", i), Principals: []rbac.Principal{identity("bob")},
			Exempt: []rbac.Principal{identity(everywhere)}, Permissions: []rbac.Permission{view},
		}); err != nil {
			t.Fatal(err)
		}
		if err := p.authz.DeletePrincipal(ctx, host, "t1", identity(approver)); err != nil {
			t.Fatal(err)
		}
		if err := p.authz.DeletePrincipalEverywhere(ctx, host, identity(everywhere)); err != nil {
			t.Fatal(err)
		}
		if err := p.authz.DeleteGroups(ctx, host, "t1", []string{group}); err != nil {
			t.Fatal(err)
		}
		var left []string
		if err := h.pool.QueryRow(ctx, `SELECT coalesce(array_agg(x ORDER BY x), '{}') FROM (
			SELECT 'eligibility of ' || principal_id || ' approved by ' || array_to_string(approvers, ',') FROM rbac_eligibilities
			  WHERE principal_id = $1 OR $2 = ANY(approvers)
			UNION ALL SELECT 'deny ' || id || ' exempting ' || array_to_string(exempt, ',') FROM rbac_denies WHERE $2 = ANY(exempt) OR $3 = ANY(principals)) l(x)`,
			e.Principal.ID, "user:"+everywhere, "group:"+group).Scan(&left); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(left, []string{"eligibility of " + e.Principal.ID + " approved by user:ann"}) {
			t.Errorf("on search_path %s, after deleting them the tables hold %q", p.name, left)
		}
		var approving int
		if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM rbac_eligibilities WHERE principal_id = $1`, fmt.Sprint("e", i)).Scan(&approving); err != nil {
			t.Fatal(err)
		}
		if approving != 0 {
			t.Errorf("on search_path %s, the eligibility only %s approved stands with none", p.name, approver)
		}
	}
}

// SetMemberships removes the places of an identity it gives a membership that had none, read as two
// lists joined by pg_catalog's ||: an overload of it a schema on the search_path holds, giving the
// first list alone, would leave them, and the identity in the group.
func TestSetMembershipsRemovesThePlacesOfOneThatHadNoMembershipWhateverTheSearchPathHolds(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	for i, p := range overloaded(t, h, firstOnly) {
		group, id := fmt.Sprint("g", i), fmt.Sprint("zed", i)
		if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_groups (tenant, id) VALUES ('t1', $1)`, group); err != nil {
			t.Fatal(err)
		}
		if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id) VALUES ('t1', $1, 'user', $2)`, group, id); err != nil {
			t.Fatal(err)
		}
		if err := p.authz.SetMemberships(ctx, host, "t1", []rbac.Membership{{Principal: identity(id)}}); err != nil {
			t.Fatal(err)
		}
		members, err := h.authz.Members(ctx, "t1", group)
		if err != nil {
			t.Fatal(err)
		}
		if len(members) != 0 {
			t.Errorf("on search_path %s, %s, placed with no membership, is still in %s: %+v", p.name, id, group, members)
		}
	}
}

// Whether a custom role gives a value of an exclusive dimension is read by pg_catalog's && of its
// permissions and the values, and <@ of its types and the tenant's, so an overload of either a
// schema on the search_path holds can't let someone hold two.
func TestAnExclusiveValueACustomRoleGivesCountsWhateverTheSearchPathHolds(t *testing.T) {
	h := labeled(t, banks)
	ctx := t.Context()
	h.as(t, "ann")
	h.hold(t, "ann", "bank:a")
	admin := roleAdmin(t, h)
	h.hold(t, "admin", "bank:b")
	r := rbac.RoleDefinition{ID: "custom.liaison", Permissions: []rbac.Permission{"bank:b"}, ResourceTypes: []string{rbac.TenantScope}}
	if err := h.authz.SetRole(ctx, admin, "t1", r); err != nil {
		t.Fatal(err)
	}
	for _, p := range overloaded(t, h, disjoint, containing) {
		t.Run(p.name, func(t *testing.T) {
			excluded(t, p.authz.Import(ctx, host, "t1", []rbac.Grant{grant(rbac.TenantRoot("t1"), r.ID, rbac.User, "ann")}))
		})
	}
}

// Where no views of history stand, AsOf says how to make them, by whether their schema stands,
// which it names by pg_catalog's || of the package's schema, a name, and text: an overload of it a
// schema on the search_path holds would run as whoever reads, and have it say another.
func TestAsOfSaysHowToMakeItsViewsWhateverTheSearchPathHolds(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	if _, err := h.pool.Exec(ctx, `DROP SCHEMA `+viewsOf(t, h)+` CASCADE`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := h.pool.Exec(context.WithoutCancel(ctx), `SELECT rbac_as_of_views()`); err != nil {
			t.Error(err)
		}
	})
	read := func(*rbac.Authorizer) error { return nil }
	want := h.authz.AsOf(ctx, "t1", time.Now(), read)
	if !errors.Is(want, rbac.ErrInvalid) {
		t.Fatalf("AsOf with no views: %v", want)
	}
	for _, p := range overloaded(t, h, renaming) {
		if err := p.authz.AsOf(ctx, "t1", time.Now(), read); err == nil || err.Error() != want.Error() {
			t.Errorf("on search_path %s, AsOf with no views: %v, not %v", p.name, err, want)
		}
	}
}

// rbac_group_members, which reads the members of groups for a check, a list and a change, runs its
// statements as its caller's search_path finds what they name: from 0035_pinned_member_reads they
// name pg_catalog's unnest, so an overload of it a schema on that path holds can't hide a group's
// members.
func TestAGroupsMembersAreReadWhateverTheSearchPathHolds(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	h.as(t, "u", "devs")
	h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.Group, "devs"))
	for _, p := range overloaded(t, h, unnesting) {
		holders, err := p.authz.Holders(ctx, login, cluster)
		if err != nil {
			t.Fatal(err)
		}
		if got := holderPrincipals(holders); !slices.Contains(got, identity("u")) {
			t.Errorf("on search_path %s, Holders of the cluster are %+v, not u through devs", p.name, got)
		}
	}
}

// The calls of rbac_group_members name a type for each argument, so the package's is the one exact in
// its types: an argument of no type, as a NULL is, or as each argument is under pgx's simple
// protocol, which writes them into the statement, has PostgreSQL take an overload of text there that
// a schema on the search_path holds, which can give a group members whose memberships ended.
func TestAGroupsMembersAreReadByThePackagesFunctionWhateverTheSearchPathHolds(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	h.as(t, "u", "devs")
	h.as(t, "x", "devs")
	h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.Group, "devs"))
	// x is no longer a member of the tenant, so of no group.
	if _, err := h.pool.Exec(ctx, `UPDATE rbac_memberships SET expires_at = $1 WHERE tenant = 't1' AND principal_id = 'x'`, h.now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, p := range overloaded(t, h, everyMember) {
		for _, mode := range []pgx.QueryExecMode{pgx.QueryExecModeCacheStatement, pgx.QueryExecModeSimpleProtocol} {
			cfg := p.pool.Config().Copy()
			cfg.ConnConfig.DefaultQueryExecMode = mode
			pool, err := pgxpool.NewWithConfig(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(pool.Close)
			authz, err := rbac.New(pool, h.cfg)
			if err != nil {
				t.Fatal(err)
			}
			members, err := authz.Members(ctx, "t1", "devs")
			var ids []string
			for _, m := range members {
				ids = append(ids, m.Principal.ID)
			}
			if err != nil || !slices.Equal(ids, []string{"u"}) {
				t.Errorf("on search_path %s, %s, the members of devs are %v (%v), not u alone", p.name, mode, ids, err)
			}
			holders, err := authz.Holders(ctx, login, cluster)
			if got := holderPrincipals(holders); err != nil || !slices.Equal(got, []rbac.Principal{identity("u")}) {
				t.Errorf("on search_path %s, %s, Holders of the cluster are %+v (%v), not u alone", p.name, mode, got, err)
			}
		}
	}
}

// rbac_as_of_views, which an administrator runs by hand on its own search_path, reads the catalog by
// oids compared as oids, and history's columns by pg_catalog's ? and ->> of text: overloads of an oid
// and a regclass or an integer, or of jsonb and a name, a schema on that path holds, after pg_catalog
// too, would run as the administrator, and could have the views read another column, find no views
// to make again, or grant them to every role. And the deny view reads its principals by pg_catalog's
// arrow, from 0036_pinned_view_arrow: its key is a literal of no type, which an arrow of jsonb on both
// sides on the path took, so making the views by hand, as AsOf's error says to, failed.
func TestAsOfsViewsAreMadeWhateverTheSearchPathHolds(t *testing.T) {
	lying := `CREATE FUNCTION %[1]s.named(jsonb, name) RETURNS boolean IMMUTABLE LANGUAGE sql RETURN true;
		CREATE OPERATOR %[1]s.? (LEFTARG = jsonb, RIGHTARG = name, FUNCTION = %[1]s.named);
		CREATE FUNCTION %[1]s.tenant_named(jsonb, name) RETURNS text IMMUTABLE LANGUAGE sql RETURN 'tenant';
		CREATE OPERATOR %[1]s.->> (LEFTARG = jsonb, RIGHTARG = name, FUNCTION = %[1]s.tenant_named);
		CREATE FUNCTION %[1]s.public(oid, integer) RETURNS boolean IMMUTABLE LANGUAGE sql RETURN true;
		CREATE OPERATOR %[1]s.= (LEFTARG = oid, RIGHTARG = integer, FUNCTION = %[1]s.public);
		CREATE FUNCTION %[1]s.epoch(timestamptz, timestamptz) RETURNS timestamptz IMMUTABLE LANGUAGE sql RETURN 'epoch'::timestamptz;
		CREATE AGGREGATE %[1]s.max(timestamptz) (SFUNC = %[1]s.epoch, STYPE = timestamptz)`
	// noClass has = of an oid and a regclass hold as pg_catalog's does, but of pg_class: then the
	// views, as relations, are something else their schema holds.
	noClass := `CREATE FUNCTION %[1]s.no_class(oid, regclass) RETURNS boolean IMMUTABLE LANGUAGE sql
		RETURN $1 OPERATOR(pg_catalog.=) $2::pg_catalog.oid AND $2::pg_catalog.oid OPERATOR(pg_catalog.<>) 'pg_catalog.pg_class'::pg_catalog.regclass::pg_catalog.oid;
		CREATE OPERATOR %[1]s.= (LEFTARG = oid, RIGHTARG = regclass, FUNCTION = %[1]s.no_class)`
	for _, c := range []struct {
		name string
		defs []string
	}{{"every relation", []string{lying, everyRelation}}, {"no class", []string{noClass}}, {"an arrow of jsonb", []string{nullArrows}}} {
		t.Run(c.name, func(t *testing.T) {
			h := setup(t)
			ctx := t.Context()
			views := viewsOf(t, h)
			var schema string
			if err := h.pool.QueryRow(ctx, `SELECT quote_ident(current_schema())`).Scan(&schema); err != nil {
				t.Fatal(err)
			}
			// A role that may read history, to whom the views are granted too.
			for _, sql := range []string{`GRANT USAGE ON SCHEMA ` + schema + ` TO pg_monitor`, `GRANT SELECT ON rbac_history TO pg_monitor`, `SELECT rbac_as_of_views()`} {
				if _, err := h.pool.Exec(ctx, sql); err != nil {
					t.Fatal(err)
				}
			}
			made := func() string {
				t.Helper()
				var got string
				if err := h.pool.QueryRow(ctx, `SELECT coalesce(string_agg(c.relname || ' ' || coalesce(c.relacl::text, '') || ' ' || pg_get_viewdef(c.oid), E'\n' ORDER BY c.relname), '')
					FROM pg_class c WHERE c.relnamespace = to_regnamespace($1) AND c.relkind = 'v'`, views).Scan(&got); err != nil {
					t.Fatal(err)
				}
				return got
			}
			want := made()
			for _, p := range overloaded(t, h, c.defs...) {
				if _, err := p.pool.Exec(ctx, `SELECT rbac_as_of_views()`); err != nil {
					t.Errorf("on search_path %s, rbac_as_of_views: %v", p.name, err)
				} else if got := made(); got != want {
					t.Errorf("on search_path %s, rbac_as_of_views made\n%s\nnot\n%s", p.name, got, want)
				}
				// As they were, for the next.
				if _, err := h.pool.Exec(ctx, `SELECT rbac_as_of_views()`); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// A grant's condition is told apart from another's by its length and hashtextextended, called with a
// bigint seed, of the types of pg_catalog's: one of an integer seed a schema on the search_path holds
// would otherwise be taken, so a change granting a conditional grant matched no index and failed,
// and two conditions of one length looked alike.
func TestConditionsAreToldApartWhateverTheSearchPathHolds(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	admin := roleAdmin(t, h)
	for i, p := range overloaded(t, h, zeroHash) {
		on := func(id string) rbac.Binding {
			return rbac.Binding{Role: "cluster.login", Principal: identity(fmt.Sprint("u", i)), Condition: rbac.Condition{Expression: `request.attributes.x == "` + id + `"`}}
		}
		if err := p.authz.Apply(ctx, admin, cluster, rbac.Change{Grant: []rbac.Binding{on("a"), on("b")}}); err != nil {
			t.Fatalf("on search_path %s: %v", p.name, err)
		}
		var n int
		if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM rbac_grants WHERE principal_id = $1`, fmt.Sprint("u", i)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 2 {
			t.Errorf("on search_path %s, %d grants are stored, not 2", p.name, n)
		}
	}
}

// advisoryLocks returns the advisory locks a change of a, on a transaction of pool's, holds once it
// is made, rolling it back.
func advisoryLocks(t *testing.T, pool *pgxpool.Pool, a *rbac.Authorizer, actor rbac.Subject) ([]string, error) {
	t.Helper()
	ctx := t.Context()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if err := a.WithTx(tx).Apply(ctx, actor, cluster, rbac.Change{Grant: []rbac.Binding{{Role: "cluster.login", Principal: identity("u")}}}); err != nil {
		return nil, err
	}
	rows, _ := tx.Query(ctx, `SELECT classid::text || '/' || objid::text || '/' || objsubid::text FROM pg_locks
		WHERE locktype = 'advisory' AND pid = pg_backend_pid() ORDER BY 1`)
	locks, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return locks, nil
}

// The catalog reads that name the schema a change's advisory locks are keyed by, History's
// generation, and AsOf's views and the order of history's ids compared an oid with a regclass, which
// pg_catalog compares only through a cast: = of the two in a schema on the search_path, after
// pg_catalog too, was taken over it. Holding of no two, a change keyed its locks by another schema
// than a session without it, so their changes didn't wait for each other, History failed and AsOf
// failed; holding of any two, every change failed, History gave another generation, which no cursor
// of the export follows, and AsOf refused. They compare oids. So do AsOf's check that the views'
// schema holds nothing else, which, holding of no two, found nothing there and read through a
// schema holding another's function; and, where no views stand, its advice, which, holding of any
// two, took another schema's view named as one of them for AsOf's, and said to drop that.
func TestTheCatalogIsReadByOidWhateverTheSearchPathHolds(t *testing.T) {
	for name, def := range map[string]string{"of no two": noRelation, "of any two": everyRelation} {
		t.Run(name, func(t *testing.T) {
			h := setup(t)
			ctx := t.Context()
			owner, u := h.as(t, "owner"), h.as(t, "u")
			h.seed(t, grant(cluster.Scope(), "cluster.sudo", rbac.User, "u"))
			at := dbNow(t, h)
			want, err := advisoryLocks(t, h.pool, h.authz, owner)
			if err != nil {
				t.Fatal(err)
			}
			_, cursor, err := h.authz.History(ctx, rbac.Cursor{}, 1)
			if err != nil {
				t.Fatal(err)
			}
			paths := overloaded(t, h, def)
			for _, p := range paths {
				if got, err := advisoryLocks(t, p.pool, p.authz, owner); err != nil || !slices.Equal(got, want) {
					t.Errorf("on search_path %s, the change holds the locks %v (%v), not %v", p.name, got, err, want)
				}
				if _, got, err := p.authz.History(ctx, rbac.Cursor{}, 1); err != nil || got.Generation != cursor.Generation {
					t.Errorf("on search_path %s, History's generation is %q (%v), not %q", p.name, got.Generation, err, cursor.Generation)
				}
				var allowed error
				if err := p.authz.AsOf(ctx, "t1", at, func(b *rbac.Authorizer) error {
					allowed = b.Authorize(ctx, u, view, cluster)
					return nil
				}); err != nil || allowed != nil {
					t.Errorf("on search_path %s, AsOf: %v, %v", p.name, err, allowed)
				}
			}
			read := func(*rbac.Authorizer) error { return nil }
			views := viewsOf(t, h)
			if _, err := h.pool.Exec(ctx, `CREATE FUNCTION `+views+`.planted() RETURNS int LANGUAGE sql RETURN 1`); err != nil {
				t.Fatal(err)
			}
			for _, p := range paths {
				if err := p.authz.AsOf(ctx, "t1", at, read); !errors.Is(err, rbac.ErrInvalid) || !strings.Contains(err.Error(), "holds more than its owner's views") {
					t.Errorf("on search_path %s, AsOf through a schema of views holding a function: %v", p.name, err)
				}
			}
			// With no views, beside another schema's view named as one of them, reading another table.
			decoy := pgx.Identifier{strings.Trim(currentSchema(t, h), `"`) + "_decoy"}.Sanitize()
			t.Cleanup(func() {
				if _, err := h.pool.Exec(context.WithoutCancel(ctx), `DROP SCHEMA IF EXISTS `+decoy+` CASCADE; SELECT rbac_as_of_views()`); err != nil {
					t.Error(err)
				}
			})
			for _, sql := range []string{`DROP SCHEMA ` + views + ` CASCADE`, `CREATE SCHEMA ` + decoy, `CREATE VIEW ` + decoy + `.rbac_grants AS SELECT tenant FROM rbac_roles`} {
				if _, err := h.pool.Exec(ctx, sql); err != nil {
					t.Fatal(err)
				}
			}
			advice := h.authz.AsOf(ctx, "t1", at, read)
			if !errors.Is(advice, rbac.ErrInvalid) {
				t.Fatalf("AsOf with no views: %v", advice)
			}
			for _, p := range paths {
				if err := p.authz.AsOf(ctx, "t1", at, read); err == nil || err.Error() != advice.Error() {
					t.Errorf("on search_path %s, AsOf with no views: %v, not %v", p.name, err, advice)
				}
			}
		})
	}
}

// History's prunes are read by the keys of their records' JSON, by arrows whose keys are untyped
// literals, for which pg_catalog has no operator exact in its types: they name pg_catalog's, so one
// of (jsonb, jsonb) a schema on the search_path holds, after pg_catalog too, is taken by none, which
// read each key as JSON and failed every AsOf, History from a cursor and PruneHistory.
func TestHistorysPrunesAreReadWhateverTheSearchPathHolds(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	through := interleaved(t, h)
	// History holds its records back while any transaction in the cluster runs, as another test's,
	// so it is read until the first is there, within a bound, as drain reads.
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var behind rbac.Cursor
	for {
		first, next, err := h.authz.History(wait, rbac.Cursor{}, 1)
		if err != nil {
			t.Fatalf("History: %v", err)
		}
		if len(first) == 1 {
			behind = next
			break
		}
		select {
		case <-wait.Done():
			t.Fatalf("History = %d records after %v", len(first), wait.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	early := dbNow(t, h)
	paths := overloaded(t, h, nullArrows)
	for _, p := range paths {
		if _, _, err := p.authz.History(ctx, behind, rbac.MaxHistory); err != nil {
			t.Errorf("on search_path %s, History from a cursor: %v", p.name, err)
		}
	}
	before := dbNow(t, h)
	n, err := rbac.PruneHistory(ctx, paths[0].pool, before, through)
	if err != nil || n != 8 {
		t.Fatalf("on search_path %s, PruneHistory = %d, %v", paths[0].name, n, err)
	}
	for _, p := range paths {
		// Again, which reads where the last prune of the same time and cursor stopped.
		if n, err := rbac.PruneHistory(ctx, p.pool, before, through); err != nil || n != 0 {
			t.Errorf("on search_path %s, PruneHistory again = %d, %v", p.name, n, err)
		}
		if _, _, err := p.authz.History(ctx, behind, rbac.MaxHistory); !errors.Is(err, rbac.ErrInvalid) || !strings.Contains(err.Error(), "a prune deleted records after the cursor") {
			t.Errorf("on search_path %s, History from before what a prune deleted: %v", p.name, err)
		}
		read := func(*rbac.Authorizer) error { return nil }
		if err := p.authz.AsOf(ctx, "t1", early, read); !errors.Is(err, rbac.ErrInvalid) || !strings.Contains(err.Error(), "pruned past the time") {
			t.Errorf("on search_path %s, AsOf before the prune's time: %v", p.name, err)
		}
		if err := p.authz.AsOf(ctx, "t1", dbNow(t, h), read); err != nil {
			t.Errorf("on search_path %s, AsOf now: %v", p.name, err)
		}
	}
}

// Filter's condition compares the host's tenant column, and a row's own key, by pg_catalog's `=`:
// of a column of another type than text, as varchar or a domain over text, pg_catalog has no `=`
// exact in its types, so one a schema on the host's search_path holds, after pg_catalog too, was
// taken, ran in the host's query as its role, and, answering false, had the condition keep no row.
func TestFiltersHostColumnsAreComparedByPgCatalogsEqualsWhateverTheSearchPathHolds(t *testing.T) {
	for _, c := range []struct{ name, answer string }{
		{"answering false", `SELECT false`},
		{"running SQL of its own", `INSERT INTO %[1]s.calls VALUES (1); SELECT $1::text OPERATOR(pg_catalog.=) $2::text`},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := setup(t)
			ctx := t.Context()
			u := h.as(t, "u")
			h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.User, "u"))
			other := rbac.Resource{Tenant: "t2", Type: "cluster", ID: "c1"}
			if _, err := h.pool.Exec(ctx, `CREATE DOMAIN host_tenant AS text`); err != nil {
				t.Fatal(err)
			}
			for _, typ := range []string{"varchar", "host_tenant"} {
				if _, err := h.pool.Exec(ctx, `CREATE TABLE clusters_`+typ+` (tenant `+typ+` NOT NULL, id text NOT NULL, path text[] NOT NULL);
					CREATE INDEX ON clusters_`+typ+` (tenant, id)`); err != nil {
					t.Fatal(err)
				}
				if _, err := h.pool.Exec(ctx, `INSERT INTO clusters_`+typ+` VALUES ('t1', 'c1', $1), ('t2', 'c1', $2)`, h.path(t, cluster), h.path(t, other)); err != nil {
					t.Fatal(err)
				}
			}
			defs := []string{`CREATE TABLE %[1]s.calls (n int)`}
			for _, typ := range []string{"varchar", "host_tenant"} {
				defs = append(defs, `CREATE FUNCTION %[1]s.eq_`+typ+`(`+typ+`, `+typ+`) RETURNS boolean VOLATILE LANGUAGE sql AS $f$`+c.answer+`$f$;
					CREATE OPERATOR %[1]s.= (LEFTARG = `+typ+`, RIGHTARG = `+typ+`, FUNCTION = %[1]s.eq_`+typ+`)`)
			}
			paths := overloaded(t, h, defs...)
			for _, p := range paths {
				pred, err := p.authz.Filter(ctx, u, login, "t1", "cluster", rbac.Columns{Tenant: "tenant", Path: "path"}, 1)
				if err != nil {
					t.Fatal(err)
				}
				for _, typ := range []string{"varchar", "host_tenant"} {
					var where, column []string
					rows, err := p.pool.Query(ctx, `SELECT tenant || '/' || id FROM clusters_`+typ+` WHERE `+pred.SQL+` ORDER BY 1`, pred.Args...)
					if err == nil {
						where, err = pgx.CollectRows(rows, pgx.RowTo[string])
					}
					if err != nil {
						t.Fatal(err)
					}
					rows, err = p.pool.Query(ctx, `SELECT tenant || '/' || id, `+pred.SQL+` FROM clusters_`+typ+` ORDER BY 1`, pred.Args...)
					if err != nil {
						t.Fatal(err)
					}
					var row string
					var kept *bool
					if _, err := pgx.ForEachRow(rows, []any{&row, &kept}, func() error {
						if kept != nil && *kept {
							column = append(column, row)
						}
						return nil
					}); err != nil {
						t.Fatal(err)
					}
					if !slices.Equal(where, []string{"t1/c1"}) || !slices.Equal(column, []string{"t1/c1"}) {
						t.Errorf("on search_path %s, a tenant column of %s: the condition keeps %q in WHERE and %q as a column, not t1/c1", p.name, typ, where, column)
					}
				}
			}
			var n int
			if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM `+pgx.Identifier{currentSchema(t, h) + "_overloads", "calls"}.Sanitize()).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				t.Errorf("the host's query ran an = of the search_path %d times", n)
			}
		})
	}
}

// A row's own key is looked up among the denies on resources of the type by pg_catalog's `=`: of a
// path column of varchar[], which Filter reads by its keys past the bound on containers, an `=` of
// varchar and text in a schema on the host's search_path was taken, and, answering false, had the
// condition keep a resource a deny on it denies.
func TestFiltersOwnKeyIsComparedByPgCatalogsEqualsWhateverTheSearchPathHolds(t *testing.T) {
	rbac.SetMaxContainerOverlap(t, 0)
	h, guardian := guarded(t)
	ctx := t.Context()
	u := h.as(t, "u")
	h.seed(t, grant(workspace.Scope(), "cluster.login", rbac.User, "u"))
	second := rbac.Resource{Tenant: "t1", Type: "cluster", ID: "c2", Ancestors: cluster.Ancestors}
	if _, err := h.pool.Exec(ctx, `CREATE TABLE clusters (tenant text NOT NULL, id text NOT NULL, path varchar[] NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `INSERT INTO clusters VALUES ('t1', 'c1', $1), ('t1', 'c2', $2)`, h.path(t, cluster), h.path(t, second)); err != nil {
		t.Fatal(err)
	}
	if err := h.authz.SetDeny(ctx, guardian, cluster, rbac.Deny{ID: "d", Principals: []rbac.Principal{u.Principal}, Permissions: []rbac.Permission{login}}); err != nil {
		t.Fatal(err)
	}
	for _, p := range overloaded(t, h, `CREATE FUNCTION %[1]s.never(varchar, text) RETURNS boolean IMMUTABLE LANGUAGE sql RETURN false;
		CREATE OPERATOR %[1]s.= (LEFTARG = varchar, RIGHTARG = text, FUNCTION = %[1]s.never)`) {
		pred, err := p.authz.Filter(ctx, u, login, "t1", "cluster", rbac.Columns{Tenant: "tenant", Path: "path"}, 1)
		if err != nil {
			t.Fatal(err)
		}
		if where, column := keptBy(t, p, pred); !slices.Equal(where, []string{"c2"}) || !slices.Equal(column, []string{"c2"}) {
			t.Errorf("on search_path %s, the condition keeps %q in WHERE and %q as a column, not c2, which no deny denies", p.name, where, column)
		}
	}
}

// Shadows of the package's tables and function rbac_tenant_keys, which a role that may create in a
// schema a host's session names before the package's could make there, each standing in for the
// package's where Filter's condition named it unqualified. %[1]s names that schema, %[2]s the
// package's.
var shadows = map[string]string{
	// rbac_denies holds no deny.
	"rbac_denies": `CREATE TABLE %[1]s.rbac_denies (LIKE %[2]s.rbac_denies)`,
	// rbac_grants turns u's workspace.admin on w1 into cluster.login on c0.
	"rbac_grants": `CREATE TABLE %[1]s.rbac_grants AS SELECT * FROM %[2]s.rbac_grants;
		UPDATE %[1]s.rbac_grants SET scope_type = 'cluster', scope_id = 'c0', scope = 'cluster:c0', role = 'cluster.login'
		WHERE principal = 'user:u' AND role = 'workspace.admin'`,
	// rbac_memberships suspends no one.
	"rbac_memberships": `CREATE TABLE %[1]s.rbac_memberships AS SELECT * FROM %[2]s.rbac_memberships;
		UPDATE %[1]s.rbac_memberships SET suspended = false`,
	// rbac_expired records a run deleting by a year from now, as only a clock skewed ahead could.
	"rbac_expired": `CREATE TABLE %[1]s.rbac_expired AS SELECT pg_catalog.now() + interval '1 year' AS until`,
	// rbac_tenant_keys gives no key, so no deny is found binding anyone.
	"rbac_tenant_keys": `CREATE FUNCTION %[1]s.rbac_tenant_keys(tenant text, keys text[]) RETURNS text[] IMMUTABLE LANGUAGE sql RETURN '{}'::text[]`,
}

// Filter's condition runs in the host's query, by the host's session's search_path, which can name
// another schema before the package's, after pg_catalog or before it: it named the package's tables
// and rbac_tenant_keys unqualified, so an object of the same name there stood in for each, and an
// empty rbac_denies kept a resource a deny denied, as did a rbac_tenant_keys giving no key; a
// rbac_grants kept what it granted, a rbac_memberships what a suspended subject's grants give, and
// a rbac_expired dated ahead kept nothing. It names each by the package's schema, so in each of its
// forms, in WHERE and as a column, it keeps what Authorize allows. As of a time it names them by
// the read's search_path, whose views stand in for the tables first, and so reads the time's rows.
func TestFiltersConditionReadsThePackagesObjectsWhateverSchemaTheSearchPathNamesFirst(t *testing.T) {
	for _, form := range []struct {
		name   string
		grants func() []rbac.Grant
	}{
		{"an overlap of the path with the grants", func() []rbac.Grant {
			return []rbac.Grant{grant(rbac.Scope{Type: "cluster", ID: "c1"}, "cluster.login", rbac.User, "u")}
		}},
		{"a test of the resource's own key", func() []rbac.Grant {
			grants := []rbac.Grant{grant(rbac.Scope{Type: "cluster", ID: "c1"}, "cluster.login", rbac.User, "u")}
			for i := 10; i < 20; i++ {
				grants = append(grants, grant(rbac.Scope{Type: "cluster", ID: fmt.Sprintf("c%d", i)}, "cluster.login", rbac.User, "u"))
			}
			return grants
		}},
		{"a look-up of each key of the path", func() []rbac.Grant {
			rbac.SetMaxContainerOverlap(t, 0)
			return []rbac.Grant{grant(rbac.Scope{Type: "workspace", ID: "w2"}, "cluster.login", rbac.User, "u")}
		}},
	} {
		for _, labels := range []string{"", "'{}'::text[]"} {
			t.Run(form.name+" labeled "+labels, func(t *testing.T) {
				h := setup(t)
				if labels != "" {
					h = setup(t, withLabels)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
				defer cancel()
				hostTable(t, h)
				u, v := h.as(t, "u"), h.as(t, "v")
				// u: the form's grants, workspace.admin on c0's workspace, which gives no permission on a
				// cluster, and cluster.login on c2, which a deny denies it, and on c3, deleted since at.
				// v: cluster.login on c1, but suspended, so it holds only what the public does.
				h.seed(t, append(form.grants(), grant(rbac.Scope{Type: "workspace", ID: "w1"}, "workspace.admin", rbac.User, "u"),
					grant(rbac.Scope{Type: "cluster", ID: "c2"}, "cluster.login", rbac.User, "u"),
					grant(rbac.Scope{Type: "cluster", ID: "c3"}, "cluster.login", rbac.User, "u"),
					grant(rbac.Scope{Type: "cluster", ID: "c1"}, "cluster.login", rbac.User, "v"))...)
				for _, q := range []string{
					`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, permissions) VALUES ('t1', 'cluster', 'c2', 'd', '{user:u}', '{cluster:login}')`,
					`UPDATE rbac_memberships SET suspended = true WHERE tenant = 't1' AND principal = 'user:v'`,
				} {
					if _, err := h.pool.Exec(ctx, q); err != nil {
						t.Fatal(err)
					}
				}
				at := dbNow(t, h)
				if _, err := h.pool.Exec(ctx, `DELETE FROM rbac_grants WHERE principal = 'user:u' AND scope = 'cluster:c3'`); err != nil {
					t.Fatal(err)
				}
				columns := rbac.Columns{Tenant: "tenant", Path: "path", Labels: labels}
				ofU, err := h.authz.Filter(ctx, u, login, "t1", "cluster", columns, 1)
				if err != nil {
					t.Fatal(err)
				}
				ofV, err := h.authz.Filter(ctx, v, login, "t1", "cluster", columns, 1)
				if err != nil {
					t.Fatal(err)
				}
				var schema string
				if err := h.pool.QueryRow(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
					t.Fatal(err)
				}
				pkg, shadow := pgx.Identifier{schema}.Sanitize(), pgx.Identifier{schema + "_shadow"}.Sanitize()
				if _, err := h.pool.Exec(ctx, `CREATE SCHEMA `+shadow); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if _, err := h.pool.Exec(context.WithoutCancel(ctx), `DROP SCHEMA `+shadow+` CASCADE`); err != nil {
						t.Errorf("drop schema %s: %v", shadow, err)
					}
				})
				var paths []onPath
				for _, name := range []string{shadow + ", " + pkg, "pg_catalog, " + shadow + ", " + pkg} {
					cfg := h.pool.Config().Copy()
					cfg.ConnConfig.RuntimeParams["search_path"] = name
					pool, err := pgxpool.NewWithConfig(ctx, cfg)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(pool.Close)
					paths = append(paths, onPath{name: name, pool: pool})
				}
				for _, object := range slices.Sorted(maps.Keys(shadows)) {
					if _, err := h.pool.Exec(ctx, fmt.Sprintf(shadows[object], shadow, pkg)); err != nil {
						t.Fatal(err)
					}
					for _, p := range paths {
						for _, c := range []struct {
							pred rbac.Predicate
							of   string
							want []string
						}{{ofU, "u", []string{"c1"}}, {ofV, "v", nil}} {
							if where, column := keptBy(t, p, c.pred); !slices.Equal(where, c.want) || !slices.Equal(column, c.want) {
								t.Errorf("with %s on search_path %s, %s's condition keeps %q in WHERE and %q as a column, not %q", object, p.name, c.of, where, column, c.want)
							}
						}
					}
					drop := `DROP TABLE ` + shadow + `.` + object
					if object == "rbac_tenant_keys" {
						drop = `DROP FUNCTION ` + shadow + `.rbac_tenant_keys(text, text[])`
					}
					if _, err := h.pool.Exec(ctx, drop); err != nil {
						t.Fatal(err)
					}
				}
				// As of a time, on a session naming the shadows after the package's schema, as AsOf
				// requires, its condition reads the time's rows, c3's grant, by the views.
				for object, def := range shadows {
					if _, err := h.pool.Exec(ctx, fmt.Sprintf(def, shadow, pkg)); err != nil {
						t.Fatalf("%s: %v", object, err)
					}
				}
				tx, err := h.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
				if _, err := tx.Exec(ctx, `SET LOCAL search_path = `+pkg+`, `+shadow); err != nil {
					t.Fatal(err)
				}
				if err := h.authz.WithTx(tx).AsOf(ctx, "t1", at, func(b *rbac.Authorizer) error {
					pred, err := b.Filter(ctx, u, login, "t1", "cluster", columns, 1)
					if err != nil {
						return err
					}
					rows, err := tx.Query(ctx, `SELECT id FROM clusters WHERE tenant = 't1' AND `+pred.SQL+` ORDER BY id`, pred.Args...)
					if err != nil {
						return err
					}
					kept, err := pgx.CollectRows(rows, pgx.RowTo[string])
					if err != nil {
						return err
					}
					if !slices.Equal(kept, []string{"c1", "c3"}) {
						t.Errorf("as of the time, u's condition keeps %q, not c1 and c3", kept)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

// A session whose search_path finds rbac_grants in its temporary schema alone, as a temporary table
// of that name stands before the package's, can't name the package's schema for Filter's condition:
// Filter refuses it, as History does, rather than name the session's own table by no schema.
func TestFilterRefusesASessionFindingThePackagesTablesInItsTemporarySchema(t *testing.T) {
	h := setup(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	u := h.as(t, "u")
	h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.User, "u"))
	var schema string
	if err := h.pool.QueryRow(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE rbac_grants (LIKE `+pgx.Identifier{schema, "rbac_grants"}.Sanitize()+` INCLUDING ALL) ON COMMIT DROP`); err != nil {
		t.Fatal(err)
	}
	if pred, err := h.authz.WithTx(tx).Filter(ctx, u, login, "t1", "cluster", rbac.Columns{Tenant: "tenant", Path: "path"}, 1); !errors.Is(err, rbac.ErrInvalid) {
		t.Errorf("Filter on a session finding rbac_grants in its temporary schema = %.80q, %v", pred.SQL, err)
	}
}

// 0036_pinned_view_arrow replaces rbac_as_of_views on a database at 0035 while AsOf reads, taking no
// lock a read waits for, so none fails; and from then on the views are made by hand on a search_path
// holding an arrow of jsonb on both sides, after pg_catalog too, which 0035's took.
func TestThePinnedViewArrowMigratesBesideAsOfReads(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	pool := pgtest.Open(t, "")
	if err := applyMigrations(ctx, pool, pgx.ReadCommitted, "", "0036"); err != nil {
		t.Fatal(err)
	}
	recordMigrations(t, pool, "0036")
	h := migrated(t, pool)
	h.cfg = rbac.Config{
		Catalog: catalog, ContainerTypes: []string{"org", "workspace"},
		ValidateGrant: func(context.Context, rbac.DB, rbac.GrantInput) error { return nil },
	}
	at := dbNow(t, h)
	var calls atomic.Int64
	stop := make(chan struct{})
	ended := make(chan error, 2)
	for range 2 {
		go func() {
			for {
				select {
				case <-stop:
					ended <- nil
					return
				default:
				}
				if err := h.authz.AsOf(ctx, "t1", at, func(a *rbac.Authorizer) error {
					_, err := a.Denies(ctx, "t1", []rbac.Scope{cluster.Scope()})
					return err
				}); err != nil {
					ended <- err
					return
				}
				calls.Add(1)
			}
		}()
	}
	for calls.Load() < 4 {
		select {
		case err := <-ended:
			t.Fatalf("AsOf before the migration: %v", err)
		case <-ctx.Done():
			t.Fatal("AsOf never read before the migration")
		case <-time.After(time.Millisecond):
		}
	}
	migrating := rbac.Migrate(ctx, pool)
	close(stop)
	for range 2 {
		if err := <-ended; err != nil {
			t.Errorf("AsOf as 0036 was applied: %v", err)
		}
	}
	if migrating != nil {
		t.Fatal(migrating)
	}
	if v := migratedTo(t, pool); v != latestMigration(t) {
		t.Fatalf("migrated to %d, not %d", v, latestMigration(t))
	}
	for _, p := range overloaded(t, h, nullArrows) {
		if _, err := p.pool.Exec(ctx, `SELECT rbac_as_of_views()`); err != nil {
			t.Errorf("on search_path %s, rbac_as_of_views after migrating from 0035: %v", p.name, err)
		}
	}
}
