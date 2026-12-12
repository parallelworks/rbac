package rbac

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// Deny is a deny policy: on its scope and everything under it, it removes permissions from
// principals, whatever their grants give, as a guardrail above roles. A principal it names is
// an identity, a user or of a kind the host declares, a group, a tenant's members or the public
// (everyone, signed in or not); those Exempt names, identities or groups, keep their access. One
// of a kind the host doesn't declare, which no subject can be, is refused, as a grant to it is. A
// deny naming the public may exempt the tenant's members, to bind only those who aren't; the
// public itself is never exempt, as that would exempt everyone, nor is a principal it names.
// Permissions are `type:verb`, or `type:*` for every permission on a type. With a Condition it
// denies only where the expression holds, or can't be evaluated.
type Deny struct {
	// ID names it on its scope, in lowercase letters, digits, dots, hyphens and underscores.
	ID          string
	Scope       Scope
	Name        string
	Principals  []Principal
	Exempt      []Principal
	Permissions []Permission
	Condition   Condition
	// CreatedBy, CreatedAt, UpdatedBy and UpdatedAt are set on denies read back.
	CreatedBy Principal
	CreatedAt time.Time
	UpdatedBy Principal
	UpdatedAt time.Time
}

// DenyPermission is the permission to set and delete the deny policies on scopes of a type.
func DenyPermission(scopeType string) Permission { return Permission(scopeType + ":deny") }

var denyID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)

// undeniable reports whether no deny can remove p: the permission to set and delete denies,
// so a guard on a scope above can always lift one set below, however wide.
func undeniable(p Permission) bool {
	_, verb := p.parts()
	return verb == "deny"
}

// matchable is what deny queries match for p: p and the `type:*` that covers it; for a
// permission none can remove, ok is false, and nothing is read, so no row stored around the
// package can remove it either.
func matchable(p Permission) (perm, wildcard string, ok bool) {
	if undeniable(p) {
		return "", "", false
	}
	t, _ := p.parts()
	return string(p), t + ":*", true
}

// denies reports whether a permission a deny lists covers p.
func denies(listed []Permission, p Permission) bool {
	perm, wildcard, ok := matchable(p)
	return ok && lists(listed, perm, wildcard)
}

// lists reports whether listed holds perm or wildcard, as matchable gives them.
func lists(listed []Permission, perm, wildcard string) bool {
	readingDenies(len(listed))
	return slices.Contains(listed, Permission(perm)) || slices.Contains(listed, Permission(wildcard))
}

// readingDenies runs as a decision reads n entries of a deny's permissions, comparing them with a
// permission or indexing them (listDenies), as a test counts what deciding many permissions beside
// many denies reads.
var readingDenies = func(n int) {}

// listedDenies is the denies a decision of many permissions reads, indexed by the permissions it
// asks about: each is decided by the denies listing it or its wildcard alone, found by two lookups,
// and each deny's list is read once for them all, each entry looked up among those asked about.
// Compared with every deny's list for each permission instead, 300 permissions beside 400 denies of
// 256 entries took 300 ms. Looking an entry up costs what comparing it with about four permissions
// does, whatever the denies hold, so a decision of fewer compares them (listedFrom): indexed, one
// permission beside 100 such denies took a third of a millisecond, and compared, a tenth at most.
type listedDenies struct {
	ds []denial
	// listed is, for each permission asked about, the positions of the denies listing it, and wild,
	// for each of their types, of those listing its wildcard, each in the order of ds; or where whole,
	// for each the denies list (listOwn), so one not listed is listed by none.
	listed map[Permission][]int
	wild   map[string][]int
	whole  bool
}

// listedFrom is how many permissions a decision asks about from which it indexes the denies.
const listedFrom = 4

// listDenies is ds for a decision of the permissions asked.
func listDenies(ds []denial, asked map[Permission]bool) listedDenies {
	if len(asked) < listedFrom {
		return listedDenies{ds: ds}
	}
	l := listedDenies{ds: ds, listed: make(map[Permission][]int, len(asked)), wild: map[string][]int{}}
	for p := range asked {
		if !undeniable(p) {
			t, _ := p.parts()
			l.listed[p], l.wild[t] = nil, nil
		}
	}
	for i, d := range ds {
		readingDenies(len(d.permissions))
		for _, p := range d.permissions {
			if t, verb := p.parts(); verb == "*" {
				if at, ok := l.wild[t]; ok {
					l.wild[t] = addOnce(at, i)
				}
			} else if at, ok := l.listed[p]; ok {
				l.listed[p] = addOnce(at, i)
			}
		}
	}
	return l
}

// listOwn is ds indexed by every permission they list, for a decision whose permissions would take
// longer to find than the denies' lists to read (askingDenies).
func listOwn(ds []denial) listedDenies {
	l := listedDenies{ds: ds, listed: map[Permission][]int{}, wild: map[string][]int{}, whole: true}
	for i, d := range ds {
		readingDenies(len(d.permissions))
		for _, p := range d.permissions {
			if t, verb := p.parts(); verb == "*" {
				l.wild[t] = addOnce(l.wild[t], i)
			} else {
				l.listed[p] = addOnce(l.listed[p], i)
			}
		}
	}
	return l
}

// addOnce adds i to at, the positions of the denies listing something, unless it ends with it: a
// list written around the package can hold one twice.
func addOnce(at []int, i int) []int {
	if len(at) > 0 && at[len(at)-1] == i {
		return at
	}
	return append(at, i)
}

// listing is the positions in ds of the denies listing p or the wildcard covering it, in their
// order, a deny listing both once: none for a permission no deny removes. A permission not indexed
// is compared with each deny's list, so one the index wasn't built for is never listed by none.
func (l listedDenies) listing(p Permission) iter.Seq[int] {
	return func(yield func(int) bool) {
		if undeniable(p) {
			return
		}
		at, indexed := l.listed[p]
		if !indexed && !l.whole {
			perm, wildcard, _ := matchable(p)
			for i, d := range l.ds {
				if lists(d.permissions, perm, wildcard) && !yield(i) {
					return
				}
			}
			return
		}
		t, _ := p.parts()
		// Merged in the order of ds, a deny listing both once.
		for x, y := at, l.wild[t]; len(x) > 0 || len(y) > 0; {
			var i int
			switch {
			case len(y) == 0 || len(x) > 0 && x[0] < y[0]:
				i, x = x[0], x[1:]
			case len(x) == 0 || y[0] < x[0]:
				i, y = y[0], y[1:]
			default:
				i, x, y = x[0], x[1:], y[1:]
			}
			if !yield(i) {
				return
			}
		}
	}
}

// of is whether a deny without a condition lists p or the wildcard covering it, and, before the first
// that does, or where none does, those with one that do, in their order, as deniedBy reads them.
func (l listedDenies) of(p Permission) (unconditional bool, conditional []denial) {
	for i := range l.listing(p) {
		if l.ds[i].condition == "" {
			return true, conditional
		}
		conditional = append(conditional, l.ds[i])
	}
	return false, conditional
}

// askingDenies is ds for a decision asking about permissions one at a time, not knowing which it
// will, as a change's read of its actor's authority does: the first few it asks about are each
// compared with every deny's list, and from listedFrom on, the denies are indexed once by the
// permissions asked gives (listDenies), what the actor's grants give, so each of those is decided by
// the denies listing it alone, and one of any other, which the actor can't hand on, is compared
// with each. Compared with every deny's list for each, granting a role of 300 permissions beside
// 368 denies of 256 entries binding the actor took 350 ms, and takes 36. Where finding what its
// grants give reads more entries than the denies list (reads), they are indexed by their own lists
// instead (listOwn): by a manager holding 100 roles of 1,000 permissions, one deny binding it, of a
// permission none gave, had adding a member to a group granted a role on 200 clusters read every
// one of them for each, twice, 15.3 s, where one without the deny took 0.2 s.
type askingDenies struct {
	ds    []denial
	asked func() map[Permission]bool
	// reads reports whether finding asked reads n entries or more.
	reads  func(n int) bool
	n      int
	listed *listedDenies
}

// next is the denies as a decision of one more permission reads them.
func (a *askingDenies) next() listedDenies {
	if a.listed == nil {
		if a.n++; a.n < listedFrom || len(a.ds) == 0 {
			return listedDenies{ds: a.ds}
		}
		entries := 0
		for _, d := range a.ds {
			entries += len(d.permissions)
		}
		var l listedDenies
		if a.reads == nil || a.reads(entries) {
			l = listOwn(a.ds)
		} else {
			l = listDenies(a.ds, a.asked())
		}
		a.listed = &l
	}
	return *a.listed
}

// denial is a deny as a check reads it.
type denial struct {
	id, scope          string
	permissions        []Permission
	principals, exempt []string
	condition          string
	// unevaluated is set on a deny that removed a permission because its condition couldn't be
	// evaluated, failing closed, and spent where that was because the check's budget ran out.
	unevaluated, spent bool
}

// exemption is a deny that binds a subject but exempts it only until a time, through places in
// groups or a membership of the tenant that end then, while it binds the subject past then: what it
// removes, the subject holds only until its exemption ends, as a change reads it.
type exemption struct {
	denial
	until time.Time
}

// lastingSQL is SQL defining, in a WITH RECURSIVE after keysSQL and endsSQL, lasting(k, e, exempts):
// each key a deny binds the identity by (bound), SQL for its key, in the tenant, SQL for its text,
// with when the identity's path to it ends, null for never, and whether a deny exempts it by it
// (exempted). A group's path ends as ends has it, and the tenant's members' as the membership does;
// its identity's and the public's never do, as exempted holds the identity whatever its membership.
// Both are joined by key, each holding a key once: looked up for each key, they would be read
// whole for each of an identity's thousand groups. It defines lasts(at, exempting, ends) too, read
// once for a statement: the ends, with never as infinity, and objects of the keys, and of those
// exempting it, each giving its end's subscript, so a deny's keys are looked up in them, a few
// comparisons each, rather than compared with every key the identity is in.
func lastingSQL(tenant, identity string) string {
	return fmt.Sprintf(`lasting(k, e, exempts) AS (
	  SELECT b.k, CASE WHEN b.k LIKE 'group:%%' THEN g.e
	    WHEN b.k = 'members:' || %[1]s THEN (SELECT e FROM ends WHERE ends.k = %[2]s) END,
	    x.k IS NOT NULL
	  FROM bound b LEFT JOIN ends g ON g.k = b.k LEFT JOIN exempted x ON x.k = b.k
	), lasts(at, exempting, ends) AS (
	  SELECT coalesce(pg_catalog.jsonb_object_agg(k, n), '{}'), coalesce(pg_catalog.jsonb_object_agg(k, n) FILTER (WHERE exempts), '{}'),
	    pg_catalog.array_agg(coalesce(e, 'infinity') ORDER BY n)
	  FROM (SELECT k, e, exempts, pg_catalog.row_number() OVER () AS n FROM lasting) l
	)`, tenant, identity)
}

// exemptForGoodSQL is SQL for whether the array of keys exempt holds one lastingSQL reads that
// exempts the identity for good, as its own does: looked up in one object of them, built once for a
// statement (keyed), so a deny exempting it by one is told by its keys alone.
func exemptForGoodSQL(exempt string) string {
	return keyed(exempt, "SELECT k FROM lasting WHERE exempts AND e IS NULL")
}

// exemptUntilSQL is SQL for when the identity's exemption from a deny, SQL for whose principals and
// exemptions lastingSQL reads, ends where the deny binds it past then: the latest end of its paths to
// the keys exempting it, where each ends, before the latest of those to the keys it binds it by.
// Null where it isn't exempt, is exempt for good (exemptForGoodSQL), or is bound no longer than it is
// exempt. Each of the deny's keys is looked up in lasts.
func exemptUntilSQL(principals, exempt string) string {
	return fmt.Sprintf(`CASE WHEN NOT %[3]s THEN (
	  SELECT pg_catalog.max(l.ends[(l.exempting ->> x)::int]) FROM lasts l, pg_catalog.unnest(%[2]s) AS x
	  HAVING pg_catalog.max(l.ends[(l.exempting ->> x)::int]) < (SELECT pg_catalog.max(l.ends[(l.at ->> y)::int]) FROM lasts l, pg_catalog.unnest(%[1]s) AS y)) END`,
		principals, exempt, exemptForGoodSQL(exempt))
}

// deniesOn reads the denies on scopes that name one of binding and exempt none of exempt, the
// keys keysOf and exempting give, or name anyone when binding is nil, listing p.
func (a *Authorizer) deniesOn(ctx context.Context, q DB, tenant string, binding, exempt, scopes []string, p Permission) ([]denial, error) {
	perm, wildcard, ok := matchable(p)
	if binding != nil && len(binding) == 0 || !ok {
		return nil, nil
	}
	binds := `($3::text[] IS NULL OR ` + keyed("principals", "SELECT pg_catalog.unnest($3::text[])") + ` AND NOT ` + keyed("exempt", "SELECT pg_catalog.unnest($6::text[])") + `)`
	// In the order a check reads them, so Explain names the deny Authorize does.
	rows, err := a.queryIndexed(ctx, q, byKey("$2", "rbac_denies", "scope", "id, scope, permissions, principals, exempt, condition",
		`tenant = $1 AND `+bindsIfRead("$4 = ANY(permissions) OR $5 = ANY(permissions)", binds))+`
		ORDER BY id, scope`,
		tenant, scopes, binding, perm, wildcard, exempt)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (denial, error) {
		var d denial
		var perms []string
		err := row.Scan(&d.id, &d.scope, &perms, &d.principals, &d.exempt, &d.condition)
		for _, x := range perms {
			d.permissions = append(d.permissions, Permission(x))
		}
		return d, err
	})
}

// deniedBy returns the first deny that removes p for this request: an unconditional one, or one
// whose condition holds or can't be evaluated, failing closed, the cheapest first.
func (a *Authorizer) deniedBy(ds []denial, p Permission, spend *budget, vars map[string]any) (denial, bool) {
	perm, wildcard, ok := matchable(p)
	if !ok {
		return denial{}, false
	}
	var conditional []denial
	for _, d := range ds {
		switch {
		case !lists(d.permissions, perm, wildcard):
		case d.condition == "":
			return d, true
		default:
			conditional = append(conditional, d)
		}
	}
	return a.conditionallyDeniedBy(conditional, spend, vars)
}

// conditionallyDeniedBy is deniedBy of conditional, the denies with a condition that list the
// permission, in their order.
func (a *Authorizer) conditionallyDeniedBy(conditional []denial, spend *budget, vars map[string]any) (denial, bool) {
	cheapestFirst(conditional, denial.expression)
	for _, d := range conditional {
		held, evaluated := a.conds.decide(spend, d.condition, vars)
		if held || !evaluated {
			d.unevaluated, d.spent = !evaluated, !evaluated && spend.exhausted
			return d, true
		}
	}
	return denial{}, false
}

// conditionallyDenied reports whether a deny among ds whose condition decides may remove p, so a
// decision of p reads what conditions read, which none needs where none does.
func conditionallyDenied(ds []denial, p Permission) bool {
	perm, wildcard, ok := matchable(p)
	return ok && slices.ContainsFunc(ds, func(d denial) bool { return d.condition != "" && lists(d.permissions, perm, wildcard) })
}

func (d denial) expression() string { return d.condition }

func (d denial) String() string { return "deny " + d.id + " on " + d.scope }

// removal is why d removed a permission, for Decision.Reason.
func (d denial) removal() string {
	switch {
	case d.spent:
		return "removed by " + d.String() + ", whose condition couldn't be evaluated within the check's budget"
	case d.unevaluated:
		return "removed by " + d.String() + ", whose condition couldn't be evaluated"
	}
	return "removed by " + d.String()
}

// checkDeny returns why a deny is malformed.
func (a *Authorizer) checkDeny(tenant string, d Deny) error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if !denyID.MatchString(d.ID) {
		bad("id %q is lowercase letters, digits, dots, hyphens and underscores", d.ID)
	}
	if utf8.RuneCountInString(d.Name) > MaxName || !validText(d.Name) {
		bad("a name is valid text of at most %d characters", MaxName)
	}
	if len(d.Principals) == 0 || len(d.Principals) > MaxDenyEntries || len(d.Exempt) > MaxDenyEntries {
		bad("it names 1 to %d principals and exempts at most %d", MaxDenyEntries, MaxDenyEntries)
	}
	// Of a kind the host declares, as a grant's principal is: one of another, such as a misspelled
	// kind, no subject can be, so a deny naming it would bind no one, and one exempting it would
	// leave bound whom it meant to exempt.
	for _, p := range slices.Concat(d.Principals, d.Exempt) {
		if !a.known(tenant, p) {
			bad("principal %q is not valid", p.key())
		}
	}
	// A set, so lists past the limit cost no more than one pass each.
	named := make(map[Principal]bool, len(d.Principals))
	for _, p := range d.Principals {
		named[p] = true
	}
	// Every subject is the public, and every member a tenant's members, so exempting either where
	// it doesn't narrow the deny would exempt everyone it names, and it would bind no one.
	for _, p := range d.Exempt {
		switch {
		case p.Kind == Public:
			bad("exempting the public exempts everyone")
		case p.Kind == Members && !named[Principal{Kind: Public}]:
			bad("only a deny naming the public may exempt the tenant's members")
		case named[p]:
			bad("principal %q is both named and exempt", p.key())
		}
	}
	if len(d.Permissions) == 0 || len(d.Permissions) > MaxDenyEntries {
		bad("it denies 1 to %d permissions", MaxDenyEntries)
	}
	for _, p := range d.Permissions {
		t, verb := p.parts()
		switch {
		case !p.Valid() && (verb != "*" || !validName(t)):
			bad("permission %q is not `type:verb` or `type:*`", p)
		case undeniable(p):
			bad("permission %q sets denies, which no deny removes, so a guard above can always lift one", p)
		case verb == "*" && !a.permissionTypes[t]:
			bad("permission %q is for a type no built-in role's permissions are", p)
		case verb != "*" && !a.permissions[p]:
			bad("permission %q is not one any built-in role gives", p)
		}
		// Checks read a subject's label values on the tenant, so a deny of one on a scope under it
		// would be stored and bind no one.
		if _, value := a.labels[t]; value && d.Scope.Type != TenantScope {
			bad("permission %q is a label value or a power to release, which is held on the tenant, so it is denied there alone", p)
		}
	}
	for _, fault := range a.conditionFaults(nil, d.Condition) {
		bad("%s", fault)
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: deny %q: %w", ErrInvalid, d.ID, errors.Join(errs...))
	}
	return nil
}

// SetDeny creates or replaces a deny policy on a scope, on, as actor, who needs
// DenyPermission(on's type) there (through on, an ancestor or the tenant), not removed by a
// constraint. A deny only takes access away, so setting one needs no more than that; one can
// deny its setter too. A scope's conditional denies are bounded together by what a check may spend
// on conditions, so that one always evaluates them: hundreds of distinct comparisons with
// literals, or three of the longest that read a list or loop, however many denies share them
// (Condition). Whoever holds that permission on the scope, those the deny names included, can
// replace or delete it, so to bind one who holds it there, set the deny on a scope above where it
// doesn't. The groups it names or exempts, and a group it is on, are the tenant's.
func (a *Authorizer) SetDeny(ctx context.Context, actor Subject, on Resource, d Deny) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, on.Tenant, actor.Principal, "SetDeny")
	defer conflicting(&err)
	if err := a.check(on); err != nil {
		return err
	}
	if err := a.subject(actor); err != nil {
		return err
	}
	d.Scope = on.Scope()
	cs, err := a.mayDeny(ctx, actor, on)
	if err != nil {
		return err
	}
	if err := a.checkDeny(on.Tenant, d); err != nil {
		return err
	}
	d = canonicalDeny(d)
	groups := groupKeys(slices.Concat(d.Principals, d.Exempt))
	return a.inTx(ctx, on.Tenant, actor.Principal, "SetDeny", func(tx pgx.Tx) (ChangeEvent, error) {
		if err := lockAll(ctx, tx, on.Tenant, []string{d.Scope.Key()}, groups); err != nil {
			return ChangeEvent{}, err
		}
		if err := holdDeny(ctx, tx, on.Tenant, d.Scope, d.ID); err != nil {
			return ChangeEvent{}, err
		}
		if err := groupsExist(ctx, tx, on.Tenant, slices.Concat(groups, groupScopes([]Scope{d.Scope}))); err != nil {
			return ChangeEvent{}, err
		}
		cs.seal()
		if err := a.denyAllowed(ctx, tx, actor, on, cs, nil, nil); err != nil {
			return ChangeEvent{}, err
		}
		// By its type and id too, so every index leading to the tenant seeks the scope (holdDeny).
		rows, err := a.queryIndexed(ctx, tx, `SELECT id, condition, permissions FROM rbac_denies
			WHERE tenant = $1 AND scope = $2 AND scope_type = $3 AND scope_id = $4`, on.Tenant, d.Scope.Key(), d.Scope.Type, d.Scope.ID)
		if err != nil {
			return ChangeEvent{}, err
		}
		// The permissions each condition is carried with, as a read of label values evaluates one that
		// reads the action for each it denies, before the deny is set and after.
		before, after := map[string][]Permission{}, map[string][]Permission{d.Condition.Expression: d.Permissions}
		others := 0
		var id, condition string
		var perms []string
		if _, err := pgx.ForEachRow(rows, []any{&id, &condition, &perms}, func() error {
			for _, p := range perms {
				before[condition] = append(before[condition], Permission(p))
				if id != d.ID {
					after[condition] = append(after[condition], Permission(p))
				}
			}
			if id != d.ID {
				others++
			}
			return nil
		}); err != nil {
			return ChangeEvent{}, err
		}
		if others >= MaxDenies {
			return ChangeEvent{}, fmt.Errorf("%w: a scope has at most %d denies", ErrInvalid, MaxDenies)
		}
		// Past this, a check's budget could run out before it evaluated them, and the rest would
		// deny everyone they name, whatever their conditions say.
		readsAction := map[string]bool{}
		if d.Condition.Expression != "" && !a.conds.within(a.evaluations(before, readsAction), a.evaluations(after, readsAction)) {
			return ChangeEvent{}, fmt.Errorf("%w: a scope's conditional denies cost more together than a check may spend evaluating them", ErrInvalid)
		}
		rows, err = a.queryIndexed(ctx, tx, `
			INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, name, principals, exempt, permissions,
			  condition_title, condition_description, condition, created_by, updated_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)
			ON CONFLICT (tenant, scope_type, scope_id, id) DO UPDATE SET name = EXCLUDED.name,
			  principals = EXCLUDED.principals, exempt = EXCLUDED.exempt, permissions = EXCLUDED.permissions,
			  condition_title = EXCLUDED.condition_title, condition_description = EXCLUDED.condition_description,
			  condition = EXCLUDED.condition, updated_by = EXCLUDED.updated_by, updated_at = pg_catalog.now()
			WHERE (rbac_denies.name, rbac_denies.condition_title, rbac_denies.condition_description, rbac_denies.condition)
			  IS DISTINCT FROM (EXCLUDED.name, EXCLUDED.condition_title, EXCLUDED.condition_description, EXCLUDED.condition)
			  OR `+canonicalSQL("rbac_denies.principals")+` OPERATOR(pg_catalog.<>) EXCLUDED.principals
			  OR `+canonicalSQL("rbac_denies.exempt")+` OPERATOR(pg_catalog.<>) EXCLUDED.exempt
			  OR `+canonicalSQL("rbac_denies.permissions")+` OPERATOR(pg_catalog.<>) EXCLUDED.permissions
			RETURNING `+denyColumns,
			on.Tenant, d.Scope.Type, d.Scope.ID, d.ID, d.Name, keysOf(d.Principals), keysOf(d.Exempt), permissionStrings(d.Permissions),
			d.Condition.Title, d.Condition.Description, d.Condition.Expression, actorKey(actor.Principal))
		if err != nil {
			return ChangeEvent{}, err
		}
		set, err := collectDenies(rows)
		return ChangeEvent{Denies: set}, err
	})
}

// DeleteDeny deletes a deny policy from a scope, as actor, who needs DenyPermission(on's type)
// there. Deleting one that doesn't exist does nothing.
func (a *Authorizer) DeleteDeny(ctx context.Context, actor Subject, on Resource, id string) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, on.Tenant, actor.Principal, "DeleteDeny")
	defer conflicting(&err)
	if err := a.check(on); err != nil {
		return err
	}
	if !validText(id) {
		return fmt.Errorf("%w: deny %q is not text without NUL", ErrInvalid, id)
	}
	if err := a.subject(actor); err != nil {
		return err
	}
	cs, err := a.mayDeny(ctx, actor, on)
	if err != nil {
		return err
	}
	return a.inTx(ctx, on.Tenant, actor.Principal, "DeleteDeny", func(tx pgx.Tx) (ChangeEvent, error) {
		if err := lock(ctx, tx, on.Tenant, []string{on.Scope().Key()}, nil); err != nil {
			return ChangeEvent{}, err
		}
		if err := holdDeny(ctx, tx, on.Tenant, on.Scope(), id); err != nil {
			return ChangeEvent{}, err
		}
		cs.seal()
		if err := a.denyAllowed(ctx, tx, actor, on, cs, nil, nil); err != nil {
			return ChangeEvent{}, err
		}
		rows, err := a.queryIndexed(ctx, tx, `DELETE FROM rbac_denies WHERE tenant = $1 AND scope = $2 AND scope_type = $3 AND scope_id = $4
			AND id = $5 RETURNING `+denyColumns, on.Tenant, on.Scope().Key(), on.Scope().Type, on.Scope().ID, id)
		if err != nil {
			return ChangeEvent{}, err
		}
		deleted, err := collectDenies(rows)
		return ChangeEvent{DeletedDenies: deleted}, err
	})
}

// mayDeny checks, before the transaction, that actor may set and delete the denies on a scope,
// one of a type the host has, as changing does for grants, and returns the constraints' answers,
// which the transaction reads back to check the actor's label values again under its locks. The
// constraints run here only, as in Apply: a hook that queries the pool while the transaction holds
// a connection can wait forever on a busy pool.
func (a *Authorizer) mayDeny(ctx context.Context, actor Subject, on Resource) (*constrained, error) {
	cs := a.constrain(ctx, actor, on)
	return cs, a.denyAllowed(ctx, a.db, actor, on, cs, nil, nil)
}

// denyAllowed is what setting or deleting a deny on on checks, and a change to members lifting one
// there: before the change's transaction, the constraints on it, asked through cs, then on's label
// and that the actor holds DenyPermission(on's type) there; and once cs is sealed, under its locks,
// what it holds and the label again. What it holds is read on q, or is au, where read already, and
// its label values are decided by that read, asking the constraints through labels, or where nil, cs
// on the tenant.
func (a *Authorizer) denyAllowed(ctx context.Context, q DB, actor Subject, on Resource, cs, labels *constrained, au *authority) error {
	if !cs.sealed {
		if err := a.denying(actor, on, cs); err != nil {
			return err
		}
	}
	held, err := a.authorityOr(ctx, q, actor, on, nil, au)
	if err != nil {
		return err
	}
	checkLabel := func() error { return a.labelAllows(ctx, q, on, cs, labels, DenyPermission(on.Type), held.values) }
	// Who can't see a labeled scope sets no deny on it, nor lifts one, which would widen access.
	if !cs.sealed {
		if err := checkLabel(); err != nil {
			return err
		}
	}
	if err := held.setsDenies(on); err != nil {
		return err
	}
	if cs.sealed {
		return checkLabel()
	}
	return nil
}

// denying refuses setting or deleting the denies on a scope of a type the host doesn't have, by an
// anonymous actor, or one a constraint on DenyPermission(on's type) stops, asked through cs.
func (a *Authorizer) denying(actor Subject, on Resource, cs *constrained) error {
	if err := a.scopeOf(on); err != nil {
		return err
	}
	perm := DenyPermission(on.Type)
	if actor.Principal == (Principal{}) {
		return &DeniedError{Permission: perm, Scope: on.Scope(), Reason: "an anonymous subject changes nothing"}
	}
	if cs.removes(perm, on.Type) {
		return cmp.Or(cs.failed(), error(&DeniedError{Permission: perm, Scope: on.Scope(), Reason: "removed by " + cs.removedBy(perm, on.Type)}))
	}
	return nil
}

// setsDenies refuses an actor whose authority on on, au, doesn't give DenyPermission(on's type).
func (au authority) setsDenies(on Resource) error {
	perm := DenyPermission(on.Type)
	if !au.may(perm, on.Type) {
		return cmp.Or(au.reads.failed(), error(&DeniedError{Permission: perm, Scope: on.Scope(), Reason: "the actor may not set denies here"}))
	}
	return nil
}

// Denies lists the deny policies on scopes in a tenant, as stored.
func (a *Authorizer) Denies(ctx context.Context, tenant string, scopes []Scope) (_ []Deny, err error) {
	defer conflicting(&err)
	if !validID(tenant) || len(scopes) == 0 || slices.ContainsFunc(scopes, func(s Scope) bool { return !s.valid() }) {
		return nil, fmt.Errorf("%w: Denies needs a tenant and valid scopes", ErrInvalid)
	}
	keys := make([]string, len(scopes))
	for i, s := range scopes {
		keys[i] = s.Key()
	}
	slices.Sort(keys)
	rows, err := a.queryIndexed(ctx, a.db, `SELECT `+denyColumns+` FROM (`+byKey("$2", "rbac_denies", "scope", denyColumns+", scope", "tenant = $1")+`) d
		ORDER BY scope, id`, tenant, slices.Compact(keys))
	if err != nil {
		return nil, err
	}
	return collectDenies(rows)
}

const denyColumns = `scope_type, scope_id, id, name, principals, exempt, permissions,
	condition_title, condition_description, condition, created_by, created_at, updated_by, updated_at`

func collectDenies(rows pgx.Rows) ([]Deny, error) {
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Deny, error) {
		var d Deny
		var principals, exempt, perms []string
		var createdBy, updatedBy string
		err := row.Scan(&d.Scope.Type, &d.Scope.ID, &d.ID, &d.Name, &principals, &exempt, &perms,
			&d.Condition.Title, &d.Condition.Description, &d.Condition.Expression, &createdBy, &d.CreatedAt, &updatedBy, &d.UpdatedAt)
		for _, k := range principals {
			d.Principals = append(d.Principals, parsePrincipal(k))
		}
		for _, k := range exempt {
			d.Exempt = append(d.Exempt, parsePrincipal(k))
		}
		for _, p := range perms {
			d.Permissions = append(d.Permissions, Permission(p))
		}
		d.CreatedBy, d.UpdatedBy = parsePrincipal(createdBy), parsePrincipal(updatedBy)
		return d, err
	})
}

// canonicalDeny is a copy of d with its lists sorted and without repeats, so a deny reordered is
// the same one.
func canonicalDeny(d Deny) Deny {
	d.Principals, d.Exempt = canonicalPrincipals(d.Principals), canonicalPrincipals(d.Exempt)
	d.Permissions = slices.Compact(slices.Sorted(slices.Values(d.Permissions)))
	return d
}

// canonicalPrincipals is a copy of ps sorted by key and without repeats.
func canonicalPrincipals(ps []Principal) []Principal {
	byKey := func(x, y Principal) int { return strings.Compare(x.key(), y.key()) }
	return slices.CompactFunc(slices.SortedFunc(slices.Values(ps), byKey), func(x, y Principal) bool { return x == y })
}

func keysOf(ps []Principal) []string {
	keys := make([]string, len(ps))
	for i, p := range ps {
		keys[i] = p.key()
	}
	return keys
}

func permissionStrings(ps []Permission) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = string(p)
	}
	return out
}

// holdDeny holds, in tx, a deny a change writes, before the change reads the time it decides at: a
// group's or a principal's removal changes the denies naming or exempting it without their scope's
// lock, and a wait for one would leave that time behind.
func holdDeny(ctx context.Context, tx pgx.Tx, tenant string, scope Scope, id string) error {
	return byIndexes(ctx, tx, stmt(nil, `SELECT FROM rbac_denies WHERE tenant = $1 AND scope_type = $2 AND scope_id = $3 AND id = $4 FOR UPDATE`,
		tenant, scope.Type, scope.ID, id))
}
