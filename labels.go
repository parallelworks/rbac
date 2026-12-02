package rbac

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// LabelRule is how the values a subject holds in a dimension satisfy a label's values in it.
type LabelRule int

const (
	// Ordered is satisfied by a value at least as high as the label's highest, in the order the
	// dimension declares, lowest first: a higher value includes every lower one.
	Ordered LabelRule = iota + 1
	// AllOf is satisfied by holding every value the label has.
	AllOf
	// AnyOf is satisfied by holding one of the values the label has, or by any holding where it
	// has none.
	AnyOf
)

// LabelDimension is a kind of label a host declares: its name, which is the type of the
// permissions that are its values, as `rel:gbr` is the value gbr of the dimension rel; how
// values satisfy a label's; and its values, lowest first for Ordered.
type LabelDimension struct {
	Name   string
	Rule   LabelRule
	Values []string
	// Exclusive values are held one at a time, as parties with a conflict of interest are: a
	// change that leaves an identity able to hold two is refused, as is a role giving two, and a
	// subject whose grants could give it two, under any condition, constraint or deny, holds none
	// (Authorizer.Conflicts). An Ordered dimension's higher values include the lower, so it isn't
	// exclusive.
	Exclusive bool
}

// Label is a resource's label, or a data point's: by dimension, its values. A dimension it has no
// values in asks nothing of a subject.
type Label map[string][]string

// asks reports whether the label has a value in any dimension.
func (l Label) asks() bool {
	for _, vs := range l {
		if len(vs) > 0 {
			return true
		}
	}
	return false
}

// labelRefusal is why a check refuses what a label asks for in dim, which names no value.
func labelRefusal(dim string) string {
	return "the resource's label asks for values in " + dim + " the subject doesn't hold"
}

// labelDimension is a dimension as checks read it: each value's rank, lowest 0.
type labelDimension struct {
	rule      LabelRule
	rank      map[string]int
	exclusive bool
}

// exclusiveValue reports whether v is one of the dimension's values, held one at a time.
func (ld labelDimension) exclusiveValue(v string) bool {
	_, ok := ld.rank[v]
	return ok && ld.exclusive
}

// declares reports whether the dimension declares every value of vs.
func (ld labelDimension) declares(vs []string) bool {
	return !slices.ContainsFunc(vs, func(v string) bool { _, ok := ld.rank[v]; return !ok })
}

// indexLabels checks the dimensions a host declares, and the catalog's roles that give their
// values, which a subject holds on the tenant alone.
func indexLabels(dims []LabelDimension, catalog []RoleDefinition) (map[string]labelDimension, error) {
	index := map[string]labelDimension{}
	for _, d := range dims {
		switch {
		case !validName(d.Name) || d.Name == TenantScope || d.Name == GroupScope:
			return nil, fmt.Errorf("rbac: label dimension %q is not a permission type", d.Name)
		case d.Rule < Ordered || d.Rule > AnyOf:
			return nil, fmt.Errorf("rbac: label dimension %q has no rule", d.Name)
		case len(d.Values) == 0:
			return nil, fmt.Errorf("rbac: label dimension %q has no values", d.Name)
		case d.Exclusive && d.Rule == Ordered:
			return nil, fmt.Errorf("rbac: label dimension %q is Ordered, so its values aren't exclusive", d.Name)
		}
		if _, dup := index[d.Name]; dup {
			return nil, fmt.Errorf("rbac: label dimension %q is declared twice", d.Name)
		}
		ld := labelDimension{rule: d.Rule, rank: map[string]int{}, exclusive: d.Exclusive}
		for i, v := range d.Values {
			p := Permission(d.Name + ":" + v)
			if !p.Valid() {
				return nil, fmt.Errorf("rbac: label dimension %q: value %q is not a permission's verb", d.Name, v)
			}
			// No deny takes a `:deny` permission, a `:grant` one is a power over grants, and
			// `:release` is the power to release data in the dimension.
			if p.managesAccess() || v == releaseVerb {
				return nil, fmt.Errorf("rbac: label dimension %q: value %q is a verb that changes access or releases data", d.Name, v)
			}
			if _, dup := ld.rank[v]; dup {
				return nil, fmt.Errorf("rbac: label dimension %q: value %q is declared twice", d.Name, v)
			}
			ld.rank[v] = i
		}
		index[d.Name] = ld
	}
	for _, r := range catalog {
		gives := false
		for _, p := range r.Permissions {
			t, v := p.parts()
			ld, ok := index[t]
			if !ok {
				continue
			}
			_, value := ld.rank[v]
			switch {
			case v == releaseVerb && !r.Privileged:
				// Held by the tenant's members, it would let anyone who joins the tenant release
				// data.
				return nil, fmt.Errorf("rbac: role %q gives %q, the power to release data, so it is Privileged", r.ID, p)
			case !value && v != releaseVerb:
				return nil, fmt.Errorf("rbac: role %q gives %q, which isn't a value label dimension %q declares", r.ID, p, t)
			}
			gives = true
		}
		if p, q, two := twoExclusive(index, r.Permissions); two {
			return nil, fmt.Errorf("rbac: role %q gives %q and %q, which are exclusive, so it would give neither", r.ID, p, q)
		}
		// A subject holds a value on the tenant: given on any other scope, it would read as held
		// nowhere, or be mistaken for a permission on that scope.
		if gives && !slices.Equal(r.ResourceTypes, []string{TenantScope}) {
			return nil, fmt.Errorf("rbac: role %q gives label values or a power to release, so it is for the tenant alone", r.ID)
		}
		for _, t := range r.ResourceTypes {
			if _, ok := index[t]; ok {
				return nil, fmt.Errorf("rbac: role %q is for %q, a label dimension, not a resource type", r.ID, t)
			}
		}
	}
	return index, nil
}

// checkLabel returns why a label names a dimension or a value the host doesn't declare, which a
// check refuses as invalid rather than read as asking nothing.
func (a *Authorizer) checkLabel(l Label) error {
	for _, dim := range slices.Sorted(maps.Keys(l)) {
		ld, ok := a.labels[dim]
		if !ok {
			return fmt.Errorf("%w: the label's dimension %q isn't one the host declares (Config.Labels)", ErrInvalid, dim)
		}
		for _, v := range l[dim] {
			if _, ok := ld.rank[v]; !ok {
				return fmt.Errorf("%w: the label's value %q isn't one dimension %q declares", ErrInvalid, v, dim)
			}
		}
	}
	return nil
}

// Holding is the label values a subject holds in a tenant, by dimension, and the dimensions it may
// release data in, which its Satisfies, MayWrite and MayRelease check labels against without
// reading the database: a feed checks each data point with it.
// It is what was held as it was read, in that request: a value also ends with no change to
// report, as a grant, a membership or a place in a group expires or a condition stops holding, so
// a feed reads it again as often as it may lag behind access ending, not only on changes.
type Holding struct {
	tenant   string
	dims     map[string]labelDimension
	values   map[string]map[string]bool
	releases map[string]bool
	// excluded are the exclusive dimensions it holds no value of, as its grants could give it two.
	excluded map[string]bool
}

// ReleasePermission is the permission, held on the tenant, to release data to a looser label in a
// dimension (Holding.MayRelease). No value is named release, and a role that gives it is
// Privileged.
func ReleasePermission(dimension string) Permission { return Permission(dimension + ":" + releaseVerb) }

const releaseVerb = "release"

// Tenant is the tenant whose values these are: check only its data points with the holding.
func (h Holding) Tenant() string { return h.tenant }

// Values lists the label values held, as permissions, sorted.
func (h Holding) Values() []Permission {
	var ps []Permission
	for dim, vs := range h.values {
		for v := range vs {
			ps = append(ps, Permission(dim+":"+v))
		}
	}
	slices.Sort(ps)
	return ps
}

// Satisfies reports whether the values held satisfy a label in every dimension it has values in.
// A dimension or a value the holding's Authorizer doesn't declare is never satisfied.
func (h Holding) Satisfies(l Label) bool {
	// Unsatisfied's order of name isn't needed for a yes or no, so no sort per data point.
	for dim, vs := range l {
		if !h.satisfies(dim, vs) {
			return false
		}
	}
	return true
}

// Unsatisfied returns the first dimension, in order of name, whose values in a label the holding
// doesn't satisfy, or "" where it satisfies them all.
func (h Holding) Unsatisfied(l Label) string {
	for _, dim := range slices.Sorted(maps.Keys(l)) {
		if !h.satisfies(dim, l[dim]) {
			return dim
		}
	}
	return ""
}

// clearsAll reports whether the holding satisfies every label of declared values: it holds each
// value of every dimension, of an Ordered one the highest.
func (h Holding) clearsAll() bool {
	for dim, ld := range h.dims {
		for v := range ld.rank {
			if !h.satisfies(dim, []string{v}) {
				return false
			}
		}
	}
	return true
}

func (h Holding) satisfies(dim string, want []string) bool {
	ld, ok := h.dims[dim]
	if !ok {
		return false
	}
	// As Filter keeps no row whose label holds one, whatever else it holds.
	if !ld.declares(want) {
		return false
	}
	if len(want) == 0 {
		return true
	}
	held := h.values[dim]
	switch ld.rule {
	case Ordered:
		top := -1
		for v := range held {
			top = max(top, ld.rank[v])
		}
		return !slices.ContainsFunc(want, func(v string) bool { return ld.rank[v] > top })
	case AllOf:
		return !slices.ContainsFunc(want, func(v string) bool { return !held[v] })
	case AnyOf:
		return slices.ContainsFunc(want, func(v string) bool { return held[v] })
	}
	return false
}

// excludes reports whether p is a value of an exclusive dimension the holding holds none of, as
// its grants could give it two, so a check or a search of p refuses it.
func (h Holding) excludes(p Permission) bool {
	t, v := p.parts()
	return h.excluded[t] && h.dims[t].exclusiveValue(v)
}

// changed is a copy of the holding with ps held too, or with held false, without them.
func (h Holding) changed(ps map[Permission]bool, held bool) Holding {
	c := Holding{tenant: h.tenant, dims: h.dims, values: map[string]map[string]bool{}, releases: map[string]bool{}, excluded: h.excluded}
	maps.Copy(c.releases, h.releases)
	for dim, vs := range h.values {
		c.values[dim] = maps.Clone(vs)
	}
	for p := range ps {
		dim, v := p.parts()
		switch {
		case v == releaseVerb:
			c.releases[dim] = held
		case c.excluded[dim]:
		case !held:
			delete(c.values[dim], v)
		case c.values[dim] == nil:
			c.values[dim] = map[string]bool{v: true}
		default:
			c.values[dim][v] = true
		}
	}
	return c
}

// add makes the holding hold what o holds too, o decided by the same read, of other values.
func (h Holding) add(o Holding) {
	for dim, vs := range o.values {
		if h.values[dim] == nil {
			h.values[dim] = map[string]bool{}
		}
		maps.Copy(h.values[dim], vs)
	}
	maps.Copy(h.releases, o.releases)
}

// Holding returns the label values s holds in a tenant: those its grants give it on the tenant,
// decided as Permissions decides them, with ctx's request for their conditions, on the tenant
// without attributes or a label (decidedOn).
func (a *Authorizer) Holding(ctx context.Context, tenant string, s Subject) (_ Holding, err error) {
	defer conflicting(&err)
	a = a.still()
	if !validID(tenant) {
		return Holding{}, fmt.Errorf("%w: no tenant", ErrInvalid)
	}
	if err := a.subject(s); err != nil {
		return Holding{}, err
	}
	h, _, err := a.holding(ctx, tenant, s)
	return h, err
}

// holding is Holding, and the values a condition decided, a grant's or a deny's, or a constraint
// asked without the request's attributes, which a read without the request, as Holders, can't
// settle.
func (a *Authorizer) holding(ctx context.Context, tenant string, s Subject) (Holding, map[Permission]bool, error) {
	return a.holdingOn(ctx, a.db, s, a.constrain(ctx, s, tenantResource(tenant)))
}

// holdingOf is holding decided by v, read with s's other grants, of which it walks only those
// giving values (labeling).
func (a *Authorizer) holdingOf(ctx context.Context, tenant string, s Subject, v *valuesRead) (Holding, map[Permission]bool, error) {
	return a.holdingFrom(ctx, a.db, s, a.constrain(ctx, s, tenantResource(tenant)), a.labeling(v), a.labelPermission, nil)
}

// holdingFor is holdingOf of only the values that decide whether s satisfies l (askedBy), for a
// decision about one resource, so the constraints and the conditions aren't asked about the rest.
func (a *Authorizer) holdingFor(ctx context.Context, tenant string, s Subject, v *valuesRead, l Label) (Holding, map[Permission]bool, error) {
	asked := a.askedBy(l)
	return a.holdingFrom(ctx, a.db, s, a.constrain(ctx, s, tenantResource(tenant)), a.labeling(v), func(p Permission) bool { return asked[p] }, nil)
}

// askedBy is the label values whose holding decides whether a holding satisfies l: in each
// dimension it has values in, for an Ordered one those as high as its highest, and otherwise its
// own. One that names a dimension or a value not declared asks none there, as no holding satisfies
// it; nor is any needed to exclude a value, as excludedBy decides that from the grants alone.
func (a *Authorizer) askedBy(l Label) map[Permission]bool {
	asked := map[Permission]bool{}
	for dim, want := range l {
		ld, ok := a.labels[dim]
		if !ok || len(want) == 0 || !ld.declares(want) {
			continue
		}
		if ld.rule != Ordered {
			for _, v := range want {
				asked[Permission(dim+":"+v)] = true
			}
			continue
		}
		top := 0
		for _, v := range want {
			top = max(top, ld.rank[v])
		}
		for v, rank := range ld.rank {
			if rank >= top {
				asked[Permission(dim+":"+v)] = true
			}
		}
	}
	return asked
}

// tenantResource is the tenant as a resource with no attributes, ancestors or label.
func tenantResource(tenant string) Resource {
	return Resource{Tenant: tenant, Type: TenantScope, ID: tenant}
}

// labelPermission reports whether p is a label value or a power to release.
func (a *Authorizer) labelPermission(p Permission) bool {
	t, _ := p.parts()
	_, ok := a.labels[t]
	return ok
}

// decidedOn is the resource a check of p on r decides it on: r, but for a label value or a power
// to release on the tenant, which is decided on the tenant without the attributes, ancestors or
// label passed, as Holding reads it for every labeled check, which can't know what tenant the host
// means. So a check of a value and a check of a label agree on whether the subject holds it.
func (a *Authorizer) decidedOn(p Permission, r Resource) Resource {
	if r.Type == TenantScope && a.labelPermission(p) {
		return tenantResource(r.Tenant)
	}
	return r
}

// holdingOn is holding read on q, asking the constraints through cs, which is on the tenant.
func (a *Authorizer) holdingOn(ctx context.Context, q DB, s Subject, cs *constrained) (Holding, map[Permission]bool, error) {
	h, byCondition, _, err := a.holdingRead(ctx, q, s, cs, alsoRead{})
	return h, byCondition, err
}

// holdingRead is holdingOn, and with labels declared, what with says of s's keys in the tenant, as
// keys and lapse, read in the statement that reads what its values are decided by, so they are of
// one moment.
func (a *Authorizer) holdingRead(ctx context.Context, q DB, s Subject, cs *constrained, with alsoRead) (Holding, map[Permission]bool, grantsRead, error) {
	if len(a.labels) == 0 {
		h, byCondition, err := a.holdingFrom(ctx, q, s, cs, nil, a.labelPermission, nil)
		return h, byCondition, grantsRead{}, err
	}
	tenant := cs.on.Tenant
	// A grant read here that is gone by the time its condition is read has it all read again.
	type read struct {
		h           Holding
		byCondition map[Permission]bool
		got         grantsRead
	}
	r, err := reread(func() (read, error) {
		got, err := a.readHeld(ctx, q, tenant, s, all, []string{TenantRoot(tenant).Key()}, "", namedRoles, with)
		if err != nil {
			return read{}, err
		}
		readingRoles()
		h, byCondition, err := a.holdingFrom(ctx, q, s, cs, a.labeling(&valuesRead{held: got.held, ds: got.ds, roles: got.roles}), a.labelPermission, nil)
		return read{h, byCondition, got}, err
	})
	return r.h, r.byCondition, r.got, err
}

// valuesOn reads on q what s's label values in a tenant are decided by, narrowed to what gives
// values (labeling), and the conditions of its conditional grants too, so a read of one snapshot
// decides them as of it. It reads only those of the grants it keeps: read before narrowing, a
// subject whose group held a role giving no value on the tenant 10,000 times under a condition had
// Reachable look up every one of them, 30,000 pages, where a labeled check read 400.
func (a *Authorizer) valuesOn(ctx context.Context, q DB, tenant string, s Subject) (*valuesRead, error) {
	if len(a.labels) == 0 {
		return &valuesRead{roles: a.builtinBook()}, nil
	}
	held, ds, roles, err := a.heldOrDenied(ctx, q, tenant, s, all, []string{TenantRoot(tenant).Key()}, namedRoles)
	if err != nil {
		return nil, err
	}
	readingRoles()
	v := a.labeling(&valuesRead{held: held, ds: ds, roles: roles})
	if err := a.conditionsOf(ctx, q, tenant, v.held); err != nil {
		return nil, err
	}
	v.narrowed = true
	return v, nil
}

// labeling is v of what gives label values and powers to release alone: its grants of roles that
// give any, as labelRoles narrows them. A holding decides by nothing else, so it decides the same
// by either, and every holding is decided by it: a check walks only these, and a change deciding
// the values of many labels by one read only these for each, however many grants of other roles,
// or other permissions of theirs, its subject holds. A read narrowed so already is its own, as
// Holders narrows the read of every holder's values once for all of them (valuesOfAll).
func (a *Authorizer) labeling(v *valuesRead) *valuesRead {
	if v.narrowed {
		return v
	}
	roles := a.labelRoles(v.roles, v.held)
	return &valuesRead{held: grantsOf(roles, v.held), ds: v.ds, roles: roles}
}

// labelRoles is, of the roles held names as roles defines them, those giving label values or
// powers to release, each giving only those but privileged and public as it is whole, its
// permissions read once however many grants name it.
func (a *Authorizer) labelRoles(roles book, held []holding) book {
	l := book{builtin: map[Role]RoleDefinition{}, custom: map[Role]RoleDefinition{}}
	read := map[Role]bool{}
	for _, h := range held {
		if read[h.Role] {
			continue
		}
		read[h.Role] = true
		def, ok := roles.role(h.Role)
		if !ok {
			continue
		}
		readingEntries(len(def.Permissions))
		def.Permissions = slices.DeleteFunc(slices.Clone(def.Permissions), func(p Permission) bool { return !a.labelPermission(p) })
		switch _, builtin := roles.builtin[h.Role]; {
		case len(def.Permissions) == 0:
		case builtin:
			l.builtin[h.Role] = def
		default:
			l.custom[h.Role] = def
		}
	}
	return l
}

// grantsOf is, of held, in order, the grants of roles roles has.
func grantsOf(roles book, held []holding) []holding {
	var kept []holding
	for _, h := range held {
		if _, ok := roles.role(h.Role); ok {
			kept = append(kept, h)
		}
	}
	return kept
}

// holdingFrom is holdingOn deciding by v, read with s's other grants, reading on q the conditions
// not read with it, of the values and powers to release only keeps, which keeps no other
// permission, sharing shared, where not nil, with other decisions by v on the same request (runs).
func (a *Authorizer) holdingFrom(ctx context.Context, q DB, s Subject, cs *constrained, v *valuesRead, only func(Permission) bool, shared *runs,
) (Holding, map[Permission]bool, error) {
	if len(a.labels) == 0 {
		return a.holdingGiven(cs.on.Tenant, nil, map[string]bool{}), nil, nil
	}
	// Only those values and powers to release, so neither the constraints nor the conditions of
	// the tenant's other permissions are asked about. Each is decided apart, on a budget of its own,
	// so one is decided the same whichever others are.
	perms, byCondition, excluded, err := a.permissionsOf(ctx, q, s, cs.on, only, cs, v.held, v.ds, v.roles, shared)
	if err != nil {
		return Holding{}, nil, err
	}
	return a.holdingGiven(cs.on.Tenant, perms, excluded), byCondition, nil
}

// holdingGiven is the holding in a tenant of the label values and powers to release among perms,
// as permissionsOf lists them on the tenant, but the values of the exclusive dimensions in excluded.
func (a *Authorizer) holdingGiven(tenant string, perms []Permission, excluded map[string]bool) Holding {
	h := Holding{tenant: tenant, dims: a.labels, values: map[string]map[string]bool{}, releases: map[string]bool{}, excluded: excluded}
	for _, p := range perms {
		t, v := p.parts()
		switch {
		case !a.labelPermission(p):
		case v == releaseVerb:
			h.releases[t] = true
		case h.excluded[t]:
		case h.values[t] == nil:
			h.values[t] = map[string]bool{v: true}
		default:
			h.values[t][v] = true
		}
	}
	return h
}

// evaluations is how many times a read of a subject's label values may evaluate each of
// conditions, given the permissions of the grants or denies that carry each: one that reads the
// action once for each label value and power to release among them, as it decides each apart, and
// any other once. readsAction keeps, by expression, whether each reads the action: a change's
// buckets can hold the same conditions many times, and parsing them runs under its locks.
func (a *Authorizer) evaluations(carried map[string][]Permission, readsAction map[string]bool) map[string]int {
	n := map[string]int{}
	for expr, ps := range carried {
		if expr == "" {
			continue
		}
		n[expr] = 1
		if len(a.labels) == 0 {
			continue
		}
		reading, ok := readsAction[expr]
		if !ok {
			reading = reads(expr, "action")
			readsAction[expr] = reading
		}
		if reading {
			n[expr] = len(a.labelPermissions(ps))
		}
	}
	return n
}

// labelPermissions are the label values and powers to release among ps, for `dim:*` each of dim's.
func (a *Authorizer) labelPermissions(ps []Permission) map[Permission]bool {
	out := map[Permission]bool{}
	for _, p := range ps {
		t, verb := p.parts()
		ld, ok := a.labels[t]
		switch {
		case !ok:
		case verb == "*":
			for v := range ld.rank {
				out[Permission(t+":"+v)] = true
			}
			out[ReleasePermission(t)] = true
		default:
			out[p] = true
		}
	}
	return out
}

// labelColumn is SQL keeping the rows whose label column, col, of `dimension:value` values, the
// holding satisfies, with its arguments numbered from arg: every value one the holding allows
// alone, declared and, of an AllOf or Ordered dimension, satisfied, and of an AnyOf one, of a
// dimension it holds a value of; and in each AnyOf dimension it holds some values of but not all,
// none or one held. Each of a row's values is looked up in objects of those, built once for the
// statement (keyedWith), so a row costs a few comparisons for each of its values however many the
// dimensions declare, in any plan: an array's containment or overlap compares each with every
// value of the other, and `= ANY` hashes an array only where the plan holds it as a constant,
// which a generic one doesn't. The planner counts each lookup as keeping a third of the rows, so
// an AnyOf dimension held whole or not at all, whose values each say alone whether they satisfy
// it, has no test of its own: with one for each, a tenant declaring a dozen had a sorted page
// planned as keeping too few rows to read in order. Keys compare byte for byte, as Satisfies does,
// whatever col's collation: in one that isn't deterministic, its own could find a value equal to
// another that differs only in case or punctuation. No index on col serves it: a GIN index finds
// the rows whose values are all allowed only by reading every row, as nearly every one's are.
func (h Holding) labelColumn(col string, arg func(int) string, first int) (string, []any) {
	keys := func(i int) string { return "SELECT pg_catalog.unnest(" + arg(first+i) + "::text[])" }
	anyOf := func(i int) string { return keyedWith("pg_catalog.jsonb_exists_any", col, keys(i)) }
	// Empty, never nil, which pgx would send as NULL, and a lookup in NULL keeps no row.
	allowed := []string{}
	var clauses []string
	args := []any{nil}
	for _, dim := range slices.Sorted(maps.Keys(h.dims)) {
		ld := h.dims[dim]
		all, held := []string{}, []string{}
		top := -1
		for v := range h.values[dim] {
			top = max(top, ld.rank[v])
		}
		for v := range ld.rank {
			if ld.rule == AnyOf && h.values[dim][v] {
				held = append(held, dim+":"+v)
			}
		}
		for v, r := range ld.rank {
			key := dim + ":" + v
			all = append(all, key)
			if ld.rule == AnyOf && len(held) > 0 || ld.rule == Ordered && r <= top || ld.rule == AllOf && h.values[dim][v] {
				allowed = append(allowed, key)
			}
		}
		if ld.rule == AnyOf && len(held) > 0 && len(held) < len(all) {
			slices.Sort(all)
			slices.Sort(held)
			clauses = append(clauses, fmt.Sprintf("(NOT %s OR %s)", anyOf(len(args)), anyOf(len(args)+1)))
			args = append(args, all, held)
		}
	}
	slices.Sort(allowed)
	args[0] = allowed
	// A lookup passes over a NULL value, which no holding allows, so it is looked up as '', which
	// no dimension declares. Of a NULL column, it is NULL, as the column's test was.
	every := keyedWith("pg_catalog.jsonb_exists_all", "pg_catalog.array_replace("+col+", NULL, '')", keys(0))
	return "(" + strings.Join(append([]string{every}, clauses...), " AND ") + ")", args
}

// declares reports whether the holding's Authorizer declares every dimension and value a label
// has, as checkLabel checks.
func (h Holding) declares(l Label) bool {
	for dim, vs := range l {
		if ld, ok := h.dims[dim]; !ok || !ld.declares(vs) {
			return false
		}
	}
	return true
}

// dominates reports whether, in a dimension the holding's Authorizer declares, values to are at
// least as restrictive as from: in an Ordered dimension as high, in an AllOf one every value from
// has, and in an AnyOf one releasable to no one from isn't.
func (h Holding) dominates(dim string, to, from []string) bool {
	ld := h.dims[dim]
	switch ld.rule {
	case Ordered:
		top := func(vs []string) int {
			r := -1
			for _, v := range vs {
				r = max(r, ld.rank[v])
			}
			return r
		}
		return top(to) >= top(from)
	case AllOf:
		return subset(from, to)
	case AnyOf:
		return len(from) == 0 || len(to) > 0 && subset(to, from)
	}
	return false
}

// flows reports whether data read under from may be written under to, by a holding that
// satisfies from: to is a label the holding's Authorizer declares, and in every dimension it is at
// least as restrictive, or, with release, one the holding may release data in.
func (h Holding) flows(from, to Label, release bool) bool {
	if !h.Satisfies(from) || !h.declares(to) {
		return false
	}
	for dim := range h.dims {
		if !h.dominates(dim, to[dim], from[dim]) && (!release || !h.releases[dim]) {
			return false
		}
	}
	return true
}

// MayWrite reports whether data read under a label from may be written under to: the holding
// satisfies from, and to is at least as restrictive in every dimension, so data doesn't move to a
// looser label without a release (MayRelease). It may write under a label it doesn't satisfy.
// Data from several sources is written under a label MayWrite allows from each; where their
// AnyOf partners share none, no label is, as one with none is releasable to anyone, so only a
// release writes it.
func (h Holding) MayWrite(from, to Label) bool { return h.flows(from, to, false) }

// MayRelease reports whether data read under a label from may be released to a looser one, to:
// the holding satisfies from, and in every dimension to loosens, the holding has that dimension's
// power to release, `dimension:release` on the tenant. In an Ordered dimension it can release to
// any lower value, in an AllOf one drop any value, and in an AnyOf one release to any value, or to
// everyone with none.
func (h Holding) MayRelease(from, to Label) bool { return h.flows(from, to, true) }
