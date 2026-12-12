package rbac

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// CustomPrefix starts every custom role's id, so none can be a built-in role's.
const CustomPrefix = "custom."

// DefineRoles is the permission to create, replace and delete a tenant's custom roles, held on
// the tenant.
const DefineRoles Permission = "tenant:define-roles"

// book resolves role ids: the built-in catalog, and the custom roles a call has read.
type book struct {
	builtin map[Role]RoleDefinition
	custom  map[Role]RoleDefinition
	// sets are the built-in roles' permissions and types as sets, and customSets the custom ones'
	// gives has read, each made the first time it does, where a decision keeps them: a role can
	// give a thousand permissions, and a change asks of each it decides for each of its types.
	sets, customSets map[Role]roleSet
	// givers are the roles giving each permission, of those readEnding has asked about, kept with
	// customSets, so every authority of a call shares them.
	givers *givers
}

func (b book) role(id Role) (RoleDefinition, bool) {
	if r, ok := b.builtin[id]; ok {
		return r, true
	}
	r, ok := b.custom[id]
	return r, ok
}

// roleSet is a role's permissions and types as sets.
type roleSet struct {
	permissions map[Permission]bool
	types       map[string]bool
}

func setOf(r RoleDefinition) roleSet {
	readingEntries(len(r.Permissions) + len(r.ResourceTypes))
	s := roleSet{permissions: make(map[Permission]bool, len(r.Permissions)), types: make(map[string]bool, len(r.ResourceTypes))}
	for _, p := range r.Permissions {
		s.permissions[p] = true
	}
	for _, t := range r.ResourceTypes {
		s.types[t] = true
	}
	return s
}

func setsOf(roles map[Role]RoleDefinition) map[Role]roleSet {
	sets := make(map[Role]roleSet, len(roles))
	for id, r := range roles {
		sets[id] = setOf(r)
	}
	return sets
}

// gives reports whether role id, defined as def, gives p on a resource type.
func (b book) gives(id Role, def RoleDefinition, p Permission, resourceType string) bool {
	s, ok := b.set(id, def)
	if !ok {
		readingEntries(len(def.Permissions) + len(def.ResourceTypes))
		return def.GrantableOn(resourceType) && def.Gives(p)
	}
	readingEntries(1)
	return s.types[resourceType] && s.permissions[p]
}

// givesAny reports whether role id, defined as def, gives p on any type.
func (b book) givesAny(id Role, def RoleDefinition, p Permission) bool {
	s, ok := b.set(id, def)
	if !ok {
		readingEntries(len(def.Permissions))
		return def.Gives(p)
	}
	readingEntries(1)
	return s.permissions[p]
}

// givesAnyOf reports whether role id, defined as def, gives any of asked on any type, looking up the
// fewer of its permissions and those asked among the others.
func (b book) givesAnyOf(id Role, def RoleDefinition, asked map[Permission]bool) bool {
	if len(def.Permissions) <= len(asked) {
		for i, p := range def.Permissions {
			if asked[p] {
				readingEntries(i + 1)
				return true
			}
		}
		readingEntries(len(def.Permissions))
		return false
	}
	for p := range asked {
		if b.givesAny(id, def, p) {
			return true
		}
	}
	return false
}

// set is the sets of role id, defined as def, where b has them or keeps them.
func (b book) set(id Role, def RoleDefinition) (roleSet, bool) {
	s, ok := b.sets[id]
	if _, builtin := b.builtin[id]; !builtin && b.customSets != nil {
		if s, ok = b.customSets[id]; !ok {
			s, ok = setOf(def), true
			b.customSets[id] = s
		}
	}
	return s, ok
}

// keepingSets is b keeping the custom roles' sets as gives makes them, and the roles giving each
// permission as readEnding finds them, for decisions that ask about them many times.
func (b book) keepingSets() book {
	if b.customSets == nil {
		b.customSets = map[Role]roleSet{}
		b.givers = newGivers()
	}
	return b
}

// readingEntries runs as a decision reads n entries: of a role's permissions and types, to make
// sets of them, which each later read takes one of, to look for one without them, or to compare two
// definitions, or one of what the constraints answered. A test counts the work deciding many roles
// takes.
var readingEntries = func(n int) {}

func isCustom(id Role) bool { return strings.HasPrefix(string(id), CustomPrefix) }

// book reads, on q, the definitions of the custom roles among ids in a tenant, each by its key,
// with sequential scans off (queryIndexed). Without one among them it reads nothing.
func (a *Authorizer) book(ctx context.Context, q DB, tenant string, ids []Role) (book, error) {
	b := a.builtinBook()
	var want []string
	for _, id := range ids {
		if isCustom(id) && !slices.Contains(want, string(id)) {
			want = append(want, string(id))
		}
	}
	if len(want) == 0 {
		return b, nil
	}
	rows, err := a.queryIndexed(ctx, q, byKey("$2", "rbac_roles", "id", roleColumns, "tenant = $1"), tenant, want)
	if err != nil {
		return book{}, err
	}
	roles, err := collectRoles(rows)
	if err != nil {
		return book{}, err
	}
	return a.bookOf(a.current(roles)), nil
}

// builtinBook resolves the built-in roles.
func (a *Authorizer) builtinBook() book { return book{builtin: a.roles, sets: a.roleSets} }

// bookOf resolves the built-in roles and the custom ones given.
func (a *Authorizer) bookOf(custom []RoleDefinition) book {
	b := a.builtinBook()
	b.custom = make(map[Role]RoleDefinition, len(custom))
	for _, r := range custom {
		b.custom[r.ID] = r
	}
	return b
}

func (b Binding) role() Role { return b.Role }

// roleIDs are the roles of bindings, grants or holdings.
func roleIDs[T interface{ role() Role }](bindings []T) []Role {
	ids := make([]Role, len(bindings))
	for i, b := range bindings {
		ids[i] = b.role()
	}
	return ids
}

const roleColumns = `id, name, description, permissions, resource_types, privileged, public, grantable_roles`

func collectRoles(rows pgx.Rows) ([]RoleDefinition, error) {
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (RoleDefinition, error) {
		var id, name, description string
		var perms, types, grantable []string
		var privileged, public bool
		err := row.Scan(&id, &name, &description, &perms, &types, &privileged, &public, &grantable)
		return roleFrom(id, name, description, perms, types, privileged, public, grantable), err
	})
}

// roleFrom is a custom role as its row holds it.
func roleFrom(id, name, description string, perms, types []string, privileged, public bool, grantable []string) RoleDefinition {
	r := RoleDefinition{ID: Role(id), Name: name, Description: description, ResourceTypes: types, Privileged: privileged, Public: public}
	for _, p := range perms {
		r.Permissions = append(r.Permissions, Permission(p))
	}
	for _, g := range grantable {
		r.GrantableRoles = append(r.GrantableRoles, Role(g))
	}
	return r
}

// givingSQL is SQL for the ids of the roles that give perm on a resource type in a tenant: the
// built-in ones in the array argument builtin, and with custom the custom ones among ids, SQL for an
// array, of them with public only those still marked Public, as a search's statement can run after
// its ids were read. The custom ones are read in the same statement, so a role redefined reaches
// searches as it reaches checks, and by key: a search's ids are those its grants name (namedCustom)
// or broadArgs read, and read by the tenant, every custom role of it was, as of a time every version.
// With alone, for a label value or a power to release, only those for the tenant alone, as current
// reads them.
func givingSQL(builtin, tenant, perm, resourceType string, custom bool, ids string, public, alone bool) string {
	// Without custom the subquery stays, constant false, so the statement's arguments are the
	// same and PostgreSQL plans it away.
	where := fmt.Sprintf(`%t AND cr.tenant = %s::text AND %s::text = ANY(cr.permissions) AND %s::text = ANY(cr.resource_types)`,
		custom, tenant, perm, resourceType)
	if public {
		where += " AND cr.public"
	}
	if alone {
		where += " AND " + tenantAloneSQL("cr.resource_types")
	}
	return fmt.Sprintf(`(%s::text[] OPERATOR(pg_catalog.||) ARRAY(%s))`, builtin, byKey(ids, "rbac_roles cr", "cr.id", "cr.id", where))
}

// givingCustomSQL is SQL for an array of the custom roles of a tenant giving perm on a resource type
// that the principal whose key is principal holds a grant of there, as givingSQL tests a custom role,
// of which it keeps those it is given: so a search reading grants a role at a time (heldByType,
// broadOn) reads every grant givingSQL can keep, in the same statement, which sees each role as it
// does. It finds the roles the principal holds by stepping from one to the next in
// rbac_grants_principal_role, a seek each, and looks each up by its key: read by the tenant, a plan
// made while the tables were small read every custom role of it, of which a tenant can hold
// MaxCustomRoles. It steps through scannedRoles of them at most, and is NULL for a principal holding
// more, whose grants a search reads by the scope: each step costs about what reading a few grants
// does, whatever the role gives or wherever it is granted, so beside the members' 100 grants of a
// custom viewer on clusters, their grants of 1,000 roles on another type cost a member's Reachable
// 8,200 pages where those of 100 cost 720. Empty without custom, for none.
func givingCustomSQL(custom bool, tenant, perm, resourceType, principal string) string {
	if !custom {
		return ""
	}
	// Each step is the next entry of rbac_grants_principal_role after the last, a row comparison in
	// its order, which only an index leading to the principal, the tenant and the role reads in order,
	// and ended past the principal's custom roles after it. Bounded by the principal, the tenant and
	// the role apart, as each a plan counts a key holding one row or so, a plan read and sorted every
	// grant of the principal by an index leading to the scope after them, its 10,000 of a built-in
	// role, or bounded by the prefix too, every grant of a custom role it held, by
	// rbac_grants_custom_principal, whose predicate that implies.
	next := func(after string) string {
		return fmt.Sprintf(`SELECT g.principal, g.tenant, g.role FROM rbac_grants g WHERE (g.principal, g.tenant, g.role) %s
			ORDER BY g.principal, g.tenant, g.role LIMIT 1`, after)
	}
	mine := fmt.Sprintf(`h.principal = %s AND h.tenant = %s::text AND h.role < 'custom/'`, principal, tenant)
	// One step past the last it keeps tells a principal holding more from one holding that many.
	return fmt.Sprintf(`(WITH RECURSIVE held(principal, tenant, role, n) AS ((SELECT f.*, 1 FROM (%[1]s) f)
		  UNION ALL SELECT x.*, h.n + 1 FROM held h CROSS JOIN LATERAL (%[2]s) x WHERE %[3]s AND h.n <= %[7]d)
		SELECT CASE WHEN pg_catalog.count(*) <= %[7]d THEN coalesce(pg_catalog.array_agg(cr.id) FILTER (WHERE cr.id IS NOT NULL), '{}') END
		FROM held h LEFT JOIN LATERAL (SELECT cr.id FROM rbac_roles cr WHERE cr.tenant = %[4]s::text AND cr.id = h.role
		  AND %[5]s::text = ANY(cr.permissions) AND %[6]s::text = ANY(cr.resource_types) OFFSET 0) cr ON true WHERE %[3]s)`,
		next(fmt.Sprintf(">= (%s, %s::text, 'custom.')", principal, tenant)), next("> (h.principal, h.tenant, h.role)"), mine, tenant, perm, resourceType,
		scannedRoles())
}

// scannedRoles is how many custom roles of a key givingCustomSQL steps through, and how many its
// first grants on a type may name for byScopeOrRole to step through them: as many as the grants
// heldByType reads by the scope before it seeks roles, heldPerRole for each, or, with heldPerRole 0,
// as a test sets it, every one a tenant can hold.
func scannedRoles() int {
	if heldPerRole == 0 {
		return MaxCustomRoles
	}
	return heldByScope / heldPerRole
}

// broadArgs are a search's arguments for the roles giving p on a resource type that give it
// through grants to the public and the tenant's members: the custom ones that are public, NULL
// where no grant to the public gives p, as Filter and Reachable then read none and Holders drops
// the public; of roles, the built-in ones that aren't privileged; and the custom ones that aren't.
// The custom ones are those giving p there that the grants on the scopes, or scopes of the types,
// on name of the broad principals in keys, those whose grants the search counts. Only for those
// grants does it matter, and either principal's can be on thousands of resources, though the
// anonymous and a guest count none of the members', and a search of a permission no public role
// gives none of the public's. With identity, the tenant's members in keys are read only while the
// subject of that key is one of them at now, as keysSQL counts them, for a search that reads its
// subject's keys in its own statement (Filter). grants is SQL selecting the roles of the grants in
// the tenant $1 to the principal whose key is the SQL it is given there, on is the array $4
// (Authorizer.broadOn, Authorizer.broadAt). They are decided as Authorizer.current reads them, as
// checks read them; pairing each one's permissions and types with the catalog's in SQL took a
// search seconds. Where few isn't nil, it reads first by few, SQL as grants up to a bound, and a
// NULL role for a principal holding more, and only then by grants (pastCapped), and more reports
// that one did, which the search's own read of its keys would find too.
func (a *Authorizer) broadArgs(ctx context.Context, q DB, tenant string, p Permission, resourceType string, roles []string, custom bool,
	grants, few func(principal string) string, on, keys []string, identity string, now time.Time,
) (_ []any, more bool, err error) {
	unprivileged := slices.DeleteFunc(slices.Clone(roles), func(id string) bool { return a.roles[Role(id)].Privileged })
	// A grant to either never gives a permission to change access, so no search counts one for it.
	if !custom || p.managesAccess() || len(keys) == 0 {
		return []any{nil, unprivileged, nil}, false, nil
	}
	in, args := "$5::text[]", []any{tenant, string(p), resourceType, on, keys}
	// The subject's membership is looked up by a key no plan sees, as groupExists looks a group up:
	// counted by the tenant's selectivity and the identity's apart, one in many tenants was counted
	// in a large one as a thousand or more, and EXISTS, planned for the first, read every tenant's
	// memberships to find it.
	if identity != "" {
		in = `ARRAY(SELECT k FROM pg_catalog.unnest($5::text[]) AS c(k) WHERE k NOT LIKE 'members:%' OR EXISTS (SELECT FROM rbac_memberships
			WHERE tenant = $1 AND principal = (SELECT $6::text) AND (expires_at IS NULL OR expires_at > $7) AND NOT guest AND NOT suspended))`
		args = append(args, identity, now)
	}
	// A broad key and a scope or a type at a time, and the roles they name by key: matched to both
	// keys at once, a generic plan read the grants by the custom roles' index on the tenant alone,
	// every grant of one in the tenant for each scope or type; and as of a time, roles tested
	// against the ids rather than read by them are each read at its newest version.
	named := func(grants string) string {
		return byKey(namedCustom(grants), "rbac_roles", "id", roleColumns, "tenant = $1 AND $2::text = ANY(permissions) AND $3::text = ANY(resource_types)")
	}
	from := `SELECT g.role FROM pg_catalog.unnest(` + in + `) AS b(k) CROSS JOIN LATERAL (`
	sql := `SELECT ` + roleColumns + ` FROM (` + named(from+grants("b.k")+`) g`) + `) r ORDER BY id`
	if few != nil {
		// A principal holding more than few reads is told by a row of no id, which no role has.
		sql = `WITH held AS MATERIALIZED (` + from + few("b.k") + `) g) SELECT ` + roleColumns + ` FROM (` + named("SELECT role FROM held") + `) r
			WHERE NOT EXISTS (SELECT FROM held WHERE role IS NULL) UNION ALL SELECT '', '', '', '{}', '{}', false, false, '{}' WHERE EXISTS (SELECT FROM held WHERE role IS NULL) ORDER BY id`
	}
	rows, err := a.queryIndexed(ctx, q, sql, args...)
	if err != nil {
		return nil, false, err
	}
	defs, err := collectRoles(rows)
	if err != nil {
		return nil, false, err
	}
	if few != nil && len(defs) > 0 && defs[0].ID == "" {
		args, _, err := a.broadArgs(ctx, q, tenant, p, resourceType, roles, custom, grants, nil, on, keys, identity, now)
		return args, true, err
	}
	var public, unprivilegedCustom []string
	for _, r := range a.current(defs) {
		if r.Public {
			public = append(public, string(r.ID))
		}
		if !r.Privileged {
			unprivilegedCustom = append(unprivilegedCustom, string(r.ID))
		}
	}
	if !a.publicGives(p, resourceType) {
		public = nil
	}
	return []any{public, unprivileged, unprivilegedCustom}, false, nil
}

// broadKeys are the keys of a tenant's broad principals, the public and its members, whose grants a
// read counts.
func broadKeys(tenant string, b broad) []string {
	return countedOf([]string{publicKey, TenantMembers(tenant).key()}, b)
}

// namedCustom is SQL for an array of the custom roles, each once, among those grants selects, SQL
// for a column role. It tests the prefix outside grants, behind OFFSET 0 or a materialized CTE
// there, which it isn't pushed past: inside, a plan could read the grants by the custom roles'
// index on the tenant alone, which a generic one costs as an average tenant's few.
func namedCustom(grants string) string {
	return `ARRAY(SELECT DISTINCT c.role FROM (` + grants + `) c WHERE c.role LIKE '` + CustomPrefix + `%')`
}

// checkCustom returns why a custom role's definition is malformed: its id, and permissions and
// types that no built-in role gives or is for, so a tenant can't invent either. A public one
// gives each permission only on types where a built-in role that isn't privileged gives it, so
// it can't make root-level control public by leaving Privileged unset, nor by pairing a
// permission with a type only privileged roles give it on.
func (a *Authorizer) checkCustom(r RoleDefinition) error {
	if !isCustom(r.ID) || !roleID.MatchString(string(r.ID)) || len(r.ID) == len(CustomPrefix) {
		return fmt.Errorf("%w: a custom role's id is %q and lowercase letters, digits, dots, hyphens and underscores", ErrInvalid, CustomPrefix+"…")
	}
	// Before the checks below, which read each permission against each type.
	if len(r.Permissions) > MaxRoleEntries || len(r.ResourceTypes) > MaxRoleEntries {
		return fmt.Errorf("%w: role %q gives more than %d permissions or is for more than %d resource types", ErrInvalid, r.ID, MaxRoleEntries, MaxRoleEntries)
	}
	errs := shape(r)
	for _, p := range r.Permissions {
		if !a.permissions[p] {
			errs = append(errs, fmt.Errorf("permission %q is not one any built-in role gives", p))
			continue
		}
		for _, t := range r.ResourceTypes {
			if r.Public && a.types[t] && !a.unprivileged[permissionOn{p, t}] {
				errs = append(errs, fmt.Errorf("permission %q on %s is given only by privileged roles, so a public role can't give it", p, t))
			}
		}
	}
	if p, q, two := twoExclusive(a.labels, r.Permissions); two {
		errs = append(errs, fmt.Errorf("permissions %q and %q are exclusive, so it would give neither", p, q))
	}
	// As for a built-in role (indexLabels): a value given on another scope would read as held
	// nowhere, or be mistaken for a permission on that scope.
	if a.givesLabels(r) && !slices.Equal(r.ResourceTypes, []string{TenantScope}) {
		errs = append(errs, errors.New("gives label values or a power to release, so it is for the tenant alone"))
	}
	for _, t := range r.ResourceTypes {
		if !a.types[t] {
			errs = append(errs, fmt.Errorf("resource type %q is not one any built-in role is for", t))
		}
	}
	if len(r.GrantableRoles) > MaxGrantableRoles {
		errs = append(errs, fmt.Errorf("lists more than %d grantable roles", MaxGrantableRoles))
	}
	if utf8.RuneCountInString(r.Name) > MaxName || utf8.RuneCountInString(r.Description) > MaxDescription {
		errs = append(errs, fmt.Errorf("a name is at most %d characters and a description %d", MaxName, MaxDescription))
	}
	// Each is checked alone: a character split between them is valid only once joined.
	if !validText(r.Name) || !validText(r.Description) {
		errs = append(errs, errors.New("a name and a description are UTF-8 text without NUL"))
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: role %q: %w", ErrInvalid, r.ID, errors.Join(errs...))
	}
	return nil
}

// validText reports whether PostgreSQL stores s: it refuses text that isn't UTF-8 or holds a NUL,
// as an error that isn't ErrInvalid.
func validText(s string) bool { return utf8.ValidString(s) && !strings.ContainsRune(s, 0) }

// canonical is a copy of r with its lists sorted and without repeats, so a definition reordered
// is the same one.
func canonical(r RoleDefinition) RoleDefinition {
	r = r.clone()
	slices.Sort(r.Permissions)
	r.Permissions = slices.Compact(r.Permissions)
	slices.Sort(r.ResourceTypes)
	r.ResourceTypes = slices.Compact(r.ResourceTypes)
	slices.Sort(r.GrantableRoles)
	r.GrantableRoles = slices.Compact(r.GrantableRoles)
	return r
}

// canonicalSQL is SQL for the stored list col as canonical lists are: sorted byte by byte and
// without repeats. A change writing a canonical list compares the stored one so, as one stored
// around the package in another order, or with a repeat, is the same: written again as it is, it
// changes nothing. It compares it by pg_catalog's `<>`, named, not in a row IS DISTINCT FROM, which
// compares each column by the `=` the search_path finds: for an array that is pg_catalog's of any
// array, and an overload of the array's own type in any schema on the path, as `=(text[], text[])`,
// would be taken over it, and could have a change written as no change.
func canonicalSQL(col string) string {
	return `ARRAY(SELECT e FROM pg_catalog.unnest(` + col + `) AS l(e) GROUP BY e ORDER BY e COLLATE "C")`
}

// SetRole creates a custom role in a tenant, or replaces one, as actor; grants of a replaced
// role give what it gives now. Its id starts with CustomPrefix, and it gives only permissions
// some built-in role gives, on types some built-in role is for. It is Privileged when it gives
// a permission on a type only privileged built-in roles give it on, or changes access, as one
// listing grantable roles does, whatever r.Privileged says, so a role read and saved back keeps
// no flag it no longer earns.
//
// The actor needs DefineRoles on the tenant, not removed by a constraint (a condition on that
// right reads the tenant as a resource with no attributes), and every permission
// the role gives there, for each type it is for, as granting it on the tenant for good would
// need: a definition never ends, so what the actor holds only until a time can't stand in. Each
// of its GrantableRoles must be a role the actor may grant on the tenant, and one that a
// `<type>:grant` the role gives, on a type it is for, lets its holders grant, as one that can be
// granted on that type: one none does is refused as invalid, but where the role as stored lists it
// and hands it on nowhere already, as once that role was narrowed or the catalog changed, it is
// kept, and renaming the role still needs only the power to define it. Replacing a role
// another custom role lists needs the power to grant it as defined wherever that one lists it,
// and where it will give more, under the denies on the path of each scope that one, or a role
// listing that one, is granted on, and the constraints on that scope, as their holders there may
// then grant it, the latter's by granting that one first, and with that scope's label, unless the
// actor's label values satisfy every label. Replacing one so that its grants give something else
// changes them, so a constraint that stops changes to grants where it can be granted or is, as
// narrowing it leaves its grants on scopes of types it is no longer for, or a deny that removes the
// actor's power to change them there or on the path of a scope they are on, stops it, as it stops
// DeleteRole and Apply there; so does, where they will give more, as a grant to the tenant's
// members does once the role is no longer privileged, however it was narrowed, or would, as one to
// them of a privileged role does once a catalog change has it no longer be, which asks no one, a
// deny on that path, or a constraint on that scope, that removes a permission the role gives, which
// the actor would hand on there, as Apply granting the role there asks it, though defining the role
// asks it of the tenant. The constraints are asked about each such scope once, as Config.ResourceOf
// gives it, never of no resource alone, which a constraint that tells resources apart can answer
// with nothing; without Config.ResourceOf, about each as stored, where that is all of it, and
// otherwise of no resource, which then stands for every such scope.
// Renaming it or rewriting its description changes no grant, so needs only the power to define
// it: a role's name and description are part of its definition, not of the data its grants are
// on. The scopes are as Config.ResourceOf gives them. A role another change redefined or created
// while this one waited for the tenant is refused, to be tried again: the constraints were asked
// about it as it was, as is one granted meanwhile on a scope of a type they weren't asked about,
// or, it or a role listing it, on a scope the host or the constraints weren't asked about, or no
// longer has so that the change gives more there, or where a deny below the tenant came to bind the
// actor meanwhile, so the host wasn't asked about the scopes on whose paths it may be. One deleted
// meanwhile is created, as its grants went with it.
//
// Redefining a role so that its grants give more, or so that it becomes privileged, changes what
// grants already made give: Config.ValidateGrant is asked about each of its grants and
// eligibilities in force that gives more as the role will be than it gave (ViaRedefinition), as
// checks read what a grant gives through its principal, and refusing any refuses the
// redefinition, as granting the role so would be refused. Where the role will give more to
// whomever it is granted, that is each one giving anything through its principal as the role will
// be, whether or not what it is on takes what was added. A grant to the tenant's members of a
// privileged role gives nothing, nor does one to the public of a role not marked Public, so
// widening the role asks nothing about them while they still give nothing; redefining it so that
// they give something, as narrowing it so that it is no longer privileged does, asks about them as
// the role will be, what was added to it while they gave nothing too. Narrowing a role so that no
// grant of it gives more asks about none. One made while this waited for the tenant refuses it
// too, to be tried again, as the host wasn't asked about it. Redefining it to give more label
// values or powers to release is refused as invalid where a condition of its grants on the tenant
// that reads the action, which counts once for each (Condition), would leave theirs costing more
// than a check may spend, as granting it so would be refused.
func (a *Authorizer) SetRole(ctx context.Context, actor Subject, tenant string, r RoleDefinition) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor.Principal, "SetRole")
	defer conflicting(&err)
	if !validID(tenant) {
		return fmt.Errorf("%w: no tenant", ErrInvalid)
	}
	if err := a.subject(actor); err != nil {
		return err
	}
	root := tenantResource(tenant)
	// Whether the actor may define roles at all, before the definition, so a refused actor
	// learns nothing of the catalog from what is invalid.
	if _, _, err := a.mayDefineRoles(ctx, actor, root, false); err != nil {
		return err
	}
	r = canonical(r)
	// Derived below, so what the definition says can't refuse a role it doesn't make privileged.
	r.Privileged = false
	if err := a.checkCustom(r); err != nil {
		return err
	}
	// Checked in full before the transaction too, so a refused actor never locks the tenant. The
	// constraints on defining roles ran above; those on what the role gives run here, once.
	cs := a.constrain(ctx, actor, root)
	au, read, err := a.mayDefine(ctx, a.db, actor, root, &r, cs, true, nil)
	if err != nil {
		return err
	}
	checked, existed := au.roles.custom[r.ID]
	change := fmt.Sprintf("changing what %s's grants give", r.ID)
	d := a.redefining(au.roles.custom, r)
	var reach roleReach
	reaching := existed && !sameAccess(checked, r)
	if reaching {
		// Its grants are on scopes of the types it is for, and on those it was for before and is
		// for again, whose grants it brings back. Narrowed, it takes access away, as deleting it
		// does, but where a grant of it gives more, as one to the tenant's members does once it is
		// no longer privileged.
		if reach, err = a.roleReachOf(ctx, actor, au, read, tenant, r.ID, slices.Concat(checked.ResourceTypes, r.ResourceTypes), &d, change); err != nil {
			return err
		}
	}
	asked, stand, err := a.revalidate(ctx, actor, tenant, d)
	if err != nil {
		return err
	}
	return a.inTxGaining(ctx, tenant, actor.Principal, "SetRole", func(tx pgx.Tx) (ChangeEvent, gains, error) {
		// Alone in the tenant, so a change in progress checks and commits against one
		// definition of the role.
		if err := lockTenant(ctx, tx, tenant); err != nil {
			return ChangeEvent{}, gains{}, err
		}
		cs.seal()
		// With what a deny below the tenant may stop it by, in one statement (roleRead).
		au, read, err := a.mayDefine(ctx, tx, actor, root, &r, cs, reaching, reach.resolved())
		if err != nil {
			return ChangeEvent{}, gains{}, err
		}
		old, ok := au.roles.custom[r.ID]
		if ok && !sameAccess(old, r) && (!existed || !sameAccess(old, checked)) {
			return ChangeEvent{}, gains{}, changedMeanwhile(r.ID)
		}
		// Again on the denies read under the lock, which a deny set meanwhile is among, and on the
		// scopes its grants are on now, which roleReachOf checked as they were.
		if ok && !sameAccess(old, r) {
			if err := a.stillReaches(ctx, tx, au, read, tenant, r.ID, slices.Concat(old.ResourceTypes, r.ResourceTypes), reach, change); err != nil {
				return ChangeEvent{}, gains{}, err
			}
		}
		// Privileged as the roles that give its permissions on its types are, or as changing
		// access is, so a host that confirms privileged grants asks about one that gives root
		// however it was defined. Derived as a read derives it.
		redefined := a.redefining(au.roles.custom, r)
		after := redefined.now
		r.Privileged = after.Privileged
		if r.Privileged && !redefined.was.Privileged {
			if err := heldByMembers(ctx, tx, tenant, r.ID, a.cfg.Now()); err != nil {
				return ChangeEvent{}, gains{}, err
			}
		}
		// The grants it widens are the ones the host was asked about, of the roles as it was asked
		// about them, or one was made or a role redefined meanwhile.
		need, err := a.revalidations(ctx, tx, tenant, redefined)
		if err != nil {
			return ChangeEvent{}, gains{}, err
		}
		for _, v := range need {
			if as, ok := asked[v.key()]; !ok || widens(as, v.role) {
				return ChangeEvent{}, gains{}, fmt.Errorf("%w: grants %s's definition widens changed while it waited; try again", ErrConflict, r.ID)
			}
		}
		// The holders asked about, not need's: a grant revoked or ended meanwhile is no conflict.
		if err := a.stillStanding(ctx, tx, tenant, stand); err != nil {
			return ChangeEvent{}, gains{}, err
		}
		others := len(au.roles.custom)
		if ok {
			others--
		}
		if others >= MaxCustomRoles {
			return ChangeEvent{}, gains{}, fmt.Errorf("%w: a tenant has at most %d custom roles", ErrInvalid, MaxCustomRoles)
		}
		// A condition of its grants that reads the action counts once for each label value and power
		// to release they give (conditionsIn), so giving more can leave a bucket on the tenant past
		// what a check may spend, as no grant stored there could.
		var buckets []conditionBucket
		var before map[conditionBucket]map[string]int
		if a.givesMoreLabels(old, after) {
			if buckets, err = a.tenantBuckets(ctx, tx, tenant, r.ID); err != nil {
				return ChangeEvent{}, gains{}, err
			}
			if before, err = a.conditionsIn(ctx, tx, tenant, buckets); err != nil {
				return ChangeEvent{}, gains{}, err
			}
		}
		perms := make([]string, len(r.Permissions))
		for i, p := range r.Permissions {
			perms[i] = string(p)
		}
		grantable := make([]string, len(r.GrantableRoles))
		for i, g := range r.GrantableRoles {
			grantable[i] = string(g)
		}
		// In a batch, as recording's, so a wrapper's client_encoding doesn't convert the name.
		var written bool
		err = a.planned(ctx, tx, nil, into(&written), `
			INSERT INTO rbac_roles (tenant, id, name, description, permissions, resource_types, privileged, public, grantable_roles, updated_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (tenant, id) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description,
			  permissions = EXCLUDED.permissions, resource_types = EXCLUDED.resource_types,
			  privileged = EXCLUDED.privileged, public = EXCLUDED.public,
			  grantable_roles = EXCLUDED.grantable_roles, updated_by = EXCLUDED.updated_by, updated_at = pg_catalog.now()
			WHERE (rbac_roles.name, rbac_roles.description, rbac_roles.privileged, rbac_roles.public) IS DISTINCT FROM
			  (EXCLUDED.name, EXCLUDED.description, EXCLUDED.privileged, EXCLUDED.public)
			  OR `+canonicalSQL("rbac_roles.permissions")+` OPERATOR(pg_catalog.<>) EXCLUDED.permissions
			  OR `+canonicalSQL("rbac_roles.resource_types")+` OPERATOR(pg_catalog.<>) EXCLUDED.resource_types
			  OR `+canonicalSQL("rbac_roles.grantable_roles")+` OPERATOR(pg_catalog.<>) EXCLUDED.grantable_roles
			RETURNING true`,
			tenant, r.ID, r.Name, r.Description, perms, r.ResourceTypes, r.Privileged, r.Public, grantable, actorKey(actor.Principal))
		if err != nil || !written {
			return ChangeEvent{}, gains{}, err
		}
		if err := a.conditionsBounded(ctx, tx, tenant, buckets, before); err != nil {
			return ChangeEvent{}, gains{}, err
		}
		var g gains
		if ok && !a.addsExclusive(old, after) {
			g.rewrote = map[string]bool{string(r.ID): true}
		}
		return ChangeEvent{Roles: []RoleDefinition{r}}, g, nil
	})
}

// addsExclusive reports whether grants and eligibilities of a role defined as now can give an
// exclusive value they couldn't as was: one it didn't give, or any it gives once newly public or
// for more types, which brings back what its grants to the public or on those types gave.
func (a *Authorizer) addsExclusive(was, now RoleDefinition) bool {
	values := a.exclusiveValues([]RoleDefinition{now})[now.ID]
	return len(values) > 0 && (!subset(values, was.Permissions) || now.Public && !was.Public || !subset(now.ResourceTypes, was.ResourceTypes))
}

// givesMoreLabels reports whether a role defined as now gives a label value or a power to release
// that it didn't as was.
func (a *Authorizer) givesMoreLabels(was, now RoleDefinition) bool {
	return slices.ContainsFunc(now.Permissions, func(p Permission) bool { return a.labelPermission(p) && !slices.Contains(was.Permissions, p) })
}

// tenantBuckets reads, on q, the buckets of a custom role's conditional grants in force on the
// tenant, where what they give of label values is held.
func (a *Authorizer) tenantBuckets(ctx context.Context, q DB, tenant string, id Role) ([]conditionBucket, error) {
	// The LIKE matches the partial index on custom roles' grants.
	rows, err := a.queryIndexed(ctx, q, `SELECT DISTINCT principal_kind, principal_id, source FROM rbac_grants
		WHERE tenant = $1 AND role = $2 AND role LIKE 'custom.%' AND scope = $3 AND conditional
		  AND (expires_at IS NULL OR expires_at > $4)
		ORDER BY 1, 2, 3`, tenant, string(id), TenantRoot(tenant).Key(), a.cfg.Now())
	if err != nil {
		return nil, err
	}
	seen := map[conditionBucket]bool{}
	var buckets []conditionBucket
	var p Principal
	var source string
	_, err = pgx.ForEachRow(rows, []any{&p.Kind, &p.ID, &source}, func() error {
		if b := a.bucketOf(TenantRoot(tenant), p, source); !seen[b] {
			seen[b] = true
			buckets = append(buckets, b)
		}
		return nil
	})
	return buckets, err
}

// DeleteRole deletes a tenant's custom role and every grant and eligibility of it, as actor, who
// needs DefineRoles on the tenant. It refuses a role another custom role lists in
// GrantableRoles: redefine that one first, or a role later defined with the id would be handed
// out through it. It refuses a role granted from a source the host owns (Config.Sources), whose
// grants only the host removes. Deleting it revokes its grants, so a constraint or deny that stops
// the actor changing grants where it can be granted or is, as on scopes of a type it was narrowed
// off, or a deny on the path of a scope it is granted on that removes the actor's power to change
// grants there, stops it, as in SetRole.
// Deleting a role that doesn't exist does nothing; one changed while the deletion waited for the
// tenant, or granted meanwhile on a scope of a type the constraints weren't asked about, or where a
// deny below the tenant came to bind the actor meanwhile, is refused, as in SetRole.
func (a *Authorizer) DeleteRole(ctx context.Context, actor Subject, tenant string, id Role) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor.Principal, "DeleteRole")
	defer conflicting(&err)
	if !validID(tenant) || !isCustom(id) || !validText(string(id)) {
		return fmt.Errorf("%w: only a tenant's custom role can be deleted", ErrInvalid)
	}
	if err := a.subject(actor); err != nil {
		return err
	}
	root := tenantResource(tenant)
	au, read, err := a.mayDefineRoles(ctx, actor, root, true)
	if err != nil {
		return err
	}
	// Deleting it revokes its grants, so a constraint or deny that stops changes to grants where it
	// can be granted, or is, stops deleting it, as it would revoking one by one.
	roles, err := a.book(ctx, a.db, tenant, []Role{id})
	if err != nil {
		return err
	}
	checked, existed := roles.role(id)
	change := "revoking " + string(id)
	var reach roleReach
	if existed {
		if reach, err = a.roleReachOf(ctx, actor, au, read, tenant, id, checked.ResourceTypes, nil, change); err != nil {
			return err
		}
	}
	return a.inTx(ctx, tenant, actor.Principal, "DeleteRole", func(tx pgx.Tx) (ChangeEvent, error) {
		if err := lockTenant(ctx, tx, tenant); err != nil {
			return ChangeEvent{}, err
		}
		// The LIKE matches the partial indexes on custom roles' grants and eligibilities.
		const ofRole = "role = $2 AND role LIKE 'custom.%'"
		// What it deletes, before it reads the time it decides at: no other change runs in the tenant
		// beside it but DeleteExpired, which takes no lock and may be deleting one of them that has
		// ended by its clock, and a wait for it would leave that time behind.
		held := func(table string) string {
			return "SELECT " + keyCols(bindingOrder, "id") + " FROM " + table + " WHERE tenant = $1 AND " + ofRole
		}
		if err := a.byIndexes(ctx, tx,
			stmt(nil, lockedInOrder("rbac_eligibilities", "id", bindingOrder, held("rbac_eligibilities")), tenant, id),
			stmt(nil, lockedInOrder("rbac_grants", "id", bindingOrder, held("rbac_grants")), tenant, id),
		); err != nil {
			return ChangeEvent{}, err
		}
		// With what a deny below the tenant may stop it by, in one statement (roleRead).
		au, read, err := a.mayDefine(ctx, tx, actor, root, nil, nil, existed, reach.resolved())
		if err != nil {
			return ChangeEvent{}, err
		}
		roles, err := a.book(ctx, tx, tenant, []Role{id})
		if err != nil {
			return ChangeEvent{}, err
		}
		if def, ok := roles.role(id); ok && (!existed || !sameAccess(def, checked)) {
			return ChangeEvent{}, changedMeanwhile(id)
		}
		if existed {
			if err := a.stillReaches(ctx, tx, au, read, tenant, id, checked.ResourceTypes, reach, change); err != nil {
				return ChangeEvent{}, err
			}
		}
		// Every custom role of the tenant, by it, as no index finds those listing the role.
		rows, err := a.queryIndexed(ctx, tx, `SELECT id FROM `+everyCustomRole+` AND id <> $2 AND $2 = ANY(grantable_roles) ORDER BY id`, tenant, id)
		if err != nil {
			return ChangeEvent{}, err
		}
		listing, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return ChangeEvent{}, err
		}
		if len(listing) > 0 {
			return ChangeEvent{}, fmt.Errorf("%w: role %q is a grantable role of %s", ErrInvalid, id, strings.Join(listing, ", "))
		}
		// Deleting it would revoke the host's own grants of it, which only the host removes. Expired
		// ones give nothing and Grants doesn't list them, so the host has none to remove.
		if len(a.owned) > 0 {
			var source string
			err = a.queryRowIndexed(ctx, tx, `SELECT source FROM rbac_grants WHERE tenant = $1 AND `+ofRole+` AND source = ANY($3::text[])
				AND (expires_at IS NULL OR expires_at > $4) LIMIT 1`,
				tenant, id, slices.Sorted(maps.Keys(a.owned)), a.cfg.Now()).Scan(&source)
			switch {
			case err == nil:
				return ChangeEvent{}, fmt.Errorf("%w: role %q is granted from %s, whose grants only the host removes (DeleteGrants)", ErrInvalid, id, source)
			case !errors.Is(err, pgx.ErrNoRows):
				return ChangeEvent{}, err
			}
		}
		// Each by its id, found as above, which the change holds: by the role, a plan for its arguments
		// by statistics from a near-empty table read the tenant's entries of the custom roles' grants
		// by principal.
		var revoked []Grant
		var ended []Eligibility
		var deleted []Role
		if err := a.byIndexes(ctx, tx,
			removing(a, "rbac_grants", grantColumns, collectGrants, &revoked, anyOf("id", "SELECT id FROM rbac_grants WHERE tenant = $1 AND "+ofRole), tenant, id),
			removing(a, "rbac_eligibilities", eligibilityColumns, collectEligibilities, &ended,
				anyOf("id", "SELECT id FROM rbac_eligibilities WHERE tenant = $1 AND "+ofRole), tenant, id),
			stmt(collecting(&deleted, func(rows pgx.Rows) ([]Role, error) { return pgx.CollectRows(rows, pgx.RowTo[Role]) }),
				`DELETE FROM rbac_roles WHERE tenant = $1 AND id = $2 RETURNING id`, tenant, id),
		); err != nil {
			return ChangeEvent{}, err
		}
		return ChangeEvent{Revoked: revoked, Ineligible: ended, DeletedRoles: deleted}, nil
	})
}

// redefinition is a custom role as it was, the zero role where it didn't exist, and as it will be,
// both as checks read them, for a change to what its grants and eligibilities give.
type redefinition struct{ was, now RoleDefinition }

// redefining is r replacing its definition among custom, as read, with r as checks will read it: a
// copy, as current trims it.
func (a *Authorizer) redefining(custom map[Role]RoleDefinition, r RoleDefinition) redefinition {
	return redefinition{was: custom[r.ID], now: a.current([]RoleDefinition{r.clone()})[0]}
}

// more reports whether the role gives anything it didn't to whomever it is granted (givesMore), as
// the holders of a role listing it then hand on. It is false for no redefinition, as deleting a
// role is.
func (d *redefinition) more() bool { return d != nil && givesMore(d.was, d.now) }

// widensTo reports whether a grant of the role to p gives more as it will be than the host was
// asked about as it was, as checks read what a grant gives through its principal
// (givesThrough): anything, where it gave nothing, as a grant to the tenant's members does once
// the role is no longer privileged, or one to the public once the role is Public again, however
// the role changed, narrowed too; or, where it gave something, more than it gave (widens). One that
// gives nothing as the role will be widens nothing, however the role grows, as a grant to the
// tenant's members of a privileged role: what was added to the role while it gave nothing is asked
// about once it gives it.
func (d redefinition) widensTo(p Principal) bool {
	return givesThrough(d.now, p) && (!givesThrough(d.was, p) || widens(d.was, d.now))
}

// widenedTo is whether a redefinition widens grants to the tenant's members, to the public and to
// the principals named one by one, by the kind of the broad ones and "" for the others, each
// decided once however many grants each has.
type widenedTo map[PrincipalKind]bool

// widened is what d widens: nothing for no redefinition, as deleting a role is.
func (d *redefinition) widened() widenedTo {
	if d == nil {
		return nil
	}
	return widenedTo{"": d.widensTo(Principal{}), Members: d.widensTo(Principal{Kind: Members}), Public: d.widensTo(Principal{Kind: Public})}
}

// of reports whether the redefinition widens a grant or eligibility to p.
func (w widenedTo) of(p Principal) bool {
	if p.broad() {
		return w[p.Kind]
	}
	return w[""]
}

// any reports whether it widens a grant to any principal.
func (w widenedTo) any() bool { return w[""] || w[Members] || w[Public] }

// reaches reports whether the denies on the scope of a grant to a principal of kind, "" for one
// named one by one, are checked against the role as it will be: where the grant widens, and, for
// one to the tenant's members, where one to a principal named one by one does. A catalog change
// that has a privileged role no longer be gives them what it gives, what the redefinition added
// too, and asks no one, as a host declaring a kind does of a grant to it. One to the public of a
// role not marked Public gives nothing until a redefinition makes it Public, which checks it then.
func (w widenedTo) reaches(kind PrincipalKind) bool { return w[kind] || kind == Members && w[""] }

// givesThrough reports whether a grant of a role defined as def to p gives anything, as checks read
// it (holding.carries): one to the tenant's members or the public gives nothing of a privileged
// role, nor one to the public of a role not marked Public.
func givesThrough(def RoleDefinition, p Principal) bool {
	h := holding{Binding: Binding{Principal: p}}
	return slices.ContainsFunc(def.Permissions, func(perm Permission) bool { return h.carries(def, perm) })
}

// givesMore reports whether grants of a role defined as now give anything they didn't as was, to
// whomever they are, so that narrowing a role is never refused for what its grants already give.
// What a grant to the tenant's members or the public gives turns on more than this
// (redefinition.widensTo): narrowing a privileged role so that it no longer is gives theirs what
// they didn't. An empty GrantableRoles lets holders grant any role they hold, and a listed role
// needn't be held, so only dropping roles from a list that stays non-empty gives no more.
func givesMore(was, now RoleDefinition) bool {
	return !subset(now.Permissions, was.Permissions) || !subset(now.ResourceTypes, was.ResourceTypes) ||
		now.Public && !was.Public ||
		len(now.GrantableRoles) == 0 && len(was.GrantableRoles) > 0 || !subset(now.GrantableRoles, was.GrantableRoles)
}

func subset[T comparable](xs, of []T) bool {
	// Past a few, looked up in a set: a role can give a thousand permissions.
	if len(of) <= 16 {
		readingEntries(len(xs) * len(of))
		return !slices.ContainsFunc(xs, func(x T) bool { return !slices.Contains(of, x) })
	}
	readingEntries(len(xs) + len(of))
	in := make(map[T]bool, len(of))
	for _, x := range of {
		in[x] = true
	}
	return !slices.ContainsFunc(xs, func(x T) bool { return !in[x] })
}

// redefinedSince refuses a change granting roles that, now, give more than the host was asked
// about before its transaction (asked), as a redefinition committed meanwhile, say to give root,
// makes them: the host was never asked about the grant as it gives now. One renamed or narrowed
// meanwhile gives no more, so is granted.
func redefinedSince(asked, now book, roles []Role) error {
	for _, id := range roles {
		was, _ := asked.role(id)
		if is, ok := now.role(id); ok && widens(was, is) {
			return changedMeanwhile(id)
		}
	}
	return nil
}

// widens reports whether grants of a role defined as now give more than the host was asked about
// as was: what it gives, or newly privileged, as a catalog change can make it. That is so of grants
// that gave something; of those to the tenant's members and the public, which can give nothing,
// redefinition.widensTo decides.
func widens(was, now RoleDefinition) bool {
	return givesMore(was, now) || now.Privileged && !was.Privileged
}

// revalidation is a grant or eligibility the host is asked about again: of a role a redefinition
// widens, as the role will be, or a group's that a member joining it, or a group in it, gains.
type revalidation struct {
	scope   Scope
	binding Binding
	role    RoleDefinition
	// eligibility is set on an eligibility's, which a change to members hands on as one.
	eligibility bool
}

// revalidated is a revalidation as asked about: the same grant or eligibility, unchanged.
type revalidated struct {
	grantKey
	scope    Scope
	id, note string
}

func (v revalidation) key() revalidated {
	return revalidated{grantKey: keyOf(v.binding), scope: v.scope, id: v.binding.ID, note: v.binding.Note}
}

// revalidations reads, on q, the grants and eligibilities in force of the role d redefines that the
// redefinition widens (redefinition.widensTo), as the role will be, as checks read what they give:
// those that give nothing as it will be, or no more than they gave, widen nothing, but one that gave
// nothing and will give something does, however the role changed, as a grant to the tenant's
// members of a role narrowed so that it is no longer privileged.
func (a *Authorizer) revalidations(ctx context.Context, q DB, tenant string, d redefinition) ([]revalidation, error) {
	w := d.widened()
	if !w.any() {
		return nil, nil
	}
	ids := []string{string(d.now.ID)}
	rows, err := a.queryIndexed(ctx, q, `SELECT `+grantColumns+` FROM (`+customRoleRows("$2", "rbac_grants", "*", inForce)+`) g ORDER BY id`, tenant, ids, a.cfg.Now())
	if err != nil {
		return nil, err
	}
	grants, err := collectGrants(rows)
	if err != nil {
		return nil, err
	}
	rows, err = a.queryIndexed(ctx, q, `SELECT `+eligibilityColumns+` FROM (`+customRoleRows("$2", "rbac_eligibilities", "*", inForce)+`) e
		ORDER BY scope, principal, role`, tenant, ids, a.cfg.Now())
	if err != nil {
		return nil, err
	}
	eligible, err := collectEligibilities(rows)
	if err != nil {
		return nil, err
	}
	need := make([]revalidation, 0, len(grants)+len(eligible))
	on := a.grantableTypes(d.now)
	add := func(scope Scope, b Binding) {
		if w.of(b.Principal) && a.known(tenant, b.Principal) && on[scope.Type] {
			need = append(need, revalidation{scope: scope, binding: b, role: d.now})
		}
	}
	for _, g := range grants {
		add(g.Scope, g.Binding)
	}
	for _, e := range eligible {
		add(e.Scope, e.binding())
	}
	return need, nil
}

// revalidate asks Config.ValidateGrant, before SetRole's transaction, about each grant and
// eligibility of a role that redefining it as actor, d, widens, and returns those it asked about,
// with the role as it asked, and the standing of their holders.
func (a *Authorizer) revalidate(ctx context.Context, actor Subject, tenant string, d redefinition) (map[revalidated]RoleDefinition, standing, error) {
	need, err := a.revalidations(ctx, a.db, tenant, d)
	if err != nil {
		return nil, standing{}, err
	}
	holders := make([]Principal, len(need))
	for i, v := range need {
		holders[i] = v.binding.Principal
	}
	stand, err := a.stand(ctx, a.db, tenant, holders)
	if err != nil {
		return nil, standing{}, err
	}
	roles := a.builtinBook()
	roles.custom = map[Role]RoleDefinition{d.now.ID: d.now}
	asked := make(map[revalidated]RoleDefinition, len(need))
	var refused []error
	for _, v := range need {
		bad, err := a.allowed(ctx, roles, actor, ViaRedefinition, tenant, v.scope, v.binding)
		if err != nil {
			return nil, standing{}, err
		}
		// The binding names no scope, and an eligibility has no ID, so the reason says which.
		for _, e := range bad {
			var ie *InvalidError
			if errors.As(e, &ie) {
				ie.Reason = "on " + v.scope.Key() + ", " + ie.Reason
			}
		}
		refused = append(refused, bad...)
		asked[v.key()] = v.role
	}
	return asked, stand, errors.Join(refused...)
}

// roleReach is what a change to what a custom role's grants and eligibilities give, or deleting
// the role, checked of the scopes it reaches before its transaction, which stillReaches checks
// again under the tenant's lock: the types of scope the constraints were asked about, each scope as
// Config.ResourceOf gives it, where a deny or a label needed it, or as stored, gone, where the host
// no longer has it, the role as it was and as it will be where a change redefines it, and the
// labels of the scopes they are on and, where it will give more, of those roles listing it are
// granted on (listing), and for a redefinition, what the constraints remove from the actor where it
// gives more (handing). denied is whether a deny below the tenant bound the actor (roleRead).
type roleReach struct {
	types           []string
	on              map[Scope]Resource
	gone            map[Scope]bool
	redefined       *redefinition
	labels, listing labeling
	handing         *handing
	denied          bool
}

// resolved are the scopes the change resolved before its transaction, where a deny below the tenant
// bound the actor, whose denies on their paths it reads again under the tenant's lock, with the
// actor's authority (roleRead), in the order of their keys.
func (r roleReach) resolved() []Resource {
	if !r.denied {
		return nil
	}
	var on []Resource
	for _, s := range slices.SortedFunc(maps.Keys(r.on), scopeOrder) {
		on = append(on, r.on[s])
	}
	return on
}

// handing is what the constraints remove from the actor on the scopes a redefinition of a custom
// role gives more on (reached.more), which it can't hand on there: asked about each of them as Apply
// is given it (at), whatever they answer of no resource, as a constraint that tells resources apart
// may answer nothing there; and of no resource, anywhere, only for a scope the host can't give
// (resolves).
type handing struct {
	a        *Authorizer
	anywhere *constrained
	at       map[Scope]*constrained
}

// on is what the constraints remove on a scope: its own answers, or anywhere's for one the host
// can't give, so one they weren't asked about, as one granted while the change waited, refuses role
// id's change, to be tried again.
func (h *handing) on(id Role, s Scope) (*constrained, error) {
	if cs := h.at[s]; cs != nil {
		return cs, nil
	}
	if !h.a.resolves(s) {
		return h.anywhere, nil
	}
	return nil, fmt.Errorf("%w: %s gives more on %s, which this change didn't ask the constraints about, as through a grant made while it waited; try again", ErrConflict, id, s.Key())
}

// resolves reports whether a scope can be read as Apply is given it: as Config.ResourceOf gives it,
// or without it, as stored, where that is all of it (storedWhole).
func (a *Authorizer) resolves(s Scope) bool {
	return a.cfg.ResourceOf != nil || a.storedWhole(s) == nil
}

func (h *handing) seal() {
	h.anywhere.seal()
	for _, cs := range h.at {
		cs.seal()
	}
}

// reached are the scopes a change to a custom role reaches: those its grants and eligibilities are
// on, own, of which widened are those where one of them will give more (redefinition.widensTo), or
// would once a change that asks no one has it give what the role gives (widenedTo.reaches), and
// where the role will give more, those of the roles whose holders may grant it as it will be
// without holding it (handingOn), listed, each with the types of scope the grants there let them
// grant it on.
type reached struct {
	own     []Scope
	widened map[Scope]bool
	listed  map[Scope][]string
}

func (r reached) any() bool { return len(r.own)+len(r.listed) > 0 }

// more reports whether the change gives more on a scope it reaches: where a grant or eligibility
// there will give more, or a role granted there lets its holders grant the role as it will be.
func (r reached) more() bool { return len(r.widened)+len(r.listed) > 0 }

// types are the types of the scopes its grants and eligibilities are on.
func (r reached) types() []string {
	var types []string
	for _, s := range r.own {
		if !slices.Contains(types, s.Type) {
			types = append(types, s.Type)
		}
	}
	return types
}

// reachedBy reads, on q, the scopes a change to custom role id reaches, with d the role as it was
// and as it will be where the change redefines it, and custom the tenant's custom roles, as read.
func (a *Authorizer) reachedBy(ctx context.Context, q DB, tenant string, id Role, custom map[Role]RoleDefinition, d *redefinition) (reached, error) {
	ids := []Role{id}
	var handing map[listedAt][]string
	if d.more() {
		handing = a.handingOn(custom, id, d.now)
		listers := map[Role]bool{}
		for at := range handing {
			listers[at.role] = true
		}
		ids = append(ids, slices.Sorted(maps.Keys(listers))...)
	}
	w := d.widened()
	var widenOn map[string]bool
	if w.any() {
		widenOn = a.grantableTypes(d.now)
	}
	scopes, err := a.rolesScopes(ctx, q, tenant, ids)
	if err != nil {
		return reached{}, err
	}
	r := reached{widened: map[Scope]bool{}, listed: map[Scope][]string{}}
	for _, s := range scopes {
		if s.role == id {
			// A scope's rows are read in order, one for each kind of principal they are to.
			if n := len(r.own); n == 0 || r.own[n-1] != s.Scope {
				r.own = append(r.own, s.Scope)
			}
			if w.reaches(s.broad) && widenOn[s.Type] {
				r.widened[s.Scope] = true
			}
			continue
		}
		for _, t := range handing[listedAt{s.role, s.Type}] {
			if !slices.Contains(r.listed[s.Scope], t) {
				r.listed[s.Scope] = append(r.listed[s.Scope], t)
			}
		}
	}
	return r, nil
}

// listedAt is a custom role granted on a scope of a type.
type listedAt struct {
	role      Role
	scopeType string
}

// handingOn is, for each custom role granted on a scope of a type, the types of scope on which its
// holders may grant custom role id, defined as def, without holding it: through a role listing it,
// and through one listing such a role, as its holders may grant that one to others, who may then
// grant id. A t:grant gives its holders that power only from a role for t, as checks read it, and
// reaches scopes of t from a container, the tenant or a scope of t itself (grantedOn), but the tenant
// from itself alone, as nothing is above it; it lets its holders grant a role it lists only where
// that role can be granted. So a scope a role listing id is granted on that reaches none of these,
// where its holders may grant nothing, isn't one, nor read for the denies, labels and constraints
// there. It is found back from id, a type at a time, so a tenant's roles listing one another are
// each read once.
func (a *Authorizer) handingOn(custom map[Role]RoleDefinition, id Role, def RoleDefinition) map[listedAt][]string {
	// The roles listing each role, with the type each one's t:grant lets its holders grant it on.
	listedBy := map[Role][]listedAt{}
	for _, lid := range slices.Sorted(maps.Keys(custom)) {
		if lid == id {
			continue
		}
		l := custom[lid]
		for _, p := range l.Permissions {
			if t, _ := p.parts(); p.changesGrants() && l.GrantableOn(t) {
				for _, g := range l.GrantableRoles {
					listedBy[g] = append(listedBy[g], listedAt{lid, t})
				}
			}
		}
	}
	handing := map[listedAt][]string{}
	for _, t := range a.grantedOn(def.ResourceTypes) {
		if !a.grantableOn(def, t) {
			continue
		}
		seen := map[listedAt]bool{}
		var next []listedAt
		// Those granted on scopes of which types may grant g on a scope of type on.
		listing := func(g Role, on string) {
			for _, l := range listedBy[g] {
				if l.scopeType != on {
					continue
				}
				reaching := a.grantedOn([]string{on})
				if on == TenantScope {
					reaching = []string{TenantScope}
				}
				for _, st := range reaching {
					if at := (listedAt{l.role, st}); !seen[at] {
						seen[at] = true
						next = append(next, at)
					}
				}
			}
		}
		listing(id, t)
		for len(next) > 0 {
			at := next[0]
			next = next[1:]
			handing[at] = append(handing[at], t)
			if a.grantableOn(custom[at.role], at.scopeType) {
				listing(at.role, at.scopeType)
			}
		}
	}
	return handing
}

// roleReachOf refuses changing what a custom role's grants and eligibilities give, or revoking
// them, where Apply would refuse the actor changing them: where a constraint, or a deny on the
// tenant, removes its power to change grants on scopes of a type they can be on, as the role is for
// types, or are on, as narrowing it leaves them on scopes of types it is no longer for; on a scope
// they are on, as Config.ResourceOf gives it, where a deny on its path removes the actor's power to
// change grants there or, where d redefines the role so that one of them gives more there, or would
// once a change that asks no one has it give what the role gives (widenedTo.reaches), a permission
// it gives as it will be, or where its label refuses the actor (labelsHeld). Where the role will
// give more to whomever it is granted, it refuses too where a deny on the path of a scope a role
// whose holders may grant it without holding it is granted on (handingOn) keeps the actor from
// granting it there as it will be, as they then may (scopesDenied), or where that scope's label
// refuses the actor. On a scope where d gives more, of either kind, it refuses where a constraint
// on that scope removes from the actor what it would hand on there (handedOnStopped), as Apply
// granting the role there asks it, not only on the tenant, where mayDefine asks it. Only a deny on a
// scope other than the tenant can remove more there than the tenant's, which mayDefine and
// changesDenied check, so only where one binds the actor, or exempts it only until a time where the
// change gives more on a scope, or a label could refuse it, as none can where the actor's label
// values satisfy every label, is the host asked about every scope; with constraints, it is asked
// about each scope where the change gives more, whatever they answer of no resource, which they are
// asked of only for a scope the host can't give (resolves).
// Where none of the grants and eligibilities on a scope will give more, nor would so, as for
// deleting or narrowing the role, which there only takes access away, and no role listing it is
// granted there to hand it on, a scope the host no longer has (ErrNotFound) is read as stored, with
// no containers or label, which stillReaches refuses once the change gives more there. au is the
// actor's authority on the tenant, which mayDefine checked the role on.
func (a *Authorizer) roleReachOf(ctx context.Context, actor Subject, au authority, read roleRead, tenant string, id Role, types []string,
	d *redefinition, change string,
) (roleReach, error) {
	reach := roleReach{redefined: d}
	scopes, err := a.reachedBy(ctx, a.db, tenant, id, au.roles.custom, d)
	if err != nil {
		return roleReach{}, err
	}
	reach.types = a.grantedOn(slices.Concat(types, scopes.types()))
	if err := a.changesStopped(ctx, actor, tenant, reach.types, change); err != nil {
		return roleReach{}, err
	}
	if err := a.changesDenied(au, tenant, reach.types, change); err != nil {
		return roleReach{}, err
	}
	denied := read.denied(scopes)
	reach.denied = denied
	// Granted nowhere yet, it has no label to clear, so one granted while the change waits is
	// refused, to be tried again.
	if reach.labels, err = a.labelsAsked(ctx, actor, tenant, len(scopes.own) > 0); err != nil {
		return roleReach{}, err
	}
	// Widened, it gives the holders of a role listing it more to grant there, which a label of the
	// scope can refuse the actor handing on, as granting it there would; so it is asked about the
	// scopes only where the actor's values don't satisfy every label, which the constraints were
	// asked about for its own.
	if d.more() && reach.labels.cs != nil {
		reach.listing = labeling{cs: reach.labels.cs}
		if len(scopes.listed) > 0 {
			if reach.listing.cleared, err = a.clearsAll(ctx, a.db, reach.listing.cs, nil); err != nil {
				return roleReach{}, err
			}
		}
	}
	// Redefined to give more where its grants, or a role listing it, are, it hands that on there, which
	// a constraint removing it from the actor there stops, as it would stop Apply granting it there:
	// so the constraints are asked about each such scope as Apply is given it, and of no resource only
	// for one the host can't give (resolves), as a constraint that tells resources apart can answer
	// nothing there.
	var handOn []Scope
	if d != nil && len(a.cfg.Constraints) > 0 {
		reach.handing = &handing{a: a, anywhere: a.constrainAnywhere(ctx, actor, tenant), at: map[Scope]*constrained{}}
		for _, s := range slices.Concat(scopes.own, slices.SortedFunc(maps.Keys(scopes.listed), scopeOrder)) {
			if (scopes.widened[s] || scopes.listed[s] != nil) && a.resolves(s) {
				handOn = append(handOn, s)
			}
		}
	}
	if !denied && !reach.labels.asks() && !reach.listing.asks() && reach.handing == nil {
		return reach, nil
	}
	var resolve []Scope
	if denied || reach.labels.asks() {
		resolve = slices.Clone(scopes.own)
	}
	if denied || reach.listing.asks() {
		resolve = append(resolve, slices.SortedFunc(maps.Keys(scopes.listed), scopeOrder)...)
	}
	resolve = append(resolve, handOn...)
	reach.on = make(map[Scope]Resource, len(resolve))
	for _, s := range resolve {
		if _, ok := reach.on[s]; ok {
			continue
		}
		r, err := a.resourceOf(ctx, tenant, s)
		switch {
		case !scopes.widened[s] && scopes.listed[s] == nil && matches(err, ErrNotFound):
			r = Resource{Tenant: tenant, Type: s.Type, ID: s.ID}
			if reach.gone == nil {
				reach.gone = map[Scope]bool{}
			}
			reach.gone[s] = true
		case err != nil:
			return roleReach{}, err
		}
		reach.on[s] = r
	}
	if denied {
		if err := a.scopesDenied(ctx, a.db, actor, au, tenant, scopes, reach, change); err != nil {
			return roleReach{}, err
		}
	}
	if reach.handing != nil && scopes.more() {
		for _, s := range handOn {
			reach.handing.at[s] = a.constrain(ctx, actor, reach.on[s])
		}
		if err := a.handedOnStopped(au, d.now, scopes, reach.handing, change); err != nil {
			return roleReach{}, err
		}
	}
	for _, l := range []struct {
		labels *labeling
		scopes []Scope
	}{{&reach.labels, scopes.own}, {&reach.listing, slices.SortedFunc(maps.Keys(scopes.listed), scopeOrder)}} {
		if !l.labels.asks() {
			continue
		}
		for _, s := range l.scopes {
			if r := reach.on[s]; r.Labels.asks() {
				l.labels.labeled = append(l.labels.labeled, r)
			}
		}
		if err := a.labelsHeld(ctx, a.db, *l.labels, nil); err != nil {
			return roleReach{}, err
		}
	}
	return reach, nil
}

// scopeOrder orders scopes by key.
func scopeOrder(x, y Scope) int { return strings.Compare(x.Key(), y.Key()) }

// stillReaches checks again, under the tenant's lock, what roleReachOf checked, on the scopes a
// change to a custom role for types reaches now: the denies on the tenant and on their paths and
// the actor's label values, read again, as one set or revoked meanwhile. A scope of a type the
// constraints weren't asked about, or, where a deny below the tenant now binds the actor or a label
// asks, one roleReachOf didn't ask the host about, as one the role, or one listing it, was granted
// on while the change waited, refuses the change, to be tried again, as does one it read as stored
// that the change now gives more on, and so does a deny below the tenant binding the actor where
// none did before the transaction. au is the actor's authority on the tenant read under the lock,
// with the tenant's custom roles as they are, and read what mayDefine read with it, by which the
// denies and the label values are decided, as of the moment of its power.
func (a *Authorizer) stillReaches(ctx context.Context, tx pgx.Tx, au authority, read roleRead, tenant string, id Role, types []string,
	checked roleReach, change string,
) error {
	scopes, err := a.reachedBy(ctx, tx, tenant, id, au.roles.custom, checked.redefined)
	if err != nil {
		return err
	}
	types = a.grantedOn(slices.Concat(types, scopes.types()))
	if slices.ContainsFunc(types, func(t string) bool { return !slices.Contains(checked.types, t) }) {
		return fmt.Errorf("%w: %s is granted on a type of scope this change didn't check, as through a grant made while it waited; try again", ErrConflict, id)
	}
	if err := a.changesDenied(au, tenant, types, change); err != nil {
		return err
	}
	// As of the moment its power was read, where none bound it before the transaction, the scopes
	// weren't read with it.
	denied := read.denied(scopes)
	if denied && !checked.denied {
		return fmt.Errorf("%w: a deny binding the actor below the tenant was set while this change waited; try again", ErrConflict)
	}
	unchecked := func(ss []Scope) error {
		for _, s := range ss {
			if _, ok := checked.on[s]; !ok {
				return fmt.Errorf("%w: %s reaches %s, which this change didn't check, as through a grant or a deny made while it waited; try again", ErrConflict, id, s.Key())
			}
		}
		return nil
	}
	if denied || checked.labels.asks() {
		if err := unchecked(scopes.own); err != nil {
			return err
		}
	}
	if denied || checked.listing.asks() {
		if err := unchecked(slices.SortedFunc(maps.Keys(scopes.listed), scopeOrder)); err != nil {
			return err
		}
	}
	// A scope read as stored was checked, without its containers or label, as one the change gives
	// nothing more on: where a grant made meanwhile has it give more there, it is tried again, which
	// fails with the host's error.
	for _, s := range slices.SortedFunc(maps.Keys(checked.gone), scopeOrder) {
		if scopes.widened[s] || scopes.listed[s] != nil {
			return fmt.Errorf("%w: %s gives more on %s, which the host no longer has, as through a grant made while this change waited; try again", ErrConflict, id, s.Key())
		}
	}
	if denied {
		if err := a.scopesDeniedAt(au, read.on, tenant, scopes, checked, change); err != nil {
			return err
		}
	}
	if checked.handing != nil {
		checked.handing.seal()
		if scopes.more() {
			if err := a.handedOnStopped(au, checked.redefined.now, scopes, checked.handing, change); err != nil {
				return err
			}
		}
	}
	if err := a.stillLabeled(ctx, tx, checked.labels, au.values); err != nil {
		return err
	}
	return a.stillLabeled(ctx, tx, checked.listing, au.values)
}

// belowSQL is SQL for whether a deny in the tenant $1 on a scope other than the tenant binds a
// subject, by the keys keysSQL defines, or with until, exempts it only until a time, by the paths
// lastingSQL defines, as authorities reads the denies on a path. Each is found by the keys it is
// bound by (naming), so the tenant's denies of others aren't read.
func belowSQL(until bool) string {
	which := `NOT ` + keyed("exempt", "SELECT k FROM exempted")
	if until {
		which = exemptUntilSQL("principals", "exempt") + ` IS NOT NULL`
	}
	return `EXISTS (SELECT FROM rbac_denies WHERE ` + naming("principals", "ARRAY(SELECT k FROM bound)") + ` AND scope_type <> '` + TenantScope + `'
		  AND ` + which + `)`
}

// roleRead is what a change to a custom role reads of its actor with its authority on the tenant,
// in one statement (mayDefine): whether a deny on a scope other than the tenant binds it, or
// exempts it only until a time (belowSQL), and under the tenant's lock, where one bound it before
// the transaction, its authority on each scope the change resolved then, for the denies on its path
// (scopesDenied). Read apart, DeleteExpired, which takes no lock, could remove a place in a group
// the actor acts by between them, and a deny naming that group, or the tenant's members, which
// bound it as it held its power, read as binding it no longer.
type roleRead struct {
	bound, exemptUntil bool
	on                 map[Scope]authority
}

// denied reports whether a deny below the tenant may stop a change reaching scopes: one binding the
// actor, or for a change that gives more there, one exempting it only until a time. One taking
// access away hands nothing on, so such a deny can't refuse it.
func (r roleRead) denied(scopes reached) bool {
	return scopes.any() && (r.bound || scopes.more() && r.exemptUntil)
}

// scopesDenied returns why a deny stops the actor changing a custom role, reading the denies on the
// paths of the scopes the change reaches, each as reach resolved it, as one would stop Apply there:
// on a scope its grants and eligibilities are on, one that removes the actor's power to change
// grants there, or where one of them will give more, or would (reached.widened), as a grant to the
// tenant's members does once the role is no longer privileged, one that removes there a permission
// the role as it will be gives, which the actor would hand on there; and on a scope of those
// listed, one that keeps the actor from granting the role as it will be there, as the holders of a
// role granted there then may. au is the actor's authority on the tenant, which mayDefine checked
// the role on.
func (a *Authorizer) scopesDenied(ctx context.Context, q DB, actor Subject, au authority, tenant string, scopes reached, reach roleReach,
	change string,
) error {
	var on []Resource
	for _, s := range slices.Concat(scopes.own, slices.SortedFunc(maps.Keys(scopes.listed), scopeOrder)) {
		on = append(on, reach.on[s])
	}
	if len(on) == 0 {
		return nil
	}
	// Only the denies on their paths are read of these, not the roles a check names: what the role
	// gives is decided by au.
	aus, err := a.authorities(ctx, q, actor, on, nil)
	if err != nil {
		return err
	}
	at := make(map[Scope]authority, len(on))
	for i, r := range on {
		at[r.Scope()] = aus[i]
	}
	return a.scopesDeniedAt(au, at, tenant, scopes, reach, change)
}

// scopesDeniedAt is scopesDenied by the actor's authority on each scope, at, read already, as under
// the tenant's lock with its authority on the tenant (roleRead).
func (a *Authorizer) scopesDeniedAt(au authority, at map[Scope]authority, tenant string, scopes reached, reach roleReach, change string) error {
	var on []Resource
	var aus []authority
	for _, s := range slices.Concat(scopes.own, slices.SortedFunc(maps.Keys(scopes.listed), scopeOrder)) {
		on, aus = append(on, reach.on[s]), append(aus, at[s])
	}
	if len(on) == 0 {
		return nil
	}
	own, listing := aus[:len(scopes.own)], aus[len(scopes.own):]
	for i, at := range own {
		if manage := GrantPermission(on[i].Type); at.handsOn(manage) {
			return &DeniedError{Permission: manage, Scope: on[i].Scope(), Reason: "removed by a deny, which stops " + change}
		}
	}
	if reach.redefined == nil || !scopes.more() {
		return nil
	}
	def := reach.redefined.now
	// Each scope that what the actor holds and the denies on its path can't tell apart from another
	// removes what that one does, so a role granted on thousands of resources is decided against a
	// few. Where no grant or eligibility will give more, the role hands nothing more on.
	var distinct []int
	seen := map[alikeKey]bool{}
	for i, at := range own {
		if !scopes.widened[scopes.own[i]] {
			continue
		}
		if k := a.alike(at, on[i]); !seen[k] {
			seen[k] = true
			distinct = append(distinct, i)
		}
	}
	removedOn := func(p Permission) (Scope, bool) {
		for _, i := range distinct {
			if own[i].handsOnForGood(p) {
				return on[i].Scope(), true
			}
		}
		return Scope{}, false
	}
	// What the role gives, checked across the tenant as mayDefine did, under the denies on every
	// scope too: what one removes there, the actor can't hand on there.
	there := au
	there.handsOn = orDenied(au.handsOn, func(p Permission) bool { _, removed := removedOn(p); return removed })
	if p, _, ok := a.holdsRole(there, def, def.ResourceTypes, "", time.Time{}, newChecked()); !ok {
		scope, removed := removedOn(p)
		if !removed {
			scope = TenantRoot(tenant)
		}
		reason := fmt.Sprintf("removed by a deny there, which stops %s, as the actor can't hand %s on there", change, p)
		return cmp.Or(au.constrained.failed(), error(&DeniedError{Permission: p, Scope: scope, Reason: reason}))
	}
	// Where a role listing it, or listing one that does, is granted, its holders may grant it on
	// scopes of each type there as it will be: so must the actor, under the denies there, as mayDefine
	// checks across the tenant.
	type typeAlike struct {
		alike alikeKey
		t     string
	}
	asked := map[typeAlike]bool{}
	for i, at := range listing {
		r := on[len(own)+i]
		alike := a.alike(at, r)
		for _, t := range scopes.listed[r.Scope()] {
			k := typeAlike{alike, t}
			if asked[k] {
				continue
			}
			asked[k] = true
			there := au
			there.handsOn = orDenied(au.handsOn, at.handsOnForGood)
			if missing, _, ok := a.mayGrant(there, there.under(t, "", time.Time{}), t, def, "", time.Time{}, newChecked()); !ok {
				reason := fmt.Sprintf("removed by a deny there, which stops %s, as the holders of a role granted there may grant it on a %s without holding it, which the actor can't", change, t)
				return cmp.Or(au.constrained.failed(), error(&DeniedError{Permission: missing, Scope: r.Scope(), Reason: reason}))
			}
		}
	}
	return au.constrained.failed()
}

// handedOnStopped returns why a constraint stops the actor handing on what a custom role, defined as
// def, gives more on the scopes a change to it reaches, as one would stop Apply granting it there:
// on a scope one of its grants or eligibilities will give more on, or would (reached.widened), the
// power to change grants there and what it gives where a grant there reaches, as Apply walks it
// (handsOnAt); and on a scope a role listing it is granted on (reached.listed), the power to grant
// it as it will be on scopes of each type there, as the holders of that role then may, by the
// actor's authority on the tenant, which holds all of it, so that only a constraint refuses it.
// Each is decided once for each set of the constraints' answers it is read through (handing.on), so
// asked anywhere, once for every type of scope. au is the actor's authority on the tenant, which
// mayDefine checked the role on.
func (a *Authorizer) handedOnStopped(au authority, def RoleDefinition, scopes reached, h *handing, change string) error {
	type decision struct {
		cs *constrained
		// own is the type of scope its grants and eligibilities are on, for what it gives; listed, the
		// type of scope the holders of a role listing it may grant it on.
		own, listed string
	}
	decided, used := map[decision]bool{}, map[*constrained]bool{}
	var asked []*constrained
	at := func(s Scope, k decision) (authority, bool, error) {
		cs, err := h.on(def.ID, s)
		if err != nil {
			return authority{}, false, err
		}
		if k.cs = cs; decided[k] {
			return authority{}, false, nil
		}
		decided[k] = true
		if !used[cs] {
			used[cs] = true
			asked = append(asked, cs)
		}
		there := au
		there.constrained = cs
		return there, true, nil
	}
	for _, s := range scopes.own {
		if !scopes.widened[s] {
			continue
		}
		there, deciding, err := at(s, decision{own: s.Type})
		if err != nil {
			return err
		}
		if !deciding {
			continue
		}
		if p, by, ok := a.handsOnAt(there, def, s.Type); !ok {
			reason := fmt.Sprintf("removed by %s, which stops %s, as the actor can't hand %s on there", cmp.Or(by, "a constraint"), change, p)
			if p == GrantPermission(s.Type) {
				reason = fmt.Sprintf("removed by %s, which stops %s there", cmp.Or(by, "a constraint"), change)
			}
			return cmp.Or(there.constrained.failed(), error(&DeniedError{Permission: p, Scope: s, Reason: reason}))
		}
	}
	for _, s := range slices.SortedFunc(maps.Keys(scopes.listed), scopeOrder) {
		for _, t := range scopes.listed[s] {
			there, deciding, err := at(s, decision{listed: t})
			if err != nil {
				return err
			}
			if !deciding {
				continue
			}
			if missing, by, ok := a.mayGrant(there, there.under(t, "", time.Time{}), t, def, "", time.Time{}, newChecked()); !ok {
				reason := fmt.Sprintf("removed by %s, which stops %s, as the holders of a role granted there may grant it on a %s without holding it, which the actor can't",
					cmp.Or(by, "a constraint"), change, t)
				return cmp.Or(there.constrained.failed(), error(&DeniedError{Permission: missing, Scope: s, Reason: reason}))
			}
		}
	}
	for _, cs := range asked {
		if err := cs.failed(); err != nil {
			return err
		}
	}
	return nil
}

// handsOnAt reports whether the constraints in there, those on a scope of a type, let the actor
// hand on there what a role defined as def gives, as they let Apply grant it there: change grants
// there at all (changing), which changesStopped asks only of no resource, and hold what the role
// gives where the grant reaches, as Apply walks it: on a container or the tenant, for each of the
// role's types, and on a resource, for its type alone, where a grant gives nothing for the others.
// There a `<type>:grant` of another type is a permission like any other, which Apply needs the
// actor to hold for the resource's type, and mayDefine, walking every type, can read as a power
// instead: so only the constraints are asked about it, and the actor holding it is mayDefine's to
// decide. If not, it returns a permission removed, and the constraint that removed it.
func (a *Authorizer) handsOnAt(there authority, def RoleDefinition, scopeType string) (Permission, string, bool) {
	cs := there.constrained
	if manage := GrantPermission(scopeType); cs.removes(manage, scopeType) {
		return manage, cs.removedBy(manage, scopeType), false
	}
	if a.contains(scopeType) {
		return a.holdsRole(there, def, def.ResourceTypes, "", time.Time{}, newChecked())
	}
	own := def
	own.Permissions = nil
	for _, p := range def.Permissions {
		if t, _ := p.parts(); !p.changesGrants() || t == scopeType {
			own.Permissions = append(own.Permissions, p)
		} else if cs.removes(p, scopeType) {
			return p, cs.removedBy(p, scopeType), false
		}
	}
	return a.holdsRole(there, own, []string{scopeType}, "", time.Time{}, newChecked())
}

// alike is the same for two scopes whose authorities, on and another, remove the same from what the
// actor hands on: the same grants it holds on their paths, the same denies, and the same denies
// that exempt it only until a time; and where one of those has a condition, which can read a
// resource, the same scope, but on containers, where what the actor hands on reaches resources the
// condition can't read, as long a path: the denies' conditions are evaluated within a budget for
// each scope of it (newDenyBudget), so those stored past their bound, as before there were bounds,
// can fail closed on a shorter path alone.
func (a *Authorizer) alike(on authority, r Resource) alikeKey {
	var held, denials, exempting strings.Builder
	for _, h := range on.held {
		held.WriteString(h.ID + "\x00")
	}
	conditional := false
	for _, d := range on.denials {
		denials.WriteString(d.scope + "\x00" + d.id + "\x00")
		conditional = conditional || d.condition != ""
	}
	for _, e := range on.exemptions {
		exempting.WriteString(e.scope + "\x00" + e.id + "\x00")
		conditional = conditional || e.condition != ""
	}
	k := alikeKey{held: held.String(), denials: denials.String(), exemptions: exempting.String()}
	switch {
	case !conditional:
	case a.contains(r.Type):
		k.depth = len(r.path())
	default:
		k.scope = r.Scope()
	}
	return k
}

// alikeKey is what alike tells scopes apart by: the ids of the grants, and the scopes and ids of
// the denies and of those exempting the actor until a time, each ended by a NUL, which no stored
// text holds, as a scope's id can hold any other character; and where a deny's condition can tell
// them apart, the scope, or a container's depth.
type alikeKey struct {
	held, denials, exemptions string
	scope                     Scope
	depth                     int
}

// labeling is what roleReachOf checked of the labels of the scopes a custom role's grants and
// eligibilities are on: the resources whose label asks for values, and the constraints' answers
// about the actor's, which stillLabeled reads back; or that the actor's satisfy every label,
// cleared.
type labeling struct {
	labeled []Resource
	cs      *constrained
	cleared bool
}

// asks reports whether the labels of the scopes can refuse the change.
func (l labeling) asks() bool { return l.cs != nil && !l.cleared }

// labelsAsked is what a label of a scope a custom role's grants and eligibilities are on asks of a
// change to what they give, or revoking them, as Apply's label check asks of changing grants there:
// nothing without labels, and where they are on some scope (granted), nothing where the actor's
// label values satisfy every label, as ChangeMembers asks nothing about a scope only a label checks,
// so the host isn't asked about the scopes. Labels are the host's, so they are read before the
// change's transaction, and the actor's values again in it (stillLabeled).
func (a *Authorizer) labelsAsked(ctx context.Context, actor Subject, tenant string, granted bool) (labeling, error) {
	if len(a.labels) == 0 {
		return labeling{}, nil
	}
	l := labeling{cs: a.constrain(ctx, actor, tenantResource(tenant))}
	if !granted {
		return l, nil
	}
	var err error
	l.cleared, err = a.clearsAll(ctx, a.db, l.cs, nil)
	return l, err
}

// labelsHeld refuses a change to a role granted on a scope whose label the actor's values, decided
// by values, or where nil read on q, don't satisfy.
func (a *Authorizer) labelsHeld(ctx context.Context, q DB, l labeling, values *valuesRead) error {
	if !l.asks() {
		return nil
	}
	for _, on := range l.labeled {
		if err := a.labelAllows(ctx, q, on, nil, l.cs, GrantPermission(on.Type), values); err != nil {
			return err
		}
	}
	return nil
}

// stillLabeled refuses, under the tenant's lock, a change roleReachOf checked whose actor no longer
// holds the values a label asks for, as one revoked meanwhile, or, where they satisfied every
// label, no longer does: decided by values, read with its power to define roles (roleRead).
func (a *Authorizer) stillLabeled(ctx context.Context, tx pgx.Tx, checked labeling, values *valuesRead) error {
	if checked.cs == nil {
		return nil
	}
	checked.cs.seal()
	if checked.cleared {
		return a.stillClearsAll(ctx, tx, checked.cs, values)
	}
	return a.labelsHeld(ctx, tx, checked, values)
}

// everyCustomRole is SQL for the rows of rbac_roles of every custom role of the tenant $1, read by
// the tenant, for a read that needs them all, as a list of them, SetRole's of those listing a role
// and a change's of those giving exclusive values do: MaxCustomRoles bounds them. Every other read
// of them looks each up by its key.
const everyCustomRole = "rbac_roles WHERE tenant = $1"

// listingSQL is SQL for the WITH entries listing, the ids of the custom roles in the text array
// named and those their GrantableRoles name in the tenant $1, through others too, and listed, of
// roleColumns, those with the custom roles the WITH entry held's grants hold: every role a decision
// of whether an actor may grant those named reads, as holdsRole walks the roles each lists, while of
// the roles a held one lists it reads only their ids (powerOf). The walk carries ids alone, so the
// UNION passes over a role reached again before reading it: each role reached costs a seek by its
// key for its list and one for its row (byKey), which alone reads its permissions, and a listing
// only its id, however many list the role. Carrying whole rows, the UNION read, detoasted and hashed
// a role's every permission once for each listing reaching it. A tenant's other roles, however many
// or large, cost it nothing: those the actor's roles list too, as an admin's role listing every role.
// The ids it starts from are collated as the column is, as both terms of a recursive query must be.
func listingSQL(named string) string {
	return `listing AS (
		  SELECT k COLLATE "C" AS id FROM pg_catalog.unnest(` + named + `::text[]) AS keyed(k)
		  UNION
		  SELECT g.k FROM listing l CROSS JOIN LATERAL (
		    SELECT pg_catalog.unnest(grantable_roles) AS k FROM rbac_roles WHERE tenant = $1 AND id = l.id OFFSET 0) g
		), listed AS (
		  ` + byKey(namedCustom("SELECT id AS role FROM listing UNION ALL SELECT role FROM held"), "rbac_roles", "id", roleColumns, "tenant = $1") + `
		)`
}

// customRoleRows is SQL selecting cols of the rows of table, rbac_grants or rbac_eligibilities, in
// the tenant $1 of the custom roles in the array ids for which where holds, a role at a time
// (byKey), each through the partial index on custom roles' rows, which the LIKE matches. A generic
// plan reads role = ANY(ids) by the key index, skipping over the tenant's every principal and scope.
func customRoleRows(ids, table, cols, where string) string {
	return byKey(ids, table, "role", cols, "tenant = $1 AND role LIKE 'custom.%' AND "+where)
}

// inForce is SQL for whether a grant or eligibility is in force at $3.
const inForce = "(expires_at IS NULL OR expires_at > $3)"

// roleScope is a scope a custom role's grants or eligibilities are on, to a broad principal of
// kind broad, the tenant's members or the public, or to others, "".
type roleScope struct {
	role Role
	Scope
	broad PrincipalKind
}

// rolesScopes reads, on q, the scopes the grants and eligibilities in force of custom roles ids
// are on, each once for each role and kind of broad principal they are to, or none, as what a
// grant gives turns on it, sorted by scope, role and kind.
func (a *Authorizer) rolesScopes(ctx context.Context, q DB, tenant string, ids []Role) ([]roleScope, error) {
	names := make([]string, len(ids))
	for i, id := range ids {
		names[i] = string(id)
	}
	// Those ended give nothing, so changing what they give changes no access. An eligibility is
	// never a broad principal's.
	rows, err := a.queryIndexed(ctx, q, customRoleRows("$2", "rbac_grants",
		"role, scope_type, scope_id, CASE WHEN principal_kind = ANY($4::text[]) THEN principal_kind ELSE '' END", inForce)+`
		UNION
		`+customRoleRows("$2", "rbac_eligibilities", "role, scope_type, scope_id, ''::text", inForce)+`
		ORDER BY 2, 3, 1, 4`, tenant, names, a.cfg.Now(), broadKinds)
	if err != nil {
		return nil, err
	}
	var scopes []roleScope
	var s roleScope
	_, err = pgx.ForEachRow(rows, []any{&s.role, &s.Type, &s.ID, &s.broad}, func() error {
		scopes = append(scopes, s)
		return nil
	})
	return scopes, err
}

// changesStopped returns why a constraint stops changing a custom role's grants: one that stops
// changes to grants on scopes of one of types, those they can be or are on.
func (a *Authorizer) changesStopped(ctx context.Context, actor Subject, tenant string, types []string, change string) error {
	for _, t := range types {
		name, err := a.freezes(ctx, actor, tenant, t)
		if err != nil {
			return err
		}
		if name != "" {
			return &DeniedError{Permission: GrantPermission(t), Scope: TenantRoot(tenant), Reason: fmt.Sprintf("removed by %s, which stops %s", name, change)}
		}
	}
	return nil
}

// changesDenied returns why a deny on the tenant, whose authority au is, stops the actor changing a
// custom role's grants, as changesStopped does for a constraint: one that removes its power to
// change grants on scopes of one of types.
func (a *Authorizer) changesDenied(au authority, tenant string, types []string, change string) error {
	for _, t := range types {
		if au.handsOn(GrantPermission(t)) {
			return &DeniedError{Permission: GrantPermission(t), Scope: TenantRoot(tenant), Reason: "removed by a deny, which stops " + change}
		}
	}
	return nil
}

// grantedOn lists the scope types a custom role's grants can be on: its types, the containers
// and the tenant.
func (a *Authorizer) grantedOn(roleTypes []string) []string {
	types := slices.Concat(roleTypes, a.containerTypes, []string{TenantScope})
	slices.Sort(types)
	return slices.Compact(types)
}

// grantableTypes are the scope types a custom role defined as def can be granted on (grantableOn),
// decided once for a change that reads each of thousands of its grants: on a container,
// grantableOn reads every permission the role gives, and it can give a thousand.
func (a *Authorizer) grantableTypes(def RoleDefinition) map[string]bool {
	types := map[string]bool{}
	for _, t := range a.grantedOn(def.ResourceTypes) {
		if a.grantableOn(def, t) {
			types[t] = true
		}
	}
	return types
}

// changedMeanwhile refuses a change to a role that another change redefined or created after
// the constraints, which run before the transaction, were asked about it.
func changedMeanwhile(id Role) error {
	return fmt.Errorf("%w: role %q changed while this change waited for it; try again", ErrConflict, id)
}

// sameAccess reports whether two definitions of a role give the same through its grants, however
// their lists are ordered or repeat, as a role stored around the package can hold them.
func sameAccess(x, y RoleDefinition) bool {
	x, y = canonical(x), canonical(y)
	return x.Public == y.Public && slices.Equal(x.Permissions, y.Permissions) &&
		slices.Equal(x.ResourceTypes, y.ResourceTypes) && slices.Equal(x.GrantableRoles, y.GrantableRoles)
}

// mayDefineRoles checks, before the transaction, that actor may define a tenant's roles. The
// constraints run here only, as in Apply: a hook that queries the pool while the transaction
// holds a connection can wait forever on a busy pool. With below, it reads what a deny below the
// tenant may stop a change to a custom role by (roleRead), with the actor's authority.
func (a *Authorizer) mayDefineRoles(ctx context.Context, actor Subject, root Resource, below bool) (authority, roleRead, error) {
	scope := root.Scope()
	if actor.Principal == (Principal{}) {
		return authority{}, roleRead{}, &DeniedError{Permission: DefineRoles, Scope: scope, Reason: "an anonymous subject changes nothing"}
	}
	name, err := a.denied(ctx, ConstraintInput{Tenant: root.Tenant, ResourceType: TenantScope, Permission: DefineRoles, Subject: &actor, Resource: &root})
	if err != nil {
		return authority{}, roleRead{}, err
	}
	if name != "" {
		return authority{}, roleRead{}, &DeniedError{Permission: DefineRoles, Scope: scope, Reason: "removed by " + name}
	}
	return a.mayDefine(ctx, a.db, actor, root, nil, nil, below, nil)
}

// mayDefine checks that actor holds DefineRoles on the tenant, and with r, that it may define r:
// that it holds everything r gives across the tenant, as granting r there would need, with no
// role it may merely hand out standing in, since defining r changes what its grants give, and
// none of it removed by a constraint (cs). It returns what it read; with r, every custom role of
// the tenant; and where below, what a deny below the tenant may stop a change to a custom role by,
// read in the same statement (roleRead): whether one binds the actor, and its authority on each of
// on, the scopes the change resolved before its transaction.
func (a *Authorizer) mayDefine(ctx context.Context, q DB, actor Subject, root Resource, r *RoleDefinition, cs *constrained, below bool,
	on []Resource,
) (authority, roleRead, error) {
	scope := root.Scope()
	var ids []Role
	if r != nil {
		ids = append([]Role{r.ID}, r.GrantableRoles...)
	}
	aus, got, err := a.authoritiesIn(ctx, q, actor, root.Tenant, append([]Resource{root}, on...), ids, alsoRead{below: below, everyRole: r != nil})
	if err != nil {
		return authority{}, roleRead{}, err
	}
	au, read := aus[0], roleRead{bound: got.bound, exemptUntil: got.exemptUntil}
	if len(on) > 0 {
		read.on = make(map[Scope]authority, len(on))
		for i, x := range on {
			read.on[x.Scope()] = aus[1+i]
		}
	}
	au.constrained = cs
	if !au.may(DefineRoles, TenantScope) {
		return authority{}, roleRead{}, cmp.Or(au.reads.failed(), error(&DeniedError{Permission: DefineRoles, Scope: scope, Reason: "the actor may not define roles here"}))
	}
	if r == nil {
		return au, read, nil
	}
	// A role r lists is read as it will be, so one that lists itself is read as defined, while
	// the actor's own grants of r give what r gives now: holding r is no license to widen it.
	au.defining = r
	was, existed := au.roles.custom[r.ID]
	for _, id := range r.GrantableRoles {
		listed, known := au.named(id)
		if !known {
			return authority{}, roleRead{}, fmt.Errorf("%w: role %q: grantable role %q doesn't exist", ErrInvalid, r.ID, id)
		}
		if a.lets(*r, listed) {
			continue
		}
		// One that none of its `:grant` permissions reaches would hand nothing on, so the actor's
		// power to grant it would go unchecked, while the listing kept it from being deleted. One the
		// role lists as stored, and hands on nowhere there already, as one narrowed since, it keeps:
		// renaming the role needs only the power to define it.
		listedWas := listed
		if id == r.ID {
			listedWas = was
		}
		if !existed || !slices.Contains(was.GrantableRoles, id) || a.lets(was, listedWas) {
			return authority{}, roleRead{}, fmt.Errorf("%w: role %q: grantable role %q can be granted on no type of the role's `:grant` permissions", ErrInvalid, r.ID, id)
		}
	}
	seen := newChecked()
	// A definition never ends, so what the actor holds only until a time can't stand in.
	if p, by, ok := a.holdsRole(au, *r, r.ResourceTypes, "", time.Time{}, seen); !ok {
		reason := refusalBy(by, "define "+string(r.ID), p, fmt.Sprintf("the actor can't define %s without holding %s here", r.ID, p))
		return authority{}, roleRead{}, cmp.Or(cs.failed(), error(&DeniedError{Permission: p, Scope: scope, Reason: reason}))
	}
	// A role that lists r lets its holders grant r as it will be wherever it can be granted, a
	// power its definer never had to have if r gave less or couldn't be granted there: the
	// actor must have it, unconditionally, as those holders may.
	for _, id := range slices.Sorted(maps.Keys(au.roles.custom)) {
		lister := au.roles.custom[id]
		if id == r.ID || !slices.Contains(lister.GrantableRoles, r.ID) {
			continue
		}
		for _, p := range lister.Permissions {
			t, _ := p.parts()
			if !p.changesGrants() || !a.grantableOn(*r, t) {
				continue
			}
			if missing, by, ok := a.mayGrant(au, au.under(t, "", time.Time{}), t, *r, "", time.Time{}, seen); !ok {
				reason := refusalBy(by, "define "+string(r.ID), missing, fmt.Sprintf("the actor can't define %s, which %s lists, without the power to grant it on a %s", r.ID, id, t))
				return authority{}, roleRead{}, cmp.Or(cs.failed(), error(&DeniedError{Permission: missing, Scope: scope, Reason: reason}))
			}
		}
	}
	if err := cs.failed(); err != nil {
		return authority{}, roleRead{}, err
	}
	return au, read, nil
}

// lets reports whether the holders of a role defined as r may grant listed through it, as
// holdsRole reads it: by a `<type>:grant` it gives on a type it is for, which listed can be granted
// on.
func (a *Authorizer) lets(r, listed RoleDefinition) bool {
	return slices.ContainsFunc(r.Permissions, func(p Permission) bool {
		t, _ := p.parts()
		return p.changesGrants() && r.GrantableOn(t) && a.grantableOn(listed, t)
	})
}

// privileged reports whether a custom role gives a permission on a type that only privileged
// built-in roles give it on: whether its types are those each permission is unprivileged on, read
// a permission at a time, as a role can give a thousand on as many types, and a read derive hundreds.
func (a *Authorizer) privileged(r RoleDefinition) bool {
	if len(r.Permissions) == 0 {
		return false
	}
	var types typeSet
	for _, t := range r.ResourceTypes {
		bit, ok := a.typeBits[t]
		if !ok {
			return true
		}
		types = types.with(bit)
	}
	return slices.ContainsFunc(r.Permissions, func(p Permission) bool { return !types.within(a.unprivilegedOn[p]) })
}

// CustomRoles lists a tenant's custom roles, by id.
func (a *Authorizer) CustomRoles(ctx context.Context, tenant string) (_ []RoleDefinition, err error) {
	defer conflicting(&err)
	if !validID(tenant) {
		return nil, fmt.Errorf("%w: no tenant", ErrInvalid)
	}
	return a.customRoles(ctx, a.db, tenant)
}

// customRoles reads, on q, every custom role of a tenant, by the tenant, with sequential scans off
// (queryIndexed), for a call that lists or manages them all: MaxCustomRoles bounds them.
func (a *Authorizer) customRoles(ctx context.Context, q DB, tenant string) ([]RoleDefinition, error) {
	rows, err := a.queryIndexed(ctx, q, `SELECT `+roleColumns+` FROM `+everyCustomRole+` ORDER BY id`, tenant)
	if err != nil {
		return nil, err
	}
	roles, err := collectRoles(rows)
	return a.current(roles), err
}

// current reads stored definitions as the catalog has them now, so a catalog change binds
// custom roles defined before it: they give only permissions and types the catalog still has,
// are public only while every permission they give is one an unprivileged role gives, and are
// privileged when they give what only privileged roles do, or change access, as every role that
// lists grantable roles does. The stored flag counts for nothing: it can stand for a catalog
// since changed. One stored for another type than the tenant too gives no label value or power to
// release, as SetRole refuses to define (checkCustom), though one defined before its dimension was
// declared can be: given below the tenant, a value would be decided by grants a check of it doesn't
// read, so Authorize and Permissions could disagree. It is privileged and public as it is whole.
func (a *Authorizer) current(roles []RoleDefinition) []RoleDefinition {
	derivingRoles(len(roles))
	for i, r := range roles {
		alone := forTenantAlone(r.ResourceTypes)
		r.Permissions = slices.DeleteFunc(r.Permissions, func(p Permission) bool { return !a.permissions[p] })
		r.ResourceTypes = slices.DeleteFunc(r.ResourceTypes, func(t string) bool { return !a.types[t] })
		r.Privileged = a.privileged(r) || r.managesAccess()
		r.Public = r.Public && !r.Privileged
		if !alone {
			r.Permissions = slices.DeleteFunc(r.Permissions, a.labelPermission)
		}
		roles[i] = r
	}
	return roles
}

// derivingRoles runs as current derives n custom roles, as a test counts how many a call reads.
var derivingRoles = func(n int) {}

// forTenantAlone reports whether a custom role's stored types are the tenant's alone, as
// tenantAloneSQL tests them.
func forTenantAlone(types []string) bool {
	return len(types) > 0 && !slices.ContainsFunc(types, func(t string) bool { return t != TenantScope })
}

// tenantAloneSQL is SQL for whether a custom role's stored types, col, are the tenant's alone, of
// which current reads a role giving label values or powers to release only where they are.
func tenantAloneSQL(col string) string {
	return fmt.Sprintf(`(%[1]s OPERATOR(pg_catalog.<@) ARRAY['%[2]s'] AND '%[2]s' = ANY(%[1]s))`, col, TenantScope)
}

// customGives reports whether a custom role can give p on a resource type: only a permission
// and a type the catalog has, so a search skips custom roles for any other.
func (a *Authorizer) customGives(p Permission, resourceType string) bool {
	return a.permissions[p] && a.types[resourceType]
}

// Roles lists the roles that can be granted on a scope type in a tenant: the built-in ones in
// catalog order, then the tenant's custom ones by id.
func (a *Authorizer) Roles(ctx context.Context, tenant, scopeType string) ([]RoleDefinition, error) {
	custom, err := a.CustomRoles(ctx, tenant)
	if err != nil {
		return nil, err
	}
	return a.rolesIn(scopeType, custom), nil
}

func (a *Authorizer) rolesIn(scopeType string, custom []RoleDefinition) []RoleDefinition {
	roles := a.BuiltinRoles(scopeType)
	for _, r := range custom {
		if a.grantableOn(r, scopeType) {
			roles = append(roles, r)
		}
	}
	return roles
}
