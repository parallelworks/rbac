package rbac

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// InvalidError is a binding a change can't make, with why.
type InvalidError struct {
	Binding Binding
	Reason  string
	// Err is the host's refusal, from Config.ValidateGrant, which the InvalidError wraps so that
	// errors.Is and errors.As find the host's own errors in it; nil for the package's own.
	Err error
}

func (e *InvalidError) Error() string {
	return fmt.Sprintf("rbac: %s for %s: %s", e.Binding.Role, e.Binding.Principal.key(), e.Reason)
}

// Is makes an InvalidError match ErrInvalid.
func (e *InvalidError) Is(target error) bool { return target == ErrInvalid }

func (e *InvalidError) Unwrap() error { return e.Err }

// Apply changes the grants on one scope, on, in one transaction, as actor:
//
//   - the actor needs `<on's type>:grant` there (through on, an ancestor or the tenant), and no
//     constraint, nor deny on the path, may remove it, nor on's label (Resource.Labels) refuse it;
//   - through a role with GrantableRoles, the actor may grant and revoke only those roles, and
//     needn't hold their permissions;
//   - through any other role, the actor may grant a role only by holding everything it gives
//     there, none of it removed by a deny on the path or a constraint, for every type the grant
//     reaches, and may revoke any. A role's power to change grants is part of what it gives: one
//     with GrantableRoles needs the power to grant each its holders could, and one without, the
//     unlimited power to change grants on its type;
//   - a conditional power to change grants holds only where its condition does, and what the
//     actor hands on, permissions and power alike, it holds unconditionally or under the
//     condition the grant has: a role a conditional grant lists is granted only under its
//     condition;
//   - what the actor hands on, permissions and power alike, it holds until the grant ends: what
//     it holds only through grants that end, as an activation, or through a membership of the
//     tenant or a place in a group that ends, it grants ending no later than the last of them,
//     never for good, and what it holds only while such a membership or place exempts it from a
//     deny binding it, no later than the last of those; a role a role it holds lists, it grants
//     without holding, so for as long as it likes;
//   - a role that gives a `:grant` or `:deny` permission, DefineRoles, ManageGroups or
//     GroupMembers can't be granted to a tenant's members or the public, and only a role marked
//     Public can be granted to the public;
//   - a group granted a role, or one a role is granted on, is one of the tenant's: what a grant
//     naming one that doesn't exist gave would pass to a group made later with its id.
//
// Anonymous subjects change nothing. A grant outlives the actor's power to change grants:
// revoking that power leaves the grants the actor made, as in cloud IAM, so a power held for a
// while, as one activated, grants for good what the actor holds for good, and the roles a role it
// holds lists, to the actor too. Time-limit roles that list none.
//
// Bindings are checked only once the actor may make the change, so a refused actor learns
// nothing about principals. A conditional grant that leaves the conditions a check reads together
// on the scope, an identity's grants' or those of the grants that reach many, costing more than it
// may spend on them is invalid (Condition). Every invalid binding is reported at once, joined; an
// error from Config.ValidateGrant that isn't ErrInvalid fails the change as it is. Constraints and
// Config.ValidateGrant run before the transaction, on what the Authorizer runs on;
// Config.OnChange runs in it with the grants that changed.
func (a *Authorizer) Apply(ctx context.Context, actor Subject, on Resource, c Change) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, on.Tenant, actor.Principal, "Apply")
	defer conflicting(&err)
	if err := a.check(on); err != nil {
		return err
	}
	if err := a.subject(actor); err != nil {
		return err
	}
	scope := on.Scope()
	grants, revokes := dedupe(c)
	if len(grants)+len(revokes) == 0 {
		return nil
	}
	if len(grants)+len(revokes) > MaxBindings {
		return fmt.Errorf("%w: a change grants and revokes at most %d bindings", ErrInvalid, MaxBindings)
	}
	if err := conditionsWithin(grants, Binding.expression); err != nil {
		return err
	}
	for _, b := range grants {
		if b.Source == SourceActivation {
			return &InvalidError{Binding: b, Reason: "only Activate grants from " + SourceActivation}
		}
	}
	return a.change(ctx, actor, on, "Apply", ViaApply, grants, revokes, nil, nil, func(tx pgx.Tx) (ChangeEvent, gains, error) {
		// Read before the change's revokes too, so one moving a condition from a grant it revokes to
		// one it grants adds none.
		stored := scopeGrants(scope, grants)
		before, err := a.conditionsBefore(ctx, tx, on.Tenant, stored)
		if err != nil {
			return ChangeEvent{}, gains{}, err
		}
		revoked, err := a.revoke(ctx, tx, on.Tenant, scope, revokes, grants)
		if err != nil {
			return ChangeEvent{}, gains{}, err
		}
		// A revoke by ID removes a grant from any source: refusing one from a source the host owns
		// rolls the removal back.
		var owned []error
		for _, g := range revoked {
			if a.owned[g.Source] {
				owned = append(owned, ownedRevoke(g.Binding))
			}
		}
		if err := errors.Join(owned...); err != nil {
			return ChangeEvent{}, gains{}, err
		}
		granted, rewrote, err := a.upsert(ctx, tx, on.Tenant, actor.Principal, stored, before)
		return ChangeEvent{Granted: granted, Revoked: revoked}, gains{rewrote: rewrote}, err
	})
}

// ownedRevoke refuses revoking a grant from a source the host owns, which only DeleteGrants removes.
func ownedRevoke(b Binding) error {
	return &InvalidError{Binding: b, Reason: "only the host revokes from " + b.Source + ", through DeleteGrants"}
}

// change makes a change to the grants on one scope as actor, or to eligibilities, which are
// grants to come, with Apply's checks before its transaction and again under its locks, and
// then write. how is the call that makes it, named are the principals it names besides its
// bindings', such as an eligibility's approvers, and check is what else the change needs, run
// once the actor may make it.
func (a *Authorizer) change(ctx context.Context, actor Subject, on Resource, how string, via Via, grants, revokes []Binding,
	named []Principal, check func() error, write func(pgx.Tx) (ChangeEvent, gains, error),
) error {
	scope := on.Scope()
	handed := grants
	if via == ViaEligibility {
		handed = make([]Binding, len(grants))
		for i, b := range grants {
			handed[i] = handedOn(b)
		}
	}
	au, cs, err := a.mayChangeGrants(ctx, actor, on, handed, revokes)
	if err != nil {
		return err
	}
	if check != nil {
		if err := check(); err != nil {
			return err
		}
	}
	stand, err := a.stand(ctx, a.db, on.Tenant, bindingPrincipals(grants))
	if err != nil {
		return err
	}
	if err := a.validate(ctx, au.roles, actor, via, on.Tenant, scope, grants, revokes); err != nil {
		return err
	}
	return a.inTxGaining(ctx, on.Tenant, actor.Principal, how, func(tx pgx.Tx) (ChangeEvent, gains, error) {
		// One change to a scope at a time, so two changes can't deadlock on its rows.
		principals := map[string]bool{}
		for _, b := range slices.Concat(grants, revokes) {
			principals[b.Principal.key()] = true
		}
		groups := groupKeys(slices.Concat(bindingPrincipals(grants), named))
		for _, k := range groups {
			principals[k] = true
		}
		if err := lockAll(ctx, tx, on.Tenant, []string{scope.Key()}, slices.Collect(maps.Keys(principals))); err != nil {
			return ChangeEvent{}, gains{}, err
		}
		hold := holdRevoked
		if via == ViaEligibility {
			hold = holdEligible
		}
		if err := hold(ctx, tx, on.Tenant, scope, revokes, grants); err != nil {
			return ChangeEvent{}, gains{}, err
		}
		exist := groups
		if len(grants) > 0 {
			exist = slices.Concat(groups, groupScopes([]Scope{scope}))
		}
		if err := groupsExist(ctx, tx, on.Tenant, exist); err != nil {
			return ChangeEvent{}, gains{}, err
		}
		if err := a.stillStanding(ctx, tx, on.Tenant, stand); err != nil {
			return ChangeEvent{}, gains{}, err
		}
		// Decided again in the transaction, so the actor's access, its label values and the roles
		// are read as the change is made: a custom role deleted or redefined since is granted only as
		// it is now. The constraints aren't asked again, as hooks run outside it.
		cs.seal()
		now, err := a.grantsAllowed(ctx, tx, actor, on, handed, revokes, cs, nil, nil)
		if err != nil {
			return ChangeEvent{}, gains{}, err
		}
		var bad []error
		for _, b := range grants {
			bad = append(bad, a.checkBinding(now.roles, on.Tenant, scope, b, a.cfg.Now())...)
		}
		if err := errors.Join(bad...); err != nil {
			return ChangeEvent{}, gains{}, err
		}
		if err := redefinedSince(au.roles, now.roles, roleIDs(grants)); err != nil {
			return ChangeEvent{}, gains{}, err
		}
		return write(tx)
	})
}

// standing is what a host's answer about grants to principals rests on, as the package keeps it:
// each identity's membership of the tenant, and the identities in each group with theirs. It is
// read before the host is asked, and again under the change's locks, which a change to it takes
// too, so a change made between them is tried again rather than made on an answer about another
// state: as a grant to an identity that has left the tenant, or to a group a guest joined
// meanwhile, of a role the host refuses guests. The memberships of a group's members are read
// with it, but their changes take the member's lock alone.
type standing struct {
	principals []Principal
	// by is, for each identity and group, its identities' memberships, each `principal=membership`:
	// an element, not a line, as an identity's id can hold a newline, and no membership an '='.
	by map[string][]string
}

// standSQL is stand's statement: tenant $1, identities' keys $2, groups' ids $3, now $4. Groups
// are read in it, as a group can have many members; an end as seconds since the epoch, which read
// the same whatever the session's time zone. The planner can't tell how many the groups reach, so
// the memberships are read by the keys they reach, as one array, into one object each is looked
// up in: joined on the key alone, a change would read every membership in the tenant to find a
// few; a lookup for each would cost it as if it read them all, past JIT's thresholds; and joined
// to the memberships the array finds, which the planner counts as ten, a nested loop would compare
// each member with every one of them. With no group named, the groups' members are planned out:
// the planner would cost them by the tenant's largest groups, past JIT's thresholds in a large
// tenant. Only memberships in force at now count, suspended and guests' too, and a group's
// identities only while theirs is, as Members lists them: one whose membership has ended has left
// the tenant and every group, whether or not DeleteExpired has removed it and its places yet, so
// its removal meanwhile, which changes nothing the host could read, doesn't have the change tried
// again. An identity named itself stands as having no membership then.
var standSQL = `
	WITH RECURSIVE ` + insideSQL("$3", "$4", "NULL", false) + `, of(root, principal) AS (
	  SELECT 'group:' || root, principal FROM inside WHERE $3::text[] IS NOT NULL
	  UNION SELECT p, p FROM pg_catalog.unnest($2::text[]) AS p
	), held(m) AS (
	  SELECT pg_catalog.jsonb_object_agg(principal, guest::text || ' ' || suspended::text || ' ' ||
	    coalesce(extract(epoch FROM expires_at)::text, ''))
	  FROM rbac_memberships WHERE tenant = $1 AND principal = ANY(ARRAY(SELECT principal FROM of))
	    AND (expires_at IS NULL OR expires_at > $4)
	)
	SELECT o.root, pg_catalog.array_agg(o.principal || '=' || coalesce((SELECT m FROM held) ->> o.principal, '') ORDER BY o.principal)
	FROM of o WHERE o.root = o.principal OR (SELECT m FROM held) ->> o.principal IS NOT NULL
	GROUP BY o.root`

// stand reads the standing of principals in a tenant on q.
func (a *Authorizer) stand(ctx context.Context, q DB, tenant string, principals []Principal) (standing, error) {
	s := standing{principals: principals}
	var identities, groups []string
	for _, p := range principals {
		switch {
		// Neither the broad nor one whose id is no id is anyone's member: a change refuses the
		// latter.
		case p.broad() || !validID(p.ID):
		case p.Kind == Group:
			groups = append(groups, p.ID)
		default:
			identities = append(identities, p.key())
		}
	}
	if len(identities)+len(groups) == 0 {
		return s, nil
	}
	s.by = map[string][]string{}
	var root string
	var members []string
	err := a.byIndexes(ctx, q, stmt(func(rows pgx.Rows) error {
		_, err := pgx.ForEachRow(rows, []any{&root, &members}, func() error {
			s.by[root] = members
			return nil
		})
		return err
	}, standSQL, tenant, identities, groups, a.cfg.Now()))
	return s, err
}

// stillStanding refuses, under a change's locks, a change whose principals' standing has changed
// since the host was asked about it.
func (a *Authorizer) stillStanding(ctx context.Context, tx pgx.Tx, tenant string, was standing) error {
	now, err := a.stand(ctx, tx, tenant, was.principals)
	if err != nil {
		return err
	}
	if !maps.EqualFunc(now.by, was.by, slices.Equal) {
		return fmt.Errorf("%w: a membership the host was asked about changed while this change waited for it; try again", ErrConflict)
	}
	return nil
}

// mayChangeGrants checks, before a change's transaction, that actor may make grants and revokes on on: it
// holds the power to change grants there, which on's label takes too, not stopped by a constraint,
// and may hand each on. It returns that authority and the constraints it asked, which the
// transaction reads back rather than ask again.
func (a *Authorizer) mayChangeGrants(ctx context.Context, actor Subject, on Resource, grants, revokes []Binding) (authority, *constrained, error) {
	cs := a.constrain(ctx, actor, on)
	au, err := a.grantsAllowed(ctx, a.db, actor, on, grants, revokes, cs, nil, nil)
	return au, cs, err
}

// grantsAllowed is what a change to the grants on on checks, Apply's and one to members' alike:
// before its transaction, the constraints on changing them, asked through cs, then on's label and
// what the actor holds there, as mayChangeBy decides; and once cs is sealed, under its locks, what
// it holds and the label again. What it holds is read on q, or is au, where read already, and its
// label values are decided by that read, asking the constraints through labels, or where nil, cs on
// the tenant. It returns the authority it decided by.
func (a *Authorizer) grantsAllowed(ctx context.Context, q DB, actor Subject, on Resource, grants, revokes []Binding, cs, labels *constrained,
	au *authority,
) (authority, error) {
	if !cs.sealed {
		if err := a.changing(actor, on, cs); err != nil {
			return authority{}, err
		}
	}
	held, err := a.authorityOr(ctx, q, actor, on, roleIDs(grants), au)
	if err != nil {
		return authority{}, err
	}
	checkLabel := func() error { return a.labelAllows(ctx, q, on, cs, labels, GrantPermission(on.Type), held.values) }
	if !cs.sealed {
		if err := checkLabel(); err != nil {
			return authority{}, err
		}
	}
	held.constrained = cs
	if err := a.mayChangeBy(held, on, grants, revokes); err != nil {
		return authority{}, err
	}
	if cs.sealed {
		if err := checkLabel(); err != nil {
			return authority{}, err
		}
	}
	return held, nil
}

// authorityOr is au, the actor's authority on on read already, or where nil, read on q.
func (a *Authorizer) authorityOr(ctx context.Context, q DB, actor Subject, on Resource, roles []Role, au *authority) (authority, error) {
	if au != nil {
		return *au, nil
	}
	return a.authorityOn(ctx, q, actor, on, roles)
}

// labelAllows refuses, as a DeniedError of p, a change on a scope whose label the actor's holding
// doesn't satisfy, decided by values, read with its authority there, of the values the label asks
// about, or where nil read on q the first time in each phase (constrained.holding), asking the
// constraints about its values through labels, or where nil, through cs on the tenant: before the
// change's transaction, and again under its locks, which reads their answers back, of the same
// label.
func (a *Authorizer) labelAllows(ctx context.Context, q DB, on Resource, cs, labels *constrained, p Permission, values *valuesRead) error {
	if !on.Labels.asks() {
		return nil
	}
	if labels == nil {
		labels = cs.ofTenant()
	}
	held, err := labels.holdingFor(ctx, q, values, on.Labels)
	if err != nil {
		return err
	}
	if dim := held.Unsatisfied(on.Labels); dim != "" {
		return &DeniedError{Permission: p, Scope: on.Scope(), Reason: labelRefusal(dim)}
	}
	return nil
}

// changing refuses a change to grants on a scope of a type the host doesn't have, as a typo no
// actor could hold `<type>:grant` on, by an anonymous actor, or one a constraint on
// `<type>:grant` stops. The constraints run outside the transaction: one that queries the pool
// while the transaction holds a connection can wait forever on a busy pool. Asked through cs, so
// handing on that power on the same scope reads the answer rather than asking again.
func (a *Authorizer) changing(actor Subject, on Resource, cs *constrained) error {
	if err := a.scopeOf(on); err != nil {
		return err
	}
	manage := GrantPermission(on.Type)
	if actor.Principal == (Principal{}) {
		return &DeniedError{Permission: manage, Scope: on.Scope(), Reason: "an anonymous subject changes nothing"}
	}
	if cs.removes(manage, on.Type) {
		return cmp.Or(cs.failed(), error(&DeniedError{Permission: manage, Scope: on.Scope(), Reason: "removed by " + cs.removedBy(manage, on.Type)}))
	}
	return nil
}

// A change takes its tenant's lock shared, then the lock of each scope and of each principal
// whose grants it changes, in order; deleting a tenant takes the tenant's lock alone. So two
// changes to the same rows run in turn. A change that also changes rows it doesn't lock, as
// deleting groups or a principal changes denies and eligibilities on other scopes and
// SetMemberships removes an ended membership's places in groups, can still deadlock with another
// change: PostgreSQL ends one, which matches ErrConflict. The locks last until the transaction
// ends. Advisory locks span the database, so their names name the schema holding the tables, as
// the session's statements reach them: another application's grants are in a schema of their own.
// Not current_schema(), the first in the search_path that exists, which two sessions reaching the
// same tables through paths that differ before it name apart, so their changes would never wait
// for each other. The schema and the tenant go first with their lengths, as each may hold '/', so
// no two locks have one name (lockName).
//
// A key is the first 8 bytes of the SHA-256 of its lock's name (lockKey), computed in Go, as the
// package's cryptography is the standard library's: finding a name whose key is another's takes
// some 2^64 hashes. PostgreSQL's hashtextextended, which keyed them before, can be inverted, so a
// tenant's admin could name a group, in a millisecond, whose lock was another tenant's, and hold
// every change there back while changing it. A lock no id names, a tenant's own, its exclusive
// values', its nesting's or Migrate's, takes its key as two int4 keys, which PostgreSQL holds apart
// from every bigint key, as a scope's or a principal's lock takes: so no id an actor chooses
// reaches one, however the hash fares.

// tenantsOfIdentity is the statement DeletePrincipalEverywhere reads up to $2 of the tenants an
// identity, $1, is in by. A constant, so the test that commits a change as it is sent names it as
// it is, not text it once held.
const tenantsOfIdentity = `SELECT tenant FROM rbac_grants WHERE principal = $1
	UNION SELECT tenant FROM rbac_eligibilities WHERE principal = $1
	UNION SELECT tenant FROM rbac_memberships WHERE principal = $1
	UNION (SELECT tenant FROM rbac_members WHERE principal = ANY(ARRAY[$1::text]) ORDER BY principal, tenant)
	UNION SELECT tenant FROM rbac_eligibilities WHERE ctid >= '(0,0)' AND approvers OPERATOR(pg_catalog.@>) ARRAY[$1::text]
	UNION SELECT tenant FROM rbac_denies WHERE ctid >= '(0,0)' AND exempt OPERATOR(pg_catalog.@>) ARRAY[$1::text] ORDER BY tenant LIMIT $2`

// lockName is the name of a tenant's lock of a kind on key, in the tables of schema, key empty for
// a lock no id names, and tenant too for Migrate's.
func lockName(schema, kind, tenant, key string) string {
	return strconv.Itoa(len(schema)) + ":" + schema + "/rbac/" + kind + "/" + strconv.Itoa(len(tenant)) + ":" + tenant + "/" + key
}

// lockKey is the key of the lock named name.
func lockKey(name string) int64 {
	sum := sha256.Sum256([]byte(name))
	return int64(binary.BigEndian.Uint64(sum[:8])) //nolint:gosec // G115: a key is the hash's 64 bits, whatever its sign
}

// advisory is a tenant's lock of a kind on key, as lockName names it, shared or not.
type advisory struct {
	kind, tenant, key string
	shared            bool
}

// taking is the statement that takes l in the tables of schema, and its arguments: on no key, by
// two int4 keys, which no lock on a key takes.
func (l advisory) taking(schema string) (string, []any) {
	take := "pg_catalog.pg_advisory_xact_lock"
	if l.shared {
		take += "_shared"
	}
	k := lockKey(lockName(schema, l.kind, l.tenant, l.key))
	if l.key == "" {
		return "SELECT " + take + "($1, $2)", []any{int32(k >> 32), int32(k)} //nolint:gosec // G115: the key's high and low 32 bits
	}
	return "SELECT " + take + "($1)", []any{k}
}

// tablesSchema is the schema holding the tables a statement reaches.
const tablesSchema = `(SELECT n.nspname FROM pg_catalog.pg_class c
	JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = 'rbac_grants'::pg_catalog.regclass::pg_catalog.oid)`

// lockSchema is the schema the last locks were taken in, which the next are taken in first: a
// process's changes nearly all reach the tables in one schema, which they so name without a round
// trip to read it first. Each lock is taken only where its statement finds the tables in that
// schema, and returns a row where it does: unless every one did, the change takes them all again,
// named by the schema the batch's first statement read. Not by that read alone, as a schema
// renamed while the batch waits for a lock has the statements after it take none.
var lockSchema atomic.Pointer[string]

// takeLocks takes locks, in order, in the schema holding the tables tx reaches.
func takeLocks(ctx context.Context, tx pgx.Tx, locks ...advisory) error {
	guess := lockSchema.Load()
	b := &pgx.Batch{}
	// The schema's name as UTF-8 bytes, read and compared as bytea, which no client_encoding
	// converts: these statements set none, and a host's DB wrapper can set another before each, in
	// which a name read as text would key another lock than a session in UTF8 takes for the same
	// tables, so their changes would never wait for each other.
	named := `pg_catalog.convert_to(` + tablesSchema + `, 'UTF8')`
	b.Queue(`SELECT pg_catalog.current_setting('transaction_isolation'), ` + named)
	taken := 0
	if guess != nil {
		for _, l := range locks {
			sql, args := l.taking(*guess)
			b.Queue(sql+` WHERE `+named+` = $`+strconv.Itoa(len(args)+1), append(args, []byte(*guess))...).Exec(func(tag pgconn.CommandTag) error {
				taken += int(tag.RowsAffected())
				return nil
			})
		}
	}
	var name []byte
	if err := locked(tx.SendBatch(ctx, b), &name); err != nil {
		return err
	}
	if guess != nil && taken == len(locks) {
		return nil
	}
	schema := string(name)
	lockSchema.Store(&schema)
	b = &pgx.Batch{}
	for _, l := range locks {
		sql, args := l.taking(schema)
		b.Queue(sql, args...)
	}
	return tx.SendBatch(ctx, b).Close()
}

// maxLocks is how many scopes and principals a change locks one by one; a larger one locks the
// tenant, rather than fill PostgreSQL's lock table, which every session shares.
const maxLocks = 64

func lock(ctx context.Context, tx pgx.Tx, tenant string, scopes, principals []string) error {
	locks := []advisory{{kind: "tenant", tenant: tenant, shared: true}}
	for _, s := range slices.Compact(slices.Sorted(slices.Values(scopes))) {
		l := advisory{kind: "scope", tenant: tenant, key: s}
		if s == nestingKey {
			l = advisory{kind: "nesting", tenant: tenant}
		}
		locks = append(locks, l)
	}
	for _, p := range slices.Compact(slices.Sorted(slices.Values(principals))) {
		locks = append(locks, advisory{kind: "principal", tenant: tenant, key: p})
	}
	return takeLocks(ctx, tx, locks...)
}

// lockAll locks scopes and principals one by one, or past maxLocks the tenant.
func lockAll(ctx context.Context, tx pgx.Tx, tenant string, scopes, principals []string) error {
	if len(scopes)+len(principals) > maxLocks {
		return lockTenant(ctx, tx, tenant)
	}
	return lock(ctx, tx, tenant, scopes, principals)
}

func lockTenant(ctx context.Context, tx pgx.Tx, tenant string) error {
	return takeLocks(ctx, tx, advisory{kind: "tenant", tenant: tenant})
}

// locked reads a lock batch, whose first query is the transaction's isolation, then what more it
// reads into also, and refuses a change stricter than READ COMMITTED: its snapshot can predate the
// locks, so its checks could read grants as they were before a change the locks waited for.
func locked(br pgx.BatchResults, also ...any) error {
	var level string
	if err := br.QueryRow().Scan(append([]any{&level}, also...)...); err != nil {
		_ = br.Close()
		return err
	}
	if err := br.Close(); err != nil {
		return err
	}
	return readCommitted("a change", level)
}

// readCommitted refuses, for what, a transaction at any level but READ COMMITTED.
func readCommitted(what, level string) error {
	if level != "read committed" {
		return fmt.Errorf("rbac: %s runs at READ COMMITTED, not %s", what, strings.ToUpper(level))
	}
	return nil
}

// Import stores grants as actor without the checks Apply makes of an actor, for migrations,
// seeding, restores and the host's own grants: give whoever creates a resource or container a
// role on it, in the same transaction through WithTx. actor is who the grants are recorded as
// made by, such as the creator or the host's own service account. Each grant is still
// validated, and Config.ValidateGrant asked about it, via ViaImport, and their conditions are
// bounded as Apply bounds them. Grants from SourceActivation are refused, as only Activate makes
// them: a restore leaves them out.
func (a *Authorizer) Import(ctx context.Context, actor Principal, tenant string, grants []Grant) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor, "Import")
	defer conflicting(&err)
	if !validID(tenant) {
		return fmt.Errorf("%w: no tenant", ErrInvalid)
	}
	if err := a.identity(actor); err != nil {
		return err
	}
	if len(grants) == 0 {
		return nil
	}
	if len(grants) > MaxBindings {
		return fmt.Errorf("%w: an import stores at most %d grants", ErrInvalid, MaxBindings)
	}
	if err := conditionsWithin(grants, Grant.expression); err != nil {
		return err
	}
	grants = slices.Clone(grants)
	var conditions []error
	checked := map[string]error{}
	for i := range grants {
		if err := ctx.Err(); err != nil {
			return err
		}
		grants[i].ExpiresAt = stored(grants[i].ExpiresAt)
		conditions = append(conditions, a.checkCondition(checked, grants[i].Binding)...)
		if grants[i].Source == SourceActivation {
			conditions = append(conditions, &InvalidError{Binding: grants[i].Binding, Reason: "only Activate grants from " + SourceActivation})
		}
	}
	check := func(q DB, errs ...error) (book, error) {
		roles, err := a.book(ctx, q, tenant, roleIDs(grants))
		if err != nil {
			return book{}, err
		}
		for _, g := range grants {
			if !g.Scope.in(tenant) {
				errs = append(errs, &InvalidError{Binding: g.Binding, Reason: fmt.Sprintf("scope %q is not valid", g.Scope.Key())})
				continue
			}
			errs = append(errs, a.checkBinding(roles, tenant, g.Scope, g.Binding, a.cfg.Now())...)
		}
		return roles, errors.Join(errs...)
	}
	roles, err := check(a.db, conditions...)
	if err != nil {
		return err
	}
	named := make([]Principal, len(grants))
	for i, g := range grants {
		named[i] = g.Principal
	}
	stand, err := a.stand(ctx, a.db, tenant, named)
	if err != nil {
		return err
	}
	var refused []error
	for _, g := range grants {
		bad, err := a.allowed(ctx, roles, Subject{Principal: actor}, ViaImport, tenant, g.Scope, g.Binding)
		if err != nil {
			return err
		}
		refused = append(refused, bad...)
	}
	if err := errors.Join(refused...); err != nil {
		return err
	}
	scopes, principals := map[string]bool{}, map[string]bool{}
	on := make([]Scope, len(grants))
	for i, g := range grants {
		scopes[g.Scope.Key()] = true
		principals[g.Principal.key()] = true
		on[i] = g.Scope
	}
	return a.inTxGaining(ctx, tenant, actor, "Import", func(tx pgx.Tx) (ChangeEvent, gains, error) {
		if err := lockAll(ctx, tx, tenant, slices.Collect(maps.Keys(scopes)), slices.Collect(maps.Keys(principals))); err != nil {
			return ChangeEvent{}, gains{}, err
		}
		if err := holdGrantedAgain(ctx, tx, tenant, grants); err != nil {
			return ChangeEvent{}, gains{}, err
		}
		if err := groupsExist(ctx, tx, tenant, slices.Concat(groupKeys(named), groupScopes(on))); err != nil {
			return ChangeEvent{}, gains{}, err
		}
		if err := a.stillStanding(ctx, tx, tenant, stand); err != nil {
			return ChangeEvent{}, gains{}, err
		}
		// Again under the locks, so a custom role deleted since isn't granted, nor one redefined
		// since the host was asked about it.
		now, err := check(tx)
		if err != nil {
			return ChangeEvent{}, gains{}, err
		}
		if err := redefinedSince(roles, now, roleIDs(grants)); err != nil {
			return ChangeEvent{}, gains{}, err
		}
		before, err := a.conditionsBefore(ctx, tx, tenant, grants)
		if err != nil {
			return ChangeEvent{}, gains{}, err
		}
		granted, rewrote, err := a.upsert(ctx, tx, tenant, actor, grants, before)
		return ChangeEvent{Granted: granted}, gains{rewrote: rewrote}, err
	})
}

// dedupe drops repeated bindings: of grants that are one grant, it keeps the last, whose note is
// the one stored. What is left keeps the order given, as errors report it.
func dedupe(c Change) (grants, revokes []Binding) {
	granted := map[grantKey]bool{}
	for _, b := range slices.Backward(c.Grant) {
		b.ExpiresAt = stored(b.ExpiresAt)
		if k := keyOf(b); !granted[k] {
			granted[k] = true
			grants = append(grants, b)
		}
	}
	slices.Reverse(grants)
	type revoke struct {
		role       Role
		p          Principal
		source, id string
	}
	revoked := map[revoke]bool{}
	for _, b := range c.Revoke {
		if k := (revoke{b.Role, b.Principal, b.Source, b.ID}); !revoked[k] {
			revoked[k] = true
			revokes = append(revokes, b)
		}
	}
	return grants, revokes
}

// grantKey is what makes a grant on a scope one grant: its role, principal, source, expiry and
// condition.
type grantKey struct {
	role      Role
	p         Principal
	source    string
	expires   int64
	condition string
}

func keyOf(b Binding) grantKey {
	var expires int64
	if !b.ExpiresAt.IsZero() {
		expires = b.ExpiresAt.UnixMicro()
	}
	return grantKey{b.Role, b.Principal, b.Source, expires, b.Condition.Expression}
}

// validate checks the bindings against the roles grantsAllowed read, and asks the host about each
// grant otherwise valid.
func (a *Authorizer) validate(ctx context.Context, roles book, actor Subject, via Via, tenant string, scope Scope, grants, revokes []Binding) error {
	var errs []error
	now := a.cfg.Now()
	checked := map[string]error{}
	for _, b := range grants {
		// Compiling a condition takes milliseconds, which a canceled change shouldn't go on spending.
		if err := ctx.Err(); err != nil {
			return err
		}
		bad := append(a.checkBinding(roles, tenant, scope, b, now), a.checkCondition(checked, b)...)
		if a.owned[b.Source] {
			bad = append(bad, &InvalidError{Binding: b, Reason: "only the host grants from " + b.Source + ", through Import"})
		}
		if len(bad) == 0 {
			refused, err := a.allowed(ctx, roles, actor, via, tenant, scope, b)
			if err != nil {
				return err
			}
			bad = refused
		}
		errs = append(errs, bad...)
	}
	for _, b := range revokes {
		errs = append(errs, checkRevoke(tenant, b)...)
		// One by ID matches a grant from any source, so Apply checks the grant it removes instead.
		if b.ID == "" && a.owned[b.Source] {
			errs = append(errs, ownedRevoke(b))
		}
	}
	return errors.Join(errs...)
}

// checkRevoke returns why a revoke can't name a grant in a tenant. A role no longer in the
// catalog, or a kind no longer declared, can still be revoked.
func checkRevoke(tenant string, b Binding) []error {
	var errs []error
	if !b.Principal.wellFormed(tenant) {
		errs = append(errs, &InvalidError{Binding: b, Reason: "the principal is not valid"})
	}
	// No grant has no role, so a revoke without one, as by ID alone, would revoke nothing.
	if b.Role == "" {
		errs = append(errs, &InvalidError{Binding: b, Reason: "a revoke names its role, by ID too"})
	}
	if !validText(string(b.Role)) || !validText(b.Source) {
		errs = append(errs, &InvalidError{Binding: b, Reason: "a revoke's role and source are text without NUL"})
	}
	// As revokedSQL reads it, so one that isn't a uuid is refused as invalid rather than failing the
	// change with PostgreSQL's error.
	if b.ID != "" && !uuidText(b.ID) {
		errs = append(errs, &InvalidError{Binding: b, Reason: "a revoke's ID is a grant's, a uuid"})
	}
	return errs
}

// uuidText reports whether PostgreSQL's uuid input reads s: 32 hex digits in either case, with a
// hyphen after any group of four but the last, braced or not.
func uuidText(s string) bool {
	if inner, braced := strings.CutPrefix(s, "{"); braced {
		var closed bool
		if s, closed = strings.CutSuffix(inner, "}"); !closed {
			return false
		}
	}
	digits := 0
	for i := range len(s) {
		switch c := s[i]; {
		case '0' <= c && c <= '9', 'a' <= c && c <= 'f', 'A' <= c && c <= 'F':
			digits++
		case c != '-' || digits%4 != 0 || digits == 0 || digits == 32 || s[i-1] == '-':
			return false
		}
	}
	return digits == 32
}

// allowed asks Config.ValidateGrant about a grant, and returns why it refused, or the error that
// fails the change.
func (a *Authorizer) allowed(ctx context.Context, roles book, actor Subject, via Via, tenant string, scope Scope, b Binding) ([]error, error) {
	role, _ := roles.role(b.Role)
	// A copy of the actor, as a constraint is given, so a hook writing to its attributes changes
	// nothing the change's transaction decides again; one for the call, however many grants it asks
	// about. Refused as the power to change grants on the scope, as an activation that can't be made
	// there is. The binding is a value of the hook's own, its expiry in a copy of its zone where
	// that is the host's own (zonedApart).
	var ok bool
	if actor.Attributes, ok = copiedFor(a, validating, actor.Attributes); !ok {
		return nil, uncopied(GrantPermission(scope.Type), scope, "ValidateGrant")
	}
	given := b
	given.ExpiresAt = zonedApart(b.ExpiresAt)
	err := a.cfg.ValidateGrant(ctx, a.db, GrantInput{Tenant: tenant, Scope: scope, Binding: given, Role: role.clone(), Actor: actor, Via: via})
	switch {
	case err == nil:
		return nil, nil
	case matches(err, ErrInvalid):
		return []error{&InvalidError{Binding: b, Reason: hostReason(err), Err: err}}, nil
	}
	return nil, err
}

// hostReason is the host's message for a grant it refused, less the ErrInvalid it wraps, which
// the InvalidError already says, whether before, after or joined; or the reason of an InvalidError
// of its own, which would otherwise name the binding twice, found as errors.As finds it, reading
// the tree as holds does.
func hostReason(err error) string {
	var own *InvalidError
	if found, _ := holds(err, func(e error) bool {
		switch x := e.(type) { //nolint:errorlint // one error of a tree, which holds reads
		case *InvalidError:
			own = x
			return true
		case interface{ As(any) bool }:
			return x.As(&own)
		}
		return false
	}); found {
		return cmp.Or(own.Reason, "refused by the host")
	}
	invalid := ErrInvalid.Error()
	msg := strings.TrimSuffix(strings.TrimSuffix(err.Error(), ": "+invalid), "\n"+invalid)
	if rest, ok := strings.CutPrefix(msg, invalid); ok && (rest == "" || rest[0] == ':' || rest[0] == '\n') {
		msg = strings.TrimLeft(rest, ": \n")
	}
	return cmp.Or(msg, "refused by the host")
}

// identity checks that an actor a call names is an identity: a user or a declared kind.
func (a *Authorizer) identity(actor Principal) error {
	if !a.acts(actor.Kind) || !validID(actor.ID) {
		return fmt.Errorf("%w: the actor is not a user or declared kind with an id of text without NUL of at most %d bytes", ErrInvalid, MaxID)
	}
	return nil
}

// checkBinding returns why a binding can't be granted on a scope in a tenant.
func (a *Authorizer) checkBinding(roles book, tenant string, scope Scope, b Binding, now time.Time) []error {
	var errs []error
	bad := func(reason string) { errs = append(errs, &InvalidError{Binding: b, Reason: reason}) }
	if !a.known(tenant, b.Principal) {
		bad("the principal is not valid")
	}
	def, ok := roles.role(b.Role)
	switch {
	case !ok:
		bad("no such role")
	case !a.grantableOn(def, scope.Type):
		bad(fmt.Sprintf("can't be granted on a %s", scope.Type))
	case b.Principal.broad() && def.managesAccess():
		bad("a role that changes access can't be granted to a tenant's members or the public")
	case b.Principal.Kind == Public && !def.Public:
		bad("the role can't be granted to the public")
	case b.Principal.Kind == Members && def.Privileged:
		bad("a privileged role is never granted to the tenant's members")
	}
	if reason := checkExpiry(b.ExpiresAt, now); reason != "" {
		bad(reason)
	}
	if !validNote(b.Note) {
		bad(fmt.Sprintf("a note is text of at most %d characters", MaxNote))
	}
	if reason := checkSource(b.Source); reason != "" {
		bad(reason)
	}
	return errs
}

var sourceName = regexp.MustCompile(`^([a-z][a-z0-9._:/-]{0,62})?$`)

func validSource(s string) bool { return sourceName.MatchString(s) }

// reservedSource reports whether a source is one a later release may name for grants of its own.
func reservedSource(s string) bool { return strings.HasPrefix(s, "rbac") }

func validNote(s string) bool { return utf8.RuneCountInString(s) <= MaxNote && validText(s) }

// conditionsWithin refuses bindings whose conditions, which expression reads, each counted once,
// are more than MaxConditionBytes.
func conditionsWithin[T any](bindings []T, expression func(T) string) error {
	seen, n := map[string]bool{}, 0
	for _, b := range bindings {
		if e := expression(b); !seen[e] {
			seen[e], n = true, n+len(e)
		}
	}
	if n > MaxConditionBytes {
		return fmt.Errorf("%w: a change carries at most %d bytes of conditions", ErrInvalid, MaxConditionBytes)
	}
	return nil
}

// checkCondition returns why a binding's condition can't be stored. It reads nothing stored, so a
// change checks it once, before its transaction: compiling a condition can take milliseconds,
// which a change of many shouldn't spend holding its locks. checked is what the change's bindings
// found of each expression so far.
func (a *Authorizer) checkCondition(checked map[string]error, b Binding) []error {
	var errs []error
	for _, reason := range a.conditionFaults(checked, b.Condition) {
		errs = append(errs, &InvalidError{Binding: b, Reason: reason})
	}
	return errs
}

// conditionFaults returns why a condition, of a grant or a deny, can't be stored. Each expression
// is compiled once in checked, nil for one condition alone: a change caches nothing it compiles,
// and checks cache only what they read stored, so a change of many bindings carrying one that
// doesn't compile would otherwise compile it for each, past what MaxConditionBytes, which counts it
// once, lets it spend.
func (a *Authorizer) conditionFaults(checked map[string]error, c Condition) []string {
	var faults []string
	bad := func(reason string) { faults = append(faults, reason) }
	switch {
	// Each alone: a character split between two is valid only once they are joined.
	case !validText(c.Title) || !validText(c.Description) || !validText(c.Expression):
		bad("a condition is UTF-8 text without NUL")
	case c.Expression != "":
		err, ok := checked[c.Expression]
		if !ok {
			checkingCondition()
			err = a.conds.check(c.Expression)
			if checked != nil {
				checked[c.Expression] = err
			}
		}
		if err != nil {
			bad(err.Error())
		}
	case c != Condition{}:
		// Stored, it would read as a condition on a grant that has none.
		bad("a condition with a title or description has an expression")
	}
	if utf8.RuneCountInString(c.Title) > MaxName || utf8.RuneCountInString(c.Description) > MaxDescription {
		bad(fmt.Sprintf("a condition's title is at most %d characters and its description %d", MaxName, MaxDescription))
	}
	return faults
}

// checkingCondition runs as a change begins checking a condition it hasn't, as a test counts how
// many it compiles.
var checkingCondition = func() {}

// authority is an actor's grants on a resource's path, and the roles to read them by.
type authority struct {
	// held are its grants in the order they were read, the conditions of the conditional ones read
	// only as a decision first needs them (read).
	held  []holding
	reads *conditionReads
	roles book
	// allows reports whether a grant's condition holds for the request, with an action.
	allows func(h holding, action Permission) bool
	// denied reports whether a deny on the path removes p from the actor in the request, on the
	// scope itself. handsOn is the same for what the actor hands on, which through a container or
	// the tenant reaches other resources: a deny whose condition reads the resource can't be
	// evaluated for them, so it denies. What a deny removes the actor can't use or hand on.
	denied, handsOn func(p Permission) bool
	// denials are the denies on the path that bind the actor, which denied and handsOn read.
	denials []denial
	// exemptUntil is when the actor's exemption ends from the soonest ending of the denies on the path
	// that bind it but exempt it until a time (exemptions) and remove p, each decided as handsOn
	// decides one, zero where none does: it holds p only until then, as through a grant ending then.
	exemptUntil func(p Permission) time.Time
	exemptions  []exemption
	// excluded are the exclusive dimensions whose values its grants on the path could give two of,
	// which denied and handsOn remove too.
	excluded map[string]bool
	// defining is a custom role SetRole checks: the roles a check names resolve to it, but the
	// actor's own grants of it give what it gives now.
	defining *RoleDefinition
	// constrained is what the constraints remove from the actor, which it can't hand on.
	constrained *constrained
	subjects    subjects
	// proven is holdsRole's checks of the grants decided by this authority, and by those on other
	// scopes read with it that hand on just as it does.
	proven *checked
	// base is what the grants above the scope prove, shared by the scopes holding them (baseProof).
	base *baseProof
	// unconditional is set where it decides only grants with no condition (baseProof), which only
	// its grants held for good or until a time give, so heldFor reads only how long each kind of
	// those lasts (alwaysFor).
	unconditional bool
	// given is how long heldFor found the actor's grants give each permission, which turns neither
	// on the role a check asks about nor on the end of the grant it decides, so a decision checking
	// many roles that give the same, and a change deciding grants that end apart, read its grants
	// once. powers is the same of what under found of its power to change grants, and kinds of how
	// long each kind of its grants lasts (decidedAs).
	given  map[heldKey][]lasting
	powers map[heldKey]powerLasting
	kinds  map[kindsKey][]lasting
	// index is where in held the grants each decision walks are.
	index *heldIndex
	// asks are the permissions deciding a grant of each role can ask about (asking).
	asks map[Role]map[Permission]bool
	// values is what the actor's label values are decided by, read with its grants, so a change
	// checks a label by what it held as it held its power there.
	values *valuesRead
}

// heldKey is what heldFor is asked, a permission for a list of types under a condition, but for
// the end it asks about; and what under is, the power on a type, as types, under a condition.
type heldKey struct {
	p                Permission
	types, condition string
}

// lasting is how long grants give something: until until, zero for good, where held.
type lasting struct {
	held  bool
	until time.Time
}

// with is how long l's grants and h give it, together.
func (l lasting) with(h holding) lasting {
	switch {
	case !l.held:
		return lasting{held: true, until: h.ends}
	case l.until.IsZero() || h.ends.IsZero():
		return lasting{held: true}
	case h.ends.After(l.until):
		l.until = h.ends
	}
	return l
}

// conditionReads reads the conditions of an authority's conditional grants as its decisions need
// them, and keeps the error of a read that failed. Read whole before deciding, an actor holding
// 20,000 conditional grants of a role giving nothing a change asked about had each Apply look up
// all of them twice, 121,000 pages, where Authorize, which reads only those of roles giving the
// permission it checks, read 600.
type conditionReads struct {
	load func([]holding) error
	err  error
	// n is how many reads were made, so what was found of the grants before one is found again
	// (decidedAs).
	n int
}

// count is how many reads were made.
func (r *conditionReads) count() int {
	if r == nil {
		return 0
	}
	return r.n
}

// failed is the error a read of conditions met, if one did.
func (r *conditionReads) failed() error {
	if r == nil {
		return nil
	}
	return r.err
}

// readAt reads, in one statement, the conditions of the conditional grants at positions at in held,
// in order, not read already. One that fails leaves each a condition nothing meets, so a decision
// refuses rather than allows, and keeps the error for the change to return, with the constraints'.
func (au authority) readAt(at []int) {
	at = slices.DeleteFunc(slices.Clone(at), func(i int) bool { return !au.held[i].conditional || au.held[i].Condition.Expression != "" })
	if len(at) == 0 || au.reads == nil {
		return
	}
	gs := make([]holding, len(at))
	for j, i := range at {
		gs[j] = au.held[i]
	}
	au.reads.n++
	if err := au.reads.load(gs); err != nil {
		au.reads.err = cmp.Or(au.reads.err, err)
		if au.constrained != nil && au.constrained.err == nil {
			au.constrained.err = err
		}
		for j := range gs {
			gs[j].Condition.Expression = "false"
		}
	}
	ix := au.index
	for j, i := range at {
		expr := gs[j].Condition.Expression
		au.held[i].Condition.Expression = expr
		if ix.of(au.held) && expr != "" {
			ix.read[expr] = append(ix.read[expr], i)
			ix.unreadN--
		}
	}
}

// heldIndex is where in an authority's grants (held) those each of its decisions walks are, found
// once for the authority: a decision walking every grant the actor holds, for each condition a
// change decides by, had a change granting a role under 1,000 conditions, by an actor whose groups
// held 8,000 conditional grants of a role giving nothing it asked, walk all of them for each, twice,
// 2.6 s, where one without them took 0.3 s.
type heldIndex struct {
	// held is the grants the rest is found of, nil until it is: kinds, the positions of the grants of
	// each kind, which give alike (givesOnce); unread, those of the conditional grants whose
	// conditions aren't read, by role, some read since, and unreadN how many aren't; read, those of
	// the conditional grants whose conditions are, by condition; and lasting, how long the
	// unconditional grants of each kind last (kindsLasting). Positions in other grants are none of
	// theirs, so an authority whose grants are replaced, as a test deciding each grant alone narrows
	// them to those lasting until it ends, finds them again.
	held    []holding
	kinds   map[roleCarrier][]int
	unread  map[Role][]int
	unreadN int
	read    map[string][]int
	lasting map[roleCarrier]lasting
	// giving are the positions of the grants giving each permission on a type, in order (giving),
	// and given how long they last (heldFor).
	giving map[permissionOn][]int
	given  map[permissionOn]givenLasting
	// powers are how long they give the power to change grants (under).
	powers map[permissionOn]powersLasting
	// latest is the latest end of each role's unread conditional grants that end, as found, some read
	// since; and readTo, the soonest end readEnding has read for each role decided, as of which those
	// a decision of it reads are: ends at or after it read nothing more. Without them, a change
	// granting a role to 1,000 under a condition, each until its own time, by an actor holding a
	// grant ending before them of each of 300 roles of 1,000 permissions, read every role's
	// permissions for each, 8.2 s, where one without them took 0.2 s.
	latest map[Role]time.Time
	readTo map[Role]time.Time
	// common is what the authorities of a call holding the same grants share of it, found for
	// commonFor, the grants this one was made with, before any of their conditions is read; and
	// shared whether kinds, lasting, unread, latest and giving are common's, which turn on the
	// grants alone, so unread isn't changed, as each finds what it reads itself (readAt).
	common    *heldCommon
	commonFor []holding
	shared    bool
	// baseAt are where in held the grants common is of are, nil where they are its first; ownAt where
	// the others are, those on the scope itself, which own is found of apart. Where they are, kinds,
	// lasting, unread, latest and giving are common's, positions in common's grants, and giving this
	// one's, of both (givingAt).
	baseAt, ownAt []int
	own           *heldIndex
}

// heldCommon is what the authorities of a call holding the same grants, as on each scope a change
// to members reaches where the actor holds them all on the tenant, share of their index: found for
// each, adding a member to a group granted a role on 5,000 clusters, by an actor holding conditional
// grants of 300 roles on the tenant, walked them all for each, twice, 5.9 s, where one without them
// took 0.4 s. It is of the grants above the scope, where some hold grants on the scope itself too,
// each found apart (heldIndex.own): keyed by all of them, one grant of the actor's on each cluster
// left every scope its own, and adding a member to a group granted a role on 5,000 clusters, by an
// actor holding such grants of 300 roles and one on each cluster, took 4.7 s, against 1.4 s without
// those. ending is the grants readEnding reads for each list of ends (endingKey), as though none
// were read, so readAt reads, of them, those each authority hasn't.
type heldCommon struct {
	kinds   map[roleCarrier][]int
	lasting map[roleCarrier]lasting
	unread  map[Role][]int
	unreadN int
	latest  map[Role]time.Time
	giving  map[permissionOn][]int
	given   map[permissionOn]lasting
	ending  map[string][]int
	apart   bool
}

// powersLasting is givenLasting of the power to change grants on scopes of a type (powerLasting).
type powersLasting struct {
	reads  int
	always powerLasting
	by     map[string]powerLasting
}

// givenLasting is how long the grants giving a permission on a type last, as of a number of reads
// of conditions: the unconditional ones, and where they all are, so those under a condition are
// found as a decision asks about it (under). Found for each condition a change decides by, the
// grants of a role giving what it asked, held by the tenant's members 4,000 times under a condition
// each, were copied for each of 4,000 conditions, and adding a member to a group holding them took
// 6.5 s.
type givenLasting struct {
	reads  int
	always lasting
	// at are the positions of the grants giving it, in order (givingAt).
	at []int
}

// indexed is au's index, found the first time a decision needs it; one for this call alone where
// au has none.
func (au authority) indexed() *heldIndex {
	ix := au.index
	if ix == nil {
		ix = &heldIndex{}
	}
	if ix.of(au.held) {
		return ix
	}
	if c := ix.common; c != nil && sameHeld(ix.commonFor, au.held) && au.reads.count() == 0 {
		if c.kinds == nil {
			var own heldIndex
			own.build(ix.atAll(au.held, ix.baseAt, len(au.held)-len(ix.ownAt)))
			c.kinds, c.lasting, c.unread, c.unreadN, c.latest = own.kinds, own.lasting, own.unread, own.unreadN, own.latest
			c.giving, c.given, c.ending = own.giving, map[permissionOn]lasting{}, map[string][]int{}
			// Grants are read without their conditions; any read already are this one's alone.
			c.apart = len(own.read) > 0
		}
		if c.apart {
			ix.build(au.held)
			return ix
		}
		ix.held, ix.kinds, ix.lasting, ix.unread, ix.unreadN, ix.latest = au.held, c.kinds, c.lasting, c.unread, c.unreadN, c.latest
		ix.giving, ix.shared = c.giving, true
		ix.read, ix.given, ix.powers, ix.readTo = map[string][]int{}, map[permissionOn]givenLasting{}, map[permissionOn]powersLasting{}, map[Role]time.Time{}
		if len(ix.ownAt) > 0 {
			own := &heldIndex{}
			own.build(ix.atAll(au.held, ix.ownAt, len(ix.ownAt)))
			if len(own.read) > 0 {
				ix.build(au.held)
				return ix
			}
			ix.own, ix.giving, ix.unreadN = own, map[permissionOn][]int{}, c.unreadN+own.unreadN
		}
		return ix
	}
	ix.build(au.held)
	return ix
}

// atAll is the n grants of held at positions at, or its first n where at is nil.
func (ix *heldIndex) atAll(held []holding, at []int, n int) []holding {
	if at == nil {
		return held[:n:n]
	}
	gs := make([]holding, len(at))
	for j, i := range at {
		gs[j] = held[i]
	}
	return gs
}

// atBase is where in held the grants at positions at in common's are, in order.
func (ix *heldIndex) atBase(at []int) []int {
	if !ix.shared || ix.baseAt == nil {
		return at
	}
	out := make([]int, len(at))
	for j, i := range at {
		out[j] = ix.baseAt[i]
	}
	return out
}

// atOwn is where in held the grants at positions at in own's are, in order.
func (ix *heldIndex) atOwn(at []int) []int {
	out := make([]int, len(at))
	for j, i := range at {
		out[j] = ix.ownAt[i]
	}
	return out
}

// build finds ix of held alone.
func (ix *heldIndex) build(held []holding) {
	walkingGrants(len(held))
	ix.shared, ix.own = false, nil
	ix.held, ix.kinds, ix.unread, ix.unreadN = held, map[roleCarrier][]int{}, map[Role][]int{}, 0
	ix.read, ix.lasting, ix.giving, ix.given = map[string][]int{}, map[roleCarrier]lasting{}, map[permissionOn][]int{}, map[permissionOn]givenLasting{}
	ix.powers, ix.latest, ix.readTo = map[permissionOn]powersLasting{}, map[Role]time.Time{}, map[Role]time.Time{}
	for i, g := range held {
		k := g.roleCarrier()
		ix.kinds[k] = append(ix.kinds[k], i)
		switch {
		case !g.conditional:
			ix.lasting[k] = ix.lasting[k].with(g)
		case g.Condition.Expression == "":
			ix.unread[g.Role] = append(ix.unread[g.Role], i)
			ix.unreadN++
			if g.ends.After(ix.latest[g.Role]) {
				ix.latest[g.Role] = g.ends
			}
		default:
			ix.read[g.Condition.Expression] = append(ix.read[g.Condition.Expression], i)
		}
	}
}

// of reports whether ix is found of held: the same grants, read into in place.
func (ix *heldIndex) of(held []holding) bool {
	return ix != nil && ix.held != nil && sameHeld(ix.held, held)
}

// sameHeld reports whether a and b are the same grants, read into in place.
func sameHeld(a, b []holding) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

// giving is the grants au holds that give p on a resource type, their conditions read where read
// says, cheapest first, the order checks evaluate them in (cheapestFirst), so a budget run out
// decides what it would for a check of p. Which give it is found once for the authority, from what
// each kind of its grants gives, so a decision under another condition walks only those.
func (au authority) giving(p Permission, resourceType string, read bool) []holding {
	at := au.givingAt(p, resourceType)
	if read {
		au.readAt(at)
	}
	walkingGrants(len(at))
	var gs []holding
	for _, i := range at {
		gs = append(gs, au.held[i])
	}
	if read {
		cheapestFirst(gs, holding.expression)
	}
	return gs
}

// givingAt is the positions in held of the grants that give p on a resource type, in order.
func (au authority) givingAt(p Permission, resourceType string) []int {
	ix, k := au.indexed(), permissionOn{p, resourceType}
	at, ok := ix.giving[k]
	if !ok {
		if ix.own != nil {
			at = au.givingSplit(ix, k)
		} else {
			for _, of := range ix.kinds {
				if gives(au.roles, au.held[of[0]], p, resourceType) {
					at = append(at, of...)
				}
			}
			// In the order held is, as cheapestFirst keeps the order of those it can't tell apart.
			slices.Sort(at)
		}
		ix.giving[k] = at
	}
	return at
}

// givingSplit is givingAt of an index split into the grants above the scope, as every authority
// holding them found them, and its own: apart, so givingAt where nothing splits loops as before.
func (au authority) givingSplit(ix *heldIndex, k permissionOn) []int {
	c := ix.common
	base, found := c.giving[k]
	if !found {
		base = au.kindsGiving(c.kinds, ix.baseAt, k)
		c.giving[k] = base
	}
	own := au.kindsGiving(ix.own.kinds, ix.ownAt, k)
	ix.own.giving[k] = own
	return mergeSorted(ix.atBase(base), ix.atOwn(own))
}

// kindsGiving is the positions of kinds whose kind gives k, in order, of grants at those positions
// in held, or at in of them where in isn't nil.
func (au authority) kindsGiving(kinds map[roleCarrier][]int, in []int, k permissionOn) []int {
	var at []int
	for _, of := range kinds {
		i := of[0]
		if in != nil {
			i = in[i]
		}
		if gives(au.roles, au.held[i], k.p, k.t) {
			at = append(at, of...)
		}
	}
	// In the order held is, as cheapestFirst keeps the order of those it can't tell apart.
	slices.Sort(at)
	return at
}

// atBase1 is where in held the grant at position i in common's is.
func (ix *heldIndex) atBase1(i int) int {
	if !ix.shared || ix.baseAt == nil {
		return i
	}
	return ix.baseAt[i]
}

// mergeSorted is a and b, each in order, together in order.
func mergeSorted(a, b []int) []int {
	out := make([]int, 0, len(a)+len(b))
	for len(a) > 0 && len(b) > 0 {
		if a[0] < b[0] {
			out, a = append(out, a[0]), a[1:]
		} else {
			out, b = append(out, b[0]), b[1:]
		}
	}
	return append(append(out, a...), b...)
}

// givenFor is how long the grants giving p on a resource type last (givenLasting), found again only
// once a read of conditions has been made since.
func (au authority) givenFor(p Permission, resourceType string) givenLasting {
	at := au.givingAt(p, resourceType)
	ix, k := au.indexed(), permissionOn{p, resourceType}
	if gl, ok := ix.given[k]; ok && gl.reads == au.reads.count() {
		return gl
	}
	gl := givenLasting{reads: au.reads.count(), at: at}
	walk := at
	if ix.own != nil {
		gl.always, walk = au.givenSplit(ix, k)
	}
	walkingGrants(len(walk))
	for _, i := range walk {
		if g := au.held[i]; !g.conditional {
			gl.always = gl.always.with(g)
		}
	}
	ix.given[k] = gl
	return gl
}

// givenSplit is, of an index split as givingSplit's, how long the grants above the scope giving k
// unconditionally last, as every authority holding them found it, and where in held its own giving
// k are, left to walk.
func (au authority) givenSplit(ix *heldIndex, k permissionOn) (lasting, []int) {
	c := ix.common
	always, ok := c.given[k]
	if !ok {
		base := c.giving[k]
		walkingGrants(len(base))
		for _, i := range base {
			if g := au.held[ix.atBase1(i)]; !g.conditional {
				always = always.with(g)
			}
		}
		c.given[k] = always
	}
	return always, ix.atOwn(ix.own.giving[k])
}

// under is how long those of the conditional grants gl is of that give what they give under
// condition last: those with the same condition, so a grant can't drop one its granter is bound by,
// where holding under it is holding under it for whoever is granted it (subjects.sameFor). They are
// found from those read under it, or those gl is of where they are fewer, rather than kept for every
// condition: by an actor holding grants giving 1,000 permissions under 300 conditions, Apply asking
// about them kept 300 for each, twice, an eighth of its time.
func (gl givenLasting) under(au authority, condition string) lasting {
	if condition == "" {
		return lasting{}
	}
	var l lasting
	if read := au.indexed().read[condition]; len(read) < len(gl.at) {
		walkingGrants(len(read))
		for _, i := range read {
			if _, ok := slices.BinarySearch(gl.at, i); ok {
				l = l.with(au.held[i])
			}
		}
	} else {
		walkingGrants(len(gl.at))
		for _, i := range gl.at {
			if g := au.held[i]; g.conditional && g.Condition.Expression == condition {
				l = l.with(g)
			}
		}
	}
	if !l.held || !au.subjects.sameFor(condition, condition) {
		return lasting{}
	}
	return l
}

// walkingGrants runs as a decision walks n of the actor's grants, as a test counts how many a change
// walks.
var walkingGrants = func(int) {}

// forGood reports whether one of the grants l is of lasts for good.
func (l lasting) forGood() bool { return l.held && l.until.IsZero() }

// and is how long l's grants and o's give it, together.
func (l lasting) and(o lasting) lasting {
	switch {
	case !o.held:
		return l
	case !l.held:
		return o
	case l.until.IsZero() || o.until.IsZero():
		return lasting{held: true}
	case o.until.After(l.until):
		return o
	}
	return l
}

// lasts reports whether one of the grants l is of lasts until until, zero for never: the one that
// lasts longest does, if any.
func (l lasting) lasts(until time.Time) bool {
	return l.held && holding{ends: l.until}.lasts(until)
}

// constrained is what the constraints remove from an actor handing permissions on through a
// change on a scope, as a deny removes them: the actor can't hand on what it can't use. Each is
// asked about once, before the change's transaction, and read back in it, as hooks run outside
// it. Asked about none, as for a call that hands nothing on, it removes everything.
type constrained struct {
	a     *Authorizer
	ctx   context.Context
	actor Subject
	on    Resource
	// anywhere asks of no resource, as of every scope of a type in on's tenant at once, where a
	// constraint answers true that removes the permission on any of them.
	anywhere bool
	asked    map[permissionOn]bool
	// listed are removesAny's answers: the first of the types each removes its permission on, or -1.
	listed map[typesAsked]int
	// by names the constraint that removed each permission on each type, for a refusal to say.
	by  map[permissionOn]string
	err error
	// sealed is set in the transaction, where a permission not asked about before is one the change
	// came to need since, as for a role redefined meanwhile: missed refuses it, to be tried again.
	sealed, missed bool
	// tenant is what they remove of the actor's label values, asked about on the tenant, where it
	// holds them, for a change on a labeled scope.
	tenant *constrained
	// held is the actor's label values read through c, once before the transaction and once in it,
	// for every label a change checks, and keys its keys in the tenant read with them.
	held [2]*Holding
	keys [2][]string
}

func (a *Authorizer) constrain(ctx context.Context, actor Subject, on Resource) *constrained {
	return &constrained{
		a: a, ctx: ctx, actor: actor, on: on,
		asked: map[permissionOn]bool{}, listed: map[typesAsked]int{}, by: map[permissionOn]string{},
	}
}

// constrainAnywhere is what the constraints remove from actor on every scope of a tenant at once,
// asked of no resource (anywhere).
func (a *Authorizer) constrainAnywhere(ctx context.Context, actor Subject, tenant string) *constrained {
	c := a.constrain(ctx, actor, tenantResource(tenant))
	c.anywhere = true
	return c
}

// holding is the actor's label values, read on q through c, which is on the tenant, the first time
// a change asks for them before its transaction, and again the first time in it.
func (c *constrained) holding(ctx context.Context, q DB) (Holding, error) {
	h, _, err := c.holdingAndKeys(ctx, q)
	return h, err
}

// holdingAndKeys is holding, and the actor's keys in the tenant, read with its values, so whom it
// is a member of, as an approver, is of the moment they are.
func (c *constrained) holdingAndKeys(ctx context.Context, q DB) (Holding, []string, error) {
	phase := 0
	if c.sealed {
		phase = 1
	}
	if c.held[phase] == nil {
		h, _, got, err := c.a.holdingRead(ctx, q, c.actor, c, alsoRead{keys: true})
		if err != nil {
			return Holding{}, nil, err
		}
		c.held[phase], c.keys[phase] = &h, got.keys
	}
	return *c.held[phase], c.keys[phase], nil
}

// holdingBy is the actor's label values decided through c by v, read with its other grants, each
// once for each read; or where v is nil, read on q (holding).
func (c *constrained) holdingBy(ctx context.Context, q DB, v *valuesRead) (Holding, error) {
	if v == nil {
		return c.holding(ctx, q)
	}
	return c.decidedBy(ctx, q, v, nil)
}

// holdingFor is holdingBy of only the values that decide whether the actor satisfies l (askedBy),
// but where v is nil, of every one, as read once in each phase for every label a change checks.
func (c *constrained) holdingFor(ctx context.Context, q DB, v *valuesRead, l Label) (Holding, error) {
	if v == nil {
		return c.holding(ctx, q)
	}
	return c.decidedBy(ctx, q, v, c.a.askedBy(l))
}

// decidedHolding is a holding decided by a read through a constrained, of the values in asked, or
// of every one where all, and what its decisions came to, which a decision of more values by the
// read shares (runs): each is of the change's one request, by the same grants and denies. by is the
// read of what gives values alone (labeling), which the first decision makes and each walks.
type decidedHolding struct {
	h     Holding
	asked map[Permission]bool
	all   bool
	runs  *runs
	by    *valuesRead
}

// covers reports whether d decided every value in asked, or where nil, every one.
func (d *decidedHolding) covers(asked map[Permission]bool) bool {
	if d.all || asked == nil {
		return d.all
	}
	for p := range asked {
		if !d.asked[p] {
			return false
		}
	}
	return true
}

// decidedBy is the actor's holding decided through c by v of the values in asked, or of every one
// where nil, deciding each value once for each read however many labels a change checks by it,
// and a condition that doesn't read the action once for all of them (runs). Each walks only the
// grants giving values, and of their roles only the values (labeling), so a label costs what they
// give, not every permission of every grant the actor holds on the tenant.
func (c *constrained) decidedBy(ctx context.Context, q DB, v *valuesRead, asked map[Permission]bool) (Holding, error) {
	d := v.decided[c]
	if d != nil && d.covers(asked) {
		return d.h, nil
	}
	var shared *runs
	var by *valuesRead
	if d != nil {
		shared, by = d.runs, d.by
	} else {
		shared, by = &runs{}, c.a.labeling(v)
	}
	h, _, err := c.a.holdingFrom(ctx, q, c.actor, c, by, func(p Permission) bool {
		return (asked == nil || asked[p]) && (d == nil || !d.asked[p]) && c.a.labelPermission(p)
	}, shared)
	if err != nil {
		return Holding{}, err
	}
	if d == nil {
		d = &decidedHolding{h: h, asked: map[Permission]bool{}, runs: shared, by: by}
		if v.decided == nil {
			v.decided = map[*constrained]*decidedHolding{}
		}
		v.decided[c] = d
	} else {
		d.h.add(h)
	}
	d.all = asked == nil
	maps.Copy(d.asked, asked)
	return d.h, nil
}

func (c *constrained) seal() {
	c.sealed = true
	if c.tenant != nil {
		c.tenant.seal()
	}
}

// ofTenant is what the constraints remove from the actor on its tenant, sealed as c is.
func (c *constrained) ofTenant() *constrained {
	if c.tenant == nil {
		c.tenant = c.a.constrain(c.ctx, c.actor, tenantResource(c.on.Tenant))
		c.tenant.sealed = c.sealed
	}
	return c.tenant
}

// removes reports whether a constraint removes p on resources of a type from the actor, failing
// closed. The constraints are asked about the scope the change is on, a container or the tenant
// too, as a deny on that scope's path binds what the actor hands on there: a constraint that
// tells one container from another, as a freeze does, binds only where it removes p.
func (c *constrained) removes(p Permission, resourceType string) bool {
	if c == nil {
		return true
	}
	readingEntries(1)
	k := permissionOn{p, resourceType}
	if removed, ok := c.asked[k]; ok {
		return removed
	}
	// Without constraints there is nothing to ask, so none was missed: as where scopes the actor
	// holds the same grants on decided together before the transaction, and one decides apart in it.
	if len(c.a.cfg.Constraints) == 0 {
		c.asked[k] = false
		return false
	}
	if c.sealed {
		c.missed = true
		return true
	}
	// The call fails with the error anyway, so a slow or failing hook isn't asked again.
	if c.err != nil {
		return true
	}
	// denied asks each hook about copies of its own, so none can change what later ones are asked.
	// A label value is asked about as checks decide it, or an actor could hand on, through a tenant
	// passed with attributes, one it can't use.
	on := c.a.decidedOn(p, c.on)
	in := ConstraintInput{Tenant: c.on.Tenant, ResourceType: resourceType, Permission: p, Subject: &c.actor, Resource: &on}
	// Anywhere, a label value is still decided on the bare tenant, where it is held alone.
	if c.anywhere && !c.a.labelPermission(p) {
		in.Resource = nil
	}
	name, err := c.a.denied(c.ctx, in)
	if err != nil {
		c.err = err
	}
	if name != "" {
		c.by[k] = name
	}
	c.asked[k] = name != "" || err != nil
	return c.asked[k]
}

// removesAny reports whether a constraint removes p on resources of one of types, which typesKey
// names with the types after them, asking about each in order up to one that does, once for each
// list of them, as a change decides many roles for the same types; and the one that removes it on
// that type, as removedBy names it.
func (c *constrained) removesAny(p Permission, types []string, typesKey string) (string, bool) {
	if len(types) == 0 {
		return "", false
	}
	if c == nil {
		return "", true
	}
	k := typesAsked{p: p, types: typesKey, n: len(types)}
	i, ok := c.listed[k]
	if !ok {
		i = slices.IndexFunc(types, func(t string) bool { return c.removes(p, t) })
		c.listed[k] = i
	}
	if i < 0 {
		return "", false
	}
	return c.removedBy(p, types[i]), true
}

// typesAsked is what removesAny is asked: a permission for the first n of a list of types.
type typesAsked struct {
	p     Permission
	types string
	n     int
}

// removedBy names the constraint that removed p on resources of a type from the actor, or "".
func (c *constrained) removedBy(p Permission, resourceType string) string {
	if c == nil {
		return ""
	}
	return c.by[permissionOn{p, resourceType}]
}

// refusalBy is why the actor can't do what, lacking p: name, the constraint whose removal of p
// refused it, or otherwise where none did.
func refusalBy(name, what string, p Permission, otherwise string) string {
	if name != "" {
		return fmt.Sprintf("the actor can't %s while %s removes %s from it", what, name, p)
	}
	return otherwise
}

// failed returns what asking the constraints failed with, or a conflict where the transaction
// needed one not asked about: either outranks what the answers decided.
func (c *constrained) failed() error {
	switch {
	case c == nil:
		return nil
	case c.err != nil:
		return c.err
	case c.missed:
		return fmt.Errorf("%w: what this change hands on changed while it waited; try again", ErrConflict)
	}
	return nil
}

// named resolves a role a check names, as granted or listed rather than held.
func (au authority) named(id Role) (RoleDefinition, bool) {
	if au.defining != nil && au.defining.ID == id {
		return *au.defining, true
	}
	return au.roles.role(id)
}

// power is what an actor may change on scopes of a type: any role it holds everything of, and
// revoke any, or only the listed roles, without holding them.
type power struct {
	any bool
	// listed are the conditions of the grants that list each role, empty for none: a role listed
	// only by a conditional grant is the actor's to grant only under that condition, as a role
	// held only under one is, or a grant could drop it.
	listed map[Role][]string
	// removedBy is the constraint that removed it, where one did.
	removedBy string
}

func (p power) none() bool { return !p.any && len(p.listed) == 0 }

// lists reports whether the power lets the actor grant r with condition.
func (p power) lists(r Role, condition string) bool {
	return slices.ContainsFunc(p.listed[r], func(c string) bool { return c == "" || c == condition })
}

// authorityOn reads the actor's grants on a resource's path, and the roles they and the call
// name, with those the call's GrantableRoles name, through others too, in the statement that reads
// the grants, as a check reads them: read apart, a grant made and a role narrowed meanwhile could
// refuse what no moment did.
func (a *Authorizer) authorityOn(ctx context.Context, q DB, actor Subject, on Resource, roles []Role) (authority, error) {
	aus, err := a.authorities(ctx, q, actor, []Resource{on}, roles)
	if err != nil {
		return authority{}, err
	}
	return aus[0], nil
}

// authorities is authorityOn on each of on, resources of one tenant, read in one statement over
// all their paths, so a change reaching many scopes, as one to the members of a group granted a
// role on each, reads the actor's grants once rather than for each.
func (a *Authorizer) authorities(ctx context.Context, q DB, actor Subject, on []Resource, roles []Role) ([]authority, error) {
	if len(on) == 0 {
		return nil, nil
	}
	aus, _, err := a.authoritiesIn(ctx, q, actor, on[0].Tenant, on, roles, alsoRead{})
	return aus, err
}

// authoritiesIn is authorities in a tenant, with what else with says read in the same statement,
// even for no resource, as the types of scope whose power to change grants a deny anywhere in it
// binding the actor lists, as grantsDenied reads them, or whether a deny below the tenant binds it
// (belowSQL): so a change decides where such a deny may stop it by what bound the actor as it held
// the power it acts by. Read apart, an actor moving in between from a group giving it that power to
// one a deny exempts passed both reads, though at no moment did it hold the power and escape the
// deny. It returns the read too. Of the tenant's custom roles it reads those its grants name, and
// those among roles with those they list in GrantableRoles, through others too, each by its key
// (listedRoles), or with everyRole, all of them, as SetRole reads those listing the role it defines.
func (a *Authorizer) authoritiesIn(ctx context.Context, q DB, actor Subject, tenant string, on []Resource, roles []Role, with alsoRead,
) ([]authority, grantsRead, error) {
	which := listedRoles
	if with.everyRole {
		which = tenantRoles
	}
	with.listing = roles
	paths, keys := make([][]string, len(on)), map[string]bool{}
	for i, r := range on {
		paths[i] = r.path()
		for _, k := range paths[i] {
			keys[k] = true
		}
	}
	with.ending = true
	got, err := a.readHeld(ctx, q, tenant, actor, all, slices.Sorted(maps.Keys(keys)), "", which, with)
	if err != nil {
		return nil, grantsRead{}, err
	}
	held, ds, b := got.held, got.ds, got.roles
	readingRoles()
	at := make([]int, len(held))
	for i := range at {
		at[i] = i
	}
	heldAt := onPaths(at, func(i int) string { return held[i].scope }, paths)
	deniedOn := onPaths(ds, func(d denial) string { return d.scope }, paths)
	exemptOn := onPaths(got.exempt, func(e exemption) string { return e.scope }, paths)
	// Where the actor holds the same grants on two scopes, and neither a deny nor a constraint can
	// tell them apart, as none binds the actor there, nor will once an exemption ends, what it may
	// hand on is the same on both: what deciding a grant on one proved holds on the other, so a
	// change reaching many, as one to the members of a group granted a role on each, walks the roles
	// a role lists once.
	proven, bases := map[string]*checked{}, map[string]*baseProof{}
	// What each condition was found to read of the subject holds on every scope: parsed for each, a
	// change to members reaching 1,000 scopes under a condition parsed it 2,000 times, a third of
	// its time.
	parsed := subjects{}
	b = b.keepingSets()
	// Every path holds the tenant's scope, so the read holds what the actor's values are decided by.
	values := onTenant(tenant, held, ds, b)
	// What its grants on each path could give two values of an exclusive dimension of reads each
	// role's permissions once for every path: a role can give a thousand, and a change reach
	// hundreds of scopes.
	var of map[Role][]Permission
	if a.exclusive() {
		of = a.exclusiveOf(b, held)
	}
	aus := make([]authority, len(on))
	common := map[string]*heldCommon{}
	// Where many scopes hold the same grants above them, they share what of the index is found of
	// those, each finding its own apart (heldCommon): those on the scope and the containers nearest
	// it, as deep as leaves the rest the same as other scopes'. Split only at the scope itself, a
	// grant of the actor's on each scope's workspace left every scope its own, and adding a member to
	// a group granted a role on 5,000 clusters, by an actor holding conditional grants of 300 roles
	// on the tenant and a grant on each cluster's workspace, took 8.7 s, against 2.8 s with every
	// cluster in one.
	type splitAt struct {
		key           string
		baseAt, ownAt []int
	}
	full := make([]string, len(on))
	// A scope holding the same grants as another shares them all, so it isn't split, nor is what it
	// would split on found: split, a change to members reaching 1,000 clusters of one workspace where
	// the actor held a grant took 8% longer, and finding for each what it would split on, 11%.
	whole := map[string]int{}
	for i := range on {
		full[i] = positionsKey(heldAt[i])
		whole[full[i]]++
	}
	// Every path holds the tenant's scope, where the actor's grants mostly are: those told once for
	// the call, as compared with each path's scopes, they took a change reaching 5,000 clusters 2%
	// longer.
	tenantKey := TenantRoot(tenant).Key()
	onTenant := make([]bool, len(held))
	for k, h := range held {
		onTenant[k] = h.scope == tenantKey
	}
	// Where each scope could split: at each depth adding grants below it, nearest first, while those
	// are no more than the rest, as for one, or one holding most of its grants below, it costs more
	// than it saves, and a change to members reaching a cluster where the actor held 300 grants took
	// 4% longer. Each is told by how many grants are above it and a sum of their positions, mixed,
	// found in one walk of each scope's grants, so two telling apart hold different grants; only
	// those of a sum another shares are keyed. Keyed at each depth, each copying the scope's grants,
	// a change to members reaching 2,000 clusters under a chain of 30 workspaces, by an actor holding
	// a grant on each and conditional grants of 300 roles on the tenant, took 2.8 s, against 1.2 s
	// under one.
	type candidate struct {
		i, d, below int
		sum         uint64
	}
	type told struct {
		n   int
		sum uint64
	}
	cands, depthOf, telling := make([][]candidate, len(on)), make([][]int, len(on)), map[told][]candidate{}
	var count []int
	var sums []uint64
	for i := range on {
		if whole[full[i]] > 1 {
			continue
		}
		splittingGrants(len(heldAt[i]))
		// How deep on its path each grant is, and how many are at each depth, and their sum.
		depthOf[i] = make([]int, len(heldAt[i]))
		count = slices.Grow(count[:0], len(paths[i]))[:len(paths[i])]
		sums = slices.Grow(sums[:0], len(paths[i]))[:len(paths[i])]
		clear(count)
		clear(sums)
		var all uint64
		atTenant := slices.Index(paths[i], tenantKey)
		for j, k := range heldAt[i] {
			d := atTenant
			if !onTenant[k] {
				d = slices.Index(paths[i], held[k].scope)
			}
			m := mixedPosition(k)
			depthOf[i][j], count[d], sums[d], all = d, count[d]+1, sums[d]+m, all+m
		}
		below, belowSum := 0, uint64(0)
		for d := 1; d < len(paths[i]); d++ {
			below, belowSum = below+count[d-1], belowSum+sums[d-1]
			if n := len(heldAt[i]) - below; below > n {
				break
			}
			if count[d-1] == 0 {
				continue
			}
			c := candidate{i: i, d: d, below: below, sum: all - belowSum}
			cands[i] = append(cands[i], c)
			t := told{len(heldAt[i]) - below, c.sum}
			telling[t] = append(telling[t], c)
		}
	}
	keyed := map[candidate]string{}
	keyOf := func(c candidate) string {
		if k, ok := keyed[c]; ok {
			return k
		}
		splittingGrants(len(heldAt[c.i]))
		above := make([]int, 0, len(heldAt[c.i])-c.below)
		for j, k := range heldAt[c.i] {
			if depthOf[c.i][j] >= c.d {
				above = append(above, k)
			}
		}
		keyed[c] = positionsKey(above)
		return keyed[c]
	}
	// Each scope splits at the nearest depth whose grants above it another scope could split on too,
	// and only where one still does once each has chosen.
	chosen, sharing := make([]*splitAt, len(on)), map[string]int{}
	for i := range on {
		for _, c := range cands[i] {
			others := telling[told{len(heldAt[i]) - c.below, c.sum}]
			if len(others) < 2 {
				continue
			}
			key := keyOf(c)
			if !slices.ContainsFunc(others, func(o candidate) bool { return o != c && keyOf(o) == key }) {
				continue
			}
			splittingGrants(len(heldAt[i]))
			sp := &splitAt{key: key, baseAt: make([]int, 0, len(heldAt[i])-c.below), ownAt: make([]int, 0, c.below)}
			for j := range heldAt[i] {
				if depthOf[i][j] < c.d {
					sp.ownAt = append(sp.ownAt, j)
				} else {
					sp.baseAt = append(sp.baseAt, j)
				}
			}
			chosen[i] = sp
			sharing[key]++
			break
		}
	}
	for i, r := range on {
		heldOn := make([]holding, len(heldAt[i]))
		for j, k := range heldAt[i] {
			heldOn[j] = held[k]
		}
		var excluded map[string]bool
		if of != nil {
			excluded = excludedOf(of, heldOn)
		}
		aus[i] = a.authorityOf(ctx, q, actor, r, heldOn, deniedOn[i], exemptOn[i], b, excluded)
		aus[i].values, aus[i].subjects = values, parsed
		k := full[i]
		ck := k
		if sp := chosen[i]; sp != nil && sharing[sp.key] > 1 {
			ck = sp.key
			aus[i].index.ownAt = sp.ownAt
			// Where the others are all after them, the grants common is of are at their own positions.
			if sp.baseAt[len(sp.baseAt)-1] >= len(sp.baseAt) {
				aus[i].index.baseAt = sp.baseAt
			}
		}
		if common[ck] == nil {
			common[ck] = &heldCommon{}
		}
		aus[i].index.common, aus[i].index.commonFor = common[ck], aus[i].held
		if len(a.cfg.Constraints) > 0 || len(deniedOn[i]) > 0 || len(exemptOn[i]) > 0 {
			continue
		}
		if proven[k] == nil {
			proven[k] = newChecked()
		}
		aus[i].proven = proven[k]
		if ck == k {
			continue
		}
		bp := bases[ck]
		if bp == nil {
			baseHeld := make([]holding, len(chosen[i].baseAt))
			for j, at := range chosen[i].baseAt {
				baseHeld[j] = heldOn[at]
			}
			var baseExcluded map[string]bool
			if of != nil {
				baseExcluded = excludedOf(of, baseHeld)
			}
			bp = &baseProof{proven: newChecked(), held: map[string]bool{}, excluded: baseExcluded}
			bp.authority = sync.OnceValue(func() authority {
				au := a.authorityOf(ctx, q, actor, r, baseHeld, nil, nil, b, baseExcluded)
				// Where no constraint is configured, as for any scope this is shared by, none removes
				// anything, before the transaction or in it.
				au.values, au.subjects, au.constrained = values, parsed, a.constrain(ctx, actor, r)
				au.unconditional = true
				au.index.common, au.index.commonFor = common[ck], au.held
				return au
			})
			bases[ck] = bp
		}
		// What the actor hands on can't turn on values a scope's own grants could exclude.
		if maps.Equal(bp.excluded, excluded) {
			aus[i].base = bp
		}
	}
	return aus, got, nil
}

// baseProof is what the actor's grants above a split scope (heldCommon), alone, prove of the roles
// it hands on with no condition, shared by every scope of the call holding them: a grant there
// counts only those that hold for good or until a time, which a scope's own grants never take from
// nor end sooner, so what they prove holds on each of them, and reads no condition. One a scope's
// own grants are needed for is decided on its grants alone, as one with a condition is, which reads
// conditions as it goes. Decided for each, adding a member to a group granted a role of 1,000
// permissions on each of 1,000 clusters, by an actor holding it on the tenant and another role on
// each cluster, took 4.4 s, against 0.15 s without those.
type baseProof struct {
	authority func() authority
	// proven are holdsRole's checks of the base grants, and held whether they hold each role for
	// types until a time.
	proven   *checked
	held     map[string]bool
	excluded map[string]bool
}

// holds reports whether the grants above the scope alone hold everything def gives on a scope of a
// type, unconditionally, until until.
func (bp *baseProof) holds(a *Authorizer, scopeType string, def RoleDefinition, until time.Time) bool {
	types := []string{scopeType}
	if a.contains(scopeType) {
		types = def.ResourceTypes
	}
	key := string(def.ID) + " " + strings.Join(types, ",") + " " + until.UTC().Format(time.RFC3339Nano)
	if ok, found := bp.held[key]; found {
		return ok
	}
	mark := bp.proven.mark()
	_, _, ok := a.holdsRole(bp.authority(), def, types, "", until, bp.proven)
	if !ok {
		bp.proven.drop(mark)
	}
	bp.held[key] = ok
	return ok
}

// positionsKey is a key of the positions at, found for each scope a change reaches, where formatting
// them took a ninth of the time of one reaching 5,000 by an actor holding 300 grants.
func positionsKey(at []int) string {
	b := make([]byte, 0, 4*len(at))
	for _, i := range at {
		b = strconv.AppendInt(b, int64(i), 10)
		b = append(b, ' ')
	}
	return string(b)
}

// splittingGrants runs as authoritiesIn walks n of a scope's grants finding where to split them, as
// a test counts what finding it costs.
var splittingGrants = func(int) {}

// mixedPosition is a grant's position, its bits mixed, so a sum of the positions of some grants
// tells them from others but where they are the same grants, or rarely, by chance: where it
// doesn't, their keys do (positionsKey).
func mixedPosition(k int) uint64 {
	x := uint64(k) + 0x9e3779b97f4a7c15 //nolint:gosec // G115: a position is never negative, and only its bits are mixed
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

// onPaths returns, for each of paths, those of xs whose scope is on it, in the order of xs, as a
// read of that path alone returns them.
func onPaths[T any](xs []T, scope func(T) string, paths [][]string) [][]T {
	at := map[string][]int{}
	for i, x := range xs {
		at[scope(x)] = append(at[scope(x)], i)
	}
	out := make([][]T, len(paths))
	for i, path := range paths {
		var is []int
		for _, k := range path {
			is = append(is, at[k]...)
		}
		slices.Sort(is)
		for _, j := range is {
			out[i] = append(out[i], xs[j])
		}
	}
	return out
}

// buildingVars runs as what a change's conditions read deciding an action is built, as a test
// counts how many it builds.
var buildingVars = func() {}

// orDenied is a deny check that also denies what more does.
func orDenied(denied, more func(Permission) bool) func(Permission) bool {
	return func(p Permission) bool { return more(p) || denied(p) }
}

// authorityOf is the authority of held grants, their conditions read on q as its decisions first
// need them, of the grants they reach alone (conditionReads), under the denies on the
// path, ds binding the actor and ex exempting it until a time, where they could give two values of
// each dimension of excluded (excludedBy).
func (a *Authorizer) authorityOf(ctx context.Context, q DB, actor Subject, on Resource, held []holding, ds []denial, ex []exemption, b book,
	excluded map[string]bool,
) authority {
	// What conditions read is built the first time one is evaluated, as it converts what the host
	// passes whole (Attributes), which a change no condition decides needn't.
	vars := built(func() map[string]any { return a.vars(ctx, actor, "", on) })
	// Its own, as its conditions are read into it.
	held = slices.Clone(held)
	// A label value or a power to release on the tenant is decided on the bare tenant, as checks
	// decide it (decidedOn), what the actor hands on too: it is held there alone, so a condition
	// reading the resource reads that tenant, as it does for every check of it.
	var valued func() map[string]any
	if on.Type == TenantScope {
		valued = built(func() map[string]any { return a.valueVars(ctx, actor, on.Tenant) })
	}
	with := func(vars func() map[string]any, action Permission) map[string]any {
		if valued != nil && a.labelPermission(action) {
			vars = valued
		}
		buildingVars()
		v := maps.Clone(vars())
		v["action"] = string(action)
		return v
	}
	// What conditions read deciding each action, built once for every grant they decide it for, as
	// evaluating one reads the map and never writes it: built for each, a change to members reaching
	// 5,000 clusters, by an actor holding conditional grants of 300 roles giving the power to change
	// grants, built one for each grant on each cluster, a third of its time.
	actions := map[Permission]map[string]any{}
	// Each action on a budget of its own, as a check of it would be.
	spends := map[Permission]*budget{}
	spend := func(action Permission) *budget {
		if spends[action] == nil {
			spends[action] = a.grantBudget(on.path())
		}
		return spends[action]
	}
	// Each permission is decided by the denies listing it alone, indexed once it is asked about a few
	// (askingDenies), by what its grants give, all it can hand on.
	var gives map[Permission]bool
	giving := func() map[Permission]bool {
		if gives == nil {
			gives = map[Permission]bool{}
			read := map[Role]bool{}
			for _, h := range held {
				if def, ok := b.role(h.Role); ok && !read[h.Role] {
					read[h.Role] = true
					readingEntries(len(def.Permissions))
					for _, p := range def.Permissions {
						gives[p] = true
					}
				}
			}
		}
		return gives
	}
	// Whether finding them reads n entries or more, told without reading them.
	reads := func(n int) bool {
		seen := map[Role]bool{}
		for _, h := range held {
			if def, ok := b.role(h.Role); ok && !seen[h.Role] {
				seen[h.Role] = true
				if n -= len(def.Permissions); n <= 0 {
					return true
				}
			}
		}
		return n <= 0
	}
	denials := &askingDenies{ds: ds, asked: giving, reads: reads}
	deny := func(vars func() map[string]any) func(Permission) bool {
		denied := map[Permission]bool{}
		return func(p Permission) bool {
			if d, ok := denied[p]; ok {
				return d
			}
			d, conditional := denials.next().of(p)
			if !d && len(conditional) > 0 {
				// On a budget of its own, as a check of p would be.
				_, d = a.conditionallyDeniedBy(conditional, newDenyBudget(on.path()), with(vars, p))
			}
			denied[p] = d
			return d
		}
	}
	// On a resource, what the actor hands on reaches only it, as what it does there does.
	denied := deny(vars)
	handsOn, reached := denied, vars
	if a.contains(on.Type) {
		reached = built(func() map[string]any {
			r := maps.Clone(vars())
			delete(r, "resource")
			return r
		})
		handsOn = deny(reached)
	}
	// What a deny it is exempt from only until a time removes, it holds only until then: the soonest
	// end of those removing p, each decided as handsOn decides one, as of now, on a budget of its own.
	exemptUntil := func(Permission) time.Time { return time.Time{} }
	if len(ex) > 0 {
		ex = slices.Clone(ex)
		slices.SortStableFunc(ex, func(x, y exemption) int { return x.until.Compare(y.until) })
		exempting := make([]denial, len(ex))
		for i, e := range ex {
			exempting[i] = e.denial
		}
		exemptions := &askingDenies{ds: exempting, asked: giving, reads: reads}
		ends := map[Permission]time.Time{}
		exemptUntil = func(p Permission) time.Time {
			if until, ok := ends[p]; ok {
				return until
			}
			var until time.Time
			var v map[string]any
			spend := newDenyBudget(on.path())
			for i := range exemptions.next().listing(p) {
				e := ex[i]
				if e.condition != "" {
					if v == nil {
						v = with(reached, p)
					}
					if _, d := a.conditionallyDeniedBy([]denial{e.denial}, spend, v); !d {
						continue
					}
				}
				until = e.until
				break
			}
			ends[p] = until
			return until
		}
	}
	// The values of an exclusive dimension it holds none of, as its grants could give it two, it
	// can't use or hand on either, as checks refuse it them. Read from its grants on the path, which
	// hold its tenant's, so a change's recheck in its transaction asks no constraint.
	if len(excluded) > 0 {
		out := func(p Permission) bool { t, ok := a.exclusiveValue(p); return ok && excluded[t] }
		denied, handsOn = orDenied(denied, out), orDenied(handsOn, out)
	}
	return authority{
		held: held, reads: &conditionReads{load: func(gs []holding) error { return a.conditionsOf(ctx, q, on.Tenant, gs) }}, roles: b.keepingSets(), given: map[heldKey][]lasting{}, powers: map[heldKey]powerLasting{}, kinds: map[kindsKey][]lasting{},
		index: &heldIndex{}, asks: map[Role]map[Permission]bool{},
		allows: func(h holding, action Permission) bool {
			if !h.conditional {
				return true
			}
			v, ok := actions[action]
			if !ok {
				v = with(vars, action)
				actions[action] = v
			}
			return a.conds.holds(spend(action), h.Condition.Expression, v)
		},
		denied: denied, handsOn: handsOn, denials: ds, exemptUntil: exemptUntil, exemptions: ex, excluded: excluded, subjects: subjects{},
	}
}

// exempt reports whether the actor's exemption from each deny on the path that binds it but exempts
// it until a time and removes p lasts until until, zero for never, as what it hands on of p must.
func (au authority) exempt(p Permission, until time.Time) bool {
	return au.exemptUntil == nil || holding{ends: au.exemptUntil(p)}.lasts(until)
}

// handsOnForGood reports whether a deny on the path removes p from what the actor hands on for good,
// as a definition does: one binding it, or one exempting it only until a time.
func (au authority) handsOnForGood(p Permission) bool {
	return au.handsOn(p) || !au.exempt(p, time.Time{})
}

// built is what build makes, the first time it is asked for.
func built(build func() map[string]any) func() map[string]any {
	var made map[string]any
	return func() map[string]any {
		if made == nil {
			made = build()
		}
		return made
	}
}

// over is what the actor's grants let it change on scopes of a type in this request: a
// conditional grant gives its power only where its condition holds for the change.
func (au authority) over(scopeType string) power {
	manage := GrantPermission(scopeType)
	if au.denied(manage) {
		return power{listed: map[Role][]string{}}
	}
	return powerOf(au.roles, au.giving(manage, scopeType, true), func(g holding) bool { return au.allows(g, manage) }).power(func(l lasting) bool { return l.held })
}

// under is the power the actor may hand on with condition until until, as holds counts
// permissions: a power held under a condition can't be handed on without it, nor one held until a
// time past it, through its grants or its exemption from a deny, nor one a constraint removes. How
// long its grants give it is read once for each type and condition, whatever end each asks about.
func (au authority) under(scopeType, condition string, until time.Time) power {
	if manage := GrantPermission(scopeType); au.handsOn(manage) || !au.exempt(manage, until) {
		return power{listed: map[Role][]string{}}
	}
	manage := GrantPermission(scopeType)
	k := heldKey{types: scopeType, condition: condition}
	pl, ok := au.powers[k]
	if !ok {
		// Under no condition, no conditional grant counts, so none is read.
		if condition != "" {
			au.readAt(au.givingAt(manage, scopeType))
		}
		ps := au.powersFor(manage, scopeType)
		pl = ps.always
		if under, ok := ps.by[condition]; ok && condition != "" && au.subjects.sameFor(condition, condition) {
			pl = pl.and(under)
		}
		if au.powers != nil {
			au.powers[k] = pl
		}
	}
	pw := pl.power(func(l lasting) bool { return l.lasts(until) })
	// Asked only of a power the actor holds, as each ask calls the hooks.
	if !pw.none() && au.constrained.removes(manage, scopeType) {
		return power{listed: map[Role][]string{}, removedBy: au.constrained.removedBy(manage, scopeType)}
	}
	return pw
}

// powerLasting is how long grants give the power to change grants on scopes of a type: to grant
// any role, and to grant each role listed, by the condition of each grant listing it.
type powerLasting struct {
	any    lasting
	listed map[Role]map[string]lasting
}

// powerOf is how long the grants of giving, those of the actor's that give the power to change
// grants on scopes of a type, that counts keeps give it.
func powerOf(roles book, giving []holding, counts func(holding) bool) powerLasting {
	pl := powerLasting{listed: map[Role]map[string]lasting{}}
	for _, g := range giving {
		if !counts(g) {
			continue
		}
		def, _ := roles.role(g.Role)
		if len(def.GrantableRoles) == 0 {
			pl.any = pl.any.with(g)
		}
		for _, r := range def.GrantableRoles {
			if pl.listed[r] == nil {
				pl.listed[r] = map[string]lasting{}
			}
			pl.listed[r][g.Condition.Expression] = pl.listed[r][g.Condition.Expression].with(g)
		}
	}
	return pl
}

// powersFor is how long the grants giving manage on scopes of a type give that power
// (powersLasting), found again only once a read of conditions has been made since.
func (au authority) powersFor(manage Permission, scopeType string) powersLasting {
	at := au.givingAt(manage, scopeType)
	ix, k := au.indexed(), permissionOn{manage, scopeType}
	if ps, ok := ix.powers[k]; ok && ps.reads == au.reads.count() {
		return ps
	}
	walkingGrants(len(at))
	var always []holding
	by := map[string][]holding{}
	for _, i := range at {
		switch g := au.held[i]; {
		case !g.conditional:
			always = append(always, g)
		case g.Condition.Expression != "":
			by[g.Condition.Expression] = append(by[g.Condition.Expression], g)
		}
	}
	all := func(holding) bool { return true }
	ps := powersLasting{reads: au.reads.count(), always: powerOf(au.roles, always, all), by: map[string]powerLasting{}}
	for condition, gs := range by {
		ps.by[condition] = powerOf(au.roles, gs, all)
	}
	ix.powers[k] = ps
	return ps
}

// and is how long pl's grants and o's give the power, together.
func (pl powerLasting) and(o powerLasting) powerLasting {
	both := powerLasting{any: pl.any.and(o.any), listed: map[Role]map[string]lasting{}}
	for _, of := range []powerLasting{pl, o} {
		for r, by := range of.listed {
			if both.listed[r] == nil {
				both.listed[r] = map[string]lasting{}
			}
			for condition, l := range by {
				both.listed[r][condition] = both.listed[r][condition].and(l)
			}
		}
	}
	return both
}

// power is the power pl gives where its grants last as lasts says.
func (pl powerLasting) power(lasts func(lasting) bool) power {
	pw := power{any: lasts(pl.any), listed: map[Role][]string{}}
	for r, by := range pl.listed {
		for condition, l := range by {
			if lasts(l) {
				pw.listed[r] = append(pw.listed[r], condition)
			}
		}
	}
	return pw
}

// subjects are what conditions were found to read of the subject: parsing one takes milliseconds,
// and a change asks it of the condition it hands on under for each binding, permission and type.
type subjects map[string]bool

// sameFor reports whether holding under one condition is holding under another for whoever is
// granted it: the same condition, of the request and the resource. One that reads the subject
// decides for each holder, so the actor's holding under it says nothing of what it hands on.
func (s subjects) sameFor(held, condition string) bool {
	if held != condition {
		return false
	}
	reads, ok := s[condition]
	if !ok {
		parsingCondition()
		reads = readsSubject(condition)
		s[condition] = reads
	}
	return !reads
}

// parsingCondition runs as a change begins parsing a condition for whether it reads the subject, as
// a test counts how many it parses.
var parsingCondition = func() {}

// lasts reports whether the actor holds a grant until until, when what it hands on ends, zero for
// never: what it holds only until a time, as an activation, it can't make last past it.
func (h holding) lasts(until time.Time) bool {
	return h.ends.IsZero() || !until.IsZero() && !h.ends.Before(until)
}

// decidedAs is the condition and end a grant of def made under condition until until is decided
// by, the same for every grant the actor's grants can't tell apart, so a change granting a role to
// many, each until its own time, decides it once. A condition none of its conditional grants has
// gives it what none does: its conditional grants give nothing under either, nor list a role for
// it, and the others give under both what they give. And of the grants that count under it, a
// decision reads only the role of each, how its principal carries what the role gives, and whether
// it lasts until until: so it decides until until just as until the soonest time at or after it
// that the longest lasting of a kind of them ends, or for good where none ends then. Grants of one
// role to the actor's many groups, each ending at its own time, are one kind, so grants made until
// any time up to the last of their ends are decided as one. Its exemption from a deny ending tells
// grants apart as a kind ending does.
//
// Its conditional grants' conditions are read only as a decision needs them, so it keeps a
// condition that none of those read has while any is unread: under it the decision is the same as
// under none, as a grant counts under it only where its condition is the same, and only the
// grants giving what the decision asks about are read to find out. Under it, of those unread, the
// grants of roles giving what deciding def can ask about (asking) that end at or after until are
// read first, as one that counts tells grants apart by its end: the rest end before until, last
// for good, or give nothing the decision reads. Each one's end standing in for it unread split a
// change granting a role to 64, each until its own time, by an actor holding 64 grants of a role
// giving nothing it asked, ending between theirs, into 64 decisions, each walking every role the
// role lists: seven times the time reading their conditions took.
func (au authority) decidedAs(def RoleDefinition, condition string, until time.Time) (string, time.Time) {
	condition = au.kept(condition)
	if until.IsZero() {
		return condition, time.Time{}
	}
	if condition != "" {
		au.readEnding([]ending{{def, until}})
	}
	// Kept until a read finds more of the grants.
	k := kindsKey{condition: condition, reads: au.reads.count()}
	kinds, ok := au.kinds[k]
	if !ok {
		kinds = au.kindsLasting(condition)
		if au.kinds != nil {
			au.kinds[k] = kinds
		}
	}
	var at time.Time
	for _, l := range kinds {
		if !l.until.IsZero() && !l.until.Before(until) && (at.IsZero() || l.until.Before(at)) {
			at = l.until
		}
	}
	for _, e := range au.exemptions {
		if !e.until.Before(until) && (at.IsZero() || e.until.Before(at)) {
			at = e.until
		}
	}
	return condition, at.UTC()
}

// kept is the condition a grant made under condition is decided under (decidedAs): it, or none
// where none of the actor's conditional grants has it, nor is unread.
func (au authority) kept(condition string) string {
	if condition == "" {
		return ""
	}
	if ix := au.indexed(); ix.unreadN == 0 && len(ix.read[condition]) == 0 {
		return ""
	}
	return condition
}

// ending is a grant of def made under a kept condition until until, as decidedAs reads for it.
type ending struct {
	def   RoleDefinition
	until time.Time
}

// readEnding reads, in one statement, the unread conditional grants that deciding each of ends can
// tell apart by their ends (decidedAs): those of roles giving what deciding a grant of its def can
// ask about (asking) that end at or after its until. A change deciding many grants of a role, each
// until its own time, reads for the soonest first (grantsDecided), so deciding each reads nothing
// more, and finds so without walking anything.
func (au authority) readEnding(ends []ending) {
	ix := au.indexed()
	ends = slices.DeleteFunc(slices.Clone(ends), func(e ending) bool {
		to, ok := ix.readTo[e.def.ID]
		return ok && !e.until.Before(to)
	})
	if len(ends) == 0 {
		return
	}
	// The soonest first: a role with a grant ending late enough to be read for an end has one for
	// each sooner end, so the roles giving a permission are read from the soonest end asking it, and
	// each permission is looked up once.
	ends = slices.SortedStableFunc(slices.Values(ends), func(x, y ending) int { return x.until.Compare(y.until) })
	gv := au.roles.givers
	if gv == nil {
		gv = newGivers()
	}
	// Only where every authority of the call asks the same of a role: one SetRole checks names the
	// role it defines as it will be.
	keep := au.roles.givers != nil && au.defining == nil
	own := ix.own
	// The latest end of a role's unread grants, of those above the scope and on it.
	latest := func(role Role) time.Time {
		l := ix.latest[role]
		if own != nil && own.latest[role].After(l) {
			l = own.latest[role]
		}
		return l
	}
	// What one authority holding the same grants found, of them, unless SetRole checks a role it
	// defines; and of those of roles of which it holds unread grants on the scope itself too, what
	// it finds itself.
	if ix.shared && keep {
		key := endingKey(ends)
		m, ok := ix.common.ending[key]
		if !ok {
			from := au.finding(ends, maps.Keys(ix.unread), func(role Role) time.Time { return ix.latest[role] }, gv, keep)
			for role, until := range from {
				unread := ix.unread[role]
				walkingGrants(len(unread))
				for _, i := range unread {
					if g := au.held[ix.atBase1(i)]; !g.ends.IsZero() && !g.ends.Before(until) {
						m = append(m, i)
					}
				}
			}
			slices.Sort(m)
			ix.common.ending[key] = m
		}
		at := ix.atBase(m)
		if own != nil && len(own.unread) > 0 {
			at = nil
			from := au.finding(ends, maps.Keys(own.unread), latest, gv, keep)
			for role := range own.unread {
				if until, ok := from[role]; ok {
					at = append(at, au.endingAt(ix.unread[role], ix.atBase1, until)...)
					at = append(at, au.endingAt(own.unread[role], func(i int) int { return ix.ownAt[i] }, until)...)
				}
			}
			// Of those found for the shared grants, those of roles found again here are let go of.
			for _, i := range m {
				if _, again := own.unread[au.held[ix.atBase1(i)].Role]; !again {
					at = append(at, ix.atBase1(i))
				}
			}
			slices.Sort(at)
		}
		au.readAt(at)
		au.readTo(ends)
		return
	}
	roles := func(yield func(Role) bool) {
		for role, unread := range ix.unread {
			// Those read since are let go of, but where the authorities holding the same grants share
			// them: of those it finds there, readAt reads those this one hasn't.
			if !ix.shared {
				unread = slices.DeleteFunc(unread, func(i int) bool { return au.held[i].Condition.Expression != "" })
				if len(unread) == 0 {
					delete(ix.unread, role)
					continue
				}
				ix.unread[role] = unread
			}
			if !yield(role) {
				return
			}
		}
		if own != nil {
			for role := range own.unread {
				if _, found := ix.unread[role]; !found && !yield(role) {
					return
				}
			}
		}
	}
	var at []int
	for role, until := range au.finding(ends, roles, latest, gv, keep) {
		at = append(at, au.endingAt(ix.unread[role], ix.atBase1, until)...)
		if own != nil {
			at = append(at, au.endingAt(own.unread[role], func(i int) int { return ix.ownAt[i] }, until)...)
		}
	}
	slices.Sort(at)
	au.readAt(at)
	au.readTo(ends)
}

// endingAt is where in held, of the grants at positions unread, at where in held each is, are those
// ending at or after until.
func (au authority) endingAt(unread []int, at func(int) int, until time.Time) []int {
	walkingGrants(len(unread))
	var out []int
	for _, i := range unread {
		if g := au.held[at(i)]; !g.ends.IsZero() && !g.ends.Before(until) {
			out = append(out, at(i))
		}
	}
	return out
}

// finding finds, of roles, those whose unread grants, ending last at latest, deciding some of ends
// can tell apart by their ends, and how soon each is first read: from the soonest of the ends with
// a grant ending at or after it that asks a permission it gives.
func (au authority) finding(ends []ending, roles iter.Seq[Role], latest func(Role) time.Time, gv *givers, keep bool) map[Role]time.Time {
	// Each role, with a grant ending at or after the soonest, is asked first whether it gives the
	// first permission the soonest end's role gives, as a role giving what a change asks mostly
	// does, unless another authority of the call found that it gives nothing the roles of the ends
	// it could be read for ask (givers.nothing, givers.none): those that do are read from it, and
	// only the others are found from what each end asks. left are those left to find.
	from := map[Role]time.Time{}
	first := ends[0].def.Permissions
	var asked string
	if keep {
		asked = endsKey(ends)
	}
	var left []Role
	for role := range roles {
		r, known := au.roles.role(role)
		switch {
		case !known || latest(role).Before(ends[0].until):
		case keep && (gv.none[asked][role] || gv.givesNone(role, ends, latest(role))):
		case len(first) > 0 && au.roles.givesAny(role, r, first[0]):
			from[role] = ends[0].until
		default:
			left = append(left, role)
		}
	}
	if len(left) > 0 {
		au.readFrom(ends, left, latest, from, gv, keep, asked)
	}
	return from
}

// readFrom finds, of the roles left, how soon each is first read (readEnding): from the soonest of
// ends asking a permission it gives, of those no later than the latest of its grants. Each is asked
// about what each end asks, looking up the fewer of its permissions and those asked among the
// others, where its permissions for each end are no more than those asked; the others are found
// from the roles giving each permission asked. One found to give nothing an end asks is kept so for
// the end's role (givers.nothing), as what deciding a grant of a role asks turns on it alone
// (asking), so another scope of the call granting it asks no more; one giving something is found
// again in a lookup or two, and kept, had a group granted a role of its own on each of 200 clusters
// keep 300 roles for each, 5% of its time. Kept only for the ends together,
// a role giving nothing asked, where a group was granted other roles on each cluster, had adding a
// member to it on 1,000 clusters look up every permission asked among the roles giving it for
// each, 12.1 s, where one granted the same roles on each took 1.3 s; and on 200 clusters, each
// granted a role of its own, 2.8 s, against 0.6 s.
func (au authority) readFrom(ends []ending, left []Role, latest func(Role) time.Time, from map[Role]time.Time, gv *givers, keep bool, asked string) {
	// What each end asks, found as it is first needed: a change granting 200 roles, each listing 64
	// of 1,000 permissions, found all of them for a role the first end's gave, and took six times as
	// long.
	asks := make([]map[Permission]bool, len(ends))
	ask := func(j int) map[Permission]bool {
		if asks[j] == nil {
			asks[j] = au.asking(ends[j].def)
		}
		return asks[j]
	}
	var walk []Role
	for _, role := range left {
		r, _ := au.roles.role(role)
		if len(r.Permissions) > len(ask(0)) {
			walk = append(walk, role)
			continue
		}
		l := latest(role)
		for j, e := range ends {
			if l.Before(e.until) {
				break
			}
			if keep && gv.nothing[e.def.ID][role] {
				continue
			}
			if au.roles.givesAnyOf(role, r, ask(j)) {
				from[role] = e.until
				break
			}
			if keep {
				gv.givesNothing(role, e.def.ID)
			}
		}
	}
	if len(walk) == 0 {
		return
	}
	// Found from what each end asks, so the roles giving nothing asked aren't asked, however many,
	// nor those none of whose grants ends late enough to be read, nor any role for each end again.
	// Those whose grants all end before an end are found from no later one, so they are let go as
	// the ends come, and once none is left to find, nothing more is looked up. Each permission is
	// looked up among the roles giving it, or those left where they are fewer: one role giving
	// nothing asked, never found, had each scope a change reached walk every role giving each
	// permission it asked, and adding a member to a group granted a role on 1,000 clusters took
	// 10.6 s, where one without it took 1.6 s.
	for _, role := range walk {
		gv.add(au.roles, role)
	}
	slices.SortFunc(walk, func(x, y Role) int { return latest(x).Compare(latest(y)) })
	pending := make(map[Role]bool, len(walk))
	for _, role := range walk {
		pending[role] = true
	}
	looked := map[Permission]bool{}
	// What the walk costs, against which what it keeps is bounded: the roles it maps, each
	// permission it visits and each role it looks up.
	gone, spent, kept := 0, len(walk), 0
	for j, e := range ends {
		for ; gone < len(walk) && latest(walk[gone]).Before(e.until); gone++ {
			delete(pending, walk[gone])
		}
		if len(pending) == 0 {
			break
		}
		for p := range ask(j) {
			spent++
			if looked[p] {
				continue
			}
			looked[p] = true
			if of := gv.of[p]; len(of) <= len(pending) {
				readingEntries(len(of))
				spent += len(of)
				for _, role := range of {
					if pending[role] {
						from[role] = e.until
						delete(pending, role)
					}
				}
			} else {
				spent += len(pending)
				for role := range pending {
					if r, _ := au.roles.role(role); au.roles.givesAny(role, r, p) {
						from[role] = e.until
						delete(pending, role)
					}
				}
			}
			if len(pending) == 0 {
				break
			}
		}
		// Those still left were asked about every permission e asks, here or for a sooner end, and
		// give none: kept for e's role, as the direct path keeps them, so another scope granting it
		// beside other roles walks them no more, where the walk cost at least as much as that keeps.
		// Kept only for the ends together, where a group was granted other roles on each of 1,000
		// clusters, roles of more permissions than asked, 300 giving what was asked and 300 giving
		// nothing asked, had each walk every asked permission's 300 roles, 13.7 s, where one granted
		// the same roles on each took 1.3 s; kept whatever the walk cost, an Apply granting 1,000
		// roles beside 300 roles giving nothing asked, its walk looking up next to nothing, kept
		// 300,000 and took a fifth longer. Bounded by the roles it looked up alone, a walk finding
		// none of those roles among the givers of the 1,000 permissions each scope's roles asked kept
		// nothing, and the change, with 300 giving nothing asked beside 300 giving what was asked,
		// took 3.8 s, against 1.5 s without them.
		if keep && len(pending) > 0 && spent >= kept+len(pending) {
			for role := range pending {
				gv.givesNothing(role, e.def.ID)
			}
			kept += len(pending)
		}
	}
	// Those still left were asked about every permission each end asks, and give none: kept for
	// the ends' roles together, as each kept for each end's role, a change granting 1,000 roles,
	// beside 300 such roles, kept 300,000.
	if keep && len(pending) > 0 {
		if gv.none[asked] == nil {
			gv.none[asked] = map[Role]bool{}
		}
		for role := range pending {
			gv.none[asked][role] = true
		}
	}
}

// readTo keeps that readEnding read for ends.
func (au authority) readTo(ends []ending) {
	ix := au.indexed()
	for _, e := range ends {
		if to, ok := ix.readTo[e.def.ID]; !ok || e.until.Before(to) {
			ix.readTo[e.def.ID] = e.until
		}
	}
}

// endingKey is the roles ends grant and until when, soonest first.
func endingKey(ends []ending) string {
	var b strings.Builder
	for _, e := range ends {
		// No role id holds a space (roleID).
		fmt.Fprintf(&b, "%s %d ", e.def.ID, e.until.UnixNano())
	}
	return b.String()
}

// givers are the roles giving each permission, of those a book resolves that readEnding has asked
// about. Asking each role what it gives for each end, readEnding read every permission of every role
// of the actor's unread conditional grants once for each role a change granted, for each scope it
// reached: Apply granting 1,000 roles of 20 permissions under a condition, by an actor holding
// conditional grants of 300 roles of 1,000 permissions, all ending after them, read 601 million,
// 4.5 s, and adding a member to a group granted a role on 1,000 clusters, by one holding them, took
// 10.1 s, where one without them took 0.1 s.
type givers struct {
	of   map[Permission][]Role
	read map[Role]bool
	// nothing are, for each role, the roles found to give nothing a grant of it asks; and none those
	// found to give nothing a grant of any of some roles asks, by endsKey.
	nothing map[Role]map[Role]bool
	none    map[string]map[Role]bool
	// asks are what deciding a grant of each role asks about (asking): a role listing 64 roles of
	// 1,000 permissions has 64,000 to read, and found for each scope a change to members reached,
	// adding a member to a group granted it on 1,000 clusters took 3.6 s, where one beside no
	// grant left to find took 0.2 s.
	asks map[Role]map[Permission]bool
}

func newGivers() *givers {
	return &givers{of: map[Permission][]Role{}, read: map[Role]bool{}, nothing: map[Role]map[Role]bool{}, none: map[string]map[Role]bool{}, asks: map[Role]map[Permission]bool{}}
}

// endsKey is the roles ends grant, which say what deciding them asks about, whatever their ends.
func endsKey(ends []ending) string {
	if len(ends) == 1 {
		return string(ends[0].def.ID)
	}
	ids := make([]string, len(ends))
	for i, e := range ends {
		ids[i] = string(e.def.ID)
	}
	slices.Sort(ids)
	// No role id holds a space (roleID).
	return strings.Join(ids, " ")
}

// givesNone reports whether role was found to give nothing a grant of each role of ends that its
// grants, ending last at latest, could be read for asks.
func (g *givers) givesNone(role Role, ends []ending, latest time.Time) bool {
	for _, e := range ends {
		if latest.Before(e.until) {
			break
		}
		if !g.nothing[e.def.ID][role] {
			return false
		}
	}
	return true
}

// givesNothing keeps that role gives nothing a grant of def asks.
func (g *givers) givesNothing(role, def Role) {
	if g.nothing[def] == nil {
		g.nothing[def] = map[Role]bool{}
	}
	g.nothing[def][role] = true
}

// add reads what role, as b defines it, gives, the first time it is asked.
func (g *givers) add(b book, role Role) {
	r, known := b.role(role)
	if !known || g.read[role] {
		return
	}
	g.read[role] = true
	readingEntries(len(r.Permissions))
	for _, p := range r.Permissions {
		g.of[p] = append(g.of[p], role)
	}
}

// kindsKey is what kindsLasting is asked, a condition, as of how many reads of conditions were made.
type kindsKey struct {
	condition string
	reads     int
}

// asking is every permission deciding whether the actor may grant def can ask about: what def
// gives, and what each role it lists gives, through others too (holdsRole).
func (au authority) asking(def RoleDefinition) map[Permission]bool {
	// Kept for every authority of a call, which resolve roles alike, but one SetRole checks, which
	// resolves the role it defines as it will be (named).
	kept := au.asks
	if au.defining == nil && au.roles.givers != nil {
		kept = au.roles.givers.asks
	}
	if asks, ok := kept[def.ID]; ok {
		return asks
	}
	asks, seen, next := map[Permission]bool{}, map[Role]bool{def.ID: true}, []RoleDefinition{def}
	for len(next) > 0 {
		r := next[len(next)-1]
		next = next[:len(next)-1]
		readingEntries(len(r.Permissions))
		for _, p := range r.Permissions {
			asks[p] = true
		}
		for _, id := range r.GrantableRoles {
			if listed, known := au.named(id); known && !seen[id] {
				seen[id] = true
				next = append(next, listed)
			}
		}
	}
	if kept != nil {
		kept[def.ID] = asks
	}
	return asks
}

// kindsLasting is how long each kind of the actor's grants that count under condition lasts: those
// of a role through principals of one carrier, which carry what it gives alike (Principal.carrier).
// One whose condition isn't read counts under none.
func (au authority) kindsLasting(condition string) []lasting {
	ix := au.indexed()
	by := maps.Clone(ix.lasting)
	if ix.own != nil {
		for k, l := range ix.own.lasting {
			by[k] = by[k].and(l)
		}
	}
	if under := ix.read[condition]; condition != "" && len(under) > 0 && au.subjects.sameFor(condition, condition) {
		walkingGrants(len(under))
		for _, i := range under {
			g := au.held[i]
			by[g.roleCarrier()] = by[g.roleCarrier()].with(g)
		}
	}
	return slices.Collect(maps.Values(by))
}

// holdsFor reports whether the actor holds p for resources of each of types, which typesKey names,
// to hand it on with condition until until: neither a deny nor a constraint removes it, nor a deny
// it is exempt from only until a time before then, and where a constraint does, the constraint. A
// constraint is asked about each type in order that the actor's grants give p for, up to one that
// removes it, as asking of each type in turn would.
func (au authority) holdsFor(p Permission, types []string, typesKey, condition string, until time.Time) (string, bool) {
	if len(types) == 0 {
		return "", true
	}
	if au.handsOn(p) || !au.exempt(p, until) {
		return "", false
	}
	n := au.heldFor(p, types, typesKey, condition, until)
	if by, removed := au.constrained.removesAny(p, types[:n], typesKey); removed {
		return by, false
	}
	return "", n == len(types)
}

// heldFor is how many of types, in order, the actor's grants give p for under condition until
// until, before the first they don't. How long they give it for each type is read once, whatever
// end each asks about.
func (au authority) heldFor(p Permission, types []string, typesKey, condition string, until time.Time) int {
	k := heldKey{p: p, types: typesKey, condition: condition}
	given, ok := au.given[k]
	if !ok {
		given = make([]lasting, len(types))
		for i, rt := range types {
			if au.unconditional && condition == "" {
				given[i] = au.alwaysFor(p, rt)
			} else {
				// Those whose conditions are read first: one held for good lasts as long as any can,
				// so the rest needn't be read, nor their conditions.
				gl := au.givenFor(p, rt)
				if given[i] = gl.always; !given[i].forGood() && condition != "" {
					under := gl.under(au, condition)
					if !under.forGood() {
						au.readAt(au.givingAt(p, rt))
						under = au.givenFor(p, rt).under(au, condition)
					}
					given[i] = given[i].and(under)
				}
			}
			// Nor the types after one none give it for, which no end gets past.
			if !given[i].held {
				break
			}
		}
		if au.given != nil {
			au.given[k] = given
		}
	}
	n := slices.IndexFunc(given, func(l lasting) bool { return !l.lasts(until) })
	if n < 0 {
		n = len(types)
	}
	return n
}

// alwaysFor is how long the actor's unconditional grants give p on a resource type, givenFor's
// always, found of the kinds held unconditionally alone, each giving alike (givesOnce): where it
// decides grants of no condition only, the grants held under one give nothing it needs. Walking
// them too, beside conditional grants of 300 roles of 1,000 permissions on the tenant, what the
// grants above each of 50 workspaces prove took a change to members reaching 300 clusters 15.7 s,
// where it takes 1.4 s.
func (au authority) alwaysFor(p Permission, resourceType string) lasting {
	ix := au.indexed()
	var l lasting
	for k, kl := range ix.lasting {
		if kl.held && gives(au.roles, au.held[ix.kinds[k][0]], p, resourceType) {
			l = l.and(kl)
		}
	}
	return l
}

// may reports whether the actor may do p, on resources of a type, in this request.
func (au authority) may(p Permission, resourceType string) bool {
	return !au.denied(p) && slices.ContainsFunc(au.giving(p, resourceType, true), func(g holding) bool { return au.allows(g, p) })
}

// mayGrant reports whether the actor may grant def on a scope of a type, with condition, until
// until, zero for never, and if not, a permission it lacks, and the constraint whose removal of it
// refused it, if one did: its power there, pw, lists def, or lets it grant any role and it holds
// everything def gives until then. pw is over for a grant the actor makes, and under for one a
// grant it makes would let others make. seen is holdsRole's: fresh for each grant decided, or what
// grants already allowed proved.
func (a *Authorizer) mayGrant(au authority, pw power, scopeType string, def RoleDefinition, condition string, until time.Time,
	seen *checked,
) (Permission, string, bool) {
	if pw.lists(def.ID, condition) {
		return "", "", true
	}
	if !pw.any {
		return GrantPermission(scopeType), pw.removedBy, false
	}
	// On a container or the tenant the grant reaches every type the role is for; on a resource,
	// its own type.
	types := []string{scopeType}
	if a.contains(scopeType) {
		types = def.ResourceTypes
	}
	return a.holdsRole(au, def, types, condition, until, seen)
}

// holdsRole reports whether the actor holds everything def gives for each of types, under
// condition until until, and if not, a permission it lacks, and the constraint whose removal of it
// refused it, if one did: a decision before it can have found one removing that permission on a
// type this one doesn't need it for. A permission to change grants on a type gives a power there:
// to grant any role, or the listed ones. The actor must have as much, or a grant could hand on more
// than it has: an unlimited one itself, or the power to grant each listed role that can be granted
// there.
//
// seen are the roles, with the types their grant reaches, already checked or being checked for
// this grant. Each is checked once: the grant needs every check to pass, so checking one again,
// as for a role that lists itself or one that lists it back, adds nothing. Without it, roles
// listing each other would be checked along every order they can be reached in.
func (a *Authorizer) holdsRole(au authority, def RoleDefinition, types []string, condition string, until time.Time,
	seen *checked,
) (Permission, string, bool) {
	typesKey := strings.Join(types, ",")
	key := string(def.ID) + " " + typesKey + " " + until.UTC().Format(time.RFC3339Nano) + " " + condition
	if seen.keys[key] {
		return "", "", true
	}
	seen.keys[key] = true
	seen.order = append(seen.order, key)
	checkingRole()
	for _, p := range def.Permissions {
		t, verb := p.parts()
		// Where the grant doesn't reach scopes of t, its t:grant changes no grants there: it is a
		// permission like any other.
		if verb != "grant" || !slices.Contains(types, t) {
			if by, ok := au.holdsFor(p, types, typesKey, condition, until); !ok {
				return p, by, false
			}
			continue
		}
		// The holders' power holds under the condition the grant has, and until it ends, so the
		// actor's must too.
		pw := au.under(t, condition, until)
		if len(def.GrantableRoles) == 0 {
			if !pw.any {
				return p, pw.removedBy, false
			}
			continue
		}
		for _, id := range def.GrantableRoles {
			listed, known := au.named(id)
			if !known {
				return p, "", false
			}
			// Its holders can't grant a role on a scope that can't take it.
			if !a.grantableOn(listed, t) {
				continue
			}
			// Its holders may grant it under the grant's condition, or with any if it has none.
			if missing, by, ok := a.mayGrant(au, pw, t, listed, condition, until, seen); !ok {
				return missing, by, false
			}
		}
	}
	return "", "", true
}

// checkingRole runs as holdsRole begins checking a role it hasn't for a decision, as a test counts
// how many a change walks.
var checkingRole = func() {}

// decidingGrants runs as mayChangeBy begins deciding a change's grants, and what it returns once it
// has, as a test measures what keeping what each proved costs, which counting checks can't show.
var decidingGrants = func() func() { return func() {} }

// checked are holdsRole's checks, each a role with what its grant reaches, its end and condition,
// done or under way for the grants a decision makes, in the order they began: what a grant allowed
// proved holds for the next, and a refused one's are dropped, as some passed only while it was in
// progress.
type checked struct {
	keys  map[string]bool
	order []string
}

func newChecked() *checked { return &checked{keys: map[string]bool{}} }

// mark is how many checks have begun, for drop to forget those begun since.
func (c *checked) mark() int { return len(c.order) }

func (c *checked) drop(mark int) {
	for _, k := range c.order[mark:] {
		delete(c.keys, k)
	}
	c.order = c.order[:mark]
}

// grantAsked is a grant as mayChangeBy decides it: its role, under a condition, until a time.
type grantAsked struct {
	role      Role
	condition string
	until     time.Time
}

// grantDecided is what mayGrant decided of a grantAsked: whether the actor may grant it, and if
// not, a permission it lacks, and the constraint whose removal of it refused it, if one did.
type grantDecided struct {
	lacks Permission
	ok    bool
	by    string
}

// mayChangeBy checks the actor's own access on the scope against the change, by au, its authority
// there, with the constraints on what it hands on, once the constraints on changing grants there
// are checked.
func (a *Authorizer) mayChangeBy(au authority, on Resource, grants, revokes []Binding) error {
	defer decidingGrants()()
	scope := on.Scope()
	manage := GrantPermission(scope.Type)
	cs := au.constrained
	pw := au.over(scope.Type)
	if pw.none() {
		// Its grants giving the power may have been left giving nothing by a read of their
		// conditions that failed, which the change returns rather than a refusal.
		return cmp.Or(au.reads.failed(), error(&DeniedError{Permission: manage, Scope: scope, Reason: "the actor may not change access here"}))
	}
	var errs []error
	for _, b := range revokes {
		if !pw.any && len(pw.listed[b.Role]) == 0 {
			errs = append(errs, &DeniedError{Permission: manage, Scope: scope, Reason: fmt.Sprintf("the actor may not revoke %s here", b.Role)})
		}
	}
	for i, d := range a.grantsDecided(au, pw, scope.Type, grants) {
		if p := d.lacks; !d.ok {
			b := grants[i]
			reason := refusalBy(d.by, "grant "+string(b.Role), p, fmt.Sprintf("the actor can't grant %s without holding %s here", b.Role, p))
			switch {
			case !pw.any && len(pw.listed[b.Role]) > 0:
				reason = fmt.Sprintf("the actor may grant %s here only under the condition of a grant that lists it", b.Role)
			case !pw.any:
				reason = fmt.Sprintf("the actor may not grant %s here", b.Role)
			}
			errs = append(errs, &DeniedError{Permission: p, Scope: scope, Reason: reason})
		}
	}
	if err := cs.failed(); err != nil {
		return err
	}
	return errors.Join(errs...)
}

// grantsDecided is what mayGrant decides of each of grants on a scope of a type, by au, the actor's
// authority there, and pw, its power there; one of a role it doesn't know, or that can't be granted
// there, it doesn't refuse, as validate reports it as invalid rather than as an escalation. A role
// is decided once for each condition and end the actor's grants tell apart (decidedAs), by what it
// lacks then, if anything, or a change granting it to many would walk what it lists for each; and
// what a grant allowed proved holds for the others, as Grantable keeps it: a refused one's checks
// are dropped, as some passed only while it was in progress.
func (a *Authorizer) grantsDecided(au authority, pw power, scopeType string, grants []Binding) []grantDecided {
	decided := make([]grantDecided, len(grants))
	decisions, proven := map[grantAsked]grantDecided{}, au.proven
	if proven == nil {
		proven = newChecked()
	}
	// What decidedAs reads for each grant is read for all first, in one statement, for each role
	// until the soonest end it is granted until: read for each in turn, a change granting a role to
	// 64, each until a time before the one before it, beside grants of a role giving what it asked
	// ending between theirs, read their conditions in 64 statements and took 70% longer than in one.
	soonest := map[Role]int{}
	var ends []ending
	for _, b := range grants {
		def, known := au.roles.role(b.Role)
		if !known || !a.grantableOn(def, scopeType) || b.ExpiresAt.IsZero() || au.kept(b.Condition.Expression) == "" {
			continue
		}
		if i, ok := soonest[b.Role]; !ok {
			soonest[b.Role] = len(ends)
			ends = append(ends, ending{def, b.ExpiresAt})
		} else if b.ExpiresAt.Before(ends[i].until) {
			ends[i].until = b.ExpiresAt
		}
	}
	au.readEnding(ends)
	for i, b := range grants {
		decided[i].ok = true
		def, known := au.roles.role(b.Role)
		if !known || !a.grantableOn(def, scopeType) {
			continue
		}
		condition, until := au.decidedAs(def, b.Condition.Expression, b.ExpiresAt)
		k := grantAsked{role: b.Role, condition: condition, until: until}
		d, ok := decisions[k]
		if !ok {
			// Where the power to grant any role is the scope's, what the grants above it prove of an
			// unconditional grant holds on it (baseProof).
			if au.base != nil && au.defining == nil && condition == "" && pw.any && !pw.lists(def.ID, condition) && au.base.holds(a, scopeType, def, until) {
				d = grantDecided{ok: true}
			} else {
				mark := proven.mark()
				if d.lacks, d.by, d.ok = a.mayGrant(au, pw, scopeType, def, condition, until, proven); !d.ok {
					proven.drop(mark)
				}
			}
			decisions[k] = d
		}
		decided[i] = d
	}
	return decided
}

// Grantable lists the roles the subject may grant on r, unconditionally and for good, built-in
// ones in catalog order and then the tenant's custom ones, for an access screen to offer.
func (a *Authorizer) Grantable(ctx context.Context, s Subject, r Resource) (_ []RoleDefinition, err error) {
	defer conflicting(&err)
	a = a.still()
	if err := a.check(r); err != nil {
		return nil, err
	}
	if err := a.scopeOf(r); err != nil {
		return nil, err
	}
	if err := a.subject(s); err != nil {
		return nil, err
	}
	// A grant it reads that is gone by the time its condition is read has it all read again.
	return reread(func() ([]RoleDefinition, error) { return a.grantable(ctx, s, r) })
}

// grantable is Grantable once its input is checked. It asks the constraints through a constrained
// of its own, which keeps a failed read of conditions as its error.
func (a *Authorizer) grantable(ctx context.Context, s Subject, r Resource) ([]RoleDefinition, error) {
	// Every custom role, read once: the candidates, and those their GrantableRoles name. In the
	// statement that reads the grants, as a check reads them: read apart, a grant revoked and its
	// role widened meanwhile could offer what no moment would. Its label values too, which its
	// grants on the tenant give.
	got, err := a.readHeld(ctx, a.db, r.Tenant, s, all, r.path(), "", tenantRoles, alsoRead{ending: true})
	held, ds, b := got.held, got.ds, got.roles
	if err != nil || len(held) == 0 {
		return nil, err
	}
	readingRoles()
	if r.Labels.asks() {
		h, _, err := a.holdingFor(ctx, r.Tenant, s, onTenant(r.Tenant, held, ds, b), r.Labels)
		if err != nil || h.Unsatisfied(r.Labels) != "" {
			return nil, err
		}
	}
	cs := a.constrain(ctx, s, r)
	if cs.removes(GrantPermission(r.Type), r.Type) {
		return nil, cs.failed()
	}
	au := a.authorityOf(ctx, a.db, s, r, held, ds, got.exempt, b, a.excludedBy(b, held))
	custom := slices.SortedFunc(maps.Values(b.custom), func(x, y RoleDefinition) int { return strings.Compare(string(x.ID), string(y.ID)) })
	au.constrained = cs
	pw := au.over(r.Type)
	if pw.none() {
		return nil, au.reads.failed()
	}
	var roles []RoleDefinition
	// Everything checked for a role the actor may grant holds, so later roles needn't check it
	// again. A refused role's checks are dropped: some passed only while it was in progress.
	proven := newChecked()
	for _, def := range a.rolesIn(r.Type, custom) {
		mark := proven.mark()
		if _, _, ok := a.mayGrant(au, pw, r.Type, def, "", time.Time{}, proven); ok {
			roles = append(roles, def)
		} else {
			proven.drop(mark)
		}
	}
	if err := cs.failed(); err != nil {
		return nil, err
	}
	return roles, nil
}

// stored is an expiry as PostgreSQL keeps it, to the microsecond, so a change reports the
// expiry it stored.
func stored(t time.Time) time.Time { return t.Truncate(time.Microsecond) }

func scopeGrants(scope Scope, bindings []Binding) []Grant {
	grants := make([]Grant, len(bindings))
	for i, b := range bindings {
		grants[i] = Grant{Scope: scope, Binding: b}
	}
	return grants
}

// removals are the calls that only remove grants, eligibilities, denies, memberships, groups or
// roles, which can't leave anyone able to hold two exclusive values, as denies don't count, so
// aren't checked for it: one that rewrites approvers or denies, as DeleteGroups does, would
// otherwise be refused for a conflict it left as it found.
var removals = map[string]bool{
	"Deactivate": true, "DeleteDeny": true, "DeleteGrants": true, "DeleteGroup": true, "DeleteGroups": true,
	"DeleteEligibility": true, "DeleteMembers": true, "DeletePrincipal": true, "DeleteRole": true, "DeleteScope": true,
	"DeleteScopes": true, "DeleteTenant": true,
}

// inTx runs fn in a transaction, recording what it writes in history as actor's change made by
// how, the call that makes it, and hands what it changed to Config.OnChange there. Where a
// dimension is Exclusive, it refuses a change that lets an identity hold two of its values.
func (a *Authorizer) inTx(ctx context.Context, tenant string, actor Principal, how string, fn func(pgx.Tx) (ChangeEvent, error)) error {
	return a.inTxReaching(ctx, tenant, actor, how, func(tx pgx.Tx) (ChangeEvent, []string, error) {
		e, err := fn(tx)
		return e, nil, err
	})
}

// inTxReaching is inTx for a change to memberships or places in groups, whose exclusive values are
// checked for the identities, by key, fn returns as those whose memberships or places it widened,
// besides those its grants and eligibilities name.
func (a *Authorizer) inTxReaching(ctx context.Context, tenant string, actor Principal, how string, fn func(pgx.Tx) (ChangeEvent, []string, error)) error {
	return a.inTxGaining(ctx, tenant, actor, how, func(tx pgx.Tx) (ChangeEvent, gains, error) {
		e, reached, err := fn(tx)
		return e, gains{widened: reached}, err
	})
}

// gains is what a change's check of exclusive values reads beside its event (excludes), kept out
// of it, so OnChange is handed only what a host can build and compare.
type gains struct {
	// widened are the identities, by key, whose memberships or places in groups it widened.
	widened []string
	// rewrote are the grants of the event, by id, its eligibilities, by eligibilityKey, and its
	// custom roles, by id, it only rewrote, gaining nothing: a grant granted again, which changes
	// only its note and its condition's title and description, an eligibility in force set again
	// to end no later, which every value it gives counts by already, whatever it requires, and a
	// role redefined so that its grants give no exclusive value they couldn't (addsExclusive), as
	// one renamed or narrowed.
	rewrote map[string]bool
}

// eligibilityKey is what makes an eligibility one: its scope, principal and role.
func eligibilityKey(e Eligibility) string {
	return e.Scope.Key() + "\x00" + e.Principal.key() + "\x00" + string(e.Role)
}

// inTxGaining is inTx for a change whose check of exclusive values reads g, which fn returns too.
func (a *Authorizer) inTxGaining(ctx context.Context, tenant string, actor Principal, how string, fn func(pgx.Tx) (ChangeEvent, gains, error)) error {
	return a.begin(ctx, func(tx pgx.Tx) error {
		// Taken by every change, removals too, so changes in one host transaction take their locks in
		// one order.
		exclusive := a.exclusive()
		if exclusive {
			if err := lockExclusive(ctx, tx, tenant); err != nil {
				return err
			}
		}
		done, err := a.recording(ctx, tx, actor, how, "")
		if err != nil {
			return err
		}
		e, g, err := fn(tx)
		if err != nil {
			return err
		}
		if err := a.clock.wentBack(); err != nil {
			return err
		}
		if exclusive && !removals[how] {
			if err := a.excludes(ctx, tx, tenant, e, g); err != nil {
				return err
			}
		}
		if err := done(); err != nil {
			return err
		}
		e.Tenant, e.Actor = tenant, actor
		return a.report(ctx, tx, e)
	})
}

func (a *Authorizer) begin(ctx context.Context, fn func(pgx.Tx) error) error {
	if err := a.writable(); err != nil {
		return err
	}
	fn = a.shadowsChecked(ctx, fn)
	if a.clock == nil {
		return begin(ctx, a.db, fn)
	}
	// The transaction decides again under its locks, so at a time it reads once it holds them all
	// (callClock), having picked what it holds of what is in force by the reading before (earlier).
	// One that fails before needing the time reads it there too, so its refusal is dated where it
	// decided: a reading from before the locks can predate a change it waited for.
	a.clock.before, a.clock.began, a.clock.read, a.clock.picked = a.clock.at, a.clock.read, false, false
	a.clock.changing, a.clock.decided = true, false
	defer func() { a.clock.changing = false }()
	return begin(ctx, a.db, func(tx pgx.Tx) error {
		w, end := watched(tx, a.clock)
		err := fn(w)
		// Last, so a run that committed once the change read its actor, removing a row that ended after
		// the change's time, which a statement after that read could find removed, has it tried again.
		if err == nil && a.clock.decided {
			err = a.expiredBy(ctx, w)
		}
		if end != nil {
			err = end(err)
		}
		if err != nil {
			a.clock.now()
		}
		return err
	})
}

// watched is the transaction a change runs in, which a test wraps to refuse a lock taken, or waited
// for, once the change has read the time it decides at (begin), and what runs as the change ends,
// given and returning its error.
var watched = func(tx pgx.Tx, _ *callClock) (pgx.Tx, func(error) error) { return tx, nil }

// begin runs fn in a transaction of its own at READ COMMITTED, whatever the database's default,
// as a change's checks must read what committed before it took its locks; on a pgx.Tx, as under
// WithTx, in a savepoint of its transaction, whose isolation the locks check; and on another DB,
// as isolated says. PostgreSQL refusing it for a race matches ErrConflict.
func begin(ctx context.Context, db DB, fn func(pgx.Tx) error) error {
	return beginOwn(ctx, db, func(tx pgx.Tx, _ bool) error { return fn(tx) })
}

// beginOwn is begin, telling fn whether tx is a transaction of its own, which frees all it holds
// as it rolls back, rather than a savepoint of the host's.
func beginOwn(ctx context.Context, db DB, fn func(tx pgx.Tx, own bool) error) error {
	own := func(tx pgx.Tx) error {
		if _, err := inUTF8(ctx, tx); err != nil {
			return err
		}
		return fn(tx, true)
	}
	host := func(tx pgx.Tx) error {
		restore, err := inUTF8(ctx, tx)
		if err != nil {
			return err
		}
		if err := fn(tx, false); err != nil {
			return err
		}
		return restore()
	}
	var err error
	switch conn := db.(type) {
	case ownTx:
		err = pgx.BeginTxFunc(ctx, conn, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, own)
	case pgx.Tx:
		err = savepoint(ctx, db, host)
	default:
		var nested bool
		if nested, err = isolated(ctx, db, pgx.ReadCommitted, "", own); nested {
			err = savepoint(ctx, db, host)
		}
	}
	return conflicted(err)
}

// inUTF8 sets unconverted for the statements tx runs until restore, which puts the session's
// client_encoding back, for a host's transaction that goes on past them; a transaction of the
// package's own, or a savepoint rolled back, puts it back as it ends. Statements a change runs
// outside a batch (settingBatch), as the one recording who made it, would be converted otherwise.
// It reads the encoding pgx was last told, which costs no round trip, so a session in UTF8, as
// most are, runs no statement more.
func inUTF8(ctx context.Context, tx pgx.Tx) (restore func() error, err error) {
	if c := tx.Conn(); c != nil && c.PgConn().ParameterStatus(unconverted.name) == unconverted.value {
		return func() error { return nil }, nil
	}
	return planning(ctx, tx, []setting{unconverted})
}

// ownTx is a DB that begin runs fn in a transaction of its own on, as a pool or a connection.
type ownTx interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}

// isolated runs fn in what db's Begin begins at level, in mode where it names one, on a DB that is
// neither an ownTx nor a pgx.Tx, as a host's wrapper around a pool that traces its statements: its
// Begin begins at the database's default, so the first statement sets it. Begin may give a
// savepoint of a transaction under way, as a wrapper around a host's pgx.Tx does, which refuses
// that: then fn doesn't run, and nested is set. PostgreSQL lets a savepoint set the level its
// transaction already has, so the statement sets another first: a savepoint takes no level but its
// transaction's, so it refuses one of the two whatever that is, and a transaction of its own takes
// both before its first query. Not SERIALIZABLE, which a standby refuses in any transaction.
func isolated(ctx context.Context, db DB, level pgx.TxIsoLevel, mode pgx.TxAccessMode, fn func(pgx.Tx) error) (nested bool, err error) {
	other := pgx.RepeatableRead
	if level == other {
		other = pgx.ReadCommitted
	}
	set := "SET TRANSACTION ISOLATION LEVEL " + string(other) + ", ISOLATION LEVEL " + string(level)
	if mode != "" {
		set += ", " + string(mode)
	}
	err = savepoint(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, set); err != nil {
			nested = isolationRefused(err)
			return err
		}
		return fn(tx)
	})
	// Unless the savepoint the refusal aborted stands, as one whose rollback failed: the host's
	// transaction then runs nothing more, and must be rolled back.
	if nested && !errors.Is(err, ErrRollback) {
		return true, nil
	}
	return false, err
}

// isolationRefused reports whether err is PostgreSQL refusing to set a transaction's isolation
// once it is under way, as in a savepoint of a host's transaction.
func isolationRefused(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "25001"
}

// repeatableRead begins on db, a DB that is neither an ownTx nor a pgx.Tx, a transaction at
// REPEATABLE READ, so a read of several statements reads one snapshot; where its Begin gives a
// savepoint of a transaction under way, a savepoint at that transaction's isolation, as under
// WithTx. It sets the one level, not two as isolated does: a savepoint of a transaction at
// REPEATABLE READ takes it, and is such a savepoint all the same, which AsOf rolls back either way.
func repeatableRead(ctx context.Context, db DB) (pgx.Tx, error) {
	tx, err := db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"); err == nil {
		return tx, nil
	}
	if rerr := finish(ctx, tx.Rollback); rerr != nil || !isolationRefused(err) {
		return nil, errors.Join(err, ended(tx, rerr))
	}
	return db.Begin(ctx)
}

// savepointEnd is how long a savepoint's release or rollback may take once its ctx is done.
var savepointEnd = 10 * time.Second

// finish runs f, a transaction's or savepoint's end or a check before it, on ctx even once it is
// done, as pgx sends nothing on a done ctx; bounded by savepointEnd from the call, as a done ctx's
// deadline no longer is, so a dead connection can't hold it for good.
func finish(ctx context.Context, f func(context.Context) error) error {
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), savepointEnd)
	defer cancel()
	return f(c)
}

// savepoint runs fn in a savepoint, which it releases or rolls back even once ctx is done: pgx
// sends nothing on a done ctx, which would leave the savepoint open, and the host's transaction
// holding what a failed change wrote and its context for history, to commit with its own writes.
// One it can't end, as beside rows a hook left open, it says stands (stands), and panics again
// so where fn panicked.
func savepoint(ctx context.Context, db DB, fn func(pgx.Tx) error) (err error) {
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	// Bounded from when fn returns, or a change that took as long would leave it open.
	returned := false
	defer func() {
		if returned {
			return
		}
		if stood := stands(tx, finish(ctx, tx.Rollback)); stood != nil {
			if r := recover(); r != nil {
				panic(panicked(r, stood))
			}
		}
	}()
	err = fn(tx)
	returned = true
	if err != nil {
		return rollingBack(ctx, tx, err)
	}
	_, nested := db.(pgx.Tx)
	return released(tx, finish(ctx, tx.Commit), nested)
}

// stands is end, the failure of tx's release or rollback, where it leaves tx standing, matching
// ErrRollback; otherwise nil. pgx closes the connection of a transaction of its own whose end
// failed, and the server rolls it back, as it does a transaction ended by its failed commit; but a
// savepoint's connection it keeps, with the savepoint in the host's transaction, and all done and
// set in it. pgx marks tx closed even so, so it can't be ended later.
func stands(tx pgx.Tx, end error) error {
	if end == nil {
		return nil
	}
	if c := tx.Conn(); c != nil && (c.IsClosed() || c.PgConn().TxStatus() == 'I') {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrRollback, end)
}

// ended is end, tx's release or rollback's failure, matching ErrRollback where it stands.
func ended(tx pgx.Tx, end error) error {
	return cmp.Or(stands(tx, end), end)
}

// released is end, the failure of tx's commit or release, as ended says, but where tx isn't known
// to be a savepoint of a transaction under way, nested, not read once PostgreSQL answered it: a
// transaction of its own then ended, and a pool's Tx has handed its connection back to the pool,
// where another goroutine can have begun on it already, so read there, a host's wrapper around a
// pool raced it, and could say a transaction of that goroutine's stood. A savepoint's release
// PostgreSQL refuses aborts its transaction, so nothing done in it can commit or be read.
func released(tx pgx.Tx, end error, nested bool) error {
	var pg *pgconn.PgError
	if !nested && (errors.As(end, &pg) || errors.Is(end, pgx.ErrTxCommitRollback)) {
		return end
	}
	return ended(tx, end)
}

// rollingBack rolls tx back once err, its call's, failed it, and returns err, joined with what
// matches ErrRollback where tx stands; a rollback that failed otherwise ended it all the same.
func rollingBack(ctx context.Context, tx pgx.Tx, err error) error {
	if stood := stands(tx, finish(ctx, tx.Rollback)); stood != nil {
		return errors.Join(err, stood)
	}
	return err
}

// panicked is what a call panics with again where it panicked with r and its savepoint stood: an
// error joining r and stood, so a host recovering from it finds ErrRollback.
func panicked(r any, stood error) error {
	e, ok := r.(error)
	if !ok {
		e = fmt.Errorf("%v", r)
	}
	return errors.Join(e, stood)
}

// report hands a change to Config.OnChange in its transaction, unless it changed nothing.
func (a *Authorizer) report(ctx context.Context, tx pgx.Tx, e ChangeEvent) error {
	if a.cfg.OnChange == nil || e.empty() {
		return nil
	}
	return a.cfg.OnChange(ctx, tx, e)
}

// upsert stores grants in one statement, sorted so concurrent changes lock rows in the same
// order, and returns those it added or whose note it changed, and of them, by id, those stored
// already, which it rewrote. Of grants that are one grant it stores the last, since one statement
// can't change a row twice. One it can't store beside another, stored or among grants, whose
// condition shares its length and hash, is invalid. before is conditionsBefore the change.
func (a *Authorizer) upsert(ctx context.Context, tx pgx.Tx, tenant string, actor Principal, grants []Grant,
	before map[conditionBucket]map[string]int,
) ([]Grant, map[string]bool, error) {
	if len(grants) == 0 {
		return nil, nil, nil
	}
	byKey := func(x, y Grant) int {
		return cmp.Or(cmp.Compare(x.Principal.key(), y.Principal.key()), cmp.Compare(x.Scope.Key(), y.Scope.Key()),
			cmp.Compare(x.Role, y.Role), cmp.Compare(x.Source, y.Source), x.ExpiresAt.Compare(y.ExpiresAt),
			cmp.Compare(x.Condition.Expression, y.Condition.Expression))
	}
	grants = slices.Clone(grants)
	slices.Reverse(grants)
	slices.SortStableFunc(grants, byKey)
	grants = slices.CompactFunc(grants, func(x, y Grant) bool { return byKey(x, y) == 0 })
	if err := conditionsApart(ctx, tx, grants); err != nil {
		return nil, nil, err
	}
	n := len(grants)
	scopeTypes, scopeIDs, kinds, ids, roles := make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	sources, expires := make([]string, n), make([]pgtype.Timestamptz, n)
	titles, descriptions, conditions, notes := make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	for i, g := range grants {
		scopeTypes[i], scopeIDs[i] = g.Scope.Type, g.Scope.ID
		kinds[i], ids[i], roles[i] = string(g.Principal.Kind), g.Principal.ID, string(g.Role)
		sources[i], expires[i] = g.Source, pgtype.Timestamptz{Time: g.ExpiresAt, Valid: !g.ExpiresAt.IsZero()}
		titles[i], descriptions[i], conditions[i] = g.Condition.Title, g.Condition.Description, g.Condition.Expression
		notes[i] = g.Note
	}
	// The same grant again changes only its note and its condition's title and description. The
	// condition's length and hash pick it, and its text must match, so a hash shared by two
	// conditions changes neither, and the grant is refused below. The statement's snapshot holds a
	// grant it rewrites as it was, and none it adds: each counted by its id, as the primary key's
	// index finds it, where a plan made while the table was small read every grant into a hash to
	// look an EXISTS up in. The hash's seed is a bigint, of the types pg_catalog's hashtextextended
	// takes, here and wherever the package hashes a condition: an overload of other types, as
	// (text, integer) in any schema on the search_path, would be taken over it, so the statement
	// matched no index and failed, and conditionsApart told conditions apart by another hash.
	rows, err := a.queryIndexed(ctx, tx, `
		INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, source, expires_at,
		  condition_title, condition_description, condition, note, created_by, updated_by)
		SELECT $1, st, si, pk, pi, r, src, e, ct, cd, c, n, $9, $9
		FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::timestamptz[],
		  $10::text[], $11::text[], $12::text[], $13::text[])
		  AS t(st, si, pk, pi, r, src, e, ct, cd, c, n)
		ON CONFLICT (tenant, principal, scope, role, source, coalesce(expires_at, 'infinity'), pg_catalog.length(condition), hashtextextended(condition, 0::bigint))
		DO UPDATE SET condition_title = EXCLUDED.condition_title, condition_description = EXCLUDED.condition_description,
		  note = EXCLUDED.note, updated_by = EXCLUDED.updated_by, updated_at = pg_catalog.now()
		WHERE rbac_grants.condition = EXCLUDED.condition
		  AND (rbac_grants.condition_title, rbac_grants.condition_description, rbac_grants.note)
		  IS DISTINCT FROM (EXCLUDED.condition_title, EXCLUDED.condition_description, EXCLUDED.note)
		RETURNING `+grantColumns+`, (SELECT pg_catalog.count(*) FROM rbac_grants o WHERE o.id = rbac_grants.id) = 1`,
		tenant, scopeTypes, scopeIDs, kinds, ids, roles, sources, expires, actorKey(actor), titles, descriptions, conditions, notes)
	if err != nil {
		return nil, nil, err
	}
	rewrote := map[string]bool{}
	written := map[scopedKey]bool{}
	granted, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Grant, error) {
		var stored bool
		g, err := scanGrantWith(row, &stored)
		rewrote[g.ID], written[scopedKeyOf(g)] = stored, true
		return g, err
	})
	if err != nil {
		return nil, nil, err
	}
	// One it neither added nor rewrote is stored as it is, unless a stored grant shares its key but
	// for a condition of its length and hash, which the key index can't tell from its own: then the
	// statement stored nothing. No other condition has an empty one's length, so an unconditional
	// one, as most are, is never looked up. Each is looked up by the whole key, which OFFSET 0 keeps
	// a lookup of its own: as an anti-join, a generic plan can read every grant in the tenant.
	var left []int64
	for i, g := range grants {
		if g.Condition.Expression != "" && !written[scopedKeyOf(g)] {
			left = append(left, int64(i+1))
		}
	}
	if len(left) > 0 {
		rows, err := a.queryIndexed(ctx, tx, `
			SELECT i FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::timestamptz[], $9::text[])
			  WITH ORDINALITY AS t(st, si, pk, pi, r, src, e, c, i)
			WHERE i = ANY($10::bigint[]) AND NOT EXISTS (SELECT FROM rbac_grants g WHERE g.tenant = $1
			  AND g.principal = t.pk || ':' || t.pi AND g.scope = t.st || ':' || t.si AND g.role = t.r AND g.source = t.src
			  AND coalesce(g.expires_at, 'infinity') = coalesce(t.e, 'infinity') AND pg_catalog.length(g.condition) = pg_catalog.length(t.c)
			  AND hashtextextended(g.condition, 0::bigint) = hashtextextended(t.c, 0::bigint) AND g.condition = t.c OFFSET 0)
			ORDER BY i`, tenant, scopeTypes, scopeIDs, kinds, ids, roles, sources, expires, conditions, left)
		if err != nil {
			return nil, nil, err
		}
		unstored, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			return nil, nil, err
		}
		var errs []error
		for _, i := range unstored {
			errs = append(errs, &InvalidError{Binding: grants[i-1].Binding, Reason: "a grant of it here, from its source until its end, is " +
				"stored under another condition of the length and hash grants are told apart by, so the two can't stand side by side: revoke that one first"})
		}
		if err := errors.Join(errs...); err != nil {
			return nil, nil, err
		}
	}
	if err := a.bounded(ctx, tx, tenant, granted); err != nil {
		return nil, nil, err
	}
	if err := a.conditionsBounded(ctx, tx, tenant, a.bucketsOf(grants), before); err != nil {
		return nil, nil, err
	}
	return granted, rewrote, nil
}

// scopedKey is what makes a grant on a scope one grant: its scope and grantKey.
type scopedKey struct {
	scope Scope
	grantKey
}

func scopedKeyOf(g Grant) scopedKey { return scopedKey{g.Scope, keyOf(g.Binding)} }

// conditionsApart refuses grants, sorted as upsert sorts them, two of which differ only in
// conditions that share their length and hash, which the key index on grants tells conditions
// apart by: one statement can't store both, as both name one row. The hashes are read only where
// grants differ only in their conditions, as a change seldom holds.
func conditionsApart(ctx context.Context, q DB, grants []Grant) error {
	slot := func(g Grant) scopedKey {
		k := scopedKeyOf(g)
		k.condition = ""
		return k
	}
	var at []int
	var conditions []string
	for i, g := range grants {
		if i > 0 && slot(grants[i-1]) == slot(g) || i+1 < len(grants) && slot(grants[i+1]) == slot(g) {
			at, conditions = append(at, i), append(conditions, g.Condition.Expression)
		}
	}
	if len(at) == 0 {
		return nil
	}
	// In a batch (plannedQuery), so the conditions are hashed as stored, in UTF8, whatever
	// client_encoding a host's DB wrapper sets before each statement.
	rows, err := plannedQuery(ctx, q, nil, `SELECT pg_catalog.length(c), hashtextextended(c COLLATE "C", 0::bigint) FROM pg_catalog.unnest($1::text[]) WITH ORDINALITY AS t(c, i) ORDER BY i`, conditions)
	if err != nil {
		return err
	}
	type indexed struct {
		slot   scopedKey
		length int
		hash   int64
	}
	seen := map[indexed]bool{}
	var errs []error
	var length int
	var hash int64
	next := 0
	if _, err := pgx.ForEachRow(rows, []any{&length, &hash}, func() error {
		g := grants[at[next]]
		next++
		k := indexed{slot(g), length, hash}
		if seen[k] {
			errs = append(errs, &InvalidError{Binding: g.Binding, Reason: "the change grants it here, from its source until its end, under another " +
				"condition of the length and hash grants are told apart by, so the two can't stand side by side"})
		}
		seen[k] = true
		return nil
	}); err != nil {
		return err
	}
	return errors.Join(errs...)
}

// conditionsBefore is conditionsIn the buckets of grants a change stores, read under its locks
// before it writes, so it can store again what was stored past the bound before there were bounds.
func (a *Authorizer) conditionsBefore(ctx context.Context, tx pgx.Tx, tenant string, grants []Grant) (map[conditionBucket]map[string]int, error) {
	return a.conditionsIn(ctx, tx, tenant, a.bucketsOf(grants))
}

// conditionBucket is conditional grants a check reads together on a scope: an identity's own, or,
// with principal "", those to groups, the tenant's members and the public, which reach many, of
// any role; those from each source the host owns (Config.Sources) apart from the rest, as bounded
// counts them, so neither the host nor a tenant's admins can fill a bucket the other stores in.
type conditionBucket struct{ scope, principal, source string }

// bucketsOf are the buckets of the conditional grants among grants.
func (a *Authorizer) bucketsOf(grants []Grant) []conditionBucket {
	var buckets []conditionBucket
	for _, g := range grants {
		if b := a.bucketOf(g.Scope, g.Principal, g.Source); g.Condition.Expression != "" && !slices.Contains(buckets, b) {
			buckets = append(buckets, b)
		}
	}
	return buckets
}

// bucketOf is the bucket of a conditional grant on a scope to p from source.
func (a *Authorizer) bucketOf(scope Scope, p Principal, source string) conditionBucket {
	b := conditionBucket{scope.Key(), p.key(), ""}
	if reachesMany(p) {
		b.principal = ""
	}
	if a.owned[source] {
		b.source = source
	}
	return b
}

// conditionsIn reads on tx how many times a check may evaluate each condition of the grants in
// force in each bucket: once, or for one that reads the action on the tenant, once for each label
// value its grants give, as a read of label values decides each apart.
func (a *Authorizer) conditionsIn(ctx context.Context, tx pgx.Tx, tenant string, buckets []conditionBucket) (map[conditionBucket]map[string]int, error) {
	if len(buckets) == 0 {
		return nil, nil
	}
	scopes, principals, sources := make([]string, len(buckets)), make([]string, len(buckets)), make([]string, len(buckets))
	for i, b := range buckets {
		scopes[i], principals[i], sources[i] = b.scope, b.principal, b.source
	}
	carried := map[conditionBucket]map[string][]Role{}
	var b conditionBucket
	var condition string
	var roles []Role
	scan := func(rows pgx.Rows) error {
		_, err := pgx.ForEachRow(rows, []any{&b.scope, &b.principal, &b.source, &condition, &roles}, func() error {
			if carried[b] == nil {
				carried[b] = map[string][]Role{}
			}
			carried[b][condition] = roles
			return nil
		})
		return err
	}
	// The grants that reach many by their keys, the groups' a range, each of which the index of
	// conditional grants seeks (rbac_grants_conditional): '' is no principal's key. By the scope's
	// index, which holds whether each is conditional but not its condition or source, every grant to
	// a group on the scope was read from the table, and with sequential scans on, a plan by
	// statistics from before the scope's grants grew, or made while the table was small, read every
	// grant in the table.
	err := a.planned(ctx, tx, seeking, scan, `
		SELECT b.scope, b.principal, b.source, g.condition, pg_catalog.array_agg(DISTINCT g.role)
		FROM unnest($2::text[], $3::text[], $4::text[]) AS b(scope, principal, source)
		CROSS JOIN LATERAL (
		  SELECT condition, role, source FROM rbac_grants WHERE scope = b.scope AND tenant = $1 AND principal = b.principal
		    AND conditional AND (expires_at IS NULL OR expires_at > $5)
		  UNION ALL
		  SELECT condition, role, source FROM rbac_grants WHERE b.principal = '' AND scope = b.scope AND tenant = $1
		    AND principal >= 'group:' AND principal < 'group;' AND conditional AND (expires_at IS NULL OR expires_at > $5)
		  UNION ALL
		  SELECT condition, role, source FROM rbac_grants WHERE b.principal = '' AND scope = b.scope AND tenant = $1
		    AND principal = ANY(ARRAY[$6, $7]::text[]) AND conditional AND (expires_at IS NULL OR expires_at > $5)
		) g
		WHERE CASE WHEN g.source = ANY($8::text[]) THEN g.source ELSE '' END = b.source
		GROUP BY b.scope, b.principal, b.source, g.condition`,
		tenant, scopes, principals, sources, a.cfg.Now(), TenantMembers(tenant).key(), publicKey, slices.Sorted(maps.Keys(a.owned)))
	if err != nil {
		return nil, err
	}
	// What the roles give matters only for counting label values.
	defs := a.builtinBook()
	if len(a.labels) > 0 {
		var ids []Role
		for _, conditions := range carried {
			for _, roles := range conditions {
				ids = append(ids, roles...)
			}
		}
		if defs, err = a.book(ctx, tx, tenant, ids); err != nil {
			return nil, err
		}
	}
	evaluations, readsAction := map[conditionBucket]map[string]int{}, map[string]bool{}
	for b, conditions := range carried {
		gives := map[string][]Permission{}
		for expr, roles := range conditions {
			gives[expr] = nil
			if len(a.labels) == 0 {
				continue
			}
			for _, id := range roles {
				if def, ok := defs.role(id); ok {
					gives[expr] = append(gives[expr], def.Permissions...)
				}
			}
		}
		evaluations[b] = a.evaluations(gives, readsAction)
	}
	return evaluations, nil
}

// conditionsBounded refuses conditional grants just stored that leave the conditions of a bucket
// costing more together than a check may spend on them, and more than they did before. A check
// evaluates them whole, so a grant made beside another, as by an actor who can't revoke it, never
// changes what that one decides. It reads them under the change's locks, which every change of a
// scope's grants takes, before they are stored and after, the grants in force the change didn't
// touch included.
func (a *Authorizer) conditionsBounded(ctx context.Context, tx pgx.Tx, tenant string, buckets []conditionBucket, before map[conditionBucket]map[string]int) error {
	after, err := a.conditionsIn(ctx, tx, tenant, buckets)
	if err != nil {
		return err
	}
	var over []error
	for _, b := range buckets {
		if a.conds.within(before[b], after[b]) {
			continue
		}
		whose := b.principal + "'s grants"
		if b.principal == "" {
			whose = "the grants to groups, the tenant's members and the public"
		}
		if b.source != "" {
			whose += " from " + b.source
		}
		over = append(over, fmt.Errorf("%w: the conditions of %s on %s cost more together than a check may spend evaluating them",
			ErrInvalid, whose, b.scope))
	}
	return errors.Join(over...)
}

// reachesMany reports whether a grant to p can reach many subjects, a group, the tenant's members
// or the public, so that its conditions are bounded with those of the others on its scope: bounded
// for each, a subject in many groups would read them without bound.
func reachesMany(p Principal) bool { return p.Kind == Group || p.broad() }

// bounded refuses grants just stored that leave a principal holding their role on their scope
// more than MaxGrantsPerRole times. It counts under the change's locks, once they are stored, the
// grants in force the change didn't touch included, activations too: so no write passes the
// bound, and one that adds nothing never finds it passed.
func (a *Authorizer) bounded(ctx context.Context, tx pgx.Tx, tenant string, stored []Grant) error {
	if len(stored) == 0 {
		return nil
	}
	n := len(stored)
	scopes, principals, roles, buckets := make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	for i, g := range stored {
		scopes[i], principals[i], roles[i] = g.Scope.Key(), g.Principal.key(), string(g.Role)
		if a.owned[g.Source] {
			buckets[i] = g.Source
		}
	}
	// Grants from each source the host owns count apart from the rest, so a tenant's admins can't
	// fill the bound to keep the host's own from being made, nor the host fill theirs. Each is
	// counted on its own, as byKey reads its rows.
	rows, err := a.queryIndexed(ctx, tx, `
		SELECT t.s, t.p, t.r FROM (SELECT DISTINCT * FROM unnest($2::text[], $3::text[], $4::text[], $8::text[])) AS t(s, p, r, b)
		CROSS JOIN LATERAL (
		  SELECT pg_catalog.count(*) AS n FROM rbac_grants WHERE tenant = $1 AND scope = t.s AND principal = t.p AND role = t.r
		    AND CASE WHEN source = ANY($7::text[]) THEN source ELSE '' END = t.b AND (expires_at IS NULL OR expires_at > $5)) g
		WHERE g.n > $6
		ORDER BY t.s COLLATE "C", t.p COLLATE "C", t.r COLLATE "C"`,
		tenant, scopes, principals, roles, a.cfg.Now(), MaxGrantsPerRole, slices.Sorted(maps.Keys(a.owned)), buckets)
	if err != nil {
		return err
	}
	over, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (error, error) {
		var scope, principal, role string
		if err := row.Scan(&scope, &principal, &role); err != nil {
			return nil, err
		}
		return fmt.Errorf("%w: %s holds %s on %s at most %d times, by source, expiry and condition",
			ErrInvalid, principal, role, scope, MaxGrantsPerRole), nil
	})
	if err != nil {
		return err
	}
	return errors.Join(over...)
}

// revoke deletes from a scope the grants bindings name, each by its role, principal and source,
// or by its id, sparing those kept, which the change grants again, and returns those it removed.
func (a *Authorizer) revoke(ctx context.Context, tx pgx.Tx, tenant string, scope Scope, bindings, kept []Binding) ([]Grant, error) {
	if len(bindings) == 0 {
		return nil, nil
	}
	var revoked []Grant
	err := a.byIndexes(ctx, tx, stmt(collecting(&revoked, collectGrants), revoking, revokeArgs(tenant, scope, bindings, kept)...))
	return revoked, err
}

// holdRevoked holds, in tx, in order, the grants revoke deletes, and those kept grants again
// (holdGrantedAgain), before the change reads the time it decides at: a change ending activations
// among them holds no lock of the scope, and a wait for it would leave that time behind.
func holdRevoked(ctx context.Context, tx pgx.Tx, tenant string, scope Scope, bindings, kept []Binding) error {
	if len(bindings) > 0 {
		if err := byIndexes(ctx, tx, stmt(nil, revokedSQL, revokeArgs(tenant, scope, bindings, kept)...)); err != nil {
			return err
		}
	}
	return holdGrantedAgain(ctx, tx, tenant, scopeGrants(scope, kept))
}

// holdGrantedAgain holds, in tx, in order, the grants stored already that grants, those until an
// end, grant again, before the change reads the time it decides at: DeleteExpired, which takes no
// lock, may be deleting one that has ended by its clock, which upsert would wait for once the
// change has read its time. One for good no expiry deletes, and every other change holding it holds
// a lock of its scope or its principal, which the change does. Each is looked up by its key, as
// upsert finds it, and locked by its id (lockedInOrder).
func holdGrantedAgain(ctx context.Context, tx pgx.Tx, tenant string, grants []Grant) error {
	var scopes, principals, roles, sources, conditions []string
	var expires []time.Time
	for _, g := range grants {
		if !g.ExpiresAt.IsZero() {
			scopes, principals, roles = append(scopes, g.Scope.Key()), append(principals, g.Principal.key()), append(roles, string(g.Role))
			sources, expires, conditions = append(sources, g.Source), append(expires, g.ExpiresAt), append(conditions, g.Condition.Expression)
		}
	}
	if len(scopes) == 0 {
		return nil
	}
	return byIndexes(ctx, tx, stmt(nil, lockedInOrder("rbac_grants", "id", bindingOrder, `
		  SELECT x.* FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::timestamptz[], $7::text[])
		    AS k(scope, principal, role, source, expires_at, condition) CROSS JOIN LATERAL (
		    SELECT `+keyCols(bindingOrder, "id")+` FROM rbac_grants WHERE tenant = $1 AND principal = k.principal AND scope = k.scope AND role = k.role
		      AND source = k.source AND coalesce(expires_at, 'infinity') = k.expires_at AND condition = k.condition
		    OFFSET 0) x`), tenant, scopes, principals, roles, sources, expires, conditions))
}

// holdEligible holds, in tx, the eligibilities on a scope a change sets or deletes, by their
// principals and roles, before the change reads the time it decides at: a group's or a principal's
// removal changes those it approves without their scope's lock, and a wait for one would leave that
// time behind.
func holdEligible(ctx context.Context, tx pgx.Tx, tenant string, scope Scope, deleted, set []Binding) error {
	bindings := slices.Concat(deleted, set)
	slices.SortFunc(bindings, func(x, y Binding) int {
		return cmp.Or(strings.Compare(x.Principal.key(), y.Principal.key()), strings.Compare(string(x.Role), string(y.Role)))
	})
	principals, roles := make([]string, len(bindings)), make([]string, len(bindings))
	for i, b := range bindings {
		principals[i], roles[i] = b.Principal.key(), string(b.Role)
	}
	return byIndexes(ctx, tx, stmt(nil, `SELECT FROM unnest($3::text[], $4::text[]) AS b(p, r) CROSS JOIN LATERAL (
		  SELECT FROM rbac_eligibilities WHERE tenant = $1 AND scope = $2 AND principal = b.p AND role = b.r FOR UPDATE) e`,
		tenant, scope.Key(), principals, roles))
}

// revoking is revoke's statement, deleting the grants revokedSQL picks.
const revoking = `DELETE FROM rbac_grants WHERE id = ANY(ARRAY(` + revokedSQL + `)) RETURNING ` + grantColumns

// revokedSQL picks the grants a revoke deletes, selecting their ids. They are found from the
// bindings, each by its principal, scope and role, which every index leading to them seeks: matched
// to the scope's grants instead, a revoke reads every grant on it, which a busy scope holds thousands
// of, while it holds the scope's lock. OFFSET 0 keeps the planner from flattening the lookup into
// such a join. They are locked in order (bindingOrder) before they are deleted, each by its id once
// those found are sorted, as lockedInOrder locks them: deleted as the plan finds them, by their ids
// or where they are stored, they would deadlock with a change ending activations among them, which
// holds no lock of the scope; and sorted as a scan of the table found them, a plan made while the
// table was small read a whole index in that order. Those kept, which the change grants again, are
// passed over as each is locked, as the version it locks holds them. A revoke's ID is read as a
// uuid, and the grant's compared with it by value: compared as text, one written otherwise, as in
// capitals, matched no grant, and the revoke succeeded leaving it in force.
const revokedSQL = `
	SELECT k.id FROM (SELECT DISTINCT x.scope, x.principal, x.id FROM unnest($3::text[], $4::text[], $5::text[], $6::text[]) AS r(principal, role, source, id)
	    CROSS JOIN LATERAL (
	      SELECT scope, principal, id FROM rbac_grants WHERE tenant = $1 AND principal = r.principal AND scope = $2 AND role = r.role
	        AND (r.id = '' AND source = r.source OR id = nullif(r.id, '')::uuid)
	      OFFSET 0) x
	    ORDER BY ` + bindingOrder + `) k
	  CROSS JOIN LATERAL (SELECT FROM rbac_grants g WHERE g.id = k.id
	    AND NOT EXISTS (SELECT FROM unnest($7::text[], $8::text[], $9::text[], $10::timestamptz[], $11::text[])
	      AS kept(principal, role, source, expires_at, condition)
	      WHERE kept.principal = g.principal AND kept.role = g.role AND kept.source = g.source
	        AND kept.expires_at IS NOT DISTINCT FROM g.expires_at AND kept.condition = g.condition)
	    FOR UPDATE) t`

// revokeArgs are revoking's arguments.
func revokeArgs(tenant string, scope Scope, bindings, kept []Binding) []any {
	n := len(bindings)
	principals, roles, sources, ids := make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	for i, b := range bindings {
		principals[i], roles[i], sources[i], ids[i] = b.Principal.key(), string(b.Role), b.Source, b.ID
	}
	m := len(kept)
	keptPrincipals, keptRoles, keptSources, keptConditions := make([]string, m), make([]string, m), make([]string, m), make([]string, m)
	keptExpires := make([]pgtype.Timestamptz, m)
	for i, b := range kept {
		keptPrincipals[i], keptRoles[i], keptSources[i] = b.Principal.key(), string(b.Role), b.Source
		keptExpires[i], keptConditions[i] = pgtype.Timestamptz{Time: b.ExpiresAt, Valid: !b.ExpiresAt.IsZero()}, b.Condition.Expression
	}
	return []any{tenant, scope.Key(), principals, roles, sources, ids, keptPrincipals, keptRoles, keptSources, keptExpires, keptConditions}
}

// GrantFilter picks grants or eligibilities by scope, by principal, or both; at least one is
// required. The zero principal, the anonymous subject's, which a constraint may ask about, holds
// none.
type GrantFilter struct {
	Scopes     []Scope
	Principals []Principal
}

// valid reports whether the filter picks something, by scopes and principals that could be
// stored in a tenant, or the zero principal, whose key no row holds.
func (f GrantFilter) valid(tenant string) bool {
	return len(f.Scopes)+len(f.Principals) > 0 &&
		!slices.ContainsFunc(f.Scopes, func(s Scope) bool { return !s.valid() }) &&
		!slices.ContainsFunc(f.Principals, func(p Principal) bool { return p != (Principal{}) && !p.wellFormed(tenant) })
}

// sql is SQL selecting cols, in order, of the rows of table in tenant $1 in force at $4 that the
// filter matches, on $2 and $3, and their arguments: a statement of its own for each shape, so
// each plans for the index it can use, reading the rows of each of its scopes, or with none of each
// of its principals, in turn (byKey). from is cols as the rows hold them, and what order reads. As
// of a time, history being the table of it, a filter of both reads each principal's rows on each
// of the scopes' types, an equality history's index of a principal's versions seeks, as byType
// tests it, and then the scopes, which that index holds after the type: its index of scopes holds
// no principal, so read by the scope, one principal's eligibilities on the tenant's root read every
// version there, 83 pages beside 300 others' and 427 beside 3,000. A seek costs a few pages however
// few versions the scopes hold, so 3,000 principals' on a path of 4 scopes read 36,000 pages where
// the scopes' versions read 588: it seeks only once history holds versionsBySeek versions on the
// scopes for each principal and scope, counted up to that, and reads by the scope below it.
func (f GrantFilter) sql(history, table, cols, from, order string) (query string, scopes, principals []string) {
	for _, s := range f.Scopes {
		scopes = append(scopes, s.Key())
	}
	slices.Sort(scopes)
	scopes, principals = slices.Compact(scopes), slices.Compact(slices.Sorted(slices.Values(keysOf(f.Principals))))
	keys, col, where := "$2", "scope", "principal = ANY($3::text[])"
	switch {
	case len(principals) == 0:
		where = "$3::text[] IS NULL"
	case len(scopes) == 0:
		keys, col, where = "$3", "principal", "$2::text[] IS NULL"
	case history != "":
		limit := fmt.Sprintf("%d * pg_catalog.cardinality($2::text[])::bigint * pg_catalog.cardinality($3::text[])", versionsBySeek)
		return `WITH counted(few) AS MATERIALIZED (SELECT pg_catalog.count(*) < ` + limit + ` FROM (SELECT FROM ` + history + `
			  WHERE tenant = $1 AND entity = '` + historyEntities[table] + `' AND scope = ANY($2::text[]) LIMIT ` + limit + `) c)
			SELECT ` + cols + ` FROM (SELECT * FROM (` + byKey(keys, table, col, from, "tenant = $1 AND "+where+" AND (expires_at IS NULL OR expires_at > $4)") + `) s
			  WHERE (SELECT few FROM counted)
			UNION ALL
			SELECT r.* FROM pg_catalog.unnest($3::text[]) AS keyed(k)
			CROSS JOIN (SELECT DISTINCT pg_catalog.split_part(s.k, ':', 1) FROM pg_catalog.unnest($2::text[]) AS s(k)) AS t(t) CROSS JOIN LATERAL (
			SELECT ` + from + ` FROM ` + table + ` WHERE tenant = $1 AND principal = keyed.k AND pg_catalog.split_part(scope, ':', 1) = t.t
			  AND scope = ANY($2::text[]) AND (expires_at IS NULL OR expires_at > $4) OFFSET 0) r
			  WHERE NOT (SELECT few FROM counted)) r ORDER BY ` + order, scopes, principals
	}
	return `SELECT ` + cols + ` FROM (` + byKey(keys, table, col, from, "tenant = $1 AND "+where+" AND (expires_at IS NULL OR expires_at > $4)") +
		`) r ORDER BY ` + order, scopes, principals
}

// versionsBySeek is how many versions on its scopes history holds, for each principal and scope a
// filter of both names, past which a list as of a time reads them by the principal: a seek costs
// about three pages, and a version read by the scope a tenth or a fifth of one, so either read costs
// at most a few times the other.
const versionsBySeek = 8

// historyEntities are the entities history records the rows of GrantFilter's tables as.
var historyEntities = map[string]string{"rbac_grants": "grant", "rbac_eligibilities": "eligibility"}

// Grants lists the grants in force that match the filter: who has access to a resource and
// through which ancestor, or what a principal holds (RBAC's assigned roles). It lists them as
// stored, so they can be revoked, even those that give less than their role or nothing: one to
// a tenant's members or the public gives no `:grant` permission, and one of a role no longer in
// the catalog, to a kind no longer declared, or to the public of a role no longer Public gives
// nothing. It has no limit or cursor, so what it returns grows with what matches, as every grant on
// the tenant's scope, or of a group granted on each of its resources.
func (a *Authorizer) Grants(ctx context.Context, tenant string, f GrantFilter) (_ []Grant, err error) {
	defer conflicting(&err)
	if !validID(tenant) || !f.valid(tenant) {
		return nil, fmt.Errorf("%w: Grants needs a tenant and valid scopes or principals", ErrInvalid)
	}
	query, scopes, principals := f.sql(a.history, "rbac_grants", grantColumns, grantColumns+", scope, principal",
		"scope, principal, role, source, expires_at NULLS FIRST, condition, id")
	rows, err := a.queryIndexed(ctx, a.db, query, tenant, scopes, principals, a.cfg.Now())
	if err != nil {
		return nil, err
	}
	return collectGrants(rows)
}

// DeleteGrants revokes grants in a tenant as actor without the checks Apply makes of an actor: the
// host's own counterpart of Import, for the grants it manages, such as those from a source it owns
// (Config.Sources), which Apply can't change. Each names its scope and, as Change.Revoke does, its
// role, principal and source, every grant of the role to the principal from the source there, or
// with an ID that one grant. actor is who they are recorded as revoked by. It locks their scopes
// and principals until the transaction ends, or past 64 the tenant, as Import does. A scope of a
// type the host doesn't have is refused as invalid, as DeleteScopes refuses it.
func (a *Authorizer) DeleteGrants(ctx context.Context, actor Principal, tenant string, grants []Grant) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor, "DeleteGrants")
	defer conflicting(&err)
	if !validID(tenant) {
		return fmt.Errorf("%w: no tenant", ErrInvalid)
	}
	if err := a.identity(actor); err != nil {
		return err
	}
	if len(grants) == 0 {
		return nil
	}
	if len(grants) > MaxBindings {
		return fmt.Errorf("%w: a deletion names at most %d grants", ErrInvalid, MaxBindings)
	}
	byScope, principals := map[Scope][]Binding{}, map[string]bool{}
	var errs []error
	for _, g := range grants {
		if !g.Scope.in(tenant) {
			errs = append(errs, &InvalidError{Binding: g.Binding, Reason: fmt.Sprintf("scope %q is not valid", g.Scope.Key())})
			continue
		}
		if a.scopeType(g.Scope.Type) != nil {
			errs = append(errs, &InvalidError{Binding: g.Binding, Reason: fmt.Sprintf("scope type %q is not one the host checks", g.Scope.Type)})
			continue
		}
		errs = append(errs, checkRevoke(tenant, g.Binding)...)
		byScope[g.Scope] = append(byScope[g.Scope], g.Binding)
		principals[g.Principal.key()] = true
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	scopes := slices.SortedFunc(maps.Keys(byScope), func(x, y Scope) int { return strings.Compare(x.Key(), y.Key()) })
	keys := make([]string, len(scopes))
	for i, s := range scopes {
		keys[i] = s.Key()
	}
	return a.inTx(ctx, tenant, actor, "DeleteGrants", func(tx pgx.Tx) (ChangeEvent, error) {
		if err := lockAll(ctx, tx, tenant, keys, slices.Collect(maps.Keys(principals))); err != nil {
			return ChangeEvent{}, err
		}
		// One round trip for every scope, rather than one each while the locks are held.
		revoked := make([][]Grant, len(scopes))
		stmts := make([]statement, len(scopes))
		for i, s := range scopes {
			stmts[i] = stmt(collecting(&revoked[i], collectGrants), revoking, revokeArgs(tenant, s, byScope[s], nil)...)
		}
		if err := a.byIndexes(ctx, tx, stmts...); err != nil {
			return ChangeEvent{}, err
		}
		return ChangeEvent{Revoked: slices.Concat(revoked...)}, nil
	})
}

// DeleteScope removes every grant, eligibility and deny on a scope, as DeleteScopes does.
func (a *Authorizer) DeleteScope(ctx context.Context, actor Principal, tenant string, s Scope) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor, "DeleteScope")
	defer conflicting(&err)
	return a.deleteScopes(ctx, actor, tenant, "DeleteScope", []Scope{s})
}

// DeleteScopes removes every grant, eligibility and deny on scopes, as actor, as when resources
// or containers are deleted: call it in the transaction that deletes them, through WithTx, once
// with every scope the deletion removes, a container's and those under it. It waits for changes
// to the scopes in progress, so a grant one makes is removed too.
//
// It locks each scope until the transaction ends, or past 64 scopes the tenant, so one call
// holds a bounded number of locks however many scopes it removes. A call for each scope in one
// transaction would hold a lock for each, which PostgreSQL keeps in one table every session
// shares: a few thousand can fill it.
//
// A scope of a type the host doesn't have is refused as invalid, as a typo would otherwise remove
// nothing and succeed. A type the catalog no longer has is still one while Config.Permissions
// lists a permission of it, so to retire a type, keep one listed there until its scopes are
// deleted; DeletePrincipal, DeletePrincipalEverywhere and DeleteTenant remove grants on any type.
func (a *Authorizer) DeleteScopes(ctx context.Context, actor Principal, tenant string, scopes []Scope) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor, "DeleteScopes")
	defer conflicting(&err)
	return a.deleteScopes(ctx, actor, tenant, "DeleteScopes", scopes)
}

func (a *Authorizer) deleteScopes(ctx context.Context, actor Principal, tenant, how string, scopes []Scope) error {
	keys := make([]string, len(scopes))
	for i, s := range scopes {
		if !s.in(tenant) {
			return fmt.Errorf("%w: scope %q is not valid", ErrInvalid, s.Key())
		}
		if err := a.scopeType(s.Type); err != nil {
			return err
		}
		keys[i] = s.Key()
	}
	// A scope listed twice, as on the paths of resources under one container, counts toward
	// maxLocks once, or a few scopes would lock the whole tenant.
	slices.Sort(keys)
	keys = slices.Compact(keys)
	return a.delete(ctx, actor, tenant, how, func(tx pgx.Tx) error { return lockAll(ctx, tx, tenant, keys, nil) },
		deletion{by: "scope", keys: keys, denies: true})
}

// DeletePrincipal removes every grant and eligibility of a principal in a tenant, as actor, with
// its places in groups and an identity's membership, as when it leaves the tenant; or every grant
// to the public, as when a tenant stops allowing public access. An identity or group leaves the
// denies that exempt it and the approvers of the eligibilities it approves, as DeleteGroups takes
// groups out of them: an eligibility only it approves goes too, rather than activate without
// approval. A deny or eligibility naming an identity that commits once it has found those, as
// SetDeny and SetEligibility take no lock of the identities they name, is left naming it, as if set
// after it, for a later removal. A deny naming it still binds it, as it would if it joined again.
func (a *Authorizer) DeletePrincipal(ctx context.Context, actor Principal, tenant string, p Principal) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor, "DeletePrincipal")
	defer conflicting(&err)
	if !p.wellFormed(tenant) {
		return fmt.Errorf("%w: principal %q is not valid", ErrInvalid, p.key())
	}
	return a.delete(ctx, actor, tenant, "DeletePrincipal", func(tx pgx.Tx) error { return lock(ctx, tx, tenant, nil, []string{p.key()}) },
		leaving(p), p.key())
}

// leaving is what DeletePrincipal removes of p in a tenant, with its key as $2.
func leaving(p Principal) deletion {
	del := deletion{by: "principal", keys: []string{p.key()}, where: "principal = $2", members: "principal = $2"}
	if !p.broad() {
		del.named = p.key()
	}
	if p.Kind == Group {
		del.group = p.ID
	}
	return del
}

// DeletePrincipalEverywhere removes an identity from every tenant, as DeletePrincipal does in one,
// as actor, as when it is deleted. A group is its tenant's alone: DeleteGroups removes one. Delete
// it from the host first, so Config.ValidateGrant refuses new grants to it. Each tenant's removals
// reach Config.OnChange as a change of their own. No index finds, across tenants, whom denies
// exempt and eligibilities name as approvers, so finding the tenants it is in reads every one of
// them.
//
// Each tenant's removal takes two locks, or three where a label dimension is Exclusive, so it
// removes a batch of tenants per transaction, to keep a principal in many tenants from filling
// PostgreSQL's lock table: on an error, the batches before it stay removed, and calling it again
// removes the rest. Under WithTx every batch is in the host's transaction, and its locks last until
// that ends.
func (a *Authorizer) DeletePrincipalEverywhere(ctx context.Context, actor, p Principal) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, "", actor, "DeletePrincipalEverywhere")
	defer conflicting(&err)
	// A group is its tenant's alone: one with its id elsewhere is another.
	if p.broad() || p.Kind == Group || !p.wellFormed("") {
		return fmt.Errorf("%w: principal %q is not an identity", ErrInvalid, p.key())
	}
	if err := a.identity(actor); err != nil {
		return err
	}
	exclusive := a.exclusive()
	batch := maxLocks / 2
	if exclusive {
		batch = maxLocks / 3
	}
	for {
		var n int
		err := a.begin(ctx, func(tx pgx.Tx) error {
			done, err := a.recording(ctx, tx, actor, "DeletePrincipalEverywhere", "")
			if err != nil {
				return err
			}
			// What names it, by the indexes leading to the principal, with sequential scans off, as a plan
			// made while the tables were small read every row of each: its places in the order only
			// rbac_members_tenants gives, by = ANY, which a plan doesn't read as fixing the principal, as
			// by equality one skipped through the index leading to the tenant, a descent for each tenant.
			// What names it an approver or exempts it no index finds across tenants, so every row is read,
			// in the table's order, by a range of every ctid, which sequential scans being off doesn't
			// plan away, as TID scans are on too (indexed): with no such range, or with TID scans off,
			// each table was read through a whole index, in its order. In one statement, so the tenants
			// are of one moment: read apart, a change between the reads naming it where it stopped
			// approving had that tenant found by neither, and its grant there kept.
			rows, err := a.queryByIndexes(ctx, tx, tenantsOfIdentity, p.key(), batch)
			if err != nil {
				return err
			}
			tenants, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			n = len(tenants)
			events := make([]ChangeEvent, 0, n)
			// In tenant order, so two of these for one principal never deadlock; each tenant's exclusive
			// lock first, as every change there takes it, so changes in one host transaction take their
			// locks in one order.
			for _, t := range tenants {
				if exclusive {
					if err := lockExclusive(ctx, tx, t); err != nil {
						return err
					}
				}
				if err := lock(ctx, tx, t, nil, []string{p.key()}); err != nil {
					return err
				}
				e, err := a.deleteIn(ctx, tx, t, actor, leaving(p), p.key())
				if err != nil {
					return err
				}
				e.Tenant, e.Actor = t, actor
				events = append(events, e)
			}
			if err := done(); err != nil {
				return err
			}
			for _, e := range events {
				if err := a.report(ctx, tx, e); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil || n < batch {
			return err
		}
	}
}

// DeleteTenant removes every grant, eligibility, custom role, deny, membership and group in a
// tenant, as actor, so a tenant created later with its id starts with none.
func (a *Authorizer) DeleteTenant(ctx context.Context, actor Principal, tenant string) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor, "DeleteTenant")
	defer conflicting(&err)
	return a.delete(ctx, actor, tenant, "DeleteTenant", func(tx pgx.Tx) error { return lockTenant(ctx, tx, tenant) },
		deletion{roles: true, groups: true, denies: true, where: "TRUE", members: "TRUE"})
}

// deletion is what a delete removes in a tenant: the grants and eligibilities, and with denies the
// denies, whose column by is one of keys, and the places in groups too where members picks them;
// or, without by, those where picks; and memberships of the tenant and of its groups where members
// picks (none where it is empty); with roles its custom roles, and with groups its groups. where
// and members read args from $2. named is the key of a principal whose rows by picks, to take out
// of the denies that exempt it and the eligibilities it approves; group is a group whose places in
// groups members picks, which its members' activations may rest on.
//
// With by, each key's rows are found on its own (byKeys) and locked in order before they are
// deleted, places in groups by a ctid as removeGroups finds them, and denies by their keys
// (lockedDenies): DeleteScopes holds its scopes' locks, DeletePrincipal its principal's and
// DeleteGroups its groups', so none waits for another, and each deletes the grants of a principal
// on a scope, which deleted in the order of the index each reads by would deadlock. Found beside
// tenant = $1, or matched to the rows to delete in a semi-join, a generic plan, costing the tenant
// as an average tenant's few rows, finds them by reading every row in the tenant.
type deletion struct {
	roles, groups, denies bool
	by                    string
	keys                  []string
	where, members        string
	named, group          string
}

// The orders grants and eligibilities, places in groups and denies are locked in. Every change
// that locks several of a table's rows takes them in its order, or two would deadlock.
const (
	bindingOrder = "scope, principal, id"
	placeOrder   = "group_id, principal, source"
	denyOrder    = "scope, id"
)

// lockedInOrder is SQL locking, in order, the rows of table that selects find, and selecting key of
// each once it holds it. Each select gives keyCols(order, key) of the rows it finds by key, as the
// indexes leading to the key hold them; those are sorted, and each row then locked by its key on its
// own, so a plan reads no row it doesn't lock. Locked as a scan of the table found them, sorted in
// order, a plan made while the table was small, with sequential scans off, read a whole index in
// that order to pick them, and with them on, the whole table.
func lockedInOrder(table, key, order string, selects ...string) string {
	return lockedSelecting("k."+key, table, key, order, selects...)
}

// lockedSelecting is lockedInOrder selecting out of each row it locks, SQL of k, what a select gave
// of it.
func lockedSelecting(out, table, key, order string, selects ...string) string {
	return `SELECT ` + out + ` FROM (SELECT DISTINCT ` + keyCols(order, key) + ` FROM (` + strings.Join(selects, " UNION ALL ") + ` OFFSET 0) u
		ORDER BY ` + order + `) k CROSS JOIN LATERAL (SELECT FROM ` + table + ` WHERE ` + key + ` = k.` + key + ` FOR UPDATE) t`
}

// keyCols is what a select gives lockedInOrder: the columns of order, and key where order doesn't
// hold it.
func keyCols(order, key string) string {
	if slices.Contains(strings.Split(order, ", "), key) {
		return order
	}
	return order + ", " + key
}

// byIDs is SQL selecting cols of the rows of table whose ids are those of the array ids, each looked
// up on its own.
func byIDs(ids, table, cols string) string {
	return `SELECT r.* FROM pg_catalog.unnest(` + ids + `) AS keyed(i) CROSS JOIN LATERAL (SELECT ` + cols + ` FROM ` + table + ` WHERE id = keyed.i OFFSET 0) r`
}

// delete removes what del picks in a tenant as actor, by how, once lock holds.
func (a *Authorizer) delete(ctx context.Context, actor Principal, tenant, how string, lock func(pgx.Tx) error, del deletion, args ...any) error {
	if !validID(tenant) {
		return fmt.Errorf("%w: no tenant", ErrInvalid)
	}
	if err := a.identity(actor); err != nil {
		return err
	}
	return a.inTx(ctx, tenant, actor, how, func(tx pgx.Tx) (ChangeEvent, error) {
		if err := lock(tx); err != nil {
			return ChangeEvent{}, err
		}
		return a.deleteIn(ctx, tx, tenant, actor, del, args...)
	})
}

// deleteIn removes what del picks in a tenant as actor, in tx, under the delete's locks.
func (a *Authorizer) deleteIn(ctx context.Context, tx pgx.Tx, tenant string, actor Principal, del deletion, args ...any) (ChangeEvent, error) {
	var e ChangeEvent
	// The rows of table del removes, by key, locked in order, or those where picks, and the
	// arguments they are read with.
	picked := func(table, key, order, where string) (string, []any) {
		if del.by == "" {
			return "tenant = $1 AND " + where, slices.Concat([]any{tenant}, args)
		}
		return lockedByKeys(table, key, order, del.by), []any{tenant, del.keys}
	}
	named := []string{del.named}
	// What it changes before the places, each statement with sequential scans off (byIndexes), in one
	// round trip.
	var first []statement
	// Those it approves with its own, in one order, as removeGroups locks them; those it approves by
	// its key (naming), as no other index finds them. Only a principal's removal names one, by its key.
	// It is taken out of those alone, and out of the denies exempting it that it locks below alone, in
	// the next round trip, by their ids and the versions locked: SetEligibility and SetDeny take no
	// lock of an identity they name, so one naming it can commit in between, which, matched by its key
	// again, would be locked out of order, and two removals of identities it names both would
	// deadlock. One committed so is left naming it, for a later removal, as one committed after.
	var approving []int64
	var exempting []pgtype.TID
	if del.named != "" {
		first = append(first, stmt(collecting(&approving, func(rows pgx.Rows) ([]int64, error) { return pgx.CollectRows(rows, pgx.RowTo[int64]) }),
			lockedInOrder("rbac_eligibilities", "id", bindingOrder,
				byKeys("rbac_eligibilities", "id", bindingOrder, del.by, "$2"),
				"SELECT "+keyCols(bindingOrder, "id")+" FROM rbac_eligibilities WHERE "+naming("approvers", "$3")), tenant, del.keys, named))
	}
	eligible, eligibleArgs := picked("rbac_eligibilities", "id", bindingOrder, del.where)
	var ineligible, unapproved []Eligibility
	first = append(first, removing(a, "rbac_eligibilities", eligibilityColumns, collectEligibilities, &ineligible, eligible, eligibleArgs...))
	if del.roles {
		first = append(first, stmt(collecting(&e.DeletedRoles, func(rows pgx.Rows) ([]Role, error) { return pgx.CollectRows(rows, pgx.RowTo[Role]) }),
			`DELETE FROM rbac_roles WHERE tenant = $1 RETURNING id`, tenant))
	}
	switch {
	case del.denies && del.by != "":
		first = append(first, stmt(nil, lockedDenies(byKey("$2", "rbac_denies", del.by, denyKey, "tenant = $1")), tenant, del.keys),
			removing(a, "rbac_denies", denyColumns, collectDenies, &e.DeletedDenies,
				anyOf("ctid", byKey("$2", "rbac_denies", del.by, "ctid", "tenant = $1")), tenant, del.keys))
	case del.denies:
		first = append(first, removing(a, "rbac_denies", denyColumns, collectDenies, &e.DeletedDenies, "tenant = $1 AND "+del.where,
			slices.Concat([]any{tenant}, args)...))
	}
	if del.named != "" {
		first = append(first, stmt(collecting(&exempting, func(rows pgx.Rows) ([]pgtype.TID, error) { return pgx.CollectRows(rows, pgx.RowTo[pgtype.TID]) }),
			lockedDeniesSelecting("d.ctid", "SELECT "+denyKey+" FROM rbac_denies WHERE "+naming("exempt", "$2")), tenant, named))
	}
	// Memberships before the members they reach, as DeleteExpired takes them, so the two never
	// deadlock.
	if del.members != "" {
		first = append(first, removing(a, "rbac_memberships", membershipColumns, collectMemberships, &e.EndedMemberships, "tenant = $1 AND "+del.members,
			slices.Concat([]any{tenant}, args)...))
	}
	if err := a.byIndexes(ctx, tx, first...); err != nil {
		return ChangeEvent{}, err
	}
	var r resting
	var then []statement
	if len(approving) > 0 {
		then = append(then, a.unapproving(tenant, named, approving, &unapproved, &e.Eligible)...)
	}
	if len(exempting) > 0 {
		then = append(then, unexempting(tenant, actor, named, false, exempting, &e.Denies))
	}
	if del.members != "" {
		// A group in none ends no place its members' activations rest on. Only a group's removal
		// names one, by its key.
		if del.group != "" {
			_, held, err := endingPlaces(ctx, tx, lockedSelecting("k.principal", "rbac_members", "ctid", placeOrder,
				byKeys("rbac_members", "ctid", placeOrder, del.by, "$2")), tenant, del.keys)
			if err != nil {
				return ChangeEvent{}, err
			}
			if r, err = a.restingOn(ctx, tx, tenant, nil, held, a.clock.earlier()); err != nil {
				return ChangeEvent{}, err
			}
		}
		places, placesArgs := picked("rbac_members", "ctid", placeOrder, del.members)
		then = append(then, removing(a, "rbac_members", memberColumns, collectMembers, &e.Left, places, placesArgs...))
	}
	if del.groups {
		then = append(then, removing(a, "rbac_groups", groupColumns, collectGroups, &e.DeletedGroups, "tenant = $1", tenant))
	}
	// With the activations it may cut short, in one order, each by its key.
	if len(r.ids) > 0 {
		then = append(then, stmt(nil, lockedInOrder("rbac_grants", "id", bindingOrder, byKeys("rbac_grants", "id", bindingOrder, del.by, "$2"),
			byIDs("$3::text[]::uuid[]", "rbac_grants", keyCols(bindingOrder, "id"))), tenant, del.keys, r.ids))
	}
	granted, grantedArgs := picked("rbac_grants", "id", bindingOrder, del.where)
	then = append(then, removing(a, "rbac_grants", grantColumns, collectGrants, &e.Revoked, granted, grantedArgs...))
	if err := a.byIndexes(ctx, tx, then...); err != nil {
		return ChangeEvent{}, err
	}
	e.Ineligible = slices.Concat(ineligible, unapproved)
	if del.group == "" {
		return e, nil
	}
	// Read once the change holds all it waits for, the activations among them; read where it picked
	// none by the time before too, which a clock gone back since leaves in force (wentBack).
	short, ended, err := a.unrest(ctx, tx, tenant, actor, r, a.cfg.Now())
	e.Shortened, e.Revoked = short, append(e.Revoked, ended...)
	return e, err
}

// unapproving is the statements deleting the eligibilities in a tenant that only principals, by key,
// approve, which without them would need no approval, and taking them out of the others' approvers,
// keeping their order, collecting those it deleted into ended and those it changed into changed.
// The change locks them in order first, and changes only those of held, by id, where it isn't nil,
// as the principals' locks don't keep one naming them from committing meanwhile (deleteIn).
func (a *Authorizer) unapproving(tenant string, keys []string, held []int64, ended, changed *[]Eligibility) []statement {
	// Each found by the keys it names (naming), so it names one of them: none of them is empty.
	where, args := naming("approvers", "$2"), []any{tenant, keys}
	if held != nil {
		where, args = "id = ANY($3::bigint[]) AND "+where, append(args, held)
	}
	return []statement{
		removing(a, "rbac_eligibilities", eligibilityColumns, collectEligibilities, ended, where+" AND approvers OPERATOR(pg_catalog.<@) $2::text[]", args...),
		stmt(collecting(changed, collectEligibilities), `UPDATE rbac_eligibilities SET
		  approvers = array(SELECT k FROM pg_catalog.unnest(approvers) WITH ORDINALITY AS t(k, i) WHERE k <> ALL($2::text[]) ORDER BY i)
		WHERE `+where+`
		RETURNING `+eligibilityColumns, args...),
	}
}

// unexempting is the statement taking principals, by key, out of the exemptions of a tenant's
// denies, and with named out of the principals they name too, keeping each list's order, as actor,
// collecting the denies it changed into changed. The change locks them in order first, and changes
// only those of held, by the versions it locked, where it isn't nil, as unapproving does.
func unexempting(tenant string, actor Principal, keys []string, named bool, held []pgtype.TID, changed *[]Deny) statement {
	// Each found by the keys it names (naming).
	principals, where := "principals", naming("exempt", "$2")
	if named {
		principals = "array(SELECT k FROM pg_catalog.unnest(principals) WITH ORDINALITY AS t(k, i) WHERE k <> ALL($2::text[]) ORDER BY i)"
		where = naming("principals", "$2") + " OR " + where
	}
	args := []any{tenant, keys, actorKey(actor)}
	if held != nil {
		where, args = "ctid = ANY($4::tid[]) AND ("+where+")", append(args, held)
	}
	return stmt(collecting(changed, collectDenies), `UPDATE rbac_denies SET principals = `+principals+`,
		  exempt = array(SELECT k FROM pg_catalog.unnest(exempt) WITH ORDINALITY AS t(k, i) WHERE k <> ALL($2::text[]) ORDER BY i),
		  updated_by = $3, updated_at = pg_catalog.now()
		WHERE `+where+`
		RETURNING `+denyColumns, args...)
}

// collecting is a read collecting rows into got.
func collecting[T any](got *[]T, collect func(pgx.Rows) ([]T, error)) func(pgx.Rows) error {
	return func(rows pgx.Rows) error {
		var err error
		*got, err = collect(rows)
		return err
	}
}

// remove deletes the grants in a tenant that where picks, and returns them for OnChange.
func (a *Authorizer) remove(ctx context.Context, tx pgx.Tx, tenant, where string, args ...any) ([]Grant, error) {
	return removed(ctx, a, tx, "rbac_grants", grantColumns, collectGrants, tenant, where, args...)
}

func removed[T any](ctx context.Context, a *Authorizer, tx pgx.Tx, table, columns string, collect func(pgx.Rows) ([]T, error),
	tenant, where string, args ...any,
) ([]T, error) {
	return removedWhere(ctx, a, tx, table, columns, collect, "tenant = $1 AND "+where, append([]any{tenant}, args...)...)
}

// removedWhere is removed of the rows where alone picks, its arguments from $1: rows picked by key,
// in a tenant they were found in, which beside tenant = $1 a generic plan, costing a tenant's rows
// by averages, would find by reading every row in the tenant. Deleted with sequential scans off
// (byIndexes), as a plan made while the table was small read it whole.
func removedWhere[T any](ctx context.Context, a *Authorizer, tx pgx.Tx, table, columns string, collect func(pgx.Rows) ([]T, error),
	where string, args ...any,
) ([]T, error) {
	var got []T
	err := byIndexes(ctx, tx, removing(a, table, columns, collect, &got, where, args...))
	return got, err
}

// removing is removedWhere's statement, collecting what it removes into got.
func removing[T any](a *Authorizer, table, columns string, collect func(pgx.Rows) ([]T, error), got *[]T, where string, args ...any) statement {
	query := `DELETE FROM ` + table + ` WHERE ` + where
	// Only OnChange reads what was removed, which for a whole tenant can be every row it has.
	if a.cfg.OnChange == nil {
		return stmt(nil, query, args...)
	}
	return stmt(collecting(got, collect), query+` RETURNING `+columns, args...)
}

// DeleteExpired removes grants, eligibilities, group members and tenant memberships that have
// expired, which no longer give or allow anything, and returns how many: those expired by
// Config.Now and by the database's clock both, so history records each as an expiry. It passes over
// those a change is holding, and a membership one of whose places in groups a change holds, rather
// than wait on it, so the next run removes them. It removes a batch at a time, on a pool each in a
// transaction of its own, so none holds many locks, and on an error those it removed before stay
// removed, and it returns how many they were. With each batch it records the latest time a row it
// removes ended at, a membership's for the places it removes with one, which every check and change
// decides no earlier than, so none reads a state its batches left that no moment held; as each
// ended by Config.Now and the database's clock both, a host whose clock runs ahead, or one setting
// Config.Now wrong, can't have a later call decide past the database's clock, and a call decides
// later than its own clock only where a run removed a row that ended after it. A server whose clock
// is behind the time, as a hot standby's behind its primary's, refuses every call reading it
// (ErrConflict) until its clock passes it. It records the time through rbac_expired_through, which
// the application's database role executes in place of writing rbac_expired, and history records
// it. A race PostgreSQL refuses matches ErrConflict.
func (a *Authorizer) DeleteExpired(ctx context.Context) (n int64, err error) {
	a = a.guarded()
	defer a.refused(ctx, &err, "", Principal{}, "DeleteExpired")
	defer conflicting(&err)
	if err := a.writable(); err != nil {
		return 0, err
	}
	return a.deleteExpired(ctx)
}

// expiryBatch is the most rows of a table one of DeleteExpired's transactions picks, so none
// holds the locks of, or records, an unbounded number; but for the places in groups of the
// identities whose memberships it ends, which go with them, however many groups each is in.
var expiryBatch = 1000

func (a *Authorizer) deleteExpired(ctx context.Context) (int64, error) {
	// As of one time, so rows expiring meanwhile can't keep it deleting.
	now := a.cfg.Now()
	// Each batch in a transaction of its own, which history records as expiries no one made. A
	// batch returns how many of its table's rows it picked, and how many rows it removed in all.
	expire := func(batch func(pgx.Tx) (n, all int64, err error)) (n, all int64, err error) {
		err = a.begin(ctx, func(tx pgx.Tx) error {
			// It takes no lock, but as a change it reads what committed before it, which only
			// READ COMMITTED reads: an older snapshot would leave an ended member's newer places.
			b := &pgx.Batch{}
			b.Queue(`SELECT pg_catalog.current_setting('transaction_isolation')`)
			if err := locked(tx.SendBatch(ctx, b)); err != nil {
				return err
			}
			done, err := a.recording(ctx, tx, Principal{}, "DeleteExpired", "expire")
			if err != nil {
				return err
			}
			if n, all, err = batch(tx); err != nil {
				return err
			}
			return done()
		})
		return n, all, err
	}
	statement := func(sql string) func(pgx.Tx) (int64, int64, error) {
		return func(tx pgx.Tx) (n, all int64, err error) {
			err = a.byIndexes(ctx, tx, stmt(into(&n, &all), sql, now, expiryBatch))
			return n, all, err
		}
	}
	// A batch of table's rows expired by Config.Now and by the database's clock too, which history
	// records an expiry by: a row expired by Config.Now alone, which can run ahead of it, would be
	// recorded as deleted. A generic plan, which doesn't know the time, costs the rows expired as a
	// third of the table: taken in no order, they look as cheap to find by reading the whole table as
	// by the index of expiries, and matched in a join to the rows to delete, as cheap to delete by
	// reading every row of every tenant. So a batch is taken in order of expiry and deleted by key,
	// each looked up on its own; places in groups, which have no id, by the version the batch holds.
	expiring := func(table, key string) func(pgx.Tx) (int64, int64, error) {
		return statement(`WITH d AS (DELETE FROM ` + table + ` WHERE ` + key + ` = ANY(ARRAY(
			SELECT ` + key + ` FROM ` + table + ` WHERE expires_at <= least($1, pg_catalog.statement_timestamp())
			ORDER BY expires_at LIMIT $2 FOR UPDATE SKIP LOCKED)) RETURNING expires_at), ` + expiredThroughSQL("d") + `
		SELECT pg_catalog.count(*), pg_catalog.count(*) FROM d, recorded`)
	}
	var total int64
	for _, batch := range []func(pgx.Tx) (int64, int64, error){
		expiring("rbac_grants", "id"),
		expiring("rbac_eligibilities", "id"),
		expiring("rbac_members", "ctid"),
		func(tx pgx.Tx) (int64, int64, error) { return a.endMemberships(ctx, tx, now) },
	} {
		for {
			// A batch that failed, even once its statement ran, removed nothing.
			n, all, err := expire(batch)
			if err != nil {
				return total, a.unmigratedExpiry(ctx, err)
			}
			total += all
			// One that removed nothing passed over every membership it picked, which the next would
			// pick again.
			if n < int64(expiryBatch) || all == 0 {
				break
			}
		}
	}
	return total, nil
}

// unmigratedExpiry is err, a batch of DeleteExpired's failing, or where PostgreSQL refused it for
// calling a function that doesn't exist, and rbac_expired_through doesn't, as before
// 0032_expired_writes is applied, ErrInvalid saying so, which PostgreSQL's hint, to cast the
// arguments, doesn't.
func (a *Authorizer) unmigratedExpiry(ctx context.Context, err error) error {
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "42883" {
		return err
	}
	var missing bool
	if a.db.QueryRow(ctx, `SELECT pg_catalog.to_regprocedure('rbac_expired_through(timestamptz)') IS NULL`).Scan(&missing) != nil || !missing {
		return err
	}
	return fmt.Errorf("%w: DeleteExpired records the time it deleted by through rbac_expired_through, which 0032_expired_writes makes: migrate first: %w", ErrInvalid, err)
}

// endMemberships ends, in tx, a batch of the memberships expired by now, and returns how many it
// picked and how many rows it removed in all. An identity whose membership ended leaves the
// tenant's groups with it, as one that leaves the tenant does, so joining again gives back none
// of the groups it was in. Its own grants and eligibilities stay, as they do for an identity
// granted roles in a tenant it isn't in; its activations, which last no longer than the membership,
// have ended with it.
//
// It reads the places in a statement after the one taking the memberships, whose snapshot would
// predate a join that committed, releasing a membership, while that statement ran, and leave the
// place it made. Holding the membership, it waits on no change holding a place, which may roll
// back the place's removal: it passes over that membership, for the next run.
func (a *Authorizer) endMemberships(ctx context.Context, tx pgx.Tx, now time.Time) (picked, all int64, err error) {
	// Ordered, so a generic plan finds the batch by the index of expiries, as deleteExpired's.
	rows, err := a.queryByIndexes(ctx, tx, `SELECT tenant, principal FROM rbac_memberships
		WHERE expires_at <= least($1, pg_catalog.statement_timestamp()) ORDER BY expires_at LIMIT $2 FOR UPDATE SKIP LOCKED`, now, expiryBatch)
	if err != nil {
		return 0, 0, err
	}
	tenants, principals, err := tenantPrincipals(rows)
	if err != nil || len(tenants) == 0 {
		return 0, 0, err
	}
	picked = int64(len(tenants))
	// Those whose every place it now holds: no change can add one while it holds the membership,
	// as a join holds the membership it joins with.
	rows, err = a.queryByIndexes(ctx, tx, `SELECT p.tenant, p.principal FROM unnest($1::text[], $2::text[]) AS p(tenant, principal)
		WHERE (SELECT pg_catalog.count(*) FROM rbac_members m WHERE m.tenant = p.tenant AND m.principal = p.principal) = (SELECT pg_catalog.count(*) FROM (
		  SELECT FROM rbac_members m WHERE m.tenant = p.tenant AND m.principal = p.principal FOR UPDATE SKIP LOCKED) held)`,
		tenants, principals)
	if err != nil {
		return 0, 0, err
	}
	if tenants, principals, err = tenantPrincipals(rows); err != nil || len(tenants) == 0 {
		return picked, 0, err
	}
	// Of the memberships alone: a place of an identity that is no member gives nothing, ended or not.
	err = a.byIndexes(ctx, tx, stmt(into(&all), `
		WITH ended AS (
		  DELETE FROM rbac_memberships ms USING unnest($1::text[], $2::text[]) AS p(tenant, principal)
		  WHERE ms.tenant = p.tenant AND ms.principal = p.principal
		  RETURNING ms.tenant, ms.principal, ms.expires_at
		), left_groups AS (
		  DELETE FROM rbac_members m USING ended e WHERE m.tenant = e.tenant AND m.principal = e.principal RETURNING 1
		), `+expiredThroughSQL("ended")+`
		SELECT (SELECT pg_catalog.count(*) FROM ended) + (SELECT pg_catalog.count(*) FROM left_groups) FROM recorded`, tenants, principals))
	return picked, all, err
}

// expiredThroughSQL is SQL defining, in a WITH of a batch of DeleteExpired, after removed, the rows
// it removes with their expires_at, recorded(n), which the batch's statement reads so that it runs:
// the latest of those recorded in rbac_expired, where it removes any, through rbac_expired_through,
// which deletes the times recorded no later, passing over those another run is deleting. Every
// check and change decides no earlier than the latest time recorded that it sees (decidedSQL), and
// one seeing a row the batch removed sees the time too, as they commit together, so it reads no
// state the batch left that no moment held, as a later-ending place a deny binds a subject by
// removed and an earlier-ending one its power comes through passed over or not reached yet. The
// time is of what it removes, which ended by Config.Now and the database's clock both, so a call
// decides later than its own clock only where a row that ended after it is gone: recorded as the
// run's clock, every run, whatever it removed, had every call of a host whose clock is behind the
// run's decide later than it reads, and a change in flight tried again. Only rbac_expired_through
// writes the table, as its owner, refusing a time past the database's clock, so neither of two runs
// waits for the other, the latest stays, and history records each time.
func expiredThroughSQL(removed string) string {
	return `recorded(n) AS (
		  SELECT pg_catalog.count(rbac_expired_through(e.until)) FROM (SELECT pg_catalog.max(expires_at) AS until FROM ` + removed + `) e WHERE e.until IS NOT NULL
		)`
}

// tenantPrincipals collects rows of a tenant and a principal's key.
func tenantPrincipals(rows pgx.Rows) (tenants, principals []string, err error) {
	var tenant, principal string
	_, err = pgx.ForEachRow(rows, []any{&tenant, &principal}, func() error {
		tenants, principals = append(tenants, tenant), append(principals, principal)
		return nil
	})
	return tenants, principals, err
}
