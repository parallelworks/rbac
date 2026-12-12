package rbac

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// ManageGroups is the permission to create, replace and delete a tenant's groups, held on the
// tenant. GroupMembers is the permission to change a group's members, held on its scope or the
// tenant; adding one gives it what the group holds, so that takes the power to grant it too
// (ChangeMembers). Both change access.
const (
	ManageGroups Permission = "tenant:groups"
	GroupMembers Permission = "group:members"
)

// GroupScope is the type of the scope a group is, which a host's catalog gives roles on, as on any
// scope: groups are directly under the tenant.
const GroupScope = "group"

// MaxGroupDepth is how many groups a chain of groups, each in the next, holds at most.
const MaxGroupDepth = 8

// MaxPlacesInGroup is how many places in force a principal has in one group, each from a source of
// its own, as MaxGrantsPerRole bounds a role's grants: those from each source the host owns
// (Config.Sources) counted apart.
const MaxPlacesInGroup = 20

// MaxGroupsOfPrincipal is how many groups a principal, an identity or a group, is in directly, by
// places in force: those it is in from each source the host owns (Config.Sources) counted apart, as
// for MaxPlacesInGroup. A check reads each group its subject is in, through those they are in, each
// once, which this bounds only level by level: an identity in 300 groups each in 300 others reaches
// 90,300, and only the tenant's groups bound how many. Nothing bounds them together, as whether
// nesting a group keeps every identity under it within a bound turns on each one's other groups,
// which the change would read under the tenant's nesting lock: seconds, for a group of thousands.
const MaxGroupsOfPrincipal = 1000

// Membership is an identity's membership of a tenant. A member holds what it is granted there and
// what is granted to the tenant's members; a guest only what it is granted; and a suspended one
// keeps its grants and groups but holds only what the public does until the suspension is lifted,
// still bound by the denies that name its groups or the tenant's members. The host keeps
// memberships with SetMemberships and ends them with DeletePrincipal.
type Membership struct {
	// Tenant is set on memberships read back.
	Tenant    string
	Principal Principal
	Guest     bool
	Suspended bool
	// Source is who keeps it, as Binding.Source is for grants: empty, or the host's, such as a
	// directory it syncs from.
	Source string
	// ExpiresAt ends it; zero never does. Ending it sooner, or removing it, cuts short the
	// identity's activations to it, as each rests on it, whichever eligibility it was made through
	// (Eligibility).
	ExpiresAt time.Time
	Note      string
	// CreatedBy, CreatedAt, UpdatedBy and UpdatedAt are set on memberships read back.
	CreatedBy Principal
	CreatedAt time.Time
	UpdatedBy Principal
	UpdatedAt time.Time
}

// GroupDefinition is a tenant's group of identities and other groups. `group:<id>` in a grant, a
// deny or an eligibility names it only in its tenant.
type GroupDefinition struct {
	// ID names it in its tenant: any text without NUL, of at most MaxName characters. Never reuse
	// one: grants to a group are by its id.
	ID          string
	Name        string
	Description string
	// Source is who keeps it: empty, or the host's (Config.Sources), whose groups only the host
	// changes.
	Source string
	// CreatedBy, CreatedAt, UpdatedBy and UpdatedAt are set on groups read back.
	CreatedBy Principal
	CreatedAt time.Time
	UpdatedBy Principal
	UpdatedAt time.Time
}

// Member is one principal in a group, from a source: an identity that is a member or guest of the
// tenant, or another of the tenant's groups, whose members are then the group's too, at most
// MaxGroupDepth groups deep.
type Member struct {
	Group     string
	Principal Principal
	Source    string
	// ExpiresAt ends it; zero never does. Ending it sooner, or removing it, cuts short the
	// activations made through an eligibility of the group, or of a group it is in, by the
	// identities it puts there, to the latest end of the paths they have left to that group, or
	// ends them (Eligibility).
	ExpiresAt time.Time
	Note      string
	// CreatedBy, CreatedAt, UpdatedBy and UpdatedAt are set on members read back.
	CreatedBy Principal
	CreatedAt time.Time
	UpdatedBy Principal
	UpdatedAt time.Time
}

func validGroupID(id string) bool {
	return id != "" && utf8.RuneCountInString(id) <= MaxName && validText(id)
}

// checkSource returns why a source can't be stored.
func checkSource(s string) string {
	switch {
	case !validSource(s):
		return "a source is lowercase letters, digits and . _ : / -, starting with a letter, of at most 63"
	case reservedSource(s):
		return "a source starting rbac is reserved for the package"
	}
	return ""
}

// checkExpiry returns why an expiry can't be stored at now, or "" if it can: none, or one to come
// by the end of 9999-12-30, which is in 9999 in every time zone, the last year JSON and RFC 3339
// write, so the expiry, and history, can be written as text wherever it is read.
func checkExpiry(expires, now time.Time) string {
	switch {
	case expires.IsZero():
		return ""
	case !expires.After(now):
		return "already expired"
	case expires.After(latest):
		return "expires after 9999-12-30"
	}
	return ""
}

// checkKept returns why a membership's or member's source, expiry and note can't be stored at now.
func checkKept(source string, expires time.Time, note string, now time.Time) []string {
	var errs []string
	if reason := checkSource(source); reason != "" {
		errs = append(errs, reason)
	}
	if reason := checkExpiry(expires, now); reason != "" {
		errs = append(errs, reason)
	}
	if !validNote(note) {
		errs = append(errs, fmt.Sprintf("a note is text of at most %d characters", MaxNote))
	}
	return errs
}

// checkMembership returns why a membership can't be stored at now.
func (a *Authorizer) checkMembership(m Membership, now time.Time) error {
	var errs []string
	if !a.acts(m.Principal.Kind) || !validID(m.Principal.ID) {
		errs = append(errs, "only an identity, a user or a declared kind, is a member of a tenant")
	}
	errs = append(errs, checkKept(m.Source, m.ExpiresAt, m.Note, now)...)
	if len(errs) > 0 {
		return fmt.Errorf("%w: membership of %s: %s", ErrInvalid, m.Principal.key(), strings.Join(errs, "; "))
	}
	return nil
}

// keptAgain checks, under a change's locks, the memberships or members it checked before its
// transaction, at the time it reads there, as a change checks a grant's end again: one ending while
// it waited would be stored and reported already ended.
func keptAgain[T any](set []T, now time.Time, check func(T, time.Time) error) error {
	errs := make([]error, len(set))
	for i, m := range set {
		errs[i] = check(m, now)
	}
	return errors.Join(errs...)
}

// SetMemberships makes identities members or guests of a tenant, or changes how, as actor: the
// host's own write, without the checks a change by a tenant's admins has, as Import is for grants,
// so no constraint or deny freezing changes to grants stops it ending or suspending a membership.
// It reports the memberships it set or changed. An identity whose membership had ended joins again
// in none of the groups it was in, whether or not DeleteExpired has run since, as a membership
// made by actor now. Config.ValidateGrant is asked about none of what an identity holds: a host
// whose policy decides by membership, as none privileged for a guest, checks what one holds when
// it makes it a guest or lifts its suspension. The places in groups of a membership that ended
// while it took its locks it removes without waiting for them: where another transaction holds one,
// as a group's deletion, it is tried again (ErrConflict), rather than decide at a time the wait
// left behind; under WithTx, roll the host's transaction back and run it again, as for any
// conflict.
func (a *Authorizer) SetMemberships(ctx context.Context, actor Principal, tenant string, ms []Membership) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor, "SetMemberships")
	defer conflicting(&err)
	if !validID(tenant) {
		return fmt.Errorf("%w: no tenant", ErrInvalid)
	}
	if err := a.identity(actor); err != nil {
		return err
	}
	if len(ms) == 0 {
		return nil
	}
	if len(ms) > MaxBindings {
		return fmt.Errorf("%w: a change sets at most %d memberships", ErrInvalid, MaxBindings)
	}
	now := a.cfg.Now()
	// The last of one principal's, as a change can't set a row twice.
	byPrincipal := map[Principal]Membership{}
	var errs []error
	for _, m := range ms {
		m.ExpiresAt = stored(m.ExpiresAt)
		errs = append(errs, a.checkMembership(m, now))
		byPrincipal[m.Principal] = m
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	set := slices.SortedFunc(maps.Values(byPrincipal), func(x, y Membership) int { return strings.Compare(x.Principal.key(), y.Principal.key()) })
	n := len(set)
	kinds, ids, sources, notes := make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	guests, suspended, expires := make([]bool, n), make([]bool, n), make([]pgtype.Timestamptz, n)
	keys := make([]string, n)
	var ending []string
	for i, m := range set {
		kinds[i], ids[i], sources[i], notes[i] = string(m.Principal.Kind), m.Principal.ID, m.Source, m.Note
		guests[i], suspended[i] = m.Guest, m.Suspended
		expires[i] = pgtype.Timestamptz{Time: m.ExpiresAt, Valid: !m.ExpiresAt.IsZero()}
		keys[i] = m.Principal.key()
		if !m.ExpiresAt.IsZero() {
			ending = append(ending, keys[i])
		}
	}
	return a.inTxReaching(ctx, tenant, actor, "SetMemberships", func(tx pgx.Tx) (ChangeEvent, []string, error) {
		if err := lockAll(ctx, tx, tenant, nil, keys); err != nil {
			return ChangeEvent{}, nil, err
		}
		// An ended membership's groups go, as DeleteExpired would remove them, and any places of an
		// identity with no membership, which joins in none. The places of each key leaving are found on
		// its own and locked in order, as removeGroups finds and locks its own; each key's membership is
		// looked up on its own, as in widening, and OFFSET 0 keeps a generic plan from making that an
		// anti-join that reads every one.
		// Its end is tested as no index holds it, so a plan made by statistics from a near-empty table
		// can't read the ended memberships of every tenant by the index of expiries for those.
		leaving := lockedAnyOf("rbac_members", "ctid", placeOrder, byKeys("rbac_members", "ctid", placeOrder, "principal", `(
			  ARRAY(SELECT m.principal FROM pg_catalog.unnest($2::text[]) AS k CROSS JOIN LATERAL (SELECT principal FROM rbac_memberships
			    WHERE tenant = $1 AND principal = k AND coalesce(expires_at, 'infinity') <= $3 OFFSET 0) m)
			  OPERATOR(pg_catalog.||) ARRAY(SELECT k FROM pg_catalog.unnest($2::text[]) AS k WHERE NOT EXISTS (SELECT FROM rbac_memberships WHERE tenant = $1 AND principal = k OFFSET 0)))`))
		// The places of the memberships that had ended at the time the change picks what it holds by
		// (earlier) are held before it reads the time it decides at, as are the activations resting on
		// a membership it makes end: a wait for them would leave the time behind. Not those of every
		// membership with an end, any of which could have ended by then: a host setting again the ends
		// of a thousand members in fifty groups each would hold 50,000 places it leaves as they are,
		// and wait for any a group's deletion holds. The places of one that ends in between, which it
		// doesn't hold, the removal takes without waiting (NOWAIT), and where another transaction holds
		// one, the change is tried again (ErrConflict). Every membership it sets, ended or not, it holds
		// before them, as DeleteExpired takes memberships before their places, so the two never
		// deadlock: DeleteExpired, which takes no lock, may be deleting one that has ended by its clock,
		// which the upsert would wait for. In a statement of its own, as a subquery's lock is taken only
		// once its statement reads the subquery, which one finding no places to read never does.
		// Each membership locked by its key, in order, as lockedInOrder locks rows.
		was := a.clock.earlier()
		if err := a.byIndexes(ctx, tx,
			stmt(nil, `SELECT FROM (SELECT DISTINCT k COLLATE "C" AS k FROM pg_catalog.unnest($2::text[]) AS k ORDER BY 1) k
				CROSS JOIN LATERAL (SELECT FROM rbac_memberships WHERE tenant = $1 AND principal = k.k FOR UPDATE) m`, tenant, keys),
			stmt(nil, `SELECT FROM rbac_members WHERE `+leaving, tenant, keys, was),
		); err != nil {
			return ChangeEvent{}, nil, err
		}
		r, err := a.restingOn(ctx, tx, tenant, ending, nil, was)
		if err != nil {
			return ChangeEvent{}, nil, err
		}
		if err := holdResting(ctx, tx, r); err != nil {
			return ChangeEvent{}, nil, err
		}
		// One time for every statement, under the locks: a membership ending between two reads would
		// be made anew yet keep its groups.
		at := a.cfg.Now()
		if err := keptAgain(set, at, a.checkMembership); err != nil {
			return ChangeEvent{}, nil, err
		}
		var widened []string
		if a.exclusive() {
			if widened, err = widening(ctx, tx, tenant, set, keys, at); err != nil {
				return ChangeEvent{}, nil, err
			}
		}
		left, err := removedWhere(ctx, a, tx, "rbac_members", memberColumns, collectMembers,
			strings.ReplaceAll(leaving, "FOR UPDATE", "FOR UPDATE NOWAIT"), tenant, keys, at)
		if err != nil {
			return ChangeEvent{}, nil, err
		}
		rows, err := a.queryIndexed(ctx, tx, `
			INSERT INTO rbac_memberships AS m (tenant, principal_kind, principal_id, guest, suspended, source, expires_at, note,
			  created_by, updated_by)
			SELECT $1, k, i, g, s, src, e, n, $9, $9
			FROM unnest($2::text[], $3::text[], $4::bool[], $5::bool[], $6::text[], $7::timestamptz[], $8::text[]) AS t(k, i, g, s, src, e, n)
			ON CONFLICT (tenant, principal) DO UPDATE SET guest = EXCLUDED.guest, suspended = EXCLUDED.suspended,
			  source = EXCLUDED.source, expires_at = EXCLUDED.expires_at, note = EXCLUDED.note,
			  created_by = CASE WHEN m.expires_at <= $10 THEN EXCLUDED.created_by ELSE m.created_by END,
			  created_at = CASE WHEN m.expires_at <= $10 THEN EXCLUDED.created_at ELSE m.created_at END,
			  updated_by = EXCLUDED.updated_by, updated_at = pg_catalog.now()
			WHERE (m.guest, m.suspended, m.source, m.expires_at, m.note)
			  IS DISTINCT FROM (EXCLUDED.guest, EXCLUDED.suspended, EXCLUDED.source, EXCLUDED.expires_at, EXCLUDED.note)
			RETURNING `+membershipColumns,
			tenant, kinds, ids, guests, suspended, sources, expires, notes, actorKey(actor), at)
		if err != nil {
			return ChangeEvent{}, nil, err
		}
		changed, err := collectMemberships(rows)
		if err != nil {
			return ChangeEvent{}, nil, err
		}
		e := ChangeEvent{Memberships: changed, Left: left}
		e.Shortened, e.Revoked, err = a.unrest(ctx, tx, tenant, actor, r, at)
		return e, widened, err
	})
}

// widening reads, on tx before set is stored, the memberships in force of its identities, by keys,
// and returns the keys of those whose memberships set widens what they hold, or will hold once a
// suspension is lifted, which their exclusive values are checked for. A suspended membership holds
// only what the public does, so suspending one never widens what it holds, nor does a suspended
// guest's, as the exclusive values count an identity's own grants before it joins; but a member's
// made, renewed or lifted from a guest's while suspended will hold more once lifted, which lifting
// it would then be refused for. One that only ends sooner, makes a member a guest, which holds what
// it did but what the tenant's members are granted, or changes its source or note, is a removal or
// no change, never refused.
func widening(ctx context.Context, tx pgx.Tx, tenant string, set []Membership, keys []string, at time.Time) ([]string, error) {
	// Each key's membership is looked up on its own: as a join, a generic plan, costing the tenant's
	// memberships by averages, reads every one. OFFSET 0 keeps the planner from making it one.
	rows, err := queryByIndexes(ctx, tx, `SELECT m.principal, m.guest, m.suspended, m.expires_at FROM pg_catalog.unnest($2::text[]) AS k
		CROSS JOIN LATERAL (SELECT principal, guest, suspended, expires_at FROM rbac_memberships
		  WHERE tenant = $1 AND principal = k AND (expires_at IS NULL OR expires_at > $3) OFFSET 0) m`, tenant, keys, at)
	if err != nil {
		return nil, err
	}
	was := map[string]Membership{}
	var key string
	var row Membership
	var expires *time.Time
	if _, err := pgx.ForEachRow(rows, []any{&key, &row.Guest, &row.Suspended, &expires}, func() error {
		row.ExpiresAt = time.Time{}
		if expires != nil {
			row.ExpiresAt = *expires
		}
		was[key] = row
		return nil
	}); err != nil {
		return nil, err
	}
	var widened []string
	for i, m := range set {
		old, ok := was[keys[i]]
		switch {
		case m.Suspended && (m.Guest || ok && !old.Guest):
		case m.Suspended:
			widened = append(widened, keys[i])
		case !ok || old.Guest && !m.Guest || old.Suspended || outlasts(m.ExpiresAt, old.ExpiresAt):
			widened = append(widened, keys[i])
		}
	}
	return widened, nil
}

// outlasts reports whether what ends at end, zero for never, lasts past was.
func outlasts(end, was time.Time) bool {
	return !was.IsZero() && (end.IsZero() || end.After(was))
}

// Memberships lists a tenant's memberships in force, by principal: of those principals, or with
// none, all. It has no limit or cursor, so with none, what it returns grows with the tenant's
// members and guests.
func (a *Authorizer) Memberships(ctx context.Context, tenant string, principals []Principal) (_ []Membership, err error) {
	defer conflicting(&err)
	// The zero principal, the anonymous subject's, which a constraint may ask about, has none.
	if !validID(tenant) || slices.ContainsFunc(principals, func(p Principal) bool { return p != (Principal{}) && !p.wellFormed(tenant) }) {
		return nil, fmt.Errorf("%w: Memberships needs a tenant and valid principals", ErrInvalid)
	}
	// A statement of its own for each shape, as GrantFilter's: one plan for both, cached generic
	// once a connection has listed the tenant, reads every membership to find the principals'.
	which, keys := "$2::text[] IS NULL", []string(nil)
	if len(principals) > 0 {
		which, keys = "principal = ANY($2::text[])", keysOf(principals)
	}
	rows, err := a.queryIndexed(ctx, a.db, `SELECT `+membershipColumns+` FROM rbac_memberships
		WHERE tenant = $1 AND `+which+` AND (expires_at IS NULL OR expires_at > $3)
		ORDER BY principal`, tenant, keys, a.cfg.Now())
	if err != nil {
		return nil, err
	}
	return collectMemberships(rows)
}

// MembershipsOf lists an identity's memberships in force in every tenant, by tenant. It has no
// limit or cursor, so what it returns grows with the tenants the identity is a member or guest of.
func (a *Authorizer) MembershipsOf(ctx context.Context, p Principal) (_ []Membership, err error) {
	defer conflicting(&err)
	// The zero principal, the anonymous subject's, which a constraint may ask about, has none.
	if p == (Principal{}) {
		return nil, nil
	}
	if !validName(string(p.Kind)) || !validID(p.ID) {
		return nil, fmt.Errorf("%w: MembershipsOf needs a kind and an id of text without NUL of at most %d bytes", ErrInvalid, MaxID)
	}
	rows, err := a.queryIndexed(ctx, a.db, `SELECT `+membershipColumns+` FROM rbac_memberships
		WHERE principal = $1 AND (expires_at IS NULL OR expires_at > $2) ORDER BY tenant`, p.key(), a.cfg.Now())
	if err != nil {
		return nil, err
	}
	return collectMemberships(rows)
}

const membershipColumns = `tenant, principal_kind, principal_id, guest, suspended, source, expires_at, note,
	created_by, created_at, updated_by, updated_at`

func collectMemberships(rows pgx.Rows) ([]Membership, error) {
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Membership, error) {
		var m Membership
		var expires *time.Time
		var createdBy, updatedBy string
		err := row.Scan(&m.Tenant, &m.Principal.Kind, &m.Principal.ID, &m.Guest, &m.Suspended, &m.Source, &expires, &m.Note,
			&createdBy, &m.CreatedAt, &updatedBy, &m.UpdatedAt)
		if expires != nil {
			m.ExpiresAt = *expires
		}
		m.CreatedBy, m.UpdatedBy = parsePrincipal(createdBy), parsePrincipal(updatedBy)
		return m, err
	})
}

// checkGroup returns why a group can't be stored.
func checkGroup(g GroupDefinition) error {
	var errs []string
	if !validGroupID(g.ID) {
		errs = append(errs, fmt.Sprintf("an id is text without NUL of 1 to %d characters", MaxName))
	}
	if utf8.RuneCountInString(g.Name) > MaxName || utf8.RuneCountInString(g.Description) > MaxDescription ||
		!validText(g.Name) || !validText(g.Description) {
		errs = append(errs, fmt.Sprintf("a name is text of at most %d characters and a description %d", MaxName, MaxDescription))
	}
	if reason := checkSource(g.Source); reason != "" {
		errs = append(errs, reason)
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: group %q: %s", ErrInvalid, g.ID, strings.Join(errs, "; "))
	}
	return nil
}

// SetGroup creates a group in a tenant, or renames or redescribes one, as actor, who needs
// ManageGroups on the tenant as Config.ResourceOf gives it, not removed by a constraint nor refused
// by its label, nor by the group's, as Config.ResourceOf gives the group. A group from a source the
// host owns (Config.Sources) only the host changes, with ImportGroups.
func (a *Authorizer) SetGroup(ctx context.Context, actor Subject, tenant string, g GroupDefinition) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor.Principal, "SetGroup")
	defer conflicting(&err)
	if !validID(tenant) {
		return fmt.Errorf("%w: no tenant", ErrInvalid)
	}
	if err := a.subject(actor); err != nil {
		return err
	}
	root, err := a.groupsTenant(ctx, tenant)
	if err != nil {
		return err
	}
	labels := a.tenantLabels(ctx, actor, tenant)
	values, err := a.mayManageGroups(ctx, a.db, actor, ManageGroups, root, labels)
	if err != nil {
		return err
	}
	if err := checkGroup(g); err != nil {
		return err
	}
	if a.owned[g.Source] {
		return fmt.Errorf("%w: group %q: only the host makes groups from %s, through ImportGroups", ErrInvalid, g.ID, g.Source)
	}
	group, err := a.groupLabeled(ctx, tenant, g.ID, labels, values, false)
	if err != nil {
		return err
	}
	return a.inTx(ctx, tenant, actor.Principal, "SetGroup", func(tx pgx.Tx) (ChangeEvent, error) {
		if err := lock(ctx, tx, tenant, []string{groupKey(g.ID)}, nil); err != nil {
			return ChangeEvent{}, err
		}
		labels.seal()
		values, err := a.mayManageGroups(ctx, tx, actor, ManageGroups, root, labels)
		if err != nil {
			return ChangeEvent{}, err
		}
		if err := a.labelAllows(ctx, tx, group, nil, labels, ManageGroups, values); err != nil {
			return ChangeEvent{}, err
		}
		if err := a.notOwnedGroups(ctx, tx, tenant, []string{g.ID}); err != nil {
			return ChangeEvent{}, err
		}
		set, err := upsertGroups(ctx, tx, tenant, actor.Principal, []GroupDefinition{g})
		return ChangeEvent{Groups: set}, err
	})
}

// ImportGroups creates groups in a tenant or replaces them, as actor: the host's own write, as for
// a directory it syncs from, without the checks SetGroup makes of an actor. Taking over a group
// the tenant made, from one of Config.Sources, removes the members it has from no source of the
// host's, which ChangeEvent.Left reports.
func (a *Authorizer) ImportGroups(ctx context.Context, actor Principal, tenant string, groups []GroupDefinition) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor, "ImportGroups")
	defer conflicting(&err)
	if !validID(tenant) {
		return fmt.Errorf("%w: no tenant", ErrInvalid)
	}
	if err := a.identity(actor); err != nil {
		return err
	}
	if len(groups) == 0 {
		return nil
	}
	if len(groups) > MaxBindings {
		return fmt.Errorf("%w: an import stores at most %d groups", ErrInvalid, MaxBindings)
	}
	byID := map[string]GroupDefinition{}
	var errs []error
	for _, g := range groups {
		errs = append(errs, checkGroup(g))
		byID[g.ID] = g
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	set := slices.SortedFunc(maps.Values(byID), func(x, y GroupDefinition) int { return strings.Compare(x.ID, y.ID) })
	keys := make([]string, len(set))
	for i, g := range set {
		keys[i] = groupKey(g.ID)
	}
	return a.inTx(ctx, tenant, actor, "ImportGroups", func(tx pgx.Tx) (ChangeEvent, error) {
		if err := lockAll(ctx, tx, tenant, keys, nil); err != nil {
			return ChangeEvent{}, err
		}
		taken, err := a.takenOver(ctx, tx, tenant, set)
		if err != nil {
			return ChangeEvent{}, err
		}
		changed, err := upsertGroups(ctx, tx, tenant, actor, set)
		if err != nil || len(taken) == 0 {
			return ChangeEvent{Groups: changed}, err
		}
		// Those a tenant put in a group it made were checked as granting what it held then, not
		// what the host grants its own, as it may once it holds the group.
		const tenants = "tenant = $1 AND source <> ALL($3::text[])"
		owned := slices.Sorted(maps.Keys(a.owned))
		identities, groups, err := endingPlaces(ctx, tx, `
			SELECT m.principal FROM pg_catalog.unnest($2::text[]) AS k(g) CROSS JOIN LATERAL (
			  SELECT principal FROM rbac_members WHERE `+tenants+` AND group_id = k.g
			  ORDER BY principal, source FOR UPDATE) m`, tenant, taken, owned)
		if err != nil {
			return ChangeEvent{}, err
		}
		// Held with the places, before the time they are cut short at is read.
		r, err := a.restingOn(ctx, tx, tenant, identities, groups, a.clock.earlier())
		if err != nil {
			return ChangeEvent{}, err
		}
		if err := holdResting(ctx, tx, r); err != nil {
			return ChangeEvent{}, err
		}
		now := a.cfg.Now()
		e := ChangeEvent{Groups: changed}
		// Each group's found on its own, as removeGroups finds them.
		if e.Left, err = removedWhere(ctx, a, tx, "rbac_members", memberColumns, collectMembers,
			lockedAnyOf("rbac_members", "ctid", placeOrder, seekBy("$2", "rbac_members", "group_id", keyCols(placeOrder, "ctid"), tenants)), tenant, taken, owned); err != nil {
			return ChangeEvent{}, err
		}
		e.Shortened, e.Revoked, err = a.unrest(ctx, tx, tenant, actor, r, now)
		return e, err
	})
}

// takenOver returns, of the groups an import sets, those it takes from the tenant: that exist, from
// a source the host doesn't own, and that it sets from one it does.
func (a *Authorizer) takenOver(ctx context.Context, tx pgx.Tx, tenant string, set []GroupDefinition) ([]string, error) {
	var ids []string
	for _, g := range set {
		if a.owned[g.Source] {
			ids = append(ids, g.ID)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := a.queryIndexed(ctx, tx, `SELECT id FROM rbac_groups WHERE tenant = $1 AND id = ANY($2::text[]) AND source <> ALL($3::text[]) ORDER BY id`,
		tenant, ids, slices.Sorted(maps.Keys(a.owned)))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// upsertGroups stores groups, sorted by id, and returns those it created or changed.
func upsertGroups(ctx context.Context, tx pgx.Tx, tenant string, actor Principal, groups []GroupDefinition) ([]GroupDefinition, error) {
	n := len(groups)
	ids, names, descriptions, sources := make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	for i, g := range groups {
		ids[i], names[i], descriptions[i], sources[i] = g.ID, g.Name, g.Description, g.Source
	}
	rows, err := queryByIndexes(ctx, tx, `
		INSERT INTO rbac_groups AS g (tenant, id, name, description, source, created_by, updated_by)
		SELECT $1, i, n, d, s, $6, $6 FROM unnest($2::text[], $3::text[], $4::text[], $5::text[]) AS t(i, n, d, s)
		ON CONFLICT (tenant, id) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description,
		  source = EXCLUDED.source, updated_by = EXCLUDED.updated_by, updated_at = pg_catalog.now()
		WHERE (g.name, g.description, g.source) IS DISTINCT FROM (EXCLUDED.name, EXCLUDED.description, EXCLUDED.source)
		RETURNING `+groupColumns,
		tenant, ids, names, descriptions, sources, actorKey(actor))
	if err != nil {
		return nil, err
	}
	return collectGroups(rows)
}

// DeleteGroup deletes a tenant's group, as actor, who needs ManageGroups on the tenant, and the
// group's label, as SetGroup does, and with it its members and its place in other groups. Its
// members hold what it and the groups it is in hold, so it refuses a group that, or a group it is
// in, holds grants or eligibilities in force, or that activations of its members in force were made
// through (Eligibility), which revoking first shows, that a deny names or exempts, or that approves
// an eligibility's activations: deleting one never changes access as a side effect. It holds the
// locks of the groups it is in, as a change to their members does, so a grant, eligibility or deny
// naming one waits for it, or it reads that one; and it holds the places in the group and of it
// before it reads the activations resting on them, as Activate holds those an activation rests on
// until it commits, so one made meanwhile is refused as one made before. It refuses one from a
// source the host owns, in a group from one, or with members, a place in a group or grants on it
// from one, in force: those that have ended give nothing, and go with it, as does the place of an
// identity whose membership of the tenant has ended, which is in none of its groups (Members). What
// is granted on the group's own scope goes with it, its grants and eligibilities there revoked, so
// a constraint or a deny on its path that stops the actor changing grants there stops it, as it
// would revoking them with Apply, while any is in force: under its locks, read with the actor's
// power to manage groups and its label values, so it held that power and escaped such a deny at one
// moment, as a change to members reads what it acts by. Where one may, or its label may refuse the
// actor, it reads the group as ChangeMembers reads a scope it takes access away on: as
// Config.ResourceOf gives it, so a condition reading the group's attributes reads what the host
// passes Apply there; and without Config.ResourceOf, as stored, which is all of the group only
// where the host declares no labels and resource attributes as none, or the deletion is refused
// while any is in force. Deleting a group that doesn't exist does nothing, and asks
// Config.ResourceOf and the constraints nothing of it; one the host no longer has (ErrNotFound) it
// reads as unlabeled, as a removal reads any scope.
func (a *Authorizer) DeleteGroup(ctx context.Context, actor Subject, tenant, id string) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor.Principal, "DeleteGroup")
	defer conflicting(&err)
	if !validID(tenant) || !validGroupID(id) {
		return fmt.Errorf("%w: DeleteGroup needs a tenant and a valid group", ErrInvalid)
	}
	if err := a.subject(actor); err != nil {
		return err
	}
	root, err := a.groupsTenant(ctx, tenant)
	if err != nil {
		return err
	}
	labels := a.tenantLabels(ctx, actor, tenant)
	values, err := a.mayManageGroups(ctx, a.db, actor, ManageGroups, root, labels)
	if err != nil {
		return err
	}
	// The groups it is in, whose locks a grant, eligibility or deny naming one takes, so one made
	// meanwhile waits for the deletion, or deletable reads it. Read before the transaction, so it
	// takes every lock at once, in order: under nestingKey none is nested above it meanwhile, so one
	// read there and not here was nested in between, and the deletion is tried again.
	scopes := []string{groupKey(id), nestingKey}
	above, err := a.upOf(ctx, a.db, tenant, id, a.cfg.Now())
	if err != nil {
		return err
	}
	// A group that doesn't exist has no label to ask the host for, and deleting it does nothing.
	// Without declared labels, a freeze, or a deny binding the actor that may stop it, none is asked
	// for, so one made meanwhile needs no new check.
	existed, group := true, Resource{Tenant: tenant, Type: GroupScope, ID: id}
	if len(a.labels) > 0 {
		if existed, err = a.groupExists(ctx, a.db, tenant, id); err != nil {
			return err
		}
		if existed {
			if group, err = a.groupLabeled(ctx, tenant, id, labels, values, true); err != nil {
				return err
			}
		}
	}
	// Asked before the transaction, as hooks run outside it, whether or not anything is granted on
	// its scope, which only the transaction reads under the group's lock; and about the group as the
	// host gives it only where a constraint, or a deny binding the actor that removes its power to
	// change grants on groups, may stop it, and it exists, as for its label: one that doesn't is
	// deleted as nothing, so no answer about it could refuse that. For either, the group is read as
	// ChangeMembers reads a scope it only takes access away on where one may stop it there
	// (mayReach), so a condition of either that reads the group's attributes sees what Apply
	// revoking there is passed.
	bound, err := a.grantsDenied(ctx, a.db, tenant, actor)
	if err != nil {
		return err
	}
	freeze, err := a.freezes(ctx, actor, tenant, GroupScope)
	if err != nil {
		return err
	}
	revoking := &reachCheck{on: group, leaves: true, frozen: freeze != "", bound: bound[GroupScope]}
	stops := revoking.frozen || revoking.bound
	if stops && len(a.labels) == 0 {
		if existed, err = a.groupExists(ctx, a.db, tenant, id); err != nil {
			return err
		}
		if existed {
			if revoking.on, _, err = a.groupOf(ctx, tenant, id, true); err != nil {
				return err
			}
		}
	}
	// Without Config.ResourceOf, which New requires where labels are declared, the group is as
	// stored, which isn't all of it where the host declares resource attributes other than as none:
	// revoking on it is refused then, as ChangeMembers refuses taking access away there, but only
	// once the transaction finds anything granted there to revoke.
	var partial error
	if existed && a.cfg.ResourceOf == nil && stops {
		partial = a.storedWhole(revoking.on.Scope())
	}
	if revoking.frozen && existed && partial == nil {
		revoking.cs = a.constrain(ctx, actor, revoking.on)
		revoking.cs.removes(GrantPermission(GroupScope), GroupScope)
		if err := revoking.cs.failed(); err != nil {
			return err
		}
	}
	return a.inTx(ctx, tenant, actor.Principal, "DeleteGroup", func(tx pgx.Tx) (ChangeEvent, error) {
		if err := lockAll(ctx, tx, tenant, scopes, above); err != nil {
			return ChangeEvent{}, err
		}
		// All it removes, before it reads the time it decides at, as by the actor's power: a wait for
		// it, as for an Activate holding the places, would leave that behind.
		r, err := a.holdGroups(ctx, tx, tenant, []string{id})
		if err != nil {
			return ChangeEvent{}, err
		}
		exists, err := a.groupExists(ctx, tx, tenant, id)
		if err != nil {
			return ChangeEvent{}, err
		}
		labels.seal()
		revoking.seal()
		// Its power to manage groups, and where a deny binding it may remove its power to change grants
		// on groups, the denies on the group's path, or where none did before, whether one now may, in
		// one read, so it held the one and escaped the other at one moment, as a change to members reads
		// what it acts by (mayReachAgain).
		au, err := a.reachAuthority(ctx, tx, actor, tenant, root, []*reachCheck{revoking}, !revoking.bound)
		if err != nil {
			return ChangeEvent{}, err
		}
		if err := a.managesGroups(ctx, tx, actor, ManageGroups, root, labels, au.managing); err != nil {
			return ChangeEvent{}, err
		}
		// Without a group, the grants and denies on its scope are no group's to remove.
		if !exists {
			return ChangeEvent{}, nil
		}
		if !existed {
			return ChangeEvent{}, fmt.Errorf("%w: group %q was made while this change waited; try again", ErrConflict, id)
		}
		if err := a.labelAllows(ctx, tx, group, nil, labels, ManageGroups, au.values); err != nil {
			return ChangeEvent{}, err
		}
		if err := a.notOwnedGroups(ctx, tx, tenant, []string{id}); err != nil {
			return ChangeEvent{}, err
		}
		reached, err := a.upOf(ctx, tx, tenant, id, a.cfg.Now())
		if err != nil {
			return ChangeEvent{}, err
		}
		if len(scopes)+len(above) <= maxLocks {
			for _, k := range reached {
				if _, ok := slices.BinarySearch(above, k); !ok {
					return ChangeEvent{}, fmt.Errorf("%w: group %q is now in %s, which this deletion doesn't lock; try again", ErrConflict, id, k)
				}
			}
		}
		scoped, err := a.deletable(ctx, tx, tenant, id, reached)
		if err != nil {
			return ChangeEvent{}, err
		}
		if scoped {
			if partial != nil {
				return ChangeEvent{}, partial
			}
			if err := revoking.stopped(au.revoking[0], "revoking what is granted on the group"); err != nil {
				return ChangeEvent{}, err
			}
			// Where no deny binding the actor removed its power to change grants on groups, the denies
			// on the group's path weren't read, and the group perhaps not from the host: one binding it
			// in the read of its power has the deletion tried again, as mayReachAgain has a change to
			// members.
			if !revoking.bound && au.grantsDenied[GroupScope] {
				return ChangeEvent{}, fmt.Errorf("%w: a deny binding the actor was set while this change waited; try again", ErrConflict)
			}
		}
		if err := a.unrested(ctx, tx, tenant, id, reached); err != nil {
			return ChangeEvent{}, err
		}
		return a.removeGroups(ctx, tx, tenant, actor.Principal, []string{id}, r)
	})
}

// upOf reads, on q, the keys of a group and the groups it is in, through those they are in, at now,
// sorted. Each group's are looked up by its key (groupsAbove), so a generic plan can't join them to
// every member of the tenant.
func (a *Authorizer) upOf(ctx context.Context, q DB, tenant, id string, now time.Time) ([]string, error) {
	var up []string
	err := a.byIndexes(ctx, q, stmt(collecting(&up, collectStrings), `
		WITH RECURSIVE up(id) AS (
		  SELECT $2::text COLLATE "C"
		  UNION
		  SELECT m.group_id FROM up u `+groupsAbove("u.id", "$3", "group_id")+`
		)
		SELECT 'group:' || id FROM up ORDER BY 1`, tenant, id, now))
	return up, err
}

// groupExists reports, on q, whether a tenant has a group. The id is given in a subquery, whose
// value no plan sees: a plan for its arguments counted the group by the tenant's selectivity and the
// id's apart, so where other tenants use the id too, a large tenant's one group was counted as
// hundreds, and EXISTS, planned for the first, read every tenant's groups to find it sooner than
// the key's index would, as the planner costs it. Unseen, the id counts as one of the ids' distinct
// values, and a tenant has each at most once.
func (a *Authorizer) groupExists(ctx context.Context, q DB, tenant, id string) (bool, error) {
	var exists bool
	err := a.byIndexes(ctx, q, stmt(into(&exists), `SELECT EXISTS (SELECT FROM rbac_groups WHERE tenant = $1 AND id = (SELECT $2::text))`, tenant, id))
	return exists, err
}

// deletable refuses deleting a group an actor asks to delete when that would change access, its
// members' through the groups it is in too, above, as upOf reads them, or what the host
// keeps. Expired grants, eligibilities and places in groups give nothing, and Grants doesn't list
// them to revoke, so they go with it, as does the place of an identity whose membership of the
// tenant has ended, which is in none of its groups, as Members lists them, though DeleteExpired
// hasn't removed it yet. It reports whether grants or eligibilities in force are on the
// group's own scope, which go with it too. Its members' activations it leaves to unrested, which
// reads them once the places they rest on are held.
func (a *Authorizer) deletable(ctx context.Context, tx pgx.Tx, tenant, id string, above []string) (scoped bool, err error) {
	var held, denied, approves, owned bool
	// What is from a source only the host changes is read only where the host owns one: in the
	// statement's text, which then plans no read of it. The group's members and its own places are
	// read apart, each by the index leading to it: their OR no index seeks. A generic plan costs the
	// tenant's places as an average tenant's few, and an index holding every column a test reads,
	// read by the tenant alone, as cheaper than one leading to the group or the scope that doesn't, so
	// it reads every place, or grant, in the tenant to find the group's. So the group's members and
	// the grants on its scope are found by what the index leading to them holds, behind OFFSET 0, and
	// each found then tested by its key. The denies and eligibilities naming the groups are read in
	// CTEs, which a plan reads for every row they hold, so by those keys (naming): planned for the
	// first row, as EXISTS is, a read of every row of every tenant finds one sooner than the indexes,
	// as the planner counts it, so a deletion read every deny and eligibility in the database.
	sources := "FALSE"
	if len(a.owned) > 0 {
		sources = "TRUE"
	}
	if err := a.byIndexes(ctx, tx, stmt(into(&held, &scoped, &denied, &approves, &owned), `
		WITH named AS MATERIALIZED (SELECT FROM rbac_denies WHERE `+naming("principals", "$7")+` OR `+naming("exempt", "$7")+`),
		  approving AS MATERIALIZED (SELECT FROM rbac_eligibilities WHERE `+naming("approvers", "$7")+`
		    AND (expires_at IS NULL OR expires_at > $3))
		SELECT
		  EXISTS (`+byKey("$7", "rbac_grants", "principal", "1", "tenant = $1 AND (expires_at IS NULL OR expires_at > $3)")+`)
		    OR EXISTS (`+byKey("$7", "rbac_eligibilities", "principal", "1", "tenant = $1 AND (expires_at IS NULL OR expires_at > $3)")+`),
		  EXISTS (SELECT FROM rbac_grants WHERE scope = $6 AND tenant = $1 AND (expires_at IS NULL OR expires_at > $3))
		    OR EXISTS (SELECT FROM rbac_eligibilities WHERE tenant = $1 AND scope = $6 AND (expires_at IS NULL OR expires_at > $3)),
		  EXISTS (SELECT FROM named),
		  EXISTS (SELECT FROM approving),
		  `+sources+` AND (EXISTS (SELECT FROM (SELECT principal, source FROM rbac_members
		        WHERE tenant = $1 AND group_id = $4 AND source = ANY($5::text[]) OFFSET 0) k
		      JOIN rbac_members m ON m.tenant = $1 AND m.group_id = $4 AND m.principal = k.principal AND m.source = k.source
		      WHERE (m.expires_at IS NULL OR m.expires_at > $3) AND (m.principal_kind = 'group' OR `+inTenant("m.principal", "$3")+`))
		    OR EXISTS (SELECT FROM rbac_members WHERE tenant = $1 AND principal = $2 AND source = ANY($5::text[])
		      AND (expires_at IS NULL OR expires_at > $3))
		    OR EXISTS (SELECT FROM rbac_members m JOIN rbac_groups g ON g.tenant = m.tenant AND g.id = m.group_id
		      WHERE m.tenant = $1 AND m.principal = $2 AND g.source = ANY($5::text[]) AND (m.expires_at IS NULL OR m.expires_at > $3))
		    OR EXISTS (SELECT FROM (SELECT id FROM rbac_grants WHERE scope = $6 AND tenant = $1
		        AND (expires_at IS NULL OR expires_at > $3) OFFSET 0) k
		      JOIN rbac_grants g ON g.id = k.id WHERE g.source = ANY($5::text[])))`,
		tenant, groupPrincipal(id).key(), a.cfg.Now(), id, slices.Sorted(maps.Keys(a.owned)), groupKey(id), above)); err != nil {
		return false, err
	}
	switch {
	case held:
		return false, fmt.Errorf("%w: group %q, or a group it is in, holds grants or eligibilities: revoke them first", ErrInvalid, id)
	case denied:
		return false, fmt.Errorf("%w: a deny names or exempts group %q, or a group it is in: change it first", ErrInvalid, id)
	case approves:
		return false, fmt.Errorf("%w: an eligibility names group %q, or a group it is in, as an approver: change it first", ErrInvalid, id)
	case owned:
		return false, fmt.Errorf("%w: group %q is in a group of the host's, or has members, a place in a group or grants on it from a source only the host changes", ErrInvalid, id)
	}
	return scoped, nil
}

// unrested refuses deleting a group an actor asks to delete, once its places in groups and its
// members' are held, while activations in force of its members, the identities in it through the
// groups in it too, were made through it or one of above, the groups it is in, as upOf reads them:
// deleting it would cut them short or end them. Activate holds the places an activation rests on
// until it commits, so read here, after the deletion holds them, no activation resting on one is
// made unseen; read before, as deletable reads the rest, one committing in between would be ended.
// Each identity's are found by its key, as restingOn finds those removeGroups would end.
func (a *Authorizer) unrested(ctx context.Context, tx pgx.Tx, tenant, id string, above []string) error {
	var resting bool
	if err := a.byIndexes(ctx, tx, stmt(into(&resting), `
		SELECT EXISTS (WITH RECURSIVE `+insideSQL("ARRAY[$2::text]", "$3", "NULL", false)+`
		  `+byKey("ARRAY(SELECT DISTINCT principal FROM inside)", "rbac_grants", "principal", "1",
		"tenant = $1 AND source = 'activation' AND expires_at > $3 AND activated_through = ANY($4::text[])")+`)`,
		tenant, id, a.cfg.Now(), above)); err != nil {
		return err
	}
	if resting {
		return fmt.Errorf("%w: members of group %q hold activations made through it, or a group it is in: revoke them first", ErrInvalid, id)
	}
	return nil
}

// DeleteGroups deletes a tenant's groups, as actor: the host's own write, as for a directory it
// syncs from. With each go its members, its place in other groups, its grants and eligibilities,
// and its place in denies and among approvers: an eligibility only the groups approve goes too,
// rather than activate without approval. The activations its members made through it, or a group
// it is in, are cut short or end, as by their leaving it, which DeleteGroup refuses instead.
func (a *Authorizer) DeleteGroups(ctx context.Context, actor Principal, tenant string, ids []string) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor, "DeleteGroups")
	defer conflicting(&err)
	if len(ids) > MaxBindings {
		return fmt.Errorf("%w: a deletion names at most %d groups", ErrInvalid, MaxBindings)
	}
	if !validID(tenant) || slices.ContainsFunc(ids, func(id string) bool { return !validGroupID(id) }) {
		return fmt.Errorf("%w: DeleteGroups needs a tenant and valid groups", ErrInvalid)
	}
	if err := a.identity(actor); err != nil {
		return err
	}
	ids = slices.Compact(slices.Sorted(slices.Values(ids)))
	if len(ids) == 0 {
		return nil
	}
	// nestingKey too, as DeleteGroup takes it: two removals at once would each take their groups out
	// of the denies and approvers the other left, and an eligibility both approve could keep none.
	scopes, principals := []string{nestingKey}, make([]string, len(ids))
	for i, id := range ids {
		scopes = append(scopes, groupKey(id))
		principals[i] = groupPrincipal(id).key()
	}
	return a.inTx(ctx, tenant, actor, "DeleteGroups", func(tx pgx.Tx) (ChangeEvent, error) {
		if err := lockAll(ctx, tx, tenant, scopes, principals); err != nil {
			return ChangeEvent{}, err
		}
		r, err := a.holdGroups(ctx, tx, tenant, ids)
		if err != nil {
			return ChangeEvent{}, err
		}
		return a.removeGroups(ctx, tx, tenant, actor, ids, r)
	})
}

// holdGroups holds, in tx, in order, what removeGroups changes of groups: their grants and
// eligibilities, the members they have, their places in other groups, in denies and among
// approvers, with the activations resting on those places, which it returns. A change holds them
// before it reads the time it decides at, as a wait for any of them would leave it behind, and
// before it reads anything of what rests on the places.
func (a *Authorizer) holdGroups(ctx context.Context, tx pgx.Tx, tenant string, ids []string) (resting, error) {
	principals, scopes := groupKeysOf(ids)
	// DeleteScopes and DeletePrincipal hold other scopes' and principals' locks and change some of
	// these rows too, so each table is changed in the order delete changes them, grants last, and
	// the rows changed in it are locked in order first: otherwise they would deadlock. Each is found
	// by key on its own (byKeys), or by the keys it names (naming), and locked by key (lockedInOrder):
	// ORed, the conditions are none an index seeks, and beside tenant = $1 a generic plan, costing the
	// tenant as an average tenant's few rows, finds them by reading every row in the tenant. The
	// eligibilities of the groups and on them, as their managers', which would pass to a group made
	// later with an id of theirs, and those they approve; the denies on the groups, and those that
	// name or exempt them; and the places in the groups and of them. Places in groups have no id, so a
	// ctid keys them: no change moves one meanwhile, as each takes its group's lock or its
	// principal's, which this change holds. The places are held before the activations resting on
	// them are read, in the same round trip.
	var r resting
	if err := a.byIndexes(ctx, tx,
		stmt(nil, lockedInOrder("rbac_eligibilities", "id", bindingOrder, append(keyedBy("rbac_eligibilities", "id", bindingOrder, []string{"principal", "scope"}),
			"SELECT "+keyCols(bindingOrder, "id")+" FROM rbac_eligibilities WHERE "+naming("approvers", "$2"))...), tenant, principals, scopes),
		stmt(nil, lockedDenies(byKey("$2", "rbac_denies", "scope", denyKey, "tenant = $1"),
			"SELECT "+denyKey+" FROM rbac_denies WHERE "+naming("principals", "$3"),
			"SELECT "+denyKey+" FROM rbac_denies WHERE "+naming("exempt", "$3")), tenant, scopes, principals),
		stmt(nil, lockedInOrder("rbac_members", "ctid", placeOrder, keyedBy("rbac_members", "ctid", placeOrder, []string{"group_id", "principal"})...),
			tenant, ids, principals),
		a.restingOnStmt(&r, tenant, nil, ids, a.clock.earlier()),
	); err != nil {
		return resting{}, err
	}
	// With the activations it may cut short, in one order.
	return r, a.byIndexes(ctx, tx, stmt(nil, lockedInOrder("rbac_grants", "id", bindingOrder,
		append(keyedBy("rbac_grants", "id", bindingOrder, []string{"principal", "scope"}), byIDs("$4::text[]::uuid[]", "rbac_grants", keyCols(bindingOrder, "id")))...),
		tenant, principals, scopes, r.ids))
}

// groupKeysOf returns the keys of groups as principals and as scopes.
func groupKeysOf(ids []string) (principals, scopes []string) {
	principals, scopes = make([]string, len(ids)), make([]string, len(ids))
	for i, id := range ids {
		principals[i], scopes[i] = groupPrincipal(id).key(), groupKey(id)
	}
	return principals, scopes
}

// removeGroups deletes groups with their grants and eligibilities, the members they have, their
// places in other groups, in denies and among approvers, all of which holdGroups holds, and cuts
// short r, the activations it found resting; it returns what it changed for OnChange. Each row is
// found by key and deleted by key, with sequential scans off, in one round trip (byIndexes); and the
// groups too, which deletes their places by the foreign key's cascade, as its statement plans it
// then, once the places are gone.
func (a *Authorizer) removeGroups(ctx context.Context, tx pgx.Tx, tenant string, actor Principal, ids []string, r resting) (ChangeEvent, error) {
	var e ChangeEvent
	principals, scopes := groupKeysOf(ids)
	var ended, unapproved []Eligibility
	var named []Deny
	if err := a.byIndexes(ctx, tx, slices.Concat(
		[]statement{removing(a, "rbac_eligibilities", eligibilityColumns, collectEligibilities, &ended,
			lockedByKeys("rbac_eligibilities", "id", bindingOrder, "principal", "scope"), tenant, principals, scopes)},
		a.unapproving(tenant, principals, nil, &unapproved, &e.Eligible),
		[]statement{
			removing(a, "rbac_denies", denyColumns, collectDenies, &e.DeletedDenies,
				anyOf("ctid", byKey("$2", "rbac_denies", "scope", "ctid", "tenant = $1")), tenant, scopes),
			// A deny that names or exempts the groups would name or exempt a group made later with one's
			// id: one naming only them denies no one, and goes. Each found by the keys it names, so it
			// names one of them: none of them is empty.
			removing(a, "rbac_denies", denyColumns, collectDenies, &named,
				naming("principals", "$2")+" AND principals OPERATOR(pg_catalog.<@) $2::text[]", tenant, principals),
			unexempting(tenant, actor, principals, true, nil, &e.Denies),
			removing(a, "rbac_members", memberColumns, collectMembers, &e.Left,
				lockedByKeys("rbac_members", "ctid", placeOrder, "group_id", "principal"), tenant, ids, principals),
			removing(a, "rbac_groups", groupColumns, collectGroups, &e.DeletedGroups, "tenant = $1 AND id = ANY($2::text[])", tenant, ids),
			removing(a, "rbac_grants", grantColumns, collectGrants, &e.Revoked,
				lockedByKeys("rbac_grants", "id", bindingOrder, "principal", "scope"), tenant, principals, scopes),
		},
	)...); err != nil {
		return ChangeEvent{}, err
	}
	e.Ineligible = slices.Concat(ended, unapproved)
	e.DeletedDenies = append(e.DeletedDenies, named...)
	short, cut, err := a.unrest(ctx, tx, tenant, actor, r, a.cfg.Now())
	e.Shortened, e.Revoked = short, append(e.Revoked, cut...)
	return e, err
}

// lockedByKeys is SQL picking, by key, the rows of table in tenant $1 whose cols are each one of
// the text array's keys from $2 on, the first col's from $2, once they are locked in order.
func lockedByKeys(table, key, order string, cols ...string) string {
	return lockedAnyOf(table, key, order, keyedBy(table, key, order, cols)...)
}

// lockedAnyOf is SQL picking, by key, the rows of table any of selects picks, each giving
// keyCols(order, key), once they are locked in order.
func lockedAnyOf(table, key, order string, selects ...string) string {
	return key + " = ANY(ARRAY(" + lockedInOrder(table, key, order, selects...) + "))"
}

// keyedBy is, for each of cols, byKeys of its rows by the text array's keys from $2 on, the first
// col's from $2.
func keyedBy(table, key, order string, cols []string) []string {
	selects := make([]string, len(cols))
	for i, col := range cols {
		selects[i] = byKeys(table, key, order, col, fmt.Sprintf("$%d", i+2))
	}
	return selects
}

// byKeys is SQL selecting keyCols(order, key) of the rows of table in tenant $1 whose col is one of
// the text array keys, each looked up on its own (seekBy).
func byKeys(table, key, order, col, keys string) string {
	return seekBy(keys, table, col, keyCols(order, key), "tenant = $1")
}

// seekBy is byKey, but each key's rows read in the order of the index leading to the tenant and col
// where another index leading to the tenant could be read for them by the tenant alone: statistics
// from a near-empty table count every value as distinct, so a plan costs reading a tenant's rows by
// such an index as reading a key's by the one leading to it, and picked the one with fewer
// conditions to test, as rbac_members_principal for a group's places and rbac_eligibilities_scope
// for a principal's eligibilities. Asked for the order only the index leading to the key gives
// whole, a plan reads that one, as any other would have its rows sorted too.
func seekBy(keys, table, col, cols, where string) string {
	order, ok := seekOrders[table+"."+col]
	if !ok {
		return byKey(keys, table, col, cols, where)
	}
	return fmt.Sprintf(`SELECT r.* FROM pg_catalog.unnest(%[1]s::text[]) AS keyed(k) CROSS JOIN LATERAL (
		SELECT %[4]s FROM %[2]s WHERE (%[5]s) AND %[3]s = keyed.k ORDER BY %[6]s) r`, keys, table, col, cols, where, order)
}

// seekOrders are, by table and column, the order seekBy reads a key's rows in: the primary key's for
// a group's places, rbac_eligibilities_key's for a principal's eligibilities.
var seekOrders = map[string]string{
	"rbac_members.group_id":        "principal, source",
	"rbac_eligibilities.principal": "scope, role",
}

// anyOf is SQL picking, by key, the rows any of selects picks.
func anyOf(key string, selects ...string) string {
	return key + " = ANY(ARRAY(" + strings.Join(selects, " UNION ALL ") + "))"
}

// lockedDenies is SQL locking, in order, the denies any of selects picks by denyKey, each looked up
// by its primary key on its own, for a change that changes them in later statements, which can then
// find them by a ctid. A deny has no column of its own that keys it, and its ctid moves as a change
// takes a principal out of its exemptions, which takes no lock of its scope's: a lock by ctid that
// waited for that change would pass over it. Matched to the denies in a semi-join instead, a plan
// can read the table whole. Not by its scope too, which rbac_denies_scope would seek, reading every
// deny on the scope for each.
func lockedDenies(selects ...string) string { return lockedDeniesSelecting("", selects...) }

// lockedDeniesSelecting is lockedDenies selecting out of each deny it locks, SQL of d.ctid, its
// version locked.
func lockedDeniesSelecting(out string, selects ...string) string {
	return `SELECT ` + out + ` FROM (SELECT DISTINCT ` + denyKey + ` FROM (` + strings.Join(selects, " UNION ALL ") + ` OFFSET 0) u ORDER BY ` + denyOrder + `) k
		CROSS JOIN LATERAL (SELECT d.ctid FROM rbac_denies d
		  WHERE d.tenant = k.tenant AND d.scope_type = k.scope_type AND d.scope_id = k.scope_id AND d.id = k.id FOR UPDATE) d`
}

// denyKey is what keys a deny, its primary key, with its scope, which denyOrder sorts by: types sort
// apart from their scopes, as a type can hold '-', which sorts before ':'.
const denyKey = "tenant, scope_type, scope_id, id, scope"

// notOwnedGroups refuses, on q, changing groups from a source the host owns, which only it changes.
func (a *Authorizer) notOwnedGroups(ctx context.Context, q DB, tenant string, ids []string) error {
	if len(a.owned) == 0 {
		return nil
	}
	var id, source string
	err := a.queryRowIndexed(ctx, q, `SELECT id, source FROM rbac_groups WHERE tenant = $1 AND id = ANY($2::text[]) AND source = ANY($3::text[])
		ORDER BY id LIMIT 1`, tenant, ids, slices.Sorted(maps.Keys(a.owned))).Scan(&id, &source)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil
	case err != nil:
		return err
	}
	return fmt.Errorf("%w: group %q is from %s, which only the host changes", ErrInvalid, id, source)
}

// groupsTenant is the tenant ManageGroups is checked on, as Config.ResourceOf gives it, as
// ChangeMembers reads the groups it changes.
func (a *Authorizer) groupsTenant(ctx context.Context, tenant string) ([]Resource, error) {
	r, _, err := a.hostResource(ctx, tenant, TenantRoot(tenant))
	return []Resource{r}, err
}

// mayManageGroups checks that actor holds perm, to manage groups or their members, on each of on,
// as hostResource gives them, so a constraint, a deny or a label reading one sees what the host's
// own check of perm would: before the change's transaction, with the constraints, and again in it,
// on q, once labels is sealed. labels is what the constraints remove of the actor's label values,
// asked about on the tenant before the transaction and read back in it. It returns what the actor's
// values are decided by, read with its grants, for a group's label to be checked by too.
func (a *Authorizer) mayManageGroups(ctx context.Context, q DB, actor Subject, perm Permission, on []Resource, labels *constrained) (*valuesRead, error) {
	if actor.Principal == (Principal{}) && len(on) > 0 {
		return nil, &DeniedError{Permission: perm, Scope: on[0].Scope(), Reason: "an anonymous subject changes nothing"}
	}
	// On all of them in one read, as a change to the members of many groups checks each.
	aus, err := a.authorities(ctx, q, actor, on, nil)
	if err != nil || len(aus) == 0 {
		return nil, err
	}
	if err := a.managesGroups(ctx, q, actor, perm, on, labels, aus); err != nil {
		return nil, err
	}
	return aus[0].values, nil
}

// managesGroups is mayManageGroups by aus, the actor's authority on each of on, read already, as a
// change to members reads it under its locks with the rest of what it checks (reachAuthority).
func (a *Authorizer) managesGroups(ctx context.Context, q DB, actor Subject, perm Permission, on []Resource, labels *constrained, aus []authority) error {
	for i, r := range on {
		scope := r.Scope()
		if !labels.sealed {
			name, err := a.denied(ctx, ConstraintInput{Tenant: r.Tenant, ResourceType: r.Type, Permission: perm, Subject: &actor, Resource: &r})
			if err != nil {
				return err
			}
			if name != "" {
				return &DeniedError{Permission: perm, Scope: scope, Reason: "removed by " + name}
			}
		}
		if !aus[i].may(perm, r.Type) {
			return cmp.Or(aus[i].reads.failed(), error(&DeniedError{Permission: perm, Scope: scope, Reason: "the actor may not manage these groups here"}))
		}
		// As a check of perm on it refuses who can't see it, read again under the change's locks, so a
		// value revoked meanwhile changes nothing; by the values read with its power there, so it held
		// both at one moment.
		if err := a.labelAllows(ctx, q, r, nil, labels, perm, aus[i].values); err != nil {
			return err
		}
	}
	return nil
}

// groupLabeled returns a group as groupOf gives it, as ChangeMembers reads the groups it changes,
// before a change's transaction, refusing an actor its label refuses, as a change to its members
// does: ManageGroups is the tenant's, but who can't see a group doesn't rename or delete it. labels
// is what mayManageGroups reads the actor's label values through, and values what it decided them
// by, and the transaction checks the label again with them. Without declared labels the host isn't
// asked: nothing it returns is checked, and a host that knows no group it hasn't made yet would
// refuse making one.
func (a *Authorizer) groupLabeled(ctx context.Context, tenant, id string, labels *constrained, values *valuesRead, removing bool) (Resource, error) {
	if len(a.labels) == 0 {
		return Resource{Tenant: tenant, Type: GroupScope, ID: id}, nil
	}
	group, _, err := a.groupOf(ctx, tenant, id, removing)
	if err != nil {
		return Resource{}, err
	}
	return group, a.labelAllows(ctx, a.db, group, nil, labels, ManageGroups, values)
}

// groupOf returns a group as Config.ResourceOf gives it: with removing, as for a change that only
// takes access away from its members, one the host no longer has (ErrNotFound) as unlabeled, as a
// removal reads any scope, and gone set.
func (a *Authorizer) groupOf(ctx context.Context, tenant, id string, removing bool) (group Resource, gone bool, err error) {
	group, _, err = a.hostResource(ctx, tenant, Scope{Type: GroupScope, ID: id})
	if removing && matches(err, ErrNotFound) {
		return Resource{Tenant: tenant, Type: GroupScope, ID: id}, true, nil
	}
	return group, false, err
}

// tenantLabels is what the constraints remove of actor's label values in a tenant, for
// mayManageGroups to ask before a change's transaction and read back in it.
func (a *Authorizer) tenantLabels(ctx context.Context, actor Subject, tenant string) *constrained {
	return a.constrain(ctx, actor, tenantResource(tenant))
}

// Groups lists a tenant's groups, by id. It has no limit or cursor, so what it returns grows with
// them.
func (a *Authorizer) Groups(ctx context.Context, tenant string) (_ []GroupDefinition, err error) {
	defer conflicting(&err)
	if !validID(tenant) {
		return nil, fmt.Errorf("%w: no tenant", ErrInvalid)
	}
	rows, err := a.queryIndexed(ctx, a.db, `SELECT `+groupColumns+` FROM rbac_groups WHERE tenant = $1 ORDER BY id`, tenant)
	if err != nil {
		return nil, err
	}
	return collectGroups(rows)
}

const groupColumns = `id, name, description, source, created_by, created_at, updated_by, updated_at`

func collectGroups(rows pgx.Rows) ([]GroupDefinition, error) {
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (GroupDefinition, error) {
		var g GroupDefinition
		var createdBy, updatedBy string
		err := row.Scan(&g.ID, &g.Name, &g.Description, &g.Source, &createdBy, &g.CreatedAt, &updatedBy, &g.UpdatedAt)
		g.CreatedBy, g.UpdatedBy = parsePrincipal(createdBy), parsePrincipal(updatedBy)
		return g, err
	})
}

// clearsAll reports whether the actor's label values, decided through labels by values, or where
// nil read on q, satisfy every label a resource can have.
func (a *Authorizer) clearsAll(ctx context.Context, q DB, labels *constrained, values *valuesRead) (bool, error) {
	h, err := labels.holdingBy(ctx, q, values)
	return err == nil && h.clearsAll(), err
}

// stillClearsAll refuses, in a change's transaction, a change that found the actor's label values
// satisfying every label before it, which no longer do, as clearsAll decides them.
func (a *Authorizer) stillClearsAll(ctx context.Context, q DB, labels *constrained, values *valuesRead) error {
	all, err := a.clearsAll(ctx, q, labels, values)
	if err != nil {
		return err
	}
	if !all {
		return fmt.Errorf("%w: the actor's label values changed while this change waited; try again", ErrConflict)
	}
	return nil
}

// groupKey is the scope key of a group, which changes to it lock.
func groupKey(id string) string { return Scope{Type: GroupScope, ID: id}.Key() }

func groupPrincipal(id string) Principal { return Principal{Kind: Group, ID: id} }

// nestingKey is a lock a change taking it holds alone among those changing which groups are in
// which in a tenant, so two can't make a cycle between them, nor a chain too deep. It is no
// scope's key, as those all have a ':', and is taken in their order but keyed as a tenant's own
// lock is, which no id an actor chooses reaches: past it, an id matching its key would hold every
// such change in the tenant back (lock).
const nestingKey = "nesting"

// checkMember returns why a member can't be stored at now, beyond what is stored already.
func (a *Authorizer) checkMember(m Member, now time.Time) error {
	var errs []string
	if !validGroupID(m.Group) {
		errs = append(errs, "the group is not valid")
	}
	switch p := m.Principal; {
	case p.Kind == Group && !validGroupID(p.ID):
		errs = append(errs, "the member group is not valid")
	case p.Kind == Group && p.ID == m.Group:
		errs = append(errs, "a group can't be in itself")
	case p.Kind != Group && (!a.acts(p.Kind) || !validID(p.ID)):
		errs = append(errs, "a member is an identity, a user or a declared kind, or a group")
	}
	errs = append(errs, checkKept(m.Source, m.ExpiresAt, m.Note, now)...)
	if len(errs) > 0 {
		return fmt.Errorf("%w: %s in group %q: %s", ErrInvalid, m.Principal.key(), m.Group, strings.Join(errs, "; "))
	}
	return nil
}

// keyed reports whether m names a member as one could be stored, by its group, principal and
// source, as a removal names it: of any kind, as one the host no longer declares is still removed.
func (m Member) keyed() bool {
	if !validGroupID(m.Group) || !validSource(m.Source) {
		return false
	}
	if m.Principal.Kind == Group {
		return validGroupID(m.Principal.ID)
	}
	return validName(string(m.Principal.Kind)) && validID(m.Principal.ID)
}

// keyedAll returns why not every member is keyed.
func keyedAll(members []Member) error {
	if i := slices.IndexFunc(members, func(m Member) bool { return !m.keyed() }); i >= 0 {
		return fmt.Errorf("%w: %q in group %q is not a valid member", ErrInvalid, members[i].Principal.key(), members[i].Group)
	}
	return nil
}

// ImportMembers adds members to a tenant's groups, from their sources, or changes their expiry or
// note, as actor: the host's own write, as for a directory it syncs from. A member identity is a
// member or guest of the tenant, and a member group exists; nesting a group can't make one contain
// itself, nor a chain of more than MaxGroupDepth groups; and a principal is in a group at most
// MaxPlacesInGroup times, and in at most MaxGroupsOfPrincipal groups. Config.ValidateGrant is asked
// about each grant and eligibility a member gains, as with ChangeMembers, so about none of a place
// made to end sooner, or whose note alone changes: once for each member and each it gains, with no
// bound on them, as no actor's access decides the host's own write, so the cost of one grows with
// how many its members gain. The place of an identity whose membership of the tenant has ended is
// read as none, as one that never was a member has none (placesLeft): importing it again, as it is
// or to end sooner, asks about what it gains, as Import asks about a grant to an identity that isn't
// a member, and is refused under the locks, as an identity that isn't a member is.
func (a *Authorizer) ImportMembers(ctx context.Context, actor Principal, tenant string, members []Member) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor, "ImportMembers")
	defer conflicting(&err)
	if !validID(tenant) {
		return fmt.Errorf("%w: no tenant", ErrInvalid)
	}
	if err := a.identity(actor); err != nil {
		return err
	}
	if len(members) == 0 {
		return nil
	}
	if len(members) > MaxBindings {
		return fmt.Errorf("%w: an import stores at most %d members", ErrInvalid, MaxBindings)
	}
	set, err := a.memberSet(members)
	if err != nil {
		return err
	}
	rc, err := a.reachOf(ctx, a.db, tenant, set, nil, nil, true, false)
	if err != nil {
		return err
	}
	stand, err := a.askMemberships(ctx, Subject{Principal: actor}, tenant, set, rc)
	if err != nil {
		return err
	}
	scopes, principals := memberLocks(set)
	principals = append(principals, rc.locks()...)
	return a.inTxReaching(ctx, tenant, actor, "ImportMembers", func(tx pgx.Tx) (ChangeEvent, []string, error) {
		if err := lockAll(ctx, tx, tenant, scopes, principals); err != nil {
			return ChangeEvent{}, nil, err
		}
		// What it waits for, before it reads the time it decides at, as ChangeMembers holds it.
		if err := a.holdJoining(ctx, tx, tenant, set); err != nil {
			return ChangeEvent{}, nil, err
		}
		r, err := a.restingIn(ctx, tx, tenant, set, expiring(set))
		if err != nil {
			return ChangeEvent{}, nil, err
		}
		locked, err := a.stillReached(ctx, tx, tenant, set, nil, rc, true)
		if err != nil {
			return ChangeEvent{}, nil, err
		}
		if err := a.stillStanding(ctx, tx, tenant, stand); err != nil {
			return ChangeEvent{}, nil, err
		}
		now := a.cfg.Now()
		if err := keptAgain(set, now, a.checkMember); err != nil {
			return ChangeEvent{}, nil, err
		}
		e := ChangeEvent{}
		if e.Joined, err = a.join(ctx, tx, tenant, actor, set, locked.placed, now); err != nil {
			return ChangeEvent{}, nil, err
		}
		e.Shortened, e.Revoked, err = a.unrest(ctx, tx, tenant, actor, r, now)
		return e, locked.joining(e.Joined), err
	})
}

// memberGroups returns the groups members join, sorted, each once.
func memberGroups(members []Member) []string {
	ids := map[string]bool{}
	for _, m := range members {
		ids[m.Group] = true
	}
	return slices.Sorted(maps.Keys(ids))
}

// memberSet checks members to add and returns them sorted, each group, principal and source once,
// the last given.
func (a *Authorizer) memberSet(members []Member) ([]Member, error) {
	now := a.cfg.Now()
	byKey := map[string]Member{}
	var errs []error
	for _, m := range members {
		m.ExpiresAt = stored(m.ExpiresAt)
		errs = append(errs, a.checkMember(m, now))
		byKey[memberKey(m)] = m
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return slices.SortedFunc(maps.Values(byKey), func(x, y Member) int { return strings.Compare(memberKey(x), memberKey(y)) }), nil
}

// memberLocks returns the scope and principal locks a change to members takes: each group's, the
// nesting lock when one nests groups, and each member's.
func memberLocks(members []Member) (scopes, principals []string) {
	ss, ps := map[string]bool{}, map[string]bool{}
	for _, m := range members {
		ss[groupKey(m.Group)] = true
		ps[m.Principal.key()] = true
		if m.Principal.Kind == Group {
			ss[nestingKey] = true
		}
	}
	return slices.Sorted(maps.Keys(ss)), slices.Sorted(maps.Keys(ps))
}

// join stores members memberSet checked, under the change's locks, at now, and returns those it
// added or changed: refusing an identity that isn't a member or guest of the tenant, a group that
// doesn't exist, nesting that makes a cycle or too long a chain, and places past the bounds, but
// those kept (placed.kept), which last no longer than they did.
func (a *Authorizer) join(ctx context.Context, tx pgx.Tx, tenant string, actor Principal, set []Member, kept placed, now time.Time) ([]Member, error) {
	groups, identities := map[string]bool{}, map[string]bool{}
	var nested []Member
	for _, m := range set {
		groups[m.Group] = true
		if m.Principal.Kind == Group {
			groups[m.Principal.ID] = true
			nested = append(nested, m)
		} else {
			identities[m.Principal.key()] = true
		}
	}
	if err := a.membersCanJoin(ctx, tx, tenant, slices.Sorted(maps.Keys(groups)), slices.Sorted(maps.Keys(identities))); err != nil {
		return nil, err
	}
	n := len(set)
	ids, kinds, pids, sources, notes := make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	expires := make([]pgtype.Timestamptz, n)
	for i, m := range set {
		ids[i], kinds[i], pids[i], sources[i], notes[i] = m.Group, string(m.Principal.Kind), m.Principal.ID, m.Source, m.Note
		expires[i] = pgtype.Timestamptz{Time: m.ExpiresAt, Valid: !m.ExpiresAt.IsZero()}
	}
	// A place that has ended and is still stored gave nothing, so making it again records the new
	// actor and time, as SetMemberships does a membership's.
	var joined []Member
	if err := a.byIndexes(ctx, tx, stmt(collecting(&joined, collectMembers), `
		INSERT INTO rbac_members AS m (tenant, group_id, principal_kind, principal_id, source, expires_at, note, created_by, updated_by)
		SELECT $1, g, k, i, s, e, n, $8, $8 FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::timestamptz[], $7::text[])
		  AS t(g, k, i, s, e, n)
		ON CONFLICT (tenant, group_id, principal, source) DO UPDATE SET expires_at = EXCLUDED.expires_at, note = EXCLUDED.note,
		  created_by = CASE WHEN m.expires_at <= $9 THEN EXCLUDED.created_by ELSE m.created_by END,
		  created_at = CASE WHEN m.expires_at <= $9 THEN EXCLUDED.created_at ELSE m.created_at END,
		  updated_by = EXCLUDED.updated_by, updated_at = pg_catalog.now()
		WHERE (m.expires_at, m.note) IS DISTINCT FROM (EXCLUDED.expires_at, EXCLUDED.note)
		RETURNING `+memberColumns,
		tenant, ids, kinds, pids, sources, expires, notes, actorKey(actor), now)); err != nil {
		return nil, err
	}
	if err := a.placesBounded(ctx, tx, tenant, kept.gaining(joined)); err != nil {
		return nil, err
	}
	if err := a.groupsBounded(ctx, tx, tenant, kept.gaining(joined)); err != nil {
		return nil, err
	}
	return joined, a.nestable(ctx, tx, tenant, nested)
}

// groupsBounded refuses places just stored that leave a principal in more than MaxGroupsOfPrincipal
// groups: under the change's locks, which every change to the principal's places takes, once they
// are stored, those in force the change didn't touch included. Those from each source the host
// owns count apart, as placesBounded counts, so neither the tenant's admins nor the host can fill
// the bound to keep the other's from being made.
func (a *Authorizer) groupsBounded(ctx context.Context, tx pgx.Tx, tenant string, stored []Member) error {
	if len(stored) == 0 {
		return nil
	}
	principals, sources := make([]string, len(stored)), make([]string, len(stored))
	for i, m := range stored {
		principals[i], sources[i] = m.Principal.key(), m.Source
	}
	// Each principal's places by source, the others' together, counted on its own, as byKey reads
	// its rows, from the index on the principal alone, which holds their sources: in a subquery of
	// its own, as counting them in order of their groups, a plan by statistics from a near-empty
	// table read the primary key's entries of the whole tenant, which hold them in that order.
	var over []error
	if err := a.byIndexes(ctx, tx, stmt(func(rows pgx.Rows) error {
		var err error
		over, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (error, error) {
			var principal, source string
			if err := row.Scan(&principal, &source); err != nil {
				return nil, err
			}
			if source != "" {
				return fmt.Errorf("%w: %s is in at most %d groups from %s", ErrInvalid, principal, MaxGroupsOfPrincipal, source), nil
			}
			return fmt.Errorf("%w: %s is in at most %d groups", ErrInvalid, principal, MaxGroupsOfPrincipal), nil
		})
		return err
	}, `
		SELECT t.p, t.s FROM (SELECT DISTINCT p, CASE WHEN s = ANY($4::text[]) THEN s ELSE '' END
		  FROM unnest($2::text[], $3::text[]) AS u(p, s)) AS t(p, s) CROSS JOIN LATERAL (
		  SELECT pg_catalog.count(DISTINCT group_id) AS n FROM (SELECT group_id FROM rbac_members WHERE tenant = $1 AND principal = t.p
		    AND (expires_at IS NULL OR expires_at > $5)
		    AND CASE WHEN t.s = '' THEN (source = ANY($4::text[])) IS NOT TRUE ELSE source = t.s END OFFSET 0) p) m
		WHERE m.n > $6
		ORDER BY t.p COLLATE "C", t.s COLLATE "C"`,
		tenant, principals, sources, slices.Sorted(maps.Keys(a.owned)), a.cfg.Now(), MaxGroupsOfPrincipal)); err != nil {
		return err
	}
	return errors.Join(over...)
}

// placesBounded refuses places just stored that leave a principal in their group more than
// MaxPlacesInGroup times, counting as bounded counts grants: under the change's locks, once they
// are stored, those in force the change didn't touch included. A source the host owns gives one
// place at most, so only the others' count, and neither the tenant's admins nor the host can fill
// the bound to keep the other's from being made.
func (a *Authorizer) placesBounded(ctx context.Context, tx pgx.Tx, tenant string, stored []Member) error {
	var groups, principals []string
	for _, m := range stored {
		if !a.owned[m.Source] {
			groups, principals = append(groups, m.Group), append(principals, m.Principal.key())
		}
	}
	if len(groups) == 0 {
		return nil
	}
	// Each counted on its own, as byKey reads its rows.
	var over []error
	if err := a.byIndexes(ctx, tx, stmt(func(rows pgx.Rows) error {
		var err error
		over, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (error, error) {
			var group, principal string
			if err := row.Scan(&group, &principal); err != nil {
				return nil, err
			}
			return fmt.Errorf("%w: %s is in group %q at most %d times, by source", ErrInvalid, principal, group, MaxPlacesInGroup), nil
		})
		return err
	}, `
		SELECT t.g, t.p FROM (SELECT DISTINCT * FROM unnest($2::text[], $3::text[])) AS t(g, p) CROSS JOIN LATERAL (
		  SELECT pg_catalog.count(*) AS n FROM rbac_members WHERE tenant = $1 AND group_id = t.g AND principal = t.p
		    AND (source = ANY($4::text[])) IS NOT TRUE AND (expires_at IS NULL OR expires_at > $5)) m
		WHERE m.n > $6
		ORDER BY t.g COLLATE "C", t.p COLLATE "C"`,
		tenant, groups, principals, slices.Sorted(maps.Keys(a.owned)), a.cfg.Now(), MaxPlacesInGroup)); err != nil {
		return err
	}
	return errors.Join(over...)
}

// ChangeMembers adds members to a tenant's groups, or changes their expiry or note, and removes
// others, each by its group, principal and source, as actor, in one transaction, with GroupMembers
// on each group's scope, not removed by a constraint. A group's members hold what it holds, so a
// change to them is checked as the changes to access it makes, each on its scope as Apply and
// SetDeny check one there. An added member gains the grants and eligibilities of the group and the
// groups it is in, those the same change nests it in too, which the actor must be able to grant to
// it, a grant until the member's place or the grant ends and an eligibility for good, and
// Config.ValidateGrant is asked about each as the member's (ViaMembership); it approves the
// activations of the eligibilities those approve, which the actor must be able to set; and it is
// exempt from the denies those are exempt from, as a removed member is from the denies those name,
// which the actor must be able to set. A removed member loses the rest, and the activations made
// through those (Eligibility), and an added one is bound by the denies those are named in, which
// the actor needn't be able to grant, as a revoke needs no power to grant what it revokes, but
// which each scope's label, and a constraint or a deny on its path that removes the actor's power
// to change grants there, refuses, as each refuses Apply revoking there: a freeze stops access
// being taken away under it by this as by Apply. A place made to end sooner gains nothing: it is a
// removal then, checked as one now; nor does one whose note alone changes. An identity whose
// membership of the tenant has ended is in none of its groups (Members), so removing it takes
// nothing away, and making its place end sooner adds one that isn't a member. Each group changed,
// and each scope reached, is checked as Config.ResourceOf returns it, a group no member gains a
// place in that the host no longer has (ErrNotFound) as unlabeled, and a scope a member only loses
// access on as stored. Members from a source the host owns, and the members of a group from one,
// only the host changes, and what ImportMembers refuses, this does. It holds the places it ends, or
// makes end sooner, before it reads the activations resting on them, which Activate holds until it
// commits, so one made meanwhile is checked, the change tried again (ErrConflict), rather than
// ended unchecked.
//
// The members a change adds gain at most MaxBindings grants and eligibilities in all, each member's
// counted apart, as the host is asked about each, but no more than one place alone gains, which
// gains whatever its group and those it is in hold: a member is its principal, whatever it gains
// through all the groups, and places in one, the change gives it, each grant or eligibility counted
// once for each end it gains it until, the sooner of its own end and a place's, as the host is
// asked about it once. Whether the actor may
// make one is decided once for each end, however many members gain it. The rest of what a change
// checks is its groups', read once however many of their members change, and what a group many of
// them are in reaches, once for all of them, so it grows with what the groups hold, approve and are
// named or exempt in, as SetRole's does with a role's grants: with Labels or Config.Constraints
// declared, or a deny binding the actor that removes a power to change grants, a removal reads what
// its members lose. It asks the constraints about changing grants on each type of scope they lose
// access on, and Config.ResourceOf about each such scope only where the actor's label values don't
// satisfy every label, a constraint answered that it may stop the actor changing grants on some
// scope of the type, or a deny binding the actor removes that power on scopes of it: then the
// constraints again about the scope, and the actor's grants and denies on its path, all such
// scopes' in one read.
func (a *Authorizer) ChangeMembers(ctx context.Context, actor Subject, tenant string, add, remove []Member) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor.Principal, "ChangeMembers")
	defer conflicting(&err)
	if !validID(tenant) {
		return fmt.Errorf("%w: no tenant", ErrInvalid)
	}
	if err := a.subject(actor); err != nil {
		return err
	}
	if len(add)+len(remove) == 0 {
		return nil
	}
	if len(add)+len(remove) > MaxBindings {
		return fmt.Errorf("%w: a change names at most %d members", ErrInvalid, MaxBindings)
	}
	if err := keyedAll(remove); err != nil {
		return err
	}
	set, err := a.memberSet(add)
	if err != nil {
		return err
	}
	var owned []error
	for _, m := range slices.Concat(set, remove) {
		if a.owned[m.Source] {
			owned = append(owned, fmt.Errorf("%w: %s in group %q is from %s, which only the host changes", ErrInvalid, m.Principal.key(), m.Group, m.Source))
		}
	}
	if err := errors.Join(owned...); err != nil {
		return err
	}
	left, err := a.placesLeft(ctx, a.db, tenant, set, remove)
	if err != nil {
		return err
	}
	groups, gaining := memberGroups(slices.Concat(set, remove)), memberGroups(left.gaining(set))
	// As Config.ResourceOf gives them, so a constraint or deny reading a group's attributes sees
	// what the host's own check of GroupMembers would; a group no member gains a place in, as a
	// removal reads it.
	targets, gone := make([]Resource, len(groups)), map[string]bool{}
	for i, g := range groups {
		_, gains := slices.BinarySearch(gaining, g)
		if targets[i], gone[g], err = a.groupOf(ctx, tenant, g, !gains); err != nil {
			return err
		}
	}
	labels := a.tenantLabels(ctx, actor, tenant)
	values, err := a.mayManageGroups(ctx, a.db, actor, GroupMembers, targets, labels)
	if err != nil {
		return err
	}
	// Refused before the host is asked about what the members would gain, and again under the locks.
	if err := a.notOwnedGroups(ctx, a.db, tenant, groups); err != nil {
		return err
	}
	// What a member loses is read where a label, or a freeze, by a constraint or a deny binding the
	// actor, can refuse the actor taking it away.
	bound, err := a.grantsDenied(ctx, a.db, tenant, actor)
	if err != nil {
		return err
	}
	rc, err := a.reachOf(ctx, a.db, tenant, set, remove, &left, false, len(a.labels) > 0 || len(a.cfg.Constraints) > 0 || len(bound) > 0)
	if err != nil {
		return err
	}
	if err := rc.gainsWithin(set); err != nil {
		return err
	}
	checks, err := a.mayReach(ctx, actor, tenant, set, remove, rc, labels, values, bound)
	if err != nil {
		return err
	}
	stand, err := a.askMemberships(ctx, actor, tenant, set, rc)
	if err != nil {
		return err
	}
	scopes, principals := memberLocks(slices.Concat(set, remove))
	principals = append(principals, rc.locks()...)
	return a.inTxReaching(ctx, tenant, actor.Principal, "ChangeMembers", func(tx pgx.Tx) (ChangeEvent, []string, error) {
		if err := lockAll(ctx, tx, tenant, scopes, principals); err != nil {
			return ChangeEvent{}, nil, err
		}
		// The places it ends are held before what rests on them is read: an activation through one,
		// which holds them until it commits, is read by stillReached, and the change tried again to
		// check it, rather than ended unchecked by unrest. They, the memberships it joins with and the
		// activations it may cut short are held before it reads the time it decides at, which a wait
		// for them would leave behind.
		if err := a.holdJoining(ctx, tx, tenant, set); err != nil {
			return ChangeEvent{}, nil, err
		}
		r, err := a.restingIn(ctx, tx, tenant, slices.Concat(remove, set), slices.Concat(remove, expiring(set)))
		if err != nil {
			return ChangeEvent{}, nil, err
		}
		now := a.cfg.Now()
		locked, err := a.stillReached(ctx, tx, tenant, set, remove, rc, false)
		if err != nil {
			return ChangeEvent{}, nil, err
		}
		// A group the host no longer has was read as unlabeled, as no member gained a place in it.
		for _, m := range locked.gaining(set) {
			if gone[m.Group] {
				return ChangeEvent{}, nil, fmt.Errorf("%w: group %q, which the host no longer has, gains a member: a place this change keeps ended while it waited; try again", ErrConflict, m.Group)
			}
		}
		if err := a.stillStanding(ctx, tx, tenant, stand); err != nil {
			return ChangeEvent{}, nil, err
		}
		// The host's groups only the host changes, members and all.
		if err := a.notOwnedGroups(ctx, tx, tenant, groups); err != nil {
			return ChangeEvent{}, nil, err
		}
		labels.seal()
		// It takes access away from a member where it checked a scope it only loses access on, or,
		// where it read nothing a member loses, wherever one leaves or joins a group a deny names.
		taking := slices.ContainsFunc(checks, func(c *reachCheck) bool { return c.leaves && len(c.grants) == 0 }) ||
			!rc.losing && (len(locked.leaving(set, remove)) > 0 || len(locked.namedIn.of(locked.up, memberGroups(locked.gaining(set))...)) > 0)
		if err := a.mayReachAgain(ctx, tx, actor, tenant, targets, checks, labels, bound, taking); err != nil {
			return ChangeEvent{}, nil, err
		}
		if err := keptAgain(set, now, a.checkMember); err != nil {
			return ChangeEvent{}, nil, err
		}
		var e ChangeEvent
		if len(remove) > 0 {
			if e.Left, err = a.leave(ctx, tx, tenant, remove); err != nil {
				return ChangeEvent{}, nil, err
			}
		}
		if len(set) > 0 {
			if e.Joined, err = a.join(ctx, tx, tenant, actor.Principal, set, locked.placed, now); err != nil {
				return ChangeEvent{}, nil, err
			}
		}
		e.Shortened, e.Revoked, err = a.unrest(ctx, tx, tenant, actor.Principal, r, now)
		return e, locked.joining(e.Joined), err
	})
}

// expiring is the members of set with an end, which may end a place in force sooner.
func expiring(set []Member) []Member {
	return slices.DeleteFunc(slices.Clone(set), func(m Member) bool { return m.ExpiresAt.IsZero() })
}

// reach is what a change to the members of groups changes for them beyond being in them: what
// the groups and those they are in, up, hold, which an added member gains; the eligibilities they
// approve, whose activations it then approves; the denies that name or exempt them; and the
// activations made through them that a member leaving holds.
type reach struct {
	// up is each group's key and those of the groups it is in, by group, as the change will store
	// them: so with the nestings it adds too. stored is as they are stored, which a member leaving
	// a group leaves: not those the change nests the group in, which it was never in.
	up, stored map[string]map[string]bool
	held       []revalidation
	approving  []approving
	denies     []Deny
	// activations are those in force of the members leaving, and of the identities in the groups
	// among them, made through a group the change reaches as stored, which their leaving may cut
	// short or end (unrest).
	activations []activated
	placed
	// losing is whether the change checks what a member leaving loses, and what one joining loses to
	// the denies that then bind it: where a label of a scope can refuse the actor that, as where the
	// host declares labels, or a freeze can, as where it declares constraints or a deny binds the
	// actor. Otherwise nothing refuses it, and a grant made to its group meanwhile changes nothing the
	// change checked.
	losing bool
	// heldOf, approvedOf, namedIn and exemptFrom are where in held, approving and denies those
	// naming each key are, as holder, approver, principal and exemption, and activatedOf where in
	// activations each member's are: so what a member of a group reaches is found through the keys
	// of the groups it is in, rather than by reading every one of them for each member.
	heldOf, approvedOf, namedIn, exemptFrom, activatedOf positions
}

// positions are, by key, where in a list the elements naming it are, in order.
type positions map[string][]int

// positionsOf returns, for each key keys gives an element of xs, where those are.
func positionsOf[T any](xs []T, keys func(T) []string) positions {
	at := positions{}
	for i, x := range xs {
		for _, k := range keys(x) {
			if n := len(at[k]); n == 0 || at[k][n-1] != i {
				at[k] = append(at[k], i)
			}
		}
	}
	return at
}

// of is where the elements naming one of groups or a group one is in, by up, are, in order, each
// once: those naming a group many of them are in, found once for all of them.
func (at positions) of(up map[string]map[string]bool, groups ...string) []int {
	keys := map[string]bool{}
	for _, g := range groups {
		for k := range up[g] {
			keys[k] = true
		}
	}
	var is []int
	for k := range keys {
		is = append(is, at[k]...)
	}
	slices.Sort(is)
	return slices.Compact(is)
}

// indexed is r with what it reaches found by key.
func (r reach) indexed() reach {
	r.heldOf = positionsOf(r.held, func(v revalidation) []string { return []string{v.binding.Principal.key()} })
	r.approvedOf = positionsOf(r.approving, func(v approving) []string { return keysOf(v.approvers) })
	r.namedIn = positionsOf(r.denies, func(d Deny) []string { return keysOf(d.Principals) })
	r.exemptFrom = positionsOf(r.denies, func(d Deny) []string { return keysOf(d.Exempt) })
	r.activatedOf = positionsOf(r.activations, func(x activated) []string { return []string{x.member} })
	return r
}

// placed is what a change leaves of the places in force of the members it names (placesLeft).
type placed struct {
	// kept is the members added, by memberKey, whose place in force lasts as long already: they
	// make it end sooner, or change only its note, so gain nothing. One ending sooner leaves the
	// group then, as removing it does now.
	kept map[string]bool
	// leaves is those of them and of the members removed, by memberKey, that leave their group: a
	// place in force ends, and no other of theirs there, from another source, keeps them in it as
	// long as it would have.
	leaves map[string]bool
}

// memberKey is what makes a member one member: its group, principal and source.
func memberKey(m Member) string { return m.Group + "\x00" + m.Principal.key() + "\x00" + m.Source }

// approving is an eligibility a group approves the activations of.
type approving struct {
	revalidation
	approvers []Principal
}

// activated is an activation on scope made through the group whose key is through, of member, a
// member a change names, or of an identity in it.
type activated struct {
	member, through string
	scope           Scope
}

// reachOf reads, on q, what adding add and removing remove reaches, in force at now, what they
// leave of their members' places, as left gives it or where nil as read, and of what the groups
// hold, approve and are named or exempt in, all a change checks; and, with losing but not gains, as
// for the host's write, which checks nothing a member leaving loses, the activations of the members
// leaving that rest on them.
func (a *Authorizer) reachOf(ctx context.Context, q DB, tenant string, add, remove []Member, left *placed, gains, losing bool) (reach, error) {
	r := reach{up: map[string]map[string]bool{}, losing: losing && !gains}
	groups := memberGroups(slices.Concat(add, remove))
	if len(groups) == 0 {
		return r, nil
	}
	now := a.cfg.Now()
	var root, id string
	reached := map[string]bool{}
	if err := a.byIndexes(ctx, q, stmt(func(rows pgx.Rows) error {
		_, err := pgx.ForEachRow(rows, []any{&root, &id}, func() error {
			k := groupPrincipal(id).key()
			if r.up[root] == nil {
				r.up[root] = map[string]bool{}
			}
			r.up[root][k], reached[k] = true, true
			return nil
		})
		return err
	}, `
		WITH RECURSIVE up(root, id) AS (
		  SELECT g, g COLLATE "C" FROM pg_catalog.unnest($2::text[]) AS g
		  UNION
		  SELECT u.root, m.group_id FROM up u `+groupsAbove("u.id", "$3", "group_id")+`
		)
		SELECT root, id FROM up`, tenant, groups, now)); err != nil {
		return reach{}, err
	}
	r.stored, r.up = r.up, r.nested(add)
	keys := slices.Sorted(maps.Keys(reached))
	if left == nil {
		read, err := a.placesLeft(ctx, q, tenant, add, remove)
		if err != nil {
			return reach{}, err
		}
		left = &read
	}
	r.placed = *left
	// What names the groups is read with sequential scans off (readIndexed): a plan made while the
	// tables were small, or by statistics from then, read every deny and eligibility in the database
	// for those naming a few groups.
	readDenies := func(rows pgx.Rows) error {
		var err error
		r.denies, err = collectDenies(rows)
		return err
	}
	// Where neither a label nor a freeze can refuse it, a member leaving loses nothing a change checks
	// but the denies naming its groups, which then no longer bind it: where none gains, as none is
	// added but to end a place sooner or change its note, those alone are read, not what the groups
	// hold.
	if !r.losing && len(r.gaining(add)) == 0 {
		if err := a.readIndexed(ctx, q, readDenies, `SELECT `+denyColumns+` FROM rbac_denies WHERE `+naming("principals", "$2")+` ORDER BY scope, id`,
			tenant, keys); err != nil {
			return reach{}, err
		}
		return r.indexed(), nil
	}
	var grants []Grant
	if err := a.readIndexed(ctx, q, func(rows pgx.Rows) error {
		var err error
		grants, err = collectGrants(rows)
		return err
	}, `SELECT `+grantColumns+` FROM rbac_grants
		WHERE tenant = $1 AND principal = ANY($2::text[]) AND (expires_at IS NULL OR expires_at > $3) ORDER BY id`, tenant, keys, now); err != nil {
		return reach{}, err
	}
	// The groups' eligibilities by principal, a group at a time, and those they approve, each once.
	var eligible []Eligibility
	if err := a.readIndexed(ctx, q, func(rows pgx.Rows) error {
		var err error
		eligible, err = collectEligibilities(rows)
		return err
	}, `SELECT `+eligibilityColumns+` FROM (
		  `+byKey("$2", "rbac_eligibilities", "principal", eligibilityColumns+", scope, principal",
		"tenant = $1 AND (expires_at IS NULL OR expires_at > $3)")+`
		  UNION ALL
		  SELECT `+eligibilityColumns+`, scope, principal FROM rbac_eligibilities
		  WHERE `+naming("approvers", "$2")+` AND principal <> ALL($2::text[]) AND (expires_at IS NULL OR expires_at > $3)) e
		ORDER BY scope, principal, role`, tenant, keys, now); err != nil {
		return reach{}, err
	}
	if err := a.readIndexed(ctx, q, readDenies, `SELECT `+denyColumns+` FROM rbac_denies
		WHERE `+naming("principals", "$2")+` OR `+naming("exempt", "$2")+` ORDER BY scope, id`, tenant, keys); err != nil {
		return reach{}, err
	}
	if r.losing {
		var err error
		if r.activations, err = a.activationsLeaving(ctx, q, tenant, r.leaving(add, remove), keys, now); err != nil {
			return reach{}, err
		}
	}
	var ids []Role
	for _, g := range grants {
		ids = append(ids, g.Role)
	}
	for _, e := range eligible {
		ids = append(ids, e.Role)
	}
	roles, err := a.book(ctx, q, tenant, ids)
	if err != nil {
		return reach{}, err
	}
	// A role no longer in the catalog gives nothing.
	for _, g := range grants {
		if def, ok := roles.role(g.Role); ok {
			r.held = append(r.held, revalidation{scope: g.Scope, binding: g.Binding, role: def})
		}
	}
	for _, e := range eligible {
		def, ok := roles.role(e.Role)
		if !ok {
			continue
		}
		v := revalidation{scope: e.Scope, binding: e.binding(), role: def, eligibility: true}
		if reached[e.Principal.key()] {
			r.held = append(r.held, v)
		}
		if slices.ContainsFunc(e.Approvers, func(p Principal) bool { return reached[p.key()] }) {
			r.approving = append(r.approving, approving{v, e.Approvers})
		}
	}
	return r.indexed(), nil
}

// activationsLeaving reads, on q, at now, the activations in force of members leaving their groups,
// and of the identities in the groups among them, made through one of keys, the groups the change
// reaches as stored, which their leaving may cut short or end (unrest). Each holder's are found by
// its key, as restingOn finds them, so a generic plan reads no other activation of the tenant.
func (a *Authorizer) activationsLeaving(ctx context.Context, q DB, tenant string, leaving []Member, keys []string, now time.Time) ([]activated, error) {
	var identities, groups []string
	for _, m := range leaving {
		if m.Principal.Kind == Group {
			groups = append(groups, m.Principal.ID)
		} else {
			identities = append(identities, m.Principal.key())
		}
	}
	if len(identities)+len(groups) == 0 {
		return nil, nil
	}
	// Each once, however many groups it leaves, as holders would otherwise join each of its
	// activations once for each of them.
	identities = slices.Compact(slices.Sorted(slices.Values(identities)))
	groups = slices.Compact(slices.Sorted(slices.Values(groups)))
	var found []activated
	err := a.byIndexes(ctx, q, stmt(func(rows pgx.Rows) error {
		var err error
		found, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (activated, error) {
			var x activated
			return x, row.Scan(&x.member, &x.scope.Type, &x.scope.ID, &x.through)
		})
		return err
	}, `
		WITH RECURSIVE `+insideSQL("$3", "$5", "NULL", false)+`, holders(member, k) AS (
		  SELECT k, k COLLATE "C" FROM pg_catalog.unnest($2::text[]) AS k
		  UNION ALL SELECT 'group:' || root, principal FROM inside
		)
		SELECT DISTINCT h.member, a.scope_type, a.scope_id, a.activated_through FROM (`+byKey("ARRAY(SELECT DISTINCT k FROM holders)",
		"rbac_grants", "principal", "principal, scope_type, scope_id, activated_through",
		"tenant = $1 AND source = 'activation' AND expires_at > $5 AND activated_through = ANY($4::text[])")+`) a
		JOIN holders h ON h.k = a.principal`, tenant, identities, groups, keys, now))
	return found, err
}

// naming is SQL for whether the array of keys col of a row holds one of the keys in the array keys
// in the tenant $1: as the GIN indexes on rbac_tenant_keys find them, with no other condition on
// the tenant, which a generic plan, costing it as an average tenant's few rows, would read every row
// of the tenant by. The tenant's keys are built in a subquery, whose value no plan sees, so every
// plan costs the search as a generic one does, whatever the number of keys: planned for an array
// it is given, as a connection's first five runs of a statement and every one as of a time are, it
// costs a search of the index for each key, and past a hundred or so reads every row of every
// tenant instead, comparing each with them all.
func naming(col, keys string) string { return namingIn("$1", col, keys) }

// namingIn is naming in the tenant SQL gives, as text.
func namingIn(tenant, col, keys string) string {
	return fmt.Sprintf("rbac_tenant_keys(tenant, %s) OPERATOR(pg_catalog.&&) (SELECT rbac_tenant_keys(%s, %s::text[]))", col, tenant, keys)
}

// nested is each group's up extended over the groups add nests in others, as the change will store
// them: a member it adds below one reaches what the group it nests that one in holds, which as
// stored it doesn't yet, and the host would be asked about it only for the nested group, without
// the member. Each group a nesting is in, its outer group's up, is read already, as it is a group
// the change changes.
func (r reach) nested(add []Member) map[string]map[string]bool {
	outer := map[string][]string{}
	for _, m := range add {
		if m.Principal.Kind == Group {
			outer[m.Principal.key()] = append(outer[m.Principal.key()], m.Group)
		}
	}
	if len(outer) == 0 {
		return r.up
	}
	nested := make(map[string]map[string]bool, len(r.up))
	for group, stored := range r.up {
		up := maps.Clone(stored)
		nested[group] = up
		next := slices.Collect(maps.Keys(up))
		for len(next) > 0 {
			k := next[len(next)-1]
			next = next[:len(next)-1]
			for _, g := range outer[k] {
				for o := range r.up[g] {
					if !up[o] {
						up[o] = true
						next = append(next, o)
					}
				}
			}
		}
	}
	return nested
}

// placesLeft reads, on q, the places in force in their groups of the principals add and remove
// name, an identity's only while it is a member or guest of the tenant, as Members lists them, and
// returns, by memberKey, those of add whose place lasts as long already (placed.kept), and those of
// them and of remove that leave their group (placed.leaves): whose place in force ends, and that
// keep no other there, from another source, as long as that place would have lasted, as the change
// leaves the others. So removing an identity whose membership has ended leaves nothing, as it is in
// none of its groups, though DeleteExpired hasn't removed them, and making its place end sooner adds
// one: read as stored, a freeze or a label refused removing what gave it nothing.
func (a *Authorizer) placesLeft(ctx context.Context, q DB, tenant string, add, remove []Member) (placed, error) {
	type pair struct{ group, principal string }
	pairOf := func(m Member) pair { return pair{m.Group, m.Principal.key()} }
	pairs := map[pair]bool{}
	for _, m := range slices.Concat(add, remove) {
		pairs[pairOf(m)] = true
	}
	if len(pairs) == 0 {
		return placed{}, nil
	}
	var groups, principals []string
	for p := range pairs {
		groups, principals = append(groups, p.group), append(principals, p.principal)
	}
	now := a.cfg.Now()
	// Each pair's places, by source, as the change leaves them: until when, zero for never. Each
	// pair's found on its own, as leave finds its rows.
	places := map[pair]map[string]time.Time{}
	var group, principal, source string
	var expires *time.Time
	if err := a.byIndexes(ctx, q, stmt(func(rows pgx.Rows) error {
		_, err := pgx.ForEachRow(rows, []any{&group, &principal, &source, &expires}, func() error {
			p := pair{group, principal}
			if places[p] == nil {
				places[p] = map[string]time.Time{}
			}
			places[p][source] = time.Time{}
			if expires != nil {
				places[p][source] = *expires
			}
			return nil
		})
		return err
	}, `
		SELECT m.group_id, m.principal, m.source, m.expires_at FROM unnest($2::text[], $3::text[]) AS t(g, p) CROSS JOIN LATERAL (
		  SELECT group_id, principal, source, expires_at FROM rbac_members WHERE tenant = $1 AND group_id = t.g AND principal = t.p
		    AND (expires_at IS NULL OR expires_at > $4) AND (principal_kind = 'group' OR `+inTenant("t.p", "$4")+`) OFFSET 0) m`,
		tenant, groups, principals, now)); err != nil {
		return placed{}, err
	}
	stored := maps.Clone(places)
	for p, ps := range stored {
		stored[p] = maps.Clone(ps)
	}
	for _, m := range add {
		if places[pairOf(m)] == nil {
			places[pairOf(m)] = map[string]time.Time{}
		}
		places[pairOf(m)][m.Source] = m.ExpiresAt
	}
	for _, m := range remove {
		delete(places[pairOf(m)], m.Source)
	}
	// keeps reports whether another of m's places keeps it in its group until until, zero for never:
	// as long as the place the change ends sooner would have, so its member's time there is as it was.
	keeps := func(m Member, until time.Time) bool {
		for source, end := range places[pairOf(m)] {
			if source != m.Source && (end.IsZero() || !until.IsZero() && !end.Before(until)) {
				return true
			}
		}
		return false
	}
	p := placed{kept: map[string]bool{}, leaves: map[string]bool{}}
	for _, m := range add {
		was, ok := stored[pairOf(m)][m.Source]
		if !ok || outlasts(m.ExpiresAt, was) {
			continue
		}
		p.kept[memberKey(m)] = true
		if outlasts(was, m.ExpiresAt) && !keeps(m, was) {
			p.leaves[memberKey(m)] = true
		}
	}
	for _, m := range remove {
		if was, ok := stored[pairOf(m)][m.Source]; ok && !keeps(m, was) {
			p.leaves[memberKey(m)] = true
		}
	}
	return p, nil
}

// gaining is the members added that gain what their groups hold: all but those whose place lasts
// as long already, which gain nothing.
func (p placed) gaining(add []Member) []Member {
	return slices.DeleteFunc(slices.Clone(add), func(m Member) bool { return p.kept[memberKey(m)] })
}

// joining is the keys of the principals of joined, the members a change stored, whose places
// widen what they hold, which their exclusive values are checked for: all but those whose place
// lasted as long already, which gain nothing.
func (p placed) joining(joined []Member) []string {
	var keys []string
	for _, m := range p.gaining(joined) {
		keys = append(keys, m.Principal.key())
	}
	return keys
}

// leaving is the members that leave their groups: those removed, and those added to end sooner,
// that no other place there keeps in it.
func (r reach) leaving(add, remove []Member) []Member {
	var out []Member
	for _, m := range slices.Concat(remove, add) {
		if r.leaves[memberKey(m)] {
			out = append(out, m)
		}
	}
	return out
}

// approvedBy is the eligibilities whose activations a member of one of groups approves.
func (r reach) approvedBy(groups ...string) []revalidation {
	var vs []revalidation
	for _, i := range r.approvedOf.of(r.up, groups...) {
		vs = append(vs, r.approving[i].revalidation)
	}
	return vs
}

// lifted is the scopes of the denies that no longer bind a member that joins one of groups,
// exempting it or one it will be in, or with leaving, that leaves one, naming it or one it is in.
func (r reach) lifted(leaving bool, groups ...string) []Scope {
	at, in := r.exemptFrom, r.up
	if leaving {
		at, in = r.namedIn, r.stored
	}
	var ss []Scope
	for _, i := range at.of(in, groups...) {
		ss = append(ss, r.denies[i].Scope)
	}
	return ss
}

// boundBy is the scopes a member joining one of groups, or staying in it longer, loses access on,
// as the change will store them: those of the denies that name it or one it will be in, which then
// bind the member; none where nothing checks them (losing).
func (r reach) boundBy(groups ...string) []Scope {
	if !r.losing {
		return nil
	}
	var ss []Scope
	for _, i := range r.namedIn.of(r.up, groups...) {
		ss = append(ss, r.denies[i].Scope)
	}
	return ss
}

// leftBy is the scopes a member leaving one of groups loses access on, as stored: those of the
// grants and eligibilities of the group and those it is in, of the eligibilities they approve, and
// of the denies that exempt them; none where nothing checks them (losing). Those of its
// activations through them are the member's own (activatedBy).
func (r reach) leftBy(groups ...string) []Scope {
	if !r.losing {
		return nil
	}
	var ss []Scope
	for _, i := range r.heldOf.of(r.stored, groups...) {
		ss = append(ss, r.held[i].scope)
	}
	for _, i := range r.approvedOf.of(r.stored, groups...) {
		ss = append(ss, r.approving[i].scope)
	}
	for _, i := range r.exemptFrom.of(r.stored, groups...) {
		ss = append(ss, r.denies[i].Scope)
	}
	return ss
}

// activatedBy is the scopes the members leaving their groups lose access on through their
// activations, or those of the identities in them, made through one of the groups a member leaves
// or one it is in, as stored; none where nothing checks them (losing). What each principal leaves
// is found first, so its activations are read once, however many of its places end.
func (r reach) activatedBy(leaving []Member) []Scope {
	if !r.losing {
		return nil
	}
	through := map[string]map[string]bool{}
	for _, m := range leaving {
		k := m.Principal.key()
		if len(r.activatedOf[k]) == 0 {
			continue
		}
		if through[k] == nil {
			through[k] = map[string]bool{}
		}
		for g := range r.stored[m.Group] {
			through[k][g] = true
		}
	}
	var ss []Scope
	for _, k := range slices.Sorted(maps.Keys(through)) {
		for _, i := range r.activatedOf[k] {
			if x := r.activations[i]; through[k][x.through] {
				ss = append(ss, x.scope)
			}
		}
	}
	return ss
}

// gainsWithin refuses members ChangeMembers adds that gain more than MaxBindings grants and
// eligibilities in all, as many as one Apply makes, and more than one place alone gains: the host
// is asked about each as the member's, so an actor that may change members would otherwise
// multiply what the host and the change do. A member is its principal, however many groups, or
// places in one, it gains: each grant or eligibility they reach is counted once for each end the
// member gains it until, the sooner of its own end and that of a place reaching it, as the host is
// asked about each once (askMemberships), so a group two of its groups are in counts once, and so
// do two places ending after what it holds. One place gains whatever its group and those it is in
// hold, as a grant to a group reaches each member, or a group holding more could never gain one;
// but a change gaining more than that, as one principal joining several groups, does no more than
// MaxBindings allows. Refused before anything is asked about them, and never more under the locks,
// where stillReached refuses a group holding more than was read, or what it holds ending otherwise.
func (r reach) gainsWithin(add []Member) error {
	places := r.gaining(add)
	// What a group holds is counted by the places gaining it, each held one's end found once however
	// many places reach it: many groups in one holding many are refused for about as little as one.
	gainers, ends, n := map[Principal]bool{}, map[string]heldUntil{}, 0
	for i, keys := range r.reached(places) {
		for _, k := range keys {
			n += len(r.until(ends, k, places[i]))
			gainers[places[i].Principal] = true
		}
	}
	alone := 0
	for _, m := range places {
		k := 0
		for key := range r.up[m.Group] {
			k += len(r.heldOf[key])
		}
		alone = max(alone, k)
	}
	if n > MaxBindings && n > alone {
		return fmt.Errorf("%w: the members a change adds gain at most %d grants and eligibilities of their groups in all, each principal's counted apart, or what one place alone gains, and these %d gain %d: add fewer at a time",
			ErrInvalid, MaxBindings, len(gainers), n)
	}
	return nil
}

// endOf orders an end, none last.
func endOf(t time.Time) int64 {
	if t.IsZero() {
		return math.MaxInt64
	}
	return t.UnixMicro()
}

// heldUntil is where in held what one group holds is, by end, with those ends, none last.
type heldUntil struct {
	at   []int
	ends []int64
}

// until is where in held what place m gains through k is, as reached gives k: all that k's group
// holds, or only what ends after m does, each of what the group holds sorted by its end once for
// all the places reaching it, in ends.
func (r reach) until(ends map[string]heldUntil, k reachedKey, m Member) []int {
	if k.all {
		return r.heldOf[k.key]
	}
	h, ok := ends[k.key]
	if !ok {
		h.at = slices.Clone(r.heldOf[k.key])
		slices.SortFunc(h.at, func(i, j int) int {
			return cmp.Compare(endOf(r.held[i].binding.ExpiresAt), endOf(r.held[j].binding.ExpiresAt))
		})
		for _, i := range h.at {
			h.ends = append(h.ends, endOf(r.held[i].binding.ExpiresAt))
		}
		ends[k.key] = h
	}
	p := endOf(m.ExpiresAt)
	i, _ := slices.BinarySearchFunc(h.ends, p, func(e, p int64) int {
		if e <= p {
			return -1
		}
		return 1
	})
	return h.at[i:]
}

// reachedKey is the key of a group a place reaches that holds anything, and whether the place gains
// all it holds, or only what ends after the place does.
type reachedKey struct {
	key string
	all bool
}

// reached is, for each of places, members a change adds that gain a place (placed.gaining), the
// keys of the groups it reaches that hold anything, each once for each principal and end: by the
// first of its places reaching it until that end. A member gains what a group holds until the
// sooner of each held one's end and its place's, so what ends after a place is gained until that
// place's end, a different end for each, and what ends no later than the last of them until its
// own, the same whichever place reaches it: the last place gains all, the others only what ends
// after them. So what a principal gains through several groups, or places in one, is found once
// for each end it gains it until, however many of them reach it.
func (r reach) reached(places []Member) [][]reachedKey {
	type reaching struct {
		p   Principal
		key string
	}
	first, last := map[reaching]map[int64]int{}, map[reaching]int64{}
	for i, m := range places {
		for key := range r.up[m.Group] {
			if len(r.heldOf[key]) == 0 {
				continue
			}
			x, e := reaching{m.Principal, key}, endOf(m.ExpiresAt)
			if first[x] == nil {
				first[x], last[x] = map[int64]int{}, e
			}
			if _, ok := first[x][e]; !ok {
				first[x][e] = i
			}
			last[x] = max(last[x], e)
		}
	}
	keys := make([][]reachedKey, len(places))
	for x, at := range first {
		for e, i := range at {
			keys[i] = append(keys[i], reachedKey{x.key, e == last[x]})
		}
	}
	return keys
}

// gained is, for each of places, as for reached, where in held what it gains is, in order: each
// grant and eligibility once for each principal and end it is gained until, as askMemberships asks
// about them and gainsWithin counts them, so what one change builds and asks the host about grows
// with that, not with how many of a principal's groups, or places in one, reach it.
func (r reach) gained(places []Member) [][]int {
	held, ends, n := make([][]int, len(places)), map[string]heldUntil{}, 0
	for i, keys := range r.reached(places) {
		for _, k := range keys {
			held[i] = append(held[i], r.until(ends, k, places[i])...)
		}
		slices.Sort(held[i])
		n += len(held[i])
	}
	findingGains(n)
	return held
}

// findingGains runs as gained finds n grants and eligibilities places gain, as a test counts them.
var findingGains = func(int) {}

// locks are the principal locks of every group the change reaches: a grant, an eligibility or a
// deny naming one takes its lock, and so does nesting it in another group.
func (r reach) locks() []string {
	keys := map[string]bool{}
	for _, up := range r.up {
		for k := range up {
			keys[k] = true
		}
	}
	return slices.Sorted(maps.Keys(keys))
}

// reachKey is one change to access a change to members makes: a group a member of group gains a
// place in reaches, holder, that holds anything, and a grant or eligibility a holder holds, which
// the host is asked about as the member's; or, for whichever members, one whose activations they
// approve, a deny on a scope lifted, or access on a scope left or lost to a deny binding them,
// which mayReach checks on the scope whoever it is for, so with no group.
type reachKey struct {
	group, holder string
	approves      bool
	gained        revalidated
	deny          Scope
	left          Scope
}

// footprint is the changes to access adding add and removing remove make, with the role of each
// grant or eligibility; with gains, only the grants and eligibilities added members gain. Those
// are keyed by the group holding them, each once however many of the groups reach it, beside the
// holders each group reaches, so what a member of a group gains is told apart as it would be
// keyed by group, with no more read than the host is asked about; the rest are read once for all
// the groups, however many reach them, and for each member only its activations.
func (r reach) footprint(add, remove []Member, gains bool) map[reachKey]RoleDefinition {
	f := map[reachKey]RoleDefinition{}
	gaining := memberGroups(r.gaining(add))
	holders := map[string]bool{}
	for _, g := range gaining {
		for k := range r.up[g] {
			if len(r.heldOf[k]) > 0 {
				f[reachKey{group: g, holder: k}], holders[k] = RoleDefinition{}, true
			}
		}
	}
	for k := range holders {
		for _, i := range r.heldOf[k] {
			f[reachKey{holder: k, gained: r.held[i].key()}] = r.held[i].role
		}
	}
	if gains {
		return f
	}
	for _, v := range r.approvedBy(gaining...) {
		f[reachKey{approves: true, gained: v.key()}] = v.role
	}
	leaving := r.leaving(add, remove)
	left := memberGroups(leaving)
	for _, s := range slices.Concat(r.lifted(false, gaining...), r.lifted(true, left...)) {
		f[reachKey{deny: s}] = RoleDefinition{}
	}
	for _, s := range slices.Concat(r.boundBy(gaining...), r.leftBy(left...)) {
		f[reachKey{left: s}] = RoleDefinition{}
	}
	for _, s := range r.activatedBy(leaving) {
		f[reachKey{left: s}] = RoleDefinition{}
	}
	return f
}

// stillReached refuses, under a change's locks, a change to members that now makes a change to
// access it didn't when it was checked and the host asked about it before the transaction, or one
// of a role widened since, or that reaches a group it didn't then. With gains, as for the host's
// write, which is checked only as the host is asked about what members gain, it compares only
// those. It returns what the change reaches under the locks. A change ending places reads it once
// it holds them (restingIn), so an activation committing meanwhile through one, which Activate makes
// holding the places it rests on, is read here, and the change tried again to check it.
func (a *Authorizer) stillReached(ctx context.Context, tx pgx.Tx, tenant string, add, remove []Member, was reach, gains bool) (reach, error) {
	now, err := a.reachOf(ctx, tx, tenant, add, remove, nil, gains, was.losing)
	if err != nil {
		return reach{}, err
	}
	// A group nested meanwhile above one the change reaches is one whose lock it doesn't hold, so
	// a grant to it could commit without the host asked about what the members gain.
	locked := was.locks()
	for _, k := range now.locks() {
		if _, ok := slices.BinarySearch(locked, k); !ok {
			return reach{}, fmt.Errorf("%w: the groups changed are now in %s, which this change doesn't lock; try again", ErrConflict, k)
		}
	}
	// A place kept then that ended meanwhile is a join now, which neither the host nor the actor's
	// authority was asked about for its member: the footprint, by group, can't tell it from another
	// member gaining the same there.
	for _, m := range add {
		if k := memberKey(m); was.kept[k] && !now.kept[k] && len(now.footprint([]Member{m}, nil, gains)) > 0 {
			return reach{}, fmt.Errorf("%w: %s's place in group %q, which this change keeps, ended while it waited; try again", ErrConflict, m.Principal.key(), m.Group)
		}
	}
	before := was.footprint(add, remove, gains)
	for k, role := range now.footprint(add, remove, gains) {
		switch old, ok := before[k]; {
		case ok && !widens(old, role):
		case k.group != "":
			return reach{}, fmt.Errorf("%w: what group %q holds changed while this change waited for it; try again", ErrConflict, k.group)
		case k.holder != "":
			return reach{}, fmt.Errorf("%w: what group %q holds changed while this change waited for it; try again", ErrConflict, parsePrincipal(k.holder).ID)
		default:
			return reach{}, fmt.Errorf("%w: what the groups changed reach changed while this change waited for them; try again", ErrConflict)
		}
	}
	return now, nil
}

// as is v, a group's grant or eligibility, as the one m gains by joining it or a group in it, as
// the host is asked about it: until the sooner of its end and m's.
func (v revalidation) as(m Member) Binding {
	b := v.binding
	b.ID, b.Principal = "", m.Principal
	if !m.ExpiresAt.IsZero() && (b.ExpiresAt.IsZero() || m.ExpiresAt.Before(b.ExpiresAt)) {
		b.ExpiresAt = m.ExpiresAt
	}
	return b
}

// askMemberships asks Config.ValidateGrant, before a change's transaction, about each grant and
// eligibility each member set adds gains, as the member's, and returns the standing of the members
// it asked about, which the answers rest on. A member gaining one through several of its places
// until the same end, as through two groups in one that holds it, or through places ending after
// it does, is asked about it once, as gainsWithin counts it (gained).
func (a *Authorizer) askMemberships(ctx context.Context, actor Subject, tenant string, set []Member, rc reach) (standing, error) {
	gaining := rc.gaining(set)
	held := rc.gained(gaining)
	var asked []Principal
	for i, m := range gaining {
		if len(held[i]) > 0 {
			asked = append(asked, m.Principal)
		}
	}
	stand, err := a.stand(ctx, a.db, tenant, asked)
	if err != nil {
		return standing{}, err
	}
	type question struct {
		member Principal
		gained revalidated
		until  int64
	}
	seen := map[question]bool{}
	var refused []error
	for i, m := range gaining {
		for _, j := range held[i] {
			v := rc.held[j]
			b := v.as(m)
			q := question{m.Principal, v.key(), b.ExpiresAt.UnixMicro()}
			if seen[q] {
				continue
			}
			seen[q] = true
			roles := a.bookOf([]RoleDefinition{v.role})
			bad, err := a.allowed(ctx, roles, actor, ViaMembership, tenant, v.scope, b)
			if err != nil {
				return standing{}, err
			}
			refused = append(refused, bad...)
		}
	}
	return stand, errors.Join(refused...)
}

// reachCheck is what a change to members is checked as on one scope it reaches: the grants it
// amounts to there, whether it lifts a deny there, and whether a member leaving loses access there,
// with what the transaction checks again.
type reachCheck struct {
	on     Resource
	grants []Binding
	denies bool
	leaves bool
	// cleared is set where only a member leaving is checked, by the label alone, and the actor's
	// label values satisfied every label, so the host wasn't asked: they must still.
	cleared bool
	// frozen is set where a member only loses access, granting nothing there, and a constraint may
	// stop the actor changing grants on scopes of its type (freezes): cs asks it about this one. bound
	// is set there where a deny binding the actor may remove that power on scopes of its type
	// (grantsDenied), whose authority there is read for the denies on its path. Either stops the
	// change there, as it would stop Apply revoking (stopped).
	frozen, bound bool
	// cs and ds are the constraints' answers on granting, or where frozen on changing grants, and on
	// lifting denies there.
	cs, ds *constrained
}

// seal has the constraints' answers c asked for before a change's transaction read back in it.
func (c *reachCheck) seal() {
	for _, cs := range []*constrained{c.cs, c.ds} {
		if cs != nil {
			cs.seal()
		}
	}
}

// stopped refuses, as a DeniedError of the power to change grants on c's scope, a change that only
// takes access away there, where a constraint removes that power from the actor, as asked through
// cs where frozen, or where bound, a deny on the scope's path does, by au, the actor's authority
// there: as either refuses Apply revoking there, whatever the actor's grants.
func (c *reachCheck) stopped(au authority, change string) error {
	manage := GrantPermission(c.on.Type)
	if c.frozen && c.cs.removes(manage, c.on.Type) {
		reason := fmt.Sprintf("removed by %s, which stops %s", c.cs.removedBy(manage, c.on.Type), change)
		return cmp.Or(c.cs.failed(), error(&DeniedError{Permission: manage, Scope: c.on.Scope(), Reason: reason}))
	}
	if c.bound && au.denied(manage) {
		return &DeniedError{Permission: manage, Scope: c.on.Scope(), Reason: "removed by a deny, which stops " + change}
	}
	return nil
}

// freezes names the constraint that may stop actor changing grants on scopes of a type in a
// tenant, or "": asked of no resource, as one answers true that removes the power on any of them,
// as SetRole and DeleteRole ask. A change taking access away on scopes of the type then asks it
// again about each, as Config.ResourceOf gives it, as Apply asks about the scope it revokes on.
func (a *Authorizer) freezes(ctx context.Context, actor Subject, tenant, scopeType string) (string, error) {
	if len(a.cfg.Constraints) == 0 {
		return "", nil
	}
	return a.denied(ctx, ConstraintInput{Tenant: tenant, ResourceType: scopeType, Permission: GrantPermission(scopeType), Subject: &actor})
}

// grantsDenied reads, on q, the scope types whose power to change grants a deny on some scope of a
// tenant binding actor lists, as `<type>:grant` or `<type>:*`, as belowSQL reads those below
// the tenant: only on a scope of one can a deny on its path stop the actor taking access away
// there, which its authority on each such scope is then read for. They are found by the keys it is
// bound by (naming), so the tenant's denies of others aren't read, and of those, through
// rbac_denies_grants, only the denies that list such a power (rbac_changes_grants): a change to
// members reads them before its transaction, and again under its locks in the read of the actor's
// grants (reachAuthority), so the denies binding the actor that remove anything else, as root to
// the tenant's members on each of thousands of resources, cost it nothing. With sequential scans
// off (readIndexed), as a plan made while the denies were few read every one.
func (a *Authorizer) grantsDenied(ctx context.Context, q DB, tenant string, actor Subject) (map[string]bool, error) {
	types := map[string]bool{}
	var p Permission
	scan := func(rows pgx.Rows) error {
		_, err := pgx.ForEachRow(rows, []any{&p}, func() error {
			if t, ok := grantsOn(p); ok {
				types[t] = true
			}
			return nil
		})
		return err
	}
	err := a.readIndexed(ctx, q, scan, `WITH RECURSIVE `+keysSQL("$1::text", "$2::text", "$3")+`
		`+grantsDeniedSQL(),
		tenant, actor.identityKey(), a.cfg.Now())
	return types, err
}

// grantsDeniedSQL is SQL selecting, each once, the permissions of the denies in the tenant $1 that
// list a power to change grants and bind a subject, by the keys keysSQL defines.
func grantsDeniedSQL() string {
	return `SELECT DISTINCT p FROM rbac_denies d CROSS JOIN LATERAL pg_catalog.unnest(d.permissions) AS p
		WHERE ` + naming("d.principals", "ARRAY(SELECT k FROM bound)") + ` AND rbac_changes_grants(d.permissions)
		  AND NOT ` + keyed("d.exempt", "SELECT k FROM exempted")
}

// grantsOn is the type of scope whose power to change grants p is, as `<type>:grant` or `<type>:*`
// is, and whether it is one.
func grantsOn(p Permission) (string, bool) {
	t, verb := p.parts()
	return t, verb == "grant" || verb == "*"
}

// mayReach checks, before ChangeMembers' transaction, that actor may make each change to access a
// change to members makes, by scope: grant each grant and eligibility an added member gains, as
// Apply would; set each eligibility it would approve; set each deny lifted for a member; and take
// away what a member leaving loses, and what one joining loses to the denies that then bind it,
// which a scope's label, a constraint stopping the actor changing grants there or, where bound, a
// deny on its path doing so refuses, as each refuses Apply revoking there. The actor's label values
// are asked about through labels, and decided by values, which mayManageGroups read with its power
// over the members, for every label the change checks, those of the scopes members gain access on
// too, each value once (decidedBy): read again with its power there, each was decided again. Under
// the locks, the change reads both powers in one read, which decides them all (mayReachAgain).
func (a *Authorizer) mayReach(ctx context.Context, actor Subject, tenant string, add, remove []Member, rc reach, labels *constrained,
	values *valuesRead, bound map[string]bool,
) ([]*reachCheck, error) {
	byScope := map[Scope]*reachCheck{}
	at := func(s Scope) *reachCheck {
		if byScope[s] == nil {
			byScope[s] = &reachCheck{}
		}
		return byScope[s]
	}
	// One no one could make there now, as a catalog change can leave, Apply would refuse rather
	// than check, so it is refused here too.
	stale := func(v revalidation) error {
		if a.grantableOn(v.role, v.scope.Type) {
			return nil
		}
		return fmt.Errorf("%w: %s holds %s on %s, which can't be granted there now: revoke it first", ErrInvalid, v.binding.Principal.key(), v.role.ID, v.scope.Key())
	}
	// The member a grant names decides nothing of the actor's power to make it, as mayChangeBy
	// decides it, so each is decided once, by its role, condition and end, however many members gain
	// it: the host is asked about each as each member's (askMemberships).
	granted := map[Scope]map[grantKey]bool{}
	grant := func(s Scope, b Binding) {
		k := keyOf(b)
		k.p, k.source = Principal{}, ""
		if granted[s] == nil {
			granted[s] = map[grantKey]bool{}
		}
		if !granted[s][k] {
			granted[s][k] = true
			c := at(s)
			c.grants = append(c.grants, b)
		}
	}
	gaining := rc.gaining(add)
	checked := make([]bool, len(rc.held))
	for i, held := range rc.gained(gaining) {
		for _, j := range held {
			v := rc.held[j]
			if !checked[j] {
				if err := stale(v); err != nil {
					return nil, err
				}
				checked[j] = true
			}
			b := v.as(gaining[i])
			if v.eligibility {
				b = handedOn(b)
			}
			grant(v.scope, b)
		}
	}
	groups := memberGroups(gaining)
	// The rest is checked on its scope whoever it is for, so found once for all the groups, as what
	// a group many of them are in reaches is.
	for _, v := range rc.approvedBy(groups...) {
		if err := stale(v); err != nil {
			return nil, err
		}
		grant(v.scope, handedOn(v.binding))
	}
	leaving := rc.leaving(add, remove)
	left := memberGroups(leaving)
	for _, s := range slices.Concat(rc.lifted(false, groups...), rc.lifted(true, left...)) {
		at(s).denies = true
	}
	for _, s := range slices.Concat(rc.boundBy(groups...), rc.leftBy(left...)) {
		at(s).leaves = true
	}
	for _, s := range rc.activatedBy(leaving) {
		at(s).leaves = true
	}
	// Each as Config.ResourceOf gives it, and then the actor's authority on all of them in one read,
	// so a group with access on many scopes doesn't cost a read on each. Where only a member losing
	// access checks a scope, the host is asked about it only if a label could refuse the actor, or a
	// constraint or a deny binding it may stop it changing grants on scopes of its type; and one the
	// host no longer has, as for a revoke there, is as stored, unlabeled. Where a member gains a grant
	// there, grantsAllowed checks the actor's power to change grants as Apply does.
	var cleared *bool
	var checks []*reachCheck
	frozen := map[string]bool{}
	for _, s := range slices.SortedFunc(maps.Keys(byScope), func(x, y Scope) int { return strings.Compare(x.Key(), y.Key()) }) {
		c := byScope[s]
		leaving := len(c.grants) == 0 && !c.denies
		if c.leaves && len(c.grants) == 0 {
			f, asked := frozen[s.Type]
			if !asked {
				freeze, err := a.freezes(ctx, actor, tenant, s.Type)
				if err != nil {
					return nil, err
				}
				f = freeze != ""
				frozen[s.Type] = f
			}
			c.frozen, c.bound = f, bound[s.Type]
		}
		if leaving && !c.frozen && !c.bound {
			if cleared == nil {
				all, err := a.clearsAll(ctx, a.db, labels, values)
				if err != nil {
					return nil, err
				}
				cleared = &all
			}
			if *cleared {
				c.cleared = true
				checks = append(checks, c)
				continue
			}
		}
		var err error
		c.on, err = a.resourceOf(ctx, tenant, s)
		switch {
		case leaving && matches(err, ErrNotFound):
			c.on = Resource{Tenant: tenant, Type: s.Type, ID: s.ID}
		case err != nil:
			return nil, err
		}
		if c.frozen {
			c.cs = a.constrain(ctx, actor, c.on)
		}
		checks = append(checks, c)
	}
	au, err := a.reachAuthority(ctx, a.db, actor, tenant, nil, checks, false)
	if err != nil {
		return nil, err
	}
	for i, c := range checks {
		// As Apply checks grants there, and SetDeny a deny, but each label by values.
		au.granting[i].values, au.denying[i].values = values, values
		if len(c.grants) > 0 {
			c.cs = a.constrain(ctx, actor, c.on)
			if _, err := a.grantsAllowed(ctx, a.db, actor, c.on, c.grants, nil, c.cs, labels, &au.granting[i]); err != nil {
				return nil, err
			}
		}
		if c.denies {
			c.ds = a.constrain(ctx, actor, c.on)
			if err := a.denyAllowed(ctx, a.db, actor, c.on, c.ds, labels, &au.denying[i]); err != nil {
				return nil, err
			}
		}
		if c.leaves && !c.cleared {
			if err := a.labelAllows(ctx, a.db, c.on, nil, labels, GrantPermission(c.on.Type), values); err != nil {
				return nil, err
			}
		}
		if err := c.stopped(au.revoking[i], takingAway); err != nil {
			return nil, err
		}
	}
	return checks, nil
}

// takingAway is what a freeze stops a change to members doing on a scope where a member only loses
// access, for a refusal to say.
const takingAway = "taking access away here"

// mayReachAgain checks what mayManageGroups checked of groups, the groups whose members change,
// and mayReach, again, in a change's transaction, reading the constraints' answers from before it
// rather than ask them again, the actor's label values too: by one read of its power over the
// members and on every scope checks reach (reachAuthority), whose values decide every label, each
// value once, so the actor held all of it at one moment. A change that takes access away from a
// member, or may (taking), and passes them is tried again where a deny binding the actor, in that
// read, may remove its power to change grants on scopes of a type none did, as grantsDenied read
// before it, bound: it read the denies on the paths of none of those scopes.
func (a *Authorizer) mayReachAgain(ctx context.Context, tx pgx.Tx, actor Subject, tenant string, groups []Resource, checks []*reachCheck,
	labels *constrained, bound map[string]bool, taking bool,
) error {
	au, err := a.reachAuthority(ctx, tx, actor, tenant, groups, checks, taking)
	if err != nil {
		return err
	}
	if err := a.managesGroups(ctx, tx, actor, GroupMembers, groups, labels, au.managing); err != nil {
		return err
	}
	values := au.values
	if slices.ContainsFunc(checks, func(c *reachCheck) bool { return c.cleared }) {
		if err := a.stillClearsAll(ctx, tx, labels, values); err != nil {
			return err
		}
	}
	for i, c := range checks {
		c.seal()
		if len(c.grants) > 0 {
			if _, err := a.grantsAllowed(ctx, tx, actor, c.on, c.grants, nil, c.cs, labels, &au.granting[i]); err != nil {
				return err
			}
		}
		if c.denies {
			if err := a.denyAllowed(ctx, tx, actor, c.on, c.ds, labels, &au.denying[i]); err != nil {
				return err
			}
		}
		if c.leaves && !c.cleared {
			if err := a.labelAllows(ctx, tx, c.on, nil, labels, GrantPermission(c.on.Type), values); err != nil {
				return err
			}
		}
		if err := c.stopped(au.revoking[i], takingAway); err != nil {
			return err
		}
	}
	for t := range au.grantsDenied {
		if !bound[t] {
			return fmt.Errorf("%w: a deny binding the actor was set while this change waited; try again", ErrConflict)
		}
	}
	return nil
}

// reachedAuthority is the actor's authority on what a change to members checks, of one read
// (reachAuthority), and what its label values are decided by, and the types grantsDenied reads,
// read with it.
type reachedAuthority struct {
	managing, granting, denying, revoking []authority
	values                                *valuesRead
	grantsDenied                          map[string]bool
}

// reachAuthority reads, on q, the actor's authority in a tenant on each of groups, for its power
// over their members, and on each scope checks reach, in one read: for the grants a change to
// members amounts to there, and apart for the denies it lifts, as Apply and SetDeny each read their
// own, the conditions of the grants it holds spending a budget of its own, and for the denies on its
// path where a member only loses access and a deny binds the actor; and where denied, the types of
// scope a deny binding the actor may stop it changing grants on (authoritiesIn).
func (a *Authorizer) reachAuthority(ctx context.Context, q DB, actor Subject, tenant string, groups []Resource, checks []*reachCheck,
	denied bool,
) (reachedAuthority, error) {
	on := slices.Clone(groups)
	var roles []Role
	for _, c := range checks {
		if len(c.grants) > 0 {
			on, roles = append(on, c.on), append(roles, roleIDs(c.grants)...)
		}
		if c.denies {
			on = append(on, c.on)
		}
		if c.bound {
			on = append(on, c.on)
		}
	}
	var r reachedAuthority
	var aus []authority
	if len(on) > 0 || denied {
		var err error
		var got grantsRead
		if aus, got, err = a.authoritiesIn(ctx, q, actor, tenant, on, roles, alsoRead{grantsDenied: denied}); err != nil {
			return reachedAuthority{}, err
		}
		r.grantsDenied = got.grantsDenied
	}
	// Every authority of one read shares what its values are decided by (authorities).
	if len(aus) > 0 {
		r.values = aus[0].values
	}
	r.managing, aus = aus[:len(groups)], aus[len(groups):]
	r.granting, r.denying, r.revoking = make([]authority, len(checks)), make([]authority, len(checks)), make([]authority, len(checks))
	for i, c := range checks {
		if len(c.grants) > 0 {
			r.granting[i], aus = aus[0], aus[1:]
		}
		if c.denies {
			r.denying[i], aus = aus[0], aus[1:]
		}
		if c.bound {
			r.revoking[i], aus = aus[0], aus[1:]
		}
	}
	return r, nil
}

// hostResource is a scope as Config.ResourceOf returns it, and true, or without it, as stored: its
// type and id, directly under the tenant.
func (a *Authorizer) hostResource(ctx context.Context, tenant string, s Scope) (Resource, bool, error) {
	if a.cfg.ResourceOf == nil {
		return Resource{Tenant: tenant, Type: s.Type, ID: s.ID}, false, nil
	}
	r, err := a.cfg.ResourceOf(ctx, tenant, s)
	if err != nil {
		return Resource{}, false, err
	}
	if r.Tenant != tenant || r.Scope() != s {
		return Resource{}, false, fmt.Errorf("rbac: Config.ResourceOf gave %s of tenant %q for %s", r.Scope().Key(), r.Tenant, s.Key())
	}
	return r, true, a.check(r)
}

// resourceOf is the resource a scope a change to members reaches is, to check the grants and denies
// the change amounts to there as Apply and SetDeny check them, on the resource the host passes: as
// Config.ResourceOf returns it, or as stored only where that is all of it, as where the host
// declares no labels and that resources have no attributes, and for a scope other than the tenant
// or a group, no containers. Undeclared, a condition reads any attribute, as
// `has(resource.attributes.frozen)` does.
func (a *Authorizer) resourceOf(ctx context.Context, tenant string, s Scope) (Resource, error) {
	r, given, err := a.hostResource(ctx, tenant, s)
	if err != nil || given {
		return r, err
	}
	if err := a.storedWhole(s); err != nil {
		return Resource{}, err
	}
	return r, nil
}

// storedWhole refuses checking a change on a scope as stored, without Config.ResourceOf, where that
// isn't all of it, as resourceOf does: where the host declares labels, or resource attributes other
// than as none, or for a scope other than the tenant or a group, containers.
func (a *Authorizer) storedWhole(s Scope) error {
	if len(a.labels) > 0 || a.cfg.Attributes.Resource == nil || len(a.cfg.Attributes.Resource) > 0 ||
		s.Type != TenantScope && s.Type != GroupScope && len(a.containers) > 0 {
		return fmt.Errorf("%w: the change reaches %s, whose containers, label and attributes only Config.ResourceOf gives", ErrInvalid, s.Key())
	}
	return nil
}

// membersCanJoin refuses members of groups that don't exist, or identities that aren't members or
// guests of the tenant, read under the change's locks, each on its own, as groupsExist reads them:
// the memberships the change holds (holdJoining). OFFSET 0 keeps a generic plan from reading the
// tenant's every membership into a hash to look each identity up in.
func (a *Authorizer) membersCanJoin(ctx context.Context, tx pgx.Tx, tenant string, groups, identities []string) error {
	var missing []string
	if err := a.byIndexes(ctx, tx, stmt(collecting(&missing, collectStrings), `
		SELECT 'group ' || g FROM pg_catalog.unnest($2::text[]) AS g WHERE NOT EXISTS (SELECT FROM rbac_groups WHERE tenant = $1 AND id = g OFFSET 0)
		UNION ALL
		SELECT 'identity ' || p FROM pg_catalog.unnest($3::text[]) AS p WHERE NOT EXISTS (
		  SELECT FROM rbac_memberships WHERE tenant = $1 AND principal = p AND (expires_at IS NULL OR expires_at > $4) OFFSET 0)
		ORDER BY 1`, tenant, groups, identities, a.cfg.Now())); err != nil {
		return err
	}
	var errs []error
	for _, m := range missing {
		kind, id, _ := strings.Cut(m, " ")
		if kind == "group" {
			errs = append(errs, fmt.Errorf("%w: group %q doesn't exist", ErrInvalid, id))
		} else {
			errs = append(errs, fmt.Errorf("%w: %s is not a member or guest of the tenant", ErrInvalid, id))
		}
	}
	return errors.Join(errs...)
}

// holdJoining holds, in tx, until the change ends, the memberships in force of the identities set
// adds to groups, each on its own, so DeleteExpired passes over one expiring meanwhile, rather than
// end it without seeing the groups the change joins (membersCanJoin). Held as the change's other
// locks are, before it reads the time it decides at: those in force as of the time it picks what it
// holds by (earlier), which are all that are then.
func (a *Authorizer) holdJoining(ctx context.Context, tx pgx.Tx, tenant string, set []Member) error {
	identities := map[string]bool{}
	for _, m := range set {
		if m.Principal.Kind != Group {
			identities[m.Principal.key()] = true
		}
	}
	if len(identities) == 0 {
		return nil
	}
	return a.byIndexes(ctx, tx, stmt(nil, `SELECT FROM pg_catalog.unnest($2::text[]) AS p WHERE EXISTS (
		  SELECT FROM rbac_memberships WHERE tenant = $1 AND principal = p AND (expires_at IS NULL OR expires_at > $3) FOR KEY SHARE)`,
		tenant, slices.Sorted(maps.Keys(identities)), a.clock.earlier()))
}

// nestable refuses each group nested in another, as stored, that makes a group contain itself, or a
// chain of more than MaxGroupDepth groups: the groups under the inner one, it and the outer, and
// those the outer is in. It reads at most MaxGroupDepth levels each way, which a chain that long or
// a cycle passes, for every nesting in one round trip.
func (a *Authorizer) nestable(ctx context.Context, tx pgx.Tx, tenant string, nested []Member) error {
	if len(nested) == 0 {
		return nil
	}
	now := a.cfg.Now()
	type depths struct {
		below, above int
		cycle        bool
	}
	read := make([]depths, len(nested))
	stmts := make([]statement, len(nested))
	for i, m := range nested {
		stmts[i] = stmt(into(&read[i].below, &read[i].above, &read[i].cycle), nestingDepths, tenant, m.Group, m.Principal.ID, now, MaxGroupDepth)
	}
	if err := a.byIndexes(ctx, tx, stmts...); err != nil {
		return err
	}
	for i, m := range nested {
		outer, inner := m.Group, m.Principal.ID
		switch d := read[i]; {
		case d.cycle:
			return fmt.Errorf("%w: group %q in %q would make a group contain itself", ErrInvalid, inner, outer)
		case d.below+d.above+2 > MaxGroupDepth:
			return fmt.Errorf("%w: group %q in %q would make a chain of more than %d groups", ErrInvalid, inner, outer, MaxGroupDepth)
		}
	}
	return nil
}

// nestingDepths walks down from a group, $3, to the groups in it (groupsIn), and up from another,
// $2, to those it is in, a group at a time, as keysSQL walks up: so it reads only those groups'
// places, rather than every member of each group, or of the tenant.
var nestingDepths = `
	WITH RECURSIVE down(id, depth) AS (
	  SELECT $3::text COLLATE "C", 0
	  UNION
	  SELECT m.principal_id, d.depth + 1 FROM down d CROSS JOIN LATERAL (
	    SELECT principal_id FROM rbac_members WHERE tenant = $1 AND ` + groupsIn("d.id") + `
	      AND (expires_at IS NULL OR expires_at > $4) OFFSET 0) m
	  WHERE d.depth <= $5
	), up(id, depth) AS (
	  SELECT $2::text COLLATE "C", 0
	  UNION
	  SELECT m.group_id, u.depth + 1 FROM up u ` + groupsAbove("u.id", "$4", "group_id") + `
	  WHERE u.depth <= $5
	)
	SELECT (SELECT pg_catalog.max(depth) FROM down), (SELECT pg_catalog.max(depth) FROM up), EXISTS (SELECT FROM down WHERE id = $2)`

// DeleteMembers removes members from a tenant's groups, each by its group, principal and source,
// as actor: the host's own write, as for a directory it syncs from, without the checks ChangeMembers
// makes of an actor, so no constraint or deny freezing changes to grants stops it, as none stops
// DeleteGrants.
func (a *Authorizer) DeleteMembers(ctx context.Context, actor Principal, tenant string, members []Member) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, tenant, actor, "DeleteMembers")
	defer conflicting(&err)
	if !validID(tenant) {
		return fmt.Errorf("%w: no tenant", ErrInvalid)
	}
	if err := a.identity(actor); err != nil {
		return err
	}
	if len(members) == 0 {
		return nil
	}
	if len(members) > MaxBindings {
		return fmt.Errorf("%w: a deletion names at most %d members", ErrInvalid, MaxBindings)
	}
	if err := keyedAll(members); err != nil {
		return err
	}
	scopes, principals := memberLocks(members)
	return a.inTx(ctx, tenant, actor, "DeleteMembers", func(tx pgx.Tx) (ChangeEvent, error) {
		if err := lockAll(ctx, tx, tenant, scopes, principals); err != nil {
			return ChangeEvent{}, err
		}
		r, err := a.restingIn(ctx, tx, tenant, members, members)
		if err != nil {
			return ChangeEvent{}, err
		}
		now := a.cfg.Now()
		e := ChangeEvent{}
		if e.Left, err = a.leave(ctx, tx, tenant, members); err != nil {
			return ChangeEvent{}, err
		}
		e.Shortened, e.Revoked, err = a.unrest(ctx, tx, tenant, actor, r, now)
		return e, err
	})
}

// placeArgs are members' groups, principals and sources, as arrays.
func placeArgs(members []Member) []any {
	n := len(members)
	groups, principals, sources := make([]string, n), make([]string, n), make([]string, n)
	for i, m := range members {
		groups[i], principals[i], sources[i] = m.Group, m.Principal.key(), m.Source
	}
	return []any{groups, principals, sources}
}

// leave removes members, each by its group, principal and source, under the change's locks.
func (a *Authorizer) leave(ctx context.Context, tx pgx.Tx, tenant string, members []Member) ([]Member, error) {
	// Each found on its own, as byKey finds its rows, and deleted by where it is stored, as restingIn
	// holds it, with sequential scans off (readIndexed): matched beside tenant = $1, a plan made while
	// the table was small, or by statistics from then, read every place in the tenant, and for each
	// one every place in the table, 2.6 million pages to remove one member from a tenant of 10,000;
	// and by where they are stored with sequential scans on, every place in the table once.
	query := `DELETE FROM rbac_members WHERE ctid = ANY(ARRAY(
		  SELECT m.ctid FROM unnest($2::text[], $3::text[], $4::text[]) AS t(g, p, s) CROSS JOIN LATERAL (
		    SELECT ctid FROM rbac_members WHERE tenant = $1 AND group_id = t.g AND principal = t.p AND source = t.s
		    OFFSET 0) m))`
	// Only OnChange reads what was removed, as removedWhere.
	if a.cfg.OnChange != nil {
		query += ` RETURNING ` + memberColumns
	}
	var left []Member
	err := a.readIndexed(ctx, tx, func(rows pgx.Rows) error {
		if a.cfg.OnChange == nil {
			rows.Close()
			return rows.Err()
		}
		var err error
		left, err = collectMembers(rows)
		return err
	}, query, append([]any{tenant}, placeArgs(members)...)...)
	return left, err
}

// restingIn holds, in tx, in order, the places members name, by group, principal and source: every
// one the change writes, as an upsert of one it doesn't end, once those it ends are held, would wait
// out of order on an Activate holding both, and of one an Activate holds, once the change has read
// the time it decides at. It reads the activations resting (restingOn) of the identities among
// ending, the places the change ends or may end sooner, and in the groups among them, and holds them
// too (holdResting): all before the change reads that time, so as of the time it picks what it holds
// by (earlier).
func (a *Authorizer) restingIn(ctx context.Context, tx pgx.Tx, tenant string, members, ending []Member) (resting, error) {
	members = slices.SortedFunc(slices.Values(members), func(x, y Member) int { return strings.Compare(memberKey(x), memberKey(y)) })
	members = slices.CompactFunc(members, func(x, y Member) bool { return memberKey(x) == memberKey(y) })
	identities, groups, err := endingPlaces(ctx, tx, `
		SELECT m.principal FROM unnest($2::text[], $3::text[], $4::text[]) AS k(g, p, s) CROSS JOIN LATERAL (
		  SELECT principal FROM rbac_members WHERE tenant = $1 AND group_id = k.g AND principal = k.p AND source = k.s FOR UPDATE) m`,
		slices.Concat([]any{tenant}, placeArgs(members))...)
	if err != nil {
		return resting{}, err
	}
	ends := map[string]bool{}
	for _, m := range ending {
		ends[m.Principal.key()] = true
	}
	identities = slices.DeleteFunc(identities, func(k string) bool { return !ends[k] })
	groups = slices.DeleteFunc(groups, func(id string) bool { return !ends[groupPrincipal(id).key()] })
	if len(identities)+len(groups) == 0 {
		return resting{}, nil
	}
	r, err := a.restingOn(ctx, tx, tenant, identities, groups, a.clock.earlier())
	if err != nil {
		return resting{}, err
	}
	return r, holdResting(ctx, tx, r)
}

// endingPlaces holds, in tx, the places in groups query picks, in the order of their groups,
// principals and sources, by each one's key, as a generic plan joining the arguments to the
// tenant's places would read every one; it returns the keys of the identities among them and the
// ids of the groups.
func endingPlaces(ctx context.Context, tx pgx.Tx, query string, args ...any) (identities, groups []string, err error) {
	var keys []string
	if err := byIndexes(ctx, tx, stmt(collecting(&keys, collectStrings), query, args...)); err != nil {
		return nil, nil, err
	}
	for _, k := range slices.Compact(slices.Sorted(slices.Values(keys))) {
		if id, ok := strings.CutPrefix(k, string(Group)+":"); ok {
			groups = append(groups, id)
		} else {
			identities = append(identities, k)
		}
	}
	return identities, groups, nil
}

// Members lists a group's members in force, as stored: identities and groups, not the members of
// the groups in it. An identity whose membership of the tenant ended is in none of its groups. It
// has no limit or cursor, so what it returns grows with the group.
func (a *Authorizer) Members(ctx context.Context, tenant, group string) (_ []Member, err error) {
	defer conflicting(&err)
	if !validID(tenant) || !validGroupID(group) {
		return nil, fmt.Errorf("%w: Members needs a tenant and a valid group", ErrInvalid)
	}
	// The identities whose membership stands, which rbac_group_members reads with their memberships
	// planned for their number, pass without a test of their own, and only the rest, suspended or
	// ended, are looked up each by its key (inTenant): looking each up so, a group of 20,000 read
	// 80,000 pages of memberships that fill 900. As of a time each is looked up by its key alone, as
	// joined to the members there by history's statistics, a plan can read every membership in the
	// tenant again for each (standingSQL). Each argument names its type, as insideWith's do: an
	// untyped NULL had an overload of text a schema on the search_path holds list members whose
	// memberships ended.
	in := inTenant("m.principal", "$3")
	if a.history == "" {
		in = `m.principal IN (SELECT principal COLLATE "C" FROM rbac_group_members($1::text, ARRAY[$2::text], $3::timestamptz, NULL::text[], true)) OR ` + in
	}
	rows, err := a.queryIndexed(ctx, a.db, `SELECT `+memberColumns+` FROM rbac_members m
		WHERE tenant = $1 AND group_id = $2 AND (expires_at IS NULL OR expires_at > $3)
		  AND (principal_kind = 'group' OR `+in+`)
		ORDER BY principal, source`, tenant, group, a.cfg.Now())
	if err != nil {
		return nil, err
	}
	return collectMembers(rows)
}

// GroupsOf lists the groups a principal is in in a tenant, by id: those it is a member of, and
// those they are in, to the top, as memberships are in force now. An identity whose membership of
// the tenant ended is in none. One whose membership is suspended is listed in its groups, which a
// check counts then only to bind it to denies, never to give it their grants: a constraint that
// lets a group's members through should check the membership too (Memberships). It has no limit or
// cursor, so what it returns grows with the groups the principal is in, through others too, which
// MaxGroupsOfPrincipal bounds only level by level.
func (a *Authorizer) GroupsOf(ctx context.Context, tenant string, p Principal) (_ []string, err error) {
	defer conflicting(&err)
	// The zero principal, the anonymous subject's, which a constraint may ask about, is in none.
	if !validID(tenant) || p != (Principal{}) && !p.wellFormed(tenant) {
		return nil, fmt.Errorf("%w: GroupsOf needs a tenant and a valid principal", ErrInvalid)
	}
	// The membership is looked up by a key no plan sees, as groupExists looks a group up: counted by
	// the tenant's selectivity and the identity's apart, one in many tenants was counted in a large
	// one as a thousand or more, and EXISTS, planned for the first, read every tenant's memberships
	// to find it.
	rows, err := a.queryIndexed(ctx, a.db, `
		WITH RECURSIVE g(id) AS (
		  SELECT group_id FROM rbac_members WHERE tenant = $1 AND principal = $2 AND (expires_at IS NULL OR expires_at > $3)
		    AND ($4 OR `+inTenant("(SELECT $2::text)", "$3")+`)
		  UNION
		  SELECT m.group_id FROM g `+groupsAbove("g.id", "$3", "group_id")+`
		)
		SELECT id FROM g ORDER BY id`, tenant, p.key(), a.cfg.Now(), p.Kind == Group)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// heldByMembers refuses making a custom role privileged while the tenant's members are granted it,
// through whom it would then give nothing; no eligibility names them. It reads, by the members'
// key, their grants of custom roles alone, through rbac_grants_custom_principal, whose range of
// roles it names and no LIKE, as customOnly does, with sequential and bitmap scans off (seeking):
// found by the tenant and the role, which the custom roles' index seeks, every grant of the role in
// the tenant was read, and by fresh statistics of a role id other tenants grant too, which EXISTS
// plans for the first, every grant in the table.
func heldByMembers(ctx context.Context, q DB, tenant string, role Role, now time.Time) error {
	var held bool
	err := planned(ctx, q, seeking, into(&held), `SELECT EXISTS (SELECT FROM rbac_grants WHERE principal = $4 AND tenant = $1 AND role = $2
		AND role >= 'custom.' AND role < 'custom/' AND (expires_at IS NULL OR expires_at > $3))`,
		tenant, string(role), now, TenantMembers(tenant).key())
	if err != nil || !held {
		return err
	}
	return fmt.Errorf("%w: %s would be privileged, and the tenant's members hold it: a privileged role is never theirs, so revoke it first", ErrInvalid, role)
}

// groupKeys returns the keys of the groups among principals, sorted, each once.
func groupKeys(principals []Principal) []string {
	var keys []string
	for _, p := range principals {
		if p.Kind == Group {
			keys = append(keys, p.key())
		}
	}
	slices.Sort(keys)
	return slices.Compact(keys)
}

func bindingPrincipals(bs []Binding) []Principal {
	ps := make([]Principal, len(bs))
	for i, b := range bs {
		ps[i] = b.Principal
	}
	return ps
}

// groupScopes returns the keys of the group scopes among scopes, which are the groups' keys as
// principals too.
func groupScopes(scopes []Scope) []string {
	var keys []string
	for _, s := range scopes {
		if s.Type == GroupScope {
			keys = append(keys, s.Key())
		}
	}
	return keys
}

// groupsExist refuses a change naming, by key, a group the tenant doesn't have, read under the
// change's locks on them: what it names, or makes on one's scope, would pass to a group made later
// with that id. Each is looked up on its own: OFFSET 0 keeps the planner from flattening the test
// into an anti-join, which a generic plan, costing the tenant's groups as an average tenant's few,
// runs by reading every one.
func groupsExist(ctx context.Context, q DB, tenant string, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	var missing []string
	if err := byIndexes(ctx, q, stmt(collecting(&missing, collectStrings), `SELECT k FROM pg_catalog.unnest($2::text[]) AS k
		WHERE NOT EXISTS (SELECT FROM rbac_groups WHERE tenant = $1 AND id = pg_catalog.substr(k, pg_catalog.length('group:') + 1) OFFSET 0)
		ORDER BY k LIMIT 1`, tenant, keys)); err != nil || len(missing) == 0 {
		return err
	}
	return fmt.Errorf("%w: tenant %q has no %s", ErrInvalid, tenant, missing[0])
}

// inTenant is SQL for whether an identity, by the SQL for its key, is a member or guest of the
// tenant $1 at now: until DeleteExpired removes them, an ended membership's groups are still
// stored. Each is looked up on its own, by its key: OFFSET 0 keeps the planner from hashing the
// test, which it does for the members of a group it counts as many, and it counts them by the
// tenant's selectivity and the group id's apart, so where other tenants use the group's id too, a
// large tenant's group of one as a thousand or more: Members hashed every membership in the table,
// every tenant's.
func inTenant(principal, now string) string {
	return `EXISTS (SELECT FROM rbac_memberships ms WHERE ms.tenant = $1 AND ms.principal = ` + principal +
		` AND (ms.expires_at IS NULL OR ms.expires_at > ` + now + `) OFFSET 0)`
}

const memberColumns = `group_id, principal_kind, principal_id, source, expires_at, note, created_by, created_at, updated_by, updated_at`

func collectMembers(rows pgx.Rows) ([]Member, error) {
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Member, error) {
		var m Member
		var expires *time.Time
		var createdBy, updatedBy string
		err := row.Scan(&m.Group, &m.Principal.Kind, &m.Principal.ID, &m.Source, &expires, &m.Note,
			&createdBy, &m.CreatedAt, &updatedBy, &m.UpdatedAt)
		if expires != nil {
			m.ExpiresAt = *expires
		}
		m.CreatedBy, m.UpdatedBy = parsePrincipal(createdBy), parsePrincipal(updatedBy)
		return m, err
	})
}
