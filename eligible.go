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

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Eligibility lets a principal activate a role on a scope when it needs it, for a while, rather
// than hold it standing: just-in-time access. Activating gives the identity that activates a
// grant of its own, from SourceActivation, until MaxDuration from then at most and no later than
// the eligibility, its membership of the tenant or its place in the group that makes it eligible
// ends, with its justification as the grant's note; one eligible through a group activates for
// itself. The activation records the eligibility it was made through, of those that allow it the
// one whose path from its holder lasts longest, and of those lasting alike and needing approval
// alike its own, and rests on its holder being that one's principal, or in its group, through
// those it is in: a change ending the membership or a place on the way sooner, or removing it,
// cuts the activation short to the latest end of the paths left, or ends it if none is left,
// whatever another eligibility would allow. With Approvers, each activation needs one of them to
// approve it. What an activation gives, its holder can't hand on past its end, nor as an
// eligibility; but an activated power to change grants grants for good what its holder holds for
// good, and the roles a role it activated lists, as any power held for a while does
// (Authorizer.Apply): make eligible roles that list none.
type Eligibility struct {
	Scope     Scope
	Role      Role
	Principal Principal
	// MaxDuration is the longest an activation lasts, in whole seconds, rounded down, and once
	// rounded at most a year.
	MaxDuration time.Duration
	// ExpiresAt ends the eligibility, which no activation made from it outlasts; zero never does.
	// Setting it sooner, or revoking the eligibility, leaves the grants activated from it to their
	// own ends, or to their holders leaving its principal's group sooner.
	ExpiresAt time.Time
	// Requires is what activating needs, as a condition's expression read with the action
	// `<type>:grant`, such as a second factor (`request.attributes.mfa == true`); empty for
	// nothing more.
	Requires string
	// Approvers are who approves each activation, identities or groups, at most MaxApprovers; none
	// when empty. One of them other than the one activating is Activation.Approver, and on a scope
	// whose label asks for values, one that holds them (Authorizer.Activate).
	Approvers []Principal
	Note      string
	// CreatedBy and CreatedAt are set on eligibilities read back.
	CreatedBy Principal
	CreatedAt time.Time
}

func (e Eligibility) binding() Binding {
	return Binding{Role: e.Role, Principal: e.Principal, ExpiresAt: e.ExpiresAt, Note: e.Note}
}

// handedOn is an eligibility's binding as an actor setting it, or making it a member's, hands it
// on: the grant for good activating it can become, on terms the actor sets, so what the actor
// holds only until a time, as an activation, makes no one eligible for it.
func handedOn(b Binding) Binding {
	b.ExpiresAt = time.Time{}
	return b
}

// checkEligibility returns why an eligibility is malformed beyond what checkBinding finds.
func (a *Authorizer) checkEligibility(e Eligibility) error {
	var errs []error
	if e.Principal.broad() {
		errs = append(errs, errors.New("a tenant's members and the public activate nothing"))
	}
	if e.MaxDuration < time.Second || e.MaxDuration > MaxActivation {
		errs = append(errs, fmt.Errorf("an activation lasts a second or more and at most %s", MaxActivation))
	}
	if len(e.Approvers) > MaxApprovers {
		errs = append(errs, fmt.Errorf("an eligibility has at most %d approvers", MaxApprovers))
	}
	for _, p := range e.Approvers {
		// Of a kind that acts, or no Subject could ever approve as it.
		if p.broad() || !a.known("", p) {
			errs = append(errs, fmt.Errorf("approver %q is not an identity or group", p.key()))
		}
	}
	switch {
	case !validText(e.Requires):
		errs = append(errs, errors.New("a requirement is UTF-8 text without NUL"))
	case e.Requires != "":
		if err := a.conds.check(e.Requires); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return &InvalidError{Binding: e.binding(), Reason: errors.Join(errs...).Error()}
	}
	return nil
}

// SetEligibility makes a principal eligible to activate a role on a scope, on, or changes how, as
// actor, who needs what granting the role there unconditionally and for good would: an
// eligibility is a grant to come, on terms the actor sets, so what the actor holds only until a
// time, as an activation, it can't make anyone eligible for. The groups it names, eligible or
// approving, and a group it is on, are the tenant's. The requirements of groups' eligibilities for
// a role on a scope are bounded together, as activating evaluates those of each group it is in
// (Condition): a group's past that is refused as invalid.
func (a *Authorizer) SetEligibility(ctx context.Context, actor Subject, on Resource, e Eligibility) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, on.Tenant, actor.Principal, "SetEligibility")
	defer conflicting(&err)
	if err := a.check(on); err != nil {
		return err
	}
	if err := a.subject(actor); err != nil {
		return err
	}
	// As they are stored, so their bounds are checked on what is stored.
	e.Scope, e.ExpiresAt, e.MaxDuration = on.Scope(), stored(e.ExpiresAt), e.MaxDuration.Truncate(time.Second)
	e.Approvers = canonicalPrincipals(e.Approvers)
	check := func() error { return a.checkEligibility(e) }
	return a.change(ctx, actor, on, "SetEligibility", ViaEligibility, []Binding{e.binding()}, nil, e.Approvers, check, func(tx pgx.Tx) (ChangeEvent, gains, error) {
		was, err := a.requirementOf(ctx, tx, on.Tenant, e)
		if err != nil {
			return ChangeEvent{}, gains{}, err
		}
		// An expired eligibility that is still stored allowed nothing, so setting it again records
		// the new actor and time. The statement's snapshot holds the one it replaces as it was.
		rows, err := a.queryIndexed(ctx, tx, `
			INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds,
			  expires_at, requires, approvers, note, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
			ON CONFLICT ON CONSTRAINT rbac_eligibilities_key DO UPDATE SET max_seconds = EXCLUDED.max_seconds,
			  expires_at = EXCLUDED.expires_at, requires = EXCLUDED.requires, approvers = EXCLUDED.approvers, note = EXCLUDED.note,
			  created_by = CASE WHEN rbac_eligibilities.expires_at <= $13 THEN EXCLUDED.created_by ELSE rbac_eligibilities.created_by END,
			  created_at = CASE WHEN rbac_eligibilities.expires_at <= $13 THEN EXCLUDED.created_at ELSE rbac_eligibilities.created_at END
			WHERE (rbac_eligibilities.max_seconds, rbac_eligibilities.expires_at, rbac_eligibilities.requires, rbac_eligibilities.note)
			  IS DISTINCT FROM (EXCLUDED.max_seconds, EXCLUDED.expires_at, EXCLUDED.requires, EXCLUDED.note)
			  OR `+canonicalSQL("rbac_eligibilities.approvers")+` OPERATOR(pg_catalog.<>) EXCLUDED.approvers
			RETURNING `+eligibilityColumns+`, EXISTS (SELECT FROM rbac_eligibilities o WHERE o.id = rbac_eligibilities.id
			  AND (o.expires_at IS NULL OR o.expires_at > $13)
			  AND coalesce(rbac_eligibilities.expires_at, 'infinity') <= coalesce(o.expires_at, 'infinity'))`,
			on.Tenant, e.Scope.Type, e.Scope.ID, e.Principal.Kind, e.Principal.ID, e.Role, int64(e.MaxDuration/time.Second),
			pgtype.Timestamptz{Time: e.ExpiresAt, Valid: !e.ExpiresAt.IsZero()}, e.Requires, keysOf(e.Approvers), e.Note,
			actorKey(actor.Principal), a.cfg.Now())
		if err != nil {
			return ChangeEvent{}, gains{}, err
		}
		rewrote := map[string]bool{}
		set, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Eligibility, error) {
			var kept bool
			el, err := scanEligibilityWith(row, &kept)
			rewrote[eligibilityKey(el)] = kept
			return el, err
		})
		if err != nil {
			return ChangeEvent{}, gains{}, err
		}
		// Set again as it is, it adds nothing activating reads, as a grant granted again doesn't.
		if len(set) == 0 {
			return ChangeEvent{}, gains{}, nil
		}
		return ChangeEvent{Eligible: set}, gains{rewrote: rewrote}, a.requirementsBounded(ctx, tx, on.Tenant, e, was)
	})
}

// requirementOf is what an eligibility of a group in force requires, as stored, "" for none.
func (a *Authorizer) requirementOf(ctx context.Context, tx pgx.Tx, tenant string, e Eligibility) (string, error) {
	if e.Principal.Kind != Group {
		return "", nil
	}
	var requires string
	err := a.queryRowIndexed(ctx, tx, `SELECT coalesce(pg_catalog.max(requires), '') FROM rbac_eligibilities
		WHERE tenant = $1 AND principal = $2 AND scope = $3 AND role = $4 AND (expires_at IS NULL OR expires_at > $5)`,
		tenant, e.Principal.key(), e.Scope.Key(), e.Role, a.cfg.Now()).Scan(&requires)
	return requires, err
}

// requirementsBounded refuses an eligibility of a group just stored, which required was before,
// that leaves the requirements of groups' eligibilities for its role on its scope costing more
// together than activating may spend on them, and more than they did: one activating evaluates
// those of each group it is in, and a subject holds one eligibility of its own there. Activating
// evaluates them whole, so an eligibility set beside another, as by an actor who can't delete it,
// never changes what that one allows. It reads those with a requirement alone, a range of the index
// of them (rbac_eligibilities_requires) written as a row comparison, in that index's order, which no
// other index gives, with sorting off (seeking): whatever the statistics count, no plan reads the
// scope's others. By the scope's index, every eligibility on the scope, of any role, was read from
// the table, and with sorting on, a plan by statistics counting each one there a group's with a
// requirement for the role, as from before the others were made, still read them all so: PostgreSQL
// bounds the scope by the row comparison's first column, and seeks it in the scope's index within
// each tenant (skip scan).
func (a *Authorizer) requirementsBounded(ctx context.Context, tx pgx.Tx, tenant string, e Eligibility, was string) error {
	if e.Requires == "" || e.Principal.Kind != Group {
		return nil
	}
	var others []string
	if err := a.planned(ctx, tx, seeking, into(&others), `SELECT coalesce(pg_catalog.array_agg(DISTINCT requires), '{}') FROM (SELECT requires FROM rbac_eligibilities
		WHERE (scope, role, tenant, principal) >= ($2, $3, $1, 'group:') AND (scope, role, tenant, principal) < ($2, $3, $1, 'group;')
		  AND principal <> $4 AND requires <> '' AND (expires_at IS NULL OR expires_at > $5)
		ORDER BY scope, role, tenant, principal) e`,
		tenant, e.Scope.Key(), e.Role, e.Principal.key(), a.cfg.Now()); err != nil {
		return err
	}
	if !a.conds.within(once(append(others, was)), once(append(others, e.Requires))) {
		return fmt.Errorf("%w: the requirements of groups' eligibilities for %s on %s cost more together than activating may spend evaluating them",
			ErrInvalid, e.Role, e.Scope.Key())
	}
	return nil
}

// DeleteEligibility ends a principal's eligibility to activate a role on a scope, as actor, who
// needs what revoking the role there would. Grants activated from it keep their own ends.
func (a *Authorizer) DeleteEligibility(ctx context.Context, actor Subject, on Resource, role Role, p Principal) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, on.Tenant, actor.Principal, "DeleteEligibility")
	defer conflicting(&err)
	if err := a.check(on); err != nil {
		return err
	}
	if err := a.subject(actor); err != nil {
		return err
	}
	scope := on.Scope()
	return a.change(ctx, actor, on, "DeleteEligibility", ViaEligibility, nil, []Binding{{Role: role, Principal: p}}, nil, nil, func(tx pgx.Tx) (ChangeEvent, gains, error) {
		rows, err := a.queryIndexed(ctx, tx, `DELETE FROM rbac_eligibilities WHERE tenant = $1 AND scope = $2 AND principal = $3 AND role = $4
			RETURNING `+eligibilityColumns, on.Tenant, scope.Key(), p.key(), role)
		if err != nil {
			return ChangeEvent{}, gains{}, err
		}
		gone, err := collectEligibilities(rows)
		return ChangeEvent{Ineligible: gone}, gains{}, err
	})
}

// Activation is what activating a role asks for (Authorizer.Activate).
type Activation struct {
	Role Role
	// Duration is how long it lasts: at most the eligibility's MaxDuration, ending no later than the
	// eligibility does.
	Duration time.Duration
	// Justification says why; it is the grant's note.
	Justification string
	// Approver approved it, where the eligibility names Approvers: one of them other than the one
	// activating, as the host's approval flow has them when they approve. Zero when there are none.
	Approver Subject
}

// Activate gives s a role on a scope, on, as an eligibility of s's or of a group of s's there
// allows: a grant of its own from SourceActivation, beside any grant s holds, lasting
// act.Duration, with act.Justification as its note. s holds one activation of a role on a scope,
// which records the request its end rests on: activating again until later replaces it with this
// request, its justification, approver and eligibility; one that would end no later changes
// nothing and returns the activation as it is, reporting nothing; and once it has ended,
// activating again makes a new grant, with a new ID. It needs no permission to change grants, the
// eligibility being the authority, but a constraint that stops changes to grants on the scope's
// type stops it, and Config.ValidateGrant is asked about it, as about any grant. Where the
// eligibility names approvers, the host's approval flow activates for s once one approves,
// passing act.Approver and, in ctx, the request s made (WithRequest), which Requires reads.
// Approving decides access on the scope, as changing its grants does, so where the scope's label
// asks for values, an approver approves only holding them, as one changing its grants must: its
// own, decided as Holding decides them, with act.Approver's attributes and none of a request's, as
// the one in ctx is s's: any read of request.attributes by a condition of them, a test of an
// attribute's presence included, fails, so a grant's gives nothing and a deny's applies. Of the
// eligibilities that allow it, with the approver and the request it has, the activation is made
// through the one whose path from s lasts longest, s's own identity's as long as its membership
// and a group's as long as the latest of its places to it, and records it: it rests on s being
// that one's principal or in its group (Eligibility). Of those lasting alike, it is one needing no
// approval over one that does, then s's own, whose path every other rests on too, then the one
// whose requirement is cheapest; their requirements are evaluated cheapest first, as a check's
// conditions are. It holds the places in groups s is in until it commits, and finds s eligible
// through those alone, so a change ending one of them sooner waits for it, and cuts the activation
// short if it rests on that place.
func (a *Authorizer) Activate(ctx context.Context, s Subject, on Resource, act Activation) (g Grant, err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, on.Tenant, s.Principal, "Activate")
	defer conflicting(&err)
	if err := a.check(on); err != nil {
		return Grant{}, err
	}
	if err := a.subject(s); err != nil {
		return Grant{}, err
	}
	if err := a.subject(act.Approver); err != nil {
		return Grant{}, err
	}
	scope := on.Scope()
	b := Binding{Role: act.Role, Principal: s.Principal, Source: SourceActivation, Note: act.Justification}
	if !validText(string(act.Role)) {
		return Grant{}, &InvalidError{Binding: b, Reason: "the role is not text without NUL"}
	}
	if err := a.changing(s, on, a.constrain(ctx, s, on)); err != nil {
		return Grant{}, err
	}
	// Bounded before eligible rounds it up to seconds, which near the largest Duration overflows.
	if d := act.Duration; d <= 0 || d > MaxActivation || act.Justification == "" || !validNote(act.Justification) {
		return Grant{}, &InvalidError{Binding: b, Reason: fmt.Sprintf("an activation lasts more than nothing and at most %s, and has a justification of at most %d characters", MaxActivation, MaxNote)}
	}
	b.ExpiresAt = stored(a.cfg.Now().Add(act.Duration))
	// Whether any allows it, before asking the host: which, under the locks. By the keys it holds at
	// the last moment it would be in force, a microsecond before it ends, as times are stored to the
	// microsecond: it may end as the membership or place it rests on does.
	keys, _, err := a.keysAt(ctx, a.db, on.Tenant, s, b.ExpiresAt.Add(-time.Microsecond), false)
	if err != nil {
		return Grant{}, err
	}
	reached := paths{}
	for _, k := range keys {
		reached[k] = time.Time{}
	}
	// What the constraints remove of the approver's label values, asked about once, as an actor's
	// are, with none of a request's attributes.
	approving := a.constrain(withoutRequest(ctx), act.Approver, Resource{Tenant: on.Tenant, Type: TenantScope, ID: on.Tenant})
	if _, _, err := a.eligible(ctx, a.db, s, on, act, b.ExpiresAt, reached, approving); err != nil {
		return Grant{}, err
	}
	roles, err := a.book(ctx, a.db, on.Tenant, []Role{act.Role})
	if err != nil {
		return Grant{}, err
	}
	stand, err := a.stand(ctx, a.db, on.Tenant, []Principal{s.Principal})
	if err != nil {
		return Grant{}, err
	}
	if err := a.validate(ctx, roles, s, ViaActivation, on.Tenant, scope, []Binding{b}, nil); err != nil {
		return Grant{}, err
	}
	var activated Grant
	err = a.inTx(ctx, on.Tenant, s.Principal, "Activate", func(tx pgx.Tx) (ChangeEvent, error) {
		if err := lock(ctx, tx, on.Tenant, []string{scope.Key()}, []string{s.Principal.key()}); err != nil {
			return ChangeEvent{}, err
		}
		// The places in groups it rests on are held before it reads the time it decides at, which a
		// wait for them would leave behind: those in force at the time it picks them by (earlier),
		// which are all that are then, with the paths through them lasting as long from it.
		was := a.clock.earlier()
		held := holdingPlaces()
		reached, err := holdPlaces(ctx, tx, on.Tenant, s, was, stored(was.Add(act.Duration)))
		if err != nil {
			return ChangeEvent{}, err
		}
		held()
		// So is its activation of the role there, which it sets again, after the places, as every
		// change holds grants: a change ending a place or a membership holds every activation of the
		// identities it ends them for, through a place this one rests on or not, as one that ended,
		// and DeleteExpired one that ended.
		if err := a.byIndexes(ctx, tx, stmt(nil, `SELECT FROM rbac_grants WHERE tenant = $1 AND principal = $2 AND scope = $3 AND role = $4
			AND source = 'activation' FOR UPDATE`, on.Tenant, s.Principal.key(), scope.Key(), act.Role)); err != nil {
			return ChangeEvent{}, err
		}
		if err := a.stillStanding(ctx, tx, on.Tenant, stand); err != nil {
			return ChangeEvent{}, err
		}
		// Again under the locks, so an eligibility revoked meanwhile activates nothing, and through
		// the places in groups it holds alone, those of them that last until it would end.
		b.ExpiresAt = stored(a.cfg.Now().Add(act.Duration))
		reached = reached.outlasting(b.ExpiresAt)
		approving.seal()
		through, approver, err := a.eligible(ctx, tx, s, on, act, b.ExpiresAt, reached, approving)
		if err != nil {
			return ChangeEvent{}, err
		}
		now, err := a.book(ctx, tx, on.Tenant, []Role{act.Role})
		if err != nil {
			return ChangeEvent{}, err
		}
		if err := errors.Join(a.checkBinding(now, on.Tenant, scope, b, a.cfg.Now())...); err != nil {
			return ChangeEvent{}, err
		}
		if err := redefinedSince(roles, now, []Role{act.Role}); err != nil {
			return ChangeEvent{}, err
		}
		// The table keeps one activation of a role on a scope, which always records the request its
		// end rests on: activating again until later replaces it with this request, its justification
		// and its approver; set anew once it has ended, it is a new grant, with a new id; and one that
		// ends no later changes nothing, so is reported as nothing. Ended is by the database's clock
		// too, which history dates the old one's expiry by: by Config.Now alone, which can run ahead
		// of it, the old one would be recorded as revoked by s.
		rows, err := a.queryIndexed(ctx, tx, `
			INSERT INTO rbac_grants AS g (tenant, scope_type, scope_id, principal_kind, principal_id, role, source, expires_at,
			  note, approved_by, created_by, updated_by, activated_through, eligibility_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11, $13, $14)
			ON CONFLICT (tenant, principal, scope, role) WHERE source = 'activation' DO UPDATE SET
			  id = CASE WHEN g.expires_at > least($12, pg_catalog.statement_timestamp()) THEN g.id ELSE pg_catalog.gen_random_uuid() END,
			  created_at = CASE WHEN g.expires_at > least($12, pg_catalog.statement_timestamp()) THEN g.created_at ELSE pg_catalog.now() END,
			  expires_at = EXCLUDED.expires_at, note = EXCLUDED.note, approved_by = EXCLUDED.approved_by,
			  activated_through = EXCLUDED.activated_through, eligibility_id = EXCLUDED.eligibility_id,
			  updated_by = EXCLUDED.updated_by, updated_at = pg_catalog.now()
			WHERE g.expires_at <= $12 OR g.expires_at < EXCLUDED.expires_at
			RETURNING `+grantColumns,
			on.Tenant, scope.Type, scope.ID, s.Principal.Kind, s.Principal.ID, act.Role, SourceActivation, b.ExpiresAt,
			b.Note, actorKey(approver), s.Principal.key(), a.cfg.Now(), through.principal, through.id)
		if err != nil {
			return ChangeEvent{}, err
		}
		granted, err := collectGrants(rows)
		if err != nil {
			return ChangeEvent{}, err
		}
		if len(granted) == 0 {
			rows, err := a.queryIndexed(ctx, tx, `SELECT `+grantColumns+` FROM rbac_grants
				WHERE tenant = $1 AND principal = $2 AND scope = $3 AND role = $4 AND source = $5`,
				on.Tenant, s.Principal.key(), scope.Key(), act.Role, SourceActivation)
			if err != nil {
				return ChangeEvent{}, err
			}
			activated, err = pgx.CollectExactlyOneRow(rows, scanGrant)
			return ChangeEvent{}, err
		}
		if err := a.bounded(ctx, tx, on.Tenant, granted); err != nil {
			return ChangeEvent{}, err
		}
		activated = granted[0]
		return ChangeEvent{Granted: granted}, nil
	})
	if err != nil {
		return Grant{}, err
	}
	return activated, nil
}

// Deactivate ends s's activations of a role on a scope, on, early, as when the work is done. It
// needs no permission, and no constraint stops it: s gives up only access it activated. A scope of
// a type the host doesn't have is refused as invalid, as a typo, as Activate refuses it.
func (a *Authorizer) Deactivate(ctx context.Context, s Subject, on Resource, role Role) (err error) {
	a = a.forChange()
	defer a.refused(ctx, &err, on.Tenant, s.Principal, "Deactivate")
	defer conflicting(&err)
	if err := a.check(on); err != nil {
		return err
	}
	if err := a.scopeOf(on); err != nil {
		return err
	}
	if err := a.subject(s); err != nil {
		return err
	}
	if !validText(string(role)) {
		return fmt.Errorf("%w: role %q is not text without NUL", ErrInvalid, role)
	}
	if s.Principal == (Principal{}) {
		return nil
	}
	scope := on.Scope()
	return a.inTx(ctx, on.Tenant, s.Principal, "Deactivate", func(tx pgx.Tx) (ChangeEvent, error) {
		if err := lock(ctx, tx, on.Tenant, []string{scope.Key()}, []string{s.Principal.key()}); err != nil {
			return ChangeEvent{}, err
		}
		ended, err := a.remove(ctx, tx, on.Tenant, "scope = $2 AND principal = $3 AND role = $4 AND source = $5",
			scope.Key(), s.Principal.key(), role, SourceActivation)
		return ChangeEvent{Revoked: ended}, err
	})
}

// holdingPlaces runs as Activate begins holding the places in groups it can rest on, and what it
// returns once it holds them, as a test changes them meanwhile.
var holdingPlaces = func() func() { return func() {} }

// paths is the principal keys a subject holds, each with when the latest of its paths to it ends,
// zero for never: its identity's as its membership does, and a group's as the latest of the paths
// of places in groups to it, each as the soonest of the membership and the places on it.
type paths map[string]time.Time

// outlasting is p without the paths that end before until: an activation may end as its path does,
// as it may end as its eligibility does, and as Apply hands a grant on until the end of what it
// holds (holding.lasts).
func (p paths) outlasting(until time.Time) paths {
	maps.DeleteFunc(p, func(_ string, ends time.Time) bool { return !ends.IsZero() && ends.Before(until) })
	return p
}

// holdSQL is holdPlaces' statement: tenant $1, the identity's key $2, now $3, until $4, which the
// paths it returns last until, ending then or later, as outlasting keeps them. A path lasts as long
// as the soonest of the membership and the places on it, so of the paths one step up reaches a
// group by, only the latest can lead anywhere later: each step walks on from that one alone, found
// by a window, as a recursive query can't aggregate, and a key's latest is that of all the steps
// reach it by. Walking on from every end instead, each group past groups that converge and fan out
// again is walked once for every end converging before it: in layers of a few hundred groups,
// millions of rows.
var holdSQL = `WITH RECURSIVE ` + keysSQL("$1::text", "$2::text", "$3") + `, held AS MATERIALIZED (
	  SELECT m.* FROM (SELECT * FROM (` + byKey("ARRAY(SELECT k FROM keys)", "rbac_members", "principal", "group_id, principal, source",
	"tenant = $1 AND (expires_at IS NULL OR expires_at > $3)") + `) p ORDER BY ` + placeOrder + `) p CROSS JOIN LATERAL (
	    SELECT group_id, principal, expires_at FROM rbac_members WHERE tenant = $1 AND group_id = p.group_id AND principal = p.principal
	      AND source = p.source AND (expires_at IS NULL OR expires_at > $3) FOR SHARE) m
	), standing AS (
	  SELECT coalesce(expires_at, 'infinity') AS ends FROM rbac_memberships WHERE tenant = $1 AND principal = $2 AND NOT suspended
	    AND (expires_at IS NULL OR expires_at >= $4)
	), up(id, ends) AS (
	  SELECT h.group_id, pg_catalog.max(least(s.ends, h.expires_at)) FROM standing s
	  JOIN held h ON h.principal = $2 AND (h.expires_at IS NULL OR h.expires_at >= $4)
	  GROUP BY h.group_id
	  UNION
	  SELECT DISTINCT h.group_id, pg_catalog.max(least(u.ends, h.expires_at)) OVER (PARTITION BY h.group_id)
	  FROM up u JOIN held h ON h.principal = 'group:' || u.id AND (h.expires_at IS NULL OR h.expires_at >= $4)
	), reached(k, ends) AS (
	  SELECT $2 COLLATE "C", ends FROM standing UNION ALL SELECT 'group:' || id, ends FROM up
	)
	SELECT k, nullif(pg_catalog.max(ends), 'infinity') FROM reached GROUP BY k`

// holdPlaces holds, in tx, until it commits, the places in groups s can rest an activation on in the
// tenant at now, its identity's and its groups', through those they are in, each key's found on its
// own (byKey) and each held by its key, in the order changes hold them: a change ending one sooner
// holds it before reading the activations resting on it, so it waits for the activation and finds
// it. In the same statement it returns the paths s holds until until through the places it held
// alone, and its identity's while its membership lasts until then and isn't suspended: a later
// statement would read a place nested meanwhile, which no change removing it would wait for. Each
// is held as it is when held, a place updated meanwhile in its new version. Walking up from s reads
// every place held, so each is held before the keys are returned; where s isn't standing it reads
// none, and activates nothing.
func holdPlaces(ctx context.Context, tx pgx.Tx, tenant string, s Subject, now, until time.Time) (paths, error) {
	rows, err := queryByIndexes(ctx, tx, holdSQL, tenant, s.identityKey(), now, until)
	if err != nil {
		return nil, err
	}
	held := paths{}
	var k string
	var ends *time.Time
	_, err = pgx.ForEachRow(rows, []any{&k, &ends}, func() error {
		held[k] = time.Time{}
		if ends != nil {
			held[k] = *ends
		}
		return nil
	})
	return held, err
}

// lastsLonger compares when two paths end, zero for never: positive where x lasts longer than y.
func lastsLonger(x, y time.Time) int {
	switch {
	case x.Equal(y):
		return 0
	case x.IsZero():
		return 1
	case y.IsZero():
		return -1
	}
	return x.Compare(y)
}

// resting is the activations, by id, a change ending places in groups or memberships sooner may cut
// short: those of the identities it ends them for.
type resting struct {
	ids []string
}

// reachingSQL is SQL defining, in a WITH RECURSIVE, reaching(holder, k, ends): the keys of the
// identities holders, SQL for an array of their keys, hold in the tenant $1 at now, with when the
// latest of the paths to each ends, null for never: its own while its membership is in force,
// suspended too, as lifting it holds them again, and its groups', through those they are in, while
// its places in them are. Each key's are looked up on its own (byKey, groupsAbove), and each step up
// walks on from the latest path to each group alone, as holdSQL's do.
func reachingSQL(holders, now string) string {
	return fmt.Sprintf(`tenure(holder, ends) AS (
		%[1]s
	), placed(holder, id, ends) AS (
		SELECT t.holder, m.group_id, pg_catalog.max(m.ends) FROM tenure t CROSS JOIN LATERAL (
		  SELECT group_id, least(coalesce(t.ends, 'infinity'), expires_at) AS ends FROM rbac_members WHERE tenant = $1 AND principal = t.holder
		    AND (expires_at IS NULL OR expires_at > %[2]s) OFFSET 0) m
		GROUP BY t.holder, m.group_id
		UNION
		SELECT DISTINCT p.holder, m.group_id, pg_catalog.max(least(p.ends, m.expires_at)) OVER (PARTITION BY p.holder, m.group_id)
		FROM placed p %[3]s
	), reaching(holder, k, ends) AS (
		SELECT holder, holder, ends FROM tenure
		UNION ALL SELECT holder, 'group:' || id, nullif(ends, 'infinity') FROM placed
	)`, byKey(holders, "rbac_memberships", "principal", "principal, expires_at", "tenant = $1 AND (expires_at IS NULL OR expires_at > "+now+")"),
		now, groupsAbove("p.id", now, "group_id, expires_at"))
}

// endsSQL is SQL defining, in a WITH RECURSIVE, ends(k, e): the keys the identity, SQL for its key,
// holds in the tenant $1 at now through its membership and groups, with when the latest path to
// each ends, null for never, walked as reachingSQL walks them.
func endsSQL(identity, now string) string {
	return reachingSQL("ARRAY["+identity+"]", now) + `, ends(k, e) AS (
	  SELECT k, nullif(pg_catalog.max(coalesce(ends, 'infinity')), 'infinity') FROM reaching GROUP BY k
	)`
}

// restingOn reads, in tx, at now, the activations of identities, by key, and of the identities in
// groups, by id, in a tenant, that a change ending their places in groups or memberships sooner may
// cut short. The change holds the rows it ends first, as Activate holds those an activation rests
// on, so none is made meanwhile through what the change ends; and reads them before it ends any, as
// it may end the places that put the identities in the groups.
func (a *Authorizer) restingOn(ctx context.Context, tx pgx.Tx, tenant string, identities, groups []string, now time.Time) (resting, error) {
	if len(identities)+len(groups) == 0 {
		return resting{}, nil
	}
	var r resting
	err := a.byIndexes(ctx, tx, a.restingOnStmt(&r, tenant, identities, groups, now))
	return r, err
}

// restingOnStmt is restingOn's statement, reading into r.
func (a *Authorizer) restingOnStmt(r *resting, tenant string, identities, groups []string, now time.Time) statement {
	return stmt(collecting(&r.ids, collectStrings), `
		WITH RECURSIVE `+insideSQL("$3", "$4", "NULL", false)+`, holders(k) AS (
		  SELECT pg_catalog.unnest($2::text[]) COLLATE "C" UNION SELECT principal FROM inside
		)
		SELECT id::text FROM (`+byKey("ARRAY(SELECT k FROM holders)", "rbac_grants", "principal", "id",
		"tenant = $1 AND source = 'activation' AND expires_at > $4")+`) a ORDER BY id`, tenant, identities, groups, now)
}

// collectStrings collects rows of one text column.
func collectStrings(rows pgx.Rows) ([]string, error) { return pgx.CollectRows(rows, pgx.RowTo[string]) }

// restsSQL is unrest's statement reading the activations whose paths left end sooner than they do,
// with the latest end of those: tenant $1, the activations' ids $2, now $3. Each by its id alone,
// kept to the tenant's activations in force outside the lookup: beside tenant = $1 and the source,
// a generic plan reads every activation in the tenant by the index on them, which it costs as an
// average tenant's few. Each joined to its paths, not a subquery per activation, which scans every
// holder's paths for each, once for each use of until.
var restsSQL = `
	WITH RECURSIVE act AS (
	  SELECT g.id, g.principal, g.expires_at, g.activated_through FROM pg_catalog.unnest($2::text[]) AS w(i) CROSS JOIN LATERAL (
	    SELECT id, tenant, source, principal, expires_at, activated_through FROM rbac_grants WHERE id = w.i::uuid OFFSET 0) g
	  WHERE g.tenant = $1 AND g.source = 'activation' AND g.expires_at > $3
	), ` + reachingSQL("ARRAY(SELECT DISTINCT principal FROM act)", "$3") + `, rests(id, expires_at, until) AS (
	  SELECT a.id, a.expires_at, pg_catalog.max(coalesce(r.ends, 'infinity')) FILTER (WHERE r.k IS NOT NULL)
	  FROM act a LEFT JOIN reaching r ON r.holder = a.principal AND r.k = a.activated_through
	  GROUP BY a.id, a.expires_at
	)
	SELECT id::text, until FROM rests WHERE until IS NULL OR until < expires_at ORDER BY id`

// cutSQL is unrest's statement cutting activations short, as actor $3: those whose ids are in $1,
// each to the end at its place in $2. Each found by its id: joined to the ends, a plan made while
// the table was small read it whole. And each one's place looked up by its id in an object of them
// made once for the statement: looked up among the ends for each, it read the square of their
// number, 15 seconds under the change's locks for 5,000. The object is keyed by each id as a uuid,
// as the activations are found: keyed by the id's text, one written otherwise, as in capitals, was
// found and cut to no end at all.
const cutSQL = `UPDATE rbac_grants g SET updated_by = $3, updated_at = pg_catalog.now(),
	  expires_at = ($2::timestamptz[])[((SELECT pg_catalog.jsonb_object_agg(c.i::uuid, c.n) FROM pg_catalog.unnest($1::text[]) WITH ORDINALITY AS c(i, n)) ->> g.id::text)::int]
	WHERE id = ANY($1::text[]::uuid[])
	RETURNING ` + grantColumns

// unrest cuts short, in tx, as actor, the activations r found resting, once the change has ended
// places or memberships, whose holders reach the principals they were made through until sooner
// than they last: each to the latest end of the paths left, or ended if none is left past now,
// whatever another eligibility would allow. One that records no principal, stored before Activate
// recorded them and that migrating couldn't tie to one eligibility, ends, as which of its holder's
// paths it rested on can't be told. It returns those it cut short and those it ended.
//
// The change holds them all until it commits, before it reads the paths left, in a later statement:
// two changes that share no lock, each ending one of an activation's paths, would otherwise each
// read the other's as left, and neither cut it. Held, the second waits for the first and reads what
// it left. It holds them before it reads now (holdResting, or with the grants it removes), as it
// does every row it waits for.
func (a *Authorizer) unrest(ctx context.Context, tx pgx.Tx, tenant string, actor Principal, r resting, now time.Time) (short, ended []Grant, err error) {
	if len(r.ids) == 0 {
		return nil, nil, nil
	}
	var gone, cut []string
	var to []time.Time
	var id string
	var until *time.Time
	if err := a.byIndexes(ctx, tx, stmt(func(rows pgx.Rows) error {
		_, err := pgx.ForEachRow(rows, []any{&id, &until}, func() error {
			if until == nil || !until.After(now) {
				gone = append(gone, id)
			} else {
				cut, to = append(cut, id), append(to, *until)
			}
			return nil
		})
		return err
	}, restsSQL, tenant, r.ids, now)); err != nil {
		return nil, nil, err
	}
	var stmts []statement
	if len(gone) > 0 {
		stmts = append(stmts, removing(a, "rbac_grants", grantColumns, collectGrants, &ended, "id = ANY($1::text[]::uuid[])", gone))
	}
	if len(cut) > 0 {
		stmts = append(stmts, stmt(collecting(&short, collectGrants), cutSQL, cut, to, actorKey(actor)))
	}
	if err := a.byIndexes(ctx, tx, stmts...); err != nil {
		return nil, nil, err
	}
	return short, ended, nil
}

// holdResting holds, in tx, until the change commits, the activations r found resting, which unrest
// may cut short. Grants are the last rows a change holds, after its places and memberships, as
// Activate holds an activation's places before its grant, and in the order the grants a change
// removes are locked in (bindingOrder), so none of this waits out of order. By id alone, which
// restingOn found in the tenant: beside tenant = $1, a generic plan could read the tenant's grants
// by it (byKey).
func holdResting(ctx context.Context, tx pgx.Tx, r resting) error {
	if len(r.ids) == 0 {
		return nil
	}
	return byIndexes(ctx, tx, stmt(nil, lockedInOrder("rbac_grants", "id", bindingOrder, byIDs("$1::text[]::uuid[]", "rbac_grants", keyCols(bindingOrder, "id"))), r.ids))
}

// madeThrough is the eligibility an activation is made through: its id, and its principal's key.
type madeThrough struct {
	id        int64
	principal string
}

// eligible checks that s may activate act.Role on on until until through reached, the principal
// keys s holds then, so none outlasts the place in a group, or the membership, that makes s
// eligible. It returns the eligibility that allows it and who approved: one of s's identity or of
// one of its groups there, lasting act.Duration or longer and in force until then, whose
// requirement holds in the request, failing closed, and whose approvers, if it names any, include
// act.Approver, who isn't s, holding what on's label asks for, read through approving with the
// groups it is in, so it is one of them as it holds the values. Of those,
// the one whose path from s lasts longest, and of those lasting alike and needing approval alike
// s's own, as the activation rests on it. approved is zero when the eligibility allowing it names
// none. A privileged role's counts only through s's identity or its groups, as its grants do, never
// through the tenant's members.
func (a *Authorizer) eligible(ctx context.Context, q DB, s Subject, on Resource, act Activation, until time.Time, reached paths,
	approving *constrained,
) (through madeThrough, approved Principal, err error) {
	scope, manage := on.Scope(), GrantPermission(on.Type)
	approvers, _, err := a.keysOf(ctx, q, on.Tenant, act.Approver)
	if err != nil {
		return madeThrough{}, Principal{}, err
	}
	readingKeys()
	rows, err := a.queryIndexed(ctx, q, byKey("$4", "rbac_eligibilities", "principal", "id, principal, requires, approvers", `tenant = $1 AND scope = $2 AND role = $3
		  AND max_seconds >= $5 AND (expires_at IS NULL OR expires_at > $6 AND expires_at >= $7)`),
		on.Tenant, scope.Key(), act.Role, countedOf(slices.Sorted(maps.Keys(reached)), broad{}), seconds(act.Duration), a.cfg.Now(), until)
	if err != nil {
		return madeThrough{}, Principal{}, err
	}
	type eligibility struct {
		madeThrough
		requires  string
		approvers []string
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (eligibility, error) {
		var e eligibility
		return e, row.Scan(&e.id, &e.principal, &e.requires, &e.approvers)
	})
	if err != nil {
		return madeThrough{}, Principal{}, err
	}
	// Of those that allow it, through the path that lasts longest; of those lasting alike, one
	// needing no approval, so an approver passed where none is needed isn't recorded; then s's own,
	// which rests on s's membership alone, as every path does, so leaving a group ends none it
	// would keep; then the cheapest requirement, and by principal. Requirements are evaluated
	// cheapest first, as checks order conditions, so one that holds is reached within the budget
	// however many costly ones stored around the bounds are on paths that last longer, or name
	// approvers.
	own := func(e eligibility) int {
		if e.principal == s.identityKey() {
			return 1
		}
		return 0
	}
	outranks := func(x, y eligibility) bool {
		return cmp.Or(lastsLonger(reached[x.principal], reached[y.principal]),
			cmp.Compare(min(len(y.approvers), 1), min(len(x.approvers), 1)), cmp.Compare(own(x), own(y))) > 0
	}
	slices.SortFunc(found, func(x, y eligibility) int { return strings.Compare(x.principal, y.principal) })
	cheapestFirst(found, func(e eligibility) string { return e.requires })
	reason := fmt.Sprintf("not eligible to activate %s here for %s", act.Role, act.Duration)
	// The subject holds one eligibility for a role there, and its groups' requirements are bounded
	// together (SetEligibility).
	vars, spend := built(func() map[string]any { return a.vars(ctx, s, manage, on) }), budgetOf(2*maxCheckCost)
	var chosen *eligibility
	for i, e := range found {
		if len(e.approvers) > 0 && !approves(act.Approver, s, countedOf(approvers, broad{}), e.approvers) {
			reason = fmt.Sprintf("activating %s here needs one of its approvers to approve", act.Role)
			continue
		}
		// Before the ranking: the paths' ends, which only the transaction reads, can rank one it
		// approves first there, and its values must have been asked about before it.
		if len(e.approvers) > 0 && on.Labels.asks() {
			// Read the first time in each phase, with none of a request's attributes, as approving
			// asks the constraints; and its keys with them, so it approves as one of the approvers
			// holding the values at one moment.
			held, keys, err := approving.holdingAndKeys(withoutRequest(ctx), q)
			if err != nil {
				return madeThrough{}, Principal{}, err
			}
			if !approves(act.Approver, s, countedOf(keys, broad{}), e.approvers) {
				reason = fmt.Sprintf("activating %s here needs one of its approvers to approve", act.Role)
				continue
			}
			if dim := held.Unsatisfied(on.Labels); dim != "" {
				reason = "the resource's label asks for values in " + dim + " its approver doesn't hold"
				continue
			}
		}
		// Found later, one that doesn't outrank the one chosen loses to it, on its requirement or
		// principal where they tie, so needn't be evaluated.
		if chosen != nil && !outranks(e, *chosen) {
			continue
		}
		if e.requires == "" || a.conds.holds(spend, e.requires, vars()) {
			chosen = &found[i]
		}
	}
	switch {
	case chosen == nil:
		return madeThrough{}, Principal{}, &DeniedError{Permission: manage, Scope: scope, Reason: reason}
	case len(chosen.approvers) > 0:
		return chosen.madeThrough, act.Approver.Principal, nil
	}
	return chosen.madeThrough, Principal{}, nil
}

// readingKeys runs once an activation has read its approver's keys, apart from its label values, as
// a test's change that commits there.
var readingKeys = func() {}

// approves reports whether approver, by one of its keys in the tenant, its identity or a group it
// is in there, is among an eligibility's approvers, and isn't s, who can't approve its own
// activation.
func approves(approver, s Subject, keys, approvers []string) bool {
	if approver.Principal == (Principal{}) || approver.Principal == s.Principal {
		return false
	}
	return slices.ContainsFunc(keys, func(k string) bool { return slices.Contains(approvers, k) })
}

// seconds is d in whole seconds, rounded up.
func seconds(d time.Duration) int64 {
	s := int64(d / time.Second)
	if d%time.Second > 0 {
		s++
	}
	return s
}

// Eligibilities lists the eligibilities that match the filter, as stored, expired ones aside. It
// has no limit or cursor, so what it returns grows with what matches, as every eligibility on the
// tenant's scope.
func (a *Authorizer) Eligibilities(ctx context.Context, tenant string, f GrantFilter) (_ []Eligibility, err error) {
	defer conflicting(&err)
	if !validID(tenant) || !f.valid(tenant) {
		return nil, fmt.Errorf("%w: Eligibilities needs a tenant and valid scopes or principals", ErrInvalid)
	}
	query, scopes, principals := f.sql(a.history, "rbac_eligibilities", eligibilityColumns, eligibilityColumns+", scope, principal", "scope, principal, role")
	rows, err := a.queryIndexed(ctx, a.db, query, tenant, scopes, principals, a.cfg.Now())
	if err != nil {
		return nil, err
	}
	return collectEligibilities(rows)
}

const eligibilityColumns = `scope_type, scope_id, principal_kind, principal_id, role, max_seconds, expires_at, requires, approvers,
	note, created_by, created_at`

func collectEligibilities(rows pgx.Rows) ([]Eligibility, error) {
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Eligibility, error) { return scanEligibilityWith(row) })
}

// scanEligibilityWith scans a row of eligibilityColumns, and after them, more.
func scanEligibilityWith(row pgx.CollectableRow, more ...any) (Eligibility, error) {
	var e Eligibility
	var seconds int64
	var expires *time.Time
	var createdBy string
	var approvers []string
	err := row.Scan(append([]any{
		&e.Scope.Type, &e.Scope.ID, &e.Principal.Kind, &e.Principal.ID, &e.Role, &seconds, &expires,
		&e.Requires, &approvers, &e.Note, &createdBy, &e.CreatedAt,
	}, more...)...)
	for _, k := range approvers {
		e.Approvers = append(e.Approvers, parsePrincipal(k))
	}
	e.MaxDuration = time.Duration(seconds) * time.Second
	if expires != nil {
		e.ExpiresAt = *expires
	}
	e.CreatedBy = parsePrincipal(createdBy)
	return e, err
}
