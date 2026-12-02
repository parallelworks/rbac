package rbac_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/parallelworks/rbac"
	"github.com/parallelworks/rbac/internal/pgtest"
)

// granter changes grants on clusters, holding nothing it hands on; lister grants cluster.sudo
// without holding it.
var (
	granter = rbac.RoleDefinition{ID: "cluster.granter", Permissions: []rbac.Permission{grantC}, ResourceTypes: []string{"cluster"}, Privileged: true}
	lister  = rbac.RoleDefinition{
		ID: "cluster.lister", Permissions: []rbac.Permission{grantC}, ResourceTypes: []string{"cluster"}, Privileged: true,
		GrantableRoles: []rbac.Role{"cluster.sudo"},
	}
)

func TestAConditionReadingTheSubjectIsNoAuthorityToHandItOn(t *testing.T) {
	h := setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), granter, lister) })
	ctx := t.Context()
	carolOnly := rbac.Condition{Expression: `subject.id == "carol"`}
	mfa := rbac.Condition{Expression: `request.attributes.mfa == true`}
	held := func(role rbac.Role, id string, c rbac.Condition) rbac.Grant {
		g := grant(cluster.Scope(), role, rbac.User, id)
		g.Condition = c
		return g
	}
	// bob holds sudo only where the subject is carol, which he never is; lee may grant sudo there
	// only on the same terms.
	h.seed(t, grant(cluster.Scope(), "cluster.granter", rbac.User, "bob"), held("cluster.sudo", "bob", carolOnly),
		held("cluster.lister", "lee", carolOnly), grant(cluster.Scope(), "cluster.granter", rbac.User, "max"), held("cluster.sudo", "max", mfa))
	h.join(t, "carol")
	toCarol := func(c rbac.Condition) rbac.Change {
		return rbac.Change{Grant: []rbac.Binding{{Role: "cluster.sudo", Principal: identity("carol"), Condition: c}}}
	}
	mfaCtx := rbac.WithRequest(ctx, map[string]any{"mfa": true})
	for name, actor := range map[string]rbac.Subject{"held": h.as(t, "bob"), "listed": h.as(t, "lee")} {
		if err := h.authz.Apply(mfaCtx, actor, cluster, toCarol(carolOnly)); !errors.Is(err, rbac.ErrDenied) {
			t.Errorf("%s under a condition on the subject, handed on under it: %v", name, err)
		}
	}
	// Named from the root, it reads the subject all the same.
	rooted := rbac.Condition{Expression: `.subject.id == "carol"`}
	h.seed(t, held("cluster.sudo", "ray", rooted), grant(cluster.Scope(), "cluster.granter", rbac.User, "ray"))
	if err := h.authz.Apply(mfaCtx, h.as(t, "ray"), cluster, toCarol(rooted)); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("held under a condition on the subject named from the root, handed on under it: %v", err)
	}
	// A condition on the request is the same for whoever is granted it.
	if err := h.authz.Apply(mfaCtx, h.as(t, "max"), cluster, toCarol(mfa)); err != nil {
		t.Fatalf("held under a condition on the request, handed on under it: %v", err)
	}
}

// The power to grant an actor holds under a condition counts once a change reads the condition,
// even where the change found its power before, deciding a grant under no condition, which reads
// none: what it found then is of its unconditional grants alone.
func TestAPowerHeldUnderAConditionCountsOnceReadAfterAGrantUnderNone(t *testing.T) {
	lister2 := rbac.RoleDefinition{ID: "cluster.lister2", Permissions: []rbac.Permission{grantC}, ResourceTypes: []string{"cluster"}, GrantableRoles: []rbac.Role{"cluster.login"}}
	h := setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), lister, lister2) })
	mfa := rbac.Condition{Expression: `request.attributes.mfa == true`}
	w := workspace.Scope()
	admin := grant(w, "cluster.admin", rbac.User, "bob")
	admin.Condition = mfa
	h.seed(t, grant(w, "workspace.admin", rbac.User, "bob"), grant(w, "cluster.lister2", rbac.User, "bob"), admin)
	h.join(t, "carol", "dan")
	plain := rbac.Binding{Role: "cluster.lister2", Principal: identity("carol")}
	under := rbac.Binding{Role: "cluster.lister", Principal: identity("dan"), Condition: mfa}
	for _, bs := range [][]rbac.Binding{{plain, under}, {under, plain}} {
		if err := h.authz.Apply(t.Context(), h.as(t, "bob"), workspace, rbac.Change{Grant: bs}); err != nil {
			t.Errorf("granting %s, then %s under the condition bob holds the power to grant under: %v", bs[0].Role, bs[1].Role, err)
		}
		if err := h.authz.Apply(t.Context(), h.as(t, "bob"), workspace, rbac.Change{Revoke: bs}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAnActivationLastsNoLongerThanThePlaceThatMakesItsSubjectEligible(t *testing.T) {
	h := grouped(t)
	ctx := t.Context()
	if err := h.authz.ImportGroups(ctx, host, "t1", []rbac.GroupDefinition{{ID: "oncall"}}); err != nil {
		t.Fatal(err)
	}
	if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: groupOf("oncall"), MaxDuration: 300 * 24 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	h.join(t, "u")
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "oncall", Principal: identity("u"), ExpiresAt: h.now.Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	u := h.as(t, "u", "oncall")
	act := func(d time.Duration) error {
		_, err := h.authz.Activate(ctx, u, cluster, rbac.Activation{Role: "cluster.sudo", Duration: d, Justification: "INC-1"})
		return err
	}
	if err := act(30 * 24 * time.Hour); !errors.Is(err, rbac.ErrDenied) {
		t.Fatalf("an activation outlasting the place in the group: %v", err)
	}
	if err := act(30 * time.Minute); err != nil {
		t.Fatalf("one ending before it: %v", err)
	}
}

// An activation may end as the membership or the place in a group it rests on does, as it may end
// as its eligibility does, and no later: it is in force until then and not after, and a change
// ending another of its holder's places leaves it whole.
func TestAnActivationMayEndAsThePathItRestsOnDoes(t *testing.T) {
	for name, c := range map[string]struct {
		eligible rbac.Principal
		groups   []string
		// ends is the membership or the place in a group that ends at $1.
		ends string
	}{
		"its membership": {
			eligible: identity("u"),
			ends:     `UPDATE rbac_memberships SET expires_at = $1 WHERE tenant = 't1' AND principal = 'user:u'`,
		},
		"its place in the group": {
			eligible: groupOf("oncall"), groups: []string{"oncall"},
			ends: `UPDATE rbac_members SET expires_at = $1 WHERE tenant = 't1' AND group_id = 'oncall' AND principal = 'user:u'`,
		},
		"its group's place in the group": {
			eligible: groupOf("oncall"), groups: []string{"inner"},
			ends: `INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id, expires_at) VALUES ('t1', 'oncall', 'group', 'inner', $1)`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := grouped(t)
			ctx := t.Context()
			h.groups(t, "oncall", "inner", "other")
			u := h.as(t, "u", append([]string{"other"}, c.groups...)...)
			end := h.now.Add(time.Hour)
			if _, err := h.pool.Exec(ctx, c.ends, end); err != nil {
				t.Fatal(err)
			}
			if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: c.eligible, MaxDuration: 2 * time.Hour}); err != nil {
				t.Fatal(err)
			}
			act := func(d time.Duration) (rbac.Grant, error) {
				return h.authz.Activate(ctx, u, cluster, rbac.Activation{Role: "cluster.sudo", Duration: d, Justification: "INC-1"})
			}
			if _, err := act(time.Hour + time.Microsecond); !errors.Is(err, rbac.ErrDenied) {
				t.Fatalf("an activation ending a microsecond after what it rests on: %v", err)
			}
			g, err := act(time.Hour)
			if err != nil || !g.ExpiresAt.Equal(end) {
				t.Fatalf("an activation ending as what it rests on does: %+v, %v", g, err)
			}
			h.events = nil
			if err := h.authz.DeleteMembers(ctx, host, "t1", []rbac.Member{{Group: "other", Principal: identity("u")}}); err != nil {
				t.Fatal(err)
			}
			for _, e := range h.events {
				if slices.ContainsFunc(slices.Concat(e.Shortened, e.Revoked), func(r rbac.Grant) bool { return r.ID == g.ID }) {
					t.Errorf("leaving another group cut the activation short: %+v", e)
				}
			}
			h.now = end.Add(-time.Microsecond)
			if !allowed(t, h, u, root, cluster) {
				t.Error("the activation isn't in force the moment before it ends")
			}
			h.now = end
			if allowed(t, h, u, root, cluster) {
				t.Error("the activation is in force as what it rests on ends")
			}
		})
	}
}

// lastEvent is the last change h reported, failing t where it reported none.
func lastEvent(t *testing.T, h *harness) rbac.ChangeEvent {
	t.Helper()
	if len(h.events) == 0 {
		t.Fatal("no change was reported")
	}
	return h.events[len(h.events)-1]
}

// activatedThroughOncall is grouped with u in oncall, or in inner, which is in oncall, and an
// activation of sudo on the cluster for eight hours, which u is eligible for through oncall.
func activatedThroughOncall(t *testing.T, nested bool) (*harness, rbac.Subject, rbac.Grant) {
	t.Helper()
	h := grouped(t, func(c *rbac.Config) { c.Sources = []string{"directory"} })
	ctx := t.Context()
	h.groups(t, "oncall", "inner", "team")
	u := h.as(t, "u", "oncall")
	if nested {
		u = h.as(t, "u", "inner")
		if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "oncall", Principal: groupOf("inner")}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: groupOf("oncall"), MaxDuration: 8 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	g, err := h.authz.Activate(ctx, u, cluster, rbac.Activation{Role: "cluster.sudo", Duration: 8 * time.Hour, Justification: "incident"})
	if err != nil {
		t.Fatal(err)
	}
	return h, u, g
}

// An activation lasts no longer than the place in a group, or the membership, it rests on: ending
// one sooner cuts it short to then, and removing one ends it, through whichever change does.
func TestEndingAPlaceOrMembershipEndsTheActivationsRestingOnIt(t *testing.T) {
	soon := func(h *harness) time.Time { return h.now.Add(time.Minute) }
	for name, c := range map[string]struct {
		nested, sooner bool
		end            func(t *testing.T, h *harness) error
	}{
		"ChangeMembers removing it": {end: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.ChangeMembers(t.Context(), h.as(t, "manager"), "t1", nil, []rbac.Member{{Group: "oncall", Principal: identity("u")}})
		}},
		"ChangeMembers ending it sooner": {sooner: true, end: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.ChangeMembers(t.Context(), h.as(t, "manager"), "t1", []rbac.Member{{Group: "oncall", Principal: identity("u"), ExpiresAt: soon(h)}}, nil)
		}},
		"DeleteMembers": {end: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.DeleteMembers(t.Context(), host, "t1", []rbac.Member{{Group: "oncall", Principal: identity("u")}})
		}},
		"ImportMembers ending it sooner": {sooner: true, end: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.ImportMembers(t.Context(), host, "t1", []rbac.Member{{Group: "oncall", Principal: identity("u"), ExpiresAt: soon(h)}})
		}},
		"SetMemberships ending the membership sooner": {sooner: true, end: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.SetMemberships(t.Context(), host, "t1", []rbac.Membership{{Principal: identity("u"), ExpiresAt: soon(h)}})
		}},
		"ImportGroups taking the group over": {end: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.ImportGroups(t.Context(), host, "t1", []rbac.GroupDefinition{{ID: "oncall", Source: "directory"}})
		}},
		"DeleteGroups": {end: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.DeleteGroups(t.Context(), host, "t1", []string{"oncall"})
		}},
		"ChangeMembers removing the group it is in": {nested: true, end: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.ChangeMembers(t.Context(), h.as(t, "manager"), "t1", nil, []rbac.Member{{Group: "oncall", Principal: groupOf("inner")}})
		}},
		"ChangeMembers ending the place of the group it is in sooner": {nested: true, sooner: true, end: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.ChangeMembers(t.Context(), h.as(t, "manager"), "t1", []rbac.Member{{Group: "oncall", Principal: groupOf("inner"), ExpiresAt: soon(h)}}, nil)
		}},
		"DeletePrincipal of the group it is in": {nested: true, end: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.DeletePrincipal(t.Context(), host, "t1", groupOf("inner"))
		}},
		"DeleteGroups of the group it is in": {nested: true, end: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.DeleteGroups(t.Context(), host, "t1", []string{"inner"})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h, u, g := activatedThroughOncall(t, c.nested)
			h.events = nil
			ends := soon(h)
			if err := c.end(t, h); err != nil {
				t.Fatal(err)
			}
			e := lastEvent(t, h)
			reported := e.Revoked
			if c.sooner {
				reported = e.Shortened
			}
			if !slices.ContainsFunc(reported, func(r rbac.Grant) bool { return r.ID == g.ID && (!c.sooner || r.ExpiresAt.Equal(ends)) }) {
				t.Errorf("the activation isn't reported cut short or ended: %+v", e)
			}
			h.now = h.now.Add(30 * time.Second)
			if allowed(t, h, u, root, cluster) != c.sooner {
				t.Errorf("u holds sudo until what it rests on ends: %v", !c.sooner)
			}
			h.now = h.now.Add(time.Hour)
			if allowed(t, h, u, root, cluster) {
				t.Error("u holds sudo past the end of the place it activated it through")
			}
		})
	}
}

// Ending a place or a membership ends only the activations resting on it: one made through another
// group, or through the identity's own eligibility, lasts, as does one whose group the change leaves
// its holder in, and one whose eligibility was deleted or set to end sooner, which that left to its
// own end, when its holder leaves another group.
func TestEndingAPlaceLeavesTheActivationsItDoesntAllow(t *testing.T) {
	leave := func(group string) func(t *testing.T, h *harness) error {
		return func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.ChangeMembers(t.Context(), h.as(t, "manager"), "t1", nil, []rbac.Member{{Group: group, Principal: identity("u")}})
		}
	}
	eligible := func(t *testing.T, h *harness, e rbac.Eligibility) {
		t.Helper()
		e.Role, e.MaxDuration = "cluster.sudo", 8*time.Hour
		if err := h.authz.SetEligibility(t.Context(), h.as(t, "owner"), cluster, e); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		// made sets up what u activates through, and returns u and whoever approves.
		made func(t *testing.T, h *harness) (u, approver rbac.Subject)
		// before changes what u activated, once it has.
		before func(t *testing.T, h *harness) error
		end    func(t *testing.T, h *harness) error
	}{
		"made through another group": {made: func(t *testing.T, h *harness) (rbac.Subject, rbac.Subject) {
			t.Helper()
			eligible(t, h, rbac.Eligibility{Principal: groupOf("team")})
			return h.as(t, "u", "oncall", "team"), rbac.Subject{}
		}, end: leave("oncall")},
		"made through its own eligibility": {made: func(t *testing.T, h *harness) (rbac.Subject, rbac.Subject) {
			t.Helper()
			eligible(t, h, rbac.Eligibility{Principal: identity("u")})
			return h.as(t, "u", "oncall"), rbac.Subject{}
		}, end: leave("oncall")},
		// Setting the eligibility to end sooner, or deleting it, left the activation to its end,
		// which leaving a group it doesn't rest on changes nothing of.
		"its eligibility ends sooner, and it leaves another group": {made: func(t *testing.T, h *harness) (rbac.Subject, rbac.Subject) {
			t.Helper()
			eligible(t, h, rbac.Eligibility{Principal: groupOf("oncall")})
			return h.as(t, "u", "oncall", "team"), rbac.Subject{}
		}, before: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.SetEligibility(t.Context(), h.as(t, "owner"), cluster, rbac.Eligibility{
				Role: "cluster.sudo", Principal: groupOf("oncall"), MaxDuration: 8 * time.Hour, ExpiresAt: h.now.Add(2 * time.Hour),
			})
		}, end: leave("team")},
		"its eligibility was deleted, and it leaves another group": {made: func(t *testing.T, h *harness) (rbac.Subject, rbac.Subject) {
			t.Helper()
			eligible(t, h, rbac.Eligibility{Principal: groupOf("oncall")})
			return h.as(t, "u", "oncall", "team"), rbac.Subject{}
		}, before: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.DeleteEligibility(t.Context(), h.as(t, "owner"), cluster, "cluster.sudo", groupOf("oncall"))
		}, end: leave("team")},
		// Deleting a group as a principal deletes its eligibilities and its places in other groups,
		// and leaves its members in it, which the activation made through it rests on.
		"the group it was made through keeps its members": {made: func(t *testing.T, h *harness) (rbac.Subject, rbac.Subject) {
			t.Helper()
			if err := h.authz.ImportMembers(t.Context(), host, "t1", []rbac.Member{{Group: "oncall", Principal: groupOf("inner")}}); err != nil {
				t.Fatal(err)
			}
			eligible(t, h, rbac.Eligibility{Principal: groupOf("inner")})
			return h.as(t, "u", "inner"), rbac.Subject{}
		}, end: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.DeletePrincipal(t.Context(), host, "t1", groupOf("inner"))
		}},
		// Deleting a group deletes the eligibilities only it approves, and the activation made through
		// one rests on the identity alone.
		"made through an eligibility only the deleted group approves": {made: func(t *testing.T, h *harness) (rbac.Subject, rbac.Subject) {
			t.Helper()
			eligible(t, h, rbac.Eligibility{Principal: identity("u"), Approvers: []rbac.Principal{groupOf("oncall")}})
			return h.as(t, "u", "oncall"), h.as(t, "boss", "oncall")
		}, end: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.DeleteGroups(t.Context(), host, "t1", []string{"oncall"})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h := grouped(t)
			h.groups(t, "oncall", "inner", "team")
			u, approver := c.made(t, h)
			g, err := h.authz.Activate(t.Context(), u, cluster, rbac.Activation{Role: "cluster.sudo", Duration: 8 * time.Hour, Justification: "incident", Approver: approver})
			if err != nil {
				t.Fatal(err)
			}
			if c.before != nil {
				if err := c.before(t, h); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.end(t, h); err != nil {
				t.Fatal(err)
			}
			h.now = h.now.Add(time.Hour)
			if !allowed(t, h, u, root, cluster) {
				t.Error("ending a place ended an activation that doesn't rest on it")
			}
			if got, err := h.authz.Grants(t.Context(), "t1", rbac.GrantFilter{Principals: []rbac.Principal{u.Principal}}); err != nil || len(got) != 1 || !got[0].ExpiresAt.Equal(g.ExpiresAt) {
				t.Fatalf("Grants = %+v, %v", got, err)
			}
		})
	}
}

// An activation rests on the group it was made through, whatever else would allow one: leaving the
// group ends it though another group, or the identity's own eligibility, would allow it for as long
// or for an hour, or its eligibility was deleted, which left it to its end only while the place it
// rests on lasts.
func TestEndingThePlaceAnActivationWasMadeThroughEndsItWhateverElseAllows(t *testing.T) {
	leave := func(t *testing.T, h *harness) error {
		t.Helper()
		return h.authz.ChangeMembers(t.Context(), h.as(t, "manager"), "t1", nil, []rbac.Member{{Group: "oncall", Principal: identity("u")}})
	}
	eligible := func(p rbac.Principal, d time.Duration) func(t *testing.T, h *harness) error {
		return func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.SetEligibility(t.Context(), h.as(t, "owner"), cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: p, MaxDuration: d})
		}
	}
	for name, c := range map[string]struct {
		nested bool
		before func(t *testing.T, h *harness) error
		end    func(t *testing.T, h *harness) error
	}{
		"another group allows it":             {before: eligible(groupOf("team"), 8*time.Hour), end: leave},
		"another group allows it for an hour": {before: eligible(groupOf("team"), time.Hour), end: leave},
		"its own eligibility allows it":       {before: eligible(identity("u"), 8*time.Hour), end: leave},
		"its eligibility was deleted": {before: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.DeleteEligibility(t.Context(), h.as(t, "owner"), cluster, "cluster.sudo", groupOf("oncall"))
		}, end: leave},
		"the group it is in through, deleted as a principal, allows it": {nested: true, before: eligible(groupOf("inner"), 8*time.Hour), end: func(t *testing.T, h *harness) error {
			t.Helper()
			return h.authz.DeletePrincipal(t.Context(), host, "t1", groupOf("inner"))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h, u, g := activatedThroughOncall(t, c.nested)
			if !c.nested {
				u = h.as(t, "u", "oncall", "team")
			}
			if err := c.before(t, h); err != nil {
				t.Fatal(err)
			}
			h.events = nil
			if err := c.end(t, h); err != nil {
				t.Fatal(err)
			}
			if e := lastEvent(t, h); len(e.Shortened) != 0 || !slices.ContainsFunc(e.Revoked, func(r rbac.Grant) bool { return r.ID == g.ID }) {
				t.Errorf("the activation isn't reported ended: %+v", e)
			}
			if allowed(t, h, u, root, cluster) {
				t.Error("u holds sudo it activated through oncall once it is no longer in oncall")
			}
		})
	}
}

// An activation rests on the eligibility it was made through alone: one its holder could reach whose
// requirement it didn't meet, or that needs an approver it had none of, didn't allow it, and keeps
// nothing once it leaves the group it was made through.
func TestAnEligibilityAnActivationWasntMadeThroughDoesntKeepIt(t *testing.T) {
	for name, team := range map[string]rbac.Eligibility{
		"a requirement it didn't meet": {Requires: `request.attributes.mfa == true`},
		"an approver it had none of":   {Approvers: []rbac.Principal{identity("boss")}},
	} {
		t.Run(name, func(t *testing.T) {
			h := grouped(t)
			ctx := t.Context()
			h.groups(t, "oncall", "team")
			h.as(t, "boss")
			u := h.as(t, "u", "oncall", "team")
			team.Role, team.Principal, team.MaxDuration = "cluster.sudo", groupOf("team"), 8*time.Hour
			oncall := rbac.Eligibility{Role: "cluster.sudo", Principal: groupOf("oncall"), MaxDuration: 8 * time.Hour}
			for _, e := range []rbac.Eligibility{team, oncall} {
				if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, e); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := h.authz.Activate(ctx, u, cluster, rbac.Activation{Role: "cluster.sudo", Duration: 8 * time.Hour, Justification: "incident"}); err != nil {
				t.Fatal(err)
			}
			if err := h.authz.ChangeMembers(ctx, h.as(t, "manager"), "t1", nil, []rbac.Member{{Group: "oncall", Principal: u.Principal}}); err != nil {
				t.Fatal(err)
			}
			if allowed(t, h, u, root, cluster) {
				t.Error("u holds sudo through team's eligibility, which never allowed it")
			}
		})
	}
}

// Of the eligibilities that allow an activation, it is made through the one whose path from its
// holder lasts longest, activating again until later too: the identity's own, which lasts as long as
// its membership, or a group it is in for good over one it is in until a time, so leaving the other
// group keeps it. Of those lasting alike, the identity's own is chosen over a group's with a
// cheaper requirement, as the group's path rests on its membership too. Which eligibilities allow
// it is decided first: one needing an approver the activation has none of lasts no longer for
// being the identity's own.
func TestAnActivationIsMadeThroughThePathThatLastsLongest(t *testing.T) {
	for name, c := range map[string]struct {
		// first are the eligibilities u activates through first, and then those set before it
		// activates again until later, if any.
		first, then []rbac.Eligibility
		// oncall is when u's place in oncall ends, zero for never.
		oncall func(h *harness) time.Time
		kept   bool
	}{
		"its own over a group's": {first: []rbac.Eligibility{{Principal: groupOf("oncall")}, {Principal: identity("u")}}, kept: true},
		"its own needing a requirement it meets over a group's needing none": {
			first: []rbac.Eligibility{{Principal: groupOf("oncall")}, {Principal: identity("u"), Requires: `request.attributes.mfa == true`}}, kept: true,
		},
		"its own over a group's, activating again until later": {
			first: []rbac.Eligibility{{Principal: groupOf("oncall")}}, then: []rbac.Eligibility{{Principal: identity("u")}}, kept: true,
		},
		"a group it is in for good over one it is in for a while": {
			first:  []rbac.Eligibility{{Principal: groupOf("oncall")}, {Principal: groupOf("team")}},
			oncall: func(h *harness) time.Time { return h.now.Add(3 * time.Hour) }, kept: true,
		},
		"a group's over its own needing an approver it has none of": {
			first: []rbac.Eligibility{{Principal: groupOf("oncall")}, {Principal: identity("u"), Approvers: []rbac.Principal{identity("boss")}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := grouped(t)
			ctx := rbac.WithRequest(t.Context(), map[string]any{"mfa": true})
			h.groups(t, "oncall", "team")
			h.as(t, "boss")
			u := h.as(t, "u", "team")
			place := rbac.Member{Group: "oncall", Principal: identity("u")}
			if c.oncall != nil {
				place.ExpiresAt = c.oncall(h)
			}
			if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{place}); err != nil {
				t.Fatal(err)
			}
			activate := func(es []rbac.Eligibility, d time.Duration) {
				t.Helper()
				for _, e := range es {
					e.Role, e.MaxDuration = "cluster.sudo", 8*time.Hour
					if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, e); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := h.authz.Activate(ctx, u, cluster, rbac.Activation{Role: "cluster.sudo", Duration: d, Justification: "incident"}); err != nil {
					t.Fatal(err)
				}
			}
			activate(c.first, time.Hour)
			if c.then != nil {
				activate(c.then, 2*time.Hour)
			}
			if err := h.authz.DeleteMembers(ctx, host, "t1", []rbac.Member{{Group: "oncall", Principal: u.Principal}}); err != nil {
				t.Fatal(err)
			}
			if allowed(t, h, u, root, cluster) != c.kept {
				t.Errorf("u holds sudo once it left oncall: %v", !c.kept)
			}
		})
	}
}

// A path from an activation's holder lasts as long as the soonest of its membership and the places
// on it, and a principal's as the latest of the paths to it, through groups in groups too, so the
// activation is made through the eligibility whose principal's lasts longest, and leaving the place
// that leads to the other keeps it.
func TestAnActivationsPathLastsAsItsSoonestPlaceAndAPrincipalsAsItsLatestPath(t *testing.T) {
	type place struct {
		group     string
		principal rbac.Principal
		// ends is how long from now it lasts, zero for good.
		ends time.Duration
	}
	for name, c := range map[string]struct {
		// membership is how long u's membership lasts, zero for good.
		membership time.Duration
		places     []place
		eligible   []rbac.Principal
		leave      rbac.Member
	}{
		"a path through a place that ends": {
			places:   []place{{"inner", identity("u"), 3 * time.Hour}, {"oncall", groupOf("inner"), 0}, {"team", identity("u"), 0}},
			eligible: []rbac.Principal{groupOf("oncall"), groupOf("team")}, leave: rbac.Member{Group: "inner", Principal: identity("u")},
		},
		"a group's path through a membership that ends": {
			membership: 5 * time.Hour, places: []place{{"oncall", identity("u"), 0}},
			eligible: []rbac.Principal{groupOf("oncall"), identity("u")}, leave: rbac.Member{Group: "oncall", Principal: identity("u")},
		},
		"the latest of the paths to a group": {
			places: []place{
				{"oncall", identity("u"), 3 * time.Hour}, {"inner", identity("u"), 0}, {"oncall", groupOf("inner"), 0}, {"team", identity("u"), 4 * time.Hour},
			},
			eligible: []rbac.Principal{groupOf("oncall"), groupOf("team")}, leave: rbac.Member{Group: "team", Principal: identity("u")},
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := grouped(t)
			ctx := t.Context()
			h.groups(t, "oncall", "inner", "team")
			u := h.as(t, "u")
			if c.membership != 0 {
				if err := h.authz.SetMemberships(ctx, host, "t1", []rbac.Membership{{Principal: u.Principal, ExpiresAt: h.now.Add(c.membership)}}); err != nil {
					t.Fatal(err)
				}
			}
			var places []rbac.Member
			for _, p := range c.places {
				m := rbac.Member{Group: p.group, Principal: p.principal}
				if p.ends != 0 {
					m.ExpiresAt = h.now.Add(p.ends)
				}
				places = append(places, m)
			}
			if err := h.authz.ImportMembers(ctx, host, "t1", places); err != nil {
				t.Fatal(err)
			}
			for _, p := range c.eligible {
				e := rbac.Eligibility{Role: "cluster.sudo", Principal: p, MaxDuration: 8 * time.Hour}
				if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, e); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := h.authz.Activate(ctx, u, cluster, rbac.Activation{Role: "cluster.sudo", Duration: time.Hour, Justification: "incident"}); err != nil {
				t.Fatal(err)
			}
			if err := h.authz.DeleteMembers(ctx, host, "t1", []rbac.Member{c.leave}); err != nil {
				t.Fatal(err)
			}
			if !allowed(t, h, u, root, cluster) {
				t.Errorf("u leaving %s ended the activation", c.leave.Group)
			}
		})
	}
}

// Ending one of the paths to the group an activation was made through cuts it short to the latest
// end of those left.
func TestEndingAPathCutsAnActivationToTheLatestLeft(t *testing.T) {
	h, _, g := activatedThroughOncall(t, false)
	ctx := t.Context()
	u := h.as(t, "u", "oncall", "inner")
	ends := h.now.Add(2 * time.Hour)
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{
		{Group: "oncall", Principal: groupOf("inner"), ExpiresAt: h.now.Add(time.Hour)},
		{Group: "team", Principal: identity("u")},
		{Group: "oncall", Principal: groupOf("team"), ExpiresAt: ends},
	}); err != nil {
		t.Fatal(err)
	}
	h.events = nil
	if err := h.authz.ChangeMembers(ctx, h.as(t, "manager"), "t1", nil, []rbac.Member{{Group: "oncall", Principal: u.Principal}}); err != nil {
		t.Fatal(err)
	}
	if e := lastEvent(t, h); len(e.Shortened) != 1 || e.Shortened[0].ID != g.ID || !e.Shortened[0].ExpiresAt.Equal(ends) {
		t.Errorf("the activation isn't reported cut short to when u's place through team ends: %+v", e)
	}
	h.now = h.now.Add(90 * time.Minute)
	if !allowed(t, h, u, root, cluster) {
		t.Error("u lost sudo while in oncall through team")
	}
	h.now = ends
	if allowed(t, h, u, root, cluster) {
		t.Error("u holds sudo past its last path to oncall")
	}
}

// Activate, a change ending places an activation rests on, and a change reading when its actor's
// paths end, walk up on the latest path to each group alone, so their walks make rows about as many
// as the places they walk, however the groups converge and fan out again: walking on from every
// end, each group past a fan-out is walked once for every end converging before it, and layers of a
// few hundred groups make millions of rows, read for seconds under the change's locks. The
// activation lasts, and is cut short to, the latest of its paths all the same.
func TestWalkingUpLayeredGroupsWalksTheLatestPathToEachAlone(t *testing.T) {
	h := grouped(t)
	ctx := t.Context()
	const n = 40
	// u is in n groups x_i, its place in each ending a minute after the one before; each is in y,
	// which is in n groups z_i, each in w, which is in n groups v_i, each in q. Written around the
	// hooks, as a large tenant's are.
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO rbac_memberships (tenant, principal_kind, principal_id) VALUES ('t1', 'user', 'u')`, nil},
		{`INSERT INTO rbac_groups (tenant, id) SELECT 't1', unnest(ARRAY['y', 'w', 'q'])
		  UNION ALL SELECT 't1', l || i FROM unnest(ARRAY['x', 'z', 'v']) l, generate_series(1, $1) i`, []any{n}},
		{`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id, expires_at)
		  SELECT 't1', 'x' || i, 'user', 'u', $2::timestamptz + i * interval '1 minute' FROM generate_series(1, $1) i`, []any{n, h.now.Add(time.Hour)}},
		{`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
		  SELECT 't1', 'y', 'group', 'x' || i FROM generate_series(1, $1) i
		  UNION ALL SELECT 't1', 'z' || i, 'group', 'y' FROM generate_series(1, $1) i
		  UNION ALL SELECT 't1', 'w', 'group', 'z' || i FROM generate_series(1, $1) i
		  UNION ALL SELECT 't1', 'v' || i, 'group', 'w' FROM generate_series(1, $1) i
		  UNION ALL SELECT 't1', 'q', 'group', 'v' || i FROM generate_series(1, $1) i`, []any{n}},
		{`ANALYZE rbac_members, rbac_groups, rbac_memberships`, nil},
	} {
		if _, err := h.pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: groupOf("q"), MaxDuration: 8 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	u := rbac.Subject{Principal: identity("u")}
	g, err := h.authz.Activate(ctx, u, cluster, rbac.Activation{Role: "cluster.sudo", Duration: time.Hour, Justification: "incident"})
	if err != nil {
		t.Fatal(err)
	}
	// The rows the recursive walks of a statement make, in a transaction it rolls back.
	type node struct {
		Type  string  `json:"Node Type"`
		Rows  float64 `json:"Actual Rows"`
		Loops float64 `json:"Actual Loops"`
		Plans []node
	}
	var walked func(node) float64
	walked = func(p node) float64 {
		var sum float64
		if p.Type == "Recursive Union" {
			sum = p.Rows * p.Loops
		}
		for _, c := range p.Plans {
			sum += walked(c)
		}
		return sum
	}
	const places = 6 * n
	walks := func(what, sql string, args ...any) {
		t.Helper()
		tx, err := h.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var plan []struct{ Plan node }
		if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, FORMAT JSON) "+sql, args...).Scan(&plan); err != nil {
			t.Fatal(err)
		}
		if rows := walked(plan[0].Plan); rows > 2*places {
			t.Errorf("%s through %d places made %.0f rows walking up", what, places, rows)
		}
	}
	walks("Activate", rbac.HoldSQL, "t1", "user:u", h.now, g.ExpiresAt)
	walks("A change's authority", rbac.EndsSQL, "t1", "user:u", h.now)
	// u's places in the x_i end sooner, the latest in 40 minutes, which the activation is cut to.
	var sooner []rbac.Member
	for i := 1; i <= n; i++ {
		sooner = append(sooner, rbac.Member{Group: fmt.Sprint("x", i), Principal: u.Principal, ExpiresAt: h.now.Add(time.Duration(i) * time.Minute)})
	}
	h.events = nil
	if err := h.authz.ImportMembers(ctx, host, "t1", sooner); err != nil {
		t.Fatal(err)
	}
	if e := lastEvent(t, h); len(e.Shortened) != 1 || e.Shortened[0].ID != g.ID || !e.Shortened[0].ExpiresAt.Equal(h.now.Add(n*time.Minute)) {
		t.Fatalf("the activation isn't reported cut short to when u's latest path ends: %+v", e)
	}
	walks("Ending places sooner", rbac.RestsSQL, "t1", []string{g.ID}, h.now)
}

// A change cutting activations short finds each one's end once: looked up among the ends for each
// activation, the statement read the square of their number, and a change cutting 1,000 short, as
// one removing a group its members activated through, held its locks for half a second more, and
// for 5,000, 15 seconds.
func TestCuttingActivationsShortReadsEachEndOnce(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	const n = 500
	ids := activationsToCut(t, h, n)
	ends := make([]time.Time, n)
	for i := range ends {
		ends[i] = h.now.Add(time.Duration(n-i) * time.Second)
	}
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// The rows each node of the plan read, kept or not.
	type node struct {
		Rows    float64 `json:"Actual Rows"`
		Loops   float64 `json:"Actual Loops"`
		Removed float64 `json:"Rows Removed by Filter"`
		Plans   []node
	}
	var read func(node) float64
	read = func(p node) float64 {
		sum := (p.Rows + p.Removed) * p.Loops
		for _, c := range p.Plans {
			sum += read(c)
		}
		return sum
	}
	var plan []struct{ Plan node }
	if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, FORMAT JSON) "+rbac.CutSQL, ids, ends, "user:host").Scan(&plan); err != nil {
		t.Fatal(err)
	}
	if rows := read(plan[0].Plan); rows > 8*n {
		t.Errorf("cutting %d activations short read %.0f rows", n, rows)
	}
	rows, err := tx.Query(ctx, `SELECT id::text, expires_at FROM rbac_grants WHERE id = ANY($1::uuid[])`, ids)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]time.Time{}
	var id string
	var until time.Time
	if _, err := pgx.ForEachRow(rows, []any{&id, &until}, func() error {
		got[id] = until
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i, id := range ids {
		if !got[id].Equal(ends[i]) {
			t.Fatalf("activation %s was cut short to %v, not %v", id, got[id], ends[i])
		}
	}
}

// A change cutting activations short finds each one's end by its id as it finds the activation, as
// a uuid: by the id's text, one written otherwise, as in capitals, was found but its end wasn't, and
// it was cut to no end at all, lasting for good.
func TestCuttingActivationsShortFindsEachEndAsItFindsTheActivation(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	ids := activationsToCut(t, h, 2)
	ends := []time.Time{h.now.Add(time.Minute), h.now.Add(2 * time.Minute)}
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, rbac.CutSQL, []string{strings.ToUpper(ids[0]), ids[1]}, ends, "user:host"); err != nil {
		t.Fatal(err)
	}
	for i, id := range ids {
		var until *time.Time
		if err := tx.QueryRow(ctx, `SELECT expires_at FROM rbac_grants WHERE id = $1::uuid`, id).Scan(&until); err != nil {
			t.Fatal(err)
		}
		if until == nil || !until.Equal(ends[i]) {
			t.Errorf("activation %s was cut short to %v, not %v", id, until, ends[i])
		}
	}
}

// activationsToCut writes n activations in t1 that last an hour past h.now, and returns their ids
// in order.
func activationsToCut(t *testing.T, h *harness, n int) []string {
	t.Helper()
	var ids []string
	if err := h.pool.QueryRow(t.Context(), `WITH made AS (
		  INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, source, expires_at)
		  SELECT 't1', 'cluster', 'c1', 'user', 'u' || i, 'cluster.sudo', 'activation', $2 FROM generate_series(1, $1) i RETURNING id)
		SELECT array_agg(id::text ORDER BY id) FROM made`, n, h.now.Add(time.Hour)).Scan(&ids); err != nil {
		t.Fatal(err)
	}
	return ids
}

// An identity whose membership is made to end sooner, and ends, joins again in none of its groups
// and with none of the activations it made through them.
func TestJoiningAgainGivesBackNoActivationThroughAGroup(t *testing.T) {
	h, u, _ := activatedThroughOncall(t, false)
	ctx := t.Context()
	if err := h.authz.SetMemberships(ctx, host, "t1", []rbac.Membership{{Principal: u.Principal, ExpiresAt: h.now.Add(time.Minute)}}); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(time.Hour)
	if _, err := h.authz.DeleteExpired(ctx); err != nil {
		t.Fatal(err)
	}
	h.join(t, "u")
	if of, err := h.authz.GroupsOf(ctx, "t1", u.Principal); err != nil || len(of) != 0 {
		t.Fatalf("GroupsOf = %v, %v", of, err)
	}
	if allowed(t, h, u, root, cluster) {
		t.Error("joined again in no group, u holds sudo it activated through oncall")
	}
}

// An activation through a place a change ends holds the place until it commits, so the change
// waits for it and then ends it, rather than read the activations before it commits.
func TestEndingAPlaceWaitsForAnActivationThroughIt(t *testing.T) {
	h := grouped(t)
	ctx := t.Context()
	h.groups(t, "oncall")
	u := h.as(t, "u", "inner")
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "oncall", Principal: groupOf("inner")}}); err != nil {
		t.Fatal(err)
	}
	if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: groupOf("oncall"), MaxDuration: 8 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := h.authz.WithTx(tx).Activate(ctx, u, cluster, rbac.Activation{Role: "cluster.sudo", Duration: 8 * time.Hour, Justification: "incident"}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- h.authz.DeleteMembers(ctx, host, "t1", []rbac.Member{{Group: "oncall", Principal: groupOf("inner")}})
	}()
	commitOnceWaitedOn(t, h, tx, done)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if allowed(t, h, u, root, cluster) {
		t.Error("u holds sudo it activated through a place removed while it activated")
	}
}

// Two changes that share no lock, each ending or shortening one of the two paths an activation
// rests on, end it or cut it short as they would one after the other: the second waits for the
// first, which holds the activation, and reads the path it left, rather than each read the other's
// as it was, and neither cut it.
func TestChangesEndingEachOfAnActivationsPathsAtOnceEndIt(t *testing.T) {
	type change func(ctx context.Context, h *harness, a *rbac.Authorizer) error
	// u's place in m, or m's or n's in g1, which u activated through.
	leaveM := func(ctx context.Context, _ *harness, a *rbac.Authorizer) error {
		return a.DeleteMembers(ctx, host, "t1", []rbac.Member{{Group: "m", Principal: identity("u")}})
	}
	takeOutOfM := func(ctx context.Context, _ *harness, a *rbac.Authorizer) error {
		return a.ChangeMembers(ctx, rbac.Subject{Principal: identity("manager")}, "t1", nil, []rbac.Member{{Group: "m", Principal: identity("u")}})
	}
	takeOverM := func(ctx context.Context, _ *harness, a *rbac.Authorizer) error {
		return a.ImportGroups(ctx, host, "t1", []rbac.GroupDefinition{{ID: "m", Source: "directory"}})
	}
	shortenM := func(ctx context.Context, h *harness, a *rbac.Authorizer) error {
		return a.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "m", Principal: identity("u"), ExpiresAt: h.now.Add(time.Hour)}})
	}
	leaveN := func(ctx context.Context, _ *harness, a *rbac.Authorizer) error {
		return a.DeleteMembers(ctx, host, "t1", []rbac.Member{{Group: "g1", Principal: groupOf("n")}})
	}
	deleteN := func(ctx context.Context, _ *harness, a *rbac.Authorizer) error {
		return a.DeletePrincipal(ctx, host, "t1", groupOf("n"))
	}
	deleteGroupN := func(ctx context.Context, _ *harness, a *rbac.Authorizer) error {
		return a.DeleteGroups(ctx, host, "t1", []string{"n"})
	}
	for name, c := range map[string]struct {
		m, n change
		// shortened is whether the change to m leaves u in g1 for an hour more.
		shortened bool
	}{
		"DeleteMembers and DeleteMembers":                    {m: leaveM, n: leaveN},
		"ChangeMembers and DeleteMembers":                    {m: takeOutOfM, n: leaveN},
		"ChangeMembers and DeletePrincipal":                  {m: takeOutOfM, n: deleteN},
		"ChangeMembers and DeleteGroups":                     {m: takeOutOfM, n: deleteGroupN},
		"ImportGroups taking a group over and DeleteMembers": {m: takeOverM, n: leaveN},
		"ImportMembers shortening a place and DeleteGroups":  {m: shortenM, n: deleteGroupN, shortened: true},
	} {
		for _, order := range []string{"serially", "at once", "at once the other way"} {
			t.Run(name+" "+order, func(t *testing.T) {
				h := grouped(t, func(c *rbac.Config) { c.Sources = []string{"directory"} })
				ctx := t.Context()
				h.groups(t, "g1", "m", "n")
				h.as(t, "manager")
				u := h.as(t, "u", "m", "n")
				if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "g1", Principal: groupOf("m")}, {Group: "g1", Principal: groupOf("n")}}); err != nil {
					t.Fatal(err)
				}
				if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: groupOf("g1"), MaxDuration: 8 * time.Hour}); err != nil {
					t.Fatal(err)
				}
				if _, err := h.authz.Activate(ctx, u, cluster, rbac.Activation{Role: "cluster.sudo", Duration: 8 * time.Hour, Justification: "incident"}); err != nil {
					t.Fatal(err)
				}
				first, second := c.m, c.n
				if order == "at once the other way" {
					first, second = c.n, c.m
				}
				if order == "serially" {
					if err := first(ctx, h, h.authz); err != nil {
						t.Fatal(err)
					}
					if err := second(ctx, h, h.authz); err != nil {
						t.Fatal(err)
					}
				} else {
					tx, err := h.pool.Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = tx.Rollback(ctx) }()
					if err := first(ctx, h, h.authz.WithTx(tx)); err != nil {
						t.Fatal(err)
					}
					done := make(chan error, 1)
					go func() { done <- second(ctx, h, h.authz) }()
					commitOnceWaitedOn(t, h, tx, done)
					if err := <-done; err != nil {
						t.Fatal(err)
					}
				}
				if c.shortened {
					h.now = h.now.Add(59 * time.Minute)
					if !allowed(t, h, u, root, cluster) {
						t.Fatal("u lost sudo while still in g1 through m")
					}
				}
				h.now = h.now.Add(time.Hour)
				if allowed(t, h, u, root, cluster) {
					of, err := h.authz.GroupsOf(ctx, "t1", u.Principal)
					t.Errorf("u, in groups %v (%v) and none of them in g1, holds sudo it activated through g1", of, err)
				}
			})
		}
	}
}

// Activate finds its subject eligible only through the places in groups it holds: through a place
// nested once it holds them, which no change removing it waits for, the activation would outlast
// the place, removed before it commits.
func TestAnActivationIsEligibleOnlyThroughThePlacesItHolds(t *testing.T) {
	h := grouped(t)
	ctx := t.Context()
	h.groups(t, "oncall")
	u := h.as(t, "u", "inner")
	nesting := []rbac.Member{{Group: "oncall", Principal: groupOf("inner")}}
	if err := h.authz.ImportMembers(ctx, host, "t1", nesting); err != nil {
		t.Fatal(err)
	}
	if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: groupOf("oncall"), MaxDuration: 8 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	// inner leaves oncall as Activate begins holding u's places, and is nested in it again once it
	// holds them.
	rbac.SetHoldingPlaces(t, func() func() {
		if err := h.authz.DeleteMembers(ctx, host, "t1", nesting); err != nil {
			t.Error(err)
		}
		return func() {
			if err := h.authz.ImportMembers(ctx, host, "t1", nesting); err != nil {
				t.Error(err)
			}
		}
	})
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = h.authz.WithTx(tx).Activate(ctx, u, cluster, rbac.Activation{Role: "cluster.sudo", Duration: 8 * time.Hour, Justification: "incident"})
	if err == nil {
		done := make(chan error, 1)
		go func() { done <- h.authz.DeleteMembers(ctx, host, "t1", nesting) }()
		commitOnceWaitedOn(t, h, tx, done)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if allowed(t, h, u, root, cluster) {
			t.Fatal("u holds sudo through a place removed while it activated")
		}
	}
	if !errors.Is(err, rbac.ErrDenied) {
		t.Fatalf("activating through a place nested once u's were held: %v", err)
	}
}

// A change ending one place and writing another holds both in order before it writes either, as
// Activate holds them: holding only the one it ends first, its write of the other would wait on an
// Activate holding that one and waiting on the first.
func TestEndingAPlaceAndChangingAnotherNeverDeadlocksWithAnActivation(t *testing.T) {
	h := grouped(t)
	ctx := t.Context()
	h.groups(t, "a", "g1", "g2")
	v := h.as(t, "v", "g1", "g2")
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "a", Principal: groupOf("g1")}, {Group: "a", Principal: groupOf("g2")}}); err != nil {
		t.Fatal(err)
	}
	if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: groupOf("a"), MaxDuration: 8 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	// Holding the place the change ends, so the change waits for it holding nothing, and Activate,
	// holding g1's place, waits behind the change.
	hold, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(ctx) }()
	var pid int
	if err := hold.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err := hold.Exec(ctx, `SELECT FROM rbac_members WHERE tenant = 't1' AND group_id = 'a' AND principal = 'group:g2' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	blocked := func() int {
		var n int
		if err := h.pool.QueryRow(ctx, `WITH RECURSIVE waiting(pid) AS (
			SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))
			UNION SELECT a.pid FROM pg_stat_activity a JOIN waiting w ON w.pid = ANY(pg_blocking_pids(a.pid)))
			SELECT count(*) FROM waiting`, pid).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	imported, activated := make(chan error, 1), make(chan error, 1)
	waiting := func(n int) {
		for blocked() < n {
			select {
			case err := <-imported:
				t.Fatalf("ImportMembers ran while the place was held: %v", err)
			case err := <-activated:
				t.Fatalf("Activate ran while the place was held: %v", err)
			default:
			}
		}
	}
	go func() {
		imported <- h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{
			{Group: "a", Principal: groupOf("g1"), Note: "renamed"},
			{Group: "a", Principal: groupOf("g2"), ExpiresAt: h.now.Add(time.Hour)},
		})
	}()
	waiting(1)
	go func() {
		_, err := h.authz.Activate(ctx, v, cluster, rbac.Activation{Role: "cluster.sudo", Duration: 30 * time.Minute, Justification: "incident"})
		activated <- err
	}()
	waiting(2)
	if err := hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-imported; err != nil {
		t.Errorf("ImportMembers: %v", err)
	}
	if err := <-activated; err != nil {
		t.Errorf("Activate: %v", err)
	}
}

// Revoking activations locks them in the order a change ending their places locks them, which
// holds no lock of their scope: deleted in the order of their ids or where they are stored, a
// revoke would hold one the change locks last and wait on one it locks first.
func TestRevokingActivationsAndEndingThemAtOnceNeverDeadlocks(t *testing.T) {
	for name, revoke := range map[string]func(ctx context.Context, h *harness, revokes []rbac.Binding) error{
		"Apply": func(ctx context.Context, h *harness, revokes []rbac.Binding) error {
			return h.authz.Apply(ctx, rbac.Subject{Principal: identity("owner")}, cluster, rbac.Change{Revoke: revokes})
		},
		"DeleteGrants": func(ctx context.Context, h *harness, revokes []rbac.Binding) error {
			grants := make([]rbac.Grant, len(revokes))
			for i, b := range revokes {
				grants[i] = rbac.Grant{Scope: cluster.Scope(), Binding: b}
			}
			return h.authz.DeleteGrants(ctx, host, "t1", grants)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := grouped(t)
			ctx := t.Context()
			h.groups(t, "g1", "x")
			if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "g1", Principal: groupOf("x")}}); err != nil {
				t.Fatal(err)
			}
			if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: groupOf("g1"), MaxDuration: 8 * time.Hour}); err != nil {
				t.Fatal(err)
			}
			// w's activation first by id and where it is stored, and u's, which the change locks
			// first, last.
			var revokes []rbac.Binding
			for i, id := range []string{"w", "v", "u"} {
				s := h.as(t, id, "x")
				if _, err := h.authz.Activate(ctx, s, cluster, rbac.Activation{Role: "cluster.sudo", Duration: time.Hour, Justification: "incident"}); err != nil {
					t.Fatal(err)
				}
				if _, err := h.pool.Exec(ctx, `UPDATE rbac_grants SET id = $1 WHERE principal = $2 AND source = 'activation'`,
					fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1), "user:"+id); err != nil {
					t.Fatal(err)
				}
				revokes = append(revokes, rbac.Binding{Role: "cluster.sudo", Principal: s.Principal, Source: rbac.SourceActivation})
			}
			for _, order := range []string{"id", "ctid"} {
				var first string
				if err := h.pool.QueryRow(ctx, `SELECT principal FROM rbac_grants WHERE source = 'activation' ORDER BY `+order+` LIMIT 1`).Scan(&first); err != nil || first != "user:w" {
					t.Fatalf("first activation by %s: %s, %v", order, first, err)
				}
			}
			// Holding v's, so the change locks u's and waits, and the revoke waits behind it.
			hold, err := h.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = hold.Rollback(ctx) }()
			var pid int
			if err := hold.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			if _, err := hold.Exec(ctx, `SELECT FROM rbac_grants WHERE principal = 'user:v' AND source = 'activation' FOR UPDATE`); err != nil {
				t.Fatal(err)
			}
			ended, revoked := make(chan error, 1), make(chan error, 1)
			waiting := func(n int) {
				t.Helper()
				for {
					var blocked int
					if err := h.pool.QueryRow(ctx, `WITH RECURSIVE waiting(pid) AS (
						SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))
						UNION SELECT a.pid FROM pg_stat_activity a JOIN waiting w ON w.pid = ANY(pg_blocking_pids(a.pid)))
						SELECT count(*) FROM waiting`, pid).Scan(&blocked); err != nil {
						t.Fatal(err)
					}
					if blocked >= n {
						return
					}
					select {
					case err := <-ended:
						t.Fatalf("DeleteMembers ran while v's activation was held: %v", err)
					case err := <-revoked:
						t.Fatalf("%s ran while v's activation was held: %v", name, err)
					default:
					}
				}
			}
			go func() {
				ended <- h.authz.DeleteMembers(ctx, host, "t1", []rbac.Member{{Group: "g1", Principal: groupOf("x")}})
			}()
			waiting(1)
			go func() { revoked <- revoke(ctx, h, revokes) }()
			waiting(2)
			if err := hold.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-ended; err != nil {
				t.Errorf("DeleteMembers: %v", err)
			}
			if err := <-revoked; err != nil {
				t.Errorf("%s: %v", name, err)
			}
			if grants, err := h.authz.Grants(ctx, "t1", rbac.GrantFilter{Scopes: []rbac.Scope{cluster.Scope()}}); err != nil || slices.ContainsFunc(grants, func(g rbac.Grant) bool {
				return g.Source == rbac.SourceActivation
			}) {
				t.Errorf("activations left: %+v, %v", grants, err)
			}
		})
	}
}

func TestAnActivationIsHandedOnNoLongerThanItLasts(t *testing.T) {
	h := setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), granter) })
	ctx := t.Context()
	// u changes grants on the cluster for good, and holds sudo for an hour, as boss approved.
	h.seed(t, grant(cluster.Scope(), "cluster.granter", rbac.User, "u"))
	u, boss, v := h.as(t, "u"), h.as(t, "boss"), h.as(t, "v")
	if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, rbac.Eligibility{
		Role: "cluster.sudo", Principal: u.Principal,
		MaxDuration: time.Hour, Approvers: []rbac.Principal{boss.Principal},
	}); err != nil {
		t.Fatal(err)
	}
	activated, err := h.authz.Activate(ctx, u, cluster, rbac.Activation{Role: "cluster.sudo", Duration: time.Hour, Justification: "INC-1", Approver: boss})
	if err != nil {
		t.Fatal(err)
	}
	sudo := func(p rbac.Principal, until time.Time) rbac.Change {
		return rbac.Change{Grant: []rbac.Binding{{Role: "cluster.sudo", Principal: p, ExpiresAt: until}}}
	}
	for name, until := range map[string]time.Time{"for good": {}, "past its end": activated.ExpiresAt.Add(time.Microsecond)} {
		for _, to := range []rbac.Subject{u, v} {
			if err := h.authz.Apply(ctx, u, cluster, sudo(to.Principal, until)); !errors.Is(err, rbac.ErrDenied) {
				t.Errorf("an activation handed on to %s %s: %v", to.Principal.ID, name, err)
			}
		}
	}
	// An eligibility is activated on terms its setter chooses, such as no approver, so even one
	// ending with the activation would outlast what boss approved.
	for _, until := range []time.Time{{}, activated.ExpiresAt} {
		e := rbac.Eligibility{Role: "cluster.sudo", Principal: u.Principal, MaxDuration: time.Hour, ExpiresAt: until}
		if err := h.authz.SetEligibility(ctx, u, cluster, e); !errors.Is(err, rbac.ErrDenied) {
			t.Errorf("an activation handed on as an eligibility until %v: %v", until, err)
		}
	}
	if roles, err := h.authz.Grantable(ctx, u, cluster); err != nil || slices.ContainsFunc(roles, func(r rbac.RoleDefinition) bool { return r.ID == "cluster.sudo" }) {
		t.Errorf("Grantable offers what u may grant only until its activation ends: %v, %v", roles, err)
	}
	if err := h.authz.Apply(ctx, u, cluster, sudo(v.Principal, activated.ExpiresAt)); err != nil {
		t.Fatalf("an activation handed on until it ends: %v", err)
	}
	h.now = activated.ExpiresAt
	if allowed(t, h, u, root, cluster) || allowed(t, h, v, root, cluster) {
		t.Fatal("what was handed on outlived the activation")
	}
}

func TestAnActivatedPowerToChangeGrantsIsHandedOnNoLongerThanItLasts(t *testing.T) {
	h := setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), granter) })
	ctx := t.Context()
	// u holds sudo for good, and activates the power to change grants on the cluster for an hour.
	h.seed(t, grant(cluster.Scope(), "cluster.sudo", rbac.User, "u"))
	u := h.as(t, "u")
	h.as(t, "v")
	if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, rbac.Eligibility{Role: "cluster.granter", Principal: u.Principal, MaxDuration: time.Hour}); err != nil {
		t.Fatal(err)
	}
	activated, err := h.authz.Activate(ctx, u, cluster, rbac.Activation{Role: "cluster.granter", Duration: time.Hour, Justification: "INC-1"})
	if err != nil {
		t.Fatal(err)
	}
	to := func(role rbac.Role, until time.Time) rbac.Change {
		return rbac.Change{Grant: []rbac.Binding{{Role: role, Principal: identity("v"), ExpiresAt: until}}}
	}
	if err := h.authz.Apply(ctx, u, cluster, to("cluster.admin", time.Time{})); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("the power activated for an hour handed on for good: %v", err)
	}
	if err := h.authz.Apply(ctx, u, cluster, to("cluster.admin", activated.ExpiresAt)); err != nil {
		t.Errorf("handed on until it ends: %v", err)
	}
	// What u holds for good, it grants for good through it.
	if err := h.authz.Apply(ctx, u, cluster, to("cluster.sudo", time.Time{})); err != nil {
		t.Errorf("what its holder holds for good granted for good through it: %v", err)
	}
}

func TestWhatEndsIsHandedOnNoLongerThanItsLatestHolding(t *testing.T) {
	h := setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), granter) })
	ctx := t.Context()
	hour, later := h.now.Add(time.Hour), h.now.Add(3*time.Hour)
	if err := h.authz.ImportGroups(ctx, host, "t1", []rbac.GroupDefinition{{ID: "ops"}, {ID: "night"}, {ID: "inner"}, {ID: "outer"}}); err != nil {
		t.Fatal(err)
	}
	h.join(t, "g", "m", "n", "p", "v", "x")
	if err := h.authz.SetMemberships(ctx, host, "t1", []rbac.Membership{{Principal: identity("m"), ExpiresAt: hour}}); err != nil {
		t.Fatal(err)
	}
	expiring := grant(cluster.Scope(), "cluster.sudo", rbac.User, "g")
	expiring.ExpiresAt = hour
	// g holds sudo until a time; m holds it for good, but is a member until then; n is in a group
	// holding it until then; p is in a group in one holding it until then; and v is in two groups
	// holding it, its place in one ending later.
	h.seed(t, expiring, grant(cluster.Scope(), "cluster.sudo", rbac.User, "m"), grant(cluster.Scope(), "cluster.sudo", rbac.Group, "ops"),
		grant(cluster.Scope(), "cluster.sudo", rbac.Group, "night"), grant(cluster.Scope(), "cluster.sudo", rbac.Group, "outer"))
	for _, id := range []string{"g", "m", "n", "p", "v"} {
		h.seed(t, grant(cluster.Scope(), "cluster.granter", rbac.User, id))
	}
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{
		{Group: "ops", Principal: identity("n"), ExpiresAt: hour},
		{Group: "inner", Principal: identity("p")},
		{Group: "outer", Principal: groupOf("inner"), ExpiresAt: hour},
		{Group: "ops", Principal: identity("v"), ExpiresAt: hour},
		{Group: "night", Principal: identity("v"), ExpiresAt: later},
	}); err != nil {
		t.Fatal(err)
	}
	sudo := func(until time.Time) rbac.Change {
		return rbac.Change{Grant: []rbac.Binding{{Role: "cluster.sudo", Principal: identity("x"), ExpiresAt: until}}}
	}
	for id, ends := range map[string]time.Time{"g": hour, "m": hour, "n": hour, "p": hour, "v": later} {
		actor := rbac.Subject{Principal: identity(id)}
		for name, until := range map[string]time.Time{"for good": {}, "past its end": ends.Add(time.Second)} {
			if err := h.authz.Apply(ctx, actor, cluster, sudo(until)); !errors.Is(err, rbac.ErrDenied) {
				t.Errorf("%s handing sudo on %s: %v", id, name, err)
			}
		}
		if err := h.authz.Apply(ctx, actor, cluster, sudo(ends)); err != nil {
			t.Errorf("%s handing sudo on until its holding ends: %v", id, err)
		}
	}
}

// Grants of one role in one change are each decided by what the actor holds under their condition
// until they end, however many share a decision.
func TestGrantsInOneChangeAreEachDecidedByWhatTheActorHoldsThen(t *testing.T) {
	h := setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), granter) })
	ctx := t.Context()
	hour, later := h.now.Add(time.Hour), h.now.Add(3*time.Hour)
	mfa := rbac.Condition{Expression: `request.attributes.mfa == true`}
	other := rbac.Condition{Expression: `request.attributes.site == "lab"`}
	// u changes grants for good, and holds sudo until an hour from now, and under mfa until later.
	sudo, underMFA := grant(cluster.Scope(), "cluster.sudo", rbac.User, "u"), grant(cluster.Scope(), "cluster.sudo", rbac.User, "u")
	sudo.ExpiresAt, underMFA.ExpiresAt, underMFA.Condition = hour, later, mfa
	h.seed(t, grant(cluster.Scope(), "cluster.granter", rbac.User, "u"), sudo, underMFA)
	u := h.as(t, "u")
	cases := []struct {
		until   time.Time
		under   rbac.Condition
		granted bool
	}{
		{hour.Add(-time.Second), rbac.Condition{}, true},
		{hour, rbac.Condition{}, true},
		{hour, other, true},
		{hour.Add(time.Second), rbac.Condition{}, false},
		{hour.Add(time.Second), other, false},
		{hour.Add(time.Second), mfa, true},
		{later, mfa, true},
		{later.Add(time.Second), mfa, false},
		{time.Time{}, mfa, false},
		{time.Time{}, rbac.Condition{}, false},
	}
	var all, granted rbac.Change
	refused := 0
	for i, c := range cases {
		b := rbac.Binding{Role: "cluster.sudo", Principal: identity(fmt.Sprintf("p%d", i)), ExpiresAt: c.until, Condition: c.under}
		all.Grant = append(all.Grant, b)
		if c.granted {
			granted.Grant = append(granted.Grant, b)
		} else {
			refused++
		}
	}
	err := h.authz.Apply(ctx, u, cluster, all)
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok || len(joined.Unwrap()) != refused || !errors.Is(err, rbac.ErrDenied) {
		t.Fatalf("want %d of the grants refused, got %v", refused, err)
	}
	if err := h.authz.Apply(ctx, u, cluster, granted); err != nil {
		t.Fatalf("the grants u holds sudo for, under their condition until they end: %v", err)
	}
}

func TestDefiningARoleNeedsWhatItGivesHeldForGood(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	tenant := rbac.TenantRoot("t1")
	expiring := grant(tenant, "cluster.sudo", rbac.User, "definer")
	expiring.ExpiresAt = h.now.Add(time.Hour)
	h.seed(t, grant(tenant, "tenant.roles", rbac.User, "definer"), expiring)
	definer := h.as(t, "definer")
	r := rbac.RoleDefinition{ID: "custom.root", Permissions: []rbac.Permission{root}, ResourceTypes: []string{"cluster"}}
	if err := h.authz.SetRole(ctx, definer, "t1", r); !errors.Is(err, rbac.ErrDenied) {
		t.Fatalf("defining a role from what the definer holds for an hour: %v", err)
	}
	h.seed(t, grant(tenant, "cluster.sudo", rbac.User, "definer"))
	if err := h.authz.SetRole(ctx, definer, "t1", r); err != nil {
		t.Fatalf("from what it holds for good: %v", err)
	}
}

func TestChangingMembersHandsOnNoLongerThanTheActorHolds(t *testing.T) {
	h := grouped(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), granter) })
	ctx := t.Context()
	if err := h.authz.ImportGroups(ctx, host, "t1", []rbac.GroupDefinition{{ID: "ops"}, {ID: "oncall"}}); err != nil {
		t.Fatal(err)
	}
	// lead changes ops' and oncall's members, and grants on the cluster, for good, but holds sudo,
	// which ops holds and oncall may activate, only for an hour.
	hour := h.now.Add(time.Hour)
	expiring := grant(cluster.Scope(), "cluster.sudo", rbac.User, "lead")
	expiring.ExpiresAt = hour
	h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "lead"), grant(cluster.Scope(), "cluster.granter", rbac.User, "lead"), expiring,
		grant(cluster.Scope(), "cluster.sudo", rbac.Group, "ops"))
	if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: groupOf("oncall"), MaxDuration: time.Minute}); err != nil {
		t.Fatal(err)
	}
	h.join(t, "u")
	lead := h.as(t, "lead")
	in := func(group string, until time.Time) []rbac.Member {
		return []rbac.Member{{Group: group, Principal: identity("u"), ExpiresAt: until}}
	}
	for name, add := range map[string][]rbac.Member{
		"for good":                     in("ops", time.Time{}),
		"past the holding's end":       in("ops", hour.Add(time.Second)),
		"eligible, ending before then": in("oncall", hour.Add(-time.Minute)),
	} {
		if err := h.authz.ChangeMembers(ctx, lead, "t1", add, nil); !errors.Is(err, rbac.ErrDenied) {
			t.Errorf("a place in a group handing sudo on %s: %v", name, err)
		}
	}
	if err := h.authz.ChangeMembers(ctx, lead, "t1", in("ops", hour), nil); err != nil {
		t.Fatalf("a place ending with the holding: %v", err)
	}
}

// onCall is a harness whose deny on w1 takes the permission removed from contractors, exempting
// those on call, and u, a contractor for good holding sudo and changing grants on c1 for good, on
// call until hour: it holds what the deny takes only until then. The catalog has granter, and what
// mutate adds.
func onCall(t *testing.T, removed rbac.Permission, mutate ...func(*rbac.Config)) (h *harness, u rbac.Subject, hour time.Time) {
	t.Helper()
	ctx := t.Context()
	h, guardian := guarded(t, append([]func(*rbac.Config){func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), granter) }}, mutate...)...)
	hour = h.now.Add(time.Hour)
	h.seed(t, grant(cluster.Scope(), "cluster.sudo", rbac.User, "u"), grant(cluster.Scope(), "cluster.granter", rbac.User, "u"))
	u = h.as(t, "u", "contractors")
	h.groups(t, "oncall")
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "oncall", Principal: u.Principal, ExpiresAt: hour}}); err != nil {
		t.Fatal(err)
	}
	if err := h.authz.SetDeny(ctx, guardian, workspace, rbac.Deny{
		ID: "on-call", Permissions: []rbac.Permission{removed},
		Principals: []rbac.Principal{groupOf("contractors")}, Exempt: []rbac.Principal{groupOf("oncall")},
	}); err != nil {
		t.Fatal(err)
	}
	return h, u, hour
}

// An actor exempt from a deny only while its place in an exempt group lasts holds what the deny
// removes until then, as through a grant ending then: it hands that on no longer, as a grant, an
// eligibility or what Grantable offers, and what it hands on until then ends as its exemption does.
func TestWhatAnExemptionUntilATimeSparesIsHandedOnNoLongerThanIt(t *testing.T) {
	h, u, hour := onCall(t, root)
	ctx := t.Context()
	v := h.as(t, "v")
	sudo := func(until time.Time) rbac.Change {
		return rbac.Change{Grant: []rbac.Binding{{Role: "cluster.sudo", Principal: v.Principal, ExpiresAt: until}}}
	}
	if !allowed(t, h, u, root, cluster) {
		t.Fatal("u should hold root while on call")
	}
	for name, until := range map[string]time.Time{"for good": {}, "past its end": hour.Add(time.Second)} {
		if err := h.authz.Apply(ctx, u, cluster, sudo(until)); !errors.Is(err, rbac.ErrDenied) {
			t.Errorf("sudo handed on %s: %v", name, err)
		}
	}
	if err := h.authz.SetEligibility(ctx, u, cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: v.Principal, MaxDuration: time.Minute}); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("sudo handed on as an eligibility: %v", err)
	}
	roles, err := h.authz.Grantable(ctx, u, cluster)
	offers := func(id rbac.Role) bool {
		return slices.ContainsFunc(roles, func(r rbac.RoleDefinition) bool { return r.ID == id })
	}
	if err != nil || offers("cluster.sudo") || !offers("cluster.login") {
		t.Errorf("Grantable offers what u may grant for good: %v, %v", roles, err)
	}
	// What the deny leaves, u hands on for good.
	if err := h.authz.Apply(ctx, u, cluster, rbac.Change{Grant: []rbac.Binding{{Role: "cluster.login", Principal: v.Principal}}}); err != nil {
		t.Errorf("login handed on for good: %v", err)
	}
	if err := h.authz.Apply(ctx, u, cluster, sudo(hour)); err != nil {
		t.Fatalf("sudo handed on until the exemption ends: %v", err)
	}
	h.now = hour
	if allowed(t, h, u, root, cluster) || allowed(t, h, v, root, cluster) {
		t.Fatal("what was handed on outlived the exemption")
	}
}

// Deciding how long an exemption from a deny without a condition spares what a change hands on
// takes no condition, so the change builds nothing for conditions to read, as it builds nothing
// where no deny binds the actor.
func TestAnExemptionNoConditionTakesPartInConvertsNoAttributes(t *testing.T) {
	h, u, hour := onCall(t, root)
	v := h.as(t, "v")
	ctx := rbac.WithRequest(t.Context(), map[string]any{"lookup": map[string]any{"a": "b"}})
	n := rbac.CountConversions(t)
	sudo := rbac.Change{Grant: []rbac.Binding{{Role: "cluster.sudo", Principal: v.Principal, ExpiresAt: hour}}}
	if err := h.authz.Apply(ctx, u, cluster, sudo); err != nil {
		t.Fatalf("sudo handed on until the exemption ends: %v", err)
	}
	if *n != 0 {
		t.Errorf("a change no condition takes part in built what conditions read %d times", *n)
	}
}

// Grants of one role in one change are each decided by whether the actor's exemption lasts until
// they end, however many share a decision: its end tells them apart as a grant's end does.
func TestGrantsInOneChangeAreEachDecidedByWhetherAnExemptionLastsUntilThen(t *testing.T) {
	h, u, hour := onCall(t, root)
	ctx := t.Context()
	var all, granted rbac.Change
	refused := 0
	for i, c := range []struct {
		until   time.Time
		granted bool
	}{{hour.Add(-time.Minute), true}, {hour, true}, {hour.Add(time.Second), false}, {time.Time{}, false}} {
		b := rbac.Binding{Role: "cluster.sudo", Principal: identity(fmt.Sprintf("p%d", i)), ExpiresAt: c.until}
		all.Grant = append(all.Grant, b)
		if c.granted {
			granted.Grant = append(granted.Grant, b)
		} else {
			refused++
		}
	}
	err := h.authz.Apply(ctx, u, cluster, all)
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok || len(joined.Unwrap()) != refused || !errors.Is(err, rbac.ErrDenied) {
		t.Fatalf("want %d of the grants refused, got %v", refused, err)
	}
	if err := h.authz.Apply(ctx, u, cluster, granted); err != nil {
		t.Fatalf("the grants ending by the exemption's end: %v", err)
	}
}

// What the deny removes is the power to change grants itself: the actor hands on a role giving it
// no longer than its exemption lasts, though it grants for good through it what it holds for good,
// as through any power it holds for a while.
func TestAPowerToChangeGrantsAnExemptionSparesIsHandedOnNoLongerThanIt(t *testing.T) {
	h, u, hour := onCall(t, grantC)
	ctx := t.Context()
	to := func(role rbac.Role, until time.Time) rbac.Change {
		return rbac.Change{Grant: []rbac.Binding{{Role: role, Principal: identity("v"), ExpiresAt: until}}}
	}
	if err := h.authz.Apply(ctx, u, cluster, to("cluster.admin", time.Time{})); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("the power to change grants handed on for good: %v", err)
	}
	if err := h.authz.Apply(ctx, u, cluster, to("cluster.admin", hour)); err != nil {
		t.Errorf("handed on until the exemption ends: %v", err)
	}
	if err := h.authz.Apply(ctx, u, cluster, to("cluster.sudo", time.Time{})); err != nil {
		t.Errorf("what u holds for good granted for good through it: %v", err)
	}
}

// An exemption lasts as the latest of the actor's paths to the keys exempting it: through a group
// nested in an exempt one, the place that nests it; through two exempt groups, the later's; and
// through the tenant's members, its membership. One that never ends, as by its identity or a place
// that doesn't, or that the deny's binding of the actor ends no later than, changes nothing.
func TestAnExemptionLastsAsTheLatestPathToWhatExemptsTheActor(t *testing.T) {
	public := rbac.RoleDefinition{ID: "cluster.public", Permissions: []rbac.Permission{view, login}, ResourceTypes: []string{"cluster"}, Public: true}
	h, guardian := guarded(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), granter, public) })
	ctx := t.Context()
	hour, later := h.now.Add(time.Hour), h.now.Add(3*time.Hour)
	h.groups(t, "oncall", "night", "inner")
	for _, id := range []string{"nested", "twice", "named", "permanent", "leaving"} {
		h.seed(t, grant(cluster.Scope(), "cluster.sudo", rbac.User, id), grant(cluster.Scope(), "cluster.granter", rbac.User, id))
	}
	h.as(t, "nested", "contractors", "inner")
	h.as(t, "twice", "contractors")
	h.as(t, "named", "contractors", "oncall")
	h.as(t, "permanent", "contractors")
	h.as(t, "leaving")
	h.join(t, "x")
	// member holds login through the public, and changes grants through its membership, which ends.
	h.seed(t, grant(cluster.Scope(), public.ID, rbac.Public, ""), grant(cluster.Scope(), "cluster.granter", rbac.User, "member"))
	if err := h.authz.SetMemberships(ctx, host, "t1", []rbac.Membership{{Principal: identity("member"), ExpiresAt: hour}}); err != nil {
		t.Fatal(err)
	}
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{
		{Group: "oncall", Principal: groupOf("inner"), ExpiresAt: hour},
		{Group: "oncall", Principal: identity("twice"), ExpiresAt: hour},
		{Group: "night", Principal: identity("twice"), ExpiresAt: later},
		{Group: "oncall", Principal: identity("named"), ExpiresAt: hour},
		{Group: "oncall", Principal: identity("permanent")},
		{Group: "contractors", Principal: identity("leaving"), ExpiresAt: hour},
		{Group: "oncall", Principal: identity("leaving"), ExpiresAt: later},
	}); err != nil {
		t.Fatal(err)
	}
	for _, d := range []rbac.Deny{
		{
			ID: "on-call", Permissions: []rbac.Permission{root}, Principals: []rbac.Principal{groupOf("contractors")},
			Exempt: []rbac.Principal{groupOf("oncall"), groupOf("night"), identity("named")},
		},
		{ID: "members-only", Permissions: []rbac.Permission{login}, Principals: []rbac.Principal{{Kind: rbac.Public}}, Exempt: []rbac.Principal{rbac.TenantMembers("t1")}},
	} {
		if err := h.authz.SetDeny(ctx, guardian, workspace, d); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		actor string
		role  rbac.Role
		ends  time.Time
	}{
		{"nested", "cluster.sudo", hour},
		{"twice", "cluster.sudo", later},
		{"member", public.ID, hour},
		{"named", "cluster.sudo", time.Time{}},
		{"permanent", "cluster.sudo", time.Time{}},
		{"leaving", "cluster.sudo", time.Time{}},
	} {
		actor := rbac.Subject{Principal: identity(c.actor)}
		to := func(until time.Time) rbac.Change {
			return rbac.Change{Grant: []rbac.Binding{{Role: c.role, Principal: identity("x"), ExpiresAt: until}}}
		}
		if c.ends.IsZero() {
			if err := h.authz.Apply(ctx, actor, cluster, to(time.Time{})); err != nil {
				t.Errorf("%s handing %s on for good: %v", c.actor, c.role, err)
			}
			continue
		}
		for name, until := range map[string]time.Time{"for good": {}, "past its end": c.ends.Add(time.Second)} {
			if err := h.authz.Apply(ctx, actor, cluster, to(until)); !errors.Is(err, rbac.ErrDenied) {
				t.Errorf("%s handing %s on %s: %v", c.actor, c.role, name, err)
			}
		}
		if err := h.authz.Apply(ctx, actor, cluster, to(c.ends)); err != nil {
			t.Errorf("%s handing %s on until its exemption ends: %v", c.actor, c.role, err)
		}
	}
}

// A place in a group gains what the group holds, which an actor exempt from a deny only until a
// time hands on no longer: a place lasting past then, or gaining an eligibility, is refused.
func TestChangingMembersHandsOnNoLongerThanTheActorIsExempt(t *testing.T) {
	h, u, hour := onCall(t, root, func(c *rbac.Config) { c.Catalog = append(c.Catalog, groupMembers) })
	ctx := t.Context()
	h.seed(t, grant(rbac.TenantRoot("t1"), groupMembers.ID, rbac.User, "u"), grant(cluster.Scope(), "cluster.sudo", rbac.Group, "ops"))
	h.groups(t, "standby")
	if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: groupOf("standby"), MaxDuration: time.Minute}); err != nil {
		t.Fatal(err)
	}
	h.join(t, "w")
	in := func(group string, until time.Time) []rbac.Member {
		return []rbac.Member{{Group: group, Principal: identity("w"), ExpiresAt: until}}
	}
	for name, add := range map[string][]rbac.Member{
		"for good":                     in("ops", time.Time{}),
		"past the exemption's end":     in("ops", hour.Add(time.Second)),
		"eligible, ending before then": in("standby", hour.Add(-time.Minute)),
	} {
		if err := h.authz.ChangeMembers(ctx, u, "t1", add, nil); !errors.Is(err, rbac.ErrDenied) {
			t.Errorf("a place in a group handing sudo on %s: %v", name, err)
		}
	}
	if err := h.authz.ChangeMembers(ctx, u, "t1", in("ops", hour), nil); err != nil {
		t.Fatalf("a place ending with the exemption: %v", err)
	}
}

// A change's actor that a deny on its path names, as one naming the public names every actor, has
// the end of its path to each of its groups, and whether a deny exempts it by each, read once for
// the statement: what reading its authority passes for the deny grows with its groups, not their
// square.
func TestAnActorsPathsToItsGroupsAreReadOnceForTheDeniesNamingIt(t *testing.T) {
	rowsOf := func(t *testing.T, groups int, named rbac.Principal) float64 {
		t.Helper()
		h, guardian := guarded(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), granter) })
		ctx := t.Context()
		h.seed(t, grant(cluster.Scope(), "cluster.admin", rbac.User, "u"))
		u := h.as(t, "u")
		for _, q := range []string{
			`INSERT INTO rbac_groups (tenant, id) SELECT 't1', 'g' || i FROM generate_series(1, $1::int) i`,
			`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id) SELECT 't1', 'g' || i, 'user', 'u' FROM generate_series(1, $1::int) i`,
		} {
			if _, err := h.pool.Exec(ctx, q, groups); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := h.pool.Exec(ctx, `ANALYZE rbac_groups, rbac_members`); err != nil {
			t.Fatal(err)
		}
		if err := h.authz.SetDeny(ctx, guardian, cluster, rbac.Deny{ID: "d", Permissions: []rbac.Permission{root}, Principals: []rbac.Principal{named}, Exempt: []rbac.Principal{groupOf("g1")}}); err != nil {
			t.Fatal(err)
		}
		tx, err := h.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		rec := &statementsKept{Tx: tx}
		if roles, err := h.authz.WithTx(rec).Grantable(ctx, u, cluster); err != nil || len(roles) == 0 {
			t.Fatalf("Grantable = %v, %v", roles, err)
		}
		return planRows(ctx, t, tx, rec.statements)
	}
	forTheDeny := func(groups int) float64 {
		return rowsOf(t, groups, rbac.Principal{Kind: rbac.Public}) - rowsOf(t, groups, identity("other"))
	}
	few, many := forTheDeny(100), forTheDeny(400)
	if many > 6*few {
		t.Errorf("reading the authority of an actor in 100 groups passed %.0f rows more for a deny naming it, and in 400, %.0f", few, many)
	}
}

// Each principal and exemption a deny names is looked up in an object of the keys its subject is
// bound or exempted by, built once for the statement, so a deny costs a check, Explain, Permissions
// and a change's read of its actor's authority, with when its exemption ends, a few comparisons for
// each key it names however many groups the subject is in: for a subject in 1,010 groups, the
// hundred denies the tenant can hold, each naming and exempting 256 principals, the subject's last,
// cost little more than as many naming and exempting the subject's alone, in a custom plan and a
// generic one. An overlap of arrays compared each key a deny names with every one of the subject's,
// which took seconds for each. The cost is spent inside one call for each deny, which no plan's
// counts of rows, loops or buffers show, so the two are timed: in turn, each first in every other
// round, the fastest of several runs of each, so what slows the database slows both.
func TestDeniesCostTheirKeysHoweverManyGroupsTheSubjectIsIn(t *testing.T) {
	ctx := t.Context()
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		// By how many principals each deny names and exempts, as many but the subject's.
		hs := map[int]*harness{}
		for _, others := range []int{0, 255} {
			h := setupOn(t, pgtest.Open(t, "jit=off&plan_cache_mode="+mode))
			h.seed(t, grant(cluster.Scope(), "cluster.admin", rbac.User, "u"))
			h.as(t, "u", "staff", "oncall")
			// The denies remove root, which u holds for good through staff, and exempt it through
			// oncall, whose place ends in an hour, so a change reads when that exemption ends.
			for _, q := range []struct {
				sql  string
				args []any
			}{
				{`UPDATE rbac_members SET expires_at = $1 WHERE tenant = 't1' AND group_id = 'oncall'`, []any{h.now.Add(time.Hour)}},
				{`INSERT INTO rbac_groups (tenant, id) SELECT 't1', 'g' || i FROM generate_series(1, 1010) i`, nil},
				{`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
				  SELECT 't1', 'g' || i, 'user', 'u' FROM generate_series(1, 10) i
				  UNION ALL SELECT 't1', 'g' || (10 + (i - 1) * 100 + j), 'group', 'g' || i FROM generate_series(1, 10) i, generate_series(1, 100) j`, nil},
				{`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
				  SELECT 't1', 'tenant', 't1', 'd' || i, ARRAY(SELECT 'group:other' || i || '_' || j FROM generate_series(1, $1) j) || 'group:staff'::text,
				    ARRAY(SELECT 'user:other' || i || '_' || j FROM generate_series(1, $1) j) || 'group:oncall'::text, '{cluster:root}'
				  FROM generate_series(1, 100) i`, []any{others}},
				{`ANALYZE rbac_groups, rbac_members, rbac_denies`, nil},
			} {
				if _, err := h.pool.Exec(ctx, q.sql, q.args...); err != nil {
					t.Fatal(err)
				}
			}
			hs[others] = h
		}
		u := rbac.Subject{Principal: identity("u")}
		calls := []struct {
			name string
			call func(*harness) error
		}{
			{"Authorize", func(h *harness) error { return h.authz.Authorize(ctx, u, root, cluster) }},
			{"Explain", func(h *harness) error {
				d, err := h.authz.Explain(ctx, u, root, cluster)
				if err == nil && !d.Allowed {
					err = fmt.Errorf("refused: %s", d.Reason)
				}
				return err
			}},
			{"Permissions", func(h *harness) error {
				ps, err := h.authz.Permissions(ctx, u, cluster)
				if err == nil && !slices.Contains(ps, root) {
					err = fmt.Errorf("permissions %v", ps)
				}
				return err
			}},
			{"Apply", func(h *harness) error {
				return h.authz.Apply(ctx, u, cluster, rbac.Change{Grant: []rbac.Binding{{Role: "cluster.login", Principal: identity("x")}}})
			}},
		}
		for _, c := range calls {
			took := map[int]time.Duration{}
			// Each shape runs first in every other round, so a stretch of load meets both alike.
			order := []int{0, 255}
			for range 7 {
				for _, others := range order {
					start := time.Now()
					if err := c.call(hs[others]); err != nil {
						t.Fatalf("%s with denies of %d principals: %v", c.name, others+1, err)
					}
					if d := time.Since(start); took[others] == 0 || d < took[others] {
						took[others] = d
					}
				}
				slices.Reverse(order)
			}
			if few, many := took[0], took[255]; many > 4*few+50*time.Millisecond {
				t.Errorf("under %s, for a subject in 1,010 groups, %s took %v with 100 denies of 1 principal and 1 exemption each, and %v of 256 and 256", mode, c.name, few, many)
			}
		}
	}
}

// Scopes a change to members reaches decide together where the actor holds the same grants on each
// and no deny tells them apart: one exempting it until a time on one's path does, so what the
// change hands on there is decided there.
func TestAScopeADenyExemptsTheActorOnUntilATimeIsDecidedApart(t *testing.T) {
	h, u, _ := onCall(t, root, func(c *rbac.Config) { c.Catalog = append(c.Catalog, groupMembers) })
	ctx := t.Context()
	// u holds the same on the paths of a, under the tenant alone, and of c1, under the deny.
	a := rbac.Scope{Type: "cluster", ID: "a"}
	h.seed(t, grant(rbac.TenantRoot("t1"), groupMembers.ID, rbac.User, "u"), grant(rbac.TenantRoot("t1"), "cluster.admin", rbac.User, "u"),
		grant(a, "cluster.sudo", rbac.Group, "crew"), grant(cluster.Scope(), "cluster.sudo", rbac.Group, "crew"))
	if _, err := h.pool.Exec(ctx, `DELETE FROM rbac_grants WHERE tenant = 't1' AND scope = 'cluster:c1' AND principal = 'user:u'`); err != nil {
		t.Fatal(err)
	}
	h.join(t, "w")
	join := []rbac.Member{{Group: "crew", Principal: identity("w")}}
	if err := h.authz.ChangeMembers(ctx, u, "t1", join, nil); !errors.Is(err, rbac.ErrDenied) {
		t.Fatalf("a place handing sudo on for good on c1 too: %v", err)
	}
	if _, err := h.pool.Exec(ctx, `DELETE FROM rbac_grants WHERE tenant = 't1' AND scope = 'cluster:c1' AND principal = 'group:crew'`); err != nil {
		t.Fatal(err)
	}
	if err := h.authz.ChangeMembers(ctx, u, "t1", join, nil); err != nil {
		t.Fatalf("a place handing sudo on for good on a alone: %v", err)
	}
}

// The deny an actor is exempt from until a time is decided as one binding it is, as of the change:
// where its condition holds, it bounds what the actor hands on, and where it doesn't, as one reading
// the resource's attributes that holds on others, or request.time that holds only later, it
// doesn't, as one binding the actor wouldn't then stop it.
func TestAnExemptionFromAConditionalDenyBoundsWhereTheConditionHolds(t *testing.T) {
	h, u, hour := onCall(t, root)
	ctx := t.Context()
	guardian := rbac.Subject{Principal: identity("guardian")}
	at := func(t time.Time) string { return `timestamp("` + t.Format(time.RFC3339) + `")` }
	for _, c := range []struct {
		name, condition string
		bounds          bool
	}{
		{"of the resource", `resource.attributes.env == "prod"`, true},
		{"of another resource", `resource.attributes.env == "dev"`, false},
		{"of the time", `request.time < ` + at(hour.Add(time.Hour)), true},
		{"of a later time", `request.time > ` + at(hour.Add(time.Hour)), false},
	} {
		if err := h.authz.SetDeny(ctx, guardian, workspace, rbac.Deny{
			ID: "on-call", Permissions: []rbac.Permission{root}, Condition: rbac.Condition{Expression: c.condition},
			Principals: []rbac.Principal{groupOf("contractors")}, Exempt: []rbac.Principal{groupOf("oncall")},
		}); err != nil {
			t.Fatal(err)
		}
		prod := cluster
		prod.Attributes = map[string]any{"env": "prod"}
		err := h.authz.Apply(ctx, u, prod, rbac.Change{Grant: []rbac.Binding{{Role: "cluster.sudo", Principal: identity("v")}}})
		if bounded := errors.Is(err, rbac.ErrDenied); bounded != c.bounds || !bounded && err != nil {
			t.Errorf("a deny whose condition is %s, sudo handed on for good: %v", c.name, err)
		}
	}
}

// A definition never ends, so a definer exempt from a deny only until a time defines no role giving
// what the deny removes, as one on the tenant does wherever the role is granted; nor widens one to
// give it that is granted under a deny below the tenant, or listed by one granted there. Deleting
// one hands nothing on. Exempt for good, it defines and widens them.
func TestDefiningARoleNeedsAnExemptionFromADenyHeldForGood(t *testing.T) {
	for _, where := range []string{"on the tenant", "granted below it", "listed below it"} {
		for _, expiring := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, exempt until a time %t", where, expiring), func(t *testing.T) {
				h, guardian := guarded(t)
				ctx := t.Context()
				x, r := definer(t, h)
				h.as(t, "x", "contractors")
				h.groups(t, "oncall")
				place := rbac.Member{Group: "oncall", Principal: x.Principal}
				if expiring {
					place.ExpiresAt = h.now.Add(time.Hour)
				}
				if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{place}); err != nil {
					t.Fatal(err)
				}
				denied := workspace
				if where == "on the tenant" {
					denied = tenantT1
				}
				if err := h.authz.SetDeny(ctx, guardian, denied, rbac.Deny{
					ID: "on-call", Permissions: []rbac.Permission{root},
					Principals: []rbac.Principal{groupOf("contractors")}, Exempt: []rbac.Principal{groupOf("oncall")},
				}); err != nil {
					t.Fatal(err)
				}
				y := h.as(t, "y")
				wider := r
				wider.Permissions = []rbac.Permission{view, root}
				switch where {
				case "on the tenant":
					wider.ID = "custom.root"
				case "granted below it":
					// On a, outside the workspace, x holds what it does on c1, under it.
					h.seed(t, grant(rbac.Scope{Type: "cluster", ID: "a"}, r.ID, rbac.User, "y"), grant(cluster.Scope(), r.ID, rbac.User, "y"))
				case "listed below it":
					h.seed(t, grant(workspace.Scope(), listing(t, h, x, r).ID, rbac.User, "y"))
				}
				err := h.authz.SetRole(ctx, x, "t1", wider)
				if expiring && !errors.Is(err, rbac.ErrDenied) || !expiring && err != nil {
					t.Fatalf("defining a role giving root: %v", err)
				}
				if where == "granted below it" {
					if allowed(t, h, y, root, cluster) == expiring {
						t.Errorf("y holds root on c1: %t", !expiring)
					}
					if err := h.authz.DeleteRole(ctx, x, "t1", r.ID); err != nil {
						t.Errorf("deleting the role: %v", err)
					}
				}
			})
		}
	}
}

// Narrowing or deleting a role hands nothing on, so a deny below the tenant that exempts its definer
// only until a time has the host asked about none of the scopes the role is granted on, as one
// exempting it for good doesn't; widening it does.
func TestTakingAccessFromARoleAsksTheHostNothingOfAnExemptionUntilATime(t *testing.T) {
	var asked []rbac.Scope
	h, guardian := guarded(t, func(c *rbac.Config) {
		of := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			asked = append(asked, s)
			return of(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	x, r := definer(t, h)
	h.as(t, "x", "contractors")
	h.groups(t, "oncall")
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "oncall", Principal: x.Principal, ExpiresAt: h.now.Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	logs := r
	logs.Permissions = []rbac.Permission{view, login}
	if err := h.authz.SetRole(ctx, x, "t1", logs); err != nil {
		t.Fatal(err)
	}
	if err := h.authz.SetDeny(ctx, guardian, workspace, rbac.Deny{
		ID: "on-call", Permissions: []rbac.Permission{root},
		Principals: []rbac.Principal{groupOf("contractors")}, Exempt: []rbac.Principal{groupOf("oncall")},
	}); err != nil {
		t.Fatal(err)
	}
	h.seed(t, grant(cluster.Scope(), r.ID, rbac.User, "y"))
	asked = nil
	if err := h.authz.SetRole(ctx, x, "t1", r); err != nil || len(asked) > 0 {
		t.Errorf("narrowing the role asked about %v: %v", asked, err)
	}
	wider := r
	wider.Permissions = []rbac.Permission{view, root}
	if err := h.authz.SetRole(ctx, x, "t1", wider); !errors.Is(err, rbac.ErrDenied) || !slices.Contains(asked, cluster.Scope()) {
		t.Errorf("widening the role asked about %v: %v", asked, err)
	}
	asked = nil
	if err := h.authz.DeleteRole(ctx, x, "t1", r.ID); err != nil || len(asked) > 0 {
		t.Errorf("deleting the role asked about %v: %v", asked, err)
	}
}

// meanwhileAsked is a harness whose host runs meanwhile, once, the first time it is asked about a
// grant made as via, as another change committing between a change's checks and its transaction.
func meanwhileAsked(t *testing.T, via rbac.Via, meanwhile *func(context.Context) error) *harness {
	t.Helper()
	return grouped(t, func(c *rbac.Config) {
		validate := c.ValidateGrant
		c.ValidateGrant = func(ctx context.Context, q rbac.DB, in rbac.GrantInput) error {
			if do := *meanwhile; do != nil && in.Via == via {
				*meanwhile = nil
				if err := do(ctx); err != nil {
					return err
				}
			}
			return validate(ctx, q, in)
		}
	})
}

// Scopes a change to members reaches decide together where the actor holds the same grants on
// each, and one whose grants changed meanwhile decides apart under the locks: with no constraints
// to ask, nothing it checks there was missed before the transaction, so the change goes through.
func TestAScopeDecidedApartUnderTheLocksIsNoConflict(t *testing.T) {
	var meanwhile func(context.Context) error
	h := meanwhileAsked(t, rbac.ViaMembership, &meanwhile)
	ctx := t.Context()
	a, b := rbac.Scope{Type: "cluster", ID: "a"}, rbac.Scope{Type: "cluster", ID: "b"}
	h.seed(t, grant(rbac.TenantRoot("t1"), "cluster.admin", rbac.User, "lead"), grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "lead"),
		grant(a, "cluster.login", rbac.Group, "crew"), grant(b, "cluster.login", rbac.Group, "crew"))
	h.join(t, "u")
	meanwhile = func(ctx context.Context) error {
		return h.authz.Import(ctx, host, "t1", []rbac.Grant{grant(b, "cluster.login", rbac.User, "lead")})
	}
	if err := h.authz.ChangeMembers(ctx, h.as(t, "lead"), "t1", []rbac.Member{{Group: "crew", Principal: identity("u")}}, nil); err != nil {
		t.Fatalf("a member gaining what crew holds, once the actor's grants on one scope changed meanwhile: %v", err)
	}
	if meanwhile != nil {
		t.Fatal("lead should have been granted on b meanwhile")
	}
}

func TestAGrantToAGroupAMemberJoinedWhileTheHostWasAskedIsTriedAgain(t *testing.T) {
	var meanwhile func(context.Context) error
	h := meanwhileAsked(t, rbac.ViaApply, &meanwhile)
	ctx := t.Context()
	if err := h.authz.ImportGroups(ctx, host, "t1", []rbac.GroupDefinition{{ID: "ops"}}); err != nil {
		t.Fatal(err)
	}
	h.join(t, "g1")
	meanwhile = func(ctx context.Context) error {
		return h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "ops", Principal: identity("g1")}})
	}
	sudo := rbac.Change{Grant: []rbac.Binding{{Role: "cluster.sudo", Principal: groupOf("ops")}}}
	if err := h.authz.Apply(ctx, h.as(t, "owner"), cluster, sudo); !errors.Is(err, rbac.ErrConflict) {
		t.Fatalf("a grant to a group that gained a member while the host was asked: %v", err)
	}
	if err := h.authz.Apply(ctx, h.as(t, "owner"), cluster, sudo); err != nil {
		t.Fatalf("tried again: %v", err)
	}
}

func TestAGrantToAnIdentityThatLeftWhileTheHostWasAskedIsTriedAgain(t *testing.T) {
	var meanwhile func(context.Context) error
	h := meanwhileAsked(t, rbac.ViaApply, &meanwhile)
	ctx := t.Context()
	h.join(t, "u")
	meanwhile = func(ctx context.Context) error { return h.authz.DeletePrincipal(ctx, host, "t1", identity("u")) }
	sudo := rbac.Change{Grant: []rbac.Binding{{Role: "cluster.sudo", Principal: identity("u")}}}
	if err := h.authz.Apply(ctx, h.as(t, "owner"), cluster, sudo); !errors.Is(err, rbac.ErrConflict) {
		t.Fatalf("a grant to an identity that left while the host was asked: %v", err)
	}
	if got, err := h.authz.Grants(ctx, "t1", rbac.GrantFilter{Principals: []rbac.Principal{identity("u")}}); err != nil || len(got) != 0 {
		t.Fatalf("Grants = %+v, %v", got, err)
	}
}

func TestDeleteExpiredRunsAtReadCommitted(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	tx, err := h.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := h.authz.WithTx(tx).DeleteExpired(ctx); err == nil {
		t.Fatal("DeleteExpired at REPEATABLE READ")
	}
}

func TestTheHostTakingAGroupOverRemovesTheMembersATenantPutInIt(t *testing.T) {
	h := grouped(t, func(c *rbac.Config) { c.Sources = []string{"directory"} })
	ctx := t.Context()
	if err := h.authz.SetGroup(ctx, h.as(t, "groups"), "t1", rbac.GroupDefinition{ID: "dir-admins"}); err != nil {
		t.Fatal(err)
	}
	manager := h.as(t, "manager")
	// It holds nothing yet, so a tenant's manager may add itself.
	if err := h.authz.ChangeMembers(ctx, manager, "t1", []rbac.Member{{Group: "dir-admins", Principal: manager.Principal}}, nil); err != nil {
		t.Fatal(err)
	}
	h.events = nil
	if err := h.authz.ImportGroups(ctx, host, "t1", []rbac.GroupDefinition{{ID: "dir-admins", Source: "directory"}}); err != nil {
		t.Fatal(err)
	}
	if len(h.events) != 1 || len(h.events[0].Left) != 1 {
		t.Fatalf("events = %+v", h.events)
	}
	if got, err := h.authz.Members(ctx, "t1", "dir-admins"); err != nil || len(got) != 0 {
		t.Fatalf("Members = %+v, %v", got, err)
	}
}

func TestChangingMembersOfALabeledGroupNeedsItsLabel(t *testing.T) {
	crew := rbac.Resource{Tenant: "t1", Type: rbac.GroupScope, ID: "crew", Labels: rbac.Label{"level": {"high"}}}
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), groupMembers)
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s == crew.Scope() {
				return crew, nil
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	h.groups(t, "crew")
	h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "admin"))
	h.join(t, "u")
	admin := h.as(t, "admin")
	add := []rbac.Member{{Group: "crew", Principal: identity("u")}}
	if err := h.authz.ChangeMembers(ctx, admin, "t1", add, nil); !errors.Is(err, rbac.ErrDenied) {
		t.Fatalf("changing a labeled group's members without its label: %v", err)
	}
	h.hold(t, "admin", "level:high")
	if err := h.authz.ChangeMembers(ctx, admin, "t1", add, nil); err != nil {
		t.Fatalf("with its label: %v", err)
	}
}

func TestManagingALabeledGroupNeedsItsLabel(t *testing.T) {
	high := rbac.Label{"level": {"high"}}
	var meanwhile func(context.Context) error
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), groupMembers,
			rbac.RoleDefinition{ID: "tenant.groups", Permissions: []rbac.Permission{rbac.ManageGroups}, ResourceTypes: []string{rbac.TenantScope}})
		resourceOf := c.ResourceOf
		// The groups whose ids start with "vault", made or not, the host labels.
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s.Type == rbac.GroupScope && strings.HasPrefix(s.ID, "vault") {
				return rbac.Resource{Tenant: tenant, Type: s.Type, ID: s.ID, Labels: high}, nil
			}
			return resourceOf(ctx, tenant, s)
		}
		// Asked about the actor's clearance, before the change's transaction, the host revokes it.
		c.Constraints = []rbac.Constraint{{Name: "meanwhile", Deny: func(ctx context.Context, _ rbac.DB, in rbac.ConstraintInput) (bool, error) {
			if do := meanwhile; do != nil && in.Permission == "level:high" {
				meanwhile = nil
				return false, do(ctx)
			}
			return false, nil
		}}}
	})
	ctx := t.Context()
	h.groups(t, "vault", "plain")
	h.join(t, "u")
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "vault", Principal: identity("u")}}); err != nil {
		t.Fatal(err)
	}
	h.seed(t, grant(rbac.TenantRoot("t1"), "tenant.groups", rbac.User, "admin"), grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "admin"))
	admin := h.as(t, "admin")
	// As changing its members needs its label, so do renaming it, deleting it with them, and making it.
	if err := h.authz.ChangeMembers(ctx, admin, "t1", nil, []rbac.Member{{Group: "vault", Principal: identity("u")}}); !errors.Is(err, rbac.ErrDenied) {
		t.Fatalf("removing a labeled group's member without its label: %v", err)
	}
	if err := h.authz.SetGroup(ctx, admin, "t1", rbac.GroupDefinition{ID: "vault", Name: "renamed"}); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("renaming a labeled group without its label: %v", err)
	}
	if err := h.authz.DeleteGroup(ctx, admin, "t1", "vault"); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("deleting a labeled group without its label: %v", err)
	}
	if err := h.authz.SetGroup(ctx, admin, "t1", rbac.GroupDefinition{ID: "vault-new"}); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("making a group the host labels without its label: %v", err)
	}
	if err := h.authz.SetGroup(ctx, admin, "t1", rbac.GroupDefinition{ID: "plain", Name: "renamed"}); err != nil {
		t.Errorf("renaming an unlabeled group: %v", err)
	}
	if err := h.authz.DeleteGroup(ctx, admin, "t1", "plain"); err != nil {
		t.Errorf("deleting an unlabeled group: %v", err)
	}
	if of, err := h.authz.GroupsOf(ctx, "t1", identity("u")); err != nil || !slices.Equal(of, []string{"vault"}) {
		t.Fatalf("GroupsOf = %v, %v", of, err)
	}
	// With it, each is checked again under the change's locks.
	h.hold(t, "admin", "level:high")
	for name, change := range map[string]func() error{
		"SetGroup": func() error {
			return h.authz.SetGroup(ctx, admin, "t1", rbac.GroupDefinition{ID: "vault", Name: "renamed"})
		},
		"DeleteGroup": func() error { return h.authz.DeleteGroup(ctx, admin, "t1", "vault") },
	} {
		meanwhile = func(ctx context.Context) error {
			return h.authz.DeleteGrants(ctx, host, "t1", []rbac.Grant{grant(rbac.TenantRoot("t1"), "level.high", rbac.User, "admin")})
		}
		if err := change(); !errors.Is(err, rbac.ErrDenied) {
			t.Errorf("%s once the actor lost the group's label meanwhile: %v", name, err)
		}
		if meanwhile != nil {
			t.Fatalf("%s: the clearance should have been revoked meanwhile", name)
		}
		h.hold(t, "admin", "level:high")
	}
	if err := h.authz.SetGroup(ctx, admin, "t1", rbac.GroupDefinition{ID: "vault", Name: "renamed"}); err != nil {
		t.Errorf("renaming a labeled group with its label: %v", err)
	}
	if err := h.authz.ChangeMembers(ctx, admin, "t1", nil, []rbac.Member{{Group: "vault", Principal: identity("u")}}); err != nil {
		t.Fatal(err)
	}
	if err := h.authz.DeleteGroup(ctx, admin, "t1", "vault"); err != nil {
		t.Errorf("deleting a labeled group with its label: %v", err)
	}
}

// A change reads the actor's label values once before its transaction and once in it, however many
// labels it checks: managing a labeled group in a labeled tenant reads them no more than managing
// an unlabeled one.
func TestManagingALabeledGroupReadsTheActorsLabelValuesOnce(t *testing.T) {
	high := rbac.Label{"level": {"high"}}
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog),
			rbac.RoleDefinition{ID: "tenant.groups", Permissions: []rbac.Permission{rbac.ManageGroups}, ResourceTypes: []string{rbac.TenantScope}})
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s == rbac.TenantRoot("t1") || s == (rbac.Scope{Type: rbac.GroupScope, ID: "vault"}) {
				return rbac.Resource{Tenant: tenant, Type: s.Type, ID: s.ID, Labels: high}, nil
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	h.seed(t, grant(rbac.TenantRoot("t1"), "tenant.groups", rbac.User, "admin"))
	admin := h.as(t, "admin")
	h.hold(t, "admin", "level:high")
	reads := 0
	rbac.SetReadingRoles(t, func() { reads++ })
	count := func(id string) int {
		t.Helper()
		reads = 0
		if err := h.authz.SetGroup(ctx, admin, "t1", rbac.GroupDefinition{ID: id}); err != nil {
			t.Fatal(err)
		}
		return reads
	}
	if plain, vault := count("plain"), count("vault"); vault != plain {
		t.Errorf("making an unlabeled group read the actor's grants %d times, and a labeled one %d", plain, vault)
	}
}

// Deleting a group that doesn't exist does nothing, and has no label to ask the host for; one made
// while the deletion waits for its locks, whose label it didn't read, is tried again.
func TestDeletingAMissingGroupAsksTheHostNothing(t *testing.T) {
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog),
			rbac.RoleDefinition{ID: "tenant.groups", Permissions: []rbac.Permission{rbac.ManageGroups}, ResourceTypes: []string{rbac.TenantScope}})
		resourceOf := c.ResourceOf
		// The host knows only the groups it made.
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s.Type == rbac.GroupScope {
				return rbac.Resource{}, fmt.Errorf("the host has no group %q", s.ID)
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	h.seed(t, grant(rbac.TenantRoot("t1"), "tenant.groups", rbac.User, "admin"))
	admin := h.as(t, "admin")
	if err := h.authz.DeleteGroup(ctx, admin, "t1", "missing"); err != nil {
		t.Fatalf("deleting a group that doesn't exist: %v", err)
	}
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := h.authz.WithTx(tx).ImportGroups(ctx, host, "t1", []rbac.GroupDefinition{{ID: "missing"}}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.authz.DeleteGroup(ctx, admin, "t1", "missing") }()
	commitOnceWaitedOn(t, h, tx, done)
	if err := <-done; !errors.Is(err, rbac.ErrConflict) {
		t.Fatalf("deleting a group made while the deletion waited: %v", err)
	}
	if got, err := h.authz.Groups(ctx, "t1"); err != nil || len(got) != 1 {
		t.Fatalf("Groups = %+v, %v", got, err)
	}
}

// Without declared labels no group's label is read, so a group made while a deletion waits for its
// locks has nothing unchecked to try again for: it is deleted.
func TestDeletingAGroupMadeMeanwhileWithoutLabelsDeletesIt(t *testing.T) {
	h := grouped(t)
	ctx := t.Context()
	manager := h.as(t, "groups")
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := h.authz.WithTx(tx).ImportGroups(ctx, host, "t1", []rbac.GroupDefinition{{ID: "fresh"}}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.authz.DeleteGroup(ctx, manager, "t1", "fresh") }()
	commitOnceWaitedOn(t, h, tx, done)
	if err := <-done; err != nil {
		t.Fatalf("deleting a group made while the deletion waited: %v", err)
	}
	if got, err := h.authz.Groups(ctx, "t1"); err != nil || slices.ContainsFunc(got, func(g rbac.GroupDefinition) bool { return g.ID == "fresh" }) {
		t.Fatalf("Groups = %+v, %v", got, err)
	}
}

func TestRemovingAMemberNeedsTheLabelOfWhereItsGroupsHoldAccess(t *testing.T) {
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), groupMembers)
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s == secret.Scope() {
				return secret, nil
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	// Groups holding a grant, an eligibility and an approval on the labeled cluster, one a deny there
	// exempts, one in the first, and one holding access only elsewhere.
	h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "admin"),
		grant(secret.Scope(), "cluster.login", rbac.Group, "crew"), grant(workspace.Scope(), "workspace.admin", rbac.Group, "plain"))
	h.groups(t, "eligible", "approvers", "exempt", "inner")
	for _, q := range []string{
		`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
		 VALUES ('t1', 'cluster', 'c1', 'group', 'eligible', 'cluster.login', 3600, '{}'),
		   ('t1', 'cluster', 'c1', 'user', 'x', 'cluster.login', 3600, '{group:approvers}')`,
		`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
		 VALUES ('t1', 'cluster', 'c1', 'd', '{members:t1}', '{group:exempt}', '{cluster:root}')`,
	} {
		if _, err := h.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	h.join(t, "u")
	labeledGroups := []string{"crew", "eligible", "approvers", "exempt", "inner"}
	var members []rbac.Member
	for _, g := range append(labeledGroups, "plain") {
		members = append(members, rbac.Member{Group: g, Principal: identity("u")})
	}
	if err := h.authz.ImportMembers(ctx, host, "t1", append(members, rbac.Member{Group: "crew", Principal: groupOf("inner")})); err != nil {
		t.Fatal(err)
	}
	admin := h.as(t, "admin")
	remove := func(group string) error {
		return h.authz.ChangeMembers(ctx, admin, "t1", nil, []rbac.Member{{Group: group, Principal: identity("u")}})
	}
	for _, g := range labeledGroups {
		if err := remove(g); !errors.Is(err, rbac.ErrDenied) {
			t.Errorf("removing a member of %s without the cluster's label: %v", g, err)
		}
	}
	sooner := []rbac.Member{{Group: "crew", Principal: identity("u"), ExpiresAt: h.now.Add(time.Minute)}}
	if err := h.authz.ChangeMembers(ctx, admin, "t1", sooner, nil); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("ending a place in crew sooner without the cluster's label: %v", err)
	}
	if err := remove("plain"); err != nil {
		t.Errorf("removing a member of a group holding access only on unlabeled scopes: %v", err)
	}
	h.hold(t, "admin", "level:high")
	for _, g := range labeledGroups {
		if err := remove(g); err != nil {
			t.Errorf("removing a member of %s with the cluster's label: %v", g, err)
		}
	}
}

// Joining a group a deny on a labeled scope names, or one in it, binds the member there, as leaving
// one it exempts does: either takes access away, which the scope's label refuses the actor, as for
// a revoke there. So do nesting a group in one, and making a place in one last longer.
func TestJoiningAGroupADenyNamesNeedsTheLabelOfItsScope(t *testing.T) {
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), groupMembers)
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s == secret.Scope() {
				return secret, nil
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "admin"), grant(secret.Scope(), "cluster.login", rbac.User, "u"))
	h.hold(t, "u", "level:high")
	h.groups(t, "named", "inner", "team", "fresh", "plain")
	// A deny on the labeled cluster names named, which inner is in; one on the unlabeled workspace
	// names plain.
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
		VALUES ('t1', 'cluster', 'c1', 'd', '{group:named}', '{}', '{cluster:login}'),
		  ('t1', 'workspace', 'w1', 'd', '{group:plain}', '{}', '{cluster:root}')`); err != nil {
		t.Fatal(err)
	}
	h.join(t, "u", "w")
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{
		{Group: "named", Principal: groupOf("inner")},
		{Group: "team", Principal: identity("u")},
		{Group: "named", Principal: identity("w"), ExpiresAt: h.now.Add(time.Minute)},
	}); err != nil {
		t.Fatal(err)
	}
	admin := h.as(t, "admin")
	u := rbac.Subject{Principal: identity("u")}
	for what, add := range map[string][]rbac.Member{
		"joining a group a deny names":        {{Group: "named", Principal: u.Principal}},
		"joining a group in one":              {{Group: "inner", Principal: u.Principal}},
		"nesting a group in one":              {{Group: "named", Principal: groupOf("team")}},
		"nesting a group and joining it":      {{Group: "inner", Principal: groupOf("fresh")}, {Group: "fresh", Principal: u.Principal}},
		"making a place in one last longer":   {{Group: "named", Principal: identity("w"), ExpiresAt: h.now.Add(time.Hour)}},
		"making a place in one last for good": {{Group: "named", Principal: identity("w")}},
	} {
		if err := h.authz.ChangeMembers(ctx, admin, "t1", add, nil); !errors.Is(err, rbac.ErrDenied) {
			t.Errorf("%s without the cluster's label: %v", what, err)
		}
	}
	if !allowed(t, h, u, login, secret) {
		t.Fatal("u should still log in to the labeled cluster")
	}
	if err := h.authz.ChangeMembers(ctx, admin, "t1", []rbac.Member{{Group: "plain", Principal: u.Principal}}, nil); err != nil {
		t.Errorf("joining a group a deny on an unlabeled scope names: %v", err)
	}
	h.hold(t, "admin", "level:high")
	if err := h.authz.ChangeMembers(ctx, admin, "t1", []rbac.Member{{Group: "named", Principal: u.Principal}}, nil); err != nil {
		t.Fatalf("joining a group a deny names with the cluster's label: %v", err)
	}
	if allowed(t, h, u, login, secret) {
		t.Error("the deny should bind u once it joined the group it names")
	}
}

// A join is tried again when, while the scopes it reaches are read from the host, a deny on a
// labeled scope comes to name the group, whose label it didn't check.
func TestADenyNamingAGroupSetWhileAJoinIsCheckedIsTriedAgain(t *testing.T) {
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	var meanwhile func(ctx context.Context) error
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), groupMembers)
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if do := meanwhile; do != nil && s == workspace.Scope() {
				meanwhile = nil
				if err := do(ctx); err != nil {
					return rbac.Resource{}, err
				}
			}
			if s == secret.Scope() {
				return secret, nil
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "admin"))
	h.groups(t, "crew")
	// A deny on the unlabeled workspace names crew, so the join asks the host about it.
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
		VALUES ('t1', 'workspace', 'w1', 'd', '{group:crew}', '{}', '{cluster:root}')`); err != nil {
		t.Fatal(err)
	}
	h.join(t, "u")
	meanwhile = func(ctx context.Context) error {
		_, err := h.pool.Exec(ctx, `INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
			VALUES ('t1', 'cluster', 'c1', 'd', '{group:crew}', '{}', '{cluster:login}')`)
		return err
	}
	if err := h.authz.ChangeMembers(ctx, h.as(t, "admin"), "t1", []rbac.Member{{Group: "crew", Principal: identity("u")}}, nil); !errors.Is(err, rbac.ErrConflict) {
		t.Fatalf("a join to a group a deny on a labeled scope came to name meanwhile: %v", err)
	}
	if meanwhile != nil {
		t.Fatal("a deny on the cluster should have named crew meanwhile")
	}
}

// An activation rests on its holder's place in the group of the eligibility it was made through,
// or in one in it, and outlasts the eligibility's deletion: a change to members ending it on a
// labeled scope, by removing the holder, ending its place sooner, or taking a group it is in out of
// another, is checked by the scope's label, as a revoke of it there is. Another member leaving the
// group takes nothing away there, and isn't.
func TestLeavingAGroupNeedsTheLabelOfWhereActivationsMadeThroughItAre(t *testing.T) {
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	for what, c := range map[string]struct {
		// places are u's, and through is the group whose eligibility on the cluster u activates by.
		places  []rbac.Member
		through string
		leaving rbac.Member
		sooner  bool
	}{
		"removing its holder": {
			places: []rbac.Member{{Group: "crew", Principal: identity("u")}}, through: "crew",
			leaving: rbac.Member{Group: "crew", Principal: identity("u")},
		},
		"ending its holder's place sooner": {
			places: []rbac.Member{{Group: "crew", Principal: identity("u")}}, through: "crew",
			leaving: rbac.Member{Group: "crew", Principal: identity("u")}, sooner: true,
		},
		"removing a group its holder is in": {
			places: []rbac.Member{{Group: "inner", Principal: identity("u")}, {Group: "crew", Principal: groupOf("inner")}}, through: "crew",
			leaving: rbac.Member{Group: "crew", Principal: groupOf("inner")},
		},
		"removing its holder's group from one above": {
			places: []rbac.Member{{Group: "crew", Principal: identity("u")}, {Group: "outer", Principal: groupOf("crew")}}, through: "outer",
			leaving: rbac.Member{Group: "outer", Principal: groupOf("crew")},
		},
	} {
		t.Run(what, func(t *testing.T) {
			h := labeled(t, func(c *rbac.Config) {
				c.Catalog = append(slices.Clone(c.Catalog), groupMembers)
				resourceOf := c.ResourceOf
				c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
					if s == secret.Scope() {
						return secret, nil
					}
					return resourceOf(ctx, tenant, s)
				}
			})
			ctx := t.Context()
			h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "admin"))
			h.hold(t, "owner", "level:high")
			h.hold(t, "u", "level:high")
			h.groups(t, "crew", "inner", "outer")
			h.join(t, "u", "v")
			if err := h.authz.ImportMembers(ctx, host, "t1", append(c.places, rbac.Member{Group: "crew", Principal: identity("v")})); err != nil {
				t.Fatal(err)
			}
			owner := h.as(t, "owner")
			if err := h.authz.SetEligibility(ctx, owner, secret, rbac.Eligibility{Role: "cluster.sudo", Principal: groupOf(c.through), MaxDuration: 8 * time.Hour}); err != nil {
				t.Fatal(err)
			}
			u := rbac.Subject{Principal: identity("u")}
			if _, err := h.authz.Activate(ctx, u, secret, rbac.Activation{Role: "cluster.sudo", Duration: 8 * time.Hour, Justification: "INC-1"}); err != nil {
				t.Fatal(err)
			}
			if err := h.authz.DeleteEligibility(ctx, owner, secret, "cluster.sudo", groupOf(c.through)); err != nil {
				t.Fatal(err)
			}
			admin := h.as(t, "admin")
			change := func() error {
				if c.sooner {
					m := c.leaving
					m.ExpiresAt = h.now.Add(time.Minute)
					return h.authz.ChangeMembers(ctx, admin, "t1", []rbac.Member{m}, nil)
				}
				return h.authz.ChangeMembers(ctx, admin, "t1", nil, []rbac.Member{c.leaving})
			}
			if err := change(); !errors.Is(err, rbac.ErrDenied) {
				t.Fatalf("without the cluster's label: %v", err)
			}
			if !allowed(t, h, u, root, secret) {
				t.Fatal("u's activation should still give it root on the cluster")
			}
			if err := h.authz.ChangeMembers(ctx, admin, "t1", nil, []rbac.Member{{Group: "crew", Principal: identity("v")}}); err != nil {
				t.Errorf("removing a member holding no activation there: %v", err)
			}
			h.hold(t, "admin", "level:high")
			h.events = nil
			if err := change(); err != nil {
				t.Fatalf("with the cluster's label: %v", err)
			}
			if e := lastEvent(t, h); len(e.Revoked)+len(e.Shortened) != 1 {
				t.Errorf("the change ended or cut short %d activations and %d grants", len(e.Shortened), len(e.Revoked))
			}
		})
	}
}

// A removal is tried again when, while the scopes it reaches are read from the host, an activation
// on a labeled scope comes to rest on the place it ends, whose label it didn't check.
func TestAnActivationMadeWhileARemovalIsCheckedIsTriedAgain(t *testing.T) {
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	var meanwhile func(ctx context.Context) error
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), groupMembers)
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if do := meanwhile; do != nil && s == workspace.Scope() {
				meanwhile = nil
				if err := do(ctx); err != nil {
					return rbac.Resource{}, err
				}
			}
			if s == secret.Scope() {
				return secret, nil
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "admin"), grant(workspace.Scope(), "workspace.admin", rbac.Group, "crew"))
	h.join(t, "u")
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "crew", Principal: identity("u")}}); err != nil {
		t.Fatal(err)
	}
	// u activates on the cluster through an eligibility of crew's, which is then deleted.
	meanwhile = func(ctx context.Context) error {
		_, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, source, expires_at, activated_through)
			VALUES ('t1', 'cluster', 'c1', 'user', 'u', 'cluster.sudo', 'activation', $1, 'group:crew')`, h.now.Add(time.Hour))
		return err
	}
	if err := h.authz.ChangeMembers(ctx, h.as(t, "admin"), "t1", nil, []rbac.Member{{Group: "crew", Principal: identity("u")}}); !errors.Is(err, rbac.ErrConflict) {
		t.Fatalf("a removal ending an activation on a labeled scope made meanwhile: %v", err)
	}
	if meanwhile != nil {
		t.Fatal("u should have activated on the cluster meanwhile")
	}
}

// A removal holds the places it ends before it reads the activations resting on them, which
// Activate holds until it commits: one that commits while the removal waits for them, on a labeled
// scope through an eligibility the host deleted meanwhile, is read under them, and the removal tried
// again to check that scope's label, as one made before is, rather than ended unchecked.
func TestARemovalChecksAnActivationThatCommitsWhileItWaitsForItsPlaces(t *testing.T) {
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	var armed atomic.Bool
	paused := make(chan heldActivation, 1)
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), groupMembers)
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s == secret.Scope() {
				return secret, nil
			}
			return resourceOf(ctx, tenant, s)
		}
	}, pausingActivation(&armed, paused))
	ctx := t.Context()
	h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "admin"))
	h.groups(t, "crew", "inner")
	u := h.as(t, "u", "inner")
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "crew", Principal: groupOf("inner")}}); err != nil {
		t.Fatal(err)
	}
	if err := h.authz.SetEligibility(ctx, h.as(t, "owner"), cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: groupOf("crew"), MaxDuration: time.Hour}); err != nil {
		t.Fatal(err)
	}
	admin := h.as(t, "admin")
	remove := []rbac.Member{{Group: "crew", Principal: groupOf("inner")}}
	a, activated := activateAsTheHostDeletes(t, h, &armed, paused, u, cluster, "cluster.sudo", groupOf("crew"))
	done := make(chan error, 1)
	go func() { done <- h.authz.ChangeMembers(ctx, admin, "t1", nil, remove) }()
	waitedOn(t, h, a.pid, done)
	close(a.release)
	if err := <-activated; err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if err := <-done; !errors.Is(err, rbac.ErrConflict) {
		t.Fatalf("removing inner from crew while u's activation on the labeled cluster, made through crew, committed: %v", err)
	}
	if !allowed(t, h, u, root, cluster) {
		t.Fatal("u's activation should still give it root on the cluster")
	}
	if err := h.authz.ChangeMembers(ctx, admin, "t1", nil, remove); !errors.Is(err, rbac.ErrDenied) {
		t.Fatalf("tried again, without the cluster's label: %v", err)
	}
}

// A removal a label refuses is refused before its transaction, waiting for no lock another
// change holds.
func TestARemovalALabelRefusesWaitsForNoLock(t *testing.T) {
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), groupMembers)
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s == secret.Scope() {
				return secret, nil
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "admin"), grant(secret.Scope(), "cluster.login", rbac.Group, "crew"))
	h.join(t, "u", "v")
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "crew", Principal: identity("u")}}); err != nil {
		t.Fatal(err)
	}
	admin := h.as(t, "admin")
	// Another change to crew's members holds its locks.
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := h.authz.WithTx(tx).ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "crew", Principal: identity("v")}}); err != nil {
		t.Fatal(err)
	}
	var pid int32
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- h.authz.ChangeMembers(ctx, admin, "t1", nil, []rbac.Member{{Group: "crew", Principal: identity("u")}})
	}()
	for {
		select {
		case err := <-done:
			if !errors.Is(err, rbac.ErrDenied) {
				t.Fatalf("removing a member of a group holding access on a labeled scope without its label: %v", err)
			}
			return
		default:
		}
		var waiting bool
		if err := h.pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1::int = ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			_ = tx.Rollback(ctx)
			t.Fatalf("a removal its label refuses waited for another change's locks, then: %v", <-done)
		}
	}
}

// A member with another place in its group, from another source, doesn't leave it when one place
// is removed or ends sooner: nothing changes for it, so neither a label nor a deny is checked.
func TestRemovingOneOfAMembersPlacesChecksNothing(t *testing.T) {
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), groupMembers, guardRole)
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s == secret.Scope() {
				return secret, nil
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "admin"), grant(secret.Scope(), "cluster.login", rbac.Group, "crew"))
	// A deny naming crew, whose lifting would need cluster:deny there.
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, permissions)
		VALUES ('t1', 'cluster', 'c1', 'd', '{group:crew}', '{cluster:root}')`); err != nil {
		t.Fatal(err)
	}
	h.join(t, "u", "v")
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{
		{Group: "crew", Principal: identity("u")},
		{Group: "crew", Principal: identity("u"), Source: "dir"},
		{Group: "crew", Principal: identity("v")},
		{Group: "crew", Principal: identity("v"), Source: "dir"},
	}); err != nil {
		t.Fatal(err)
	}
	admin := h.as(t, "admin")
	if err := h.authz.ChangeMembers(ctx, admin, "t1", nil, []rbac.Member{{Group: "crew", Principal: identity("u")}}); err != nil {
		t.Errorf("removing one of u's two places in crew: %v", err)
	}
	sooner := []rbac.Member{{Group: "crew", Principal: identity("v"), ExpiresAt: h.now.Add(time.Minute)}}
	if err := h.authz.ChangeMembers(ctx, admin, "t1", sooner, nil); err != nil {
		t.Errorf("ending one of v's two places in crew sooner: %v", err)
	}
	// Its last place, it leaves by.
	if err := h.authz.ChangeMembers(ctx, admin, "t1", nil, []rbac.Member{{Group: "crew", Principal: identity("u"), Source: "dir"}}); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("removing u's last place in crew: %v", err)
	}
	both := []rbac.Member{{Group: "crew", Principal: identity("v")}, {Group: "crew", Principal: identity("v"), Source: "dir"}}
	if err := h.authz.ChangeMembers(ctx, admin, "t1", nil, both); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("removing both of v's places in crew at once: %v", err)
	}
}

// A member is in its group until its last place there ends, so removing the place that outlasts its
// others, or ending it sooner, takes it out sooner: it leaves, as by its last place.
func TestRemovingThePlaceThatOutlastsAMembersOthersIsLeaving(t *testing.T) {
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), groupMembers)
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s == secret.Scope() {
				return secret, nil
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "admin"), grant(secret.Scope(), "cluster.login", rbac.Group, "crew"))
	h.join(t, "u", "v", "w")
	soon, later := h.now.Add(time.Minute), h.now.Add(time.Hour)
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{
		{Group: "crew", Principal: identity("u")},
		{Group: "crew", Principal: identity("u"), Source: "dir", ExpiresAt: later},
		{Group: "crew", Principal: identity("v")},
		{Group: "crew", Principal: identity("v"), Source: "dir", ExpiresAt: later},
		{Group: "crew", Principal: identity("w"), ExpiresAt: later},
		{Group: "crew", Principal: identity("w"), Source: "dir", ExpiresAt: later},
	}); err != nil {
		t.Fatal(err)
	}
	admin := h.as(t, "admin")
	if err := h.authz.ChangeMembers(ctx, admin, "t1", nil, []rbac.Member{{Group: "crew", Principal: identity("u")}}); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("removing u's place for good, leaving one that ends in an hour: %v", err)
	}
	if err := h.authz.ChangeMembers(ctx, admin, "t1", []rbac.Member{{Group: "crew", Principal: identity("v"), ExpiresAt: soon}}, nil); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("ending v's place for good sooner than its other: %v", err)
	}
	// Another place lasting as long keeps it in the group as long as before.
	if err := h.authz.ChangeMembers(ctx, admin, "t1", nil, []rbac.Member{{Group: "crew", Principal: identity("w")}}); err != nil {
		t.Errorf("removing one of w's two places ending at once: %v", err)
	}
}

// A scope the host reports it no longer has, as one it deleted without DeleteScopes, has no label
// to refuse taking access away there, so a removal or deleting a role reads it as unlabeled; any
// other error of the host's still fails the change.
func TestARemovalReadsAScopeTheHostNoLongerHasAsUnlabeled(t *testing.T) {
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	errDown := errors.New("the host is down")
	manager := rbac.RoleDefinition{ID: "tenant.groups", Permissions: []rbac.Permission{rbac.ManageGroups}, ResourceTypes: []string{rbac.TenantScope}}
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), groupMembers, manager)
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			switch s {
			case secret.Scope():
				return secret, nil
			case rbac.Scope{Type: "cluster", ID: "gone"}, rbac.Scope{Type: rbac.GroupScope, ID: "lost"}:
				return rbac.Resource{}, fmt.Errorf("%w: %s", rbac.ErrNotFound, s.Key())
			case rbac.Scope{Type: "cluster", ID: "down"}:
				return rbac.Resource{}, errDown
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	// custom.priv is privileged, as it gives root, and granted to the members on gone, as a catalog
	// change would leave it.
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_roles (tenant, id, permissions, resource_types) VALUES ('t1', 'custom.viewer', '{cluster:view}', '{cluster}'),
		('t1', 'custom.ops', '{cluster:view,cluster:login}', '{cluster}'), ('t1', 'custom.priv', '{cluster:view,cluster:root}', '{cluster}');
		INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role) VALUES ('t1', 'cluster', 'gone', 'members', 't1', 'custom.priv')`); err != nil {
		t.Fatal(err)
	}
	gone, down := rbac.Scope{Type: "cluster", ID: "gone"}, rbac.Scope{Type: "cluster", ID: "down"}
	h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "admin"), grant(rbac.TenantRoot("t1"), "tenant.roles", rbac.User, "admin"),
		grant(rbac.TenantRoot("t1"), "tenant.groups", rbac.User, "admin"), grant(rbac.TenantRoot("t1"), "cluster.sudo", rbac.User, "admin"),
		grant(gone, "cluster.login", rbac.Group, "crew"), grant(secret.Scope(), "cluster.login", rbac.Group, "crew"),
		grant(down, "cluster.login", rbac.Group, "ops"), grant(gone, "custom.viewer", rbac.User, "u"), grant(gone, "custom.ops", rbac.User, "u"))
	h.join(t, "u", "v")
	h.groups(t, "lost")
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{
		{Group: "crew", Principal: identity("u")},
		{Group: "ops", Principal: identity("u")},
		{Group: "lost", Principal: identity("u")},
	}); err != nil {
		t.Fatal(err)
	}
	admin := h.as(t, "admin")
	h.hold(t, "admin", "level:high")
	if err := h.authz.ChangeMembers(ctx, admin, "t1", nil, []rbac.Member{{Group: "crew", Principal: identity("u")}}); err != nil {
		t.Errorf("removing a member of a group with access on a scope the host no longer has: %v", err)
	}
	if err := h.authz.DeleteRole(ctx, admin, "t1", "custom.viewer"); err != nil {
		t.Errorf("deleting a role granted on a scope the host no longer has: %v", err)
	}
	// Narrowing a role only takes access away, and widening it is a change the host must read the
	// scope for.
	ops := rbac.RoleDefinition{ID: "custom.ops", Permissions: []rbac.Permission{view}, ResourceTypes: []string{"cluster"}}
	if err := h.authz.SetRole(ctx, admin, "t1", ops); err != nil {
		t.Errorf("narrowing a role granted on a scope the host no longer has: %v", err)
	}
	ops.Permissions = []rbac.Permission{view, login}
	if err := h.authz.SetRole(ctx, admin, "t1", ops); !errors.Is(err, rbac.ErrNotFound) {
		t.Errorf("widening it: %v", err)
	}
	// Widened while it is privileged, a role gives the members' grant there nothing, but a catalog
	// change that has it no longer be privileged gives them what it gives then, and asks no one, so
	// the host must read the scope for that too; and narrowed so that it is no longer privileged, it
	// gives them what it gives then.
	priv := rbac.RoleDefinition{ID: "custom.priv", Permissions: []rbac.Permission{view, login, root}, ResourceTypes: []string{"cluster"}}
	if err := h.authz.SetRole(ctx, admin, "t1", priv); !errors.Is(err, rbac.ErrNotFound) {
		t.Errorf("widening a privileged role the members hold there: %v", err)
	}
	priv.Permissions = []rbac.Permission{view}
	if err := h.authz.SetRole(ctx, admin, "t1", priv); !errors.Is(err, rbac.ErrNotFound) {
		t.Errorf("narrowing a role the members hold there so that it is no longer privileged: %v", err)
	}
	// So with a group the host no longer has: its members are removed, and their places made to end
	// sooner, but none added, nor any place made to last longer.
	if err := h.authz.ChangeMembers(ctx, admin, "t1", []rbac.Member{{Group: "lost", Principal: identity("v")}}, nil); !errors.Is(err, rbac.ErrNotFound) {
		t.Errorf("adding a member to a group the host no longer has: %v", err)
	}
	sooner := []rbac.Member{{Group: "lost", Principal: identity("u"), ExpiresAt: h.now.Add(time.Hour)}}
	if err := h.authz.ChangeMembers(ctx, admin, "t1", sooner, nil); err != nil {
		t.Errorf("making a place in a group the host no longer has end sooner: %v", err)
	}
	sooner[0].Note = "leaving"
	if err := h.authz.ChangeMembers(ctx, admin, "t1", sooner, nil); err != nil {
		t.Errorf("changing the note of a place in a group the host no longer has: %v", err)
	}
	sooner[0].ExpiresAt = h.now.Add(2 * time.Hour)
	if err := h.authz.ChangeMembers(ctx, admin, "t1", sooner, nil); !errors.Is(err, rbac.ErrNotFound) {
		t.Errorf("making a place in a group the host no longer has last longer: %v", err)
	}
	if err := h.authz.ChangeMembers(ctx, admin, "t1", nil, []rbac.Member{{Group: "lost", Principal: identity("u")}}); err != nil {
		t.Errorf("removing a member of a group the host no longer has: %v", err)
	}
	if err := h.authz.DeleteGroup(ctx, admin, "t1", "lost"); err != nil {
		t.Errorf("deleting a group the host no longer has: %v", err)
	}
	if err := h.authz.ChangeMembers(ctx, admin, "t1", nil, []rbac.Member{{Group: "ops", Principal: identity("u")}}); !errors.Is(err, errDown) {
		t.Errorf("removing a member of a group with access on a scope the host fails to read: %v", err)
	}
}

// A place a change makes end sooner in a group the host no longer has, which it reads as unlabeled,
// is tried again where the place was removed while the change waited: it joins the group then.
func TestAPlaceEndingSoonerInAGroupTheHostLostRemovedMeanwhileIsTriedAgain(t *testing.T) {
	var meanwhile func(context.Context) error
	h := grouped(t, func(c *rbac.Config) {
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s != (rbac.Scope{Type: rbac.GroupScope, ID: "lost"}) {
				return resourceOf(ctx, tenant, s)
			}
			if do := meanwhile; do != nil {
				meanwhile = nil
				if err := do(ctx); err != nil {
					return rbac.Resource{}, err
				}
			}
			return rbac.Resource{}, fmt.Errorf("%w: %s", rbac.ErrNotFound, s.Key())
		}
	})
	ctx := t.Context()
	h.as(t, "u", "lost")
	meanwhile = func(ctx context.Context) error {
		return h.authz.DeleteMembers(ctx, host, "t1", []rbac.Member{{Group: "lost", Principal: identity("u")}})
	}
	sooner := []rbac.Member{{Group: "lost", Principal: identity("u"), ExpiresAt: h.now.Add(time.Hour)}}
	if err := h.authz.ChangeMembers(ctx, h.as(t, "manager"), "t1", sooner, nil); !errors.Is(err, rbac.ErrConflict) {
		t.Fatalf("ending sooner a place in a group the host no longer has, removed meanwhile: %v", err)
	}
	if meanwhile != nil {
		t.Fatal("u's place should have been removed meanwhile")
	}
	if of, err := h.authz.GroupsOf(ctx, "t1", identity("u")); err != nil || len(of) != 0 {
		t.Fatalf("u is in %v, %v", of, err)
	}
}

// Where the actor's label values satisfy every label, none can refuse it taking access away, so a
// removal asks the host nothing about the scopes it takes it away on, and is tried again where they
// no longer do once it holds its locks.
func TestARemovalByOneClearedForEveryLabelAsksTheHostNothing(t *testing.T) {
	asked := 0
	var meanwhile func(context.Context) error
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), groupMembers)
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s.Type == "cluster" {
				asked++
			}
			return resourceOf(ctx, tenant, s)
		}
		c.Constraints = []rbac.Constraint{{Name: "meanwhile", Deny: func(ctx context.Context, _ rbac.DB, in rbac.ConstraintInput) (bool, error) {
			if do := meanwhile; do != nil && in.Permission == "rel:fra" {
				meanwhile = nil
				return false, do(ctx)
			}
			return false, nil
		}}}
	})
	ctx := t.Context()
	h.groups(t, "crew")
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		SELECT 't1', 'cluster', 'c' || i, 'group', 'crew', 'cluster.login' FROM generate_series(1, 20) i`); err != nil {
		t.Fatal(err)
	}
	h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "admin"))
	h.join(t, "u", "v")
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "crew", Principal: identity("u")}, {Group: "crew", Principal: identity("v")}}); err != nil {
		t.Fatal(err)
	}
	admin := h.as(t, "admin")
	h.hold(t, "admin", "level:high", "comp:alpha", "comp:bravo", "rel:usa", "rel:gbr", "rel:fra")
	if err := h.authz.ChangeMembers(ctx, admin, "t1", nil, []rbac.Member{{Group: "crew", Principal: identity("u")}}); err != nil {
		t.Fatal(err)
	}
	if asked != 0 {
		t.Errorf("a removal by one cleared for every label asked Config.ResourceOf about %d clusters", asked)
	}
	meanwhile = func(ctx context.Context) error {
		return h.authz.DeleteGrants(ctx, host, "t1", []rbac.Grant{grant(rbac.TenantRoot("t1"), "rel.fra", rbac.User, "admin")})
	}
	if err := h.authz.ChangeMembers(ctx, admin, "t1", nil, []rbac.Member{{Group: "crew", Principal: identity("v")}}); !errors.Is(err, rbac.ErrConflict) {
		t.Fatalf("a removal once the actor lost a label value meanwhile: %v", err)
	}
	if meanwhile != nil {
		t.Fatal("the label value should have been revoked meanwhile")
	}
}

// Deleting a role only takes access away, so where the actor's label values satisfy every label it
// asks the host nothing about the scopes the role is granted on, and is tried again where they no
// longer do once it holds the tenant's lock.
func TestDeletingARoleByOneClearedForEveryLabelAsksTheHostNothing(t *testing.T) {
	asked := 0
	var meanwhile func(context.Context) error
	h := labeled(t, func(c *rbac.Config) {
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s.Type == "cluster" {
				asked++
			}
			return resourceOf(ctx, tenant, s)
		}
		c.Constraints = []rbac.Constraint{{Name: "meanwhile", Deny: func(ctx context.Context, _ rbac.DB, in rbac.ConstraintInput) (bool, error) {
			if do := meanwhile; do != nil && in.Permission == "rel:fra" {
				meanwhile = nil
				return false, do(ctx)
			}
			return false, nil
		}}}
	})
	ctx := t.Context()
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_roles (tenant, id, permissions, resource_types)
		VALUES ('t1', 'custom.viewer', '{cluster:view}', '{cluster}'), ('t1', 'custom.other', '{cluster:view}', '{cluster}')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		SELECT 't1', 'cluster', 'c' || i, 'user', 'u', r FROM generate_series(1, 20) i, unnest('{custom.viewer,custom.other}'::text[]) r`); err != nil {
		t.Fatal(err)
	}
	h.seed(t, grant(rbac.TenantRoot("t1"), "tenant.roles", rbac.User, "admin"))
	admin := h.as(t, "admin")
	h.hold(t, "admin", "level:high", "comp:alpha", "comp:bravo", "rel:usa", "rel:gbr", "rel:fra")
	if err := h.authz.DeleteRole(ctx, admin, "t1", "custom.viewer"); err != nil {
		t.Fatal(err)
	}
	if asked != 0 {
		t.Errorf("deleting a role by one cleared for every label asked Config.ResourceOf about %d clusters", asked)
	}
	meanwhile = func(ctx context.Context) error {
		return h.authz.DeleteGrants(ctx, host, "t1", []rbac.Grant{grant(rbac.TenantRoot("t1"), "rel.fra", rbac.User, "admin")})
	}
	if err := h.authz.DeleteRole(ctx, admin, "t1", "custom.other"); !errors.Is(err, rbac.ErrConflict) {
		t.Fatalf("deleting a role once the actor lost a label value meanwhile: %v", err)
	}
	if meanwhile != nil {
		t.Fatal("the label value should have been revoked meanwhile")
	}
	// Tried again, it asks the host about each scope, whose labels ask nothing of it.
	if err := h.authz.DeleteRole(ctx, admin, "t1", "custom.other"); err != nil || asked != 20 {
		t.Fatalf("deleting it again asked about %d clusters: %v", asked, err)
	}
}

// A removal is refused when, while the scopes its group holds access on are read from the host,
// the group is granted a role on a labeled one, whose label it didn't check.
func TestAGrantToAGroupMadeWhileARemovalIsCheckedIsTriedAgain(t *testing.T) {
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	var meanwhile func(ctx context.Context) error
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), groupMembers)
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if do := meanwhile; do != nil && s == workspace.Scope() {
				meanwhile = nil
				if err := do(ctx); err != nil {
					return rbac.Resource{}, err
				}
			}
			if s == secret.Scope() {
				return secret, nil
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "admin"), grant(workspace.Scope(), "workspace.admin", rbac.Group, "crew"))
	h.join(t, "u")
	if err := h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "crew", Principal: identity("u")}}); err != nil {
		t.Fatal(err)
	}
	meanwhile = func(ctx context.Context) error {
		return h.authz.Import(ctx, host, "t1", []rbac.Grant{grant(secret.Scope(), "cluster.login", rbac.Group, "crew")})
	}
	if err := h.authz.ChangeMembers(ctx, h.as(t, "admin"), "t1", nil, []rbac.Member{{Group: "crew", Principal: identity("u")}}); !errors.Is(err, rbac.ErrConflict) {
		t.Fatalf("a removal from a group granted on a labeled scope meanwhile: %v", err)
	}
	if meanwhile != nil {
		t.Fatal("crew should have been granted on the cluster meanwhile")
	}
}

func TestARemovalIsNeverRefusedForAnExclusiveConflict(t *testing.T) {
	h := labeled(t, func(c *rbac.Config) {
		banks(c)
		c.Labels[len(c.Labels)-1].Exclusive = false
	})
	ctx := t.Context()
	h.as(t, "ann")
	h.hold(t, "ann", "bank:a", "bank:b")
	h.groups(t, "approvers")
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
		VALUES ('t1', 'tenant', 't1', 'user', 'ann', 'bank.c', 3600, '{group:approvers,user:boss}')`); err != nil {
		t.Fatal(err)
	}
	cfg := h.cfg
	cfg.Labels = slices.Clone(cfg.Labels)
	cfg.Labels[len(cfg.Labels)-1].Exclusive = true
	authz, err := rbac.New(h.pool, cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Taking the group out of the approvers rewrites the eligibility, as no change that gives.
	if err := authz.DeleteGroups(ctx, host, "t1", []string{"approvers"}); err != nil {
		t.Fatalf("deleting a group a conflicted identity's eligibility names: %v", err)
	}
}

// Making a place or a membership end sooner, or a member a guest, is a removal, never refused for an
// exclusive conflict, as removing it isn't, and changing only a note no change; making one last
// longer, or a guest a member, is not.
func TestShorteningAConflictedIdentitysPlaceOrMembershipIsNeverRefused(t *testing.T) {
	h := labeled(t, func(c *rbac.Config) {
		banks(c)
		c.Labels[len(c.Labels)-1].Exclusive = false
		c.Catalog = append(slices.Clone(c.Catalog), groupMembers)
	})
	ctx := t.Context()
	h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "admin"))
	h.as(t, "ann", "crew")
	h.hold(t, "ann", "bank:a", "bank:b")
	cfg := h.cfg
	cfg.Labels = slices.Clone(cfg.Labels)
	cfg.Labels[len(cfg.Labels)-1].Exclusive = true
	authz, err := rbac.New(h.pool, cfg)
	if err != nil {
		t.Fatal(err)
	}
	admin := h.as(t, "admin")
	place := func(until time.Duration) []rbac.Member {
		return []rbac.Member{{Group: "crew", Principal: identity("ann"), ExpiresAt: h.now.Add(until)}}
	}
	if err := authz.ImportMembers(ctx, host, "t1", place(2*time.Hour)); err != nil {
		t.Errorf("ImportMembers making ann's place end sooner: %v", err)
	}
	if err := authz.ChangeMembers(ctx, admin, "t1", place(time.Hour), nil); err != nil {
		t.Errorf("ChangeMembers making ann's place end sooner: %v", err)
	}
	// Changing only its note gains nothing either.
	noted := place(time.Hour)
	noted[0].Note = "on call"
	if err := authz.ChangeMembers(ctx, admin, "t1", noted, nil); err != nil {
		t.Errorf("ChangeMembers changing the note of ann's place: %v", err)
	}
	noted[0].Note = "rotated"
	if err := authz.ImportMembers(ctx, host, "t1", noted); err != nil {
		t.Errorf("ImportMembers changing the note of ann's place: %v", err)
	}
	membership := func(until time.Duration, note string) []rbac.Membership {
		return []rbac.Membership{{Principal: identity("ann"), ExpiresAt: h.now.Add(until), Note: note}}
	}
	if err := authz.SetMemberships(ctx, host, "t1", membership(24*time.Hour, "")); err != nil {
		t.Errorf("SetMemberships making ann's membership end sooner: %v", err)
	}
	if err := authz.SetMemberships(ctx, host, "t1", membership(24*time.Hour, "contractor")); err != nil {
		t.Errorf("SetMemberships changing the note of ann's membership: %v", err)
	}
	moved := membership(24*time.Hour, "contractor")
	moved[0].Source = "hr"
	if err := authz.SetMemberships(ctx, host, "t1", moved); err != nil {
		t.Errorf("SetMemberships changing the source of ann's membership: %v", err)
	}
	moved[0].Guest = true
	if err := authz.SetMemberships(ctx, host, "t1", moved); err != nil {
		t.Errorf("SetMemberships making ann a guest: %v", err)
	}
	moved[0].Guest = false
	excluded(t, authz.SetMemberships(ctx, host, "t1", moved))
	excluded(t, authz.ImportMembers(ctx, host, "t1", place(3*time.Hour)))
	excluded(t, authz.ChangeMembers(ctx, admin, "t1", place(3*time.Hour), nil))
	excluded(t, authz.SetMemberships(ctx, host, "t1", membership(48*time.Hour, "")))
	if err := authz.ChangeMembers(ctx, admin, "t1", nil, place(0)); err != nil {
		t.Errorf("removing ann's place: %v", err)
	}
}

func TestSuspendingAMemberLiftsNoDeny(t *testing.T) {
	viewer := rbac.RoleDefinition{ID: "cluster.viewer", Permissions: []rbac.Permission{view}, ResourceTypes: []string{"cluster"}, Public: true}
	h := setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), viewer, guardRole) })
	ctx := t.Context()
	resources := hostTable(t, h)
	h.seed(t, grant(cluster.Scope(), "cluster.viewer", rbac.Public, ""), grant(cluster.Scope(), "guard", rbac.User, "guardian"))
	guardian := h.as(t, "guardian")
	for _, d := range []rbac.Deny{
		{ID: "contractors", Principals: []rbac.Principal{groupOf("contractors")}, Permissions: []rbac.Permission{view}},
		{ID: "members", Principals: []rbac.Principal{rbac.TenantMembers("t1")}, Exempt: []rbac.Principal{groupOf("staff")}, Permissions: []rbac.Permission{view}},
	} {
		h.groups(t, slices.Collect(func(yield func(string) bool) {
			for _, p := range slices.Concat(d.Principals, d.Exempt) {
				if p.Kind == rbac.Group && !yield(p.ID) {
					return
				}
			}
		})...)
		if err := h.authz.SetDeny(ctx, guardian, cluster, d); err != nil {
			t.Fatal(err)
		}
	}
	for name, s := range map[string]rbac.Subject{"a contractor": h.as(t, "contractor", "contractors"), "a member": h.as(t, "member")} {
		if allowed(t, h, s, view, cluster) {
			t.Fatalf("%s before its suspension", name)
		}
		if _, err := h.pool.Exec(ctx, `UPDATE rbac_memberships SET suspended = true WHERE tenant = 't1' AND principal = $1`, string(s.Principal.Kind)+":"+s.Principal.ID); err != nil {
			t.Fatal(err)
		}
		if allowed(t, h, s, view, cluster) {
			t.Errorf("%s once suspended, by the public's grant", name)
		}
		if d, err := h.authz.Explain(ctx, s, view, cluster); err != nil || d.Allowed {
			t.Errorf("Explain for %s once suspended = %+v, %v", name, d, err)
		}
		listingsAgree(t, h, resources, s, view)
	}
	// An exemption through a group a suspended identity is in lifts nothing either.
	staff := h.as(t, "staffer", "staff")
	if !allowed(t, h, staff, view, cluster) {
		t.Fatal("a member exempt through its group")
	}
	if _, err := h.pool.Exec(ctx, `UPDATE rbac_memberships SET suspended = true WHERE tenant = 't1' AND principal = 'user:staffer'`); err != nil {
		t.Fatal(err)
	}
	if allowed(t, h, staff, view, cluster) {
		t.Error("a suspended identity exempt through its group")
	}
	listingsAgree(t, h, resources, staff, view)
}

func TestRedefiningARoleGrantedOnALabeledScopeNeedsItsLabel(t *testing.T) {
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	h := labeled(t, func(c *rbac.Config) {
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s == secret.Scope() {
				return secret, nil
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	admin := roleAdmin(t, h)
	r := rbac.RoleDefinition{ID: "custom.viewer", Permissions: []rbac.Permission{view}, ResourceTypes: []string{"cluster"}}
	if err := h.authz.SetRole(ctx, admin, "t1", r); err != nil {
		t.Fatal(err)
	}
	h.seed(t, grant(cluster.Scope(), r.ID, rbac.User, "pilot"))
	widened := r
	widened.Permissions = []rbac.Permission{view, login}
	if err := h.authz.SetRole(ctx, admin, "t1", widened); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("widening a role granted on a labeled scope without its label: %v", err)
	}
	if err := h.authz.DeleteRole(ctx, admin, "t1", r.ID); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("deleting a role granted on a labeled scope without its label: %v", err)
	}
	h.hold(t, "admin", "level:high")
	if err := h.authz.SetRole(ctx, admin, "t1", widened); err != nil {
		t.Fatalf("with its label: %v", err)
	}
}

// A role's name and description are its definition's, which the power to define it governs, not
// the data its grants are on: an actor the label of the scope a role is granted on refuses, or a
// deny on that scope's path keeps from changing grants there, renames it and rewrites its
// description, though it can neither narrow nor delete it, which changes the grants there.
func TestRenamingARoleGrantedWhereTheActorMayNotChangeGrantsNeedsOnlyThePowerToDefineIt(t *testing.T) {
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	h := labeled(t, func(c *rbac.Config) {
		c.Catalog = append(c.Catalog, rbac.RoleDefinition{ID: "guard", Permissions: []rbac.Permission{rbac.DenyPermission("workspace")}, ResourceTypes: []string{"workspace"}})
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s == secret.Scope() {
				return secret, nil
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	admin := roleAdmin(t, h)
	r := rbac.RoleDefinition{ID: "custom.viewer", Name: "Viewer", Permissions: []rbac.Permission{view, login}, ResourceTypes: []string{"cluster"}}
	if err := h.authz.SetRole(ctx, admin, "t1", r); err != nil {
		t.Fatal(err)
	}
	h.seed(t, grant(cluster.Scope(), r.ID, rbac.User, "pilot"), grant(rbac.TenantRoot("t1"), "guard", rbac.User, "guardian"))
	narrowed := r
	narrowed.Permissions = []rbac.Permission{view}
	stopped := func(why string) {
		t.Helper()
		if err := h.authz.SetRole(ctx, admin, "t1", narrowed); !errors.Is(err, rbac.ErrDenied) {
			t.Errorf("narrowing the role where %s: %v", why, err)
		}
		if err := h.authz.DeleteRole(ctx, admin, "t1", r.ID); !errors.Is(err, rbac.ErrDenied) {
			t.Errorf("deleting the role where %s: %v", why, err)
		}
		r.Name, r.Description = "Viewer "+why, "Renamed where "+why
		if err := h.authz.SetRole(ctx, admin, "t1", r); err != nil {
			t.Errorf("renaming the role where %s: %v", why, err)
		}
	}
	stopped("the label refuses the actor")
	if err := h.authz.SetDeny(ctx, h.as(t, "guardian"), workspace, rbac.Deny{ID: "freeze", Permissions: []rbac.Permission{grantC}, Principals: []rbac.Principal{admin.Principal}}); err != nil {
		t.Fatal(err)
	}
	h.hold(t, "admin", "level:high")
	stopped("a deny stops the actor changing grants")
	roles, err := h.authz.CustomRoles(ctx, "t1")
	if err != nil || len(roles) != 1 || roles[0].Name != r.Name || roles[0].Description != r.Description || !slices.Equal(roles[0].Permissions, []rbac.Permission{login, view}) {
		t.Errorf("CustomRoles = %+v, %v", roles, err)
	}
}

// A role granted on a labeled cluster that lists another lets its holders grant that one there, so
// widening it hands more on there: an actor the label refuses can't.
func TestWideningARoleThatOneGrantedOnALabeledScopeListsNeedsItsLabel(t *testing.T) {
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	h := labeled(t, func(c *rbac.Config) {
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s == secret.Scope() {
				return secret, nil
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	admin := roleAdmin(t, h)
	r := rbac.RoleDefinition{ID: "custom.viewer", Permissions: []rbac.Permission{view}, ResourceTypes: []string{"cluster"}}
	l := rbac.RoleDefinition{ID: "custom.lister", Permissions: []rbac.Permission{grantC}, ResourceTypes: []string{"cluster"}, GrantableRoles: []rbac.Role{r.ID}}
	for _, d := range []rbac.RoleDefinition{r, l} {
		if err := h.authz.SetRole(ctx, admin, "t1", d); err != nil {
			t.Fatal(err)
		}
	}
	h.seed(t, grant(secret.Scope(), l.ID, rbac.User, "pilot"))
	widened := r
	widened.Permissions = []rbac.Permission{view, login}
	if err := h.authz.SetRole(ctx, admin, "t1", widened); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("widening a role that one granted on a labeled scope lists, without its label: %v", err)
	}
	h.hold(t, "admin", "level:high")
	if err := h.authz.SetRole(ctx, admin, "t1", widened); err != nil {
		t.Fatalf("with its label: %v", err)
	}
}

// Where the actor's label values satisfy every label, widening a role asks the host nothing about
// the scopes it, or a role listing it, is granted on, and is tried again where they no longer do
// once it holds the tenant's lock. The host declares no constraints, which would be asked about each
// scope it gives more on: so the label value is revoked meanwhile as the host is asked about the
// grant of the role on the tenant it widens.
func TestWideningARoleByOneClearedForEveryLabelAsksTheHostNothingAboutItsScopes(t *testing.T) {
	for _, on := range []string{"custom.viewer", "custom.lister"} {
		t.Run(on, func(t *testing.T) {
			asked := 0
			var meanwhile func(context.Context) error
			h := labeled(t, func(c *rbac.Config) {
				resourceOf := c.ResourceOf
				c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
					if s.Type == "cluster" {
						asked++
					}
					return resourceOf(ctx, tenant, s)
				}
				validate := c.ValidateGrant
				c.ValidateGrant = func(ctx context.Context, q rbac.DB, in rbac.GrantInput) error {
					if do := meanwhile; do != nil {
						meanwhile = nil
						if err := do(ctx); err != nil {
							return err
						}
					}
					return validate(ctx, q, in)
				}
			})
			ctx := t.Context()
			if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_roles (tenant, id, permissions, resource_types, grantable_roles)
				VALUES ('t1', 'custom.viewer', '{cluster:view}', '{cluster}', '{}'),
				  ('t1', 'custom.lister', '{cluster:grant}', '{cluster}', '{custom.viewer}')`); err != nil {
				t.Fatal(err)
			}
			if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
				SELECT 't1', 'cluster', 'c' || i, 'user', 'u', $1 FROM generate_series(1, 20) i
				UNION ALL SELECT 't1', 'tenant', 't1', 'user', 'u', 'custom.viewer'`, on); err != nil {
				t.Fatal(err)
			}
			tenant := rbac.TenantRoot("t1")
			h.seed(t, grant(tenant, "tenant.roles", rbac.User, "admin"), grant(tenant, "cluster.admin", rbac.User, "admin"))
			admin := h.as(t, "admin")
			h.hold(t, "admin", "level:high", "comp:alpha", "comp:bravo", "rel:usa", "rel:gbr", "rel:fra")
			r := rbac.RoleDefinition{ID: "custom.viewer", Permissions: []rbac.Permission{view, login}, ResourceTypes: []string{"cluster"}}
			if err := h.authz.SetRole(ctx, admin, "t1", r); err != nil {
				t.Fatal(err)
			}
			if asked != 0 {
				t.Errorf("widening a role by one cleared for every label asked Config.ResourceOf about %d clusters", asked)
			}
			meanwhile = func(ctx context.Context) error {
				return h.authz.DeleteGrants(ctx, host, "t1", []rbac.Grant{grant(tenant, "rel.fra", rbac.User, "admin")})
			}
			r.Permissions = []rbac.Permission{view, login, root}
			if err := h.authz.SetRole(ctx, admin, "t1", r); !errors.Is(err, rbac.ErrConflict) {
				t.Fatalf("widening a role once the actor lost a label value meanwhile: %v", err)
			}
			if meanwhile != nil {
				t.Fatal("the label value should have been revoked meanwhile")
			}
			// Tried again, it asks the host about each scope, whose labels ask nothing of it.
			if err := h.authz.SetRole(ctx, admin, "t1", r); err != nil || asked != 20 {
				t.Fatalf("widening it again asked about %d clusters: %v", asked, err)
			}
		})
	}
}

func TestASuspendedMembersGroupsCountTowardTwoExclusiveValues(t *testing.T) {
	h := labeled(t, banks)
	ctx := t.Context()
	root := rbac.TenantRoot("t1")
	h.as(t, "ann", "a-team")
	h.seed(t, grant(root, "bank.a", rbac.Group, "a-team"))
	if _, err := h.pool.Exec(ctx, `UPDATE rbac_memberships SET suspended = true WHERE tenant = 't1' AND principal = 'user:ann'`); err != nil {
		t.Fatal(err)
	}
	excluded(t, h.authz.Import(ctx, host, "t1", []rbac.Grant{grant(root, "bank.b", rbac.User, "ann")}))
}

// Every change that asks the host about grants is tried again when the memberships its answers
// rest on change between the asking and the change.
func TestAChangeWhoseHostsAnswerRestsOnAChangedMembershipIsTriedAgain(t *testing.T) {
	asGuest := func(h *harness, id string) func(context.Context) error {
		return func(ctx context.Context) error {
			return h.authz.SetMemberships(ctx, host, "t1", []rbac.Membership{{Principal: identity(id), Guest: true}})
		}
	}
	for _, c := range []struct {
		name  string
		via   rbac.Via
		setup func(*testing.T, *harness) (meanwhile func(context.Context) error, change func(context.Context) error)
	}{
		{"Import", rbac.ViaImport, func(t *testing.T, h *harness) (func(context.Context) error, func(context.Context) error) {
			t.Helper()
			h.join(t, "u")
			return func(ctx context.Context) error { return h.authz.DeletePrincipal(ctx, host, "t1", identity("u")) },
				func(ctx context.Context) error {
					return h.authz.Import(ctx, host, "t1", []rbac.Grant{grant(cluster.Scope(), "cluster.sudo", rbac.User, "u")})
				}
		}},
		{"ImportMembers", rbac.ViaMembership, func(t *testing.T, h *harness) (func(context.Context) error, func(context.Context) error) {
			t.Helper()
			h.join(t, "u")
			h.seed(t, grant(cluster.Scope(), "cluster.sudo", rbac.Group, "admins"))
			return asGuest(h, "u"), func(ctx context.Context) error {
				return h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "admins", Principal: identity("u")}})
			}
		}},
		{"ChangeMembers", rbac.ViaMembership, func(t *testing.T, h *harness) (func(context.Context) error, func(context.Context) error) {
			t.Helper()
			h.join(t, "u")
			h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.Group, "admins"))
			return asGuest(h, "u"), func(ctx context.Context) error {
				return h.authz.ChangeMembers(ctx, h.as(t, "manager"), "t1", []rbac.Member{{Group: "admins", Principal: identity("u")}}, nil)
			}
		}},
		{"SetRole", rbac.ViaRedefinition, func(t *testing.T, h *harness) (func(context.Context) error, func(context.Context) error) {
			t.Helper()
			admin := roleAdmin(t, h)
			r := rbac.RoleDefinition{ID: "custom.op", Permissions: []rbac.Permission{view}, ResourceTypes: []string{"cluster"}}
			if err := h.authz.SetRole(t.Context(), admin, "t1", r); err != nil {
				t.Fatal(err)
			}
			h.seed(t, grant(cluster.Scope(), r.ID, rbac.Group, "ops"))
			h.join(t, "g1")
			r.Permissions = []rbac.Permission{view, login}
			return func(ctx context.Context) error {
					return h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "ops", Principal: identity("g1")}})
				}, func(ctx context.Context) error {
					return h.authz.SetRole(ctx, admin, "t1", r)
				}
		}},
		{"Activate", rbac.ViaActivation, func(t *testing.T, h *harness) (func(context.Context) error, func(context.Context) error) {
			t.Helper()
			u := h.as(t, "u")
			if err := h.authz.SetEligibility(t.Context(), h.as(t, "owner"), cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: u.Principal, MaxDuration: time.Hour}); err != nil {
				t.Fatal(err)
			}
			return asGuest(h, "u"), func(ctx context.Context) error {
				_, err := h.authz.Activate(ctx, u, cluster, rbac.Activation{Role: "cluster.sudo", Duration: time.Minute, Justification: "INC-1"})
				return err
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var meanwhile func(context.Context) error
			h := meanwhileAsked(t, c.via, &meanwhile)
			do, change := c.setup(t, h)
			meanwhile = do
			if err := change(t.Context()); !errors.Is(err, rbac.ErrConflict) {
				t.Fatalf("a membership the host's answer rests on changed meanwhile: %v", err)
			}
		})
	}
}

func TestAMembershipTheHostWasNotAskedAboutChangingIsNoConflict(t *testing.T) {
	var meanwhile func(context.Context) error
	h := meanwhileAsked(t, rbac.ViaMembership, &meanwhile)
	ctx := t.Context()
	h.join(t, "u", "v")
	h.groups(t, "everyone")
	h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.Group, "admins"))
	// v joins a group that holds nothing, so the host is asked nothing about it.
	meanwhile = func(ctx context.Context) error {
		return h.authz.SetMemberships(ctx, host, "t1", []rbac.Membership{{Principal: identity("v"), Guest: true}})
	}
	add := []rbac.Member{{Group: "admins", Principal: identity("u")}, {Group: "everyone", Principal: identity("v")}}
	if err := h.authz.ImportMembers(ctx, host, "t1", add); err != nil {
		t.Fatalf("a member of a group holding nothing became a guest while the host was asked about another: %v", err)
	}
}

func TestARedefinitionWhoseGrantWasRevokedWhileTheHostWasAskedIsNoConflict(t *testing.T) {
	var meanwhile func(context.Context) error
	h := meanwhileAsked(t, rbac.ViaRedefinition, &meanwhile)
	ctx := t.Context()
	admin := roleAdmin(t, h)
	r := rbac.RoleDefinition{ID: "custom.op", Permissions: []rbac.Permission{view}, ResourceTypes: []string{"cluster"}}
	if err := h.authz.SetRole(ctx, admin, "t1", r); err != nil {
		t.Fatal(err)
	}
	h.join(t, "u")
	g := grant(cluster.Scope(), r.ID, rbac.User, "u")
	h.seed(t, g)
	meanwhile = func(ctx context.Context) error { return h.authz.DeleteGrants(ctx, host, "t1", []rbac.Grant{g}) }
	r.Permissions = []rbac.Permission{view, login}
	if err := h.authz.SetRole(ctx, admin, "t1", r); err != nil {
		t.Fatalf("widening a role whose grant was revoked while the host was asked: %v", err)
	}
}

func TestAnEndedGrantOnALabeledScopeAsksNothingOfDeletingItsRole(t *testing.T) {
	secret := cluster
	secret.Labels = rbac.Label{"level": {"high"}}
	h := labeled(t, func(c *rbac.Config) {
		resourceOf := c.ResourceOf
		c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
			if s == secret.Scope() {
				return secret, nil
			}
			return resourceOf(ctx, tenant, s)
		}
	})
	ctx := t.Context()
	admin := roleAdmin(t, h)
	r := rbac.RoleDefinition{ID: "custom.viewer", Permissions: []rbac.Permission{view}, ResourceTypes: []string{"cluster"}}
	if err := h.authz.SetRole(ctx, admin, "t1", r); err != nil {
		t.Fatal(err)
	}
	g := grant(cluster.Scope(), r.ID, rbac.User, "pilot")
	g.ExpiresAt = h.now.Add(time.Hour)
	h.seed(t, g)
	h.now = h.now.Add(2 * time.Hour)
	if err := h.authz.DeleteRole(ctx, admin, "t1", r.ID); err != nil {
		t.Fatalf("deleting a role whose only grant on a labeled scope has ended: %v", err)
	}
}

func TestAMembershipReadsTheSameInAnotherTimeZone(t *testing.T) {
	// One connection, so the host's answer and the change's transaction read on the same one,
	// whose time zone the host changes in between.
	h := setupOn(t, pgtest.Open(t, "pool_max_conns=1"), func(c *rbac.Config) {
		validate := c.ValidateGrant
		c.ValidateGrant = func(ctx context.Context, q rbac.DB, in rbac.GrantInput) error {
			if _, err := q.Exec(ctx, `SET TIME ZONE 'Asia/Tokyo'`); err != nil {
				return err
			}
			return validate(ctx, q, in)
		}
	})
	ctx := t.Context()
	if err := h.authz.SetMemberships(ctx, host, "t1", []rbac.Membership{{Principal: identity("u"), ExpiresAt: h.now.Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	sudo := rbac.Change{Grant: []rbac.Binding{{Role: "cluster.sudo", Principal: identity("u")}}}
	if err := h.authz.Apply(ctx, h.as(t, "owner"), cluster, sudo); err != nil {
		t.Fatalf("a grant the host was asked about in one time zone, made in another: %v", err)
	}
}

func TestARoleGrantedOnALabeledScopeWhileItsLabelsWereCheckedIsTriedAgain(t *testing.T) {
	for _, op := range []string{"SetRole", "DeleteRole"} {
		t.Run(op, func(t *testing.T) {
			secret := cluster
			secret.Labels = rbac.Label{"level": {"high"}}
			open := rbac.Scope{Type: "cluster", ID: "c2"}
			var meanwhile func(context.Context) error
			h := labeled(t, func(c *rbac.Config) {
				resourceOf := c.ResourceOf
				c.ResourceOf = func(ctx context.Context, tenant string, s rbac.Scope) (rbac.Resource, error) {
					if s == secret.Scope() {
						return secret, nil
					}
					// Asked about the scope it is granted on, the host grants it on the labeled one.
					if do := meanwhile; s == open && do != nil {
						meanwhile = nil
						if err := do(ctx); err != nil {
							return rbac.Resource{}, err
						}
					}
					return resourceOf(ctx, tenant, s)
				}
			})
			ctx := t.Context()
			admin := roleAdmin(t, h)
			r := rbac.RoleDefinition{ID: "custom.viewer", Permissions: []rbac.Permission{view}, ResourceTypes: []string{"cluster"}}
			if err := h.authz.SetRole(ctx, admin, "t1", r); err != nil {
				t.Fatal(err)
			}
			h.seed(t, grant(open, r.ID, rbac.User, "pilot"))
			meanwhile = func(ctx context.Context) error {
				return h.authz.Import(ctx, host, "t1", []rbac.Grant{grant(secret.Scope(), r.ID, rbac.User, "pilot")})
			}
			change := func() error {
				if op == "DeleteRole" {
					return h.authz.DeleteRole(ctx, admin, "t1", r.ID)
				}
				widened := r
				widened.Permissions = []rbac.Permission{view, login}
				return h.authz.SetRole(ctx, admin, "t1", widened)
			}
			if err := change(); !errors.Is(err, rbac.ErrConflict) {
				t.Fatalf("granted on a labeled scope while its labels were checked: %v", err)
			}
			if err := change(); !errors.Is(err, rbac.ErrDenied) {
				t.Fatalf("tried again: %v", err)
			}
		})
	}
}

func TestAMemberWhoseIDSpellsTwoMembersIsAChangedMembership(t *testing.T) {
	var meanwhile func(context.Context) error
	h := meanwhileAsked(t, rbac.ViaApply, &meanwhile)
	ctx := t.Context()
	if err := h.authz.ImportGroups(ctx, host, "t1", []rbac.GroupDefinition{{ID: "ops"}}); err != nil {
		t.Fatal(err)
	}
	// An id the host can give, which reads as the two members' memberships one after the other.
	both := "a=false false \nuser:b"
	h.join(t, "a", "b", both)
	two := []rbac.Member{{Group: "ops", Principal: identity("a")}, {Group: "ops", Principal: identity("b")}}
	if err := h.authz.ImportMembers(ctx, host, "t1", two); err != nil {
		t.Fatal(err)
	}
	meanwhile = func(ctx context.Context) error {
		if err := h.authz.DeleteMembers(ctx, host, "t1", two); err != nil {
			return err
		}
		return h.authz.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "ops", Principal: identity(both)}})
	}
	sudo := rbac.Change{Grant: []rbac.Binding{{Role: "cluster.sudo", Principal: groupOf("ops")}}}
	if err := h.authz.Apply(ctx, h.as(t, "owner"), cluster, sudo); !errors.Is(err, rbac.ErrConflict) {
		t.Fatalf("a grant to a group whose members were replaced by one spelling them: %v", err)
	}
}

// A change's authority is read with the custom roles its actor's grants name, as of one moment, as
// a check reads them: a grant made and a role narrowed meanwhile can't refuse what no moment did.
func TestAChangesAuthorityIsReadWithItsCustomRolesAsOfOneMoment(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	// Each lets its holder grant cluster.login.
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_roles (tenant, id, permissions, resource_types)
		VALUES ('t1', 'custom.a', $1, '{cluster}'), ('t1', 'custom.b', $1, '{cluster}')`,
		[]string{string(view), string(login), string(grantC)}); err != nil {
		t.Fatal(err)
	}
	h.seed(t, grant(cluster.Scope(), "custom.a", rbac.User, "lead"))
	lead := h.as(t, "lead")
	h.as(t, "u")
	// Once they are read, the lead is granted b, and then a no longer lets it grant: at every
	// moment, one of them does.
	once := false
	rbac.SetReadingRoles(t, func() {
		if once {
			return
		}
		once = true
		if err := h.authz.Import(ctx, host, "t1", []rbac.Grant{grant(cluster.Scope(), "custom.b", rbac.User, "lead")}); err != nil {
			t.Error(err)
		}
		if _, err := h.pool.Exec(ctx, `UPDATE rbac_roles SET permissions = $1 WHERE id = 'custom.a'`, []string{string(view)}); err != nil {
			t.Error(err)
		}
	})
	if err := h.authz.Apply(ctx, lead, cluster, rbac.Change{Grant: []rbac.Binding{{Role: "cluster.login", Principal: identity("u")}}}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !once {
		t.Fatal("the change read its authority without reaching the hook")
	}
}

// A change granting a custom role reads each role it lists, through others too, once however many
// list it: granting one of 64 roles of 1,000 permissions that each list the next 32 reads as many
// entries of the roles' indexes, and as many pages of the permissions stored outside their rows, as
// granting one of 64 that each list the next. Walking whole rows, the read fetched, detoasted and
// hashed a role's permissions once for each role listing it: beside 300 roles each listing 64, a
// refused Apply took 1.3 s, against 40 ms where each listed the next, and one granting the role
// 2.6 s, half of it under its locks; they take 35 and 83 ms.
func TestAChangeReadsEachRoleItsRolesListOnceHoweverManyListIt(t *testing.T) {
	var perms []rbac.Permission
	var types []string
	for i := range 50 {
		types = append(types, fmt.Sprintf("t%02d", i))
		for j := range 20 {
			perms = append(perms, rbac.Permission(fmt.Sprintf("t%02d:v%02d", i, j)))
		}
	}
	big := rbac.RoleDefinition{ID: "big", Permissions: perms, ResourceTypes: types}
	h := setup(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), big)
		c.OnChange = nil
	})
	ctx := t.Context()
	// Each gives 1,000 permissions on 50 types, the power to grant on clusters among them.
	custom := []string{string(view), string(grantC)}
	for _, p := range perms[:998] {
		custom = append(custom, string(p))
	}
	customTypes := append(slices.Clone(types[:49]), "cluster")
	// Two rings of 64 roles, in one of which each lists the next, and in the other the next 32.
	for _, ring := range []struct {
		prefix string
		lists  int
	}{{"custom.next", 1}, {"custom.many", 32}} {
		if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_roles (tenant, id, permissions, resource_types, grantable_roles)
			SELECT 't1', $1::text || i, $2, $3, ARRAY(SELECT $1::text || ((i + k - 1) % 64 + 1) FROM generate_series(1, $4::int) k)
			FROM generate_series(1, 64) i`, ring.prefix, custom, customTypes, ring.lists); err != nil {
			t.Fatal(err)
		}
	}
	h.seed(t, grant(rbac.TenantRoot("t1"), "custom.next64", rbac.User, "u"), grant(rbac.TenantRoot("t1"), "custom.many64", rbac.User, "u"))
	u := h.as(t, "u")
	h.as(t, "w")
	// The entries and pages granting the first role of a ring reads, in a transaction it rolls back.
	read := func(role rbac.Role) (entries, toasted int64) {
		t.Helper()
		tx, err := h.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		// A plan caching each lookup of a role by its key (Memoize) hides from the indexes' counts a
		// walk looking a role up again for each role listing it, as one carrying each role's id and
		// list does: with it on, that walk read as many entries as the chain's, and with it off, 4,228
		// against 260.
		if _, err := tx.Exec(ctx, `SET LOCAL enable_memoize = off`); err != nil {
			t.Fatal(err)
		}
		startEntries, startPages := rolesRead(ctx, t, tx)
		if err := h.authz.WithTx(tx).Apply(ctx, u, cluster, rbac.Change{Grant: []rbac.Binding{{Role: role, Principal: identity("w")}}}); err != nil {
			t.Fatal(err)
		}
		entries, toasted = rolesRead(ctx, t, tx)
		return entries - startEntries, toasted - startPages
	}
	nextEntries, nextPages := read("custom.next1")
	if nextPages == 0 {
		t.Fatal("granting a role read no page of permissions stored outside the roles' rows")
	}
	if entries, pages := read("custom.many1"); entries > nextEntries*3/2 || pages > nextPages*3/2 {
		t.Errorf("granting a role of 64 each listing the next read %d entries of the roles' indexes and %d pages of their permissions, "+
			"and one of 64 each listing the next 32 read %d and %d", nextEntries, nextPages, entries, pages)
	}
}

// rolesRead is how many entries of rbac_roles' indexes, and rows of it scanned whole, tx has read,
// and how many pages of the TOAST table and index holding the values too large for its rows.
func rolesRead(ctx context.Context, t *testing.T, tx pgx.Tx) (entries, toasted int64) {
	t.Helper()
	if err := tx.QueryRow(ctx, `SELECT
		  (SELECT sum(pg_stat_get_xact_tuples_returned(oid)) FROM pg_class
		   WHERE oid = r.oid OR oid IN (SELECT indexrelid FROM pg_index WHERE indrelid = r.oid)),
		  (SELECT sum(pg_stat_get_xact_blocks_fetched(oid)) FROM pg_class
		   WHERE oid = r.reltoastrelid OR oid IN (SELECT indexrelid FROM pg_index WHERE indrelid = r.reltoastrelid))
		FROM pg_class r WHERE r.oid = 'rbac_roles'::regclass`).Scan(&entries, &toasted); err != nil {
		t.Fatal(err)
	}
	return entries, toasted
}

// What a change rests on is read by the memberships it names, however many others the tenant has
// in its groups.
func TestAChangeReadsTheStandingOfOnlyWhomItNames(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	h.groups(t, "g1", "g2")
	others := func(n int) {
		t.Helper()
		manyMembers(t, h, n, `INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
			SELECT 't1', 'g' || (1 + (random() < 0.5)::int), 'user', id FROM others`, "rbac_members")
	}
	h.as(t, "ann")
	// The pages of memberships and their indexes granting ann a role reads.
	read := func() int64 {
		t.Helper()
		tx, err := h.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		start := pagesRead(ctx, t, tx, "rbac_memberships")
		if err := h.authz.WithTx(tx).Import(ctx, host, "t1", []rbac.Grant{grant(cluster.Scope(), "cluster.login", rbac.User, "ann")}); err != nil {
			t.Fatal(err)
		}
		return pagesRead(ctx, t, tx, "rbac_memberships") - start
	}
	// Ten times as many others deepen the indexes, which a change reads a few pages more of, but
	// reading every membership would take ten times the pages.
	others(500)
	few := read()
	others(4500)
	if many := read(); many > few*3/2 {
		t.Fatalf("granting ann a role read %d pages of memberships, and %d once 4500 more were members of groups", few, many)
	}
}

// What a change rests on is costed by what it reads, however large the tenant's groups: costed as
// if it read every member, its statement would be compiled each time, which takes longer than
// reading what it names.
func TestAChangeReadsTheStandingOfWhomItNamesWithoutJIT(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	h.groups(t, "everyone")
	everyone := func(n int) {
		t.Helper()
		manyMembers(t, h, n, `INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
			SELECT 't1', 'everyone', 'user', id FROM others`, "rbac_members")
	}
	// Each kind a change doesn't name is sent as NULL, as stand sends it.
	cost := func(identities, groups []string) float64 {
		t.Helper()
		var plan []struct {
			Plan struct {
				Cost float64 `json:"Total Cost"`
			}
		}
		if err := h.pool.QueryRow(ctx, "EXPLAIN (FORMAT JSON) "+rbac.StandSQL, "t1", identities, groups, h.now).Scan(&plan); err != nil {
			t.Fatal(err)
		}
		return plan[0].Plan.Cost
	}
	one := []string{"user:u1"}
	everyone(1500)
	few := cost(one, nil)
	everyone(13500)
	for _, named := range []struct{ identities, groups []string }{{one, nil}, {nil, []string{"everyone"}}} {
		// PostgreSQL's default jit_above_cost.
		if c := cost(named.identities, named.groups); c >= 100000 {
			t.Fatalf("reading the standing of %+v is costed at %.0f, past JIT's threshold", named, c)
		}
	}
	// One identity's is costed alike in a tenant ten times as large: costed by its groups, it would
	// pass JIT's threshold once they are large enough.
	if many := cost(one, nil); many > few*3/2 {
		t.Fatalf("reading the standing of one identity is costed at %.0f, and %.0f once 13500 more were members of a group", few, many)
	}
}

// A check, and a change's read of its actor's authority, are costed by what they read of its
// membership and groups, below JIT's threshold, though the tenant is large and the identity is a
// member of every other tenant, in a group of each: counted by the tenant's selectivity and the
// identity's apart, its membership was counted as hundreds, and each group it is in as many again,
// so each statement was costed at over a million and compiled before it ran, for 400 ms, where
// running it took a tenth of a millisecond.
func TestReadsOfAnIdentityInManyTenantsAreCostedBelowJIT(t *testing.T) {
	h := crowded(t, pgtest.Open(t, ""))
	ctx := t.Context()
	h.groups(t, "crew", "ops")
	h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.Group, "crew"))
	u := h.as(t, "u", "crew", "ops")
	for _, q := range []string{
		// t1 holds most memberships and places, in groups nested in one another.
		`INSERT INTO rbac_memberships (tenant, principal_kind, principal_id) SELECT 't1', 'user', 'm' || i FROM generate_series(1, 20000) i`,
		`INSERT INTO rbac_groups (tenant, id) SELECT 't1', 'g' || i FROM generate_series(1, 200) i`,
		`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
		 SELECT 't1', 'g' || (i % 200 + 1), 'user', 'm' || i FROM generate_series(1, 20000) i
		 UNION ALL SELECT 't1', 'g' || i, 'group', 'g' || (i % 200 + 1) FROM generate_series(1, 200) i`,
		// u is a member of every other tenant, in its crew, which is in its g1.
		`INSERT INTO rbac_memberships (tenant, principal_kind, principal_id) SELECT 's' || j, 'user', 'u' FROM generate_series(1, 2000) j`,
		`INSERT INTO rbac_groups (tenant, id) SELECT 's' || j, 'crew' FROM generate_series(1, 2000) j`,
		`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
		 SELECT 's' || j, 'crew', 'user', 'u' FROM generate_series(1, 2000) j
		 UNION ALL SELECT 's' || j, 'g1', 'group', 'crew' FROM generate_series(1, 2000) j`,
		`ANALYZE rbac_memberships, rbac_members, rbac_groups, rbac_grants, rbac_denies, rbac_roles`,
	} {
		if _, err := h.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for what, f := range map[string]func(a *rbac.Authorizer) error{
		"a check": func(a *rbac.Authorizer) error { return a.Authorize(ctx, u, login, cluster) },
		"a change's read of its actor's authority": func(a *rbac.Authorizer) error {
			return rbac.ReadAuthority(ctx, a, u, []rbac.Resource{cluster})
		},
	} {
		func() {
			tx, err := h.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			rec := recording(tx)
			if err := f(h.authz.WithTx(rec)); err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			read := 0
			for i, sql := range rec.sqls {
				// The settings a batch plans its read with, and puts back, as it ran them.
				if strings.HasPrefix(sql, "SELECT pg_catalog.set_config(") {
					if _, err := tx.Exec(ctx, sql, rec.args[i]...); err != nil {
						t.Fatal(err)
					}
					continue
				}
				if !strings.Contains(sql, "rbac_memberships") {
					continue
				}
				read++
				// Planned for its arguments, as a connection's first five runs of a statement are, with the
				// settings it ran with.
				var plan []struct {
					Plan struct {
						Cost float64 `json:"Total Cost"`
					}
				}
				if err := tx.QueryRow(ctx, "EXPLAIN (FORMAT JSON) "+sql, rec.args[i]...).Scan(&plan); err != nil {
					t.Fatal(err)
				}
				// PostgreSQL's default jit_above_cost.
				if c := plan[0].Plan.Cost; c >= 100000 {
					t.Errorf("%s's statement reading its subject's membership is costed at %.0f, past JIT's threshold", what, c)
				}
			}
			if read == 0 {
				t.Fatalf("%s read no membership", what)
			}
		}()
	}
}

// recordingTx is a transaction that records the statements it runs, with their arguments, as Exec,
// Query and QueryRow run them or a batch holds them, in it and in the savepoints it begins.
type recordingTx struct {
	pgx.Tx
	*sent
}

// sent is what a recordingTx and its savepoints recorded, in order.
type sent struct {
	sqls []string
	args [][]any
}

func (r *sent) record(sql string, args []any) {
	r.sqls, r.args = append(r.sqls, sql), append(r.args, args)
}

func (tx *recordingTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tx.record(sql, args)
	return tx.Tx.Exec(ctx, sql, args...)
}

func (tx *recordingTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	tx.record(sql, args)
	return tx.Tx.Query(ctx, sql, args...)
}

func (tx *recordingTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	tx.record(sql, args)
	return tx.Tx.QueryRow(ctx, sql, args...)
}

func (tx *recordingTx) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults {
	for _, q := range b.QueuedQueries {
		tx.record(q.SQL, q.Arguments)
	}
	return tx.Tx.SendBatch(ctx, b)
}

func (tx *recordingTx) Begin(ctx context.Context) (pgx.Tx, error) {
	inner, err := tx.Tx.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &recordingTx{Tx: inner, sent: tx.sent}, nil
}

// recording is a recordingTx of tx.
func recording(tx pgx.Tx) *recordingTx { return &recordingTx{Tx: tx, sent: &sent{}} }

// What a change rests on is read in rows as many as whom it names, whichever plan PostgreSQL
// picks: it costs the memberships a change reaches as ten, so where sorting is dear, as at a
// small work_mem or in a large tenant, and under the generic plan a cached statement moves to, a
// join would compare each member with every membership found, which takes seconds for a group of
// 20,000, under the change's locks.
func TestAChangeReadsTheStandingOfALargeGroupInRowsAsMany(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	h.groups(t, "g1", "g2")
	const n = 2000
	manyMembers(t, h, 2*n, `INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
		SELECT 't1', 'g' || (1 + row_number() OVER () % 2), 'user', id FROM others`, "rbac_members")
	conn, err := h.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SET work_mem = '64kB'; PREPARE stand AS `+rbac.StandSQL); err != nil {
		t.Fatal(err)
	}
	// Each loop's rows, with those its filters removed, as a nested loop can compare each member
	// with every membership in a filter and pass on one.
	type node struct {
		Rows       float64 `json:"Actual Rows"`
		Filtered   float64 `json:"Rows Removed by Filter"`
		JoinFilter float64 `json:"Rows Removed by Join Filter"`
		Loops      float64 `json:"Actual Loops"`
		Plans      []node
	}
	var rows func(node) float64
	rows = func(p node) float64 {
		sum := (p.Rows + p.Filtered + p.JoinFilter) * p.Loops
		for _, c := range p.Plans {
			sum += rows(c)
		}
		return sum
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		var plan []struct{ Plan node }
		if _, err := conn.Exec(ctx, `SET plan_cache_mode = `+mode); err != nil {
			t.Fatal(err)
		}
		if err := conn.QueryRow(ctx, `EXPLAIN (ANALYZE, FORMAT JSON) EXECUTE stand('t1', NULL, '{g1}', now())`).Scan(&plan); err != nil {
			t.Fatal(err)
		}
		if r := rows(plan[0].Plan); r > 50*n {
			t.Fatalf("reading the standing of a group of %d under %s passed %.0f rows through its plan", n, mode, r)
		}
	}
}

// A small group's members are read alone, however large the tenant's other groups, by a change
// naming it, by Holders and by Holders as of a time: each statement reads the members of the groups
// it reaches planned for those groups' own size.
func TestASmallGroupsMembersAreReadAlone(t *testing.T) {
	h := labeled(t, banks)
	ctx := t.Context()
	h.groups(t, "everyone", "admins")
	for _, id := range []string{"a1", "a2", "a3"} {
		h.as(t, id, "admins")
	}
	h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.Group, "admins"))
	// The pages of the members, and of history, that each reads, in a transaction it rolls back.
	read := func(at time.Time) (change, holders, asOf int64) {
		t.Helper()
		tx, err := h.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		start := pagesRead(ctx, t, tx, "rbac_members")
		if err := h.authz.WithTx(tx).Import(ctx, host, "t1", []rbac.Grant{grant(rbac.TenantRoot("t1"), "bank.a", rbac.Group, "admins")}); err != nil {
			t.Fatal(err)
		}
		mid := pagesRead(ctx, t, tx, "rbac_members")
		if hs, err := h.authz.WithTx(tx).Holders(ctx, login, cluster); err != nil || len(hs) < 3 {
			t.Fatalf("Holders = %+v, %v", hs, err)
		}
		change, holders = mid-start, pagesRead(ctx, t, tx, "rbac_members")-mid
		if err := h.authz.WithTx(tx).AsOf(ctx, "t1", at, func(a *rbac.Authorizer) error {
			start := pagesRead(ctx, t, tx, "rbac_history")
			hs, err := a.Holders(ctx, login, cluster)
			if err == nil && len(hs) < 3 {
				err = fmt.Errorf("Holders as of now = %+v", hs)
			}
			asOf = pagesRead(ctx, t, tx, "rbac_history") - start
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return change, holders, asOf
	}
	others := func(n int) {
		t.Helper()
		manyMembers(t, h, n, `INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
			SELECT 't1', 'everyone', 'user', id FROM others`, "rbac_members", "rbac_history")
	}
	// Ten times as many others deepen the indexes, which each reads a few pages more of, but reading
	// every member would take ten times the pages.
	others(500)
	change, holders, asOf := read(dbNow(t, h))
	others(4500)
	moreChange, moreHolders, moreAsOf := read(dbNow(t, h))
	for _, c := range []struct {
		what      string
		few, many int64
	}{{"a change naming it", change, moreChange}, {"Holders", holders, moreHolders}, {"Holders as of a time", asOf, moreAsOf}} {
		if c.many > c.few*3/2 {
			t.Errorf("%s read %d pages, and %d once 4500 more were in another group", c.what, c.few, c.many)
		}
	}
}

// Holders reads, of the members of a large group a deny on the resource names, only the holders,
// now and as of a time: what reads them counts a function's rows as a thousand, and finding the
// holders among every member reads each one.
func TestHoldersReadsOnlyTheHoldersInTheGroupsADenyNames(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	h.groups(t, "everyone", "admins")
	h.as(t, "a1", "admins", "everyone")
	h.as(t, "a2", "admins")
	h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.Group, "admins"))
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, permissions)
		VALUES ('t1', 'cluster', 'c1', 'd', '{group:everyone}', '{cluster:login}')`); err != nil {
		t.Fatal(err)
	}
	// The pages of the members, and of history, that Holders reads, in a transaction it rolls back.
	read := func(at time.Time) (now, asOf int64) {
		t.Helper()
		tx, err := h.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		held := func(a *rbac.Authorizer) error {
			hs, err := a.Holders(ctx, login, cluster)
			if ps := holderPrincipals(hs); err == nil && (slices.Contains(ps, rbac.Principal{Kind: rbac.User, ID: "a1"}) ||
				!slices.Contains(ps, rbac.Principal{Kind: rbac.User, ID: "a2"})) {
				err = fmt.Errorf("Holders = %+v", hs)
			}
			return err
		}
		start := pagesRead(ctx, t, tx, "rbac_members")
		if err := held(h.authz.WithTx(tx)); err != nil {
			t.Fatal(err)
		}
		now = pagesRead(ctx, t, tx, "rbac_members") - start
		if err := h.authz.WithTx(tx).AsOf(ctx, "t1", at, func(a *rbac.Authorizer) error {
			start := pagesRead(ctx, t, tx, "rbac_history")
			err := held(a)
			asOf = pagesRead(ctx, t, tx, "rbac_history") - start
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return now, asOf
	}
	others := func(n int) {
		t.Helper()
		manyMembers(t, h, n, `INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
			SELECT 't1', 'everyone', 'user', id FROM others`, "rbac_members", "rbac_history")
	}
	others(500)
	now, asOf := read(dbNow(t, h))
	others(4500)
	moreNow, moreAsOf := read(dbNow(t, h))
	for _, c := range []struct {
		what      string
		few, many int64
	}{{"Holders", now, moreNow}, {"Holders as of a time", asOf, moreAsOf}} {
		if c.many > c.few*3/2 {
			t.Errorf("%s read %d pages, and %d once 4500 more were in the group a deny names", c.what, c.few, c.many)
		}
	}
}

// Holders and Members read the memberships of a large group they list in no more pages than they
// fill, and Holders as of a time a few pages for each version it reads: what reads them counts a
// function's rows as a thousand, and would look each member's up on its own, which as of a time
// reads its every version; and Members, looking each up by its key, read 80,000.
func TestHoldersAndMembersReadTheMembershipsOfALargeGroupInAsManyPages(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	h.groups(t, "everyone")
	h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.Group, "everyone"))
	// Only in a tenant this large does the planner, counting a function's rows as a thousand, look
	// each member's membership up on its own: at 5,000 it hashes them.
	const n = 20000
	manyMembers(t, h, n, `INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
		SELECT 't1', 'everyone', 'user', id FROM others`, "rbac_members", "rbac_history")
	// The pages table and its indexes fill.
	filled := func(table string) int64 {
		t.Helper()
		var pages int64
		if err := h.pool.QueryRow(ctx, `SELECT sum(pg_relation_size(oid) / current_setting('block_size')::bigint) FROM pg_class
			WHERE oid = $1::regclass OR oid IN (SELECT indexrelid FROM pg_index WHERE indrelid = $1::regclass)`, table).Scan(&pages); err != nil {
			t.Fatal(err)
		}
		return pages
	}
	at := dbNow(t, h)
	var records int64
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM rbac_history WHERE tenant = 't1'`).Scan(&records); err != nil {
		t.Fatal(err)
	}
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	held := func(a *rbac.Authorizer) error {
		hs, err := a.Holders(ctx, login, cluster)
		if err == nil && len(hs) < n {
			err = fmt.Errorf("Holders listed %d of the group's %d", len(hs), n)
		}
		return err
	}
	start := pagesRead(ctx, t, tx, "rbac_memberships")
	if err := held(h.authz.WithTx(tx)); err != nil {
		t.Fatal(err)
	}
	if read, fill := pagesRead(ctx, t, tx, "rbac_memberships")-start, filled("rbac_memberships"); read > 2*fill {
		t.Errorf("Holders read %d pages of memberships that fill %d", read, fill)
	}
	start = pagesRead(ctx, t, tx, "rbac_memberships")
	if ms, err := h.authz.WithTx(tx).Members(ctx, "t1", "everyone"); err != nil || len(ms) != n {
		t.Fatalf("Members listed %d of the group's %d: %v", len(ms), n, err)
	}
	if read, fill := pagesRead(ctx, t, tx, "rbac_memberships")-start, filled("rbac_memberships"); read > 2*fill {
		t.Errorf("Members read %d pages of memberships that fill %d", read, fill)
	}
	// History as of the time reads each version, and looks its row's up by its key in history's
	// index of an entity's versions for a later one, which costs a few pages however stale history's
	// statistics.
	if err := h.authz.WithTx(tx).AsOf(ctx, "t1", at, func(a *rbac.Authorizer) error {
		start := pagesRead(ctx, t, tx, "rbac_history")
		err := held(a)
		if read := pagesRead(ctx, t, tx, "rbac_history") - start; err == nil && read > 8*records {
			err = fmt.Errorf("Holders as of a time read %d pages of history for %d records", read, records)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// Holders and Members list a group's members in a statement PostgreSQL may run in parallel, as it
// runs every statement whose plan holds a Gather, however small its part: rbac_group_members, kept
// to the plan's leader, runs there in parallel mode, where a function may change a setting only by
// its SET clause, and one that set enable_seqscan itself failed the call (SQLSTATE 25000).
func TestHoldersAndMembersListAGroupInAParallelPlan(t *testing.T) {
	h := setupOn(t, pgtest.Open(t, "debug_parallel_query=on"))
	ctx := t.Context()
	h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.Group, "crew"))
	h.as(t, "u", "crew")
	holders, err := h.authz.Holders(ctx, login, cluster)
	if want := []rbac.Principal{identity("u")}; err != nil || !slices.Equal(holderPrincipals(holders), want) {
		t.Errorf("Holders = %+v, %v, want %v", holders, err, want)
	}
	if ms, err := h.authz.Members(ctx, "t1", "crew"); err != nil || len(ms) != 1 || ms[0].Principal != identity("u") {
		t.Errorf("Members = %+v, %v", ms, err)
	}
}

// A small group whose id other tenants use too, as each can name its own admins, is read alone in a
// large tenant, in every plan: Holders and Members read only its members' memberships, and
// DeleteGroup only its row of the groups. Counted by the tenant's selectivity and the id's apart, as
// if neither told anything of the other, a group of one was counted as a thousand or more, so
// Holders and Members hashed every membership in the table, every tenant's, and DeleteGroup, asking
// whether the group exists, read every tenant's groups to find it.
func TestASmallGroupWhoseIDOtherTenantsUseIsReadAlone(t *testing.T) {
	manage := rbac.RoleDefinition{ID: "tenant.groups", Permissions: []rbac.Permission{rbac.ManageGroups}, ResourceTypes: []string{rbac.TenantScope}}
	// Each of crowded's tenants has groups g1, g2 and g3.
	h := crowded(t, pgtest.Open(t, ""), func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), manage) })
	ctx := t.Context()
	h.seed(t, grant(rbac.TenantRoot("t1"), "tenant.groups", rbac.User, "boss"))
	boss := h.as(t, "boss")
	h.as(t, "u1", "g1")
	h.groups(t, "g2")
	h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.Group, "g1"))
	exec := func(q string) {
		t.Helper()
		if _, err := h.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	modes := []string{"", "force_custom_plan", "force_generic_plan"}
	// The pages of the memberships Holders and Members read, and of the groups DeleteGroup reads, in
	// transactions they roll back.
	of := map[string]string{"Holders": "memberships", "Members": "memberships", "DeleteGroup": "groups"}
	read := func() map[string]map[string]int64 {
		t.Helper()
		pages := map[string]map[string]int64{}
		for _, mode := range modes {
			func() {
				tx, err := h.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				if mode != "" {
					if _, err := tx.Exec(ctx, `SELECT set_config('plan_cache_mode', $1, true)`, mode); err != nil {
						t.Fatal(err)
					}
				}
				a := h.authz.WithTx(tx)
				pages[mode] = map[string]int64{}
				for _, c := range []struct {
					what string
					f    func() error
				}{
					{"Holders", func() error {
						hs, err := a.Holders(ctx, login, cluster)
						if err == nil && len(hs) != 1 {
							err = fmt.Errorf("Holders = %+v", hs)
						}
						return err
					}},
					{"Members", func() error {
						ms, err := a.Members(ctx, "t1", "g1")
						if err == nil && len(ms) != 1 {
							err = fmt.Errorf("Members = %+v", ms)
						}
						return err
					}},
					{"DeleteGroup", func() error { return a.DeleteGroup(ctx, boss, "t1", "g2") }},
				} {
					start := pagesRead(ctx, t, tx, "rbac_"+of[c.what])
					if err := c.f(); err != nil {
						t.Fatalf("%s: %v", c.what, err)
					}
					pages[mode][c.what] = pagesRead(ctx, t, tx, "rbac_"+of[c.what]) - start
				}
			}()
		}
		return pages
	}
	exec(`ANALYZE rbac_memberships, rbac_members, rbac_groups`)
	few := read()
	// 20,000 other members of t1, each in a group of ten of t1's own.
	exec(`INSERT INTO rbac_memberships (tenant, principal_kind, principal_id) SELECT 't1', 'user', 'o' || i FROM generate_series(1, 20000) i`)
	exec(`INSERT INTO rbac_groups (tenant, id) SELECT DISTINCT 't1', 'o' || (i / 10) FROM generate_series(1, 20000) i`)
	exec(`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id) SELECT 't1', 'o' || (i / 10), 'user', 'o' || i FROM generate_series(1, 20000) i`)
	exec(`ANALYZE rbac_memberships, rbac_members, rbac_groups`)
	for mode, pages := range read() {
		for what, n := range pages {
			if n > few[mode][what]+deeper {
				t.Errorf("at plan_cache_mode %q, %s read %d pages of %s beside a few other members of t1, and %d beside 20,000", mode, what, few[mode][what], of[what], n)
			}
		}
	}
}

// An identity that is a member of many tenants is read alone in a large one, in every plan: GroupsOf
// and Filter, asking whether it is a member there, read only its membership. Counted by the
// tenant's selectivity and the identity's apart, its membership was counted as a thousand or more,
// and EXISTS, planned for the first, read every tenant's memberships to find it.
func TestAnIdentityInManyTenantsIsReadAlone(t *testing.T) {
	h := crowded(t, pgtest.Open(t, ""))
	ctx := t.Context()
	u := h.as(t, "u", "g1")
	exec := func(q string) {
		t.Helper()
		if _, err := h.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	// u is a member of each of crowded's tenants too, and in each one's g1.
	exec(`INSERT INTO rbac_memberships (tenant, principal_kind, principal_id) SELECT 's' || j, 'user', 'u' FROM generate_series(1, 2000) j`)
	exec(`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id) SELECT 's' || j, 'g1', 'user', 'u' FROM generate_series(1, 2000) j`)
	modes := []string{"", "force_custom_plan", "force_generic_plan"}
	// The pages of the memberships each reads, in transactions it rolls back.
	read := func() map[string]map[string]int64 {
		t.Helper()
		pages := map[string]map[string]int64{}
		for _, mode := range modes {
			func() {
				tx, err := h.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				if mode != "" {
					if _, err := tx.Exec(ctx, `SELECT set_config('plan_cache_mode', $1, true)`, mode); err != nil {
						t.Fatal(err)
					}
				}
				a := h.authz.WithTx(tx)
				pages[mode] = map[string]int64{}
				for what, f := range map[string]func() error{
					"GroupsOf": func() error {
						groups, err := a.GroupsOf(ctx, "t1", u.Principal)
						if err == nil && !slices.Equal(groups, []string{"g1"}) {
							err = fmt.Errorf("GroupsOf = %v", groups)
						}
						return err
					},
					"Filter": func() error {
						return second(a.Filter(ctx, u, login, "t1", "cluster", rbac.Columns{Tenant: "tenant", Path: "path"}, 1))
					},
				} {
					start := pagesRead(ctx, t, tx, "rbac_memberships")
					if err := f(); err != nil {
						t.Fatalf("%s: %v", what, err)
					}
					pages[mode][what] = pagesRead(ctx, t, tx, "rbac_memberships") - start
				}
			}()
		}
		return pages
	}
	exec(`ANALYZE rbac_memberships, rbac_members`)
	few := read()
	exec(`INSERT INTO rbac_memberships (tenant, principal_kind, principal_id) SELECT 't1', 'user', 'o' || i FROM generate_series(1, 20000) i`)
	exec(`ANALYZE rbac_memberships, rbac_members`)
	for mode, pages := range read() {
		for what, n := range pages {
			if n > few[mode][what]+deeper {
				t.Errorf("at plan_cache_mode %q, %s read %d pages of memberships beside a few other members of t1, and %d beside 20,000", mode, what, few[mode][what], n)
			}
		}
	}
}

// deeper is how many more pages a change or a read of a few rows reads once ten times as many rows
// are beside them, each of its statements descending indexes a level deeper; reading those rows
// would take ten times the pages.
const deeper = 20

// generic is crowded on a pool whose sessions plan every statement as PostgreSQL plans one a
// connection has run five times, generically, costing each index by the tables' averages.
func generic(t *testing.T, mutate ...func(*rbac.Config)) *harness {
	t.Helper()
	return crowded(t, pgtest.Open(t, "plan_cache_mode=force_generic_plan"), mutate...)
}

// custom is setup on a pool whose sessions plan every statement for its arguments: at the default
// plan_cache_mode, a statement a connection runs a sixth time can turn generic, as a test that
// repeats a call on a pool's connections does.
func custom(t *testing.T, mutate ...func(*rbac.Config)) *harness {
	t.Helper()
	return setupOn(t, pgtest.Open(t, "plan_cache_mode=force_custom_plan"), mutate...)
}

// crowded is setupOn in a database of many small tenants beside t1, where a principal and a scope
// hold a grant or two, a group has a member or two, and a scope has an eligibility and a deny or
// two, which name a group. Writing them through history's trigger takes seconds, so a test process
// writes them once, in a template, and each test copies it: the rows and history's records of them,
// in the same places, with no statistics and no row visible to all, as writing them leaves.
func crowded(t *testing.T, pool *pgxpool.Pool, mutate ...func(*rbac.Config)) *harness {
	t.Helper()
	h := harnessOn(t, pool, mutate...)
	h.copyCrowd(t)
	return h
}

// copyCrowd copies crowded's tenants into h's tables, as migrating left them.
func (h *harness) copyCrowd(t *testing.T) {
	t.Helper()
	pgtest.Copy(t, h.pool, pgtest.Template(t, "crowded", crowd), crowdedTables...)
}

// unvacuumed has autovacuum leave tables of h's schema alone, so only the test analyzes or vacuums
// them.
func unvacuumed(t *testing.T, h *harness, tables ...string) {
	t.Helper()
	for _, table := range tables {
		if _, err := h.pool.Exec(t.Context(), `ALTER TABLE `+table+` SET (autovacuum_enabled = off)`); err != nil {
			t.Fatal(err)
		}
	}
}

// filled puts a grant, in a tenant of its own, in each of rbac_grants' partial indexes, an
// eligibility, a membership and a group's member in each of their tables', and a deny, whose records
// with theirs fill rbac_history's but for those of prunes: PostgreSQL keeps no height of an empty
// btree, so planning a statement reads the metapage of each empty one for each reference to the
// table, pages a count of what a search reads takes as its own, again wherever a statement is
// planned again, as a session does after another changes a schema.
func filled(t *testing.T, h *harness) {
	t.Helper()
	for _, q := range []string{
		`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, source, expires_at, condition)
		 VALUES ('filled', 'cluster', 'f', 'user', 'f', 'custom.f', 'activation', now() + interval '1 year', 'true')`,
		`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, expires_at, requires)
		 VALUES ('filled', 'cluster', 'f', 'user', 'f', 'custom.f', 3600, now() + interval '1 year', 'true')`,
		`INSERT INTO rbac_memberships (tenant, principal_kind, principal_id, expires_at) VALUES ('filled', 'user', 'f', now() + interval '1 year')`,
		`INSERT INTO rbac_groups (tenant, id) VALUES ('filled', 'f')`,
		`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id, expires_at) VALUES ('filled', 'f', 'user', 'f', now() + interval '1 year')`,
		`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
		 VALUES ('filled', 'cluster', 'f', 'f', '{user:f}', '{}', '{cluster:root}')`,
	} {
		if _, err := h.pool.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
}

// crowdedTables are the tables crowd writes, history last, as it records the others.
var crowdedTables = []string{
	"rbac_grants", "rbac_roles", "rbac_groups", "rbac_memberships", "rbac_members", "rbac_eligibilities", "rbac_denies", "rbac_history",
}

// crowd writes what crowded holds, as setupOn and crowding do. Autovacuum is off for the template's
// tables: a VACUUM of history while a statement writes it records the free space of earlier pages,
// where the writer then puts a small record, and the next, not fitting there, begins a page past the
// last one, leaving that page's room unused. The template would then hold a page more than its copy
// and every later record at another place. Copies are tables of their own, as migrating made them.
func crowd(ctx context.Context, pool *pgxpool.Pool) error {
	if err := rbac.Migrate(ctx, pool); err != nil {
		return err
	}
	for _, table := range crowdedTables {
		if _, err := pool.Exec(ctx, `ALTER TABLE `+table+` SET (autovacuum_enabled = off)`); err != nil {
			return err
		}
	}
	for _, q := range append([]string{creatorGrant}, crowding...) {
		if _, err := pool.Exec(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// crowding writes crowded's tenants beside t1.
var crowding = []string{
	`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
	 SELECT 's' || j, 'cluster', 'c' || i, 'user', 'u' || j || '-' || i, 'cluster.admin' FROM generate_series(1, 2000) j, generate_series(1, 10) i`,
	`INSERT INTO rbac_groups (tenant, id) SELECT 's' || j, 'g' || i FROM generate_series(1, 2000) j, generate_series(1, 3) i`,
	`INSERT INTO rbac_memberships (tenant, principal_kind, principal_id)
	 SELECT 's' || j, 'user', 'u' || j || '-' || i FROM generate_series(1, 2000) j, generate_series(1, 3) i`,
	`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
	 SELECT 's' || j, 'g' || i, 'user', 'u' || j || '-' || i FROM generate_series(1, 2000) j, generate_series(1, 3) i`,
	`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
	 SELECT 's' || j, 'cluster', 'c' || i, 'user', 'u' || j || '-' || i, 'cluster.sudo', 3600, ARRAY['group:g' || i]
	 FROM generate_series(1, 2000) j, generate_series(1, 2) i`,
	`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
	 SELECT 's' || j, 'cluster', 'c' || i, 'd', ARRAY['group:g' || i], ARRAY['user:u' || j || '-' || i], '{cluster:root}'
	 FROM generate_series(1, 2000) j, generate_series(1, 2) i`,
}

// A crowded copy is what writing it afresh makes. It holds the template's every row at the same
// place, and as many pages of each table and index; the template holds the rows writing afresh
// does, history's records of them among them, in the order they were written, but for what each
// writing makes anew: the grants' random ids, the times and the transactions. The copy has no
// statistics and no row visible to all, as nothing has vacuumed or analyzed it, its triggers are as
// migrating left them, and what is written next is recorded after what it copied.
func TestACrowdedCopyIsWhatWritingItAfreshMakes(t *testing.T) {
	ctx := t.Context()
	// Autovacuum analyzes and vacuums the copy's tables at its next visit to the database once they
	// are written, and once analyzed four of them before the test read that nothing had. Off for
	// them from before they are written, it leaves them as copying them did, which is what is checked:
	// an ANALYZE or VACUUM that copying ran would still show.
	copied := harnessOn(t, pgtest.Open(t, ""))
	unvacuumed(t, copied, crowdedTables...)
	copied.copyCrowd(t)
	copySchema := currentSchema(t, copied)
	empty := currentSchema(t, setup(t))
	if got, want := relationStats(t, copied, copySchema), relationStats(t, copied, empty); !maps.Equal(got, want) {
		t.Errorf("a copy's statistics are %v, not as migrating left them: %v", got, want)
	}
	if got, want := triggersOf(t, copied, copySchema), triggersOf(t, copied, empty); !slices.Equal(got, want) {
		t.Errorf("a copy's triggers are %v, not as migrating left them: %v", got, want)
	}
	for _, table := range crowdedTables {
		if fetched, rows := heapFetches(t, copied, copySchema+"."+table); fetched != rows {
			t.Errorf("an index-only scan of a copy's %s read %v of its %v rows from the table: some are visible to all", table, fetched, rows)
		}
	}

	template := pgtest.Template(t, "crowded", crowd)
	fresh := setupOn(t, pgtest.Open(t, ""))
	for _, q := range crowding {
		if _, err := fresh.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	afresh := currentSchema(t, fresh)
	for _, table := range crowdedTables {
		var rows, misplaced int
		if err := copied.pool.QueryRow(ctx, fmt.Sprintf(`SELECT (SELECT count(*) FROM %[1]s.%[3]s), (SELECT count(*) FROM (
			  (SELECT ctid, * FROM %[1]s.%[3]s EXCEPT ALL SELECT ctid, * FROM %[2]s.%[3]s)
			  UNION ALL (SELECT ctid, * FROM %[2]s.%[3]s EXCEPT ALL SELECT ctid, * FROM %[1]s.%[3]s)) d)`, copySchema, template, table)).Scan(&rows, &misplaced); err != nil {
			t.Fatal(err)
		}
		if misplaced != 0 {
			t.Errorf("%d of the %d rows of the template's %s aren't at the same place in its copy", misplaced, rows, table)
		}
		// But for what each writing makes anew: the grants' random ids, the times, the transactions,
		// and the bytes the times take as JSON.
		row := `to_jsonb(r) - '{created_at,updated_at}'::text[]`
		order := "r.ctid"
		switch table {
		case "rbac_grants":
			row = `to_jsonb(r) - '{id,created_at,updated_at}'::text[]`
		case "rbac_eligibilities":
			order = "r.id"
		case "rbac_history":
			row = `to_jsonb(r) - '{txid,recorded_at,effective_at,bytes,key,after}'::text[] || jsonb_build_object(
				'key', CASE WHEN r.entity = 'grant' THEN NULL ELSE r.key END,
				'after', CASE WHEN r.entity = 'grant' THEN r.after - 'id' ELSE r.after END - '{created_at,updated_at}'::text[])`
			order = "r.id"
		}
		written := func(schema string) string {
			return `SELECT row_number() OVER (ORDER BY ` + order + `), ` + row + ` FROM ` + schema + `.` + table + ` r`
		}
		var differ int
		var example *string
		if err := copied.pool.QueryRow(ctx, `SELECT count(*), min(d.row::text) FROM ((`+written(template)+` EXCEPT ALL `+written(afresh)+`)
			UNION ALL (`+written(afresh)+` EXCEPT ALL `+written(template)+`)) d (n, row)`).Scan(&differ, &example); err != nil {
			t.Fatal(err)
		}
		if differ != 0 || rows == 0 && table != "rbac_roles" {
			t.Errorf("%d of the %d rows of the template's %s differ from writing it afresh, such as %v", differ, rows, table, example)
		}
	}
	for _, sequence := range []string{"rbac_eligibilities_id_seq", "rbac_history_id_seq"} {
		var inCopy, inTemplate string
		if err := fresh.pool.QueryRow(ctx, `SELECT (SELECT row(last_value, is_called)::text FROM `+copySchema+`.`+sequence+`),
			(SELECT row(last_value, is_called)::text FROM `+template+`.`+sequence+`)`).Scan(&inCopy, &inTemplate); err != nil {
			t.Fatal(err)
		}
		if inCopy != inTemplate {
			t.Errorf("a copy's %s is %s, and the template's %s", sequence, inCopy, inTemplate)
		}
	}
	// The pages of each table and index are as many as the template's, and as a fresh writing's but
	// for the few the times' lengths move, and those of the index of the grants' random ids, which
	// leave its pages as full as the order they happen to come in: two writings of its 20,000 keys
	// came 12% apart, so it is held to a quarter; the copy is held to the template's exactly.
	copies, templates, written := relationPages(t, copied, copySchema), relationPages(t, copied, template), relationPages(t, copied, afresh)
	for relation, pages := range templates {
		if copies[relation] != pages {
			t.Errorf("a copy's %s has %d pages, and the template's %d", relation, copies[relation], pages)
		}
		within := max(1, pages/50)
		if relation == "rbac_grants_pkey" {
			within = pages / 4
		}
		if diff := written[relation] - pages; max(diff, -diff) > within {
			t.Errorf("a fresh writing's %s has %d pages, and the template's %d", relation, written[relation], pages)
		}
	}
	// What is written next is recorded after what the copy holds, by the triggers it left enabled.
	if _, err := copied.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		VALUES ('t1', 'cluster', 'c1', 'user', 'next', 'cluster.login')`); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := copied.pool.QueryRow(ctx, `SELECT id FROM rbac_history WHERE principal = 'user:next'`).Scan(&id); err != nil || id != 46009 {
		t.Errorf("a grant written to a copy was recorded as %d, not after its 46001 records and its 7 transactions' commit records: %v", id, err)
	}
}

// currentSchema is the schema of h's pool's connections, quoted.
func currentSchema(t *testing.T, h *harness) string {
	t.Helper()
	var schema string
	if err := h.pool.QueryRow(t.Context(), `SELECT quote_ident(current_schema())`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	return schema
}

// relationPages is how many pages each table and index of schema has, by name.
func relationPages(t *testing.T, h *harness, schema string) map[string]int64 {
	t.Helper()
	return relationValues[int64](t, h, `SELECT relname::text, pg_relation_size(oid) / current_setting('block_size')::int FROM pg_class
		WHERE relnamespace = $1::regnamespace AND relkind IN ('r', 'i')`, schema)
}

// relationStats is what the statistics say of each table and index of schema, by name: its rows,
// its pages and those visible to all, and how many of its columns were analyzed.
func relationStats(t *testing.T, h *harness, schema string) map[string]string {
	t.Helper()
	return relationValues[string](t, h, `SELECT c.relname::text, concat_ws(' ', c.reltuples, c.relpages, c.relallvisible,
		  (SELECT count(*) FROM pg_statistic s WHERE s.starelid = c.oid))
		FROM pg_class c WHERE c.relnamespace = $1::regnamespace AND c.relkind IN ('r', 'i')`, schema)
}

func relationValues[V any](t *testing.T, h *harness, query, schema string) map[string]V {
	t.Helper()
	rows, err := h.pool.Query(t.Context(), query, schema)
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]V{}
	var name string
	var value V
	if _, err := pgx.ForEachRow(rows, []any{&name, &value}, func() error {
		values[name] = value
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return values
}

// triggersOf is each trigger of schema's tables and how it is enabled.
func triggersOf(t *testing.T, h *harness, schema string) []string {
	t.Helper()
	rows, err := h.pool.Query(t.Context(), `SELECT concat_ws(' ', c.relname, g.tgname, g.tgenabled) FROM pg_trigger g
		JOIN pg_class c ON c.oid = g.tgrelid WHERE c.relnamespace = $1::regnamespace AND NOT g.tgisinternal ORDER BY 1`, schema)
	if err != nil {
		t.Fatal(err)
	}
	triggers, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return triggers
}

// heapFetches is how many rows an index-only scan of every row of table read from the table, as
// the visibility map doesn't mark their pages visible to all, and how many it scanned.
func heapFetches(t *testing.T, h *harness, table string) (fetched, rows float64) {
	t.Helper()
	ctx := t.Context()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan = off; SET LOCAL enable_bitmapscan = off`); err != nil {
		t.Fatal(err)
	}
	var plan []struct {
		Plan struct {
			Plans []struct {
				NodeType    string  `json:"Node Type"`
				HeapFetches float64 `json:"Heap Fetches"`
				ActualRows  float64 `json:"Actual Rows"`
			}
		}
	}
	if err := tx.QueryRow(ctx, `EXPLAIN (ANALYZE, FORMAT JSON) SELECT count(*) FROM `+table).Scan(&plan); err != nil {
		t.Fatal(err)
	}
	if len(plan) != 1 || len(plan[0].Plan.Plans) != 1 || plan[0].Plan.Plans[0].NodeType != "Index Only Scan" {
		t.Fatalf("counting %s's rows was planned as %+v, not as an index-only scan", table, plan)
	}
	scan := plan[0].Plan.Plans[0]
	return scan.HeapFetches, scan.ActualRows
}

// A check, a list of what a subject may do and a change's authority read, of the grants, only the
// subject's principals' on the path under a generic plan, and of the groups, only its own, as
// GroupsOf reads them and as a change reads an actor's in a nested group: there an index leading to
// a scope or a principal alone looks as cheap as the key index, and would read every grant on a busy
// tenant, or of a group granted on every cluster; and the groups a group is in, joined to the
// tenant's members, would read every one.
func TestChecksUnderAGenericPlanReadOnlyTheirSubjectsGrants(t *testing.T) {
	h := generic(t)
	ctx := t.Context()
	h.groups(t, "builders", "everyone")
	ann := h.as(t, "ann", "inner")
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id) VALUES ('t1', 'builders', 'group', 'inner')`); err != nil {
		t.Fatal(err)
	}
	owner := rbac.Subject{Principal: rbac.Principal{Kind: rbac.User, ID: "owner"}}
	h.as(t, owner.Principal.ID)
	boss := h.as(t, "boss", "inner")
	sudo := grant(cluster.Scope(), "cluster.sudo", rbac.Group, "builders")
	sudo.Condition = rbac.Condition{Expression: `subject.id == "ann"`}
	h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.User, "ann"), sudo, grant(cluster.Scope(), "cluster.admin", rbac.User, "boss"))
	// The pages of the grants and the members, and their indexes, each reads, in a transaction it
	// rolls back.
	read := func() map[string]int64 {
		t.Helper()
		pages := map[string]int64{}
		for what, f := range map[string]func(a *rbac.Authorizer) error{
			"Authorize":                   func(a *rbac.Authorizer) error { return a.Authorize(ctx, ann, login, cluster) },
			"Authorize under a condition": func(a *rbac.Authorizer) error { return a.Authorize(ctx, ann, root, cluster) },
			"Permissions":                 func(a *rbac.Authorizer) error { return second(a.Permissions(ctx, ann, cluster)) },
			"Permissions on the tenant":   func(a *rbac.Authorizer) error { return second(a.Permissions(ctx, ann, tenantT1)) },
			"Grantable":                   func(a *rbac.Authorizer) error { return second(a.Grantable(ctx, owner, cluster)) },
			"Apply": func(a *rbac.Authorizer) error {
				return a.Apply(ctx, owner, cluster, rbac.Change{Grant: []rbac.Binding{{Role: "cluster.login", Principal: ann.Principal}}})
			},
			// Granted again as it is stored, which the change looks up by its whole key.
			"Apply under a condition": func(a *rbac.Authorizer) error {
				return a.Apply(ctx, owner, cluster, rbac.Change{Grant: []rbac.Binding{sudo.Binding}})
			},
			"Grantable in a nested group": func(a *rbac.Authorizer) error { return second(a.Grantable(ctx, boss, cluster)) },
			"Apply in a nested group": func(a *rbac.Authorizer) error {
				return a.Apply(ctx, boss, cluster, rbac.Change{Grant: []rbac.Binding{{Role: "cluster.login", Principal: owner.Principal}}})
			},
			"GroupsOf": func(a *rbac.Authorizer) error { return second(a.GroupsOf(ctx, "t1", ann.Principal)) },
		} {
			func() {
				tx, err := h.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				for _, table := range []string{"rbac_grants", "rbac_members"} {
					pages[what+" of "+table] -= pagesRead(ctx, t, tx, table)
				}
				if err := f(h.authz.WithTx(tx)); err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				for _, table := range []string{"rbac_grants", "rbac_members"} {
					pages[what+" of "+table] += pagesRead(ctx, t, tx, table)
				}
			}()
		}
		return pages
	}
	// Others hold a role on the tenant and are in another group, and builders hold one on each of
	// as many clusters.
	others := func(n int) {
		t.Helper()
		manyMembers(t, h, n, `, members AS (INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
			  SELECT 't1', 'everyone', 'user', id FROM others)
			INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
			SELECT 't1', 'tenant', 't1', 'user', id, 'cluster.login' FROM others
			UNION ALL SELECT 't1', 'cluster', id, 'group', 'builders', 'cluster.login' FROM others`, "rbac_grants", "rbac_members")
	}
	others(500)
	few := read()
	others(4500)
	for what, many := range read() {
		if many > few[what]*3/2+deeper {
			t.Errorf("%s read %d pages, and %d once 4500 more were on the tenant, in another group and builders'", what, few[what], many)
		}
	}
}

// A check reads its subject's grants from an index alone, under a generic plan too: a plan picks
// the narrower indexes leading to a scope or to a principal over the key, so they hold what a check
// reads, as the key does, or it would read each grant's row, which grants made at different times
// have on pages of their own.
func TestChecksReadTheirGrantsFromAnIndexAlone(t *testing.T) {
	for _, plan := range []string{"custom", "generic"} {
		t.Run(plan, func(t *testing.T) {
			var h *harness
			if plan == "generic" {
				h = generic(t)
			} else {
				h = setup(t)
			}
			ctx := t.Context()
			ann := h.as(t, "ann", "builders")
			held := 0
			for _, s := range []rbac.Scope{cluster.Scope(), {Type: "workspace", ID: "w1"}, {Type: "org", ID: "o1"}, rbac.TenantRoot("t1")} {
				for _, r := range []rbac.Role{"cluster.login", "cluster.sudo", "cluster.admin"} {
					h.seed(t, grant(s, r, rbac.User, "ann"), grant(s, r, rbac.Group, "builders"))
					held += 2
					manyMembers(t, h, 300, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
						SELECT 't1', 'tenant', 't1', 'user', id, 'cluster.login' FROM others`, "rbac_grants")
				}
			}
			grantsVisibleToAll(t, h)
			tx, err := h.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			start := grantRowsRead(ctx, t, tx)
			if err := h.authz.WithTx(tx).Authorize(ctx, ann, login, cluster); err != nil {
				t.Fatal(err)
			}
			if read := grantRowsRead(ctx, t, tx) - start; read > int64(held/4) {
				t.Errorf("a check of a subject holding %d grants read %d pages of the table's rows", held, read)
			}
		})
	}
}

// grantsVisibleToAll vacuums rbac_grants until its visibility map marks every row visible to all, so
// a scan of an index can skip the rows.
func grantsVisibleToAll(t *testing.T, h *harness) {
	t.Helper()
	visibleToAll(t, h, "rbac_grants", `VACUUM rbac_grants`)
}

// visibleToAll runs vacuum until the visibility map marks every page of table visible to all.
// VACUUM marks none so while a snapshot older than its rows is open elsewhere in the database, such
// as another run's: it waits up to 30 seconds for that to end, and then skips the test, or fails it
// in CI, as outwaited says.
func visibleToAll(t *testing.T, h *harness, table, vacuum string) {
	t.Helper()
	ctx := t.Context()
	const wait = 30 * time.Second
	ci, _ := strconv.ParseBool(os.Getenv("CI"))
	for deadline := time.Now().Add(wait); ; time.Sleep(50 * time.Millisecond) {
		if _, err := h.pool.Exec(ctx, vacuum); err != nil {
			t.Fatal(err)
		}
		var visible bool
		var open time.Duration
		var session string
		if err := h.pool.QueryRow(ctx, `SELECT c.relallvisible >= c.relpages, coalesce(s.open, '0'), coalesce(s.session, '')
			FROM pg_class c LEFT JOIN LATERAL (
			  SELECT now() - xact_start AS open, format('pid %s, %s: %s', pid, state, left(query, 200)) AS session
			  FROM pg_stat_activity
			  WHERE datname = current_database() AND pid <> pg_backend_pid()
			    AND age(backend_xmin) >= (SELECT min(age(xmin)) FROM `+table+`)
			  ORDER BY xact_start LIMIT 1) s ON true
			WHERE c.oid = $1::regclass`, table).Scan(&visible, &open, &session); err != nil {
			t.Fatal(err)
		}
		if visible {
			return
		}
		if giveUp, skip := outwaited(open, wait, time.Now().After(deadline), ci); giveUp {
			why := fmt.Sprintf("a snapshot open for %v elsewhere in the database keeps the rows of %s from being visible to all: %s", open.Round(time.Second), table, session)
			if skip {
				t.Skip(why)
			}
			t.Fatal(why)
		}
	}
}

// outwaited is whether visibleToAll stops waiting for a snapshot open for open, whether or not it
// is late past its wait, and whether it then skips the test rather than failing it. On a database
// other runs share, it skips at once where the snapshot has been open longer than the wait already,
// as one left open so long, such as an idle session's, seldom ends meanwhile. In CI, where each run
// has a database of its own, only the run's own sessions hold snapshots, so one it can't wait out
// is a session a test left open, which a skip would hide: it fails, once it has waited.
func outwaited(open, wait time.Duration, late, ci bool) (giveUp, skip bool) {
	if ci {
		return late, false
	}
	return late || open > wait, true
}

func TestVisibilityWaitsFailInCIRatherThanSkip(t *testing.T) {
	const wait = 30 * time.Second
	for _, open := range []time.Duration{0, wait, time.Hour} {
		for _, late := range []bool{false, true} {
			if giveUp, skip := outwaited(open, wait, late, true); giveUp != late || skip {
				t.Errorf("in CI, for a snapshot open for %v, late %t, it gives up %t and skips %t", open, late, giveUp, skip)
			}
			if giveUp, skip := outwaited(open, wait, late, false); giveUp != (late || open > wait) || !skip {
				t.Errorf("on a shared database, for a snapshot open for %v, late %t, it gives up %t and skips %t", open, late, giveUp, skip)
			}
		}
	}
}

// grantRowsRead is how many pages of rbac_grants itself, not its indexes, tx has read: its rows and
// its visibility map.
func grantRowsRead(ctx context.Context, t *testing.T, tx pgx.Tx) int64 {
	t.Helper()
	var n int64
	if err := tx.QueryRow(ctx, `SELECT pg_stat_get_xact_blocks_fetched('rbac_grants'::regclass)`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Filter, its condition in the host's query, and Reachable read their subject's grants from an index
// alone, under a generic plan too, as a check does: they told the broad principals' grants by their
// kind, which no index of the grants holds, so they read the row of each grant of the subject's on
// the listed types, as one on each of thousands of clusters it created, which grants made at
// different times have on pages of their own.
func TestListingsReadTheirGrantsFromAnIndexAlone(t *testing.T) {
	for _, plan := range []string{"force_custom_plan", "force_generic_plan"} {
		t.Run(plan, func(t *testing.T) {
			h := crowded(t, pgtest.Open(t, "plan_cache_mode="+plan))
			ctx := t.Context()
			hostTable(t, h)
			u := h.as(t, "u")
			// u's grants, each made beside others' grants, as grants made over time are.
			const held = 1000
			manyMembers(t, h, held, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
				SELECT 't1', 'cluster', id, 'user', id, 'cluster.login' FROM others
				UNION ALL SELECT 't1', 'cluster', id, 'user', 'u', 'cluster.login' FROM others`, "rbac_grants")
			grantsVisibleToAll(t, h)
			tx, err := h.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			a := h.authz.WithTx(tx)
			for _, c := range []struct {
				what string
				f    func() error
			}{
				{"Filter and its condition", func() error {
					pred, err := a.Filter(ctx, u, login, "t1", "cluster", rbac.Columns{Tenant: "tenant", Path: "path"}, 1)
					if err != nil {
						return err
					}
					var n int
					return tx.QueryRow(ctx, `SELECT count(*) FROM clusters WHERE `+pred.SQL, pred.Args...).Scan(&n)
				}},
				{"Reachable", func() error {
					reach, err := a.Reachable(ctx, u, login, "t1", "cluster")
					if err == nil && len(reach.Scopes) != held {
						err = fmt.Errorf("Reachable reached %d scopes", len(reach.Scopes))
					}
					return err
				}},
			} {
				start := grantRowsRead(ctx, t, tx)
				if err := c.f(); err != nil {
					t.Fatalf("%s: %v", c.what, err)
				}
				if read := grantRowsRead(ctx, t, tx) - start; read > held/100 {
					t.Errorf("%s of a subject holding %d grants read %d pages of the table's rows", c.what, held, read)
				}
			}
		})
	}
}

// Filter, its condition in the host's query, and Reachable read, of the grants, only the subject's
// principals' on scopes of the types a resource's path holds, a type at a time, under a generic plan
// too: of a range of each type's scopes, a plan can seek only one, and reading every grant of the
// principals instead reads a group's on thousands of resources of another type; and a range of
// every tenant's grants on clusters, by the scope alone, looks as cheap as the subject's.
func TestListingsUnderAGenericPlanReadOnlyTheirSubjectsGrants(t *testing.T) {
	volumes := rbac.RoleDefinition{ID: "volume.admin", Permissions: []rbac.Permission{"volume:view"}, ResourceTypes: []string{"volume"}}
	h := generic(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), volumes) })
	ctx := t.Context()
	hostTable(t, h)
	ann := h.as(t, "ann", "builders")
	h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.User, "ann"))
	read := func() map[string]int64 {
		t.Helper()
		tx, err := h.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		a := h.authz.WithTx(tx)
		var pred rbac.Predicate
		pages := map[string]int64{}
		for _, c := range []struct {
			what string
			f    func() error
		}{
			{"Filter", func() (err error) {
				pred, err = a.Filter(ctx, ann, login, "t1", "cluster", rbac.Columns{Tenant: "tenant", Path: "path"}, 1)
				return err
			}},
			{"Filter's condition", func() error {
				var n int
				if err := tx.QueryRow(ctx, `SELECT count(*) FROM clusters WHERE `+pred.SQL, pred.Args...).Scan(&n); err != nil || n != 1 {
					return fmt.Errorf("listed %d, %w", n, err)
				}
				return nil
			}},
			{"Reachable", func() error { return second(a.Reachable(ctx, ann, login, "t1", "cluster")) }},
		} {
			start := pagesRead(ctx, t, tx, "rbac_grants")
			if err := c.f(); err != nil {
				t.Fatalf("%s: %v", c.what, err)
			}
			pages[c.what] = pagesRead(ctx, t, tx, "rbac_grants") - start
		}
		return pages
	}
	// Others hold a role on a cluster each, and builders one on each of as many volumes.
	others := func(n int) {
		t.Helper()
		manyMembers(t, h, n, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
			SELECT 't1', 'cluster', id, 'user', id, 'cluster.login' FROM others
			UNION ALL SELECT 't1', 'volume', id, 'group', 'builders', 'volume.admin' FROM others`, "rbac_grants")
	}
	others(500)
	few := read()
	others(4500)
	for what, many := range read() {
		if many > few[what]*3/2+deeper {
			t.Errorf("%s read %d pages of grants, and %d once 4500 more were on clusters and builders' on volumes", what, few[what], many)
		}
	}
}

// customSearches are Filter, Reachable and Holders by u on c0 of the host's table, each with what it
// read of rbac_grants, on a's transaction tx.
func customSearches(ctx context.Context, t *testing.T, tx pgx.Tx, a *rbac.Authorizer, u rbac.Subject, c0 rbac.Resource) map[string]int64 {
	t.Helper()
	pages := map[string]int64{}
	for what, f := range map[string]func() error{
		"Filter": func() error {
			return second(a.Filter(ctx, u, login, "t1", "cluster", rbac.Columns{Tenant: "tenant", Path: "path"}, 1))
		},
		"Reachable": func() error { return second(a.Reachable(ctx, u, login, "t1", "cluster")) },
		"Holders": func() error {
			hs, err := a.Holders(ctx, login, c0)
			if err == nil && !slices.Equal(holderPrincipals(hs), []rbac.Principal{u.Principal}) {
				err = fmt.Errorf("Holders = %+v", hs)
			}
			return err
		},
	} {
		start := pagesRead(ctx, t, tx, "rbac_grants")
		if err := f(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		pages[what] = pagesRead(ctx, t, tx, "rbac_grants") - start
	}
	return pages
}

// grantedCustomly is h with the host's table, u holding login on its c0, and a custom role giving
// login on clusters that n others hold, each on a cluster of its own, as others grants more.
func grantedCustomly(t *testing.T, h *harness, n int) (u rbac.Subject, c0 rbac.Resource, others func(n int)) {
	t.Helper()
	resources := hostTable(t, h)
	u = h.as(t, "u")
	h.seed(t, grant(resources[0].Scope(), "cluster.login", rbac.User, "u"))
	if _, err := h.pool.Exec(t.Context(), `INSERT INTO rbac_roles (tenant, id, permissions, resource_types)
		VALUES ('t1', 'custom.view', '{cluster:view,cluster:login}', '{cluster}')`); err != nil {
		t.Fatal(err)
	}
	others = func(n int) {
		t.Helper()
		manyMembers(t, h, n, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
			SELECT 't1', 'cluster', id, 'user', id, 'custom.view' FROM others`, "rbac_grants")
	}
	others(n)
	return u, resources[0], others
}

// Filter, Reachable and Holders read, of the grants of custom roles, only the public's and the
// tenant's members' on the scopes they read, which of those roles give through them, under a
// generic plan too: tested for the custom prefix as they were read, the grants were read by the
// custom roles' index on the tenant alone, which a generic plan costs as an average tenant's few,
// so each search read every grant of a custom role in the tenant, once for each type or scope.
func TestSearchesUnderAGenericPlanReadOnlyTheBroadGrantsOfCustomRoles(t *testing.T) {
	h := generic(t)
	ctx := t.Context()
	u, c0, others := grantedCustomly(t, h, 500)
	read := func() map[string]int64 {
		t.Helper()
		tx, err := h.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		return customSearches(ctx, t, tx, h.authz.WithTx(tx), u, c0)
	}
	few := read()
	others(4500)
	for what, many := range read() {
		if many > few[what]*3/2+deeper {
			t.Errorf("%s read %d pages of grants, and %d once 4500 more held a custom role on clusters", what, few[what], many)
		}
	}
}

// At the default plan_cache_mode, a connection that has run a search five times reads no more on its
// sixth, in a tenant whose members and the public hold custom roles on thousands of scopes: there
// PostgreSQL planned which custom roles those grants name generically, by the custom roles' index
// on the tenant alone, and read every grant of one in the tenant, once for each type.
func TestSearchesReadAsMuchOnceAConnectionPlansThemGenerically(t *testing.T) {
	h := crowded(t, pgtest.Open(t, "pool_max_conns=1"))
	ctx := t.Context()
	c0 := hostTable(t, h)[0]
	u := h.as(t, "u")
	h.seed(t, grant(c0.Scope(), "cluster.login", rbac.User, "u"))
	for _, q := range []string{
		`INSERT INTO rbac_roles (tenant, id, permissions, resource_types)
		  SELECT 't1', 'custom.r' || i, '{cluster:view,cluster:login}', '{cluster}' FROM generate_series(1, 300) i`,
		`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		  SELECT 't1', 'cluster', 'k' || i, 'members', 't1', 'custom.r' || (i % 300 + 1) FROM generate_series(1, 3000) i`,
		`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		  SELECT 't1', 'workspace', 'ws' || i, 'public', '', 'custom.r' || (i % 300 + 1) FROM generate_series(1, 3000) i`,
		`ANALYZE rbac_grants, rbac_roles`,
	} {
		if _, err := h.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	var first map[string]int64
	for run := range 8 {
		func() {
			tx, err := h.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			pages := customSearches(ctx, t, tx, h.authz.WithTx(tx), u, c0)
			if first == nil {
				first = pages
			}
			for what, n := range pages {
				if n > first[what]*3/2+deeper {
					t.Errorf("%s read %d pages of grants on its first run on a connection, and %d on run %d", what, first[what], n, run+1)
				}
			}
		}()
	}
}

// Filter, Reachable and Holders read as much of the grants in every plan whatever their statistics
// count: by statistics from before the tenant granted custom roles to its users, as autovacuum
// leaves them until a tenth of the grants are new, or by none, as after a restore, every plan read
// which custom roles the public's and the members' grants name through the custom roles' index on
// the tenant alone, which the planner counted as holding a few, every grant of one in the tenant, to
// anyone and on any type, once for each broad key and type or scope.
func TestSearchesReadTheBroadGrantsOfCustomRolesAsMuchWhateverTheStatistics(t *testing.T) {
	volumes := rbac.RoleDefinition{ID: "volume.admin", Permissions: []rbac.Permission{"volume:view"}, ResourceTypes: []string{"volume"}}
	h := setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), volumes) })
	ctx := t.Context()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := h.pool.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Autovacuum would analyze the grants again.
	exec(`ALTER TABLE rbac_grants SET (autovacuum_enabled = off)`)
	c0 := hostTable(t, h)[0]
	u := h.as(t, "u")
	h.seed(t, grant(c0.Scope(), "cluster.login", rbac.User, "u"))
	// Others' grants on volumes, which no search of clusters reads.
	exec(`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		SELECT 't1', 'volume', 'v' || i, 'user', 'o' || (i % 2000), 'volume.admin' FROM generate_series(1, 20000) i`)
	exec(`INSERT INTO rbac_roles (tenant, id, permissions, resource_types)
		SELECT 't1', 'custom.r' || i, '{volume:view}', '{volume}' FROM generate_series(1, 100) i`)
	exec(`ANALYZE rbac_grants`)
	// Under a tenth of the grants.
	exec(`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		SELECT 't1', 'volume', 'r' || i, 'user', 'o' || (i % 2000), 'custom.r' || (i % 100 + 1) FROM generate_series(1, 2000) i`)
	modes := []string{"", "force_custom_plan", "force_generic_plan"}
	read := func() map[string]map[string]int64 {
		t.Helper()
		pages := map[string]map[string]int64{}
		for _, mode := range modes {
			func() {
				tx, err := h.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				if mode != "" {
					if _, err := tx.Exec(ctx, `SELECT set_config('plan_cache_mode', $1, true)`, mode); err != nil {
						t.Fatal(err)
					}
				}
				pages[mode] = customSearches(ctx, t, tx, h.authz.WithTx(tx), u, c0)
			}()
		}
		return pages
	}
	stale := read()
	// None, as for a table never analyzed.
	if err := h.pool.QueryRow(ctx, `SELECT count(pg_clear_relation_stats(current_schema()::text, c.relname::text))
		FROM pg_class c WHERE c.oid = 'rbac_grants'::regclass OR c.oid IN (SELECT indexrelid FROM pg_index WHERE indrelid = 'rbac_grants'::regclass)`).Scan(new(int)); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(ctx, `SELECT count(pg_clear_attribute_stats(current_schema()::text, 'rbac_grants', attname, false))
		FROM pg_attribute WHERE attrelid = 'rbac_grants'::regclass AND attnum > 0 AND NOT attisdropped`).Scan(new(int)); err != nil {
		t.Fatal(err)
	}
	none := read()
	exec(`ANALYZE rbac_grants`)
	fresh := read()
	for _, mode := range modes {
		for what, n := range fresh[mode] {
			for by, pages := range map[string]map[string]map[string]int64{"from before the grants of custom roles": stale, "of none": none} {
				if read := pages[mode][what]; read > n*3/2+deeper {
					t.Errorf("at plan_cache_mode %q, %s read %d pages of grants by statistics %s, and %d by fresh ones", mode, what, read, by, n)
				}
			}
		}
	}
}

// Filter and Reachable read their subject's own grants on scopes of the types they list as much by
// no statistics, as of a table never analyzed or restored, as by fresh ones, under a generic plan
// and one for their arguments: found by `= ANY` of its keys beside a type's range of scopes, every
// plan read that range of the scopes' index, each grant on a scope of the type in the tenant, here
// others' on thousands of clusters.
func TestSearchesReadTheirSubjectsGrantsAsMuchWithoutStatistics(t *testing.T) {
	h := growing(t, false, "rbac_grants")
	ctx := t.Context()
	c0 := hostTable(t, h)[0]
	u := h.as(t, "u")
	h.seed(t, grant(c0.Scope(), "cluster.login", rbac.User, "u"))
	for _, q := range []string{
		`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		 SELECT 't1', 'cluster', 'k' || i, 'user', 'o' || (i % 2000), 'cluster.login' FROM generate_series(1, 20000) i`,
		`ANALYZE rbac_grants`,
	} {
		if _, err := h.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	// The pages of the grants each reads, once each has planned its statements.
	read := func() map[string]map[string]int64 {
		t.Helper()
		pages := map[string]map[string]int64{}
		for _, plan := range plans {
			func() {
				tx, err := h.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				planAs(ctx, t, tx, plan)
				customSearches(ctx, t, tx, h.authz.WithTx(tx), u, c0)
				pages[plan] = customSearches(ctx, t, tx, h.authz.WithTx(tx), u, c0)
			}()
		}
		return pages
	}
	analyzed := read()
	if err := h.pool.QueryRow(ctx, `SELECT count(pg_clear_relation_stats(current_schema()::text, c.relname::text))
		FROM pg_class c WHERE c.oid = 'rbac_grants'::regclass OR c.oid IN (SELECT indexrelid FROM pg_index WHERE indrelid = 'rbac_grants'::regclass)`).Scan(new(int)); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(ctx, `SELECT count(pg_clear_attribute_stats(current_schema()::text, 'rbac_grants', attname, false))
		FROM pg_attribute WHERE attrelid = 'rbac_grants'::regclass AND attnum > 0 AND NOT attisdropped`).Scan(new(int)); err != nil {
		t.Fatal(err)
	}
	for plan, none := range read() {
		for what, n := range none {
			if fresh := analyzed[plan][what]; n > fresh*3/2+deeper {
				t.Errorf("at plan_cache_mode %q, %s read %d pages of grants by no statistics, and %d by fresh ones", plan, what, n, fresh)
			}
		}
	}
}

// Making a custom role privileged reads, for whether the tenant's members hold it, their grants of
// custom roles alone, as many pages however many grants of it the tenant makes, the role id other
// tenants grant too, and the grants of other roles its members hold, by statistics from before they
// were made, fresh ones and none, under a generic plan and one for its arguments: found by the
// tenant and the role, every grant of it in the tenant was read, and by fresh statistics, planned
// for the first, as EXISTS is, every grant in the table.
func TestWhetherTheMembersHoldARoleReadsOnlyTheirGrantsOfCustomRoles(t *testing.T) {
	h := growing(t, false, "rbac_grants")
	filled(t, h)
	ctx := t.Context()
	exec := func(q string) {
		t.Helper()
		if _, err := h.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	// Each of 2,000 other tenants grants custom.x to 20 users and its members twice, and t1 to a
	// few, and its members a built-in role a few times.
	for _, q := range []string{
		`INSERT INTO rbac_roles (tenant, id, permissions, resource_types) SELECT 's' || j, 'custom.x', '{cluster:view}'::text[], '{cluster}'::text[] FROM generate_series(1, 2000) j
		 UNION ALL SELECT 't1', 'custom.x', '{cluster:view}'::text[], '{cluster}'::text[]`,
		`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		 SELECT 's' || j, 'cluster', 'c' || i, 'user', 'u' || i, 'custom.x' FROM generate_series(1, 2000) j, generate_series(1, 20) i
		 UNION ALL SELECT 's' || j, 'cluster', 'm' || i, 'members', 's' || j, 'custom.x' FROM generate_series(1, 2000) j, generate_series(1, 2) i
		 UNION ALL SELECT 't1', 'cluster', 'k' || i, 'user', 'o' || i, 'custom.x' FROM generate_series(1, 200) i
		 UNION ALL SELECT 't1', 'cluster', 'z' || i, 'members', 't1', 'cluster.login' FROM generate_series(1, 200) i`,
		`ANALYZE rbac_grants`,
	} {
		exec(q)
	}
	// The pages of the grants it reads, under each plan, once it has planned it.
	read := func() map[string]int64 {
		t.Helper()
		pages := map[string]int64{}
		for _, plan := range plans {
			func() {
				tx, err := h.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				planAs(ctx, t, tx, plan)
				for _, measured := range []bool{false, true} {
					start := pagesRead(ctx, t, tx, "rbac_grants")
					if err := rbac.HeldByMembers(ctx, tx, "t1", "custom.x", h.now); err != nil {
						t.Fatal(err)
					}
					if measured {
						pages[plan] = pagesRead(ctx, t, tx, "rbac_grants") - start
					}
				}
			}()
		}
		return pages
	}
	few := read()
	// t1 grants custom.x to thousands more, and its members a built-in role thousands of times.
	exec(`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		SELECT 't1', 'cluster', 'kk' || i, 'user', 'o' || i, 'custom.x' FROM generate_series(1, 20000) i
		UNION ALL SELECT 't1', 'cluster', 'zz' || i, 'members', 't1', 'cluster.login' FROM generate_series(1, 20000) i`)
	stale := read()
	exec(`ANALYZE rbac_grants`)
	fresh := read()
	if err := h.pool.QueryRow(ctx, `SELECT count(pg_clear_relation_stats(current_schema()::text, c.relname::text))
		FROM pg_class c WHERE c.oid = 'rbac_grants'::regclass OR c.oid IN (SELECT indexrelid FROM pg_index WHERE indrelid = 'rbac_grants'::regclass)`).Scan(new(int)); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(ctx, `SELECT count(pg_clear_attribute_stats(current_schema()::text, 'rbac_grants', attname, false))
		FROM pg_attribute WHERE attrelid = 'rbac_grants'::regclass AND attnum > 0 AND NOT attisdropped`).Scan(new(int)); err != nil {
		t.Fatal(err)
	}
	none := read()
	for by, pages := range map[string]map[string]int64{"from before they were made": stale, "fresh": fresh, "of none": none} {
		for _, plan := range plans {
			if n := pages[plan]; n > few[plan]*3/2+deeper {
				t.Errorf("at plan_cache_mode %q, it read %d pages of grants beside a few grants of the role, and %d beside thousands, by statistics %s", plan, few[plan], n, by)
			}
		}
	}
	// The members' grant of it, in force, refuses it; ended, it doesn't.
	exec(`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, expires_at)
		VALUES ('t1', 'cluster', 'm', 'members', 't1', 'custom.x', '2026-01-01 11:00:00+00')`)
	if err := rbac.HeldByMembers(ctx, h.pool, "t1", "custom.x", h.now); err != nil {
		t.Errorf("the members' ended grant of custom.x refused making it privileged: %v", err)
	}
	if err := rbac.HeldByMembers(ctx, h.pool, "t1", "custom.x", h.now.Add(-2*time.Hour)); !errors.Is(err, rbac.ErrInvalid) {
		t.Errorf("the members' grant of custom.x in force didn't refuse making it privileged: %v", err)
	}
}

// Filter and Reachable read, of their subject's grants and those of its groups, the tenant's members
// and the public on scopes of the listed type, only those of roles giving the permission, under a
// generic plan and one for their arguments: they sought each key's grants by the scope alone and
// tested the role after, so beside grants of a role giving nothing there, as an admin of thousands
// of workspaces, each read them all, and so did a host's query of Filter's condition, where Authorize
// read no more.
func TestSearchesReadOnlyTheGrantsOfRolesGivingThePermission(t *testing.T) {
	for _, plan := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, other := range []struct{ what, grants string }{
			{"the members'", `SELECT 't1', 'workspace', 'k' || i, 'members', 't1', 'workspace.admin', '' FROM generate_series($1::int + 1, $2::int) i`},
			{"the public's", `SELECT 't1', 'workspace', 'k' || i, 'public', '', 'workspace.admin', '' FROM generate_series($1::int + 1, $2::int) i`},
			{"its own", `SELECT 't1', 'workspace', 'k' || i, 'user', 'm', 'workspace.admin', '' FROM generate_series($1::int + 1, $2::int) i`},
			{"its group's", `SELECT 't1', 'workspace', 'k' || i, 'group', 'g', 'workspace.admin', '' FROM generate_series($1::int + 1, $2::int) i`},
		} {
			t.Run(plan+"/"+other.what, func(t *testing.T) {
				h := crowded(t, pgtest.Open(t, "plan_cache_mode="+plan))
				unvacuumed(t, h, "rbac_grants")
				filled(t, h)
				ctx := t.Context()
				c0 := hostTable(t, h)[0]
				m := h.as(t, "m", "g")
				h.seed(t, grant(c0.Scope(), "cluster.login", rbac.User, "m"))
				cols := rbac.Columns{Tenant: "tenant", Path: "path"}
				searches := map[string]func(pgx.Tx, *rbac.Authorizer) error{
					"Reachable": func(_ pgx.Tx, a *rbac.Authorizer) error { return second(a.Reachable(ctx, m, login, "t1", "cluster")) },
					"Filter": func(_ pgx.Tx, a *rbac.Authorizer) error {
						return second(a.Filter(ctx, m, login, "t1", "cluster", cols, 1))
					},
					"a query of Filter's condition": func(tx pgx.Tx, a *rbac.Authorizer) error {
						pred, err := a.Filter(ctx, m, login, "t1", "cluster", cols, 1)
						if err != nil {
							return err
						}
						var n int
						if err := tx.QueryRow(ctx, `SELECT count(*) FROM clusters WHERE `+pred.SQL, pred.Args...).Scan(&n); err != nil {
							return err
						}
						if n != 1 {
							return fmt.Errorf("kept %d clusters, not c0 alone", n)
						}
						return nil
					},
				}
				granted := 0
				more := func(n int) {
					t.Helper()
					if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition) `+other.grants, granted, n); err != nil {
						t.Fatal(err)
					}
					granted = n
					if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants`); err != nil {
						t.Fatal(err)
					}
				}
				// Under a generic plan, Filter's statements are planned on whichever search runs them first
				// after ANALYZE, Filter or a query of its condition, in the map's order, which read 80 pages
				// more: so each is counted on its second run (searchPages), with autovacuum kept off the
				// grants, whose vacuum between the two had them planned again, and the grants' partial
				// indexes filled, so a statement planned again all the same reads nothing for it.
				more(500)
				few := searchPages(ctx, t, h, plan, searches)
				more(5000)
				for what, many := range searchPages(ctx, t, h, plan, searches) {
					if many > few[what]*3/2+deeper {
						t.Errorf("%s read %d pages beside 500 grants that are %s, and %d beside 5000", what, few[what], other.what, many)
					}
				}
			})
		}
	}
}

// Filter and Reachable read a subject's few grants, and its groups', of a type by the scope, whatever
// the roles giving the permission, under a generic plan and one for their arguments: sought a role
// at a time, each key and type cost a seek for each role, so beside 40 roles giving the permission
// a subject in 50 groups read twenty times the pages.
func TestSearchesSeekFewGrantsOnceWhateverTheRolesGivingThePermission(t *testing.T) {
	for _, plan := range []string{"force_custom_plan", "force_generic_plan"} {
		t.Run(plan, func(t *testing.T) {
			read := func(roles int) map[string]int64 {
				t.Helper()
				h := crowded(t, pgtest.Open(t, "plan_cache_mode="+plan), func(c *rbac.Config) {
					for i := range roles {
						c.Catalog = append(c.Catalog, rbac.RoleDefinition{
							ID:          rbac.Role(fmt.Sprint("cluster.operator", i)),
							Permissions: []rbac.Permission{login}, ResourceTypes: []string{"cluster"},
						})
					}
				})
				ctx := t.Context()
				c0 := hostTable(t, h)[0]
				var groups []string
				for i := range 50 {
					groups = append(groups, fmt.Sprint("g", i))
				}
				m := h.as(t, "m", groups...)
				h.seed(t, grant(c0.Scope(), "cluster.login", rbac.User, "m"))
				if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants`); err != nil {
					t.Fatal(err)
				}
				cols := rbac.Columns{Tenant: "tenant", Path: "path"}
				searches := map[string]func(pgx.Tx, *rbac.Authorizer) error{
					"Reachable": func(_ pgx.Tx, a *rbac.Authorizer) error { return second(a.Reachable(ctx, m, login, "t1", "cluster")) },
					"Filter": func(_ pgx.Tx, a *rbac.Authorizer) error {
						return second(a.Filter(ctx, m, login, "t1", "cluster", cols, 1))
					},
					"a query of Filter's condition": func(tx pgx.Tx, a *rbac.Authorizer) error {
						pred, err := a.Filter(ctx, m, login, "t1", "cluster", cols, 1)
						if err != nil {
							return err
						}
						var n int
						if err := tx.QueryRow(ctx, `SELECT count(*) FROM clusters WHERE `+pred.SQL, pred.Args...).Scan(&n); err != nil {
							return err
						}
						if n != 1 {
							return fmt.Errorf("kept %d clusters, not c0 alone", n)
						}
						return nil
					},
				}
				pages := map[string]int64{}
				for what, f := range searches {
					func() {
						tx, err := h.pool.Begin(ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = tx.Rollback(ctx) }()
						start := pagesRead(ctx, t, tx, "rbac_grants")
						if err := f(tx, h.authz.WithTx(tx)); err != nil {
							t.Fatalf("%s: %v", what, err)
						}
						pages[what] = pagesRead(ctx, t, tx, "rbac_grants") - start
					}()
				}
				return pages
			}
			few := read(0)
			for what, many := range read(40) {
				if many > few[what]*3/2+deeper {
					t.Errorf("%s read %d pages of grants beside the catalog's roles giving the permission, and %d beside 40 more", what, few[what], many)
				}
			}
		})
	}
}

// searchPages are the pages of rbac_grants each of searches reads on tx's own transaction, counted
// under a generic plan on the run after the one that builds it: building it read some two dozen
// pages of the indexes on whichever run built it.
func searchPages(ctx context.Context, t *testing.T, h *harness, plan string, searches map[string]func(pgx.Tx, *rbac.Authorizer) error) map[string]int64 {
	t.Helper()
	pages := map[string]int64{}
	for what, f := range searches {
		func() {
			tx, err := h.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if plan == "force_generic_plan" {
				if err := f(tx, h.authz.WithTx(tx)); err != nil {
					t.Fatalf("%s: %v", what, err)
				}
			}
			start := pagesRead(ctx, t, tx, "rbac_grants")
			if err := f(tx, h.authz.WithTx(tx)); err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			pages[what] = pagesRead(ctx, t, tx, "rbac_grants") - start
		}()
	}
	return pages
}

// loginSearches are Reachable, Filter and a host's query of Filter's condition, for m's login to
// clusters, which keeps c0 alone.
func loginSearches(ctx context.Context, m rbac.Subject) map[string]func(pgx.Tx, *rbac.Authorizer) error {
	cols := rbac.Columns{Tenant: "tenant", Path: "path"}
	return map[string]func(pgx.Tx, *rbac.Authorizer) error{
		"Reachable": func(_ pgx.Tx, a *rbac.Authorizer) error { return second(a.Reachable(ctx, m, login, "t1", "cluster")) },
		"Filter": func(_ pgx.Tx, a *rbac.Authorizer) error {
			return second(a.Filter(ctx, m, login, "t1", "cluster", cols, 1))
		},
		"a query of Filter's condition": func(tx pgx.Tx, a *rbac.Authorizer) error {
			pred, err := a.Filter(ctx, m, login, "t1", "cluster", cols, 1)
			if err != nil {
				return err
			}
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM clusters WHERE `+pred.SQL, pred.Args...).Scan(&n); err != nil {
				return err
			}
			if n != 1 {
				return fmt.Errorf("kept %d clusters, not c0 alone", n)
			}
			return nil
		},
	}
}

// Filter and Reachable read, of the grants of custom roles to their subject, its groups and the
// tenant's members on scopes of the listed type, only those of roles giving the permission there,
// under a generic plan and one for their arguments: past 64 on the type, they read those of built-in
// roles a role at a time but every grant of a custom role, so beside a tenant's viewer granted on
// thousands of clusters, a member's Reachable read 8,900 pages and a host's query of Filter's
// condition 17,900, where Authorize read 14.
func TestSearchesReadOnlyTheCustomGrantsOfRolesGivingThePermission(t *testing.T) {
	for _, plan := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, other := range []struct{ what, kind, id string }{
			{"the members'", "members", "t1"},
			{"its own", "user", "m"},
			{"its group's", "group", "g"},
		} {
			t.Run(plan+"/"+other.what, func(t *testing.T) {
				h := crowded(t, pgtest.Open(t, "plan_cache_mode="+plan))
				unvacuumed(t, h, "rbac_grants")
				filled(t, h)
				ctx := t.Context()
				if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_roles (tenant, id, permissions, resource_types) VALUES ('t1', 'custom.viewer', '{cluster:view}', '{cluster}')`); err != nil {
					t.Fatal(err)
				}
				c0 := hostTable(t, h)[0]
				m := h.as(t, "m", "g")
				h.seed(t, grant(c0.Scope(), "cluster.login", rbac.User, "m"))
				searches := loginSearches(ctx, m)
				granted := 0
				more := func(n int) {
					t.Helper()
					if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition)
						SELECT 't1', 'cluster', 'k' || i, $3, $4, 'custom.viewer', '' FROM generate_series($1::int + 1, $2::int) i`, granted, n, other.kind, other.id); err != nil {
						t.Fatal(err)
					}
					granted = n
					if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants`); err != nil {
						t.Fatal(err)
					}
				}
				more(500)
				few := searchPages(ctx, t, h, plan, searches)
				more(5000)
				for what, many := range searchPages(ctx, t, h, plan, searches) {
					if many > few[what]*3/2+deeper {
						t.Errorf("%s read %d pages beside 500 grants of a custom role giving nothing that are %s, and %d beside 5000", what, few[what], other.what, many)
					}
				}
			})
		}
	}
}

// Filter and Reachable step through a few of the custom roles a key holds at most, to find those
// giving the permission, and only where its grants of custom roles on a type name few, under a
// generic plan and one for their arguments: stepping through each, a seek each, whatever it gave and
// wherever it was granted, the members' grants of 300 custom roles giving nothing, one on each of 300
// clusters, cost a member's Reachable 1,900 pages where by the scope it read 210, and beside their
// 100 grants of a custom viewer on clusters, each of 1,000 roles granted on another type cost a seek.
func TestSearchesStepThroughFewOfTheCustomRolesAKeyHolds(t *testing.T) {
	for _, plan := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, other := range []struct{ what, kind, id string }{
			{"the members'", "members", "t1"},
			{"its own", "user", "m"},
		} {
			t.Run(plan+"/"+other.what, func(t *testing.T) {
				// read is the pages each search reads beside grants of roles custom roles, one on each of as
				// many clusters, or with elsewhere, on as many buckets, beside 100 of a viewer on clusters.
				read := func(roles int, elsewhere bool) map[string]int64 {
					t.Helper()
					h := crowded(t, pgtest.Open(t, "plan_cache_mode="+plan))
					unvacuumed(t, h, "rbac_grants")
					filled(t, h)
					ctx := t.Context()
					c0 := hostTable(t, h)[0]
					m := h.as(t, "m", "g")
					h.seed(t, grant(c0.Scope(), "cluster.login", rbac.User, "m"))
					grants := `WITH r AS (INSERT INTO rbac_roles (tenant, id, permissions, resource_types)
						SELECT 't1', 'custom.r' || i, '{cluster:view}', '{cluster}' FROM generate_series(1, $1::int) i RETURNING id)
						INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition)
						SELECT 't1', 'cluster', 'k' || i, $2, $3, 'custom.r' || i, '' FROM generate_series(1, $1::int) i`
					if elsewhere {
						grants = `WITH r AS (INSERT INTO rbac_roles (tenant, id, permissions, resource_types)
							VALUES ('t1', 'custom.viewer', '{cluster:view}', '{cluster}') RETURNING id)
							INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition)
							SELECT 't1', 'bucket', 'b' || i, $2, $3, 'custom.r' || i, '' FROM generate_series(1, $1::int) i
							UNION ALL SELECT 't1', 'cluster', 'k' || i, $2, $3, 'custom.viewer', '' FROM generate_series(1, 100) i`
					}
					if _, err := h.pool.Exec(ctx, grants, roles, other.kind, other.id); err != nil {
						t.Fatal(err)
					}
					if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants`); err != nil {
						t.Fatal(err)
					}
					return searchPages(ctx, t, h, plan, loginSearches(ctx, m))
				}
				few := read(100, true)
				for what, many := range read(1000, true) {
					if many > few[what]*3/2+deeper {
						t.Errorf("%s read %d pages beside grants of 100 custom roles elsewhere that are %s, and %d beside 1000", what, few[what], other.what, many)
					}
				}
				stepped := read(300, false)
				rbac.SetHeldByScope(t, 1<<30)
				// Beside the pages of the first 64 of a key's grants of custom roles there, which a read
				// reads by the scope before it reads a key holding more again.
				const again = 16
				for what, scoped := range read(300, false) {
					if stepped[what] > scoped*3/2+deeper+again {
						t.Errorf("%s read %d pages beside grants of 300 custom roles that are %s, and %d by the scope", what, stepped[what], other.what, scoped)
					}
				}
			})
		}
	}
}

// Reachable reads past the bound without JIT for a subject in many groups, one of which holds many
// grants on the type: planned for its arguments, that read is costed for every key as for one
// holding many, past jit_above_cost from 200 groups and past jit_optimize_above_cost from about
// 900, and compiling it took a subject in 1,000 groups' call 555ms, where without JIT it takes 22.
func TestReachableReadsPastTheBoundWithoutJIT(t *testing.T) {
	h := crowded(t, pgtest.Open(t, "jit=on&plan_cache_mode=force_custom_plan"))
	ctx := t.Context()
	c0 := hostTable(t, h)[0]
	var groups []string
	for i := range 1000 {
		groups = append(groups, fmt.Sprint("g", i))
	}
	m := h.as(t, "m", groups...)
	h.seed(t, grant(c0.Scope(), "cluster.login", rbac.User, "m"))
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		SELECT 't1', 'cluster', 'b' || i, 'group', 'g' || i, 'cluster.login' FROM generate_series(1, 999) i
		UNION ALL SELECT 't1', 'cluster', 'a' || i, 'group', 'g0', 'cluster.login' FROM generate_series(1, 100) i`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants`); err != nil {
		t.Fatal(err)
	}
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rec := recording(tx)
	reach, err := h.authz.WithTx(rec).Reachable(ctx, m, login, "t1", "cluster")
	if err != nil {
		t.Fatal(err)
	}
	if len(reach.Scopes) != 1100 {
		t.Fatalf("Reachable found %d scopes, not 1100", len(reach.Scopes))
	}
	read := 0
	for i, sql := range rec.sqls {
		// The settings a batch plans its read with, and puts back, as it ran them.
		if strings.HasPrefix(sql, "SELECT pg_catalog.set_config(") {
			if _, err := tx.Exec(ctx, sql, rec.args[i]...); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if !strings.Contains(sql, "rbac_grants") {
			continue
		}
		read++
		var jit string
		var threshold float64
		if err := tx.QueryRow(ctx, `SELECT current_setting('jit'), current_setting('jit_above_cost')::float8`).Scan(&jit, &threshold); err != nil {
			t.Fatal(err)
		}
		var plan []struct {
			Plan struct {
				Cost float64 `json:"Total Cost"`
			}
		}
		if err := tx.QueryRow(ctx, "EXPLAIN (FORMAT JSON) "+sql, rec.args[i]...).Scan(&plan); err != nil {
			t.Fatal(err)
		}
		if c := plan[0].Plan.Cost; jit == "on" && c >= threshold {
			t.Errorf("Reachable's statement %d is costed at %.0f, past jit_above_cost, with JIT on", read, c)
		}
	}
	if read == 0 {
		t.Fatal("Reachable read no grant")
	}
}

// Filter counts its subject's grants without JIT: planned for its arguments, the count reads the
// grants of a key holding many on the type a role at a time, costed as a seek for every role giving
// the permission, so beside a catalog of 1,000 such roles, past jit_above_cost, and compiling it took
// a subject in 20 groups' call 123ms, where without JIT it takes 41.
func TestFilterCountsWithoutJIT(t *testing.T) {
	h := crowded(t, pgtest.Open(t, "jit=on&plan_cache_mode=force_custom_plan"), func(c *rbac.Config) {
		for i := range 1000 {
			c.Catalog = append(c.Catalog, rbac.RoleDefinition{
				ID:          rbac.Role(fmt.Sprint("cluster.operator", i)),
				Permissions: []rbac.Permission{login}, ResourceTypes: []string{"cluster"},
			})
		}
	})
	ctx := t.Context()
	c0 := hostTable(t, h)[0]
	var groups []string
	for i := range 20 {
		groups = append(groups, fmt.Sprint("g", i))
	}
	m := h.as(t, "m", groups...)
	h.seed(t, grant(c0.Scope(), "cluster.login", rbac.User, "m"))
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		SELECT 't1', 'cluster', 'z' || i, 'group', 'g' || j, 'cluster.viewer' FROM generate_series(1, 100) i, generate_series(0, 19) j`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants`); err != nil {
		t.Fatal(err)
	}
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rec := recording(tx)
	pred, err := h.authz.WithTx(rec).Filter(ctx, m, login, "t1", "cluster", rbac.Columns{Tenant: "tenant", Path: "path"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for i, sql := range rec.sqls {
		// The settings a batch plans its read with, and puts back, as it ran them.
		if strings.HasPrefix(sql, "SELECT pg_catalog.set_config(") {
			if _, err := tx.Exec(ctx, sql, rec.args[i]...); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if !strings.Contains(sql, "rbac_grants") {
			continue
		}
		read++
		var jit string
		var threshold float64
		if err := tx.QueryRow(ctx, `SELECT current_setting('jit'), current_setting('jit_above_cost')::float8`).Scan(&jit, &threshold); err != nil {
			t.Fatal(err)
		}
		var plan []struct {
			Plan struct {
				Cost float64 `json:"Total Cost"`
			}
		}
		if err := tx.QueryRow(ctx, "EXPLAIN (FORMAT JSON) "+sql, rec.args[i]...).Scan(&plan); err != nil {
			t.Fatal(err)
		}
		if c := plan[0].Plan.Cost; jit == "on" && c >= threshold {
			t.Errorf("Filter's statement %d is costed at %.0f, past jit_above_cost, with JIT on", read, c)
		}
	}
	if read == 0 {
		t.Fatal("Filter read no grant")
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM clusters WHERE `+pred.SQL, pred.Args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("Filter's condition kept %d clusters, not c0 alone", n)
	}
}

// Filter, Reachable and a host's query of Filter's condition plan, for a subject whose keys hold few
// grants of custom roles on the type, none of the reads of a key holding many of those there:
// planning each read of rbac_grants costs about 0.15ms, and reads the metapage of each of its
// partial indexes that is empty, which a plan for their arguments does on each call. Planned with
// them, a subject's Reachable took 4.2ms where without them it takes 3.0, and with those indexes
// empty read 63 pages more than with them filled, its Filter 103 and the query 173, where without
// them about 30, 45 and 70.
func TestSearchesPlanNoReadPastTheBoundForAKeyHoldingFew(t *testing.T) {
	read := func(fill bool) map[string]int64 {
		t.Helper()
		h := crowded(t, pgtest.Open(t, "plan_cache_mode=force_custom_plan"))
		unvacuumed(t, h, "rbac_grants")
		if fill {
			filled(t, h)
		}
		ctx := t.Context()
		c0 := hostTable(t, h)[0]
		m := h.as(t, "m", "g0", "g1", "g2", "g3", "g4")
		h.seed(t, grant(c0.Scope(), "cluster.login", rbac.User, "m"))
		if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants`); err != nil {
			t.Fatal(err)
		}
		return searchPages(ctx, t, h, "force_custom_plan", loginSearches(ctx, m))
	}
	full := read(true)
	planned := map[string]int64{"Reachable": 40, "Filter": 60, "a query of Filter's condition": 100}
	for what, empty := range read(false) {
		if empty-full[what] > planned[what] {
			t.Errorf("%s read %d pages with rbac_grants' partial indexes empty, %d more than with them filled", what, empty, empty-full[what])
		}
	}
}

// Filter and Reachable read the grants of a subject one of whose groups holds many on the type, of
// built-in roles or of fewer than 64 custom ones, in as many statements as those of a subject whose
// groups hold few: read first only as far as the bound, and then again past it, its Reachable took
// 4.3ms and its Filter 6.8 to 11.6, where in one statement they take 3.2 and 3.8. Where the tenant's members
// hold more, which the read of the broad principals' roles reads again, its grants are read past
// the bound at once, not first as far as it too.
func TestSearchesReadAKeyHoldingManyGrantsOfBuiltInRolesOnce(t *testing.T) {
	sent := func(t *testing.T, grants string) map[string]int {
		t.Helper()
		h := crowded(t, pgtest.Open(t, "plan_cache_mode=force_custom_plan"))
		ctx := t.Context()
		c0 := hostTable(t, h)[0]
		m := h.as(t, "m", "g0", "g1")
		h.seed(t, grant(c0.Scope(), "cluster.login", rbac.User, "m"))
		if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_roles (tenant, id, permissions, resource_types) VALUES ('t1', 'custom.login', '{cluster:login}', '{cluster}')`); err != nil {
			t.Fatal(err)
		}
		if _, err := h.pool.Exec(ctx, grants); err != nil {
			t.Fatal(err)
		}
		if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants`); err != nil {
			t.Fatal(err)
		}
		cols := rbac.Columns{Tenant: "tenant", Path: "path"}
		statements := map[string]int{}
		for what, f := range map[string]func(*rbac.Authorizer) error{
			"Reachable": func(a *rbac.Authorizer) error { return second(a.Reachable(ctx, m, login, "t1", "cluster")) },
			"Filter":    func(a *rbac.Authorizer) error { return second(a.Filter(ctx, m, login, "t1", "cluster", cols, 1)) },
		} {
			func() {
				tx, err := h.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				rec := recording(tx)
				if err := f(h.authz.WithTx(rec)); err != nil {
					t.Fatal(err)
				}
				for _, sql := range rec.sqls {
					if strings.Contains(sql, "rbac_grants") {
						statements[what]++
					}
				}
			}()
		}
		return statements
	}
	few := sent(t, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		SELECT 't1', 'cluster', 'a' || i, 'group', 'g0', 'cluster.login' FROM generate_series(1, 10) i`)
	for _, many := range []struct {
		what, grants string
		again        int
	}{
		{"the members' of a custom role", `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
			SELECT 't1', 'cluster', 'a' || i, 'members', 't1', 'custom.login' FROM generate_series(1, 100) i`, 1},
		{"of a built-in role", `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
			SELECT 't1', 'cluster', 'a' || i, 'group', 'g0', 'cluster.login' FROM generate_series(1, 100) i`, 0},
		{"of built-in and custom roles", `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
			SELECT 't1', 'cluster', 'a' || i, 'group', 'g0', CASE WHEN i % 2 = 0 THEN 'custom.login' ELSE 'cluster.login' END FROM generate_series(1, 120) i`, 0},
	} {
		t.Run(many.what, func(t *testing.T) {
			for what, n := range sent(t, many.grants) {
				if n != few[what]+many.again {
					t.Errorf("%s sent %d statements reading grants beside many grants %s, and %d beside a group holding few", what, n, many.what, few[what])
				}
			}
		})
	}
}

// Filter counts its subject's grants on resources of the type only as far as its form needs, as
// where they are many it stops at the first few: testing first whether a key held more than the
// bound, it read every group's grants, so for a subject in 200 groups 2,660 pages where it reads
// 1,880.
func TestFilterCountsAsFarAsItsFormNeeds(t *testing.T) {
	read := func(role string) int64 {
		t.Helper()
		h := crowded(t, pgtest.Open(t, "plan_cache_mode=force_custom_plan"))
		unvacuumed(t, h, "rbac_grants")
		filled(t, h)
		ctx := t.Context()
		var groups []string
		for i := range 200 {
			groups = append(groups, fmt.Sprint("g", i))
		}
		m := h.as(t, "m", groups...)
		if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
			SELECT 't1', 'cluster', 'u' || i, 'user', 'm', 'cluster.login' FROM generate_series(1, 20) i
			UNION ALL SELECT 't1', 'cluster', 'b' || j, 'group', 'g' || j, $1 FROM generate_series(0, 199) j`, role); err != nil {
			t.Fatal(err)
		}
		if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants`); err != nil {
			t.Fatal(err)
		}
		cols := rbac.Columns{Tenant: "tenant", Path: "path"}
		return searchPages(ctx, t, h, "force_custom_plan", map[string]func(pgx.Tx, *rbac.Authorizer) error{
			"Filter": func(_ pgx.Tx, a *rbac.Authorizer) error {
				return second(a.Filter(ctx, m, login, "t1", "cluster", cols, 1))
			},
		})["Filter"]
	}
	// Beside the groups' grants of a role not giving the permission, the count reads them all.
	counted, uncounted := read("cluster.login"), read("cluster.viewer")
	if counted > uncounted*4/5 {
		t.Errorf("Filter read %d pages beside its groups' grants giving the permission, and %d beside those of a role giving nothing", counted, uncounted)
	}
}

// Filter and Reachable read a subject's groups' grants of a type by the scope while each holds
// fewer than a few for each role giving the permission, under a generic plan and one for their
// arguments: past 64 they sought each role giving it, so beside a catalog of 1,000 such roles, 20
// groups holding 100 grants each read 60,000 pages, where by the scope they read 700.
func TestSearchesReadByTheScopeBesideManyRolesGivingThePermission(t *testing.T) {
	for _, plan := range []string{"force_custom_plan", "force_generic_plan"} {
		t.Run(plan, func(t *testing.T) {
			read := func(roles int) map[string]int64 {
				t.Helper()
				h := crowded(t, pgtest.Open(t, "plan_cache_mode="+plan), func(c *rbac.Config) {
					for i := range roles {
						c.Catalog = append(c.Catalog, rbac.RoleDefinition{
							ID:          rbac.Role(fmt.Sprint("cluster.operator", i)),
							Permissions: []rbac.Permission{login}, ResourceTypes: []string{"cluster"},
						})
					}
				})
				unvacuumed(t, h, "rbac_grants")
				filled(t, h)
				ctx := t.Context()
				c0 := hostTable(t, h)[0]
				var groups []string
				for i := range 20 {
					groups = append(groups, fmt.Sprint("g", i))
				}
				m := h.as(t, "m", groups...)
				h.seed(t, grant(c0.Scope(), "cluster.login", rbac.User, "m"))
				if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition)
					SELECT 't1', 'cluster', 'z' || i, 'group', 'g' || j, 'cluster.viewer', '' FROM generate_series(1, 100) i, generate_series(0, 19) j`); err != nil {
					t.Fatal(err)
				}
				if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants`); err != nil {
					t.Fatal(err)
				}
				return searchPages(ctx, t, h, plan, loginSearches(ctx, m))
			}
			few := read(0)
			for what, many := range read(200) {
				if many > few[what]*3/2+deeper {
					t.Errorf("%s read %d pages of grants beside the catalog's roles giving the permission, and %d beside 200 more", what, few[what], many)
				}
			}
		})
	}
}

// Filter, Reachable and Holders read, of the grants to the tenant's members and the public, only
// those of custom roles that their subject counts, under a generic plan and one for their arguments,
// and as of a time: which custom roles those grants name was read from each of them on scopes of the
// listed types, of built-in roles too, so beside the members' grants on thousands of clusters a
// member's search read them all, and those of the anonymous and a guest, who count none of them; and
// a search of a permission no public role gives read the public's.
func TestSearchesReadOnlyTheBroadGrantsTheyCount(t *testing.T) {
	for _, plan := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, broad := range []struct {
			what string
			// grants are the grants on clusters, of the numbers from $1 to $2.
			grants string
			p      rbac.Permission
			// counting are the searches that count the grants, and so read them.
			counting []string
		}{
			// Read by the members' key, or by the custom roles' index, either reads all of one or the
			// other.
			{
				what: "the members' of a built-in role and others' of a custom role",
				grants: `SELECT 't1', 'cluster', 'k' || i, 'members', 't1', 'cluster.login' FROM generate_series($1::int + 1, $2::int) i
					UNION ALL SELECT 't1', 'cluster', 'o' || i, 'user', 'o' || i, 'custom.view' FROM generate_series($1::int + 1, $2::int) i`,
				p: login, counting: []string{"member Reachable"},
			},
			{
				what:   "the members' of a custom role",
				grants: `SELECT 't1', 'cluster', 'k' || i, 'members', 't1', 'custom.view' FROM generate_series($1::int + 1, $2::int) i`,
				p:      login, counting: []string{"member Filter", "member Reachable"},
			},
			{
				what:   "the public's of a public custom role, searched for a permission no public role gives",
				grants: `SELECT 't1', 'cluster', 'k' || i, 'public', '', 'custom.open' FROM generate_series($1::int + 1, $2::int) i`,
				p:      root,
			},
		} {
			t.Run(plan+"/"+broad.what, func(t *testing.T) {
				h := crowded(t, pgtest.Open(t, "plan_cache_mode="+plan))
				ctx := t.Context()
				c0 := hostTable(t, h)[0]
				g, m := h.guest(t, "g"), h.as(t, "m")
				h.seed(t, grant(c0.Scope(), "cluster.login", rbac.User, "g"), grant(c0.Scope(), "cluster.login", rbac.User, "m"))
				if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_roles (tenant, id, permissions, resource_types, public)
					VALUES ('t1', 'custom.view', '{cluster:view,cluster:login}', '{cluster}', false), ('t1', 'custom.open', '{cluster:view}', '{cluster}', true)`); err != nil {
					t.Fatal(err)
				}
				searches := map[string]func(pgx.Tx, *rbac.Authorizer) error{
					"Holders": func(_ pgx.Tx, a *rbac.Authorizer) error { return second(a.Holders(ctx, broad.p, c0)) },
				}
				for who, s := range map[string]rbac.Subject{"anonymous": {}, "guest": g, "member": m} {
					if !slices.Contains(broad.counting, who+" Filter") {
						searches[who+" Filter"] = func(_ pgx.Tx, a *rbac.Authorizer) error {
							return second(a.Filter(ctx, s, broad.p, "t1", "cluster", rbac.Columns{Tenant: "tenant", Path: "path"}, 1))
						}
					}
					if !slices.Contains(broad.counting, who+" Reachable") {
						searches[who+" Reachable"] = func(_ pgx.Tx, a *rbac.Authorizer) error { return second(a.Reachable(ctx, s, broad.p, "t1", "cluster")) }
					}
				}
				granted := 0
				more := func(n int) {
					t.Helper()
					if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role) `+broad.grants, granted, n); err != nil {
						t.Fatal(err)
					}
					granted = n
					if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants, rbac_history`); err != nil {
						t.Fatal(err)
					}
				}
				// The pages of the grants each reads now, and, planned for its arguments as AsOf plans
				// it, of history as of now.
				read := func(at time.Time) map[string]int64 {
					t.Helper()
					pages := map[string]int64{}
					for what, f := range searches {
						func() {
							tx, err := h.pool.Begin(ctx)
							if err != nil {
								t.Fatal(err)
							}
							defer func() { _ = tx.Rollback(ctx) }()
							// A generic plan is built on a statement's first run in a session after
							// ANALYZE, and building it read some two dozen pages of the indexes, as
							// many beside 500 grants as beside 50,000, on whichever run built it; the
							// session runs the plan from then on, so the run after is the one counted.
							if plan == "force_generic_plan" {
								if err := f(tx, h.authz.WithTx(tx)); err != nil {
									t.Fatalf("%s: %v", what, err)
								}
							}
							start := pagesRead(ctx, t, tx, "rbac_grants")
							if err := f(tx, h.authz.WithTx(tx)); err != nil {
								t.Fatalf("%s: %v", what, err)
							}
							pages[what] = pagesRead(ctx, t, tx, "rbac_grants") - start
							if plan != "force_custom_plan" || strings.HasSuffix(what, "Filter") {
								return
							}
							if err := h.authz.WithTx(tx).AsOf(ctx, "t1", at, func(a *rbac.Authorizer) error {
								start := historyPages(ctx, t, tx)
								err := f(tx, a)
								pages[what+" as of a time"] = historyPages(ctx, t, tx) - start
								return err
							}); err != nil {
								t.Fatalf("%s as of a time: %v", what, err)
							}
						}()
					}
					return pages
				}
				more(500)
				few := read(dbNow(t, h))
				more(5000)
				for what, many := range read(dbNow(t, h)) {
					if many > few[what]*3/2+deeper {
						t.Errorf("%s read %d pages beside 500 grants on clusters that are %s, and %d beside 5000", what, few[what], broad.what, many)
					}
				}
			})
		}
	}
}

// Filter's count of the grants that pick its form stops a little past where the form changes,
// however many of a built-in role its subject holds, and beside a grant of a custom role read
// before them: counted with the custom roles the grants name, which it reads from every one, the
// count read all of them, as many as the condition then reads.
func TestFilterCountsAFewOfItsSubjectsGrantsOfBuiltInRoles(t *testing.T) {
	h := crowded(t, pgtest.Open(t, ""))
	filled(t, h)
	ctx := t.Context()
	c0 := hostTable(t, h)[0]
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_roles (tenant, id, permissions, resource_types)
		VALUES ('t1', 'custom.login', '{cluster:view,cluster:login}', '{cluster}')`); err != nil {
		t.Fatal(err)
	}
	for _, plan := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, custom := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s custom %t", plan, custom), func(t *testing.T) {
				ctx := t.Context()
				id := fmt.Sprintf("%s-%t", plan, custom)
				u := h.as(t, id)
				h.seed(t, grant(c0.Scope(), "cluster.login", rbac.User, id))
				if custom {
					// On a cluster whose scope sorts before the others'.
					h.seed(t, grant(rbac.Scope{Type: "cluster", ID: "0"}, "custom.login", rbac.User, id))
				}
				granted := 0
				read := func(n int) int64 {
					t.Helper()
					if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
						SELECT 't1', 'cluster', 'other' || i, 'user', $3, 'cluster.login' FROM generate_series($1::int + 1, $2::int) i`, granted, n, id); err != nil {
						t.Fatal(err)
					}
					granted = n
					if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants`); err != nil {
						t.Fatal(err)
					}
					tx, err := h.pool.Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = tx.Rollback(ctx) }()
					if _, err := tx.Exec(ctx, `SELECT set_config('plan_cache_mode', $1, true)`, plan); err != nil {
						t.Fatal(err)
					}
					start := pagesRead(ctx, t, tx, "rbac_grants")
					if _, err := h.authz.WithTx(tx).Filter(ctx, u, login, "t1", "cluster", rbac.Columns{Tenant: "tenant", Path: "path"}, 1); err != nil {
						t.Fatal(err)
					}
					return pagesRead(ctx, t, tx, "rbac_grants") - start
				}
				if few, many := read(100), read(10000); many > few*3/2+deeper {
					t.Errorf("Filter read %d pages of grants for a subject holding 100 more on clusters, and %d for one holding 10000", few, many)
				}
			})
		}
	}
}

// Revoking a grant on a scope many hold grants on reads only the revoked principal's, under its
// lock, by Apply and by DeleteGrants, by source and by an ID written otherwise than as stored, under
// a generic plan too: matched to the scope's grants, a revoke reads each of them. Each is counted on
// one connection once it has run there: the first run after ANALYZE plans its statements again,
// reading pages of every index on the table, and a run by ID and one by source share them, so
// whichever ran first, in the map's order, read twice the pages.
func TestRevokingAGrantOnABusyScopeReadsOnlyItsPrincipals(t *testing.T) {
	for _, plan := range []string{"custom", "generic"} {
		t.Run(plan, func(t *testing.T) {
			var h *harness
			if plan == "generic" {
				h = generic(t)
			} else {
				h = setup(t)
			}
			filled(t, h)
			ctx := t.Context()
			admin := h.as(t, "admin")
			ann := h.as(t, "ann")
			h.seed(t, grant(rbac.TenantRoot("t1"), "tenant.admin", rbac.User, "admin"), grant(rbac.TenantRoot("t1"), "cluster.login", rbac.User, "ann"))
			revoke := rbac.Binding{Role: "cluster.login", Principal: ann.Principal}
			byID := revoke
			if err := h.pool.QueryRow(ctx, `SELECT '{' || upper(replace(id::text, '-', '')) || '}' FROM rbac_grants
				WHERE tenant = 't1' AND principal = 'user:ann'`).Scan(&byID.ID); err != nil {
				t.Fatal(err)
			}
			read := func() map[string]int64 {
				t.Helper()
				conn, err := h.pool.Acquire(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Release()
				pages := map[string]int64{}
				for what, f := range map[string]func(a *rbac.Authorizer) error{
					"Apply": func(a *rbac.Authorizer) error {
						return a.Apply(ctx, admin, tenantT1, rbac.Change{Revoke: []rbac.Binding{revoke}})
					},
					"DeleteGrants": func(a *rbac.Authorizer) error {
						return a.DeleteGrants(ctx, host, "t1", []rbac.Grant{{Scope: rbac.TenantRoot("t1"), Binding: revoke}})
					},
					"Apply by ID": func(a *rbac.Authorizer) error {
						return a.Apply(ctx, admin, tenantT1, rbac.Change{Revoke: []rbac.Binding{byID}})
					},
					"DeleteGrants by ID": func(a *rbac.Authorizer) error {
						return a.DeleteGrants(ctx, host, "t1", []rbac.Grant{{Scope: rbac.TenantRoot("t1"), Binding: byID}})
					},
				} {
					run := func() int64 {
						tx, err := conn.Begin(ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = tx.Rollback(ctx) }()
						start := pagesRead(ctx, t, tx, "rbac_grants")
						if err := f(h.authz.WithTx(tx)); err != nil {
							t.Fatalf("%s: %v", what, err)
						}
						var left bool
						if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM rbac_grants WHERE principal = 'user:ann')`).Scan(&left); err != nil || left {
							t.Fatalf("%s left ann's grant: %v", what, err)
						}
						return pagesRead(ctx, t, tx, "rbac_grants") - start
					}
					run()
					pages[what] = run()
				}
				return pages
			}
			others := func(n int) {
				t.Helper()
				manyMembers(t, h, n, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
					SELECT 't1', 'tenant', 't1', 'user', id, 'cluster.login' FROM others`, "rbac_grants")
			}
			others(500)
			few := read()
			others(4500)
			for what, many := range read() {
				if many > few[what]*3/2+deeper {
					t.Errorf("%s read %d pages of grants, and %d once 4500 more held a role on the tenant", what, few[what], many)
				}
			}
		})
	}
}

// A change to a group's members reads, of the eligibilities and denies, only those of the groups
// it reaches, that they approve, and that name or exempt them, and of the places in groups only
// theirs, under a generic plan too: no btree seeks a key in an array, so it read every eligibility
// and deny in the tenant, and a generic plan, costing a read by the tenant as an average tenant's
// few rows, reads the eligibilities and places of a large tenant by it; and an index on the arrays
// alone would read those naming a group of the same id in every other tenant.
func TestChangingMembersReadsOnlyWhatTheGroupsReach(t *testing.T) {
	for _, plan := range []string{"custom", "generic"} {
		t.Run(plan, func(t *testing.T) {
			roles := func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), groupMembers, guardRole) }
			var h *harness
			if plan == "generic" {
				h = generic(t, roles)
			} else {
				h = custom(t, roles)
			}
			ctx := t.Context()
			h.groups(t, "oncall", "everyone", "pager")
			h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "manager"),
				grant(cluster.Scope(), "cluster.admin", rbac.User, "manager"), grant(cluster.Scope(), "guard", rbac.User, "manager"))
			manager := h.as(t, "manager")
			h.as(t, "ann", "oncall")
			h.as(t, "bob")
			// oncall is eligible on the cluster, approves v's activations there, and is named in one
			// deny there and exempt from another.
			for _, q := range []string{
				`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
				 VALUES ('t1', 'cluster', 'c1', 'group', 'oncall', 'cluster.sudo', 3600, '{}'),
				        ('t1', 'cluster', 'c1', 'user', 'v', 'cluster.sudo', 3600, '{group:oncall}')`,
				`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
				 VALUES ('t1', 'cluster', 'c1', 'named', '{group:oncall}', '{}', '{cluster:root}'),
				        ('t1', 'cluster', 'c1', 'exempt', '{user:v}', '{group:oncall}', '{cluster:root}')`,
			} {
				if _, err := h.pool.Exec(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			bob := []rbac.Member{{Group: "oncall", Principal: identity("bob")}}
			// The pages of the eligibilities, denies and places in groups, and their indexes, each
			// reads, in a transaction it rolls back.
			read := func() map[string]int64 {
				t.Helper()
				pages := map[string]int64{}
				for what, f := range map[string]func(a *rbac.Authorizer) error{
					"ImportMembers": func(a *rbac.Authorizer) error { return a.ImportMembers(ctx, host, "t1", bob) },
					"ImportMembers nesting a group": func(a *rbac.Authorizer) error {
						return a.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "oncall", Principal: groupOf("pager")}})
					},
					"ChangeMembers": func(a *rbac.Authorizer) error {
						return a.ChangeMembers(ctx, manager, "t1", bob, []rbac.Member{{Group: "oncall", Principal: identity("ann")}})
					},
					"ChangeMembers ending a place sooner": func(a *rbac.Authorizer) error {
						return a.ChangeMembers(ctx, manager, "t1", []rbac.Member{{Group: "oncall", Principal: identity("ann"), ExpiresAt: h.now.Add(time.Hour)}}, nil)
					},
				} {
					func() {
						tx, err := h.pool.Begin(ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = tx.Rollback(ctx) }()
						for _, table := range []string{"rbac_eligibilities", "rbac_denies", "rbac_members"} {
							pages[what+" of "+table] -= pagesRead(ctx, t, tx, table)
						}
						if err := f(h.authz.WithTx(tx)); err != nil {
							t.Fatalf("%s: %v", what, err)
						}
						for _, table := range []string{"rbac_eligibilities", "rbac_denies", "rbac_members"} {
							pages[what+" of "+table] += pagesRead(ctx, t, tx, table)
						}
					}()
				}
				return pages
			}
			// Others are in another group, and each has a group in a group of its own; each is eligible
			// on a cluster, which the other group approves, and named in a deny there it is exempt from;
			// and in a tenant each of their own, oncall approves an eligibility, and is named in a deny
			// and exempt from it.
			others := func(n int) {
				t.Helper()
				manyMembers(t, h, n, `, members AS (INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
					  SELECT 't1', 'everyone', 'user', id FROM others UNION ALL SELECT 't1', 'p' || id, 'group', 'g' || id FROM others),
					parents AS (INSERT INTO rbac_groups (tenant, id) SELECT 't1', 'p' || id FROM others),
					eligible AS (INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
					  SELECT 't1', 'cluster', id, 'user', id, 'cluster.sudo', 3600, '{group:everyone}'::text[] FROM others
					  UNION ALL SELECT id, 'cluster', 'c1', 'user', id, 'cluster.sudo', 3600, '{group:oncall}' FROM others)
					INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
					SELECT 't1', 'cluster', id, 'd', ARRAY['user:' || id], '{group:everyone}'::text[], '{cluster:root}'::text[] FROM others
					UNION ALL SELECT id, 'cluster', 'c1', 'd', '{group:oncall}', '{group:oncall}', '{cluster:root}' FROM others`,
					"rbac_members", "rbac_eligibilities", "rbac_denies")
			}
			others(500)
			few := read()
			others(4500)
			for what, many := range read() {
				if many > few[what]*3/2+deeper {
					t.Errorf("%s read %d pages, and %d once 4500 more were eligible, denied and in groups, and named elsewhere", what, few[what], many)
				}
			}
		})
	}
}

// Without declared labels, a member leaving loses nothing a change checks but the denies naming its
// groups, so removing one, or ending its place sooner, reads nothing else of what they hold: as few
// pages however much the groups it is in hold.
func TestRemovingAMemberReadsNothingItsGroupsHold(t *testing.T) {
	h := grouped(t)
	ctx := t.Context()
	h.groups(t, "big", "inner")
	h.as(t, "ann", "inner")
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id) VALUES ('t1', 'big', 'group', 'inner')`); err != nil {
		t.Fatal(err)
	}
	manager := h.as(t, "manager")
	tables := []string{"rbac_grants", "rbac_eligibilities"}
	from := 0
	// The pages of the grants and eligibilities each removal reads, in a transaction it rolls back,
	// once big holds n more of each on clusters, and approves n more activations.
	read := func(n int) map[string]int64 {
		t.Helper()
		for _, q := range []string{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
			 SELECT 't1', 'cluster', 'c' || i, 'group', 'big', 'cluster.login' FROM generate_series($1::int + 1, $1::int + $2::int) i`,
			`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
			 SELECT 't1', 'cluster', 'c' || i, 'group', 'big', 'cluster.sudo', 3600, '{}'::text[] FROM generate_series($1::int + 1, $1::int + $2::int) i
			 UNION ALL SELECT 't1', 'cluster', 'c' || i, 'user', 'v' || i, 'cluster.sudo', 3600, '{group:big}' FROM generate_series($1::int + 1, $1::int + $2::int) i`,
		} {
			if _, err := h.pool.Exec(ctx, q, from, n); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants, rbac_eligibilities`); err != nil {
			t.Fatal(err)
		}
		from += n
		pages := map[string]int64{}
		for what, change := range map[string][]rbac.Member{
			"removing ann":              nil,
			"ending ann's place sooner": {{Group: "inner", Principal: identity("ann"), ExpiresAt: h.now.Add(time.Hour)}},
		} {
			func() {
				tx, err := h.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				for _, table := range tables {
					pages[what+" of "+table] -= pagesRead(ctx, t, tx, table)
				}
				var remove []rbac.Member
				if change == nil {
					remove = []rbac.Member{{Group: "inner", Principal: identity("ann")}}
				}
				if err := h.authz.WithTx(tx).ChangeMembers(ctx, manager, "t1", change, remove); err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				for _, table := range tables {
					pages[what+" of "+table] += pagesRead(ctx, t, tx, table)
				}
			}()
		}
		return pages
	}
	few := read(500)
	for what, many := range read(9500) {
		if many > few[what]*3/2+deeper {
			t.Errorf("%s read %d pages, and %d once its groups held 9500 more grants and eligibilities", what, few[what], many)
		}
	}
}

// Of the grants, eligibilities and denies, a list by scope or by principal, a check's and Holders'
// read of the denies on a path, Activate's of the eligibilities, a write's count of a role's grants
// toward its bound, and DeleteScopes read only those of their scopes or principals, and Holders, of
// the places in groups, only those of the groups in a group granted, under a generic plan too: a
// generic plan costs scope = ANY(...) or principal = ANY(...) as ten seeks, and a read of the
// tenant by an index leading to it alone, which it costs as an average tenant's few rows, as
// cheaper, which reads every row of a large tenant.
func TestReadsByScopeOrPrincipalReadOnlyTheirRows(t *testing.T) {
	for _, plan := range []string{"custom", "generic"} {
		t.Run(plan, func(t *testing.T) {
			var h *harness
			if plan == "generic" {
				h = generic(t)
			} else {
				h = custom(t)
			}
			ctx := t.Context()
			h.groups(t, "oncall", "pager", "everyone")
			ann := h.as(t, "ann", "oncall")
			gone := []rbac.Scope{{Type: "cluster", ID: "c2"}, {Type: "cluster", ID: "c3"}}
			// ann holds a role on the cluster, as oncall, with pager in it, does there and on each scope
			// gone, where oncall is eligible and denied too, as it is eligible on the cluster, where a
			// deny names ann.
			for _, q := range []string{
				`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id) VALUES ('t1', 'oncall', 'group', 'pager')`,
				`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
				 VALUES ('t1', 'cluster', 'c1', 'user', 'ann', 'cluster.login'), ('t1', 'cluster', 'c1', 'group', 'oncall', 'cluster.login'),
				        ('t1', 'cluster', 'c2', 'group', 'oncall', 'cluster.login'), ('t1', 'cluster', 'c3', 'group', 'oncall', 'cluster.login')`,
				`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds)
				 VALUES ('t1', 'cluster', 'c1', 'group', 'oncall', 'cluster.sudo', 3600), ('t1', 'cluster', 'c2', 'group', 'oncall', 'cluster.sudo', 3600)`,
				`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, permissions)
				 VALUES ('t1', 'cluster', 'c1', 'd', '{user:ann}', '{cluster:root}'), ('t1', 'cluster', 'c2', 'd', '{group:oncall}', '{cluster:root}')`,
			} {
				if _, err := h.pool.Exec(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			oncall := []rbac.Principal{groupOf("oncall")}
			tables := []string{"rbac_grants", "rbac_eligibilities", "rbac_denies", "rbac_members"}
			// The pages of the grants, eligibilities, denies and places in groups, and their indexes,
			// each reads, in a transaction it rolls back.
			read := func() map[string]int64 {
				t.Helper()
				pages := map[string]int64{}
				for what, f := range map[string]func(a *rbac.Authorizer) error{
					"Authorize": func(a *rbac.Authorizer) error { return a.Authorize(ctx, ann, login, cluster) },
					"Explain":   func(a *rbac.Authorizer) error { return second(a.Explain(ctx, ann, login, cluster)) },
					"Holders":   func(a *rbac.Authorizer) error { return second(a.Holders(ctx, login, cluster)) },
					"Grants by scope": func(a *rbac.Authorizer) error {
						return second(a.Grants(ctx, "t1", rbac.GrantFilter{Scopes: []rbac.Scope{cluster.Scope()}}))
					},
					"Eligibilities by scope": func(a *rbac.Authorizer) error {
						return second(a.Eligibilities(ctx, "t1", rbac.GrantFilter{Scopes: gone}))
					},
					"Eligibilities by principal": func(a *rbac.Authorizer) error {
						return second(a.Eligibilities(ctx, "t1", rbac.GrantFilter{Principals: oncall}))
					},
					"Denies": func(a *rbac.Authorizer) error { return second(a.Denies(ctx, "t1", gone)) },
					"Activate": func(a *rbac.Authorizer) error {
						return second(a.Activate(ctx, ann, cluster, rbac.Activation{Role: "cluster.sudo", Duration: time.Minute, Justification: "INC-1"}))
					},
					"DeleteScopes": func(a *rbac.Authorizer) error { return a.DeleteScopes(ctx, host, "t1", gone) },
				} {
					func() {
						tx, err := h.pool.Begin(ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = tx.Rollback(ctx) }()
						for _, table := range tables {
							pages[what+" of "+table] -= pagesRead(ctx, t, tx, table)
						}
						if err := f(h.authz.WithTx(tx)); err != nil {
							t.Fatalf("%s: %v", what, err)
						}
						for _, table := range tables {
							pages[what+" of "+table] += pagesRead(ctx, t, tx, table)
						}
					}()
				}
				return pages
			}
			// Others are in another group, and each has a group in a group of its own; each holds a
			// role on a cluster, is eligible there and on ann's cluster, and is denied on it.
			others := func(n int) {
				t.Helper()
				manyMembers(t, h, n, `, members AS (INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
					  SELECT 't1', 'everyone', 'user', id FROM others UNION ALL SELECT 't1', 'p' || id, 'group', 'g' || id FROM others),
					parents AS (INSERT INTO rbac_groups (tenant, id) SELECT 't1', 'p' || id FROM others),
					granted AS (INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
					  SELECT 't1', 'cluster', id, 'user', id, 'cluster.login' FROM others),
					eligible AS (INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds)
					  SELECT 't1', 'cluster', c, 'user', id, 'cluster.sudo', 3600 FROM others, unnest(ARRAY[id, 'c1']) AS c)
					INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, permissions)
					SELECT 't1', 'cluster', id, 'd', ARRAY['user:' || id], '{cluster:root}'::text[] FROM others`,
					"rbac_grants", "rbac_eligibilities", "rbac_denies", "rbac_members")
			}
			others(500)
			few := read()
			others(4500)
			for what, many := range read() {
				if many > few[what]*3/2+deeper {
					t.Errorf("%s read %d pages, and %d once 4500 more were in groups, held a role, were eligible and were denied", what, few[what], many)
				}
			}
		})
	}
}

// DeleteScopes and DeletePrincipal read, of the grants, eligibilities, denies and places in groups,
// only those on their scopes or of their principal, under a generic plan too: each table's were
// matched to those it locked in order in a semi-join, which a generic plan, costing the tenant's
// rows as an average tenant's few, runs by reading every row of the tenant.
func TestDeletesReadOnlyTheirScopesOrPrincipalsRows(t *testing.T) {
	for _, plan := range []string{"custom", "generic"} {
		t.Run(plan, func(t *testing.T) {
			var h *harness
			if plan == "generic" {
				h = generic(t)
			} else {
				h = custom(t)
			}
			ctx := t.Context()
			h.groups(t, "oncall", "pager", "everyone")
			ann := h.as(t, "ann", "oncall")
			gone := []rbac.Scope{{Type: "cluster", ID: "c2"}, {Type: "cluster", ID: "c3"}}
			// ann and oncall, with pager in it, hold roles on the scopes gone, where oncall is eligible
			// and named in a deny ann is exempt from; the tenant's members and the public hold roles
			// there too.
			for _, q := range []string{
				`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id) VALUES ('t1', 'oncall', 'group', 'pager')`,
				`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
				 SELECT 't1', 'cluster', c, k, i, 'cluster.login' FROM unnest('{c2,c3}'::text[]) AS c,
				   unnest('{user,group,members,public}'::text[], '{ann,oncall,t1,""}'::text[]) AS p(k, i)`,
				`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
				 VALUES ('t1', 'cluster', 'c2', 'group', 'oncall', 'cluster.sudo', 3600, '{}'),
				        ('t1', 'cluster', 'c2', 'user', 'ann', 'cluster.sudo', 3600, '{group:oncall}')`,
				`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
				 VALUES ('t1', 'cluster', 'c2', 'd', '{group:oncall}', '{user:ann}', '{cluster:root}')`,
			} {
				if _, err := h.pool.Exec(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			tables := []string{"rbac_grants", "rbac_eligibilities", "rbac_denies", "rbac_members"}
			// The pages of the grants, eligibilities, denies and places in groups, and their indexes,
			// each reads, in a transaction it rolls back.
			read := func() map[string]int64 {
				t.Helper()
				pages := map[string]int64{}
				for what, f := range map[string]func(a *rbac.Authorizer) error{
					"DeleteScopes":                   func(a *rbac.Authorizer) error { return a.DeleteScopes(ctx, host, "t1", gone) },
					"DeletePrincipal of an identity": func(a *rbac.Authorizer) error { return a.DeletePrincipal(ctx, host, "t1", ann.Principal) },
					"DeletePrincipal of a group":     func(a *rbac.Authorizer) error { return a.DeletePrincipal(ctx, host, "t1", groupOf("oncall")) },
					"DeletePrincipal of the members": func(a *rbac.Authorizer) error { return a.DeletePrincipal(ctx, host, "t1", rbac.TenantMembers("t1")) },
					"DeletePrincipal of the public": func(a *rbac.Authorizer) error {
						return a.DeletePrincipal(ctx, host, "t1", rbac.Principal{Kind: rbac.Public})
					},
				} {
					func() {
						tx, err := h.pool.Begin(ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = tx.Rollback(ctx) }()
						for _, table := range tables {
							pages[what+" of "+table] -= pagesRead(ctx, t, tx, table)
						}
						if err := f(h.authz.WithTx(tx)); err != nil {
							t.Fatalf("%s: %v", what, err)
						}
						for _, table := range tables {
							pages[what+" of "+table] += pagesRead(ctx, t, tx, table)
						}
					}()
				}
				return pages
			}
			// Others are in another group, and each has a group in a group of its own; each holds a role
			// on the tenant and on a cluster of its own, where it is eligible and denied.
			others := func(n int) {
				t.Helper()
				manyMembers(t, h, n, `, members AS (INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
					  SELECT 't1', 'everyone', 'user', id FROM others UNION ALL SELECT 't1', 'p' || id, 'group', 'g' || id FROM others),
					parents AS (INSERT INTO rbac_groups (tenant, id) SELECT 't1', 'p' || id FROM others),
					granted AS (INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
					  SELECT 't1', s, i, 'user', id, 'cluster.login' FROM others, unnest('{cluster,tenant}'::text[], ARRAY[id, 't1']) AS t(s, i)),
					eligible AS (INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
					  SELECT 't1', 'cluster', id, 'user', id, 'cluster.sudo', 3600, '{group:everyone}'::text[] FROM others)
					INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
					SELECT 't1', 'cluster', id, 'd', ARRAY['user:' || id], '{group:everyone}'::text[], '{cluster:root}'::text[] FROM others`,
					"rbac_grants", "rbac_eligibilities", "rbac_denies", "rbac_members", "rbac_groups")
			}
			others(500)
			few := read()
			others(4500)
			for what, many := range read() {
				if many > few[what]*3/2+deeper {
					t.Errorf("%s read %d pages, and %d once 4500 more were in groups, held roles, were eligible and were denied", what, few[what], many)
				}
			}
		})
	}
}

// Deleting a scope, or a group, with many denies on it reads about as many pages for each of them
// however many there are: each is locked by its primary key. By the index on the scope, each
// lookup reads every deny on the scope.
func TestDeletingAScopesDeniesReadsEachByItsKey(t *testing.T) {
	for _, plan := range []string{"custom", "generic"} {
		t.Run(plan, func(t *testing.T) {
			var h *harness
			if plan == "generic" {
				h = generic(t)
			} else {
				h = custom(t)
			}
			ctx := t.Context()
			h.groups(t, "g")
			denied := 0
			// The pages of the denies and their indexes each deletion reads once n denies are on the
			// cluster and on g, in a transaction it rolls back.
			read := func(n int) map[string]int64 {
				t.Helper()
				if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, permissions)
					SELECT 't1', s, i, 'd' || j, '{public:}', '{cluster:login}' FROM (VALUES ('cluster', 'c1'), ('group', 'g')) v(s, i),
					  generate_series($1 + 1, $2) j`, denied, n); err != nil {
					t.Fatal(err)
				}
				denied = n
				if _, err := h.pool.Exec(ctx, `ANALYZE rbac_denies`); err != nil {
					t.Fatal(err)
				}
				pages := map[string]int64{}
				for what, f := range map[string]func(a *rbac.Authorizer) error{
					"DeleteScopes": func(a *rbac.Authorizer) error { return a.DeleteScopes(ctx, host, "t1", []rbac.Scope{cluster.Scope()}) },
					"DeleteGroups": func(a *rbac.Authorizer) error { return a.DeleteGroups(ctx, host, "t1", []string{"g"}) },
				} {
					func() {
						tx, err := h.pool.Begin(ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = tx.Rollback(ctx) }()
						start := pagesRead(ctx, t, tx, "rbac_denies")
						if err := f(h.authz.WithTx(tx)); err != nil {
							t.Fatalf("%s: %v", what, err)
						}
						pages[what] = pagesRead(ctx, t, tx, "rbac_denies") - start
					}()
				}
				return pages
			}
			few := read(100)
			for what, many := range read(1000) {
				if many > few[what]*10*3/2+deeper {
					t.Errorf("%s read %d pages with 100 denies on its scope, and %d with 1,000", what, few[what], many)
				}
			}
		})
	}
}

// Deleting groups reads, of the eligibilities and denies, only those of the groups, on them, that
// they approve, and that name or exempt them, under a generic plan too: found by those conditions
// ORed beside tenant = $1, which no index seeks, they were read from every eligibility and deny in
// the tenant.
func TestDeletingGroupsReadsOnlyWhatNamesThem(t *testing.T) {
	for _, plan := range []string{"custom", "generic"} {
		t.Run(plan, func(t *testing.T) {
			groups := rbac.RoleDefinition{ID: "tenant.groups", Permissions: []rbac.Permission{rbac.ManageGroups}, ResourceTypes: []string{rbac.TenantScope}}
			roles := func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), groups) }
			// On one connection, where a call made once beforehand has planned its statements: planning
			// one reads its indexes' metapages, as again once the tables are analyzed, which counts as
			// pages read.
			var h *harness
			if plan == "generic" {
				h = crowded(t, pgtest.Open(t, "plan_cache_mode=force_generic_plan&pool_max_conns=1"), roles)
			} else {
				h = setupOn(t, pgtest.Open(t, "plan_cache_mode=force_custom_plan&pool_max_conns=1"), roles)
			}
			filled(t, h)
			ctx := t.Context()
			h.groups(t, "oncall", "pager", "spare", "everyone")
			h.seed(t, grant(rbac.TenantRoot("t1"), "tenant.groups", rbac.User, "admin"))
			admin := h.as(t, "admin")
			h.as(t, "ann", "oncall", "spare")
			// oncall holds a role on the cluster, and one is held on it; it is eligible on the cluster,
			// approves v's activations there, and is named in one deny there and exempt from another;
			// and a deny is set on it.
			for _, q := range []string{
				`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id) VALUES ('t1', 'oncall', 'group', 'pager')`,
				`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
				 VALUES ('t1', 'cluster', 'c1', 'group', 'oncall', 'cluster.login'), ('t1', 'group', 'oncall', 'user', 'admin', 'tenant.groups')`,
				`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
				 VALUES ('t1', 'cluster', 'c1', 'group', 'oncall', 'cluster.sudo', 3600, '{}'),
				        ('t1', 'cluster', 'c1', 'user', 'v', 'cluster.sudo', 3600, '{group:oncall,user:admin}')`,
				`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
				 VALUES ('t1', 'cluster', 'c1', 'named', '{group:oncall}', '{}', '{cluster:root}'),
				        ('t1', 'cluster', 'c1', 'exempt', '{user:v}', '{group:oncall}', '{cluster:root}'),
				        ('t1', 'group', 'oncall', 'on', '{user:v}', '{}', '{group:members}')`,
			} {
				if _, err := h.pool.Exec(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			tables := []string{"rbac_eligibilities", "rbac_denies"}
			// The pages of the eligibilities and denies, and their indexes, each reads, in a transaction it
			// rolls back.
			read := func() map[string]int64 {
				t.Helper()
				pages := map[string]int64{}
				for what, f := range map[string]func(a *rbac.Authorizer) error{
					"DeleteGroups": func(a *rbac.Authorizer) error { return a.DeleteGroups(ctx, host, "t1", []string{"oncall", "pager"}) },
					"DeleteGroup":  func(a *rbac.Authorizer) error { return a.DeleteGroup(ctx, admin, "t1", "spare") },
				} {
					for _, measured := range []bool{false, true} {
						func() {
							tx, err := h.pool.Begin(ctx)
							if err != nil {
								t.Fatal(err)
							}
							defer func() { _ = tx.Rollback(ctx) }()
							before := map[string]int64{}
							for _, table := range tables {
								before[table] = pagesRead(ctx, t, tx, table)
							}
							if err := f(h.authz.WithTx(tx)); err != nil {
								t.Fatalf("%s: %v", what, err)
							}
							for _, table := range tables {
								if measured {
									pages[what+" of "+table] = pagesRead(ctx, t, tx, table) - before[table]
								}
							}
						}()
					}
				}
				return pages
			}
			// Others are each eligible on a cluster of their own, which everyone approves, and named in a
			// deny there everyone is exempt from; and in a tenant each of their own, oncall approves an
			// eligibility, and is named in a deny and exempt from it.
			others := func(n int) {
				t.Helper()
				manyMembers(t, h, n, `, eligible AS (INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
					  SELECT 't1', 'cluster', id, 'user', id, 'cluster.sudo', 3600, '{group:everyone}'::text[] FROM others
					  UNION ALL SELECT id, 'cluster', 'c1', 'user', id, 'cluster.sudo', 3600, '{group:oncall}' FROM others)
					INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
					SELECT 't1', 'cluster', id, 'd', ARRAY['user:' || id], '{group:everyone}'::text[], '{cluster:root}'::text[] FROM others
					UNION ALL SELECT id, 'cluster', 'c1', 'd', '{group:oncall}', '{group:oncall}', '{cluster:root}' FROM others`,
					"rbac_eligibilities", "rbac_denies")
			}
			others(500)
			few := read()
			others(4500)
			for what, many := range read() {
				if many > few[what]*3/2+deeper {
					t.Errorf("%s read %d pages, and %d once 4500 more were eligible and denied, and oncall named elsewhere", what, few[what], many)
				}
			}
		})
	}
}

// A check, a change's read of its actor's authority, with the powers to change grants a deny
// binding it removes, and the read of those powers alone read as few pages of the grants, denies
// and places in groups once the tables have grown under a generic plan made while they were small,
// by statistics from then, as a connection planned it: the planner counted every table but a few
// rows, so the plan read each by a sequential scan, every row of it, and the denies once for each
// key of a path, until an analysis invalidated it. Checked on a pool too, where a check's settings
// go with its statement; and by the plans each is made while the tables are small, which read none
// of them whole (scansWhole).
func TestReadsByKeyReadAsMuchUnderAPlanMadeWhileTheTablesWereSmall(t *testing.T) {
	h := groupedOn(t, pgtest.Open(t, "plan_cache_mode=force_generic_plan&pool_max_conns=1"))
	ctx := t.Context()
	tables := []string{"rbac_grants", "rbac_denies", "rbac_members"}
	// Autovacuum would analyze them as they grow, which invalidates the plan; and their writes are
	// unrecorded, as growing does.
	for _, table := range tables {
		if _, err := h.pool.Exec(ctx, `ALTER TABLE `+table+` SET (autovacuum_enabled = off), DISABLE TRIGGER USER`); err != nil {
			t.Fatal(err)
		}
	}
	h.groups(t, "crew")
	h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.Group, "crew"))
	u, manager := h.as(t, "u", "crew"), h.as(t, "manager", "crew")
	// A deny of changing grants on another cluster binds the manager, so the reads of what it acts by
	// find one.
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, permissions)
		VALUES ('t1', 'cluster', 'c2', 'frozen', '{group:crew}', ARRAY[$1::text])`, grantC); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `ANALYZE `+strings.Join(tables, ", ")+`, rbac_memberships`); err != nil {
		t.Fatal(err)
	}
	calls := map[string]func(a *rbac.Authorizer) error{
		"Authorize": func(a *rbac.Authorizer) error { return a.Authorize(ctx, u, login, cluster) },
		"the read of the actor's authority": func(a *rbac.Authorizer) error {
			return rbac.ReadAuthority(ctx, a, manager, []rbac.Resource{{Tenant: "t1", Type: rbac.TenantScope, ID: "t1"}, cluster})
		},
		"the read of the powers to change grants denied": func(a *rbac.Authorizer) error { return rbac.ReadGrantsDenied(ctx, a, "t1", manager) },
	}
	// Each leaves the planner as it found it.
	seqscan := func(q rbac.DB, what string) {
		t.Helper()
		var on string
		if err := q.QueryRow(ctx, `SELECT current_setting('enable_seqscan')`).Scan(&on); err != nil || on != "on" {
			t.Fatalf("enable_seqscan = %q, %v, once %s had read", on, err, what)
		}
	}
	// The pages of the tables and their indexes each reads, in a transaction it rolls back, and a
	// check on the pool, by what the session has reported of all it read: each made once before, so
	// its plan is made and cached.
	read := func() map[string]int64 {
		t.Helper()
		pages := map[string]int64{}
		for what, f := range calls {
			for _, measured := range []bool{false, true} {
				func() {
					tx, err := h.pool.Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = tx.Rollback(ctx) }()
					before := map[string]int64{}
					for _, table := range tables {
						before[table] = pagesRead(ctx, t, tx, table)
					}
					if err := f(h.authz.WithTx(tx)); err != nil {
						t.Fatalf("%s: %v", what, err)
					}
					for _, table := range tables {
						if measured {
							pages[what+" of "+table] = pagesRead(ctx, t, tx, table) - before[table]
						}
					}
					seqscan(tx, what)
				}()
			}
		}
		for _, measured := range []bool{false, true} {
			before := map[string]int64{}
			for _, table := range tables {
				before[table] = reportedRead(ctx, t, h.pool, table)
			}
			if err := h.authz.Authorize(ctx, u, login, cluster); err != nil {
				t.Fatal(err)
			}
			for _, table := range tables {
				if measured {
					pages["Authorize on the pool of "+table] = reportedRead(ctx, t, h.pool, table) - before[table]
				}
			}
			seqscan(h.pool, "Authorize on the pool")
		}
		return pages
	}
	few := read()
	// Their plans, made while the tables are small (scansWhole).
	for what, f := range calls {
		reading := tables
		if what == "the read of the powers to change grants denied" {
			reading = []string{"rbac_denies", "rbac_members"}
		}
		scansWhole(ctx, t, h.pool, what, func(tx pgx.Tx) error { return f(h.authz.WithTx(tx)) }, reading...)
	}
	// Grants, denies and places in groups of others, in t1 and in tenants of their own.
	for _, q := range []string{
		`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'cluster', 'k' || i, 'user', 'o' || i, 'cluster.login' FROM generate_series(1, 20000) i`,
		`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, permissions)
		 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'cluster', 'k' || i, 'd', ARRAY['user:o' || i], '{cluster:root,cluster:grant}' FROM generate_series(1, 20000) i`,
		`INSERT INTO rbac_groups (tenant, id) SELECT 's' || i, 'crew' FROM generate_series(1, 20000) i WHERE i % 2 = 1`,
		`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
		 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'crew', 'user', 'o' || i FROM generate_series(1, 20000) i`,
	} {
		if _, err := h.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for what, many := range read() {
		if many > few[what]*3/2+deeper {
			t.Errorf("%s read %d pages, and %d once the tables grew under a plan made while they were small", what, few[what], many)
		}
	}
	// A host's transaction gets its own setting back, whatever it is.
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	if err := h.authz.WithTx(tx).Authorize(ctx, u, login, cluster); err != nil {
		t.Fatal(err)
	}
	var on string
	if err := tx.QueryRow(ctx, `SELECT current_setting('enable_seqscan')`).Scan(&on); err != nil || on != "off" {
		t.Errorf("enable_seqscan = %q, %v, once a check in a transaction that had it off read", on, err)
	}
}

// A change to members reads the grants, eligibilities and denies naming its groups, and removes the
// places it ends, reading as few pages once the tables have grown, under a generic plan made while
// they were small, by statistics from then, as a connection planned it: the reads read every deny
// and eligibility in the database, as by sequential scans, and the removal, beside tenant = $1,
// every place in the tenant, and under some plans for each one every place in the table, 32,200
// pages, or 2.6 million, to remove one member, until an analysis invalidated the plans. Without
// OnChange, which a removal returns what it removed for, its statement runs by Exec or in a batch,
// which pagesOfStatements counts. Its reads of denies and eligibilities are checked by their plans
// made while the tables are small too (scansWhole): the removal's pages grow under any plan made by
// statistics from then, but theirs only under the plan the connection made then.
func TestAChangeToMembersReadsByKeyUnderAPlanMadeWhileTheTablesWereSmall(t *testing.T) {
	h := groupedOn(t, pgtest.Open(t, "plan_cache_mode=force_generic_plan&pool_max_conns=1"), func(c *rbac.Config) { c.OnChange = nil })
	ctx := t.Context()
	tables := []string{"rbac_grants", "rbac_denies", "rbac_members", "rbac_eligibilities", "rbac_memberships", "rbac_groups"}
	// Autovacuum would analyze them as they grow, which invalidates the plan; and their writes are
	// unrecorded, as growing does.
	for _, table := range tables {
		if _, err := h.pool.Exec(ctx, `ALTER TABLE `+table+` SET (autovacuum_enabled = off), DISABLE TRIGGER USER`); err != nil {
			t.Fatal(err)
		}
	}
	h.groups(t, "crew")
	h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.Group, "crew"))
	h.as(t, "u", "crew")
	h.as(t, "v")
	manager := h.as(t, "manager")
	// A deny of changing grants on another cluster binds the manager, so the change reads what the
	// members lose, and what names the crew.
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, permissions)
		VALUES ('t1', 'cluster', 'c2', 'frozen', '{user:manager}', ARRAY[$1::text])`, grantC); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `ANALYZE `+strings.Join(tables, ", ")); err != nil {
		t.Fatal(err)
	}
	change := func(tx pgx.Tx) error {
		return h.authz.WithTx(tx).ChangeMembers(ctx, manager, "t1",
			[]rbac.Member{{Group: "crew", Principal: identity("v")}}, []rbac.Member{{Group: "crew", Principal: identity("u")}})
	}
	// The pages of the denies and eligibilities the change reads, and of the places its removal of
	// them does, in a transaction it rolls back: made once before, so its plans are made and cached.
	read := func() map[string]int64 {
		t.Helper()
		pages := map[string]int64{}
		for _, measured := range []bool{false, true} {
			func() {
				tx, err := h.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				before := map[string]int64{}
				for _, table := range []string{"rbac_denies", "rbac_eligibilities"} {
					before[table] = pagesRead(ctx, t, tx, table)
				}
				removing := countingPages(t, tx, "rbac_members")
				if err := change(removing); err != nil {
					t.Fatal(err)
				}
				removing.end(ctx)
				if !measured {
					return
				}
				for table, n := range before {
					pages["the reads of "+table] = pagesRead(ctx, t, tx, table) - n
				}
				pages["the removal of places"] = removing.starting("DELETE FROM rbac_members", "rbac_members")
			}()
		}
		return pages
	}
	few := read()
	if few["the removal of places"] == 0 {
		t.Fatal("the change read no places removing them")
	}
	// Their plans, made while the tables are small (scansWhole).
	scansWhole(ctx, t, h.pool, "the change", change, "rbac_denies", "rbac_eligibilities")
	// Grants, denies, eligibilities, memberships, groups and places in groups of others, in t1 and in
	// tenants of their own, naming groups too.
	for _, q := range []string{
		`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'cluster', 'k' || i, 'group', 'o' || i, 'cluster.login' FROM generate_series(1, 20000) i`,
		`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
		 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'cluster', 'k' || i, 'd', ARRAY['group:o' || i], ARRAY['user:o' || i], '{cluster:root,cluster:grant}'
		 FROM generate_series(1, 20000) i`,
		`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
		 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'cluster', 'k' || i, 'group', 'o' || i, 'cluster.sudo', 3600, ARRAY['group:o' || i]
		 FROM generate_series(1, 20000) i`,
		`INSERT INTO rbac_memberships (tenant, principal_kind, principal_id)
		 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'user', 'o' || i FROM generate_series(1, 20000) i`,
		`INSERT INTO rbac_groups (tenant, id) SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'o' || i FROM generate_series(1, 20000) i`,
		`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
		 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'o' || i, 'user', 'o' || i FROM generate_series(1, 20000) i`,
	} {
		if _, err := h.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for what, many := range read() {
		if many > few[what]*3/2+deeper {
			t.Errorf("%s read %d pages, and %d once the tables grew under a plan made while they were small", what, few[what], many)
		}
	}
}

// The changes, checks and lists read, lock and delete their rows by key once the tables have grown
// under a generic plan made while they were small, by statistics from then, as a connection planned
// it: by every statement's plan made while they are small (scansWhole), which reads none of them
// whole, by a sequential scan, an index scan with nothing to seek, or one seeking the tenant alone,
// as statistics counting every value as distinct have a plan pick an index by the tenant as readily
// as one by the key; and by the pages each statement reads once ten thousand rows of each table are
// beside them in the tenant and as many in others. Before, DeleteGroup read 3,680 pages of grants,
// 7,546 of places and 5,772 of eligibilities under such a plan, and Reachable 18,744 of grants.
func TestCallsReadByKeyUnderAPlanMadeWhileTheTablesWereSmall(t *testing.T) {
	h := groupedOn(t, pgtest.Open(t, "plan_cache_mode=force_generic_plan&pool_max_conns=1"), func(c *rbac.Config) {
		c.OnChange = nil
		c.Catalog = append(slices.Clone(c.Catalog), groupOwner, guardRole)
	})
	ctx := t.Context()
	tables := []string{"rbac_grants", "rbac_denies", "rbac_members", "rbac_eligibilities", "rbac_memberships", "rbac_groups", "rbac_roles"}
	// Autovacuum would analyze them as they grow, which invalidates the plans; and their writes are
	// unrecorded, as growing does.
	for _, table := range tables {
		if _, err := h.pool.Exec(ctx, `ALTER TABLE `+table+` SET (autovacuum_enabled = off), DISABLE TRIGGER USER`); err != nil {
			t.Fatal(err)
		}
	}
	tenant := rbac.TenantRoot("t1")
	h.seed(t, grant(tenant, "tenant.roles", rbac.User, "manager"), grant(tenant, "tenant.admin", rbac.User, "manager"),
		grant(tenant, "guard", rbac.User, "manager"), grant(cluster.Scope(), "cluster.login", rbac.Group, "team"),
		grant(cluster.Scope(), "cluster.login", rbac.User, "w"))
	h.groups(t, "crew", "parent", "sub", "team")
	groups, manager := h.as(t, "groups"), h.as(t, "manager")
	u, w := h.as(t, "u", "crew"), h.as(t, "w")
	h.as(t, "v", "sub")
	z := h.as(t, "z")
	if err := h.authz.Import(ctx, host, "t1", []rbac.Grant{{Scope: cluster.Scope(), Binding: rbac.Binding{
		Role:      "cluster.sudo",
		Principal: identity("u"), Condition: rbac.Condition{Expression: `request.time > timestamp("2000-01-01T00:00:00Z")`},
	}}}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id) VALUES ('t1', 'parent', 'group', 'crew'),
		  ('t1', 'crew', 'group', 'sub'), ('t1', 'team', 'user', 'w')`,
		`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role) VALUES ('t1', 'group', 'crew', 'user', 'w', 'group.owner')`,
		`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, expires_at)
		  VALUES ('t1', 'cluster', 'c1', 'group', 'crew', 'cluster.login', '2025-01-01')`,
		`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds)
		  VALUES ('t1', 'group', 'crew', 'user', 'w', 'group.owner', 3600), ('t1', 'cluster', 'c1', 'group', 'team', 'cluster.sudo', 36000)`,
		`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, expires_at)
		  VALUES ('t1', 'cluster', 'c1', 'group', 'crew', 'cluster.sudo', 3600, '2025-01-01')`,
		`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, permissions) VALUES ('t1', 'group', 'crew', 'd1', '{user:x}', '{group:manage}'),
		  ('t1', 'cluster', 'c2', 'frozen', '{user:y}', '{cluster:grant}')`,
		`INSERT INTO rbac_roles (tenant, id, permissions, resource_types) VALUES ('t1', 'custom.x', '{cluster:view}', '{cluster}')`,
		`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role) VALUES ('t1', 'cluster', 'c1', 'user', 'z', 'custom.x')`,
		`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds)
		  VALUES ('t1', 'cluster', 'c1', 'user', 'z', 'custom.x', 3600)`,
	} {
		if _, err := h.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.pool.Exec(ctx, `ANALYZE `+strings.Join(tables, ", ")); err != nil {
		t.Fatal(err)
	}
	activate := func(a *rbac.Authorizer) error {
		_, err := a.Activate(ctx, w, cluster, rbac.Activation{Role: "cluster.sudo", Duration: time.Hour, Justification: "on call"})
		return err
	}
	ignore := func(_ any, err error) error { return err }
	type call struct {
		name string
		call func(a *rbac.Authorizer) error
	}
	calls := []call{
		{"DeleteGroup", func(a *rbac.Authorizer) error { return a.DeleteGroup(ctx, groups, "t1", "crew") }},
		{"DeleteGroups", func(a *rbac.Authorizer) error { return a.DeleteGroups(ctx, host, "t1", []string{"crew"}) }},
		{"Apply revoking", func(a *rbac.Authorizer) error {
			return a.Apply(ctx, manager, cluster, rbac.Change{Revoke: []rbac.Binding{{Role: "cluster.login", Principal: identity("w")}}})
		}},
		{"Apply granting", func(a *rbac.Authorizer) error {
			return a.Apply(ctx, manager, cluster, rbac.Change{Grant: []rbac.Binding{{Role: "cluster.login", Principal: identity("z"), ExpiresAt: h.now.Add(time.Hour)}}})
		}},
		{"Import", func(a *rbac.Authorizer) error {
			return a.Import(ctx, host, "t1", []rbac.Grant{grant(cluster.Scope(), "cluster.login", rbac.Group, "crew")})
		}},
		{"DeleteGrants", func(a *rbac.Authorizer) error {
			return a.DeleteGrants(ctx, host, "t1", []rbac.Grant{grant(cluster.Scope(), "cluster.login", rbac.User, "w")})
		}},
		{"DeleteScopes", func(a *rbac.Authorizer) error { return a.DeleteScopes(ctx, host, "t1", []rbac.Scope{cluster.Scope()}) }},
		{"DeletePrincipal of an identity", func(a *rbac.Authorizer) error { return a.DeletePrincipal(ctx, host, "t1", identity("w")) }},
		{"DeletePrincipal of a group", func(a *rbac.Authorizer) error { return a.DeletePrincipal(ctx, host, "t1", groupOf("team")) }},
		{"DeleteRole", func(a *rbac.Authorizer) error { return a.DeleteRole(ctx, manager, "t1", "custom.x") }},
		{"ChangeMembers", func(a *rbac.Authorizer) error {
			return a.ChangeMembers(ctx, manager, "t1", []rbac.Member{{Group: "team", Principal: identity("z")}},
				[]rbac.Member{{Group: "team", Principal: identity("w")}})
		}},
		{"ImportMembers", func(a *rbac.Authorizer) error {
			return a.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "team", Principal: identity("z")}})
		}},
		{"DeleteMembers", func(a *rbac.Authorizer) error {
			return a.DeleteMembers(ctx, host, "t1", []rbac.Member{{Group: "team", Principal: identity("w")}})
		}},
		{"SetMemberships", func(a *rbac.Authorizer) error {
			return a.SetMemberships(ctx, host, "t1", []rbac.Membership{{Principal: identity("w"), ExpiresAt: h.now.Add(time.Hour)}})
		}},
		{"SetDeny", func(a *rbac.Authorizer) error {
			return a.SetDeny(ctx, manager, cluster, rbac.Deny{ID: "x", Principals: []rbac.Principal{identity("z")}, Permissions: []rbac.Permission{root}})
		}},
		{"DeleteDeny", func(a *rbac.Authorizer) error { return a.DeleteDeny(ctx, manager, cluster, "x") }},
		{"SetEligibility", func(a *rbac.Authorizer) error {
			return a.SetEligibility(ctx, manager, cluster, rbac.Eligibility{Role: "cluster.sudo", Principal: identity("z"), MaxDuration: time.Hour})
		}},
		{"DeleteEligibility", func(a *rbac.Authorizer) error {
			return a.DeleteEligibility(ctx, manager, cluster, "cluster.sudo", groupOf("team"))
		}},
		{"Activate", activate},
		{"Activate of a custom role", func(a *rbac.Authorizer) error {
			_, err := a.Activate(ctx, z, cluster, rbac.Activation{Role: "custom.x", Duration: time.Hour, Justification: "on call"})
			return err
		}},
		{"Apply granting a custom role", func(a *rbac.Authorizer) error {
			return a.Apply(ctx, manager, cluster, rbac.Change{Grant: []rbac.Binding{{Role: "custom.x", Principal: identity("w")}}})
		}},
		{"Deactivate", func(a *rbac.Authorizer) error {
			if err := activate(a); err != nil {
				return err
			}
			return a.Deactivate(ctx, w, cluster, "cluster.sudo")
		}},
		{"Authorize of a conditional grant", func(a *rbac.Authorizer) error { return a.Authorize(ctx, u, root, cluster) }},
		{"Explain", func(a *rbac.Authorizer) error { return ignore(a.Explain(ctx, u, root, cluster)) }},
		{"Explain of a custom role", func(a *rbac.Authorizer) error { return ignore(a.Explain(ctx, z, view, cluster)) }},
		{"Permissions", func(a *rbac.Authorizer) error { return ignore(a.Permissions(ctx, u, cluster)) }},
		{"Grantable", func(a *rbac.Authorizer) error { return ignore(a.Grantable(ctx, manager, cluster)) }},
		{"Holders", func(a *rbac.Authorizer) error { return ignore(a.Holders(ctx, login, cluster)) }},
		{"Reachable", func(a *rbac.Authorizer) error { return ignore(a.Reachable(ctx, u, root, "t1", "cluster")) }},
		{"Filter", func(a *rbac.Authorizer) error {
			return ignore(a.Filter(ctx, u, login, "t1", "cluster", rbac.Columns{Tenant: "tenant", Path: "path"}, 1))
		}},
		{"CustomRoles", func(a *rbac.Authorizer) error { return ignore(a.CustomRoles(ctx, "t1")) }},
		{"Members", func(a *rbac.Authorizer) error { return ignore(a.Members(ctx, "t1", "crew")) }},
		{"GroupsOf", func(a *rbac.Authorizer) error { return ignore(a.GroupsOf(ctx, "t1", u.Principal)) }},
		{"Grants", func(a *rbac.Authorizer) error {
			return ignore(a.Grants(ctx, "t1", rbac.GrantFilter{Scopes: []rbac.Scope{cluster.Scope()}, Principals: []rbac.Principal{identity("w")}}))
		}},
		{"Eligibilities", func(a *rbac.Authorizer) error {
			return ignore(a.Eligibilities(ctx, "t1", rbac.GrantFilter{Principals: []rbac.Principal{groupOf("team")}}))
		}},
		{"Denies", func(a *rbac.Authorizer) error { return ignore(a.Denies(ctx, "t1", []rbac.Scope{cluster.Scope()})) }},
		{"Memberships", func(a *rbac.Authorizer) error {
			return ignore(a.Memberships(ctx, "t1", []rbac.Principal{identity("w")}))
		}},
		{"MembershipsOf", func(a *rbac.Authorizer) error { return ignore(a.MembershipsOf(ctx, identity("w"))) }},
		{"a change's read of its actor's authority", func(a *rbac.Authorizer) error {
			return rbac.ReadAuthority(ctx, a, manager, []rbac.Resource{cluster})
		}},
	}
	// Each statement's plans, made generically while the tables are small, right after the call has
	// had its plans made and cached, as the transactions the calls roll back leave pages behind, and
	// once they have grown, by the statistics from then, generically and for its arguments
	// (scansWhole).
	plans := func(when string, custom bool, calls ...call) {
		for _, c := range calls {
			t.Run(when+"/"+c.name, func(t *testing.T) {
				scansWholePlanned(ctx, t, h.pool, c.name, custom, func(tx pgx.Tx) error { return c.call(h.authz.WithTx(tx)) }, tables...)
			})
		}
	}
	// Each statement's pages of each table, by call, in a transaction it rolls back: made once
	// before, so its plans are made and cached.
	read := func(small bool) map[string]map[string]int64 {
		t.Helper()
		pages := map[string]map[string]int64{}
		for _, c := range calls {
			for _, measured := range []bool{false, true} {
				func() {
					tx, err := h.pool.Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = tx.Rollback(ctx) }()
					counting := countingPages(t, tx, tables...)
					if err := c.call(h.authz.WithTx(counting)); err != nil {
						t.Fatalf("%s: %v", c.name, err)
					}
					counting.end(ctx)
					if !measured {
						return
					}
					for _, table := range tables {
						for sql, n := range counting.of(table) {
							if pages[c.name+" of "+table] == nil {
								pages[c.name+" of "+table] = map[string]int64{}
							}
							pages[c.name+" of "+table][sql] = n
						}
					}
				}()
			}
			if small {
				plans("small", false, c)
			}
		}
		return pages
	}
	few := read(true)
	// Grants, denies, eligibilities, memberships, groups and places in groups of others, in t1 and in
	// tenants of their own, naming groups and on their scopes too.
	for _, q := range []string{
		`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'cluster', 'k' || i, 'group', 'o' || i, 'cluster.login' FROM generate_series(1, 20000) i
		 UNION ALL SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'group', 'o' || i, 'user', 'o' || i, 'group.owner' FROM generate_series(1, 20000) i`,
		`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
		 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'cluster', 'k' || i, 'd', ARRAY['group:o' || i], ARRAY['user:o' || i], '{cluster:root,cluster:grant}'::text[]
		 FROM generate_series(1, 20000) i
		 UNION ALL SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'group', 'o' || i, 'd', ARRAY['user:o' || i], ARRAY['user:p' || i], '{group:manage}'::text[]
		 FROM generate_series(1, 20000) i`,
		`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
		 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'cluster', 'k' || i, 'group', 'o' || i, 'cluster.sudo', 3600, ARRAY['group:o' || i]
		 FROM generate_series(1, 20000) i
		 UNION ALL SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'group', 'o' || i, 'user', 'o' || i, 'group.owner', 3600, ARRAY['user:p' || i]
		 FROM generate_series(1, 20000) i`,
		`INSERT INTO rbac_memberships (tenant, principal_kind, principal_id)
		 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'user', 'o' || i FROM generate_series(1, 20000) i`,
		`INSERT INTO rbac_groups (tenant, id) SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'o' || i FROM generate_series(1, 20000) i`,
		`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
		 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'o' || i, 'user', 'o' || i FROM generate_series(1, 20000) i
		 UNION ALL SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'o' || i, 'group', 'o' || (i + 2) FROM generate_series(1, 20000) i`,
		// In tenants of their own alone, as a tenant holds at most MaxCustomRoles, which a read of them
		// all reads by the tenant.
		`INSERT INTO rbac_roles (tenant, id, permissions, resource_types)
		 SELECT 's' || (i % 2000), 'custom.r' || i, '{cluster:view,cluster:login}', '{cluster}' FROM generate_series(1, 20000) i`,
	} {
		if _, err := h.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	plans("grown", false, calls...)
	plans("grown, for its arguments", true, calls...)
	for what, statements := range read(false) {
		for sql, many := range statements {
			// A statement looking many keys up descends each one's index a level or two deeper.
			if n := few[what][sql]; many > 3*n+deeper {
				t.Errorf("%s: %d pages, and %d once the tables grew under a plan made while they were small: %s", what, n, many, sql[:min(len(sql), 160)])
			}
		}
	}
}

// DeletePrincipalEverywhere finds the tenants an identity is in by the indexes leading to it, under
// a generic plan made while the tables were small: by every statement's plan made then (scansWhole),
// and beside 20,000 grants, memberships and places in groups of others, as few pages of them as
// beside a few. With sequential scans on, as it sent the read, the plan read every row of each.
// Whom eligibilities name as approvers and denies exempt, which no index finds across tenants, it
// reads a page of each table at a time, in its order: with sequential scans off, a plan read each
// through a whole index, in its order, ten times as many pages as the table holds. So it does where
// the host's sessions turn TID scans off: with them off too, a plan read each so, and every place in
// groups to remove the identity's, which it finds by where they are stored.
func TestDeletePrincipalEverywhereFindsItsTenantsByKeyUnderAPlanMadeWhileTheTablesWereSmall(t *testing.T) {
	for _, session := range []struct{ name, params string }{{"as set", ""}, {"TID scans off", "&enable_tidscan=off"}} {
		t.Run(session.name, func(t *testing.T) {
			h := groupedOn(t, pgtest.Open(t, "plan_cache_mode=force_generic_plan&pool_max_conns=1"+session.params), func(c *rbac.Config) { c.OnChange = nil })
			ctx := t.Context()
			tables := []string{"rbac_grants", "rbac_memberships", "rbac_members", "rbac_eligibilities", "rbac_denies"}
			for _, table := range tables {
				if _, err := h.pool.Exec(ctx, `ALTER TABLE `+table+` SET (autovacuum_enabled = off), DISABLE TRIGGER USER`); err != nil {
					t.Fatal(err)
				}
			}
			h.groups(t, "team")
			h.seed(t, grant(cluster.Scope(), "cluster.login", rbac.User, "w"))
			h.as(t, "w", "team")
			if _, err := h.pool.Exec(ctx, `ANALYZE `+strings.Join(tables, ", ")); err != nil {
				t.Fatal(err)
			}
			deleting := func(tx pgx.Tx) error { return h.authz.WithTx(tx).DeletePrincipalEverywhere(ctx, host, identity("w")) }
			// Not the eligibilities and denies, whose approvers and exemptions it reads, every row of them.
			scansWhole(ctx, t, h.pool, "DeletePrincipalEverywhere", deleting, tables[:3]...)
			// The pages of each table the read of its tenants reads, made once before, so its plan is made and
			// cached, in a transaction it rolls back.
			read := func() map[string]int64 {
				t.Helper()
				pages := map[string]int64{}
				for range 2 {
					func() {
						tx, err := h.pool.Begin(ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = tx.Rollback(ctx) }()
						counting := countingPages(t, tx, tables...)
						if err := deleting(counting); err != nil {
							t.Fatal(err)
						}
						counting.end(ctx)
						for _, table := range tables {
							pages[table] = counting.starting("SELECT tenant FROM rbac_grants WHERE principal = $1", table)
						}
					}()
				}
				return pages
			}
			few := read()
			for _, q := range []string{
				`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
			 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'cluster', 'k' || i, 'user', 'o' || i, 'cluster.login' FROM generate_series(1, 20000) i`,
				`INSERT INTO rbac_memberships (tenant, principal_kind, principal_id)
			 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'user', 'o' || i FROM generate_series(1, 20000) i`,
				`INSERT INTO rbac_groups (tenant, id) SELECT 's' || i, 'team' FROM generate_series(1, 2000) i`,
				`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
			 SELECT CASE WHEN i % 10 = 0 THEN 't1' ELSE 's' || (i % 2000 + 1) END, 'team', 'user', 'o' || i FROM generate_series(1, 20000) i`,
				`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
			 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'cluster', 'k' || i, 'user', 'o' || i, 'cluster.sudo', 3600, ARRAY['user:a' || i]
			 FROM generate_series(1, 20000) i`,
				`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
			 SELECT CASE WHEN i % 2 = 0 THEN 't1' ELSE 's' || i END, 'cluster', 'k' || i, 'd', ARRAY['user:o' || i], ARRAY['user:a' || i], '{cluster:login}'
			 FROM generate_series(1, 20000) i`,
			} {
				if _, err := h.pool.Exec(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			held := relationPages(t, h, currentSchema(t, h))
			for table, many := range read() {
				n, most := few[table], 3*few[table]+deeper
				// Of those whose every row it reads, each page once.
				if table == "rbac_eligibilities" || table == "rbac_denies" {
					most += held[table]
				}
				if many > most {
					t.Errorf("finding the tenants an identity is in read %d pages of %s, and %d once the tables grew under a plan made while they were small", n, table, many)
				}
			}
		})
	}
}

// DeletePrincipalEverywhere reads the tenants an identity is in as of one moment: where a change
// committing as it reads them has the identity named in a tenant where it stops approving, that
// tenant is still found, as at every moment something there named it. Read apart, what names it
// before the change and whom eligibilities name as approvers after it, the tenant was found by
// neither, and the identity kept its grant there.
func TestDeletePrincipalEverywhereReadsItsTenantsAsOfOneMoment(t *testing.T) {
	h := setup(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for _, q := range []string{
		`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role) VALUES ('t2', 'cluster', 'c1', 'user', 'w', 'cluster.login')`,
		`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
		 VALUES ('t3', 'cluster', 'c1', 'user', 'v', 'cluster.sudo', 3600, '{user:w}')`,
	} {
		if _, err := h.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	// As it reads whom eligibilities name as approvers: w granted in t3, and no longer its approver.
	rbac.BeforeStatement(t, rbac.TenantsOfIdentity, true, func() {
		for _, q := range []string{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role) VALUES ('t3', 'cluster', 'c1', 'user', 'w', 'cluster.login')`,
			`UPDATE rbac_eligibilities SET approvers = '{user:u}' WHERE tenant = 't3'`,
		} {
			if _, err := h.pool.Exec(ctx, q); err != nil {
				t.Error(err)
			}
		}
	})
	if err := h.authz.DeletePrincipalEverywhere(ctx, host, identity("w")); err != nil {
		t.Fatal(err)
	}
	var left []string
	if err := h.pool.QueryRow(ctx, `SELECT coalesce(array_agg(tenant ORDER BY tenant), '{}') FROM rbac_grants WHERE principal = 'user:w'`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if len(left) > 0 {
		t.Errorf("w still holds grants in %v", left)
	}
}

// BeforeStatement fails its test where no statement a change sends holds its marker: the test above
// named text its statement held until that named pg_catalog's @>, and from then on injected nothing,
// and passed testing nothing. Run as a child, as a failing test is the outcome.
func TestBeforeStatementFailsWhereNoStatementHoldsItsMarker(t *testing.T) {
	if marker, ok := os.LookupEnv("RBAC_BEFORE_STATEMENT_CHILD"); ok {
		h := setup(t)
		rbac.BeforeStatement(t, marker, true, func() {})
		if err := h.authz.DeletePrincipalEverywhere(t.Context(), host, identity("w")); err != nil {
			t.Fatal(err)
		}
		return
	}
	// Its children need the database, and without one skip, as every test needing it does: so does
	// this one, which would otherwise take their skip for a pass that should have failed.
	pgtest.URL(t)
	for _, c := range []struct {
		marker string
		fails  bool
	}{{"approvers @>", true}, {rbac.TenantsOfIdentity, false}} {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestBeforeStatementFailsWhereNoStatementHoldsItsMarker$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), "RBAC_BEFORE_STATEMENT_CHILD="+c.marker)
		out, err := cmd.CombinedOutput()
		said := strings.Contains(string(out), "no statement a change sent held")
		if failed := err != nil; failed != c.fails || said != c.fails {
			t.Errorf("with the marker %q, the test failed: %t, saying no statement held it: %t\n%s", c.marker, failed, said, out)
		}
	}
}

// scansWhole fails t where a statement f sends, on a transaction of pool it rolls back, reads one of
// tables whole under a plan made now: generic, as a connection plans a statement it keeps, with the
// settings the statement was sent with, which it sets again as the batches did, in order. A plan
// reads a table whole by a sequential scan, by an index scan with no condition the index seeks, or
// by one seeking the tenant alone, as statistics from a near-empty table, which count every value
// as distinct, have a plan read a tenant's rows by an index leading to it as cheaply as a key's by
// the index leading to that. It fails t too where no statement reads any of tables. A test's pages
// read once the tables grow catch a plan made while they were small only where the connection
// kept it until then: a schema any session makes or drops in the database, or a burst of catalog
// changes anywhere on the server, invalidates every plan a connection keeps, and the next run plans
// by the tables' size, as most runs on a database other tests share did.
func scansWhole(ctx context.Context, t *testing.T, pool *pgxpool.Pool, what string, f func(pgx.Tx) error, tables ...string) {
	t.Helper()
	scansWholePlanned(ctx, t, pool, what, false, f, tables...)
}

// scansWholePlanned is scansWhole of plans made for the arguments each statement was sent with,
// where custom says, as a connection plans its first five runs of a statement.
func scansWholePlanned(ctx context.Context, t *testing.T, pool *pgxpool.Pool, what string, custom bool, f func(pgx.Tx) error, tables ...string) {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rec := recording(tx)
	if err := f(rec); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	indexes := map[string]index{}
	rows, err := tx.Query(ctx, `SELECT i.relname, t.relname, array_agg(coalesce(a.attname, '') ORDER BY k.n)
		FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid JOIN pg_class t ON t.oid = x.indrelid
		CROSS JOIN LATERAL unnest(x.indkey) WITH ORDINALITY AS k(attnum, n)
		LEFT JOIN pg_attribute a ON a.attrelid = x.indrelid AND a.attnum = k.attnum
		WHERE t.relnamespace = current_schema()::regnamespace AND k.n <= x.indnkeyatts
		GROUP BY i.relname, t.relname`)
	if err != nil {
		t.Fatal(err)
	}
	var name string
	var ix index
	if _, err := pgx.ForEachRow(rows, []any{&name, &ix.table, &ix.columns}, func() error {
		indexes[name] = ix
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	read := map[string]bool{}
	for i, sql := range rec.sqls {
		if strings.HasPrefix(sql, "SELECT pg_catalog.set_config(") {
			if _, err := tx.Exec(ctx, sql, rec.args[i]...); err != nil {
				t.Fatal(err)
			}
			continue
		}
		var reading []string
		for _, table := range tables {
			if strings.Contains(sql, "FROM "+table) || strings.Contains(sql, "INTO "+table) || strings.Contains(sql, "UPDATE "+table) {
				reading, read[table] = append(reading, table), true
			}
		}
		if len(reading) == 0 {
			continue
		}
		statement := strings.Join(strings.Fields(sql), " ")
		var args []any
		if custom {
			args = rec.args[i]
		}
		for _, whole := range wholeReads(ctx, t, tx, sql, args, indexes, reading) {
			t.Errorf("%s reads %s under a plan made while the tables were small: %s", what, whole, statement[:min(len(statement), 160)])
		}
	}
	if len(read) == 0 {
		t.Fatalf("%s read none of %s", what, strings.Join(tables, ", "))
	}
}

// planNode is a node of a plan EXPLAIN gives as JSON.
type planNode struct {
	Type      string     `json:"Node Type"`
	Relation  string     `json:"Relation Name"`
	Index     string     `json:"Index Name"`
	IndexCond string     `json:"Index Cond"`
	Plans     []planNode `json:"Plans"`
}

// index is an index's table and key columns, in order, an expression's as "".
type index struct {
	table   string
	columns []string
}

var (
	// tenantEquals is a condition of an index on the tenant alone.
	tenantEquals = regexp.MustCompile(`\btenant = [^ ()]+`)
	// seeksKey is a condition an index seeks a key by: an equality, an array's, a row comparison's, a
	// GIN index's, or a range of a key, as of a type's scopes.
	seeksKey = regexp.MustCompile(`[^<>!]= |&&|@>|<@|ROW\(|[<>]=? \(`)
)

// wholeReads is how the plan of sql, made now on tx, generic or with args, reads one of tables whole,
// or a tenant's rows of it, by their indexes, each once: by a sequential scan, an index scan with no
// condition, one that seeks none of the key the index leads to after the tenant, as by a skip scan
// of its second column, or one that skips over the tenant an index leads to.
func wholeReads(ctx context.Context, t *testing.T, tx pgx.Tx, sql string, args []any, indexes map[string]index, tables []string) []string {
	t.Helper()
	var plans []struct{ Plan planNode }
	if args != nil {
		var raw []byte
		if err := tx.QueryRow(ctx, "EXPLAIN (FORMAT JSON) "+sql, args...).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &plans); err != nil {
			t.Fatal(err)
		}
	} else {
		// By the simple protocol, which binds no parameters: GENERIC_PLAN plans with none.
		results, err := tx.Conn().PgConn().Exec(ctx, "EXPLAIN (GENERIC_PLAN, FORMAT JSON) "+sql).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(results[len(results)-1].Rows[0][0], &plans); err != nil {
			t.Fatal(err)
		}
	}
	found := map[string]bool{}
	var walk func(planNode)
	walk = func(n planNode) {
		ix := indexes[n.Index]
		table := n.Relation
		if table == "" {
			table = ix.table
		}
		if slices.Contains(tables, table) {
			leads := slices.DeleteFunc(slices.Clone(ix.columns), func(c string) bool { return c == "tenant" })
			switch {
			// A read of every custom role of a tenant, as a list of them, seeks the tenant alone, which
			// holds at most MaxCustomRoles.
			case table == "rbac_roles" && strings.Contains(sql, rbac.EveryCustomRole) &&
				strings.Trim(tenantEquals.ReplaceAllString(n.IndexCond, ""), "() ") == "" && n.IndexCond != "":
			case n.Type == "Seq Scan":
				found["every row of "+table] = true
			case n.Index != "" && n.IndexCond == "":
				found["all of "+n.Index] = true
			case n.Index != "" && !seeksKey.MatchString(tenantEquals.ReplaceAllString(n.IndexCond, "")),
				n.Index != "" && len(leads) > 0 && leads[0] != "" && !regexp.MustCompile(`\b`+leads[0]+`\b`).MatchString(n.IndexCond):
				found["the tenant's entries in "+n.Index+", by "+n.IndexCond] = true
			case n.Index != "" && len(ix.columns) > 0 && ix.columns[0] == "tenant" && !strings.Contains(n.IndexCond, "tenant"):
				found["every tenant's entries in "+n.Index+", by "+n.IndexCond] = true
			}
		}
		for _, c := range n.Plans {
			walk(c)
		}
	}
	for _, p := range plans {
		walk(p.Plan)
	}
	return slices.Sorted(maps.Keys(found))
}

// pagesOfStatements is a transaction that counts, for each statement it runs, as Exec, Query and
// QueryRow run them or a batch holds them, in it and in the savepoints it begins, the pages of each
// of tables and its indexes the statement read: a batch's statements together, but for those
// setting and putting back a read's settings. A statement's are counted once the next is sent, or
// end is called, as by then it has been read.
type pagesOfStatements struct {
	pgx.Tx
	*statementPages
}

// statementPages is what a pagesOfStatements and its savepoints counted.
type statementPages struct {
	t      *testing.T
	root   pgx.Tx
	tables []string
	// sqls are the statements in the order they ran, and pages each one's by table.
	sqls  []string
	pages []map[string]int64
	last  map[string]int64
}

// countingPages is a pagesOfStatements of tx counting the pages of tables.
func countingPages(t *testing.T, tx pgx.Tx, tables ...string) *pagesOfStatements {
	t.Helper()
	return &pagesOfStatements{Tx: tx, statementPages: &statementPages{t: t, root: tx, tables: tables}}
}

// next counts what the statement before read, and starts counting sql's.
func (p *statementPages) next(ctx context.Context, sql string) {
	p.end(ctx)
	p.sqls, p.pages = append(p.sqls, strings.Join(strings.Fields(sql), " ")), append(p.pages, map[string]int64{})
}

// end counts what the last statement read.
func (p *statementPages) end(ctx context.Context) {
	p.t.Helper()
	now := map[string]int64{}
	for _, table := range p.tables {
		now[table] = pagesRead(ctx, p.t, p.root, table)
	}
	if n := len(p.pages); n > 0 && p.last != nil {
		for table, read := range now {
			p.pages[n-1][table] += read - p.last[table]
		}
	}
	p.last = now
}

// of is each statement's pages of table, by its text and the how-manyth of that text it is.
func (p *statementPages) of(table string) map[string]int64 {
	read, seen := map[string]int64{}, map[string]int{}
	for i, sql := range p.sqls {
		seen[sql]++
		read[fmt.Sprintf("%s (%d)", sql, seen[sql])] = p.pages[i][table]
	}
	return read
}

// starting is the pages of table the statements starting with prefix read.
func (p *statementPages) starting(prefix, table string) int64 {
	var n int64
	for i, sql := range p.sqls {
		if strings.HasPrefix(sql, prefix) {
			n += p.pages[i][table]
		}
	}
	return n
}

func (p *pagesOfStatements) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	p.next(ctx, sql)
	return p.Tx.Exec(ctx, sql, args...)
}

func (p *pagesOfStatements) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	p.next(ctx, sql)
	return p.Tx.Query(ctx, sql, args...)
}

func (p *pagesOfStatements) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	p.next(ctx, sql)
	return p.Tx.QueryRow(ctx, sql, args...)
}

func (p *pagesOfStatements) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults {
	var sqls []string
	for _, q := range b.QueuedQueries {
		if !strings.HasPrefix(q.SQL, "SELECT pg_catalog.set_config(") {
			sqls = append(sqls, q.SQL)
		}
	}
	p.next(ctx, strings.Join(sqls, "; "))
	return p.Tx.SendBatch(ctx, b)
}

func (p *pagesOfStatements) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := p.Tx.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &pagesOfStatements{Tx: tx, statementPages: p.statementPages}, nil
}

// reportedRead is how many pages of table and its indexes the database has counted read, once the
// session of pool, which holds one connection, has reported all it read.
func reportedRead(ctx context.Context, t *testing.T, pool *pgxpool.Pool, table string) int64 {
	t.Helper()
	if _, err := pool.Exec(ctx, `SELECT pg_stat_force_next_flush()`); err != nil {
		t.Fatal(err)
	}
	var n int64
	if err := pool.QueryRow(ctx, `SELECT sum(pg_stat_get_blocks_fetched(oid)) FROM pg_class
		WHERE oid = $1::regclass OR oid IN (SELECT indexrelid FROM pg_index WHERE indrelid = $1::regclass)`, table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// rowsRead is how many rows of table tx has read by scanning the table, whole or through a bitmap,
// as a search of the GIN indexes on keys reads them. A row a plain index scan fetches counts against
// that index, not the table.
func rowsRead(ctx context.Context, t *testing.T, tx pgx.Tx, table string) int64 {
	t.Helper()
	var n int64
	if err := tx.QueryRow(ctx, `SELECT pg_stat_get_xact_tuples_returned($1::regclass) + pg_stat_get_xact_tuples_fetched($1::regclass)`,
		table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Reachable, of a subject in a thousand groups, and ChangeMembers and DeleteGroup, of a group in a
// thousand, read of the denies and eligibilities only those naming the groups, beside others naming
// others in the tenant and in another, under a generic plan, planned for their arguments, as a
// connection's first five runs of a statement are, and as of a time: planned for an array of a
// thousand keys, searching the index for each cost more than reading every row of every tenant,
// which each then compared with every key, for seconds.
func TestReadingByAThousandGroupsKeysReadsOnlyWhatNamesThem(t *testing.T) {
	for _, plan := range []string{"custom", "generic"} {
		t.Run(plan, func(t *testing.T) {
			manage := rbac.RoleDefinition{ID: "tenant.groups", Permissions: []rbac.Permission{rbac.ManageGroups}, ResourceTypes: []string{rbac.TenantScope}}
			// Without JIT, as the README has the application's role run: the actor's authority in a
			// tenant of a thousand nested groups costs past its thresholds, and compiling it took most
			// of the test's time.
			h := setupOn(t, pgtest.Open(t, "jit=off&plan_cache_mode=force_"+plan+"_plan"), func(c *rbac.Config) {
				c.Catalog = append(slices.Clone(c.Catalog), groupMembers, manage)
			})
			ctx := t.Context()
			tenant := rbac.TenantRoot("t1")
			h.seed(t, grant(tenant, "cluster.admin", rbac.User, "u"), grant(tenant, "group.members", rbac.User, "boss"),
				grant(tenant, "tenant.groups", rbac.User, "boss"))
			u, boss := h.as(t, "u"), h.as(t, "boss")
			h.as(t, "w")
			h.groups(t, "team")
			// u is in ten groups, each in a hundred others, and team in those thousand.
			for _, q := range []string{
				`INSERT INTO rbac_groups (tenant, id) SELECT 't1', 'g' || i FROM generate_series(1, 1010) i`,
				`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
				  SELECT 't1', 'g' || i, 'user', 'u' FROM generate_series(1, 10) i
				  UNION ALL SELECT 't1', 'g' || (10 + (i - 1) * 100 + j), 'group', 'g' || i FROM generate_series(1, 10) i, generate_series(1, 100) j
				  UNION ALL SELECT 't1', 'g' || i, 'group', 'team' FROM generate_series(11, 1010) i`,
			} {
				if _, err := h.pool.Exec(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			analyze := func() {
				t.Helper()
				if _, err := h.pool.Exec(ctx, `ANALYZE rbac_groups, rbac_members, rbac_denies, rbac_eligibilities, rbac_history`); err != nil {
					t.Fatal(err)
				}
			}
			tables := []string{"rbac_denies", "rbac_eligibilities"}
			calls := map[string]func(a *rbac.Authorizer) error{
				"Reachable": func(a *rbac.Authorizer) error {
					reach, err := a.Reachable(ctx, u, root, "t1", "cluster")
					if err == nil && !reach.All {
						err = fmt.Errorf("reach %+v", reach)
					}
					return err
				},
				"ChangeMembers": func(a *rbac.Authorizer) error {
					return a.ChangeMembers(ctx, boss, "t1", []rbac.Member{{Group: "team", Principal: identity("w")}}, nil)
				},
				"DeleteGroup": func(a *rbac.Authorizer) error { return a.DeleteGroup(ctx, boss, "t1", "team") },
			}
			// The rows of the denies and eligibilities each call reads, and of history Reachable reads as
			// of at, in a transaction it rolls back.
			read := func(at time.Time) map[string]int64 {
				t.Helper()
				rows := map[string]int64{}
				for what, call := range calls {
					func() {
						tx, err := h.pool.Begin(ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = tx.Rollback(ctx) }()
						before := map[string]int64{}
						for _, table := range tables {
							before[table] = rowsRead(ctx, t, tx, table)
						}
						if err := call(h.authz.WithTx(tx)); err != nil {
							t.Fatalf("%s: %v", what, err)
						}
						for _, table := range tables {
							rows[what+" of "+table] = rowsRead(ctx, t, tx, table) - before[table]
						}
						if what != "Reachable" || plan != "custom" {
							return
						}
						if err := h.authz.WithTx(tx).AsOf(ctx, "t1", at, func(a *rbac.Authorizer) error {
							start := rowsRead(ctx, t, tx, "rbac_history")
							err := call(a)
							rows[what+" as of a time"] = rowsRead(ctx, t, tx, "rbac_history") - start
							return err
						}); err != nil {
							t.Fatalf("%s as of a time: %v", what, err)
						}
					}()
				}
				return rows
			}
			analyze()
			alone := read(dbNow(t, h))
			// Others, in t1 and in a tenant of their own, are named in denies on a cluster each, exempt
			// from them, and approve an eligibility there.
			for _, q := range []string{
				`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
				  SELECT t, 'cluster', 'o' || i, 'd', ARRAY(SELECT 'group:o' || i || '-' || j FROM generate_series(1, 8) j),
				    ARRAY['user:o' || i], '{cluster:root}'
				  FROM unnest('{t1,t2}'::text[]) t, generate_series(1, 500) i`,
				`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
				  SELECT t, 'cluster', 'o' || i, 'user', 'o' || i, 'cluster.sudo', 3600, ARRAY['group:o' || i || '-1']
				  FROM unnest('{t1,t2}'::text[]) t, generate_series(1, 500) i`,
			} {
				if _, err := h.pool.Exec(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			analyze()
			for what, beside := range read(dbNow(t, h)) {
				if beside > alone[what]+deeper {
					t.Errorf("%s read %d rows, and %d beside a thousand denies and a thousand eligibilities naming others", what, alone[what], beside)
				}
			}
		})
	}
}

// DeleteGroup asks whether a deny names or exempts the group or one it is in, or an eligibility
// they approve, by finding them by those keys, under a generic plan and planned for its arguments
// alike: asked only whether one exists, the planner counted a read of every row of every tenant as
// finding one sooner than the indexes did, once the tables were large, as another tenant's 2,000
// denies naming dozens each and 200,000 eligibilities made them. The tables' statistics stand in for
// such a database, so a few hundred rows are read as it reads its millions: they count ten million
// rows of each, and nothing of the keys, as of a database where each key is in a few rows.
func TestDeletingAGroupFindsWhatNamesItByItsKeys(t *testing.T) {
	manage := rbac.RoleDefinition{ID: "tenant.groups", Permissions: []rbac.Permission{rbac.ManageGroups}, ResourceTypes: []string{rbac.TenantScope}}
	h := setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), manage) })
	ctx := t.Context()
	h.seed(t, grant(rbac.TenantRoot("t1"), "tenant.groups", rbac.User, "boss"))
	boss := h.as(t, "boss")
	h.groups(t, "team", "top")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := h.pool.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id) VALUES ('t1', 'top', 'group', 'team')`)
	tables := []string{"rbac_denies", "rbac_eligibilities"}
	// Autovacuum would count the rows again.
	for _, table := range tables {
		exec(`ALTER TABLE ` + table + ` SET (autovacuum_enabled = off)`)
	}
	for _, index := range []string{"rbac_denies_principals", "rbac_denies_exempt", "rbac_denies_grants", "rbac_eligibilities_approvers"} {
		exec(`ALTER INDEX ` + index + ` ALTER COLUMN 1 SET STATISTICS 0`)
	}
	// The rows of each table DeleteGroup reads, planned so, in a transaction it rolls back.
	read := func(plan string) map[string]int64 {
		t.Helper()
		tx, err := h.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `SELECT set_config('plan_cache_mode', $1, true)`, "force_"+plan+"_plan"); err != nil {
			t.Fatal(err)
		}
		rows := map[string]int64{}
		for _, table := range tables {
			rows[table] = -rowsRead(ctx, t, tx, table)
		}
		if err := h.authz.WithTx(tx).DeleteGroup(ctx, boss, "t1", "team"); err != nil {
			t.Fatal(err)
		}
		for _, table := range tables {
			rows[table] += rowsRead(ctx, t, tx, table)
		}
		return rows
	}
	plans := []string{"custom", "generic"}
	alone := map[string]map[string]int64{}
	for _, plan := range plans {
		alone[plan] = read(plan)
	}
	// In another tenant, each of 200 denies names and exempts 8 principals, and each of 200
	// eligibilities has an approver.
	exec(`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
		  SELECT 't2', 'cluster', 'c' || i, 'd', ARRAY(SELECT 'group:o' || i || '-' || j FROM generate_series(1, 8) j),
		    ARRAY(SELECT 'user:o' || i || '-' || j FROM generate_series(1, 8) j), '{cluster:root}'
		  FROM generate_series(1, 200) i`)
	exec(`INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
		  SELECT 't2', 'cluster', 'c' || i, 'user', 'v' || i, 'cluster.sudo', 3600, ARRAY['group:o' || i]
		  FROM generate_series(1, 200) i`)
	exec(`ANALYZE rbac_denies, rbac_eligibilities`)
	for _, table := range tables {
		var restored bool
		if err := h.pool.QueryRow(ctx, `SELECT pg_restore_relation_stats('schemaname', current_schema()::text, 'relname', $1::text,
			'relpages', (SELECT relpages FROM pg_class WHERE oid = $1::regclass), 'reltuples', 1e7::real)`, table).Scan(&restored); err != nil || !restored {
			t.Fatalf("statistics of %s: %v, %v", table, restored, err)
		}
	}
	for _, plan := range plans {
		for table, beside := range read(plan) {
			if beside > alone[plan][table]+deeper {
				t.Errorf("under a %s plan, DeleteGroup read %d rows of %s, and %d beside another tenant's, as many as a large database's", plan, alone[plan][table], table, beside)
			}
		}
	}
}

// Filter's condition and Reachable read, of the denies on the scopes a resource of the type can
// have on its path, only those binding the subject, under a generic plan too: by the scopes' type,
// they read every deny on resources of the type and on containers in the tenant, whoever it names,
// as its admins can put one on each of thousands; and by the keys binding the subject alone, every
// deny in the tenant naming the public or its members, on scopes of any type, as owners keeping
// groups to themselves set.
func TestListingsReadOnlyTheDeniesBindingTheirSubject(t *testing.T) {
	for _, plan := range []string{"custom", "generic"} {
		for shape, others := range map[string]string{
			// Others are each denied on a cluster or a workspace of their own.
			"named on the listed types": `INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, permissions)
				SELECT 't1', CASE WHEN id < '8' THEN 'cluster' ELSE 'workspace' END, id, 'd', ARRAY['user:' || id], '{cluster:login}'::text[]
				FROM others`,
			// Others each deny everyone, the public or the tenant's members, all but themselves on a
			// group of their own.
			"everyone on another type": `INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
				SELECT 't1', 'group', id, 'd', ARRAY[CASE WHEN id < '8' THEN 'public:' ELSE 'members:t1' END], ARRAY['user:' || id],
				  '{cluster:login}'::text[]
				FROM others`,
		} {
			t.Run(plan+", "+shape, func(t *testing.T) {
				var h *harness
				if plan == "generic" {
					h = generic(t)
				} else {
					h = crowded(t, pgtest.Open(t, "plan_cache_mode=force_custom_plan"))
				}
				ctx := t.Context()
				resources := hostTable(t, h)
				ann := h.as(t, "ann", "oncall")
				h.seed(t, grant(rbac.TenantRoot("t1"), "cluster.login", rbac.User, "ann"))
				// ann is denied on a cluster, oncall on a workspace and the public on another cluster;
				// the tenant's members are on another workspace, but ann is exempt there.
				if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
					VALUES ('t1', 'cluster', 'c0', 'd', '{user:ann}', '{}', '{cluster:login}'),
					       ('t1', 'workspace', 'w2', 'd', '{group:oncall}', '{}', '{cluster:*}'),
					       ('t1', 'cluster', 'c3', 'd', '{public:}', '{}', '{cluster:login}'),
					       ('t1', 'workspace', 'w3', 'd', '{members:t1}', '{user:ann}', '{cluster:login}')`); err != nil {
					t.Fatal(err)
				}
				// The pages of the denies and their indexes each reads, in a transaction it rolls back.
				read := func() map[string]int64 {
					t.Helper()
					pages := map[string]int64{}
					for what, f := range map[string]func(tx pgx.Tx, a *rbac.Authorizer) error{
						"Reachable": func(_ pgx.Tx, a *rbac.Authorizer) error {
							reach, err := a.Reachable(ctx, ann, login, "t1", "cluster")
							if err == nil && (!reach.All || len(reach.Except) != 3) {
								err = fmt.Errorf("reach %+v", reach)
							}
							return err
						},
						"Filter": func(tx pgx.Tx, a *rbac.Authorizer) error {
							pred, err := a.Filter(ctx, ann, login, "t1", "cluster", rbac.Columns{Tenant: "tenant", Path: "path"}, 1)
							if err != nil {
								return err
							}
							var kept int
							if err := tx.QueryRow(ctx, `SELECT count(*) FROM clusters WHERE `+pred.SQL, pred.Args...).Scan(&kept); err != nil {
								return err
							}
							if kept != len(resources)-3 {
								return fmt.Errorf("Filter kept %d of %d clusters", kept, len(resources))
							}
							return nil
						},
					} {
						func() {
							tx, err := h.pool.Begin(ctx)
							if err != nil {
								t.Fatal(err)
							}
							defer func() { _ = tx.Rollback(ctx) }()
							start := pagesRead(ctx, t, tx, "rbac_denies")
							if err := f(tx, h.authz.WithTx(tx)); err != nil {
								t.Fatalf("%s: %v", what, err)
							}
							pages[what] = pagesRead(ctx, t, tx, "rbac_denies") - start
						}()
					}
					return pages
				}
				manyMembers(t, h, 500, others, "rbac_denies")
				few := read()
				manyMembers(t, h, 4500, others, "rbac_denies")
				for what, many := range read() {
					if many > few[what]*3/2+deeper {
						t.Errorf("%s read %d pages of denies, and %d once 4500 more were denied", what, few[what], many)
					}
				}
			})
		}
	}
}

// A change naming groups, granting to one, a deny or an eligibility naming one, or members put in
// one, reads of the groups only those it names, under a generic plan too: tested for each whether
// it exists, flattened into an anti-join, which a generic plan, costing the tenant's groups as an
// average tenant's few, runs by reading every one.
func TestChangesNamingGroupsReadOnlyThoseGroups(t *testing.T) {
	for _, plan := range []string{"custom", "generic"} {
		t.Run(plan, func(t *testing.T) {
			roles := func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), groupMembers, guardRole) }
			var h *harness
			if plan == "generic" {
				h = generic(t, roles)
			} else {
				h = custom(t, roles)
			}
			ctx := t.Context()
			h.groups(t, "oncall", "pager")
			h.seed(t, grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "owner"), grant(cluster.Scope(), "guard", rbac.User, "owner"))
			owner := h.as(t, "owner")
			ann := h.as(t, "ann")
			oncall, pager := groupOf("oncall"), groupOf("pager")
			// The pages of the groups each reads, in a transaction it rolls back.
			read := func() map[string]int64 {
				t.Helper()
				pages := map[string]int64{}
				for what, f := range map[string]func(a *rbac.Authorizer) error{
					"Apply": func(a *rbac.Authorizer) error {
						return a.Apply(ctx, owner, cluster, rbac.Change{Grant: []rbac.Binding{{Role: "cluster.login", Principal: oncall}}})
					},
					"Import": func(a *rbac.Authorizer) error {
						return a.Import(ctx, host, "t1", []rbac.Grant{grant(cluster.Scope(), "cluster.login", rbac.Group, "oncall")})
					},
					"SetDeny": func(a *rbac.Authorizer) error {
						return a.SetDeny(ctx, owner, cluster, rbac.Deny{ID: "d", Principals: []rbac.Principal{oncall}, Exempt: []rbac.Principal{pager}, Permissions: []rbac.Permission{root}})
					},
					"SetEligibility": func(a *rbac.Authorizer) error {
						return a.SetEligibility(ctx, owner, cluster, rbac.Eligibility{Role: "cluster.login", Principal: oncall, MaxDuration: time.Hour, Approvers: []rbac.Principal{pager}})
					},
					"ImportMembers": func(a *rbac.Authorizer) error {
						return a.ImportMembers(ctx, host, "t1", []rbac.Member{{Group: "oncall", Principal: ann.Principal}, {Group: "oncall", Principal: pager}})
					},
					"ChangeMembers": func(a *rbac.Authorizer) error {
						return a.ChangeMembers(ctx, owner, "t1", []rbac.Member{{Group: "oncall", Principal: ann.Principal}}, nil)
					},
				} {
					func() {
						tx, err := h.pool.Begin(ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = tx.Rollback(ctx) }()
						start := pagesRead(ctx, t, tx, "rbac_groups")
						if err := f(h.authz.WithTx(tx)); err != nil {
							t.Fatalf("%s: %v", what, err)
						}
						pages[what] = pagesRead(ctx, t, tx, "rbac_groups") - start
					}()
				}
				return pages
			}
			// Others each have a group of their own.
			others := func(n int) {
				t.Helper()
				manyMembers(t, h, n, `INSERT INTO rbac_groups (tenant, id) SELECT 't1', 'g' || id FROM others`, "rbac_groups")
			}
			others(500)
			few := read()
			others(4500)
			for what, many := range read() {
				if many > few[what]*3/2+deeper {
					t.Errorf("%s read %d pages of groups, and %d once 4500 more had a group of their own", what, few[what], many)
				}
			}
		})
	}
}

// Under PostgreSQL's default plan_cache_mode, a connection's statement may turn generic from its
// sixth run, and a change by an actor in a nested group, GroupsOf, and a change to a group's members
// read on each later call about as many pages as on the first, as they do under a generic plan.
func TestReadsStayBoundedOnceAConnectionsStatementsTurnGeneric(t *testing.T) {
	h := crowded(t, pgtest.Open(t, "pool_max_conns=1"), func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), groupMembers) })
	ctx := t.Context()
	h.groups(t, "builders", "oncall", "everyone")
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id) VALUES ('t1', 'builders', 'group', 'inner')`); err != nil {
		t.Fatal(err)
	}
	boss := h.as(t, "boss", "inner")
	ann := h.as(t, "ann", "oncall")
	h.as(t, "bob")
	h.seed(t, grant(cluster.Scope(), "cluster.admin", rbac.User, "boss"), grant(cluster.Scope(), "cluster.login", rbac.Group, "builders"),
		grant(cluster.Scope(), "cluster.login", rbac.Group, "oncall"), grant(rbac.TenantRoot("t1"), "group.members", rbac.User, "boss"))
	manyMembers(t, h, 5000, `, members AS (INSERT INTO rbac_members (tenant, group_id, principal_kind, principal_id)
		  SELECT 't1', 'everyone', 'user', id FROM others),
		eligible AS (INSERT INTO rbac_eligibilities (tenant, scope_type, scope_id, principal_kind, principal_id, role, max_seconds, approvers)
		  SELECT 't1', 'cluster', id, 'user', id, 'cluster.sudo', 3600, '{group:everyone}'::text[] FROM others)
		INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, exempt, permissions)
		SELECT 't1', 'cluster', id, 'd', ARRAY['user:' || id], '{group:everyone}'::text[], '{cluster:root}'::text[] FROM others`,
		"rbac_grants", "rbac_members", "rbac_eligibilities", "rbac_denies")
	tables := []string{"rbac_grants", "rbac_eligibilities", "rbac_denies", "rbac_members"}
	for what, f := range map[string]func(a *rbac.Authorizer) error{
		"Apply in a nested group": func(a *rbac.Authorizer) error {
			return a.Apply(ctx, boss, cluster, rbac.Change{Grant: []rbac.Binding{{Role: "cluster.login", Principal: ann.Principal}}})
		},
		"GroupsOf": func(a *rbac.Authorizer) error { return second(a.GroupsOf(ctx, "t1", boss.Principal)) },
		"ChangeMembers": func(a *rbac.Authorizer) error {
			return a.ChangeMembers(ctx, boss, "t1", []rbac.Member{{Group: "oncall", Principal: identity("bob")}}, []rbac.Member{{Group: "oncall", Principal: ann.Principal}})
		},
	} {
		// The pages of each table, and its indexes, each call reads, in a transaction it rolls back,
		// on the pool's one connection.
		var first map[string]int64
		for call := range 8 {
			pages := map[string]int64{}
			func() {
				tx, err := h.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				for _, table := range tables {
					pages[table] -= pagesRead(ctx, t, tx, table)
				}
				if err := f(h.authz.WithTx(tx)); err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				for _, table := range tables {
					pages[table] += pagesRead(ctx, t, tx, table)
				}
			}()
			if first == nil {
				first = pages
			}
			for _, table := range tables {
				if pages[table] > first[table]*3/2+deeper {
					t.Errorf("%s read %d pages of %s on its first call, and %d on call %d", what, first[table], table, pages[table], call+1)
				}
			}
		}
	}
}

// statementsKept is a transaction that keeps the statements Query, QueryRow and its batches run on
// it, with their arguments.
type statementsKept struct {
	pgx.Tx
	statements []statement
}

type statement struct {
	sql  string
	args []any
}

func (r *statementsKept) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	r.statements = append(r.statements, statement{sql, args})
	return r.Tx.Query(ctx, sql, args...)
}

func (r *statementsKept) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	r.statements = append(r.statements, statement{sql, args})
	return r.Tx.QueryRow(ctx, sql, args...)
}

func (r *statementsKept) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults {
	for _, q := range b.QueuedQueries {
		r.statements = append(r.statements, statement{q.SQL, q.Arguments})
	}
	return r.Tx.SendBatch(ctx, b)
}

// planRows is how many rows the plans of statements pass, with those their filters remove, each
// run again under EXPLAIN ANALYZE on tx.
func planRows(ctx context.Context, t *testing.T, tx pgx.Tx, statements []statement) float64 {
	t.Helper()
	type node struct {
		Rows       float64 `json:"Actual Rows"`
		Filtered   float64 `json:"Rows Removed by Filter"`
		JoinFilter float64 `json:"Rows Removed by Join Filter"`
		Loops      float64 `json:"Actual Loops"`
		Plans      []node
	}
	var rows func(node) float64
	rows = func(p node) float64 {
		sum := (p.Rows + p.Filtered + p.JoinFilter) * p.Loops
		for _, c := range p.Plans {
			sum += rows(c)
		}
		return sum
	}
	var sum float64
	for _, s := range statements {
		var plan []struct{ Plan node }
		if err := tx.QueryRow(ctx, `EXPLAIN (ANALYZE, FORMAT JSON) `+s.sql, s.args...).Scan(&plan); err != nil {
			t.Fatalf("%v: %s", err, s.sql)
		}
		sum += rows(plan[0].Plan)
	}
	return sum
}

// Searches decide which custom roles granted to the public or the tenant's members give through
// them without pairing each one's permissions and types with the catalog's in their statements, so
// the rows those pass don't grow with the roles' permissions and types.
func TestSearchesDecideCustomRolesGrantedToBroadPrincipalsWithoutPairingTheirPermissions(t *testing.T) {
	rowsOf := func(t *testing.T, types, verbs int) float64 {
		t.Helper()
		var ts []string
		var perms []rbac.Permission
		for i := range types {
			ty := fmt.Sprintf("t%02d", i)
			ts = append(ts, ty)
			for v := range verbs {
				perms = append(perms, rbac.Permission(fmt.Sprintf("%s:v%02d", ty, v)))
			}
		}
		viewer := rbac.RoleDefinition{ID: "viewer", Permissions: perms, ResourceTypes: ts}
		admin := rbac.RoleDefinition{ID: "admin", Permissions: []rbac.Permission{rbac.GrantPermission(rbac.TenantScope)}, ResourceTypes: []string{rbac.TenantScope}}
		h := setup(t, func(c *rbac.Config) {
			c.Catalog = []rbac.RoleDefinition{viewer, admin}
			c.ContainerTypes = []string{"org"}
		})
		ctx := t.Context()
		ann := h.as(t, "ann")
		if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_roles (tenant, id, permissions, resource_types, public)
			SELECT 't1', 'custom.r' || i, $1::text[], $2::text[], i = 1 FROM generate_series(1, 5) i`, perms, ts); err != nil {
			t.Fatal(err)
		}
		if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
			VALUES ('t1', 'tenant', 't1', 'public', '', 'custom.r1'), ('t1', 'tenant', 't1', 'members', 't1', 'custom.r2')`); err != nil {
			t.Fatal(err)
		}
		if _, err := h.pool.Exec(ctx, `CREATE TABLE things (tenant text NOT NULL, id text NOT NULL, path text[] NOT NULL);
			INSERT INTO things SELECT 't1', 'x' || i, ARRAY['t00:x' || i, 'tenant:t1'] FROM generate_series(1, 10) i`); err != nil {
			t.Fatal(err)
		}
		tx, err := h.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		rec := &statementsKept{Tx: tx}
		a := h.authz.WithTx(rec)
		p, r := perms[0], rbac.Resource{Tenant: "t1", Type: "t00", ID: "x1"}
		holders, err := a.Holders(ctx, p, r)
		if err != nil || len(holders) != 2 {
			t.Fatalf("Holders = %+v, %v", holders, err)
		}
		if reach, err := a.Reachable(ctx, ann, p, "t1", "t00"); err != nil || !reach.All {
			t.Fatalf("Reachable = %+v, %v", reach, err)
		}
		pred, err := a.Filter(ctx, ann, p, "t1", "t00", rbac.Columns{Tenant: "tenant", Path: "path"}, 1)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := rec.Query(ctx, `SELECT id FROM things WHERE `+pred.SQL, pred.Args...)
		if err != nil {
			t.Fatal(err)
		}
		if ids, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || len(ids) != 10 {
			t.Fatalf("Filter kept %v: %v", ids, err)
		}
		return planRows(ctx, t, tx, rec.statements)
	}
	small, large := rowsOf(t, 1, 1), rowsOf(t, 20, 10)
	if large > 2*small {
		t.Errorf("searches passed %.0f rows with custom roles of one permission on one type, and %.0f with roles of 200 on 20", small, large)
	}
}

// changeReads runs warm, then counts the pages of the grants, and the conditions, run reads, in
// one transaction under plans, rolled back: warm has the session plan each statement as plans
// says, a generic plan made on its first run, so what run reads is what each later change does.
func changeReads(t *testing.T, h *harness, plans string, warm func(*rbac.Authorizer) error, run func(*rbac.Authorizer, pgx.Tx) error) (pages int64, conditions int) {
	t.Helper()
	ctx := t.Context()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('plan_cache_mode', $1, true)`, plans); err != nil {
		t.Fatal(err)
	}
	a := h.authz.WithTx(tx)
	if err := warm(a); err != nil {
		t.Fatal(err)
	}
	rbac.SetReadingConditions(t, func(n int) { conditions += n })
	start := pagesRead(ctx, t, tx, "rbac_grants")
	if err := run(a, tx); err != nil {
		t.Fatal(err)
	}
	return pagesRead(ctx, t, tx, "rbac_grants") - start, conditions
}

// grantTo is a change granting cluster.login on the cluster to a user, under condition.
func grantTo(id, condition string) rbac.Change {
	return rbac.Change{Grant: []rbac.Binding{{Role: "cluster.login", Principal: rbac.Principal{Kind: rbac.User, ID: id}, Condition: rbac.Condition{Expression: condition}}}}
}

// A change reads the conditions of only the grants its decision reaches, as a check does those of
// the roles giving what it checks: read whole, an actor holding 20,000 conditional grants of a role
// giving nothing the change asked about, beside an unconditional one giving the power to change
// grants, had each Apply look them all up twice, 121,000 pages, where Authorize read 600. Such an
// actor may grant what it holds unconditionally, and one holding them alone may grant nothing.
func TestAChangeReadsTheConditionsOfOnlyTheGrantsItDecidesBy(t *testing.T) {
	const n = 2000
	h := setup(t)
	ctx := t.Context()
	ann, carl := h.as(t, "ann"), h.as(t, "carl")
	h.as(t, "bob")
	h.as(t, "dan")
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition)
		SELECT 't1', 'cluster', 'c1', 'user', u, 'cluster.login', 'resource.id == "z' || i || '"'
		FROM generate_series(1, $1) AS i, (VALUES ('ann'), ('carl')) AS p(u)`, n); err != nil {
		t.Fatal(err)
	}
	h.seed(t, grant(cluster.Scope(), "cluster.admin", rbac.User, "ann"))
	if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants`); err != nil {
		t.Fatal(err)
	}
	for _, plans := range []string{"force_custom_plan", "force_generic_plan"} {
		pages, conditions := changeReads(t, h, plans,
			func(a *rbac.Authorizer) error { return a.Apply(ctx, ann, cluster, grantTo("dan", "")) },
			func(a *rbac.Authorizer, _ pgx.Tx) error { return a.Apply(ctx, ann, cluster, grantTo("bob", "")) })
		if conditions != 0 || pages > n/4 {
			t.Errorf("under %s, Apply read %d pages of grants and %d conditions", plans, pages, conditions)
		}
	}
	if err := h.authz.Apply(ctx, carl, cluster, grantTo("bob", "")); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("Apply by an actor holding only conditional logins: %v", err)
	}
}

// The tenant's members' conditional grants, which a host's import can store thousands of within
// every bound, are every member's: a change by one reads none of their conditions where none
// gives what it asks about, as read whole, each member's Apply looked them up twice.
func TestAChangeReadsNoConditionOfTheMembersGrantsGivingNothingItAsks(t *testing.T) {
	const n = 2000
	h := setup(t)
	ctx := t.Context()
	owner := h.as(t, "owner")
	h.as(t, "bob")
	h.as(t, "dan")
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_roles (tenant, id, permissions, resource_types) VALUES ('t1', 'custom.viewer', '{cluster:view}', '{cluster}')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition)
		SELECT 't1', 'tenant', 't1', 'members', 't1', 'custom.viewer', 'resource.id == "z' || i || '"' FROM generate_series(1, $1) AS i`, n); err != nil {
		t.Fatal(err)
	}
	h.seed(t, grant(cluster.Scope(), "cluster.admin", rbac.User, "owner"))
	if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants`); err != nil {
		t.Fatal(err)
	}
	for _, plans := range []string{"force_custom_plan", "force_generic_plan"} {
		pages, conditions := changeReads(t, h, plans,
			func(a *rbac.Authorizer) error { return a.Apply(ctx, owner, cluster, grantTo("dan", "")) },
			func(a *rbac.Authorizer, _ pgx.Tx) error { return a.Apply(ctx, owner, cluster, grantTo("bob", "")) })
		if conditions != 0 || pages > n/4 {
			t.Errorf("under %s, Apply read %d pages of grants and %d conditions", plans, pages, conditions)
		}
	}
}

// walkingSetup is an actor, ann, who may change g's members and grant custom.viewer, custom.other
// and custom.granter on the tenant, beside g's k grants of custom.viewer there, each under a
// condition of its own, and walked, which counts the actor's grants a change's decisions walk; more
// stores m conditional grants of a role, as of custom.other, giving nothing a change of
// custom.viewer asks about, to a group the actor is in, each ending in 30 days.
func walkingSetup(t *testing.T, k int) (h *harness, ann rbac.Subject, walked func(change func() error) int, more func(role rbac.Role, m int)) {
	t.Helper()
	h = setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), groupMembers) })
	ctx := t.Context()
	ann = h.as(t, "ann", "mine")
	h.groups(t, "g")
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_roles (tenant, id, permissions, resource_types) VALUES ('t1', 'custom.viewer', '{cluster:view}', '{cluster}'),
		('t1', 'custom.other', '{workspace:view}', '{workspace}'), ('t1', 'custom.granter', '{cluster:grant}', '{cluster}')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition)
		SELECT 't1', 'tenant', 't1', 'group', 'g', 'custom.viewer', 'resource.id == "x' || i || '"' FROM generate_series(1, $1) AS i`, k); err != nil {
		t.Fatal(err)
	}
	tenant := rbac.Scope{Type: rbac.TenantScope, ID: "t1"}
	h.seed(t, grant(tenant, "group.members", rbac.User, "ann"), grant(tenant, "tenant.admin", rbac.User, "ann"), grant(tenant, "cluster.admin", rbac.User, "ann"),
		grant(tenant, "workspace.admin", rbac.User, "ann"))
	n := 0
	rbac.SetWalkingGrants(t, func(w int) { n += w })
	walked = func(change func() error) int {
		t.Helper()
		n = 0
		if err := change(); err != nil {
			t.Fatal(err)
		}
		return n
	}
	more = func(role rbac.Role, m int) {
		t.Helper()
		if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			SELECT 't1', 'tenant', 't1', 'group', 'mine', $3, 'resource.id == "' || $3 || i || '"', $2
			FROM generate_series(1, $1) AS i`, m, h.now.Add(30*24*time.Hour), role); err != nil {
			t.Fatal(err)
		}
	}
	return h, ann, walked, more
}

// A change to members walks the actor's grants once, not once for each condition of the grants the
// members it adds gain: a member gaining 1,000 grants of a role, each under a condition of its own,
// had a change by an actor whose groups held 8,000 conditional grants of a role giving nothing it
// asked walk them for each, 1.8 s, where one without them took 40 ms.
func TestAChangeToMembersWalksTheActorsGrantsOnceWhateverTheConditionsItDecides(t *testing.T) {
	const k, m = 200, 1000
	h, ann, walked, more := walkingSetup(t, k)
	ctx := t.Context()
	adding := func(id string) func() error {
		h.as(t, id)
		return func() error {
			return h.authz.ChangeMembers(ctx, ann, "t1", []rbac.Member{{Group: "g", Principal: identity(id)}}, nil)
		}
	}
	before := walked(adding("dan"))
	more("custom.other", m)
	after := walked(adding("eve"))
	t.Logf("walked %d, then %d", before, after)
	if after-before > 10*m {
		t.Errorf("adding a member walked %d of the actor's grants, and %d once it held %d more", before, after, m)
	}
}

// A change walks the actor's grants once, not once for each condition it decides by, whether its
// grants end or not, and whether the actor's conditional grants are read or not: granting a role to
// 1,000 under a condition each had an actor whose groups held 8,000 conditional grants of a role
// giving nothing it asked walk them for each, 2.6 s, where one without them took 0.3 s.
func TestAChangeWalksTheActorsGrantsOnceWhateverTheConditionsItDecides(t *testing.T) {
	const k, m = 200, 1000
	h, ann, walked, more := walkingSetup(t, 1)
	ctx := t.Context()
	on := rbac.Resource{Tenant: "t1", Type: rbac.TenantScope, ID: "t1"}
	granting := func(prefix string, role rbac.Role, ends bool) func() error {
		bs := make([]rbac.Binding, k)
		for i := range bs {
			bs[i] = rbac.Binding{Role: role, Principal: identity(fmt.Sprint(prefix, i)), Condition: rbac.Condition{Expression: fmt.Sprintf(`resource.id == "%s%d"`, prefix, i)}}
			if ends {
				bs[i].ExpiresAt = h.now.Add(time.Hour + time.Duration(i)*time.Minute)
			}
		}
		return func() error { return h.authz.Apply(ctx, ann, on, rbac.Change{Grant: bs}) }
	}
	before, beforeEnding := walked(granting("a", "custom.viewer", false)), walked(granting("b", "custom.viewer", true))
	beforeRead := walked(granting("c", "custom.other", true))
	more("custom.other", m)
	after, afterEnding := walked(granting("d", "custom.viewer", false)), walked(granting("e", "custom.viewer", true))
	// Each of its grants of custom.other ends after those it grants, so the change reads them all.
	afterRead := walked(granting("f", "custom.other", true))
	t.Logf("walked %d, %d and %d, then %d, %d and %d", before, beforeEnding, beforeRead, after, afterEnding, afterRead)
	if after-before > 10*m {
		t.Errorf("Apply walked %d of the actor's grants, and %d once it held %d more", before, after, m)
	}
	if afterEnding-beforeEnding > 10*m {
		t.Errorf("Apply of grants that end walked %d of the actor's grants, and %d once it held %d more", beforeEnding, afterEnding, m)
	}
	if afterRead-beforeRead > 10*m {
		t.Errorf("Apply of grants that end of a role the actor's conditional grants give walked %d of its grants, and %d once it held %d more", beforeRead, afterRead, m)
	}
}

// A change finds how long the actor's grants giving what it asks last once, not once for each
// condition it decides by: adding a member to a group holding 4,000 conditional grants of a role,
// by an actor whose groups held 4,000 conditional grants of a role giving what it asked, copied all
// of them for each condition, 6.5 s, where with 1,000 of each it took 0.45 s.
func TestAChangeFindsHowLongTheGrantsGivingWhatItAsksLastOnceWhateverTheConditionsItDecides(t *testing.T) {
	const k, m = 200, 1000
	h, ann, walked, more := walkingSetup(t, k)
	ctx := t.Context()
	adding := func(id string) func() error {
		h.as(t, id)
		return func() error {
			return h.authz.ChangeMembers(ctx, ann, "t1", []rbac.Member{{Group: "g", Principal: identity(id)}}, nil)
		}
	}
	on := rbac.Resource{Tenant: "t1", Type: rbac.TenantScope, ID: "t1"}
	granting := func(prefix string, role rbac.Role) func() error {
		bs := make([]rbac.Binding, k)
		for i := range bs {
			bs[i] = rbac.Binding{Role: role, Principal: identity(fmt.Sprint(prefix, i)), Condition: rbac.Condition{Expression: fmt.Sprintf(`resource.id == "%s%d"`, prefix, i)}}
		}
		return func() error { return h.authz.Apply(ctx, ann, on, rbac.Change{Grant: bs}) }
	}
	before, beforeApply, beforePower := walked(adding("dan")), walked(granting("a", "custom.viewer")), walked(granting("b", "custom.granter"))
	more("custom.viewer", m)
	more("custom.granter", m)
	after, afterApply, afterPower := walked(adding("eve")), walked(granting("c", "custom.viewer")), walked(granting("d", "custom.granter"))
	t.Logf("walked %d, %d and %d, then %d, %d and %d", before, beforeApply, beforePower, after, afterApply, afterPower)
	// It holds 2m more, each walked a few times, where walked for each condition, each k times.
	if after-before > 20*m {
		t.Errorf("adding a member walked %d of the actor's grants, and %d once it held %d more giving what it asked", before, after, 2*m)
	}
	if afterApply-beforeApply > 20*m {
		t.Errorf("Apply walked %d of the actor's grants, and %d once it held %d more giving what it asked", beforeApply, afterApply, 2*m)
	}
	if afterPower-beforePower > 20*m {
		t.Errorf("Apply of a role giving the power to change grants walked %d of the actor's grants, and %d once it held %d more giving that power", beforePower, afterPower, 2*m)
	}
}

// endingSetup is an actor, ann, who holds cluster.admin on the tenant for good, and granting, which
// grants each of roles on c1 to one, each under one condition until its own time after an hour;
// holding stores m grants to ann of a role on c1, each under a condition of its own, ending at a
// time.
func endingSetup(t *testing.T, catalog ...rbac.RoleDefinition) (h *harness, granting func(prefix string, roles []rbac.Role), holding func(role rbac.Role, m int, ends time.Time)) {
	t.Helper()
	h = setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), catalog...) })
	ctx := t.Context()
	ann := h.as(t, "ann")
	h.seed(t, grant(rbac.Scope{Type: rbac.TenantScope, ID: "t1"}, "cluster.admin", rbac.User, "ann"))
	granting = func(prefix string, roles []rbac.Role) {
		t.Helper()
		bs := make([]rbac.Binding, len(roles))
		for i, role := range roles {
			bs[i] = rbac.Binding{
				Role: role, Principal: identity(fmt.Sprint(prefix, i)), ExpiresAt: h.now.Add(time.Hour + time.Duration(i)*time.Second),
				Condition: rbac.Condition{Expression: `request.attributes.x == true`},
			}
		}
		if err := h.authz.Apply(ctx, ann, cluster, rbac.Change{Grant: bs}); err != nil {
			t.Fatal(err)
		}
	}
	held := 0
	holding = func(role rbac.Role, m int, ends time.Time) {
		t.Helper()
		if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			SELECT 't1', 'cluster', 'c1', 'user', 'ann', $1, 'request.attributes.n == ' || i, $4 FROM generate_series($2::int + 1, $2::int + $3) AS i`,
			role, held, m, ends); err != nil {
			t.Fatal(err)
		}
		held += m
	}
	return h, granting, holding
}

// A change reads the permissions of the roles of the actor's conditional grants, unread, only where
// one of their grants ends late enough to count, and once: by an actor holding a grant, ending
// before what it granted, of each of 300 roles of 1,000 permissions, a change granting a role to
// 1,000, under a condition and each until its own time, read every role's permissions for each,
// 8.2 s, where one by an actor without them took 0.2 s.
func TestAChangeReadsNoPermissionsOfTheRolesOfTheActorsGrantsEndingBeforeWhatItGrants(t *testing.T) {
	const r, p, n = 20, 200, 100
	wide := rbac.RoleDefinition{ID: "cluster.wide", Permissions: []rbac.Permission{view}, ResourceTypes: []string{"cluster"}}
	for i := range p - 1 {
		wide.Permissions = append(wide.Permissions, rbac.Permission(fmt.Sprintf("cluster:p%03d", i)))
	}
	h, granting, holding := endingSetup(t, wide)
	defining := func(role rbac.Role, ps []rbac.Permission) {
		t.Helper()
		if _, err := h.pool.Exec(t.Context(), `INSERT INTO rbac_roles (tenant, id, permissions, resource_types) VALUES ('t1', $1, $2, '{cluster}')`, role, ps); err != nil {
			t.Fatal(err)
		}
	}
	for i := range r {
		role := rbac.Role(fmt.Sprint("custom.wide", i))
		defining(role, wide.Permissions)
		holding(role, 1, h.now.Add(30*time.Minute))
	}
	apart := make([]rbac.Role, n)
	for i := range apart {
		apart[i] = rbac.Role(fmt.Sprint("custom.login", i))
		defining(apart[i], []rbac.Permission{view, login})
	}
	entries, walked := 0, 0
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	rbac.SetWalkingGrants(t, func(k int) { walked += k })
	read := func(prefix string, roles []rbac.Role) (int, int) {
		t.Helper()
		entries, walked = 0, 0
		granting(prefix, roles)
		return entries, walked
	}
	one, oneWalked := read("a", []rbac.Role{"cluster.login"})
	same, sameWalked := read("b", slices.Repeat([]rbac.Role{"cluster.login"}, n))
	many, manyWalked := read("c", apart)
	t.Logf("read %d entries granting a role to one, %d granting it to %d, and %d granting %d roles", one, same, n, many, n)
	t.Logf("walked %d grants granting a role to one, %d granting it to %d, and %d granting %d roles", oneWalked, sameWalked, n, manyWalked, n)
	if same-one >= r*p {
		t.Errorf("granting a role to one read %d entries of roles and what the constraints answered, and %d granting it to %d, beside a grant of %d roles of %d permissions ending before them",
			one, same, n, r, p)
	}
	if many-one >= r*p {
		t.Errorf("granting a role to one read %d entries of roles and what the constraints answered, and %d granting %d roles, beside a grant of %d roles of %d permissions ending before them",
			one, many, n, r, p)
	}
	// Nor walks their grants for each: they stay unread.
	if sameWalked-oneWalked >= r*n || manyWalked-oneWalked >= r*n {
		t.Errorf("granting a role to one walked %d of the actor's grants, %d granting it to %d, and %d granting %d roles, beside a grant of %d roles ending before them",
			oneWalked, sameWalked, n, manyWalked, n, r)
	}
}

// A change walks the actor's conditional grants, unread, that end before what it grants once, not
// once for each grant it decides: they stay unread, as none can count.
func TestAChangeWalksTheActorsGrantsEndingBeforeWhatItGrantsOnce(t *testing.T) {
	const g, n = 1000, 100
	h, granting, holding := endingSetup(t)
	// One ending after what it grants, which it reads, beside them.
	holding("cluster.login", 1, h.now.Add(2*time.Hour))
	holding("cluster.login", g, h.now.Add(30*time.Minute))
	walked := 0
	rbac.SetWalkingGrants(t, func(k int) { walked += k })
	walking := func(prefix string, n int) int {
		t.Helper()
		walked = 0
		granting(prefix, slices.Repeat([]rbac.Role{"cluster.login"}, n))
		return walked
	}
	one, many := walking("a", 1), walking("b", n)
	t.Logf("walked %d granting a role to one, %d granting it to %d", one, many, n)
	if many-one > 10*g {
		t.Errorf("granting a role to one walked %d of the actor's grants, and %d granting it to %d", one, many, n)
	}
}

// A change reads the permissions of the roles of the actor's conditional grants, unread, once, not
// once for each role it grants where their grants end after what it grants: by an actor holding
// such grants of 300 roles of 1,000 permissions, Apply granting 1,000 roles of 20 permissions under
// a condition read every role's permissions for each, 601 million entries, 4.5 s, where one before
// them took 0.6 s.
func TestAChangeReadsThePermissionsOfTheRolesOfTheActorsGrantsOnceWhateverRolesItGrants(t *testing.T) {
	const r, p, n = 20, 200, 100
	// Custom roles giving what it gives, which a change asks nothing about, so their grants stay unread.
	wide := rbac.RoleDefinition{ID: "cluster.wide", ResourceTypes: []string{"cluster"}}
	for i := range p {
		wide.Permissions = append(wide.Permissions, rbac.Permission(fmt.Sprintf("cluster:p%03d", i)))
	}
	h, granting, holding := endingSetup(t, wide)
	defining := func(role rbac.Role, ps []rbac.Permission) {
		t.Helper()
		if _, err := h.pool.Exec(t.Context(), `INSERT INTO rbac_roles (tenant, id, permissions, resource_types) VALUES ('t1', $1, $2, '{cluster}')`, role, ps); err != nil {
			t.Fatal(err)
		}
	}
	for i := range r {
		role := rbac.Role(fmt.Sprint("custom.wide", i))
		defining(role, wide.Permissions)
		holding(role, 1, h.now.Add(3*time.Hour))
	}
	apart := make([]rbac.Role, n)
	for i := range apart {
		apart[i] = rbac.Role(fmt.Sprint("custom.login", i))
		defining(apart[i], []rbac.Permission{view, login})
	}
	entries := 0
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	read := func(prefix string, roles []rbac.Role) int {
		t.Helper()
		entries = 0
		granting(prefix, roles)
		return entries
	}
	one, many := read("a", apart[:1]), read("b", apart)
	t.Logf("read %d entries granting one role, and %d granting %d", one, many, n)
	if many-one >= r*p {
		t.Errorf("granting one role read %d entries of roles and what the constraints answered, and %d granting %d, beside grants of %d roles of %d permissions ending after them",
			one, many, n, r, p)
	}
}

// Nor does a change read the permissions of those roles where they give what it asks: it reads
// their grants, ending after what it grants, as its decisions can tell them apart by their ends,
// but a role giving what it asks mostly gives the first permission it asks, which settles it.
// Asking them what each gives, Apply granting 1,000 roles of 20 permissions by an actor holding
// such grants of 300 roles of 1,000 permissions giving them read 600,000 entries, a twentieth of its
// time.
func TestAChangeReadsNoPermissionsOfTheRolesOfTheActorsGrantsGivingWhatItAsks(t *testing.T) {
	const r, p = 20, 200
	var catalog []rbac.RoleDefinition
	for i := range r {
		wide := rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.wide", i)), Permissions: []rbac.Permission{view, login}, ResourceTypes: []string{"cluster"}}
		for j := range p - 2 {
			wide.Permissions = append(wide.Permissions, rbac.Permission(fmt.Sprintf("cluster:p%03d", j)))
		}
		catalog = append(catalog, wide)
	}
	h, granting, holding := endingSetup(t, catalog...)
	for _, role := range catalog {
		holding(role.ID, 1, h.now.Add(3*time.Hour))
	}
	entries := 0
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	granting("a", []rbac.Role{"cluster.login"})
	t.Logf("read %d entries granting a role", entries)
	if entries >= r*p {
		t.Errorf("granting a role read %d entries of roles and what the constraints answered, beside grants of %d roles of %d permissions giving it, ending after it",
			entries, r, p)
	}
}

// A change to members reads the permissions of the roles of the actor's conditional grants, unread,
// once for all the scopes it reaches, not once for each: adding a member to a group granted a role
// under a condition on 1,000 clusters, by an actor holding such grants of 300 roles of 1,000
// permissions ending after them, read every role's permissions for each, 10.1 s, where one without
// them took 0.1 s.
func TestAChangeToMembersReadsThePermissionsOfTheRolesOfTheActorsGrantsOnceWhateverScopesItReaches(t *testing.T) {
	const r, p, s = 20, 500, 50
	const cond = `resource.id != "z"`
	// Custom roles giving what it gives, which the change asks nothing about, so their grants stay
	// unread.
	wide := rbac.RoleDefinition{ID: "cluster.wide", ResourceTypes: []string{"cluster"}}
	for i := range p {
		wide.Permissions = append(wide.Permissions, rbac.Permission(fmt.Sprintf("cluster:p%03d", i)))
	}
	h := grouped(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), wide) })
	ctx := t.Context()
	mgr := h.as(t, "mgr")
	h.join(t, "dan", "bob")
	h.groups(t, "one", "many")
	root := rbac.TenantRoot("t1")
	power := grant(root, "cluster.admin", rbac.User, "mgr")
	power.Condition = rbac.Condition{Expression: cond}
	h.seed(t, grant(root, "group.members", rbac.User, "mgr"), power)
	// "one" holds cluster.login on c0, and "many" on s clusters more.
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO rbac_roles (tenant, id, permissions, resource_types) SELECT 't1', 'custom.wide' || i, $2, '{cluster}' FROM generate_series(1, $1::int) AS i`, []any{r, wide.Permissions}},
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			SELECT 't1', 'tenant', 't1', 'user', 'mgr', 'custom.wide' || i, 'resource.id != "x' || i || '"', $2 FROM generate_series(1, $1::int) AS i`,
			[]any{r, h.now.Add(3 * time.Hour)},
		},
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			SELECT 't1', 'cluster', 'c' || i, 'group', CASE WHEN i = 0 THEN 'one' ELSE 'many' END, 'cluster.login', $2, $3 FROM generate_series(0, $1::int) AS i`,
			[]any{s, cond, h.now.Add(time.Hour)},
		},
	} {
		if _, err := h.pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	entries := 0
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	adding := func(group, id string) int {
		t.Helper()
		entries = 0
		if err := h.authz.ChangeMembers(ctx, mgr, "t1", []rbac.Member{{Group: group, Principal: identity(id)}}, nil); err != nil {
			t.Fatal(err)
		}
		return entries
	}
	one, many := adding("one", "dan"), adding("many", "bob")
	t.Logf("read %d entries adding a member to a group granted a role on one cluster, and %d to one granted it on %d", one, many, s)
	if many-one >= r*p {
		t.Errorf("adding a member to a group granted a role on one cluster read %d entries of roles and what the constraints answered, and %d to one granted it on %d, beside grants of %d roles of %d permissions ending after",
			one, many, s, r, p)
	}
}

// Nor does a change look up every role giving each permission it asks where one of the roles of
// the actor's grants gives nothing it asks, which is never found among them: it looks among the
// roles left to find where they are fewer.
func TestAChangeLooksUpNoRolesGivingWhatItAsksForARoleGivingNothingItAsks(t *testing.T) {
	const r, p = 20, 200
	listed := rbac.RoleDefinition{ID: "cluster.listed", ResourceTypes: []string{"cluster"}}
	for i := range p {
		listed.Permissions = append(listed.Permissions, rbac.Permission(fmt.Sprintf("cluster:p%03d", i)))
	}
	// A role whose first permission is the power to grant, which the roles of the actor's grants
	// don't give, so what they give of what it lists is looked up.
	lister := rbac.RoleDefinition{ID: "cluster.lister", Permissions: []rbac.Permission{grantC}, ResourceTypes: []string{"cluster"}, GrantableRoles: []rbac.Role{listed.ID}}
	odd := rbac.RoleDefinition{ID: "cluster.odd", Permissions: []rbac.Permission{"cluster:odd"}, ResourceTypes: []string{"cluster"}}
	catalog := []rbac.RoleDefinition{listed, lister, odd}
	for i := range r {
		catalog = append(catalog, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.giving", i)), Permissions: listed.Permissions, ResourceTypes: []string{"cluster"}})
	}
	h, granting, holding := endingSetup(t, catalog...)
	h.seed(t, grant(rbac.TenantRoot("t1"), listed.ID, rbac.User, "ann"))
	for _, role := range catalog[3:] {
		holding(role.ID, 1, h.now.Add(3*time.Hour))
	}
	entries := 0
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	read := func(prefix string) int {
		t.Helper()
		entries = 0
		granting(prefix, []rbac.Role{lister.ID})
		return entries
	}
	without := read("a")
	holding(odd.ID, 1, h.now.Add(3*time.Hour))
	with := read("b")
	t.Logf("read %d entries granting a role, and %d beside a grant of a role giving nothing it asks", without, with)
	if with-without >= r*p {
		t.Errorf("granting a role read %d entries of roles and what the constraints answered, and %d beside a grant of a role giving nothing it asks, ending after it, by an actor holding grants of %d roles giving the %d permissions it lists",
			without, with, r, p)
	}
}

// Nor does it look up, for each scope it reaches, every role giving each permission it asks where
// one of the roles of the actor's grants gives nothing it asks: that role is never found among
// them, so they were all walked. Adding a member to a group granted a role listing one of 1,000
// permissions on 1,000 clusters, by an actor holding conditional grants of 300 roles giving them
// and of one giving something else, all ending after, took 10.6 s, where one without that grant
// took 1.6 s.
func TestAChangeToMembersLooksUpTheRolesGivingWhatItAsksOnceWhateverScopesItReaches(t *testing.T) {
	const r, p, s = 20, 200, 50
	const cond = `resource.id != "z"`
	listed := rbac.RoleDefinition{ID: "cluster.listed", ResourceTypes: []string{"cluster"}}
	for i := range p {
		listed.Permissions = append(listed.Permissions, rbac.Permission(fmt.Sprintf("cluster:p%03d", i)))
	}
	// A role whose first permission is the power to grant, which the roles of the actor's grants
	// don't give, so what they give of what it lists is looked up.
	lister := rbac.RoleDefinition{ID: "cluster.lister", Permissions: []rbac.Permission{grantC}, ResourceTypes: []string{"cluster"}, GrantableRoles: []rbac.Role{listed.ID}}
	odd := rbac.RoleDefinition{ID: "cluster.odd", Permissions: []rbac.Permission{"cluster:odd"}, ResourceTypes: []string{"cluster"}}
	catalog := []rbac.RoleDefinition{listed, lister, odd}
	for i := range r {
		catalog = append(catalog, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.giving", i)), Permissions: listed.Permissions, ResourceTypes: []string{"cluster"}})
	}
	h := grouped(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), catalog...) })
	ctx := t.Context()
	mgr := h.as(t, "mgr")
	h.join(t, "dan", "bob")
	h.groups(t, "one", "many")
	root := rbac.TenantRoot("t1")
	gs := []rbac.Grant{grant(root, "group.members", rbac.User, "mgr"), grant(root, "cluster.admin", rbac.User, "mgr")}
	for _, role := range catalog[2:] {
		g := grant(root, role.ID, rbac.User, "mgr")
		g.Condition = rbac.Condition{Expression: cond}
		if role.ID == odd.ID {
			g.Condition = rbac.Condition{Expression: `resource.id != "odd"`}
		}
		g.ExpiresAt = h.now.Add(3 * time.Hour)
		gs = append(gs, g)
	}
	// "one" holds the lister on c0, and "many" on s clusters more, each until its own time, so no
	// scope reads what another found for the same end.
	for i := range s + 1 {
		g := grant(rbac.Scope{Type: "cluster", ID: fmt.Sprint("c", i)}, lister.ID, rbac.Group, "many")
		if i == 0 {
			g.Principal.ID = "one"
		}
		g.Condition = rbac.Condition{Expression: cond}
		g.ExpiresAt = h.now.Add(time.Hour + time.Duration(i)*time.Second)
		gs = append(gs, g)
	}
	h.seed(t, gs...)
	entries := 0
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	adding := func(group, id string) int {
		t.Helper()
		entries = 0
		if err := h.authz.ChangeMembers(ctx, mgr, "t1", []rbac.Member{{Group: group, Principal: identity(id)}}, nil); err != nil {
			t.Fatal(err)
		}
		return entries
	}
	one, many := adding("one", "dan"), adding("many", "bob")
	t.Logf("read %d entries adding a member to a group granted a role on one cluster, and %d to one granted it on %d", one, many, s)
	if many-one >= s*p {
		t.Errorf("adding a member to a group granted a role on one cluster read %d entries of roles and what the constraints answered, and %d to one granted it on %d, beside grants of %d roles giving the %d permissions it lists and of one giving none, ending after",
			one, many, s, r, p)
	}
}

// Nor does it read, for each scope it reaches, what each role a role it grants lists gives, to find
// which of the roles of the actor's grants give what it asks: adding a member to a group granted a
// role listing 64 roles of 1,000 permissions on 1,000 clusters, by an actor holding a conditional
// grant, ending after, of a role giving one of them, took 3.6 s, where one without it took 0.2 s.
func TestAChangeToMembersReadsWhatTheRolesItGrantsListOnceWhateverScopesItReaches(t *testing.T) {
	const l, p, s = 16, 500, 50
	const cond = `request.attributes.k == 1`
	wide := rbac.RoleDefinition{ID: "cluster.wide", Permissions: []rbac.Permission{view}, ResourceTypes: []string{"cluster"}}
	for i := range p {
		wide.Permissions = append(wide.Permissions, rbac.Permission(fmt.Sprintf("cluster:p%03d", i)))
	}
	h := grouped(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), wide) })
	ctx := t.Context()
	mgr := h.as(t, "mgr")
	h.join(t, "dan", "bob")
	h.groups(t, "one", "many")
	root := rbac.TenantRoot("t1")
	h.seed(t, grant(root, "group.members", rbac.User, "mgr"), grant(root, "cluster.admin", rbac.User, "mgr"), grant(root, wide.ID, rbac.User, "mgr"))
	// custom.r lists l roles giving what cluster.wide gives but view, its first permission, which
	// the role of the actor's conditional grant doesn't give, so what it asks is looked up.
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO rbac_roles (tenant, id, permissions, resource_types) SELECT 't1', 'custom.l' || i, $2, '{cluster}' FROM generate_series(1, $1::int) AS i`, []any{l, wide.Permissions[1:]}},
		{
			`INSERT INTO rbac_roles (tenant, id, permissions, resource_types, grantable_roles)
			VALUES ('t1', 'custom.r', '{cluster:view,cluster:grant}', '{cluster}', ARRAY(SELECT 'custom.l' || i FROM generate_series(1, $1::int) AS i))`,
			[]any{l},
		},
		{`INSERT INTO rbac_roles (tenant, id, permissions, resource_types) VALUES ('t1', 'custom.x', '{cluster:p001}', '{cluster}')`, nil},
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			VALUES ('t1', 'tenant', 't1', 'user', 'mgr', 'custom.x', 'request.attributes.n == 1', $1)`,
			[]any{h.now.Add(3 * time.Hour)},
		},
		// Each until its own time, so no scope reads what another found for the same end.
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			SELECT 't1', 'cluster', 'c' || i, 'group', CASE WHEN i = 0 THEN 'one' ELSE 'many' END, 'custom.r', $2, $3::timestamptz + i * interval '1 second'
			FROM generate_series(0, $1::int) AS i`,
			[]any{s, cond, h.now.Add(time.Hour)},
		},
	} {
		if _, err := h.pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	entries := 0
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	adding := func(group, id string) int {
		t.Helper()
		entries = 0
		m := rbac.Member{Group: group, Principal: identity(id), ExpiresAt: h.now.Add(2 * time.Hour)}
		if err := h.authz.ChangeMembers(ctx, mgr, "t1", []rbac.Member{m}, nil); err != nil {
			t.Fatal(err)
		}
		return entries
	}
	one, many := adding("one", "dan"), adding("many", "bob")
	t.Logf("read %d entries adding a member to a group granted a role on one cluster, and %d to one granted it on %d", one, many, s)
	if many-one >= 2*l*p {
		t.Errorf("adding a member to a group granted a role listing %d roles of %d permissions on one cluster read %d entries of roles and what the constraints answered, and %d to one granted it on %d, beside a conditional grant of a role giving one of them, ending after",
			l, p, one, many, s)
	}
}

// Where the actor holds the same grants on every scope a change to members reaches, as all on the
// tenant, it walks them, and asks what each gives, once for all those scopes, not once for each:
// adding a member to a group granted a role under a condition on 5,000 clusters, by an actor holding
// conditional grants of 300 roles giving it on the tenant, ending after, walked them for each,
// twice, 5.9 s, where one without them took 0.4 s.
func TestAChangeToMembersWalksTheActorsGrantsOnceWhateverScopesItReaches(t *testing.T) {
	const r, s = 100, 50
	const cond = `resource.id != "z"`
	var catalog []rbac.RoleDefinition
	for i := range r {
		catalog = append(catalog, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.giving", i)), Permissions: []rbac.Permission{rbac.Permission(fmt.Sprintf("cluster:p%03d", i)), login}, ResourceTypes: []string{"cluster"}})
	}
	h := grouped(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), catalog...) })
	ctx := t.Context()
	mgr := h.as(t, "mgr")
	h.join(t, "dan", "bob")
	h.groups(t, "one", "many")
	root := rbac.TenantRoot("t1")
	power := grant(root, "cluster.admin", rbac.User, "mgr")
	power.Condition = rbac.Condition{Expression: cond}
	h.seed(t, grant(root, "group.members", rbac.User, "mgr"), power)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			SELECT 't1', 'tenant', 't1', 'user', 'mgr', 'cluster.giving' || i, 'resource.id != "x' || i || '"', $2 FROM generate_series(0, $1::int - 1) AS i`,
			[]any{r, h.now.Add(3 * time.Hour)},
		},
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			SELECT 't1', 'cluster', 'c' || i, 'group', CASE WHEN i = 0 THEN 'one' ELSE 'many' END, 'cluster.login', $2, $3 FROM generate_series(0, $1::int) AS i`,
			[]any{s, cond, h.now.Add(time.Hour)},
		},
	} {
		if _, err := h.pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	walked, entries := 0, 0
	rbac.SetWalkingGrants(t, func(k int) { walked += k })
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	adding := func(group, id string) (int, int) {
		t.Helper()
		walked, entries = 0, 0
		if err := h.authz.ChangeMembers(ctx, mgr, "t1", []rbac.Member{{Group: group, Principal: identity(id)}}, nil); err != nil {
			t.Fatal(err)
		}
		return walked, entries
	}
	one, oneRead := adding("one", "dan")
	many, manyRead := adding("many", "bob")
	t.Logf("walked %d grants and read %d entries adding a member to a group granted a role on one cluster, and %d and %d to one granted it on %d", one, oneRead, many, manyRead, s)
	if many-one >= s*r || manyRead-oneRead >= s*r {
		t.Errorf("adding a member to a group granted a role on one cluster walked %d grants and read %d entries of roles and what the constraints answered, and %d and %d to one granted it on %d, by an actor holding conditional grants of %d roles giving it on the tenant, ending after",
			one, oneRead, many, manyRead, s, r)
	}
}

// Nor where it holds a grant of its own on each scope too, which tells each scope's grants apart:
// it walks those every scope holds once, and each scope's own apart. Indexed for each, adding a
// member to a group granted a role on 5,000 clusters, by an actor holding conditional grants of 300
// roles giving it on the tenant, ending after, and a grant on each cluster, took 4.7 s, against 1.4 s
// without the grants on the clusters.
func TestAChangeToMembersWalksTheActorsGrantsOnceBesideAGrantOfItsOwnOnEachScope(t *testing.T) {
	const r, s = 100, 50
	const cond = `resource.id != "z"`
	var catalog []rbac.RoleDefinition
	for i := range r {
		catalog = append(catalog, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.giving", i)), Permissions: []rbac.Permission{rbac.Permission(fmt.Sprintf("cluster:p%03d", i)), login}, ResourceTypes: []string{"cluster"}})
	}
	h := grouped(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), catalog...) })
	ctx := t.Context()
	mgr := h.as(t, "mgr")
	h.join(t, "dan", "bob")
	h.groups(t, "one", "many")
	root := rbac.TenantRoot("t1")
	power := grant(root, "cluster.admin", rbac.User, "mgr")
	power.Condition = rbac.Condition{Expression: cond}
	h.seed(t, grant(root, "group.members", rbac.User, "mgr"), power)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			SELECT 't1', 'tenant', 't1', 'user', 'mgr', 'cluster.giving' || i, 'resource.id != "x' || i || '"', $2 FROM generate_series(0, $1::int - 1) AS i`,
			[]any{r, h.now.Add(3 * time.Hour)},
		},
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			SELECT 't1', 'cluster', 'c' || i, 'group', CASE WHEN i = 0 THEN 'one' ELSE 'many' END, 'cluster.login', $2, $3 FROM generate_series(0, $1::int) AS i`,
			[]any{s, cond, h.now.Add(time.Hour)},
		},
		// The actor's own on each cluster: one unconditional, as an owner holds, and one ending after.
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
			SELECT 't1', 'cluster', 'c' || i, 'user', 'mgr', 'cluster.sudo' FROM generate_series(0, $1::int) AS i`,
			[]any{s},
		},
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			SELECT 't1', 'cluster', 'c' || i, 'user', 'mgr', 'cluster.giving0', 'resource.id != "y"', $2 FROM generate_series(0, $1::int) AS i`,
			[]any{s, h.now.Add(2 * time.Hour)},
		},
	} {
		if _, err := h.pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	walked, entries := 0, 0
	rbac.SetWalkingGrants(t, func(k int) { walked += k })
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	adding := func(group, id string) (int, int) {
		t.Helper()
		walked, entries = 0, 0
		if err := h.authz.ChangeMembers(ctx, mgr, "t1", []rbac.Member{{Group: group, Principal: identity(id)}}, nil); err != nil {
			t.Fatal(err)
		}
		return walked, entries
	}
	one, oneRead := adding("one", "dan")
	many, manyRead := adding("many", "bob")
	t.Logf("walked %d grants and read %d entries adding a member to a group granted a role on one cluster, and %d and %d to one granted it on %d", one, oneRead, many, manyRead, s)
	if many-one >= s*r || manyRead-oneRead >= s*r {
		t.Errorf("adding a member to a group granted a role on one cluster walked %d grants and read %d entries of roles and what the constraints answered, and %d and %d to one granted it on %d, by an actor holding conditional grants of %d roles giving it on the tenant, ending after, and grants of its own on each cluster",
			one, oneRead, many, manyRead, s, r)
	}
}

// Nor where it holds a grant on each scope's container instead, a workspace holding the cluster:
// those every scope holds are walked once, and each scope's, on it or on a container, apart.
// Indexed for each, adding a member to a group granted a role on 5,000 clusters, each in a
// workspace of its own, by an actor holding conditional grants of 300 roles on the tenant, ending
// after, and a grant on each workspace, took 8.7 s, against 2.8 s with every cluster in one.
func TestAChangeToMembersWalksTheActorsGrantsOnceBesideAGrantOnEachScopesContainer(t *testing.T) {
	const r, s = 100, 50
	const cond = `resource.id != "z"`
	var catalog []rbac.RoleDefinition
	for i := range r {
		catalog = append(catalog, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.giving", i)), Permissions: []rbac.Permission{rbac.Permission(fmt.Sprintf("cluster:p%03d", i)), login}, ResourceTypes: []string{"cluster"}})
	}
	h := grouped(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), catalog...)
		resourceOf := c.ResourceOf
		// Cluster ci is in workspace wi.
		c.ResourceOf = func(ctx context.Context, tenant string, sc rbac.Scope) (rbac.Resource, error) {
			if sc.Type == "cluster" {
				return rbac.Resource{Tenant: tenant, Type: sc.Type, ID: sc.ID, Ancestors: []rbac.Scope{{Type: "workspace", ID: "w" + strings.TrimPrefix(sc.ID, "c")}}}, nil
			}
			return resourceOf(ctx, tenant, sc)
		}
	})
	ctx := t.Context()
	mgr := h.as(t, "mgr")
	h.join(t, "dan", "bob")
	h.groups(t, "one", "many")
	root := rbac.TenantRoot("t1")
	power := grant(root, "cluster.admin", rbac.User, "mgr")
	power.Condition = rbac.Condition{Expression: cond}
	h.seed(t, grant(root, "group.members", rbac.User, "mgr"), power)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			SELECT 't1', 'tenant', 't1', 'user', 'mgr', 'cluster.giving' || i, 'resource.id != "x' || i || '"', $2 FROM generate_series(0, $1::int - 1) AS i`,
			[]any{r, h.now.Add(3 * time.Hour)},
		},
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			SELECT 't1', 'cluster', 'c' || i, 'group', CASE WHEN i = 0 THEN 'one' ELSE 'many' END, 'cluster.login', $2, $3 FROM generate_series(0, $1::int) AS i`,
			[]any{s, cond, h.now.Add(time.Hour)},
		},
		// The actor's on each cluster's workspace: one unconditional, as a workspace's owner holds,
		// and one ending after.
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
			SELECT 't1', 'workspace', 'w' || i, 'user', 'mgr', 'workspace.admin' FROM generate_series(0, $1::int) AS i`,
			[]any{s},
		},
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			SELECT 't1', 'workspace', 'w' || i, 'user', 'mgr', 'cluster.giving0', 'resource.id != "y"', $2 FROM generate_series(0, $1::int) AS i`,
			[]any{s, h.now.Add(2 * time.Hour)},
		},
	} {
		if _, err := h.pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	walked, entries := 0, 0
	rbac.SetWalkingGrants(t, func(k int) { walked += k })
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	adding := func(group, id string) (int, int) {
		t.Helper()
		walked, entries = 0, 0
		if err := h.authz.ChangeMembers(ctx, mgr, "t1", []rbac.Member{{Group: group, Principal: identity(id)}}, nil); err != nil {
			t.Fatal(err)
		}
		return walked, entries
	}
	one, oneRead := adding("one", "dan")
	many, manyRead := adding("many", "bob")
	t.Logf("walked %d grants and read %d entries adding a member to a group granted a role on one cluster, and %d and %d to one granted it on %d", one, oneRead, many, manyRead, s)
	if many-one >= s*r || manyRead-oneRead >= s*r {
		t.Errorf("adding a member to a group granted a role on one cluster walked %d grants and read %d entries of roles and what the constraints answered, and %d and %d to one granted it on %d, each in a workspace of its own, by an actor holding conditional grants of %d roles giving it on the tenant, ending after, and grants on each workspace",
			one, oneRead, many, manyRead, s, r)
	}
}

// Where the scopes it reaches hold the same grants, as clusters of one workspace where the actor
// holds a grant, they share them all rather than each indexing the grant there apart: split at the
// workspace, a change to members reaching 1,000 clusters of one workspace where the actor held a
// grant took 8% longer.
func TestAChangeToMembersSplitsNoScopeHoldingTheSameGrantsAsAnother(t *testing.T) {
	const r, s = 100, 50
	const cond = `resource.id != "z"`
	var catalog []rbac.RoleDefinition
	for i := range r {
		catalog = append(catalog, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.giving", i)), Permissions: []rbac.Permission{rbac.Permission(fmt.Sprintf("cluster:p%03d", i)), login}, ResourceTypes: []string{"cluster"}})
	}
	h := grouped(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), catalog...)
		resourceOf := c.ResourceOf
		// Every cluster is in workspace w0.
		c.ResourceOf = func(ctx context.Context, tenant string, sc rbac.Scope) (rbac.Resource, error) {
			if sc.Type == "cluster" {
				return rbac.Resource{Tenant: tenant, Type: sc.Type, ID: sc.ID, Ancestors: []rbac.Scope{{Type: "workspace", ID: "w0"}}}, nil
			}
			return resourceOf(ctx, tenant, sc)
		}
	})
	ctx := t.Context()
	mgr := h.as(t, "mgr")
	h.join(t, "dan", "bob")
	h.groups(t, "one", "many")
	root := rbac.TenantRoot("t1")
	power := grant(root, "cluster.admin", rbac.User, "mgr")
	power.Condition = rbac.Condition{Expression: cond}
	h.seed(t, grant(root, "group.members", rbac.User, "mgr"), power)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			SELECT 't1', 'tenant', 't1', 'user', 'mgr', 'cluster.giving' || i, 'resource.id != "x' || i || '"', $2 FROM generate_series(0, $1::int - 1) AS i`,
			[]any{r, h.now.Add(3 * time.Hour)},
		},
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			SELECT 't1', 'cluster', 'c' || i, 'group', CASE WHEN i = 0 THEN 'one' ELSE 'many' END, 'cluster.login', $2, $3 FROM generate_series(0, $1::int) AS i`,
			[]any{s, cond, h.now.Add(time.Hour)},
		},
		// The actor's on the workspace: one unconditional, as a workspace's owner holds, and one
		// ending after.
		{`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role) VALUES ('t1', 'workspace', 'w0', 'user', 'mgr', 'workspace.admin')`, nil},
		{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
			VALUES ('t1', 'workspace', 'w0', 'user', 'mgr', 'cluster.giving0', 'resource.id != "y"', $1)`,
			[]any{h.now.Add(2 * time.Hour)},
		},
	} {
		if _, err := h.pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	walked, entries := 0, 0
	rbac.SetWalkingGrants(t, func(k int) { walked += k })
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	adding := func(group, id string) (int, int) {
		t.Helper()
		walked, entries = 0, 0
		if err := h.authz.ChangeMembers(ctx, mgr, "t1", []rbac.Member{{Group: group, Principal: identity(id)}}, nil); err != nil {
			t.Fatal(err)
		}
		return walked, entries
	}
	one, oneRead := adding("one", "dan")
	many, manyRead := adding("many", "bob")
	t.Logf("walked %d grants and read %d entries adding a member to a group granted a role on one cluster, and %d and %d to one granted it on %d of the same workspace", one, oneRead, many, manyRead, s)
	if many-one >= 6*s || manyRead-oneRead >= 10*s {
		t.Errorf("adding a member to a group granted a role on one cluster walked %d grants and read %d entries of roles and what the constraints answered, and %d and %d to one granted it on %d of the same workspace, where the actor holds grants",
			one, oneRead, many, manyRead, s)
	}
}

// Nor does it decide each grant again on each scope where the actor holds a grant of its own there
// too: what its grants above those scopes prove of a grant of no condition holds on each, as more
// grants never take from what they give nor end it sooner. Decided on each, adding a member to a
// group granted a role of 1,000 permissions on each of 1,000 clusters, by an actor holding it on the
// tenant and another role on each cluster, took 4.4 s, against 0.15 s without those.
func TestAChangeToMembersProvesARoleOnceBesideAGrantOfItsOwnOnEachScope(t *testing.T) {
	const p, s = 200, 50
	wide := rbac.RoleDefinition{ID: "cluster.wide", ResourceTypes: []string{"cluster"}}
	for i := range p {
		wide.Permissions = append(wide.Permissions, rbac.Permission(fmt.Sprintf("cluster:p%03d", i)))
	}
	h := grouped(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), wide) })
	ctx := t.Context()
	h.join(t, "dan", "bob")
	h.groups(t, "one", "many")
	root := rbac.TenantRoot("t1")
	// "plain" holds the role on the tenant alone, and "owner" a grant of its own on each cluster too.
	for _, id := range []string{"plain", "owner"} {
		h.seed(t, grant(root, "group.members", rbac.User, id), grant(root, "cluster.admin", rbac.User, id), grant(root, "cluster.wide", rbac.User, id))
	}
	for _, q := range []string{
		`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		SELECT 't1', 'cluster', 'c' || i, 'group', CASE WHEN i = 0 THEN 'one' ELSE 'many' END, 'cluster.wide' FROM generate_series(0, $1::int) AS i`,
		`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
		SELECT 't1', 'cluster', 'c' || i, 'user', 'owner', 'cluster.login' FROM generate_series(0, $1::int) AS i`,
	} {
		if _, err := h.pool.Exec(ctx, q, s); err != nil {
			t.Fatal(err)
		}
	}
	entries, checks := 0, 0
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	rbac.SetCheckingRole(t, func() { checks++ })
	adding := func(actor, group, id string) (int, int) {
		t.Helper()
		entries, checks = 0, 0
		if err := h.authz.ChangeMembers(ctx, h.as(t, actor), "t1", []rbac.Member{{Group: group, Principal: identity(id)}}, nil); err != nil {
			t.Fatal(err)
		}
		if err := h.authz.ChangeMembers(ctx, h.as(t, actor), "t1", nil, []rbac.Member{{Group: group, Principal: identity(id)}}); err != nil {
			t.Fatal(err)
		}
		return entries, checks
	}
	growth := func(actor string) (int, int) {
		t.Helper()
		oneRead, oneChecked := adding(actor, "one", "dan")
		manyRead, manyChecked := adding(actor, "many", "bob")
		return manyRead - oneRead, manyChecked - oneChecked
	}
	plainRead, plainChecked := growth("plain")
	ownerRead, ownerChecked := growth("owner")
	t.Logf("from one cluster to %d, an actor holding the role on the tenant read %d entries and checked %d roles more, and one holding a grant of its own on each cluster too %d and %d",
		s, plainRead, plainChecked, ownerRead, ownerChecked)
	if ownerRead-plainRead >= s*p/4 || ownerChecked-plainChecked >= s {
		t.Errorf("from one cluster to %d, an actor holding a role of %d permissions on the tenant and a grant of its own on each cluster read %d entries and checked %d roles more than one holding it on the tenant alone",
			s, p, ownerRead-plainRead, ownerChecked-plainChecked)
	}
}

// What its grants above the scopes prove is found of those held for good or until a time alone: of
// a grant of no condition, its grants under one prove nothing. Walking them too, what the grants
// above each workspace proved, by an actor holding conditional grants of 300 roles of 1,000
// permissions on the tenant, took a change to members reaching 300 clusters of 50 workspaces 15.7
// s, where it takes 1.4 s.
func TestAChangeToMembersProvesARoleOfItsGrantsHeldForGoodAlone(t *testing.T) {
	const p, o, w, s = 100, 40, 5, 50
	wide := rbac.RoleDefinition{ID: "cluster.wide", ResourceTypes: []string{"cluster"}}
	for i := range p {
		wide.Permissions = append(wide.Permissions, rbac.Permission(fmt.Sprintf("cluster:p%03d", i)))
	}
	catalog := []rbac.RoleDefinition{wide}
	for i := range o {
		catalog = append(catalog, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.wide", i)), Permissions: slices.Clone(wide.Permissions), ResourceTypes: []string{"cluster"}})
	}
	h := grouped(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), catalog...)
		resourceOf := c.ResourceOf
		// Cluster ci is in workspace w(i % w).
		c.ResourceOf = func(ctx context.Context, tenant string, sc rbac.Scope) (rbac.Resource, error) {
			if sc.Type == "cluster" {
				i, _ := strconv.Atoi(strings.TrimPrefix(sc.ID, "c"))
				return rbac.Resource{Tenant: tenant, Type: sc.Type, ID: sc.ID, Ancestors: []rbac.Scope{{Type: "workspace", ID: fmt.Sprint("w", i%w)}}}, nil
			}
			return resourceOf(ctx, tenant, sc)
		}
	})
	ctx := t.Context()
	h.join(t, "dan", "bob")
	h.groups(t, "one", "many")
	root := rbac.TenantRoot("t1")
	var gs []rbac.Grant
	// "plain" holds the role on each workspace, and "odd" too roles giving the same under a condition
	// on the tenant.
	for _, id := range []string{"plain", "odd"} {
		gs = append(gs, grant(root, "group.members", rbac.User, id), grant(root, "cluster.admin", rbac.User, id))
		for i := range w {
			gs = append(gs, grant(rbac.Scope{Type: "workspace", ID: fmt.Sprint("w", i)}, "cluster.wide", rbac.User, id))
		}
		for i := range s + 1 {
			gs = append(gs, grant(rbac.Scope{Type: "cluster", ID: fmt.Sprint("c", i)}, "cluster.login", rbac.User, id))
		}
	}
	for _, role := range catalog[1:] {
		g := grant(root, role.ID, rbac.User, "odd")
		g.Condition = rbac.Condition{Expression: `resource.id != "x"`}
		g.ExpiresAt = h.now.Add(3 * time.Hour)
		gs = append(gs, g)
	}
	for i := range s + 1 {
		g := grant(rbac.Scope{Type: "cluster", ID: fmt.Sprint("c", i)}, "cluster.wide", rbac.Group, "many")
		if i == 0 {
			g.Principal.ID = "one"
		}
		g.ExpiresAt = h.now.Add(time.Hour)
		gs = append(gs, g)
	}
	h.seed(t, gs...)
	entries := 0
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	adding := func(actor, group, id string) int {
		t.Helper()
		entries = 0
		if err := h.authz.ChangeMembers(ctx, h.as(t, actor), "t1", []rbac.Member{{Group: group, Principal: identity(id)}}, nil); err != nil {
			t.Fatal(err)
		}
		if err := h.authz.ChangeMembers(ctx, h.as(t, actor), "t1", nil, []rbac.Member{{Group: group, Principal: identity(id)}}); err != nil {
			t.Fatal(err)
		}
		return entries
	}
	plainOne, plainMany, oddOne, oddMany := adding("plain", "one", "dan"), adding("plain", "many", "bob"), adding("odd", "one", "dan"), adding("odd", "many", "bob")
	t.Logf("adding and removing a member read %d and %d entries by an actor holding the role on each workspace, on one cluster and %d, and %d and %d by one holding %d roles giving the same under a condition too",
		plainOne, plainMany, s, oddOne, oddMany, o)
	if more := (oddMany - oddOne) - (plainMany - plainOne); more >= w*p*o/4 {
		t.Errorf("adding and removing a member of a group granted a role on %d clusters of %d workspaces read %d entries more by an actor holding %d more roles giving it under a condition on the tenant",
			s, w, more, o)
	}
}

// What the grants above the scopes prove is shared, but not what a scope's own grants prove: a grant
// another scope's own grant lets the actor hand on, it can't hand on where it holds none, nor where
// it holds it only under a condition, until a time before the grant's end, or beside a deny there.
func TestAChangeToMembersHandsOnWhatAGrantOfItsOwnGivesOnlyWhereItHoldsIt(t *testing.T) {
	var most []rbac.Permission
	for i := range 10 {
		most = append(most, rbac.Permission(fmt.Sprintf("cluster:m%d", i)))
	}
	const q rbac.Permission = "cluster:q"
	h := grouped(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog),
			rbac.RoleDefinition{ID: "cluster.most", Permissions: most, ResourceTypes: []string{"cluster"}},
			rbac.RoleDefinition{ID: "cluster.some", Permissions: most[:5], ResourceTypes: []string{"cluster"}},
			rbac.RoleDefinition{ID: "cluster.need", Permissions: append(slices.Clone(most), q), ResourceTypes: []string{"cluster"}},
			rbac.RoleDefinition{ID: "cluster.q", Permissions: []rbac.Permission{q}, ResourceTypes: []string{"cluster"}})
	})
	ctx := t.Context()
	x := h.as(t, "x")
	h.join(t, "dan")
	h.groups(t, "ownNeeded", "lacking", "lackingFirst", "conditional", "early", "inTime", "denied", "elsewhere")
	root := rbac.TenantRoot("t1")
	on := func(id string) rbac.Scope { return rbac.Scope{Type: "cluster", ID: id} }
	gs := []rbac.Grant{grant(root, "group.members", rbac.User, "x"), grant(root, "cluster.admin", rbac.User, "x"), grant(root, "cluster.most", rbac.User, "x")}
	// A grant of its own on each cluster, so they share those on the tenant; and q on c0 for good, on
	// c2 under a condition, and on c3 for an hour.
	for i := range 6 {
		gs = append(gs, grant(on(fmt.Sprint("c", i)), "cluster.login", rbac.User, "x"))
	}
	gs = append(gs, grant(on("c0"), "cluster.q", rbac.User, "x"))
	cond := grant(on("c2"), "cluster.q", rbac.User, "x")
	cond.Condition = rbac.Condition{Expression: `resource.id != "zz"`}
	hour := grant(on("c3"), "cluster.q", rbac.User, "x")
	hour.ExpiresAt = h.now.Add(time.Hour)
	gs = append(gs, cond, hour)
	granted := func(group, role, id string, until time.Duration) rbac.Grant {
		g := grant(on(id), rbac.Role(role), rbac.Group, group)
		if until > 0 {
			g.ExpiresAt = h.now.Add(until)
		}
		return g
	}
	gs = append(gs,
		granted("ownNeeded", "cluster.need", "c0", 0), granted("ownNeeded", "cluster.some", "c1", 0), granted("ownNeeded", "cluster.some", "c4", 0),
		granted("lacking", "cluster.need", "c0", 0), granted("lacking", "cluster.need", "c1", 0),
		granted("lackingFirst", "cluster.need", "c4", 0), granted("lackingFirst", "cluster.need", "c0", 0),
		granted("conditional", "cluster.need", "c2", 0), granted("conditional", "cluster.some", "c1", 0),
		granted("early", "cluster.need", "c3", 2*time.Hour), granted("early", "cluster.some", "c1", 0),
		granted("inTime", "cluster.need", "c3", 30*time.Minute), granted("inTime", "cluster.some", "c1", 0),
		granted("denied", "cluster.some", "c5", 0), granted("denied", "cluster.some", "c1", 0),
		granted("elsewhere", "cluster.some", "c1", 0), granted("elsewhere", "cluster.some", "c4", 0))
	h.seed(t, gs...)
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, permissions) VALUES ('t1', 'cluster', 'c5', 'd', '{user:x}', '{cluster:m0}')`); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		group string
		lacks rbac.Permission
		on    string
	}{
		{"ownNeeded", "", ""},
		{"lacking", q, "c1"},
		{"lackingFirst", q, "c4"},
		{"conditional", q, "c2"},
		{"early", q, "c3"},
		{"inTime", "", ""},
		{"denied", "cluster:m0", "c5"},
		{"elsewhere", "", ""},
	} {
		err := h.authz.ChangeMembers(ctx, x, "t1", []rbac.Member{{Group: c.group, Principal: identity("dan")}}, nil)
		var denied *rbac.DeniedError
		switch {
		case c.lacks == "" && err != nil:
			t.Errorf("adding a member to %s was refused: %v", c.group, err)
		case c.lacks != "" && (!errors.As(err, &denied) || denied.Permission != c.lacks || denied.Scope != on(c.on)):
			t.Errorf("adding a member to %s was decided %v, not refused %s on %s", c.group, err, c.lacks, c.on)
		}
	}
}

// Nor does it walk the actor's grants for each depth of each scope's path to find where to split
// them: it tells where by how many grants are above each depth and a sum of where they are, and
// keys those above only where another scope could share them. Keyed at each depth, adding a member
// to a group granted a role on 2,000 clusters under a chain of 30 workspaces, by an actor holding a
// grant on each workspace and cluster and conditional grants of 300 roles on the tenant, took 2.8
// s, against 1.2 s under one.
func TestAChangeToMembersFindsWhereToSplitOnceWhateverTheDepthOfItsScopesPaths(t *testing.T) {
	const r, d, s = 60, 20, 20
	const cond = `resource.id != "z"`
	var catalog []rbac.RoleDefinition
	for i := range r {
		catalog = append(catalog, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.giving", i)), Permissions: []rbac.Permission{login}, ResourceTypes: []string{"cluster"}})
	}
	h := grouped(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), catalog...)
		resourceOf := c.ResourceOf
		// Cluster ai is under workspace wa1, and bi under a chain of d, wb1 nearest.
		c.ResourceOf = func(ctx context.Context, tenant string, sc rbac.Scope) (rbac.Resource, error) {
			if sc.Type != "cluster" {
				return resourceOf(ctx, tenant, sc)
			}
			chain := []rbac.Scope{{Type: "workspace", ID: "wa1"}}
			if strings.HasPrefix(sc.ID, "b") {
				chain = nil
				for i := 1; i <= d; i++ {
					chain = append(chain, rbac.Scope{Type: "workspace", ID: fmt.Sprint("wb", i)})
				}
			}
			return rbac.Resource{Tenant: tenant, Type: sc.Type, ID: sc.ID, Ancestors: chain}, nil
		}
	})
	ctx := t.Context()
	mgr := h.as(t, "mgr")
	h.join(t, "dan", "bob")
	h.groups(t, "shallow", "deep")
	root := rbac.TenantRoot("t1")
	gs := []rbac.Grant{grant(root, "group.members", rbac.User, "mgr"), grant(root, "cluster.admin", rbac.User, "mgr"), grant(rbac.Scope{Type: "workspace", ID: "wa1"}, "workspace.admin", rbac.User, "mgr")}
	for _, role := range catalog {
		g := grant(root, role.ID, rbac.User, "mgr")
		g.Condition = rbac.Condition{Expression: cond}
		g.ExpiresAt = h.now.Add(3 * time.Hour)
		gs = append(gs, g)
	}
	for i := 1; i <= d; i++ {
		gs = append(gs, grant(rbac.Scope{Type: "workspace", ID: fmt.Sprint("wb", i)}, "workspace.admin", rbac.User, "mgr"))
	}
	for i := range s {
		for group, prefix := range map[string]string{"shallow": "a", "deep": "b"} {
			on := rbac.Scope{Type: "cluster", ID: fmt.Sprint(prefix, i)}
			g := grant(on, "cluster.login", rbac.Group, group)
			g.Condition = rbac.Condition{Expression: cond}
			gs = append(gs, g, grant(on, "cluster.login", rbac.User, "mgr"))
		}
	}
	h.seed(t, gs...)
	splitting := 0
	rbac.SetSplittingGrants(t, func(n int) { splitting += n })
	adding := func(group, id string) int {
		t.Helper()
		splitting = 0
		if err := h.authz.ChangeMembers(ctx, mgr, "t1", []rbac.Member{{Group: group, Principal: identity(id)}}, nil); err != nil {
			t.Fatal(err)
		}
		return splitting
	}
	shallow, deep := adding("shallow", "dan"), adding("deep", "bob")
	t.Logf("walked %d grants finding where to split them adding a member to a group granted a role on %d clusters under one workspace, and %d under a chain of %d", shallow, s, deep, d)
	if deep-shallow >= s*d*r/4 {
		t.Errorf("adding a member to a group granted a role on %d clusters walked %d grants finding where to split them under one workspace, and %d under a chain of %d, by an actor holding a grant on each and %d on the tenant",
			s, shallow, deep, d, r)
	}
}

// Nor does it ask, for each scope it reaches, each role of the actor's grants giving nothing asked
// whether it gives what deciding the roles granted there asks, where they are other roles on each:
// whether one gives something a grant of a role asks is found once for the call. Adding a member to
// a group granted, on each of 1,000 clusters, other roles of 10, by an actor holding conditional
// grants of 300 roles giving one permission each, nothing asked, took 12.1 s, where one granted
// the same roles on each took 1.3 s.
func TestAChangeToMembersAsksEachRoleOnceWhateverRolesItReachesOnEachScope(t *testing.T) {
	const l, o, s = 6, 50, 50
	const cond = `resource.id != "z"`
	var listers, odd []rbac.RoleDefinition
	for i := range l {
		listers = append(listers, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.lister", i)), Permissions: []rbac.Permission{grantC}, ResourceTypes: []string{"cluster"}, GrantableRoles: []rbac.Role{"cluster.login"}})
	}
	for i := range o {
		odd = append(odd, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.odd", i)), Permissions: []rbac.Permission{rbac.Permission(fmt.Sprintf("cluster:odd%d", i))}, ResourceTypes: []string{"cluster"}})
	}
	h := grouped(t, func(c *rbac.Config) { c.Catalog = append(append(slices.Clone(c.Catalog), listers...), odd...) })
	ctx := t.Context()
	mgr := h.as(t, "mgr")
	h.join(t, "dan", "bob")
	h.groups(t, "one", "many")
	root := rbac.TenantRoot("t1")
	gs := []rbac.Grant{grant(root, "group.members", rbac.User, "mgr"), grant(root, "cluster.admin", rbac.User, "mgr")}
	for _, role := range odd {
		g := grant(root, role.ID, rbac.User, "mgr")
		g.Condition = rbac.Condition{Expression: `resource.id != "odd"`}
		g.ExpiresAt = h.now.Add(3 * time.Hour)
		gs = append(gs, g)
	}
	// "one" holds the first lister on c0, and "many", on each of s clusters more, those of the bits
	// of its number, so few clusters hold the same.
	for i := range s + 1 {
		for j, role := range listers {
			if i == 0 && j > 0 || i > 0 && (i+1)&(1<<j) == 0 {
				continue
			}
			g := grant(rbac.Scope{Type: "cluster", ID: fmt.Sprint("c", i)}, role.ID, rbac.Group, "many")
			if i == 0 {
				g.Principal.ID = "one"
			}
			g.Condition = rbac.Condition{Expression: cond}
			g.ExpiresAt = h.now.Add(time.Hour)
			gs = append(gs, g)
		}
	}
	h.seed(t, gs...)
	entries := 0
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	adding := func(group, id string) int {
		t.Helper()
		entries = 0
		if err := h.authz.ChangeMembers(ctx, mgr, "t1", []rbac.Member{{Group: group, Principal: identity(id)}}, nil); err != nil {
			t.Fatal(err)
		}
		return entries
	}
	one, many := adding("one", "dan"), adding("many", "bob")
	t.Logf("read %d entries adding a member to a group granted a role on one cluster, and %d to one granted others on %d", one, many, s)
	if many-one >= s*o {
		t.Errorf("adding a member to a group granted a role on one cluster read %d entries of roles and what the constraints answered, and %d to one granted other roles of %d on each of %d, beside conditional grants of %d roles giving nothing asked, ending after",
			one, many, l, s, o)
	}
}

// What it finds to read of the grants the scopes share, for the roles granted on each, it keeps as
// one list, not one for each of the actor's roles: kept by role too, for a scope holding unread
// grants of its own to let go of those it finds again, adding a member to a group granted other
// roles of 10 on each of 1,000 clusters, by an actor holding conditional grants of 300 roles giving
// what they ask, kept 300 lists for each and took 0.96 s, where it takes 0.82.
func TestAChangeToMembersKeepsWhatItReadsOfTheSharedGrantsForEachScopesRolesAsOneList(t *testing.T) {
	const l, few, many, s = 6, 10, 200, 50
	const cond = `resource.id != "z"`
	var listers, givers []rbac.RoleDefinition
	for i := range l {
		listers = append(listers, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.lister", i)), Permissions: []rbac.Permission{grantC}, ResourceTypes: []string{"cluster"}, GrantableRoles: []rbac.Role{"cluster.login"}})
	}
	for i := range many {
		givers = append(givers, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.giver", i)), Permissions: []rbac.Permission{grantC}, ResourceTypes: []string{"cluster"}})
	}
	h := grouped(t, func(c *rbac.Config) { c.Catalog = append(append(slices.Clone(c.Catalog), listers...), givers...) })
	ctx := t.Context()
	h.join(t, "dan")
	h.groups(t, "same", "other")
	root := rbac.TenantRoot("t1")
	var gs []rbac.Grant
	for id, n := range map[string]int{"few": few, "many": many} {
		gs = append(gs, grant(root, "group.members", rbac.User, id), grant(root, "cluster.admin", rbac.User, id))
		for _, role := range givers[:n] {
			g := grant(root, role.ID, rbac.User, id)
			g.Condition = rbac.Condition{Expression: cond}
			g.ExpiresAt = h.now.Add(3 * time.Hour)
			gs = append(gs, g)
		}
	}
	// On each cluster, "same" holds the first two listers, and "other" those of the bits of its
	// number, so no two hold the same.
	for i := range s {
		for j, role := range listers {
			for group, bits := range map[string]int{"same": 3, "other": i + 2} {
				if bits&(1<<j) == 0 {
					continue
				}
				g := grant(rbac.Scope{Type: "cluster", ID: fmt.Sprint("c", i)}, role.ID, rbac.Group, group)
				g.Condition = rbac.Condition{Expression: cond}
				g.ExpiresAt = h.now.Add(time.Hour)
				gs = append(gs, g)
			}
		}
	}
	h.seed(t, gs...)
	allocs := func(id, group string) float64 {
		t.Helper()
		actor := h.as(t, id)
		return testing.AllocsPerRun(2, func() {
			if err := h.authz.ChangeMembers(ctx, actor, "t1", []rbac.Member{{Group: group, Principal: identity("dan")}}, nil); err != nil {
				t.Fatal(err)
			}
			if err := h.authz.ChangeMembers(ctx, actor, "t1", nil, []rbac.Member{{Group: group, Principal: identity("dan")}}); err != nil {
				t.Fatal(err)
			}
		})
	}
	sameFew, sameMany, otherFew, otherMany := allocs("few", "same"), allocs("many", "same"), allocs("few", "other"), allocs("many", "other")
	t.Logf("adding and removing a member allocated %.0f and %.0f times by actors holding %d and %d roles, granted the same roles on each cluster, and %.0f and %.0f, granted others",
		sameFew, sameMany, few, many, otherFew, otherMany)
	if more := (otherMany - otherFew) - (sameMany - sameFew); more >= s*(many-few)/2 {
		t.Errorf("adding and removing a member of a group granted other roles on each of %d clusters allocated %.0f times more for %d more roles of the actor's than of one granted the same on each",
			s, more, many-few)
	}
}

// Nor where those roles hold more permissions than are asked, which it walks, finding from what each
// permission asked the roles giving it, rather than asking each role: what it found of those giving
// nothing asked is kept for each granted role too. Kept only for the roles granted together, adding
// a member to a group granted, on each of 1,000 clusters, other roles of 10, each listing a role of
// 999 permissions, by an actor holding conditional grants of 300 roles giving those and 2 more, and
// of 300 roles of 1,001 permissions giving nothing asked, took 13.7 s, where one granted the same
// roles on each took 1.3 s.
func TestAChangeToMembersWalksEachLargeRoleOnceWhateverRolesItReachesOnEachScope(t *testing.T) {
	const l, a, g, o, s = 6, 50, 20, 20, 50
	const cond = `resource.id != "z"`
	asked := rbac.RoleDefinition{ID: "cluster.asked", ResourceTypes: []string{"cluster"}}
	for i := range a {
		asked.Permissions = append(asked.Permissions, rbac.Permission(fmt.Sprintf("cluster:a%03d", i)))
	}
	catalog := []rbac.RoleDefinition{asked}
	for i := range l {
		catalog = append(catalog, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.lister", i)), Permissions: []rbac.Permission{grantC}, ResourceTypes: []string{"cluster"}, GrantableRoles: []rbac.Role{asked.ID}})
	}
	// Each of more permissions than a grant of a lister asks: those giving them, and those giving
	// nothing asked.
	for i := range g {
		catalog = append(catalog, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.giving", i)), Permissions: append(slices.Clone(asked.Permissions), rbac.Permission(fmt.Sprintf("cluster:g%d_0", i)), rbac.Permission(fmt.Sprintf("cluster:g%d_1", i))), ResourceTypes: []string{"cluster"}})
	}
	for i := range o {
		odd := rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.odd", i)), ResourceTypes: []string{"cluster"}}
		for j := range a + 2 {
			odd.Permissions = append(odd.Permissions, rbac.Permission(fmt.Sprintf("cluster:odd%d_%d", i, j)))
		}
		catalog = append(catalog, odd)
	}
	h := grouped(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), catalog...) })
	ctx := t.Context()
	h.join(t, "dan", "bob")
	h.groups(t, "one", "many")
	root := rbac.TenantRoot("t1")
	// "plain" holds the roles giving what is asked, and "odd" those giving nothing asked too.
	var gs []rbac.Grant
	for _, id := range []string{"plain", "odd"} {
		gs = append(gs, grant(root, "group.members", rbac.User, id), grant(root, "cluster.admin", rbac.User, id))
		for _, role := range catalog[1+l:] {
			odd := strings.HasPrefix(string(role.ID), "cluster.odd")
			if odd && id == "plain" {
				continue
			}
			gr := grant(root, role.ID, rbac.User, id)
			gr.Condition = rbac.Condition{Expression: cond}
			if odd {
				gr.Condition = rbac.Condition{Expression: `resource.id != "odd"`}
			}
			gr.ExpiresAt = h.now.Add(3 * time.Hour)
			gs = append(gs, gr)
		}
	}
	// "one" holds the first lister on c0, and "many", on each of s clusters more, those of the bits
	// of its number, so few clusters hold the same.
	for i := range s + 1 {
		for j := range l {
			if i == 0 && j > 0 || i > 0 && (i+1)&(1<<j) == 0 {
				continue
			}
			gr := grant(rbac.Scope{Type: "cluster", ID: fmt.Sprint("c", i)}, catalog[1+j].ID, rbac.Group, "many")
			if i == 0 {
				gr.Principal.ID = "one"
			}
			gr.Condition = rbac.Condition{Expression: cond}
			gr.ExpiresAt = h.now.Add(time.Hour)
			gs = append(gs, gr)
		}
	}
	h.seed(t, gs...)
	entries := 0
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	adding := func(actor, group, id string) int {
		t.Helper()
		entries = 0
		if err := h.authz.ChangeMembers(ctx, h.as(t, actor), "t1", []rbac.Member{{Group: group, Principal: identity(id)}}, nil); err != nil {
			t.Fatal(err)
		}
		if err := h.authz.ChangeMembers(ctx, h.as(t, actor), "t1", nil, []rbac.Member{{Group: group, Principal: identity(id)}}); err != nil {
			t.Fatal(err)
		}
		return entries
	}
	plainOne, plainMany, oddOne, oddMany := adding("plain", "one", "dan"), adding("plain", "many", "bob"), adding("odd", "one", "dan"), adding("odd", "many", "bob")
	t.Logf("adding and removing a member read %d and %d entries by an actor holding roles giving what is asked, on one cluster and %d, and %d and %d by one holding %d more giving nothing asked",
		plainOne, plainMany, s, oddOne, oddMany, o)
	if more := (oddMany - oddOne) - (plainMany - plainOne); more >= s*a*o/4 {
		t.Errorf("adding and removing a member of a group granted other roles of %d on each of %d clusters read %d entries more by an actor holding %d more roles of %d permissions giving nothing asked",
			l, s, more, o, a+2)
	}
}

// Nor where only the roles giving nothing asked hold more permissions than asked, so the walk finds
// none of the roles it walks among those giving what each scope's roles ask: what it found is kept
// for each granted role whatever it found, as walking every asked permission costs no less. Kept
// only where it found roles to look up, adding a member to a group granted, on each of 1,000
// clusters, other roles of 10, each listing a role of 999 permissions, by an actor holding
// conditional grants of 300 roles giving those, and of 300 roles of 1,001 permissions giving
// nothing asked, took 3.8 s, against 1.5 s without those.
func TestAChangeToMembersWalksLargeRolesGivingNothingAskedOnceWhateverRolesItReachesOnEachScope(t *testing.T) {
	const l, a, g, o, s = 6, 50, 20, 20, 50
	const cond = `resource.id != "z"`
	asked := rbac.RoleDefinition{ID: "cluster.asked", ResourceTypes: []string{"cluster"}}
	for i := range a {
		asked.Permissions = append(asked.Permissions, rbac.Permission(fmt.Sprintf("cluster:a%03d", i)))
	}
	catalog := []rbac.RoleDefinition{asked}
	for i := range l {
		catalog = append(catalog, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.lister", i)), Permissions: []rbac.Permission{grantC}, ResourceTypes: []string{"cluster"}, GrantableRoles: []rbac.Role{asked.ID}})
	}
	// Each of more permissions than a grant of a lister asks: those giving them, and those giving
	// nothing asked.
	for i := range g {
		catalog = append(catalog, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.giving", i)), Permissions: slices.Clone(asked.Permissions), ResourceTypes: []string{"cluster"}})
	}
	for i := range o {
		odd := rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.odd", i)), ResourceTypes: []string{"cluster"}}
		for j := range a + 2 {
			odd.Permissions = append(odd.Permissions, rbac.Permission(fmt.Sprintf("cluster:odd%d_%d", i, j)))
		}
		catalog = append(catalog, odd)
	}
	h := grouped(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), catalog...) })
	ctx := t.Context()
	h.join(t, "dan", "bob")
	h.groups(t, "one", "many")
	root := rbac.TenantRoot("t1")
	// "plain" holds the roles giving what is asked, and "odd" those giving nothing asked too.
	var gs []rbac.Grant
	for _, id := range []string{"plain", "odd"} {
		gs = append(gs, grant(root, "group.members", rbac.User, id), grant(root, "cluster.admin", rbac.User, id))
		for _, role := range catalog[1+l:] {
			odd := strings.HasPrefix(string(role.ID), "cluster.odd")
			if odd && id == "plain" {
				continue
			}
			gr := grant(root, role.ID, rbac.User, id)
			gr.Condition = rbac.Condition{Expression: cond}
			if odd {
				gr.Condition = rbac.Condition{Expression: `resource.id != "odd"`}
			}
			gr.ExpiresAt = h.now.Add(3 * time.Hour)
			gs = append(gs, gr)
		}
	}
	// "one" holds the first lister on c0, and "many", on each of s clusters more, those of the bits
	// of its number, so few clusters hold the same.
	for i := range s + 1 {
		for j := range l {
			if i == 0 && j > 0 || i > 0 && (i+1)&(1<<j) == 0 {
				continue
			}
			gr := grant(rbac.Scope{Type: "cluster", ID: fmt.Sprint("c", i)}, catalog[1+j].ID, rbac.Group, "many")
			if i == 0 {
				gr.Principal.ID = "one"
			}
			gr.Condition = rbac.Condition{Expression: cond}
			gr.ExpiresAt = h.now.Add(time.Hour)
			gs = append(gs, gr)
		}
	}
	h.seed(t, gs...)
	entries := 0
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	adding := func(actor, group, id string) int {
		t.Helper()
		entries = 0
		if err := h.authz.ChangeMembers(ctx, h.as(t, actor), "t1", []rbac.Member{{Group: group, Principal: identity(id)}}, nil); err != nil {
			t.Fatal(err)
		}
		if err := h.authz.ChangeMembers(ctx, h.as(t, actor), "t1", nil, []rbac.Member{{Group: group, Principal: identity(id)}}); err != nil {
			t.Fatal(err)
		}
		return entries
	}
	plainOne, plainMany, oddOne, oddMany := adding("plain", "one", "dan"), adding("plain", "many", "bob"), adding("odd", "one", "dan"), adding("odd", "many", "bob")
	t.Logf("adding and removing a member read %d and %d entries by an actor holding roles giving what is asked, on one cluster and %d, and %d and %d by one holding %d more giving nothing asked",
		plainOne, plainMany, s, oddOne, oddMany, o)
	// Each scope asks each of those whether it gives the first permission asked, where nothing was
	// kept: an entry for each scope and role.
	if more := (oddMany - oddOne) - (plainMany - plainOne); more >= s*o/2 {
		t.Errorf("adding and removing a member of a group granted other roles of %d on each of %d clusters read %d entries more by an actor holding %d more roles of %d permissions giving nothing asked",
			l, s, more, o, a+2)
	}
}

// Nor does it look up each permission asked among the roles giving it, for each scope it reaches
// where the roles granted there are each its own, while a role of the actor's grants giving
// nothing asked is left to find: each role is asked about what is asked where it gives fewer.
// Adding a member to a group granted a role of its own on each of 200 clusters, each listing the
// same, by an actor holding conditional grants of 300 roles giving one permission each, took 2.8 s,
// where one granted the same role on each took 0.6 s.
func TestAChangeToMembersAsksEachRoleWhatEachScopesRoleAsksWhereItGivesFewer(t *testing.T) {
	const r, p, o, s = 20, 100, 20, 50
	const cond = `resource.id != "z"`
	listed := rbac.RoleDefinition{ID: "cluster.listed", ResourceTypes: []string{"cluster"}}
	for i := range p {
		listed.Permissions = append(listed.Permissions, rbac.Permission(fmt.Sprintf("cluster:p%03d", i)))
	}
	catalog := []rbac.RoleDefinition{listed}
	for i := range s + 1 {
		catalog = append(catalog, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.lister", i)), Permissions: []rbac.Permission{grantC}, ResourceTypes: []string{"cluster"}, GrantableRoles: []rbac.Role{listed.ID}})
	}
	var held []rbac.RoleDefinition
	for i := range r {
		held = append(held, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.giving", i)), Permissions: listed.Permissions, ResourceTypes: []string{"cluster"}})
	}
	for i := range o {
		held = append(held, rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.odd", i)), Permissions: []rbac.Permission{rbac.Permission(fmt.Sprintf("cluster:odd%d", i))}, ResourceTypes: []string{"cluster"}})
	}
	h := grouped(t, func(c *rbac.Config) { c.Catalog = append(append(slices.Clone(c.Catalog), catalog...), held...) })
	ctx := t.Context()
	mgr := h.as(t, "mgr")
	h.join(t, "dan", "bob")
	h.groups(t, "one", "many")
	root := rbac.TenantRoot("t1")
	gs := []rbac.Grant{grant(root, "group.members", rbac.User, "mgr"), grant(root, "cluster.admin", rbac.User, "mgr")}
	for _, role := range held {
		g := grant(root, role.ID, rbac.User, "mgr")
		g.Condition = rbac.Condition{Expression: cond}
		g.ExpiresAt = h.now.Add(3 * time.Hour)
		gs = append(gs, g)
	}
	for i := range s + 1 {
		g := grant(rbac.Scope{Type: "cluster", ID: fmt.Sprint("c", i)}, catalog[1+i].ID, rbac.Group, "many")
		if i == 0 {
			g.Principal.ID = "one"
		}
		g.Condition = rbac.Condition{Expression: cond}
		g.ExpiresAt = h.now.Add(time.Hour)
		gs = append(gs, g)
	}
	h.seed(t, gs...)
	entries := 0
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	adding := func(group, id string) int {
		t.Helper()
		entries = 0
		if err := h.authz.ChangeMembers(ctx, mgr, "t1", []rbac.Member{{Group: group, Principal: identity(id)}}, nil); err != nil {
			t.Fatal(err)
		}
		return entries
	}
	one, many := adding("one", "dan"), adding("many", "bob")
	t.Logf("read %d entries adding a member to a group granted a role on one cluster, and %d to one granted a role of its own on each of %d", one, many, s)
	if many-one >= 4*s*p {
		t.Errorf("adding a member to a group granted a role on one cluster read %d entries of roles and what the constraints answered, and %d to one granted a role of its own, each listing a role of %d permissions, on each of %d, by an actor holding conditional grants of %d roles giving them and of %d giving nothing asked, ending after",
			one, many, p, s, r, o)
	}
}

// Nor does a change granting many roles find what deciding each asks before it needs to: one
// granting 200 roles, each listing 64 of 1,000 permissions, by an actor holding a conditional grant
// of a role giving one of what the first asks, found what all of them asked to find that, and took
// six times as long.
func TestAChangeFindsWhatEachRoleItGrantsAsksOnlyAsItNeedsIt(t *testing.T) {
	const n, l, p = 40, 8, 100
	big := rbac.RoleDefinition{ID: "cluster.big", ResourceTypes: []string{"cluster"}, Permissions: []rbac.Permission{view, login}}
	for i := range p {
		big.Permissions = append(big.Permissions, rbac.Permission(fmt.Sprintf("cluster:p%03d", i)))
	}
	h := setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), big) })
	ctx := t.Context()
	root := rbac.TenantRoot("t1")
	h.seed(t, grant(root, big.ID, rbac.User, "manager"), grant(root, "cluster.admin", rbac.User, "manager"))
	manager := h.as(t, "manager")
	h.as(t, "dan")
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{
			`INSERT INTO rbac_roles (tenant, id, permissions, resource_types)
			SELECT 't1', 'custom.l' || i, $2, '{cluster}' FROM generate_series(1, $1::int) AS i`,
			[]any{l, big.Permissions},
		},
		// Each listing them all, its first permission one the actor's conditional grant's role
		// doesn't give.
		{
			`INSERT INTO rbac_roles (tenant, id, permissions, resource_types, privileged, grantable_roles)
			SELECT 't1', 'custom.r' || j, '{cluster:view,cluster:grant}', '{cluster}', true, ARRAY(SELECT 'custom.l' || i FROM generate_series(1, $1::int) AS i)
			FROM generate_series(1, $2::int) AS j`,
			[]any{l, n},
		},
		{`INSERT INTO rbac_roles (tenant, id, permissions, resource_types) VALUES ('t1', 'custom.x', '{cluster:p001}', '{cluster}')`, nil},
	} {
		if _, err := h.pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	entries := 0
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	granting := func() int {
		t.Helper()
		var bs []rbac.Binding
		for j := 1; j <= n; j++ {
			bs = append(bs, rbac.Binding{Role: rbac.Role(fmt.Sprint("custom.r", j)), Principal: identity("dan"), Condition: rbac.Condition{Expression: "request.attributes.k == 1"}, ExpiresAt: h.now.Add(2 * time.Hour)})
		}
		entries = 0
		if err := h.authz.Apply(ctx, manager, cluster, rbac.Change{Grant: bs}); err != nil {
			t.Fatal(err)
		}
		read := entries
		if err := h.authz.Apply(ctx, manager, cluster, rbac.Change{Revoke: bs}); err != nil {
			t.Fatal(err)
		}
		return read
	}
	without := granting()
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition, expires_at)
		VALUES ('t1', 'tenant', 't1', 'user', 'manager', 'custom.x', 'request.attributes.n == 1', $1)`, h.now.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	with := granting()
	t.Logf("read %d entries granting %d roles, and %d beside a conditional grant of a role giving what the first asks", without, n, with)
	if with-without >= n*l*p/4 {
		t.Errorf("granting %d roles, each listing %d roles of %d permissions, read %d entries of roles and what the constraints answered, and %d beside a conditional grant of a role giving what the first asks, ending after",
			n, l, p, without, with)
	}
}

// Nor does a deny binding the actor have it read, for each scope a change reaches, every permission
// of each role it holds, to index the deny by them: one listing a permission none of them gives,
// on the tenant, had adding a member to a group granted a role on 200 clusters, by a manager
// holding 100 roles of 1,000 permissions, read all of them for each, twice, 15.3 s, where one
// without the deny took 0.2 s.
func TestAChangeToMembersReadsTheActorsRolesOnceWhateverScopesItReachesBesideADeny(t *testing.T) {
	const r, p, s = 20, 100, 50
	five := rbac.RoleDefinition{ID: "cluster.five", Permissions: []rbac.Permission{view, login}, ResourceTypes: []string{"cluster"}}
	catalog := []rbac.RoleDefinition{five}
	for i := range r {
		wide := rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.wide", i)), ResourceTypes: []string{"cluster"}}
		for j := range p {
			wide.Permissions = append(wide.Permissions, rbac.Permission(fmt.Sprintf("cluster:p%d_%d", i, j)))
		}
		catalog = append(catalog, wide)
	}
	// Enough permissions that deciding them indexes the denies (listDenies).
	catalog[0].Permissions = append(catalog[0].Permissions, catalog[1].Permissions[:3]...)
	// Binding it by name, or as one of the tenant's members.
	for _, binding := range []string{"user:mgr", "members:t1"} {
		t.Run(binding, func(t *testing.T) {
			h := grouped(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), catalog...) })
			ctx := t.Context()
			mgr := h.as(t, "mgr")
			h.join(t, "dan", "bob")
			h.groups(t, "one", "many")
			root := rbac.TenantRoot("t1")
			gs := []rbac.Grant{grant(root, "group.members", rbac.User, "mgr"), grant(root, "cluster.admin", rbac.User, "mgr")}
			for _, role := range catalog[1:] {
				gs = append(gs, grant(root, role.ID, rbac.User, "mgr"))
			}
			for i := range s + 1 {
				g := grant(rbac.Scope{Type: "cluster", ID: fmt.Sprint("c", i)}, five.ID, rbac.Group, "many")
				if i == 0 {
					g.Principal.ID = "one"
				}
				gs = append(gs, g)
			}
			h.seed(t, gs...)
			if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, permissions)
			VALUES ('t1', 'tenant', 't1', 'd', $1, '{cluster:zz}')`, []string{binding}); err != nil {
				t.Fatal(err)
			}
			entries := 0
			rbac.SetReadingEntries(t, func(k int) { entries += k })
			adding := func(group, id string) int {
				t.Helper()
				entries = 0
				if err := h.authz.ChangeMembers(ctx, mgr, "t1", []rbac.Member{{Group: group, Principal: identity(id)}}, nil); err != nil {
					t.Fatal(err)
				}
				return entries
			}
			one, many := adding("one", "dan"), adding("many", "bob")
			t.Logf("read %d entries adding a member to a group granted a role on one cluster, and %d to one granted it on %d", one, many, s)
			if many-one >= s*r*p {
				t.Errorf("adding a member to a group granted a role on one cluster read %d entries of roles and what the constraints answered, and %d to one granted it on %d, by an actor holding %d roles of %d permissions beside a deny binding %s",
					one, many, s, r, p, binding)
			}
		})
	}
}

// Nor does SetRole, widening a role granted on many scopes, each with a deny binding the actor: it
// read every permission of each role the actor held for each scope, and widening one granted on
// 200 clusters, by an admin holding 100 roles of 1,000 permissions, took 15.9 s, where one without
// the denies took 0.2 s.
func TestSetRoleReadsTheActorsRolesOnceWhateverScopesItsGrantsAreOnBesideDenies(t *testing.T) {
	const r, p, s = 20, 100, 50
	var catalog []rbac.RoleDefinition
	for i := range r {
		wide := rbac.RoleDefinition{ID: rbac.Role(fmt.Sprint("cluster.wide", i)), ResourceTypes: []string{"cluster"}}
		for j := range p {
			wide.Permissions = append(wide.Permissions, rbac.Permission(fmt.Sprintf("cluster:p%d_%d", i, j)))
		}
		catalog = append(catalog, wide)
	}
	h := setup(t, func(c *rbac.Config) { c.Catalog = append(slices.Clone(c.Catalog), catalog...) })
	ctx := t.Context()
	admin := roleAdmin(t, h)
	root := rbac.TenantRoot("t1")
	var gs []rbac.Grant
	for _, role := range catalog {
		gs = append(gs, grant(root, role.ID, rbac.User, "admin"))
	}
	h.seed(t, gs...)
	x := rbac.RoleDefinition{ID: "custom.x", Name: "x", Permissions: []rbac.Permission{view, login, "cluster:p0_1", "cluster:p0_2"}, ResourceTypes: []string{"cluster"}}
	if err := h.authz.SetRole(ctx, admin, "t1", x); err != nil {
		t.Fatal(err)
	}
	// Granted on one cluster, then on s more, each with a deny binding the admin of what none of
	// its roles gives.
	on := func(from, to int) {
		t.Helper()
		for _, q := range []string{
			`INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role)
			SELECT 't1', 'cluster', 'k' || i, 'user', 'dan', 'custom.x' FROM generate_series($1::int, $2) AS i`,
			`INSERT INTO rbac_denies (tenant, scope_type, scope_id, id, principals, permissions)
			SELECT 't1', 'cluster', 'k' || i, 'd', '{user:admin}', '{cluster:zz}' FROM generate_series($1::int, $2) AS i`,
		} {
			if _, err := h.pool.Exec(ctx, q, from, to); err != nil {
				t.Fatal(err)
			}
		}
	}
	entries := 0
	rbac.SetReadingEntries(t, func(k int) { entries += k })
	widening := func(p rbac.Permission) int {
		t.Helper()
		x.Permissions = append(x.Permissions, p)
		entries = 0
		if err := h.authz.SetRole(ctx, admin, "t1", x); err != nil {
			t.Fatal(err)
		}
		return entries
	}
	on(0, 0)
	one := widening("cluster:p0_3")
	on(1, s)
	many := widening("cluster:p0_4")
	t.Logf("read %d entries widening a role granted on one cluster, and %d granted on %d more", one, many, s)
	if many-one >= s*r*p {
		t.Errorf("widening a role granted on one cluster read %d entries of roles and what the constraints answered, and %d granted on %d more, each with a deny binding the actor, by one holding %d roles of %d permissions",
			one, many, s, r, p)
	}
}

// A change reads each condition it decides by once, before its transaction, not again under its
// locks: a grant's condition never changes, as changing it stores a new grant. An actor whose power
// to change grants is 2,000 conditional grants decides by all of them, and read them again in the
// transaction, twice the pages Authorize of that power reads. Its grants decide as before: under
// the condition one of them has, it may grant a role it holds under it, and under another, nothing.
func TestAChangeReadsTheConditionsItDecidesByOnce(t *testing.T) {
	const n = 2000
	h := setup(t)
	ctx := t.Context()
	ann := h.as(t, "ann")
	h.as(t, "bob")
	h.as(t, "dan")
	held := `resource.id == "c1"`
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_grants (tenant, scope_type, scope_id, principal_kind, principal_id, role, condition)
		SELECT 't1', 'cluster', 'c1', 'user', 'ann', 'cluster.admin', CASE WHEN i = 1 THEN $2 ELSE 'resource.id == "z' || i || '"' END
		FROM generate_series(1, $1) AS i`, n, held); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `ANALYZE rbac_grants`); err != nil {
		t.Fatal(err)
	}
	for _, plans := range []string{"force_custom_plan", "force_generic_plan"} {
		var checked int64
		pages, conditions := changeReads(t, h, plans,
			func(a *rbac.Authorizer) error { return a.Apply(ctx, ann, cluster, grantTo("dan", held)) },
			func(a *rbac.Authorizer, tx pgx.Tx) error {
				start := pagesRead(ctx, t, tx, "rbac_grants")
				if err := a.Authorize(ctx, ann, grantC, cluster); err != nil {
					return err
				}
				checked = pagesRead(ctx, t, tx, "rbac_grants") - start
				return a.Apply(ctx, ann, cluster, grantTo("bob", held))
			})
		applied := pages - checked
		if conditions != 2*n || applied > checked*3/2 {
			t.Errorf("under %s, Apply read %d pages of grants, Authorize %d, and the two %d conditions", plans, applied, checked, conditions)
		}
	}
	if err := h.authz.Apply(ctx, ann, cluster, grantTo("bob", `resource.id == "c2"`)); !errors.Is(err, rbac.ErrDenied) {
		t.Errorf("Apply under a condition none of the actor's grants allows the change by: %v", err)
	}
}

// A change whose read of the conditions it decides by fails, as where its context is canceled once
// the actor's grants are read, returns why: the actor holding its power only under a condition,
// left giving nothing by the failed read, Apply refused the change as one the actor may not make,
// which a host audits as a refusal, and Grantable listed nothing, as for an actor who may grant none.
func TestAChangeWhoseConditionsCantBeReadReturnsWhy(t *testing.T) {
	h := setup(t)
	ann := h.as(t, "ann")
	h.as(t, "bob")
	onC1 := `resource.id == "c1"`
	g := grant(cluster.Scope(), "cluster.admin", rbac.User, "ann")
	g.Condition = rbac.Condition{Expression: onC1}
	h.seed(t, g)
	canceled := func() context.Context {
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		rbac.SetReadingRoles(t, cancel)
		return ctx
	}
	if err := h.authz.Apply(canceled(), ann, cluster, grantTo("bob", onC1)); !errors.Is(err, context.Canceled) {
		t.Errorf("Apply: %v", err)
	}
	if roles, err := h.authz.Grantable(canceled(), ann, cluster); !errors.Is(err, context.Canceled) {
		t.Errorf("Grantable: %v, %d roles", err, len(roles))
	}
	rbac.SetReadingRoles(t, func() {})
	if err := h.authz.Apply(t.Context(), ann, cluster, grantTo("bob", onC1)); err != nil {
		t.Errorf("Apply with its conditions read: %v", err)
	}
}

// A change granting a role to many, each until its own time, under a condition the actor's power
// is held by, decides it once beside unread conditional grants of a role giving nothing it asks
// ending between theirs: each one's end standing in for it split the change into a decision for
// each grant, each walking every role the role lists, seven times the time reading the conditions
// took.
func TestAChangeDecidesARoleOnceBesideUnreadGrantsEndingBetweenItsGrants(t *testing.T) {
	const n = 16
	h := setup(t)
	ctx := t.Context()
	ann := h.as(t, "ann")
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_roles (tenant, id, permissions, resource_types, grantable_roles)
		SELECT 't1', 'custom.r' || i, '{cluster:grant,cluster:view,cluster:login}'::text[], '{cluster}'::text[],
		  ARRAY(SELECT 'custom.r' || j FROM generate_series(1, 8) AS j)
		FROM generate_series(1, 8) AS i
		UNION ALL SELECT 't1', 'custom.big', '{cluster:grant,cluster:view}', '{cluster}', ARRAY(SELECT 'custom.r' || j FROM generate_series(1, 8) AS j)
		UNION ALL SELECT 't1', 'custom.root', '{cluster:root}', '{cluster}', '{}'`); err != nil {
		t.Fatal(err)
	}
	always := rbac.Condition{Expression: `request.time > timestamp("2000-01-01T00:00:00Z")`}
	admin := grant(cluster.Scope(), "cluster.admin", rbac.User, "ann")
	admin.Condition = always
	grants := []rbac.Grant{admin}
	for i := range n {
		g := grant(cluster.Scope(), "custom.root", rbac.User, "ann")
		g.Condition = rbac.Condition{Expression: fmt.Sprintf(`resource.id == "z%d"`, i)}
		g.ExpiresAt = h.now.Add(time.Duration(10*i+5) * time.Minute)
		grants = append(grants, g)
	}
	h.seed(t, grants...)
	change := func(ids ...string) rbac.Change {
		var c rbac.Change
		for k, id := range ids {
			h.as(t, id)
			end := h.now.Add(time.Duration(10*k+1) * time.Minute)
			c.Grant = append(c.Grant, rbac.Binding{Role: "custom.big", Principal: identity(id), Condition: always, ExpiresAt: end})
		}
		return c
	}
	var ids []string
	for k := range n {
		ids = append(ids, fmt.Sprintf("u%d", k))
	}
	one, many := change("v"), change(ids...)
	checks := 0
	rbac.SetCheckingRole(t, func() { checks++ })
	if err := h.authz.Apply(ctx, ann, cluster, one); err != nil {
		t.Fatal(err)
	}
	once := checks
	checks = 0
	if err := h.authz.Apply(ctx, ann, cluster, many); err != nil {
		t.Fatal(err)
	}
	if checks != once {
		t.Errorf("granting %d, each until its own time, checked %d roles, where granting one checked %d", n, checks, once)
	}
}

// A change granting a role to many, each until a time before the one before it, beside unread
// grants of a role giving what it asks ending between theirs, reads their conditions in as many
// statements as granting one does.
func TestAChangeReadsTheConditionsOfGrantsEndingBetweenItsGrantsAtOnce(t *testing.T) {
	const n = 16
	h := setup(t)
	ctx := t.Context()
	ann := h.as(t, "ann")
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_roles (tenant, id, permissions, resource_types) VALUES ('t1', 'custom.view', '{cluster:view}', '{cluster}')`); err != nil {
		t.Fatal(err)
	}
	always := rbac.Condition{Expression: `request.time > timestamp("2000-01-01T00:00:00Z")`}
	admin := grant(cluster.Scope(), "cluster.admin", rbac.User, "ann")
	admin.Condition = always
	grants := []rbac.Grant{admin}
	for i := range n {
		g := grant(cluster.Scope(), "custom.view", rbac.User, "ann")
		g.Condition = rbac.Condition{Expression: fmt.Sprintf(`resource.id == "z%d"`, i)}
		g.ExpiresAt = h.now.Add(time.Duration(10*i+5) * time.Minute)
		grants = append(grants, g)
	}
	h.seed(t, grants...)
	change := func(ids ...string) rbac.Change {
		var c rbac.Change
		for k, id := range ids {
			h.as(t, id)
			end := h.now.Add(time.Duration(10*(len(ids)-k)+1) * time.Minute)
			c.Grant = append(c.Grant, rbac.Binding{Role: "cluster.login", Principal: identity(id), Condition: always, ExpiresAt: end})
		}
		return c
	}
	var ids []string
	for k := range n {
		ids = append(ids, fmt.Sprintf("u%d", k))
	}
	reads := func(c rbac.Change) int {
		tx, err := h.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		counting := countingPages(t, tx)
		if err := h.authz.WithTx(counting).Apply(ctx, ann, cluster, c); err != nil {
			t.Fatal(err)
		}
		read := 0
		for _, sql := range counting.sqls {
			if strings.HasPrefix(sql, "SELECT g.condition") {
				read++
			}
		}
		return read
	}
	if one, many := reads(change("v")), reads(change(ids...)); many != one {
		t.Errorf("granting %d, each until a time before the one before it, read conditions in %d statements, where granting one read them in %d", n, many, one)
	}
}

// Every change deciding by the actor's conditions returns the error of a read of them that failed,
// as Apply does, not a refusal OnRefused is told of: where the actor holds the power only through
// them, deleting roles, setting denies and managing groups and their members; and where it has
// power of its own besides, a change needing what they give, and Grantable.
func TestEveryChangeWhoseConditionsCantBeReadReturnsWhy(t *testing.T) {
	always := rbac.Condition{Expression: `request.time > timestamp("2000-01-01T00:00:00Z")`}
	guard := rbac.RoleDefinition{ID: "cluster.guard", Permissions: []rbac.Permission{rbac.DenyPermission("cluster")}, ResourceTypes: []string{"cluster"}}
	granter := rbac.RoleDefinition{ID: "cluster.granter", Permissions: []rbac.Permission{grantC}, ResourceTypes: []string{"cluster"}, GrantableRoles: []rbac.Role{"cluster.login"}}
	var refused []rbac.Refusal
	h := grouped(t, func(c *rbac.Config) {
		c.Catalog = append(slices.Clone(c.Catalog), guard, granter)
		c.OnRefused = func(_ context.Context, r rbac.Refusal) { refused = append(refused, r) }
	})
	ctx := t.Context()
	under := func(g rbac.Grant) rbac.Grant { g.Condition = always; return g }
	tenant := rbac.TenantRoot("t1")
	h.seed(t, under(grant(tenant, "tenant.roles", rbac.User, "ann")), under(grant(cluster.Scope(), "cluster.guard", rbac.User, "ann")),
		under(grant(tenant, "tenant.groups", rbac.User, "ann")), under(grant(tenant, "group.members", rbac.User, "ann")),
		grant(cluster.Scope(), "cluster.granter", rbac.User, "pat"), under(grant(cluster.Scope(), "cluster.admin", rbac.User, "pat")))
	ann, pat := h.as(t, "ann"), h.as(t, "pat")
	h.join(t, "u")
	if err := h.authz.ImportGroups(ctx, host, "t1", []rbac.GroupDefinition{{ID: "devs"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `INSERT INTO rbac_roles (tenant, id, permissions, resource_types) VALUES ('t1', 'custom.x', '{cluster:view}', '{cluster}')`); err != nil {
		t.Fatal(err)
	}
	sudo := rbac.Change{Grant: []rbac.Binding{{Role: "cluster.sudo", Principal: identity("u"), Condition: always}}}
	changes := []struct {
		name string
		f    func(context.Context) error
	}{
		{"DeleteRole", func(ctx context.Context) error { return h.authz.DeleteRole(ctx, ann, "t1", "custom.x") }},
		{"SetDeny", func(ctx context.Context) error {
			return h.authz.SetDeny(ctx, ann, cluster, rbac.Deny{ID: "d1", Principals: []rbac.Principal{identity("u")}, Permissions: []rbac.Permission{root}})
		}},
		{"SetGroup", func(ctx context.Context) error {
			return h.authz.SetGroup(ctx, ann, "t1", rbac.GroupDefinition{ID: "devs", Name: "renamed"})
		}},
		{"ChangeMembers", func(ctx context.Context) error {
			return h.authz.ChangeMembers(ctx, ann, "t1", []rbac.Member{{Group: "devs", Principal: identity("u")}}, nil)
		}},
		{"Apply by power of its own", func(ctx context.Context) error { return h.authz.Apply(ctx, pat, cluster, sudo) }},
		{"Grantable by power of its own", func(ctx context.Context) error {
			_, err := h.authz.Grantable(ctx, pat, cluster)
			return err
		}},
	}
	for _, c := range changes {
		canceled, cancel := context.WithCancel(ctx)
		rbac.SetReadingRoles(t, cancel)
		refused = nil
		if err := c.f(canceled); !errors.Is(err, context.Canceled) || len(refused) > 0 {
			t.Errorf("%s: %v, refusals told %v", c.name, err, refused)
		}
		cancel()
	}
	rbac.SetReadingRoles(t, func() {})
	for _, c := range changes {
		if err := c.f(ctx); err != nil {
			t.Errorf("%s with its conditions read: %v", c.name, err)
		}
	}
}

// A change whose actor's power is held by a conditional grant replaced between the statement
// reading its grants and the one reading the condition, as a change extending it replaces it, was
// refused as if the actor lacked the power, which no moment had it lack: it is refused as a race,
// which a retry settles, as it does for one revoked for good. Grantable reads the grant again, as
// its replacement.
func TestAChangeWhoseActorsConditionalGrantIsReplacedAsItReadsItIsAConflict(t *testing.T) {
	for _, forGood := range []bool{false, true} {
		t.Run(fmt.Sprintf("forGood=%t", forGood), func(t *testing.T) {
			h := setup(t)
			ctx := t.Context()
			g := grant(cluster.Scope(), "cluster.admin", rbac.User, "ann")
			g.Condition = rbac.Condition{Expression: `request.time > timestamp("2000-01-01T00:00:00Z")`}
			h.seed(t, g, grant(cluster.Scope(), "cluster.login", rbac.User, "ann"))
			ann := h.as(t, "ann")
			h.as(t, "bob")
			login := rbac.Change{Grant: []rbac.Binding{{Role: "cluster.login", Principal: identity("bob")}}}
			ran := replacing(t, h, "ann", "cluster.admin", forGood, 0)
			if err := h.authz.Apply(ctx, ann, cluster, login); !*ran || !errors.Is(err, rbac.ErrConflict) || errors.Is(err, rbac.ErrDenied) {
				t.Fatalf("Apply: %v", err)
			}
			rbac.SetReadingRoles(t, func() {})
			if err := h.authz.Apply(ctx, ann, cluster, login); (err == nil) != !forGood {
				t.Errorf("Apply again: %v", err)
			}
			ran = replacing(t, h, "ann", "cluster.admin", forGood, 0)
			roles, err := h.authz.Grantable(ctx, ann, cluster)
			if err != nil || !*ran || (len(roles) > 0) != !forGood {
				t.Errorf("Grantable = %d roles, %v", len(roles), err)
			}
		})
	}
}
