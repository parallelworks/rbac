# Architecture

How the package is put together: what it stores, how a check, a change and a list each run, how
groups, labels and policies combine, and how history is kept. The [README](../README.md) is the
guide to using it; this is the map of how it works, for reviewers and contributors. Each diagram
names the functions and tables it shows, so it can be checked against the code.

- [Context](#context)
- [Inside the package](#inside-the-package)
- [Data model](#data-model)
- [Principals, groups and keys](#principals-groups-and-keys)
- [Resources, scopes and paths](#resources-scopes-and-paths)
- [A check](#a-check)
- [A change](#a-change)
- [Lists and searches](#lists-and-searches)
- [Labels and exclusive values](#labels-and-exclusive-values)
- [Transactions and locks](#transactions-and-locks)
- [History, export and AsOf](#history-export-and-asof)
- [Database roles](#database-roles)
- [Bounds](#bounds)

## Context

The package is a Go library that a host application links. It keeps everything in PostgreSQL, in
tables prefixed `rbac_` in one schema, and asks the host only through the hooks in `Config` and
the `crypto.Signer` an export is given. It runs no server and holds no state between calls but
compiled conditions.

```mermaid
flowchart LR
    subgraph host["Host application"]
        code["Request handlers"]
        hooks["Config hooks:<br/>ValidateGrant, Constraints,<br/>ResourceOf, OnChange, OnRefused, Now"]
        own[("Host's own tables<br/>with a path column")]
        store[("Write-once audit store")]
        signer["crypto.Signer"]
    end
    subgraph lib["rbac.Authorizer"]
        api["Checks, lists, changes,<br/>history and export"]
    end
    subgraph pg["PostgreSQL schema"]
        tables[("rbac_grants, rbac_roles, rbac_denies,<br/>rbac_eligibilities, rbac_memberships,<br/>rbac_groups, rbac_members")]
        history[("rbac_history")]
        triggers["Triggers: rbac_record,<br/>append-only, no truncate"]
        fn["rbac_group_members,<br/>rbac_tenant_keys,<br/>rbac_text_array,<br/>rbac_changes_grants"]
    end
    code -->|"Authorize, Filter, Apply, ..."| api
    api -->|"asks"| hooks
    api -->|"SQL"| tables
    tables -->|"every write"| triggers
    triggers --> history
    code -->|"query with Filter's predicate"| own
    own -.->|"same statement reads"| tables
    api -->|"Export, signed by"| signer
    code -->|"keeps Export's records<br/>and checkpoints"| store
```

- **One database, one transaction.** A change runs in a transaction of its own, or under
  `WithTx` in a savepoint of the host's, so the host can create a resource and its creator's grant
  together.
- **The host owns identity and resources.** It says who a subject is (`Subject`) and what a
  resource is, with its ancestors and attributes (`Resource`). The package stores only grants,
  eligibilities, roles, denies, memberships and groups, and their history, keyed by the ids the
  host gives.
- **The host decides who may hold what.** `ValidateGrant` is asked about every grant and
  eligibility a change makes, and every place in a group, which gives what the group holds.
  `Constraints` remove permissions above anything a tenant grants. The host's own writes,
  `Import`, `ImportGroups`, `ImportMembers`, `SetMemberships` and the host's deletes, skip the
  checks made of an actor, but `Import` and `ImportMembers` still ask `ValidateGrant` about what
  they give.

## Inside the package

```mermaid
flowchart TB
    subgraph entry["Entry points"]
        checks["Checks<br/>Authorize, Explain, Permissions, Holding<br/>authorize.go, labels.go"]
        lists["Lists<br/>Filter, Reachable, Holders, Grantable,<br/>Grants, Denies, Eligibilities<br/>authorize.go, apply.go, deny.go, eligible.go"]
        changes["Changes<br/>Apply, Import, Delete*, SetRole, SetDeny,<br/>SetEligibility, Activate, Deactivate, SetMemberships,<br/>SetGroup, ImportGroups, ChangeMembers, ImportMembers<br/>apply.go, roles.go, deny.go, eligible.go, membership.go"]
        audit["History<br/>History, Export, VerifyChain,<br/>PruneHistory, AsOf<br/>history.go, chain.go, asof.go"]
    end
    subgraph core["Shared machinery"]
        keys["Keys of a subject<br/>keysSQL, countedKeys"]
        expand["Groups' members<br/>insideSQL, rbac_group_members"]
        held["Grants, denies and roles in one statement<br/>heldOrDenied"]
        policy["Policies<br/>constraints, denies, conditions (CEL)<br/>deny.go, condition.go, attributes.go"]
        labels["Labels and exclusive values<br/>labels.go, exclusive.go"]
        authority["Authority to change<br/>authorityOn, hand-on rules, standing<br/>apply.go"]
        catalog["Catalog<br/>built-in roles, permissions, types<br/>catalog.go"]
        locks["Locks and transactions<br/>lock, lockAll, lockExclusive, begin<br/>apply.go, exclusive.go"]
    end
    checks --> held --> keys
    checks --> policy
    checks --> labels
    lists --> keys
    lists --> expand
    lists --> labels
    changes --> authority --> held
    changes --> expand
    changes --> locks
    changes --> labels
    held --> catalog
    authority --> catalog
    audit --> locks
```

## Data model

Every row is a tenant's, by its `tenant` column: nothing is shared between tenants, and a tenant
is deleted with `DeleteTenant`. A scope is `type:id`, as `scope_type` and `scope_id`, with the
generated column `scope`. A principal is `kind:id`, as `principal_kind` and `principal_id`, with
the generated column `principal`.

```mermaid
erDiagram
    rbac_grants {
        uuid id PK
        text tenant
        text scope "type:id"
        text principal "kind:id"
        text role "built-in, or custom.*"
        text source "empty, activation, or the host's"
        timestamptz expires_at
        text condition "CEL, or empty"
        bool conditional
        text activated_through "an activation's eligibility's principal"
        bigint eligibility_id "an activation's eligibility"
        text note
    }
    rbac_roles {
        text tenant PK
        text id PK "custom.*"
        text[] permissions
        text[] resource_types
        bool privileged
        bool public
        text[] grantable_roles
    }
    rbac_denies {
        text tenant PK
        text scope PK
        text id PK
        text[] principals
        text[] exempt
        text[] permissions "type:verb or type:*"
        text condition
    }
    rbac_eligibilities {
        bigint id PK
        text tenant
        text scope
        text principal "an identity or a group"
        text role
        bigint max_seconds
        timestamptz expires_at
        text requires "CEL"
        text[] approvers
    }
    rbac_memberships {
        text tenant PK
        text principal PK "an identity"
        bool guest
        bool suspended
        text source
        timestamptz expires_at
    }
    rbac_groups {
        text tenant PK
        text id PK
        text source "the host's own, or empty"
    }
    rbac_members {
        text tenant PK
        text group_id PK
        text principal PK "an identity or a group"
        text source PK
        timestamptz expires_at
    }
    rbac_history {
        bigint id PK
        xid8 txid
        bigint cluster "the cluster that wrote it, system_identifier"
        timestamptz effective_at
        text tenant
        text entity
        text key
        text op "create, update, delete, expire, baseline, prune, commit"
        jsonb before
        jsonb after
        text actor
        text how
    }
    rbac_expired {
        bigint id PK
        timestamptz until "a time DeleteExpired deleted by"
    }
    rbac_roles ||--o{ rbac_grants : "a custom role's grants"
    rbac_roles ||--o{ rbac_eligibilities : "a custom role's eligibilities"
    rbac_eligibilities |o--o{ rbac_grants : "activations made through it"
    rbac_groups ||--o{ rbac_members : "members, cascading"
    rbac_groups ||--o{ rbac_members : "nested as a member"
    rbac_memberships ||--o{ rbac_members : "an identity's places"
    rbac_groups ||--o{ rbac_grants : "granted to"
    rbac_grants ||--o{ rbac_history : "recorded"
    rbac_members ||--o{ rbac_history : "recorded"
    rbac_expired ||--o{ rbac_history : "recorded, in no tenant"
```

- **Built-in roles are not stored.** They are the host's `Config.Catalog`, so a deploy changes
  them for every tenant at once. Custom roles are a tenant's own, prefixed `custom.`, and give
  only permissions and types the catalog has. A read derives each as the catalog has it now
  (`current`), privileged by whether its types are those each of its permissions is unprivileged
  on, sets of the catalog's types built once (`unprivilegedOn`), so a role of 1,000 permissions for
  50 types costs 1,000 lookups: each permission looked up with each type, twice, deriving a
  tenant's 300 such roles took 640 ms. A check, `Activate` and a change read only the custom roles
  they and the grants they read name, each by its key (`book`), a change's read of its actor's
  authority with those the roles it grants list, through others too (`listingSQL`), as
  `holdsRole` walks them, but not those its actor's roles list, of which it reads only their ids
  (`powerOf`). That walk carries ids alone, so its `UNION` passes over a role reached again before
  reading it: each role reached costs a lookup by its key for its list and one for its row, which
  alone reads its permissions, and each listing reaching it only its id. Carrying whole rows, the
  walk read, detoasted and hashed a role's every permission once for each role listing it: beside
  300 roles of 1,000 permissions for 50 types, each listing 64 others, it passed 19,200 rows
  through its `UNION` and read 171,912 buffers, in 1.3 s, and a change granting one took 2.6 s,
  half of it under its locks; walking ids, it reads 300 rows and 900 buffers, in 5 ms, and the
  change takes 83 ms. Only a read needing every one reads the tenant's by the tenant
  (`everyCustomRole`): `CustomRoles` and `Roles`, which list them, `Grantable`, which offers any,
  `SetRole`, which reads those listing the role and counts them, `DeleteRole`, which refuses a role
  another lists, and the check of exclusive values, which finds those giving one by their
  permissions in its statement (`customGivenSQL`), so a role giving none is never read into it.
  Before, `Activate` read every one, twice, and a change granting a custom role every one for its
  actor's authority, before its transaction and under its locks: beside 299 roles of 1,000
  permissions for 50 types, `Activate` of a role of one took 1.2 s, against 7 ms.
- **A grant is one role to one principal on one scope**, from one source, until one time, under
  one condition. The key index `rbac_grants_key` holds what a check reads, so a check's read of
  grants is an index-only scan. The indexes by scope and by principal lead to both too and hold the
  same, so a connection's cached statement, once PostgreSQL plans it generically by the tables'
  averages, still reads only the subject's grants on the path, from the index alone, whichever
  index it picks. A check's read of its subject's grants and the denies on the path, and a change's
  of its actor's (`readHeld`), and of the powers to change grants the denies binding it remove
  (`grantsDenied`), are planned with sequential scans off (`indexed`, `planned`), so a plan
  PostgreSQL made generically while the tables were small, or by statistics from then, which it
  keeps until an analysis invalidates it, still reads each table by an index: one made with them on
  read every row of each, and the denies once for each key of the path, 2,000 pages of a check
  beside 20,000 denies and 2,500 of a change's read of its actor's authority, against 8 and 18 with
  them off. Each is sent in one batch, after a statement turning them off, which keeps the session's
  setting in a variable of the package's own, `rbac.enable_seqscan`, and before one putting it back:
  on a pool the batch is a transaction of its own, and under `WithTx` it runs in the host's, which
  goes on past it; where the statement fails, nothing after it runs, and a rollback puts the setting
  back. So is every other statement a check, a list or a change sends on the tables but as of a
  time: a list's (`queryIndexed`, `plannedQuery`, whose rows end the batch as they close) and a
  change's (`byIndexes`, several in one batch), as a change to members' reads of the grants,
  eligibilities and denies naming its groups (`reachOf`), which read every deny and eligibility in
  the database so, and its removal of the places it ends (`leave`), which deletes each by where it
  is stored, as `restingIn` holds it: matched beside `tenant = $1`, a plan made while the table was
  small read every place in the tenant and for each one every place in the table, 2.6 million pages
  to remove one member. The custom roles a check, `Activate` and a change name are read so a key at
  a time (`book`, `listingSQL`), and those a read of them all reads by the tenant
  (`everyCustomRole`): read with them on, beside 40,000 roles of other tenants, `Explain` read 817
  pages of them, and `Activate` 1,634. `DeletePrincipalEverywhere` finds the tenants an identity is
  in by the indexes leading to it, its places in groups in the order only the one leading to the
  principal gives, by `= ANY`, which a plan doesn't take as fixing the principal: by equality, a plan
  by statistics from a near-empty table skipped through the index leading to the tenant, a descent
  for each tenant. Whom denies exempt and eligibilities name as approvers, which no index finds
  across tenants, it reads in the same statement, by a range of every row's `ctid`, which reads each
  table a page at a time, in its order, as a sequential scan does, and which the setting doesn't
  plan away: with it off and no such range, each table was read through a whole index, in its order,
  as it was with TID scans off too, which a host's session can have, so `indexed` turns them on, as
  every statement finding rows by where they are stored needs: a removal of places in groups, which
  have no id, read every place with both off. Read in a statement of their own, the tenants were of
  two moments, and a change between them naming the identity where it stopped approving had that
  tenant found by neither. A plan made while a table fit
  in a page reads it whole whatever the statement's shape, so only the setting pins it; and the
  shapes pin what a plan reads with it off, as statistics from a near-empty table count every value
  as distinct: a key's rows are read in the order of the index leading to it where another leads to
  the tenant alone (`seekBy`), rows to lock
  are sorted from what their keys found and locked each by its key (`lockedInOrder`,
  `lockedDenies`), a count of a principal's groups reads its places in no
  order (`groupsBounded`), a typed count reads the scopes' index in its order, up to the count, and names the type too, so the primary key is sought by it, and the denies naming a subject's keys are kept to the types outside their read, so the index of keys finds them (`bindingDenies`), and an upsert
  counts each row it returns by its id rather than an EXISTS a plan hashed every grant for. A
  search reads its subject's own grants on scopes of the listed types a key at a time too
  (`heldByType`): by `= ANY` of its keys beside a type's range of scopes, a plan by no statistics
  read that range of the scopes' index, every grant on a scope of the type in the tenant. A search
  decides which custom roles the public's and the tenant's members' grants name before its
  statement, from `rbac_grants_custom_principal`, which holds only grants of custom roles, by
  principal and scope, and reads only those its subject counts: the anonymous and a guest read none
  of the members', and a search of a permission no public role gives none of the public's, so their
  grants of built-in roles on thousands of resources cost it nothing. It reads a key's grants on a
  type's scopes by the scope, of any role, up to 64 of them (`heldByScope`), or 4 for each built-in
  role giving the permission (`heldPerRole`) where that is more, and a key holding that many there,
  those of each built-in role giving the permission alone, by `rbac_grants_principal_role`
  (0034), which leads to the role before the scope: sought by the scope and tested for the role
  after, every grant of a key on the type's scopes, of a viewer on thousands of resources to the
  members, the public, the subject or its group, cost a page or more, and tested as `= ANY` of the
  roles, a generic plan still read them by `rbac_grants_principal`. A role at a time for every key,
  each seek a descent of the index, cost a key holding a grant or two a seek for each role giving
  the permission: beside 40 such roles, a subject in 200 groups read 72,000 pages where by the
  scope it read 3,300, and the bound alone, 64, left a catalog of 1,000 roles giving it costing 20
  groups holding 100 grants each 60,000 pages where by the scope they read 700: so the bound grows
  with the built-in roles giving the permission. Such a key's grants of custom roles on the type it
  reads apart: by the scope up to 64 of them, and past that, where those 64 name 16 roles or fewer,
  those of each custom role giving the permission there that the key holds, found by stepping from
  one custom role of the key to the next in `rbac_grants_principal_role`, a seek each, and looked up
  by key, while it holds 4 grants there for each, and by the scope below that. A key holding more than 16 custom roles, or whose 64 name
  more, it reads by the scope, as before: each step costs about what reading a few grants does,
  whatever the role gives or wherever it is granted, so stepping through the members' grants of 300
  custom roles, one on each of 300 clusters, cost a member's `Reachable` 1,900 pages where by the
  scope it read 210, and read by the tenant, a plan made while the tables were small read every
  custom role of it. A key's every grant of a custom role, as a tenant's viewer's to the members on
  20,000 clusters, read whatever the role gave, cost a member's `Reachable` 8,900 pages, as did
  deciding which custom roles the members' grants name (`broadOn`), which tests each giving custom
  role alike. Each key is read one way, once: both ways count what the first read, held
  apart (`few`, and `more` up to the grown bound). Yet a search plans the custom roles' reads only
  for a subject a key of which holds 64 grants of custom roles on the type: each statement reads a
  key's grants past the bound as before them, those of built-in roles a role at a time, and of custom
  roles by the scope, but only up to 64 of those, and a row of NULLs in place of a key holding that
  many (`pastCapped`), and only where it finds one is it run again as above, and at once where the
  members or the public hold that many, which `broadArgs` reads first. Planning each read of
  `rbac_grants` costs about 0.15ms, as a plan for the arguments, which each call makes, also reads
  the metapage of each of its empty partial indexes: planned whole, an ordinary subject's
  `Reachable` took 4.2ms and its `Filter` 5.5ms, where they take 3.0 and 3.6, against 2.7 and 3.1
  before 0034; read first only as far as the bound, a subject one of whose groups held 100 grants
  of a built-in role on the type paid both statements, 4.3 and 6.8 to 11.6, where in one it pays 3.2
  and 3.8. A subject with a key holding 64 of custom roles pays both, 4.9 and 7.8, against 2.9 and
  3.3 before 0034. `Reachable`'s run without JIT: planned for its arguments, each is costed for
  every key as for one holding many grants on the type, so compiling took a subject in 1,000
  groups 44ms where running takes 20, and its second, in 1,000 groups one of which held many, 555ms
  where it takes 22. `Filter`'s counts run without JIT too: each reads a key holding many grants on
  the type a role at a time, costed as a seek for every role giving the permission, so beside a
  catalog of 1,000 such roles compiling took a subject in 20 groups 123ms where running takes 41.
  `Filter`'s count tests for a key holding more only where it falls short of its
  limit, having then read every grant: tested first, a subject in 1,000 groups read every group's
  grants, 13,070 pages, where it reads 9,110, as before 0034. `Filter`'s condition, which the host's query can't run again, reads past the bound as
  it did before searches stepped through custom roles, those of built-in roles a role at a time and
  every one of a custom role by the scope (`pastCustomByScope`), unless the count `Filter` reads
  first finds a key holding 64 grants of custom roles there, or `broadArgs` the members or the
  public holding as many. The count looks for one only where it falls short of its limit, so where
  it reaches it first, as for a subject holding a dozen grants of built-in roles there, the condition
  reads the custom roles' grants of its subject and its groups by the scope, as before 0034. As of a time it reads every grant of a key on the
  type by the scope, of any role, as before 0034. A key's conditional grants of a
  role giving the permission it still reads, from that index alone, though `Filter` counts none:
  holding whether a grant is conditional before the scope, the index was costed as the scope's by a
  generic plan, which then read every grant of the key there. It names a custom role as that
  index's predicate does, as a range of the C collation, from `custom.` to just before `custom/`,
  which no LIKE implies, so `rbac_grants_custom_role`, whose predicate is a LIKE and which leads to
  the tenant alone, serves no plan of it: by statistics from before the tenant granted custom roles,
  or with none, every plan read every grant of one in the tenant through it, to anyone, once for
  each broad key and scope or type. `SetRole` making a role privileged reads whether the tenant's
  members hold it so too, by their key, with sequential and bitmap scans off (`heldByMembers`): by
  the tenant and the role, it read every grant of the role in the tenant, and by fresh statistics of
  a role id other tenants grant too, as `EXISTS` plans for the first row, every grant in the table.
  A change bounding the conditions a check reads together on a scope (`conditionsIn`) reads the
  conditional grants there by `rbac_grants_conditional`, which holds those alone, and one bounding
  groups' requirements for a role there (`requirementsBounded`) the eligibilities with one by
  `rbac_eligibilities_requires`, in its order, which no other index gives: each with sequential
  scans, bitmap scans and sorting off (`seeking`), so neither the scope's unconditional grants nor
  its other eligibilities cost it anything, however many, whatever the statistics count or the table
  held when the session planned the read. By the scope's index, which holds whether a grant is
  conditional but not its condition, every grant to a group there was read from the table, and with
  sequential scans on, a plan made while the table was small read every grant in it.
- **A read of a list of keys reads each key's rows on its own** (`byKey`), as of a list's scopes
  or principals, of the denies on a check's path, of `Activate`'s eligibilities and of the rows
  `DeleteScopes`, `DeletePrincipal` and `DeleteGroups` remove, and so does a walk through nested
  groups: a generic plan costs `= ANY` of a list as ten seeks, and a read of the tenant by an index
  on it alone as an average tenant's few rows, and would read every row of a large tenant. The rows
  a removal locks in order it then deletes by key, never matched to the tenant's in a semi-join,
  which such a plan runs by reading every one. The eligibilities a group approves and the
  denies that name or exempt it, which a change to its members and `DeleteGroup`'s check read,
  those an identity or group leaving the tenant is taken out of, and the denies naming a list's
  subject or its groups, which `Filter` and `Reachable` read, are found through GIN indexes on
  those arrays of keys, each key prefixed by its tenant (`rbac_tenant_keys`), so neither the
  tenant's other rows nor another tenant's group of the same id are read. Past a session's
  `gin_fuzzy_search_limit`, which any role may set, a GIN scan returns a random part of what it
  finds, so every statement the package sends with its planner settings sets it to 0 for itself
  (`exactly`, `settingBatch`), as `AsOf` does for its read's transaction, and `Filter`'s condition keeps no row in a host's query where it isn't
  0: with it at 1, `Reachable` listed one of 200 denies binding its subject, the host's query kept
  198 of 200 rows those denies removed, deleting a group left it exempt from 199 of 200 denies, as
  a later group of its id then was, and a change to members lifted 200 denies its actor may not
  lift. The tenant's keys are
  built in a subquery, whose value no plan sees (`naming`), so every plan costs the search as one
  of a key: planned for an array a statement is given, as a connection's first five runs of a
  statement and every one as of a time are, a search for each of a few hundred keys cost more than
  reading every row of every tenant, and comparing each with every key, which took seconds beside
  another tenant's denies naming hundreds each. `DeleteGroup`, which asks only whether any names
  its groups, finds them in CTEs, which a plan reads for every row they hold: planned for the
  first, as `EXISTS` is, a read of every row looked to find one sooner. The denies binding the
  actor of a change to members or of `DeleteGroup` that remove a power to change grants, whose types
  they read wherever in the tenant the denies are (`grantsDenied`), before their transaction and in
  it with the actor's grants (`authoritiesIn`), are found through such an index
  holding only those (`rbac_denies_grants`, by `rbac_changes_grants`), so the other denies naming
  the tenant's members or the public, which bind every actor, aren't read. History indexes the keys
  each version of a deny names so too, so as of a time those lists find them the same way, and
  they count the denies on their types by history's versions of them, at most a few: through the
  views, which read every version of a deny to find its last, counting read every one, deleted
  denies' too.
- **A lookup of one key a tenant holds once** gives the key in a subquery too, whose value no plan
  sees, as whether a group exists (`groupExists`) or an identity is a member (`GroupsOf`, a search
  counting the tenant's members' grants, and the walk up from a subject's identity in every check,
  list and change, `keysSQL`): counted by the tenant's selectivity and the key's apart, as if
  neither told anything of the other, a key many tenants hold, as a group's id each names its admins
  by or an identity in many tenants, was counted in a large tenant as hundreds or thousands, and
  `EXISTS`, planned for the first, read every tenant's rows to find it sooner than the key's index,
  as the planner costs it, and a check of an identity in every tenant of a large one, counting each
  group it is in as many again, was costed past `jit_above_cost`, and compiled for 400 ms before
  reading in a tenth of a millisecond what it reads. Unseen, the key counts as one of the column's
  distinct values, and a tenant holds each at most once.
- **Activations are grants** from the source `activation` (`SourceActivation`), made by
  `Activate` from an eligibility, which they record, and ended by their expiry, `Deactivate`, or a
  change ending the membership or a place in a group on their holder's paths to that eligibility's
  principal sooner.
- **Every write is recorded.** Each table above but `rbac_history` has the trigger
  `rbac_record`, which writes the change into `rbac_history`. Nothing updates or truncates that
  table, and only `PruneHistory`, as a role with the rights of its owner, deletes from it, each
  delete reached by a prune its transaction records. Both triggers find history in the schema of
  the table they fire on, by a search_path each sets for its own run, so a session's own table
  named as history's stands in for none of it, whatever the schema is named, and refuse the row
  where that search_path can't name the schema, as `$user` or one their role has no `USAGE` on,
  before they read a table or call anything by it, so nothing such a table runs, as its row
  security policy, runs as history's role.
  Each record reads its key's last by history's index of each entity's keys, in a generic plan with
  sequential scans off: a plan its session made while history was small would otherwise scan all
  of it for each row, and one made for each row, until history is analyzed, read all of the
  tenant's records of the entity, so a statement writing many would take time growing with the
  square of their number.

The text a statement is sent and reads back is in the session's client_encoding, which any role may
set, as a host's pool can for each connection it opens, and a role's, the database's or the
connection's settings can name: pgx sends every argument as UTF-8 and neither sets the setting nor
checks it, so in another one PostgreSQL converts what it is
sent, and a deny naming "josé" was stored as naming "josÃ©", which Authorize on a session in UTF8
never matched; a key was looked up as another, so a check missed the deny binding it; and what was
read back, as history's records, was converted too, which Export then chained. So the first
statement of every batch the package sends (`settingBatch`) sets client_encoding to UTF8 for the
batch's statements alone (`unconverted`), with the planner settings, keeping the session's in
`rbac.client_encoding` and putting it back after them, in the same round trip. The statements
sent outside a batch run in a transaction or savepoint that sets it first (`inUTF8`): a change's,
`History`'s and `Migrate`'s (`beginOwn`), and `AsOf`'s reads of history's views; where pgx was
last told UTF8, as on most sessions, that sets nothing and costs no round trip, and under `WithTx`
it puts the host's setting back once the call succeeds, while a failure's rollback, a
transaction's or a savepoint's, puts it back too. A host's DB wrapper can set the encoding again
before each statement it is given, in the package's transaction too, which `inUTF8` set once: the
change then recorded its actor, reason and request converted, so history and the chain named
another principal, and `SetRole` stored a name converted. So every statement that sends the host's
text, or reads it back, is in a batch, whichever transaction it runs in: the one recording who made
a change (`recording`), `SetRole`'s write, the hashes of conditions a change tells apart
(`conditionsApart`) and `History`'s read of records. Those left outside one send the package's own
text, or the names of schemas and roles they read back, which behind such a wrapper they read and
send in its encoding alike. But a schema's name read so keyed the locks of changes and `Migrate`
(`lockName`) by other bytes than a session in UTF8 reads, so neither waited for the other: they
read it as UTF-8 bytes (`convert_to`), which no encoding converts. And `History`'s batch, which pgx
parses before its setting in one query mode and after it in the others, names history's table in
ASCII (`historyTableNamed`), by the name's code points. `AsOf` checks the setting once its read
returns (`kept`), so it fails there. `AsOf`'s check of its views' schema after its
transaction runs in a batch (`stand`). `Filter`'s condition runs in the host's statement, in the
host's session, whose setting the package can't set, so it keeps no row where client_encoding
isn't UTF8, tested once for the statement, rather than look the subject's keys up converted.

## Principals, groups and keys

A check counts what the subject's principals hold. They are found in the same statement as the
grants (`keysSQL`), up from the identity: its membership of the tenant, the groups it is in, and
the groups those are in, each counted once, as deep as they nest, which changes keep to
`MaxGroupDepth`.

```mermaid
flowchart BT
    id["Identity<br/>user:ann, or a declared kind"]
    ms{"Membership of the tenant<br/>rbac_memberships"}
    g1["group:sre"]
    g2["group:eng"]
    mem["members:tenant<br/>every member, not guests"]
    pub["public:<br/>everyone, signed in or not"]
    id -->|"in force, not suspended"| ms
    ms -->|"rbac_members"| g1
    g1 -->|"nested, in force"| g2
    ms -->|"member, not guest"| mem
    id -.-> pub
```

| Key | Counts for | Notes |
|---|---|---|
| `user:ann` | Its own grants | Only while it is a member or guest of the tenant, not suspended. |
| `group:sre` and the groups above it | The group's grants | Through each place in force, while the identity's membership is not suspended. |
| `members:<tenant>` | Grants to every member | Not to guests. Never a privileged role, nor one that changes access. |
| `public:` | Grants to everyone | Only roles marked `Public`, never a privileged one nor one that changes access. The anonymous subject holds these alone. |

- **Denies bind more widely than grants give.** A deny binds an identity through its groups and
  the tenant's members even while its membership is suspended, so suspending someone never lifts
  a deny (`bound`). A deny's exemptions are matched against every key the subject is in, the
  tenant's members too where a check of a permission that changes access counts none of their
  grants, and the identity's own (`exempted`).
- **Changing a group's members is granting.** Adding an identity to a group gives it what the group
  holds, so `ChangeMembers` needs the authority to grant all of it, and the host's `ValidateGrant`
  is asked as for a grant. The same holds for nesting one group in another, and a change that adds a
  member and nests its group asks about the member against every group it will be in. What a change
  reaches is read once (`reach`, indexed by the keys it names), however many members of a group
  change and however many of the groups are in one that reaches it, and its grants are decided once
  for each role, condition and end on a scope, as the member a grant names decides nothing of the
  actor's power to make it; only the host is asked about each member's, which `MaxBindings` bounds
  for `ChangeMembers` but for what one place alone gains. A member is its principal: what all the
  groups, and places in one, a change gives it reach is counted, and asked about, once for each end
  it is gained until, the sooner of its own end and a place's (`gainsWithin`, `askMemberships`), so
  a group two of them are in counts once, as does a group it is placed in from two sources until
  one end, or until two ends after what it holds ends; past `MaxBindings`, a change
  gains no more than its largest place alone does, so joining several groups never multiplies what
  one change asks, nor what it builds: the grants it checks and the footprint `stillReached`
  compares are found from what each principal gains (`gained`), and from the groups holding it,
  not from each group that reaches them. `ImportMembers`, the host's own write, which no actor's access decides, asks it
  once for each member and each grant or eligibility the member gains, with no bound on them, so
  its cost grows with that.
- **Expanding down** from groups to their identities, for lists and changes, is `insideSQL`. It
  finds nested groups in the statement and their identities through `rbac_group_members`, which
  plans its query for the groups reached, so a small group's members are read alone however large
  the tenant's other groups. With their standing, as `Holders` reads them, it reads the members
  first, and then their memberships in a statement planned for their number: the planner counts a
  group's members by the tenant's selectivity and the group id's apart, so a large tenant's group
  of one whose id other tenants use too was counted as a thousand or more, and joined in one
  statement its memberships were hashed with every tenant's; looked up each by its key, a group of
  20,000 read 80,000 pages of memberships that fill 900. It reads with sequential scans off, by its
  SET clause, whatever its caller's (`0031_member_reads`): the places a group at a time in the
  primary key's order, and the memberships by their keys, as `= ANY` of them, which a plan for many
  reads through a bitmap, each page once; counted, as the members were, by the tenant's selectivity
  and the keys' apart, they are read each on its own in a tenant holding a small share of the table,
  though none the keys don't name. It sets nothing in its body, as the calling statement may
  run in parallel mode, where only a function's SET clause changes a setting. `Members` takes
  the identities whose membership stands from it, and looks only the rest up by key.

## Resources, scopes and paths

A `Resource` is a tenant, a type and an id, with its ancestors: the containers it is in, nearest
first, of the types in `Config.ContainerTypes`. Its path is its own key, then its ancestors', then
the tenant's. A grant or deny on any scope of the path reaches it.

```mermaid
flowchart LR
    tenant["tenant:t1"] --> org["org:o1"] --> ws["workspace:w1"] --> c["cluster:c1"]
    path["Path(cluster c1) =<br/>[cluster:c1, workspace:w1, org:o1, tenant:t1]"]
    c -.-> path
```

- **The host passes the ancestors** on every call, read from where it stores them. The package
  never looks a resource up for a check, so a check costs one statement, the subject's label
  values' grants and denies among what it reads, and more only where it needs its grants'
  conditions. `ResourceOf` is asked only
  when a change needs a scope's own ancestors, labels or attributes.
- **For lists, the host stores the path** in a `text[]` column with a GIN index, and `Filter`
  matches it and tests its first key's type, so one table can hold resources of several types.

## A check

`Authorize` answers whether a subject may do one permission on one resource. It reads in one
statement, the grants and denies on the tenant its label values are decided by too, apart from the
conditions of conditional grants, read only when no unconditional grant allows, and refuses unless
something allows. So a label is decided by the values the subject held as it held its grants. It
reads those conditions each grant by its id, a row at a time, and each distinct expression once,
with the ids of the grants holding it (`conditionsSQL`): tested against arrays of every grant's id,
principal and scope, a generic plan compared each grant with every entry, and each expression was
read for each grant, so a subject in 1,000 groups each granted a role on the 4 scopes of a path under
one condition of 2 KB read 8 MB of it, and waited 170 ms for a check, against 44 now. As of a time,
history finds a grant's versions by its principal and scope, so it reads each principal's grants on
each scope once there. It decides whether a role gives the permission once for each carrier its
grants have (`givesOnce`), as `Explain` does: once for each grant, the same subject granted a custom
role of 1,000 permissions read 4 million entries of it for a permission it doesn't give, and a
check took 26 ms, twice what one of a built-in role took, against 1,001 entries in 11 ms now.
`Permissions` decides each permission as a check of it would, by one such read, and the label only
once the grants give something it decides, so it asks the constraints about values only where a
check would, and of the tenant, whose values it decides with the rest, by those, so it asks about
each once, as a check does, where deciding them again for the label asked twice; and it walks a
role's permissions once for each carrier its grants have, and once for each carrier and condition
its conditional ones have (`permissionsOf`), however many groups grant it: once for each grant, a
subject in 1,000 groups each granted a role of 1,000 permissions on the 4 scopes of a path had it
read 4 million entries, in 180 ms, against 2,000 in 17.

```mermaid
flowchart TB
    start(["Authorize(subject, permission, resource)"]) --> valid{"Valid resource,<br/>permission and subject?"}
    valid -->|no| invalid(["ErrInvalid"])
    valid -->|yes| cons{"A constraint<br/>removes it?"}
    cons -->|yes| refused(["DeniedError"])
    cons -->|no| read["One statement: the subject's keys,<br/>its grants on the path, the denies on the path<br/>and the custom roles the grants name,<br/>and for a labeled check its grants and denies<br/>on the tenant (readHeld)"]
    read --> deny{"A deny binds it?<br/>conditions evaluated"}
    deny -->|yes| refused
    deny -->|no| grant{"A grant gives it?<br/>any unconditional one, then conditional"}
    grant -->|no| refused
    grant -->|yes| asks{"Labeled resource, or an<br/>exclusive value?"}
    asks -->|no| allowed(["nil"])
    asks -->|yes| holding["The values the label asks for<br/>that the subject holds, each asked<br/>of the constraints, from what the<br/>statement read (holdingFor, permissionsOf)"]
    holding --> sat{"Holds no two exclusive values,<br/>and satisfies the label?"}
    sat -->|yes| allowed
    sat -->|no| refused
```

The layers, in the order a check applies them:

| Layer | Who sets it | Effect |
|---|---|---|
| Constraints | The host, in `Config.Constraints` | Removes a permission above every grant and deny. A tenant can't change it. |
| Denies | A tenant, with `SetDeny`, on a scope | Removes a permission from principals on the scope and under it, unless exempt. No deny removes `<type>:deny`. |
| Grants | A tenant, with `Apply`, on a scope | Gives a role's permissions on the scope and under it, perhaps under a condition. |
| Exclusive values | The host marks a dimension `Exclusive` | A subject able to hold two values of one holds none. |
| Labels | The host declares dimensions; tenants grant values | A labeled resource is allowed only to a subject whose values satisfy its label. |

```mermaid
sequenceDiagram
    participant H as Host
    participant A as Authorizer
    participant C as Constraints
    participant DB as PostgreSQL
    participant E as CEL
    H->>A: Authorize(ctx, subject, permission, resource)
    A->>A: validate (check, askable, subject)
    A->>C: Deny(ConstraintInput)
    C-->>A: false
    A->>DB: readHeld: keys, grants, denies, custom roles, and the tenant's for its values
    DB-->>A: holdings, denials, roles
    A->>E: deny conditions, within a deny budget
    A->>A: an unconditional grant, of a built-in or custom role, that gives it?
    A->>DB: conditionsOf (only where a conditional grant is all that's left)
    opt a grant readHeld read is gone, and none found allows: revoked, or replaced as a change extending it replaces it
        A->>DB: readHeld and decide again (reread), at most 3 reads, then ErrConflict
    end
    A->>E: grant conditions, cheapest first, within a budget, each after what a gone grant sorted before it can cost
    opt labeled resource or exclusive value
        A->>A: the values the label asks for, from what it read (holdingFor)
        A->>C: Deny(ConstraintInput), once for each of them its grants give
        C-->>A: false
        A->>A: excludes, then Unsatisfied
    end
    A-->>H: nil, or DeniedError
```

- **Explain** decides the same way and says why: every grant that allows, or the deny, constraint
  or label that refused, a label's or an exclusive value's dimension in `Decision.Label`. It reads
  the subject's keys, grants and denies in one snapshot, and what its label values are decided by
  in it too.
- **Permissions** lists everything a subject may do on a resource, deciding each as Authorize
  would.
- **Hooks are given copies** (`givenTo`, `copiedFor`): each constraint its own of the subject's and
  the resource's attributes, ancestors and label, and `ValidateGrant` its own of the actor's,
  `deepCopy` made once for a call (`still`), the first time it asks the hook about each, by where
  what the host passed points, and given again whenever it asks about the same, as `Permissions`
  does for each permission and a labeled check for each value its label asks for: copied for each
  ask, `Permissions` of 300 permissions on a resource of 20,000 tags took a second. A hook writing
  to its copy reads its write when the call asks it again, and nothing decided or asked of another
  hook does. A copy holds no more than a check converts (`maxConverted`), counted as converting
  counts it, each value, map, list, pointer, message and slice of bytes what converting it costs
  (`mapCost`),
  whatever the copy shares or moves whole, so it counts what converting the same does, but for what
  JSON text and packed messages decode to, which it holds as bytes, and for a message, a slice of
  bytes, or a longer length of a slice, reached twice, which it copies once where converting counts
  it again. A slice is what a hook or a condition reads of it, its elements from where it starts,
  as many as its length, so neither knows one by its capacity (`sliceKey`): converting knows one by
  where it starts, its length and its type (`copiedKeyOf`), converting each length once, a list of
  its own, and a copy by where it starts and its type, copying its elements once, as many as the
  longest length it is reached with, each length a slice of that copy. So a copy costs no more than
  converting the same, each slice holds in the copy what it holds in the host, and copying or
  converting one holding itself ends, as a slice reached again while it is copied is a slice of the
  copy, and one reached again while it is converted can't be read. Slices of one array that start apart are
  copied apart, each as converting converts it. A copy knew a slice by its capacity too, so one
  array's 2,000 strings reached at one length with 100 capacities were copied, and charged, 100
  times, past what a copy holds, where converting counted them once, and so were lists and JSON
  texts that are two slices of one array, one with room to grow, that a check converted; known so by
  converting too, to count what that copy did, lists of the 100 a check read were past what it
  converts. Past what a copy holds
  the hook can't be asked, and the call is refused (`uncopied`) as any other, a `DeniedError` of the
  permission on the resource asked about, or the tenant, whose `Reason` names the hook and whose
  message only the permission. Counting a list's elements twice, a string by the bytes of its
  header, a protobuf `Value` and its field apart, or a message a pointer reaches for the pointer and
  again for the message, attributes a check converts couldn't be copied, as a resource's nearly
  40,000 timestamps, which a check converts. A copy keeps each slice it copies apart from the maps,
  pointers and messages, changing it where it is kept as its elements are copied (`copied`), as five
  lookups of it for each element cost about what copying the element did. A longer length of a
  slice than its copy holds grows the copy at least twice over, whatever room past its length the
  slice has (`lengthen`): grown no further than that room, 40,000 slices of one array of strings,
  each one longer than the one before it and with no room past it, as three-index slices can be,
  were each copied anew, taking 3.7 s and 12 GB, charged 80,016. One reached while its elements are
  copied, before a longer length outgrew that copy, is a slice of its own, whose elements are copied
  too, as set in the longer alone it held the host's. A value holding no map,
  slice or pointer that an interface holds, as an array, is shared, as nothing writes to it through
  the interface. A time is shared so too, in UTC or the local zone, which any code can reach, but
  in a zone of the host's own is moved to a copy of the zone, one for each copy (`zone`), wherever
  it lies, an unexported field, which reflection reaches in the copy's struct (`rezone`), and a
  map's key, set anew (`ownKey`), among them: a zone's methods write none of it, but assigning
  through `Location()` writes it whole, so a constraint writing `*t.Location() = *time.UTC` wrote
  the host's zone, and every time in it. `ValidateGrant` is given a grant's expiry so too
  (`zonedApart`), apart from any copy, the rest of its input being values of its own, a role's
  definition cloned; `OnChange` is told what a change wrote, its times as PostgreSQL returns them,
  in none of the host's zones. A copy copies each value in place before what it holds,
  as setting it does, so it copies none holding a lock or an unsafe pointer there, nor a struct
  whose unexported field, which it can't set, holds a pointer, a slice, a map or an interface
  (`copyable`): the hook can't be asked. Such a value is another package's state, as protobuf's
  reflection of a generated message is, whose methods find the message by where it lies, so a hook
  reading a copy of it alone, as a host's type that is its own reflection by one held, read past
  it; or it holds the host's, which the copy shared. Nor does it copy a channel or a func, which it
  can only share, wherever it lies, a map's key an interface holds too: set as they were, a
  constraint sending on its copy's channel sent on the host's, and calling its copy's func ran the
  host's closure. Nor does it copy a map
  keyed by what it wouldn't share whole (`sharedKey`): a pointer, or a value holding one, in place
  or in an interface, however deep in the key. It sets each key as it is, as a copied key would be
  another key, under which the copy would find nothing the host passed: so what a pointer key
  reached was the host's, and a constraint writing through it wrote to the host's, and an interface
  in a struct or an array key gave a hook the host's channel, or a lock. Each interface a key holds
  is told as hashing it is charged (`payHashed`), as it is read then anyway. No condition reads a
  map keyed by any of them, as CEL keys are bools, ints, uints and strings. A lock is refused
  wherever it lies too, a lock of the host's own that isn't a struct, as an integer a pointer to
  which locks and unlocks, among them, which a converter refuses too (`hostLock`), as conditions
  read it by its kind: asked only where a value was held in place, a copy copied one alone and in an
  array, and refused one in an array of arrays, so every constrained call was refused for a value
  conditions read; and a nil one that is a slice or a map, which an interface holds, was shared as
  other nil ones are (`unreachable`). An empty array holds none of these, and marks a struct never
  to be copied only
  where it is of a lock (`marks`), as protobuf's own state's of a mutex is, as one of a func marks a
  struct never to be compared, and what it would hold isn't walked. A message's reflection is
  copied as that of a copy of the message (`pointer`), and refused where that isn't of its type,
  as a message copied as itself is, or where copying it panics, as the methods of the host's own
  reflection can (`reflected`): either panicked every call asking a hook about it. A
  call keeps what the host passed with each copy until it returns, so where it
  points is no other value's meanwhile: known only by where it points, a value dropped and collected
  during the call would leave its place to one made after, which would be given the first one's
  copy.
- **Conditions** are CEL over `subject`, `resource`, `request` and `action`, typed by
  `Config.Attributes`. Each is compiled once, and one that doesn't compile is found so once, as
  checks keep it as they keep a program (`conditions.compile`), bounded in cost, and fails closed:
  a condition that errors gives nothing, and a deny's that errors denies. A check converts what the
  host passes into CEL's own values once (`converter`), deeply, from a closed set of Go values
  (`Attributes`): bools,
  strings and numbers read by their kind, times, in UTC, as `request.time` is, durations, bytes,
  slices, arrays, pointers, maps
  keyed by bools, strings, ints or uints, JSON text and numbers, and the protobuf well-known types,
  a `Value` holding a nil `Struct` or `ListValue` read as an empty one, as CEL reads it and
  protobuf writes it: read as null, `request.attributes.v == null` held where CEL found it false.
  A nil `Value` or wrapper the host passes is null, as CEL reads it and any nil pointer is read, and
  a nil `Struct`, `ListValue`, `Timestamp`, `Duration` or `Any` can't be read (`nilNull`): CEL reads
  the first four as `{}`, `[]`, the epoch and zero, where a nil pointer is null, which no declared
  type takes, and fails on the last.
  It calls no method of the host's, so a condition reads no value by one. A kind's attributes, the
  subject's, the resource's or the request's, holding anything else anywhere, a `ref.Val` of the
  host's own, a list, map or optional of CEL's a host makes, a struct, a lock of the host's own, as
  no hook can be given it (`hostLock`), one that is a byte too, in an array or a slice, which is
  read as a list of them rather than as bytes (`byteKind`), another message, a list or a message
  as protobuf reflects one, which CEL reads by its methods (`methodsOf`), a map keyed by a double,
  a lock, a message, a `time.Duration`, a `json.Number` or a `structpb.NullValue`, which CEL reads
  as a duration, a number or null where its kind is an int or a string (`keyType`), or
  holding two keys read as the same value, and so JSON text naming a member twice
  once unescaped, read by the package's own parser as `encoding/json` reads it (`parseJSON`), or a
  packed message setting a
  field or a map's key twice, read from its wire bytes (`setOnce`), as decoding either keeps the
  last where a reader of the first reads another, JSON text that isn't UTF-8 or escapes half a
  surrogate pair, a `json.Number` JSON doesn't write, a value holding itself, or nesting past
  `maxNested` along the longest path through them, can't be read as a whole (`unreadable`): every
  condition reading any of them fails, while the other kinds' are read. A value inside a readable
  map that no condition could read left every operator to tell it from the rest, and `in`, `has()`
  and loops over a map's keys each found its key; whole-kind failure leaves no such value for an
  operator to meet. The kinds that can't be read are each the one value `unreadable`, so whatever
  hashes or compares it fails too: a key (`comparableKey`), a comparison or `in` (`measured`), and a
  list or map literal holding it (`literal`), and the `subject`, `resource` and `request` holding it
  are read as it is, by their fields' names alone (`variable`), as a kind declarations refuse in
  part is, so no list or map an operator meets holds it; hashed, a map literal keyed by two kinds
  past `maxConverted` held one entry, and `request.attributes in {subject.attributes: true}` held.
  Its type has none of a map's traits, so CEL has no `size()` or `in` for it, but CEL loops over a
  value that is a map or a list in Go whatever type it says it is, so a loop's range is refused where
  its type can't be looped over (`stepping.inOrder`): looped over, `subject.attributes.all(k, false)`
  held for `unreadable`, which is empty.
  Built, a list holding it was decided by its size or by another value it held, as comparing reads
  the smaller value whole and no further, so `[subject.attributes] != []` held, and
  `[subject.attributes, 1] == [{}, 2]` failed for a kind that can't be read but was false for one
  refused in part, as that is larger; finding it there would read the larger value whole. A map
  literal naming a key twice fails whatever it holds, as CEL builds it holding the value named last
  and drops the one before unread, so `{"a": subject.attributes, "a": 1}.a == 1` held where
  `{"a": 1, "a": subject.attributes}.a == 1` failed. Bytes are kept out of map keys: CEL's maps
  hash a key to find it, and a slice panics as one, which CEL recovers as the condition failing at
  its limit. So a map built with a bytes key fails as it is built (`comparableKey`), a literal key
  of bytes is refused as the condition is planned (`keying`), and `in` finds bytes in no map
  (`bounded`), as no map holds them. A double that isn't finite is kept out of
  lists and maps alike: a literal holding one fails as it is built, and an attribute holding one,
  however deep, which the converter counts (`infinite`), is an error that a declared kind refuses
  in part (`declared`), as a declared double that isn't finite is, and that makes a kind no
  declarations cover `unreadable`, as a value of another type does: no declarations name what its
  conditions read, and refused by name alone, a deny's
  `request.attributes.region == "eu" && request.attributes.risk > 0.5` lifted outside the EU for an
  infinite float64 risk, and applied for the same infinity as JSON text, `1e400`. So comparing
  fails where either operand is one, and no further search is needed; found only where comparing
  read it, it failed where the smaller value held one, and `[0.0 / 0.0, "<long>"] != [1, 2]` held.
  Depth is decided by heights kept with each converted value, so it doesn't
  turn on map order or on which kind reached a shared value first, and each kind is converted, and
  charged, whole, whatever it holds, but where it nests past `maxNested`: converting stops there, so
  what it is charged, and whether the kinds after it fit `maxConverted`, can turn on map order,
  failing closed. A map of structs, which no condition reads, is refused unread at 2 for each entry
  (`refusedWhole`), as reading an entry copies it whole: a map of 2,000 structs of 64 KiB took 7 ms,
  charged as much. An empty or nil one is refused too, as a map keyed by a double is, and so is a
  slice, a pointer or a map of any value refused by its type, as a struct, a channel, a func or
  another message, or an array holding one, so whether its kind can be read doesn't turn on whether
  it held one at the time: an empty slice of structs was read as `[]`, and a nil pointer to one as
  null. Converting reads each of a
  map's entries into one value it makes room for (`dict`), moving it whole, so it makes none for an
  empty map, nor where what the entries hold in place, at least one for each 24 bytes
  (`leastCopied`), costs more than is left, and charges an entry at least that where converting its
  value costs less, as one nested past `maxNested`, or a host's own array saying it is a double,
  which `of` refuses by its type before reading it: room made for each empty map, charged 8, took
  19,000 of a type of 64 KiB 1.4 GB and 270 ms to convert. Nothing else turns on map order, nor on
  the order of the kinds, whether a hook
  can be given a copy included (below), and a loop gives a map's keys in an order of its own
  (`stepping.order`, below): JSON text
  whose values may cost more than `maxConverted`, by its brackets, braces, commas and colons, each
  bracket and brace what building a list or an object costs (`jsonValues`), fails them all
  unparsed, where compared with
  what was left, it failed them where what came before it left less than it may hold, though what it
  holds fit, as `[]` holds less than its brackets count. A value reached twice
  is converted once, but for a resource's sharing it with the subject's or the request's (below),
  and converting costs a check at most `maxConverted`, counted as `valueSize` counts what a
  condition reads, but each map, `Struct` or JSON object 8, and each list, `ListValue` or JSON
  array, pointer, but to a message, and other message 4 (`mapCost`), as building each takes several
  times what converting a number does: charged one, 160,000 empty maps took 93 ms to convert, where
  as many ints took 12 ms. Each slice of bytes and JSON text costs 3 (`bytesCost`), as a copy keeps
  each slice it copies apart (`copied`) and converting keeps each text it parses (`once`): charged
  one and a tenth of its length, 150,000 slices of a byte took 76 ms to copy, and 79,000 JSON texts
  of a byte 80 ms to convert, each read through a `json.Decoder` of its own, which took most of a
  microsecond for each text, so converting parses JSON itself (`jsonParser`). A number of more
  than 19 significant digits that its first 19 can't round, which strconv parses by shifting up to
  800 digits once for each power of ten between it and 1, costs that too (`parseCost`), in a JSON
  number, JSON text or a string a condition's `double()` converts, before it is parsed: charged 3,
  8.9884656743115790396e307 took 30 µs, so 40,000 in a JSON text took a check 1.2 s to convert, and
  a loop calling `double()` on one 38 ms within a condition's limit. So does a number of any length
  below 1e-307 or from 1e308, which strconv built with Go 1.26, as this module allowed until it
  required Go 1.27, parsed so however short (5e-324 took 14 µs, 4e308 30), and `parseCost` skips
  an underscore between digits and in the exponent, as strconv does, where
  8.988_4656743115790396e307 took 29 µs charged 4. So charged, parsing took no more than about 110
  ns a unit on either version over about 9,000 random inputs to each, and 92 over 60,000 on Go
  1.27. Go 1.27 parses such a number at once, in 25 to 80 ns, and so one of 15 to 19 digits that
  Go 1.26's fast path (Eisel-Lemire) couldn't round, as 1776810790486016e20 or
  1884579087778198e2, which took Go 1.26 up to 1.3 µs, uncharged. The charge for a short number
  below 1e-307 or from 1e308 is kept from when Go 1.26 built the module, more than Go 1.27 needs.
  A condition's bound counts what parsing a literal `double()` converts costs (`literalString`),
  and for any other string of 5 bytes or more, the shortest that can be out of range, as `1e308`,
  up to 1,070 (`parseBound`). So weighed, a unit
  took 20 to 145 ns to convert (160 to 230 for lists or JSON arrays 3,000 to 9,999 deep, each
  level a call deeper, linear in their charge) and 25 to 400 ns to copy for a hook, a copied message the most, a
  dynamic one of the host's up to 361, and times an interface holds each in a zone of the host's
  own, as parsing text with an offset of part of an hour makes them, 290, as a copy copies each
  such zone, but a microsecond for a message of the host's own type whose reflection panics, which
  a copy asks of each (`itself`), whatever held it, a copy charging a struct a tenth of the bytes it
  sets whole, and each of its fields at least a tenth, as finding what it costs and whether it
  shares it walks each,
  found once for each type (`typeFact`), and none of the types an empty array would hold: walked for
  each value, and along each path through such arrays, a copy of 10,000 structs of 4,000 empty
  fields, charged 10,013, took 2.3 s, and of 100 values of a type nesting two empty arrays of the
  type before it 20 deep 19.6 s, charged 113. It charges a slice's elements, and a map's values, a
  tenth of the structs they hold in place, which it moves before copying each (`inlineTenths`),
  and a map's keys a tenth of the bytes of an array or a
  struct, which reading an entry moves and setting it hashes (`keyTenths`), each before it moves
  them, and of the strings such a key holds and what its interfaces hold, which hashing reads too
  (`payHashed`): charged one, a copy of 2,000 structs each holding a map beside 64 KiB took 38 ms,
  and of 2,000 entries keyed by arrays of 4 KiB 8 ms, and charged their bytes in place alone, of 50
  keyed by structs each holding a string of 1 MiB 1.4 ms, for 167. Nor does it move a slice's
  elements or a map's values, or make room for what a pointer points to or for an array, where what
  they hold in place, at least one for each 24 bytes, costs more than is left (`leastCopied`), as
  copying any value costs, a struct's padding counted too, nor make anything more once it is past
  what a copy holds, as what it made is dropped (`copy` and `message` return none), where it made
  the zero value of each value it found so, to set in its place: a map holding an array of 4 MiB
  allocated 12 MB, 2,000 arrays of 4,096 interfaces 133 MB, a pointer to an array of 128 MiB 268 MB,
  and an array of two structs each holding a map beside 64 MiB 335 MB, before being found past what
  a copy holds. A map's entry is read only where what is left holds its value, which the entries
  before it can have spent. A message of the host's own type, which a copy makes whole, set or not,
  costs what the message its type makes holds in place where that is more than a message costs
  (`making`), which its type's empty message tells (`makes`, as `itself` reads it), and is made by
  its type: charged a message's 4, copying 2,000 of a type of 8 KiB allocated 50 MB, and one making
  another to tell 8 KiB each; charged by what it held in place, a dynamic message holding 2,000 of a
  host's type reflecting one of 8 KiB, which its type makes, 17 MB; and made by its own `New`, one of
  a host's type making its own but promoting `New` from a message it embeds was copied as that
  message, which no list, field or map of the host's type could hold. A copy holds
  nothing nesting past `maxCopied`: it is
  refused there (`overflow`), where it held the zero value, or the copy of a value reached less
  deep before, as map order decided, so a constraint was given a value on one call and its zero
  value on the next. Each map, pointer and message it keeps how much deeper it reaches, copied
  whole, and each slice each prefix of its elements (`copied.reached`), so reaching one again
  deeper is refused where copying it there would be, and whether a value nests that deep is of what
  it holds. Around a cycle it isn't: the path a copy takes around one nests as deep as where it
  entered it, which map order picks, so two links each holding the other, beside a chain of 9,998
  links to one, were copied on one call and refused on the next, and an order-free depth would be
  a longest simple path. So a copy that reaches a value it is still copying (`around`) is refused
  once it has reached 20,000 maps, lists, pointers, structs, arrays and messages, counting each
  time it reaches one, and a message a pointer reaches apart from the pointer (`hold`), however
  shallow the value: a path nests no deeper, in any order, than the values it reaches hold. Reading one
  in a condition takes 70 to 145 ns, and a check
  converts in about 20 ms at most what it may spend on a scope's grants' conditions, past which
  every condition reading an attribute fails: converting isn't charged to a condition, and charging
  the check would let what one condition reads fail the others. A message the host passes is known
  by its type among those conditions read (`wellKnown`), as finding it one by reflection's
  `Implements` took five times what converting a number does, and so is one of CEL's own scalars
  (`celScalar`), which took three times what converting a string does; what reflection finds of
  another type with methods is kept for the type (`methodsOf`), a map's key's too (`keyType`), as
  asked of each value, converting the host's messages, which no condition reads, took four times
  what converting a list does, and asked of each key, a map of interfaces holding CEL's timestamps
  as keys, which no condition keys one by, 335 ns a unit.
  The subject's and the request's attributes are converted once for a call, by one converter
  (`askingOf`), as a change checks them
  on each scope it reaches, before its transaction and in it, and each check converts its resource's
  apart, on a converter spending what that one left (`rest`): so each check counts all three, in the
  order request, subject, resource, and a value the resource's share with them twice. Counting it
  once, a check would know a value by where it points from one check to the next, and could read one
  its resource's hold, made where one a hook of the host's dropped meanwhile was, as that one. A
  converter knows what it converted only while it converts, which runs none of the host's code, so
  what the host passed stays where it is, and it keeps what it decodes of JSON text and packed
  messages where it is (`conversion.of`), as what a kind after decodes could otherwise come to be
  there and be read as converted from it. So a host changes none of what it passed while the call
  runs, as from a hook: a later check can read the subject's and the request's attributes as the
  first converted them. Converted for each check, a change adding a member to 400 groups, its
  request holding a map of 40,000 entries, took 6 seconds. The
  subject's, the resource's and the request's attributes share the bound, so ones users write, as a
  resource's tags, can fail the conditions of every check of the resource, closed.
  So conditions run on CEL's own values alone, by CEL's own semantics, and a comparison that fails
  where either value is a double that isn't finite sees every such double there is. Each runs within
  the most evaluating it can cost, which its literals and types bound, and the ids, kinds, types and
  tenant a check passes and its action, which are no longer than `MaxID`. CEL charges some of what a
  condition does a constant or nothing, so the package charges it itself: a list or map literal for
  each element or entry it builds, and a loop's step for each logical operator and choice it may
  evaluate, on top of what CEL charges, a key a condition computes by its
  length, and `contains`, `startsWith` and `endsWith` by the strings they read, at least 1 however
  empty either is. A loop over a map reads its keys in turn, which CEL gives as Go ranges over the
  map, in an order that changes from one evaluation to the next, so what `map()` and `filter()`
  made, and how far `all()` or `exists()` went, and what they cost, turned on it: a grant reading
  the first key `map()` made allowed 55 of 100 identical checks, and a deny reading the first
  `filter()` kept lifted in 84. Each loop's range is planned as CEL planned it, of the same kind, and
  evaluated by what CEL planned, so CEL charges it as it would, its value a map whose keys come
  sorted (`stepping.order`), which folds by its iterator, as it has no `Fold` of its own:
  bools, ints, uints, doubles, strings and bytes, each by value (`compareKeys`), by a merge sort that
  compares each key at most once at each of `⌈log2 n⌉` levels, reading no more of either than the
  key it places holds (`sortKeys`). The loop is charged that before it sorts, and bounded alike
  (`sortCost`): 1 for each two keys at each level, as comparing and moving a key took 13 to 15 ns
  where a unit covers 20 to 145 ns elsewhere, and each key what reading it costs past 1, once, as
  comparing reads about 50 bytes a nanosecond, so the eleven levels a condition can pay for read a
  key's bytes in a tenth of what charging them once covers. Charged 1 for each key and its bytes at
  each level, sorting 500 keys of 36 bytes cost 18,000, past what a condition may, for 64 µs of
  work. A map holding more than one key of
  another type, as a literal keyed by lists, has no order, and a loop over it fails; a range CEL
  plans as something else, as a loop, is left where CEL checks it as a list, and refused otherwise.
  A comparison is charged as it measures the values (`measured`), once, reading both in step until the smaller is read whole, before it runs: measured again at each doubling of
  how far it read, again in search of a double that isn't finite and again for CEL's charge,
  comparing JSON nested 3,300 deep took twenty times what it was charged. Reading a time in a zone
  loads the zone once for the process (`zones`), bounded at `maxZones`, and finds a name names none
  once, the zone a literal names when the condition is
  planned, and one an attribute names the first time a time is read in it, which each read is
  charged `zoneLoad` more for, before it loads, whether or not the process has loaded it: charged
  only where it hadn't, a check decided by what the process loaded before, refused the first time
  and allowed after, and across replicas. It refuses a name of none, as `tzdata.zi`, and one with a
  part that is `Local` or `localtime` in any case, as `posix/localtime`, before loading anything
  (`inZone`): loaded at each call, the zone `tzdata.zi` named took a quarter of a second for a
  check. Zones load from the platform's files, as `time.LoadLocation` loads them: Go's embedded
  `time/tzdata` offers no way to load from it alone, as `time` reads it only after the platform's
  files and exports neither its data nor its loader, so loading only from it would mean keeping a
  copy of the time zone database in the package, behind each platform's updates to it.
  `request.time` is bounded as the timestamp a check passes (`worst.walk`), not as anything a map
  of dyn may hold, but where a loop's variable named `request` hides it. Where reading the
  platform's files failed, as once the process
  ran out of file descriptors, it keeps nothing (`settled`), and a literal's zone isn't planned, so
  the next check plans it again: kept, a real zone failed until the process dropped it. Meanwhile a
  change bounding what a check reads together counts such a condition at all a condition may cost
  (`conditions.limit`), as it is one: counted nothing, a change could add another past the bound. A
  comparison, a search or a match that would cost more than a condition may fails before it runs,
  as CEL charges a call only once it has run; a conversion or `size()` of a string or bytes is
  charged so (`costs.CallCost`), and runs whole first, at 1.5 MB, as much as a check converts,
  about 18 ms for `timestamp()` of control bytes, which its error quotes, 11 ms of invalid UTF-8,
  15 ms for `duration()`, and up to 9 ms for `double()`, `size()` and `timestamp()` of other text, once for
  each condition reading one; and a program in which CEL plans one, a literal, a
  key, a loop's condition or a variable named from the root past a loop's variable of its name
  where the package can't charge or refuse it isn't a condition. CEL reads such a variable, as
  `.request` in `l.all(request, ...)`, from what the check passed, outside the evaluation, and
  qualifies it there, where nothing is charged: a key searching a string costing 10,000 at each of
  3,000 steps cost 6,003, its fields cost nothing, and a key naming a loop's variable failed, or,
  naming the one that hides the variable, read the variable. So it
  is planned as an attribute of the variable read from what the check passed (`rooting`), which CEL
  qualifies, and evaluates a key or a choice of, on the evaluation's frame, charged as anywhere
  else. CEL charges each call it plans as the call runs, so the call planned in place of one
  (`charged`) charges CEL as that call once it has run, and a key or a loop's range read from an attribute is
  evaluated by what CEL planned, so CEL charges each as it would: otherwise a comparison cost 1
  less, and reading a time in a zone `zoneCost` less, than their bounds count. What a
  check reads together is bounded where it is stored, for each scope: an identity's conditional
  grants, the conditional grants to groups, the tenant's members
  and the public, each the tenant's and those from each source the host owns apart, the conditional
  denies, and the requirements of groups' eligibilities for a role, and a change adding a condition
  past one is refused as invalid. A check's budget is that for each scope on its path, so it
  evaluates every condition it reads, and no grant made beside another changes what that one
  decides. Conditions stored before there were bounds may be past one, and so may those another
  version of CEL bounds: each process bounds a stored condition again by what the CEL it is built
  with makes of it, its macros and types, so an upgrade can bound one more.
  `TestStoredConditionsKeepTheirBounds` pins the bounds of conditions of common shapes, so that one
  an upgrade moves shows in review. A change adding no condition to them isn't refused, and a check
  evaluates them cheapest first within its budget.

## A change

`Apply` grants and revokes on one scope as an actor. Every change an actor makes follows the same
shape: it is decided once before its transaction, so `ValidateGrant`, the constraints and
`ResourceOf` run outside it, then again under its locks. The locks hold what the change writes, but
not what its actor's access rests on: the actor's grants, its membership and places in groups, and
those groups' grants. So two changes that each take away what the other's actor acts by can both
commit, a write skew: a manager removing another from the group that lets it change members, while
that one removes the first from theirs, both succeed, though either after the other is refused, and
no one is left to change members. Such a race grants only what each change's actor could grant
when it was decided, but more can stand at once than one after the other would leave: two changes
that each also grant, as adding a member while removing the other manager, leave both grants, where
the second, made after the first, is refused. It never lets in anyone an actor couldn't have let
in, but can take more away, as locking the tenant's admins out. The host undoes it with its own
writes, as `ImportMembers`, `Import` or `SetMemberships`, which no actor's access decides. Locking
what each actor acts by would close it, at the price of taking, for every change, a lock for each
group the actor acts through, which past 64 would lock the whole tenant for every change by an
actor in that many.

```mermaid
sequenceDiagram
    participant H as Host
    participant A as Authorizer
    participant C as Constraints
    participant V as ValidateGrant
    participant DB as PostgreSQL
    H->>A: Apply(ctx, actor, resource, change)
    A->>A: validate inputs, MaxBindings
    A->>C: changing: Deny of type:grant on the scope
    A->>DB: authorityOn: the actor's grants, denies and roles<br/>in one statement; a grant's condition only once a decision needs it
    A->>C: where the scope is labeled, Deny of each value its label<br/>asks for that the actor's grants give
    A->>C: hand-on rules: Deny of each permission it hands on
    A->>DB: stand: the standing of the principals named
    A->>V: each grant, as it will be
    V-->>A: nil, or a refusal
    rect rgb(240, 240, 240)
    note over A,DB: one transaction, or a savepoint under WithTx
    A->>DB: lock: exclusive/tenant if a dimension is Exclusive, then the tenant<br/>shared and the scope and principals exclusive, or past 64 the tenant exclusive
    A->>DB: holdRevoked: the grants it revokes, in order, before it reads the time
    A->>DB: the groups named exist, and stillStanding:<br/>memberships unchanged since the host was asked
    A->>DB: authority again, under the locks, the constraints' answers<br/>and the conditions read before carried by grant id
    A->>A: the actor's label values again, where the scope is labeled, the answers read back
    A->>DB: revoke and upsert
    DB->>DB: rbac_record writes rbac_history, as the actor
    A->>DB: exclusive values: no one can now hold two
    A->>H: OnChange(ctx, tx, event)
    end
    A-->>H: nil
    note over A,H: on ErrDenied or ErrInvalid, OnRefused instead
```

- **Who may change grants.** The actor needs `<type>:grant` on the scope. Through a role with
  `GrantableRoles`, it may grant only those roles, without holding them. Through any other role, it
  may grant a role only if it holds every permission of it, for every type the grant reaches.
  Either way, a limited grant permission can't mint a larger one.
- **The actor's conditions.** A change reads the condition of a grant of the actor's only once a
  decision needs it, and only for grants whose role gives the permission that decision asks
  about, as the type's `:grant` power or one the change hands on (`conditionReads`), as a check
  reads only those of the roles giving the permission it checks. Read for every conditional
  grant on the path, before anything was decided, and again under the locks, an actor holding
  20,000 conditional grants of a role giving nothing the change asked had each `Apply` look them all
  up twice, 121,000 pages where `Authorize` read 600; and conditional grants to the tenant's
  members put that on every member's change. The conditions read in a call are kept by grant id
  for the rest of it, so the read under the locks takes them from there: a grant's condition never
  changes in place, as `Apply` and `Import` replace a grant only under an equal condition, and a
  grant made again has a new id. One gone by the time its condition is read, revoked or replaced
  since the statement reading the actor's grants, refuses the change as `ErrConflict`, not as one
  its actor lacks the power for: no moment had it lack it, and a retry reads the grants again. A
  grant whose condition isn't read never changes a decision, as its role gives nothing the change
  asks, or a grant read already gives it for good; but a grant
  made until a time is decided with the others its actor's grants can't tell apart, so under a
  condition, the unread grants of roles giving what deciding it can ask about that end at or after
  it are read first (`decidedAs`): standing in unread by their ends, 64 grants of a role giving
  nothing asked, ending between those of a change's 64 grants, split it into 64 decisions, each
  walking every role the role granted lists. Those are read for all of a change's grants at once,
  of each role until the soonest it is granted until: read for each grant in turn, a change whose
  grants each end before the one before it read them in a statement for each. The index keeps, for
  each role decided, the soonest end read for, so deciding each grant after that reads and walks
  nothing; and for each role of the unread grants, the latest any of them ends, so a role none of
  whose grants ends late enough isn't asked what it gives. Of the rest, one giving the first
  permission the soonest end's role gives, as a role giving what a change asks mostly does, is read
  from that end, by a lookup in its set of permissions; which of the others give what deciding a
  grant can ask about is found from what it asks, through the roles giving each permission
  (`givers`), each role's permissions read once for every authority of the call: the soonest end
  first, so each permission is looked up once, as a role whose grants end late enough for an end do
  for each sooner one. Asking each role whether it gave anything asked, for each role decided, an
  actor holding conditional grants of 300 roles of 1,000 permissions, ending after what it granted,
  read 601 million entries granting 1,000 roles of 20 of them, 4.5 s, and adding a member to a group
  granted a role on 1,000 clusters asked each role for each, 10.1 s, against 0.1 s without them.
  A role left to find whose permissions, for each end, are no more than those asked is asked about
  each end in turn, looking up the fewer of its permissions and those asked among the others
  (`readFrom`); the others are let go of as the ends pass the latest of their grants, each
  permission is looked up among the roles giving it or those left, where they are fewer, and none
  is looked up once none is left. A role found to give nothing a grant of an end's role asks is
  kept so for every authority of the call, by that role (`givers.nothing`): by the walk, once it
  has looked up each permission an end asks, for that end, where the walk cost at least as much as
  that keeps, in the roles it mapped and looked up and the permissions it visited, and otherwise by
  the ends' roles together (`givers.none`). Each is consulted before anything is looked up,
  as is what deciding a grant of each role asks (`asking`), unless `SetRole` checks a role it
  defines, which resolves it as it will be. Never found, one role giving
  nothing asked had every scope a change to members reached look up every role giving each
  permission it asked: adding a member to a group granted a role listing one of 1,000 permissions
  on 1,000 clusters, by an actor holding conditional grants of 300 roles giving them and one of a
  role giving none, all ending after, took 9.9 s, against 1.5 s without that one; and finding for
  each scope what a role listing 64 roles of 1,000 permissions asks, 3.6 s, against 0.2 s. Kept
  only for the ends' roles together, 300 such roles, each giving one permission, had a group
  granted other roles of 10 on each of 1,000 clusters look up every permission for each, 12.1 s,
  where one granted the same roles on each took 1.3 s; and looked up among the roles giving each
  permission, where each of 200 clusters granted a role of its own, 2.8 s, against 0.6 s. Kept so
  by the walk too, roles of more permissions than asked, 300 giving it and 300 giving nothing asked,
  had the same 1,000 clusters walk the 300 giving each asked permission for each, 13.7 s; kept by
  the walk whatever it cost, an `Apply` granting 1,000 roles beside 300 roles giving nothing asked,
  its walk looking up next to nothing, kept 300,000 and took a fifth longer; and bounded by the
  roles it looked up alone, a walk finding none of the roles it walked among the givers of the
  1,000 permissions each scope's roles asked kept nothing, and the change, beside 300 roles giving
  what was asked, took 3.8 s, against 1.5 s without those. A read
  that fails leaves the grants it was for met by nothing, and the change, or `Grantable`, returns
  its error.
- **Freezes.** A constraint removing `<type>:grant` from the actor on a scope, as a host freezes
  changes under a container, or a deny on its path doing so, stops `Apply` changing grants there,
  revoking them too.
  Every change an actor makes that takes access away there is stopped alike, whatever the actor's
  grants, as it needn't hold what it takes away: `SetRole` narrowing and `DeleteRole` deleting a
  role granted there (`changesStopped`, `scopesDenied`); `ChangeMembers` removing a member of a
  group holding access there, ending its place sooner, ending an activation made through the group
  there, or adding a member to a group a deny there names (`reachCheck.stopped`); and
  `DeleteGroup` with grants or eligibilities in force on the group's scope. Each is stopped by what
  it ends there, not by what the members hold after it, as `Apply` revoking a grant held twice is:
  a member leaving a group ends what the group and those it is in give it there, though another
  group gives it the same, but a place ending while another, from another source, keeps the member
  in the group as long leaves nothing (`placesLeft`), nor does one of an identity whose membership
  of the tenant has ended, which is in none of its groups, as `Members` lists them and checks count
  them, though `DeleteExpired` hasn't removed its places: read as stored, removing it was stopped
  for what gave it nothing. `DeleteGroup` counts none of them as a member the host keeps
  (`deletable`). Of the activations a removal ends, none is such an identity's: `Activate` ends one
  no later than its holder's membership, and `SetMemberships` ending one sooner cuts its
  activations short. `SetRole` and `DeleteRole` ask the
  constraints of no resource, and read the denies on the tenant as on the tenant, once for every type
  of scope the role's grants can be on (`changesStopped`, `changesDenied`), where a deny's condition
  reading the resource can't be evaluated and so denies (`handsOn`): stricter than `Apply` on a scope
  such a condition spares, as the grants span scopes no one reads, but never weaker, and only for a
  deny below the tenant, a label, or a constraint on what `SetRole` hands on where it gives more
  (`handedOnStopped`) is each scope read from the host. Whether a deny below the tenant binds the
  actor is read with its power to define roles (`roleRead`), and under the tenant's lock, where one
  did before the transaction, so are the denies on the paths of the scopes read from the host then,
  and the actor's label values are decided by what that read holds: read in up to four statements,
  `DeleteExpired`, which takes no lock, removed in between a place ended by its clock but not yet by
  the change's, of the group the actor's power came through, and the denies naming that group were
  read as binding it no longer, though at no moment did it hold the power and escape them. Where one
  binds the actor under the lock that none did before, the scopes weren't read with it, and the
  change is tried again (`ErrConflict`). `ChangeMembers` asks the
  constraints once about each type of scope a member only loses access on, of no resource
  (`freezes`), and reads the types whose power to change grants a deny binding the actor lists
  (`grantsDenied`); only for a scope of a type either names, or whose label can refuse the actor, is
  `Config.ResourceOf` asked, and then the constraints again about it and the denies on its path, in
  one read with the rest (`reachAuthority`). In its transaction the types are read again, in the
  read of its power over the members (`authoritiesIn`), and a type one binding the actor then names
  that none did refuses the change with `ErrConflict`.
  `DeleteGroup` reads the group alike: from the host only where labels are declared, or a
  constraint or such a deny may stop it changing grants on groups, so a condition reading the
  group's attributes reads what the host passes `Apply` there, and without `Config.ResourceOf`,
  where the group as stored isn't all of it, refused once its transaction finds anything granted on
  it (`storedWhole`); and where no such deny bound the actor before it, one that does under its
  locks has it tried again. Under its locks it reads the denies on the group's path, where one binding
  the actor may stop it, or where none did, whether one now does, in one read with the actor's power
  to manage groups and its label values, as a change to members reads what it acts by
  (`reachAuthority`): read apart, an actor moving in between from the group giving it that power to
  one such a deny exempts deleted a group, and revoked what was granted on it, though at no moment
  did it hold the one and escape the other, and a change to members took access away so. The
  host's own writes make no check of an actor, so no freeze stops them.
- **Until when.** What the actor holds only until a time, through an expiring grant, an activation,
  or a membership or place in a group that ends, it hands on only until then: `authorityOn` reads
  when each grant's holding ends, in the statement that reads the grants, and a grant may end no
  later than the latest holding of each permission it hands on. An eligibility, a custom role's
  definition and a place in a group that gains an eligibility need what they hand on held for good.
  An exemption from a deny lasts so too. With the grants, the statement reads the denies on the path
  that bind the actor's keys but exempt it only through keys whose paths end, places in groups or its
  membership, with the latest end of those paths, where the deny binds it past then (`lastingSQL`,
  `exemptUntilSQL`); one exempting it by its identity or a path that never ends, or binding it no
  longer than it exempts it, is read as now, as none. What such a deny removes, decided as `handsOn`
  decides one, the actor holds only until its exemption ends (`exemptUntil`): `holdsFor` and `under`
  hand it on no longer, `decidedAs` tells grants apart by that end, a scope such a deny is on the
  path of is decided apart from others (`proven`, `alike`), and `SetRole` giving more below the
  tenant reads them there as the denies binding the actor (`belowSQL`), though narrowing or
  deleting a role, which hands nothing on, asks the host nothing for them. Conditions are decided
  as of the change: a grant's is handed on with it, as what the actor holds under one it hands on
  only under the same, but a deny's can't be, so one holding only from a later time, as by reading
  `request.time`, bounds nothing handed on before then.
  Of the grants that count under a grant's condition, a decision reads only the role of each, how
  its principal carries it and whether it lasts until the grant ends, so `decidedAs` decides a grant
  until the soonest time at or after its end that the longest lasting of a kind of them ends, and
  grants ending between two such times share a decision: grants of one role to the actor's many
  groups, each ending at its own hour, are one kind, so a change granting a role to a thousand
  principals, each until its own hour, walks the roles it lists once. `heldFor` and `under` read how
  long the actor's grants give each permission, and the power to change grants, once for each
  question, whatever end it asks about, so each later end is one comparison. Each authority
  indexes its grants once, the first time a decision needs it (`heldIndex`): by kind, so the
  grants giving a permission on a type are found from what each kind gives, once for the
  authority; its conditional grants unread by role and read by condition; and how long its
  unconditional grants of each kind last. So a decision under another condition walks only the
  grants whose condition is the same (`kindsLasting`) and the unread ones of roles giving what it
  can ask (`readEnding`), once for each role decided rather than for each grant, and whether a
  condition is kept (`kept`) is a lookup. Authorities of a call holding the same grants above their
  scopes, as on every scope a change to members reaches where the actor holds them on the tenant,
  share what of the index turns on those grants alone (`heldCommon`): their kinds, how long the
  unconditional ones last, the conditional ones by role and when each role's last ends, as first
  found, before any condition is read, the grants giving each permission on a type and how long the
  unconditional ones of them last; and which grants `readEnding` reads for each list of ends, as
  though none were read, by role, so each reads of them those it hasn't (`readAt`). Those a scope
  holds on itself, and on the containers nearest it, are indexed apart for it (`heldIndex.own`),
  where other scopes of the call share the rest but hold others there: each splits at the nearest
  depth of its path whose grants above another scope of the call splits on too, holding no more
  below it than above, and one holding the same grants as another stays whole. They are found
  together with the shared ones, in the order of its grants, as asked: `readEnding` finds again
  only the roles of its own unread grants. What each
  has read, and what it found of that, stays its own. Indexed for each, adding a member to a group
  granted a role on 5,000 clusters, by an actor holding conditional grants of 300 roles on the
  tenant ending after, walked them for each, twice, 5.9 s, against 0.4 s without them; and keyed by
  all of an authority's grants, one of the actor's own on each cluster had them all indexed for
  each, 4.7 s, against 1.4 s without it; split only at the scope itself, one on each cluster's
  workspace, 8.7 s, against 2.8 s with every cluster in one, where split at the workspace too, a
  change reaching 1,000 clusters of one workspace took 8% longer. Where each scope splits is found
  in one walk of its grants: each depth is told by how many grants are above it and a sum of their
  positions, mixed, and those above are keyed only where another depth's are told alike, as keyed
  at every depth, a change reaching 2,000 clusters under a chain of 30 workspaces took 2.8 s,
  against 1.2 s under one. Where no constraint is configured and no deny or exemption is on a
  scope's path, what the grants above a split scope prove of a grant of no condition, alone, holds
  on every scope sharing them (`baseProof`): such a grant counts only grants held for good or until
  a time, which a scope's own grants never take from nor end sooner, and found of the kinds held so
  alone (`alwaysFor`), it reads no condition. A grant they don't prove, or one under a condition,
  which reads conditions as it goes, is decided on the scope's own grants, so what a scope's own
  grant lets the actor hand on it hands on there alone. Decided on each, adding a member to a group
  granted a role of 1,000 permissions on each of 1,000 clusters, by an actor holding it on the
  tenant and another role on each cluster, took 4.4 s, against 0.15 s without those; and proved of
  every kind above each of 50 workspaces, beside conditional grants of 300 roles of 1,000
  permissions on the tenant, a change reaching 300 of their clusters took 15.7 s, where it takes
  1.4 s. How long the grants giving a
  permission on a type last, and give the power to change grants there, is found once for each read
  of conditions, the unconditional ones together, and of the power the others by condition
  (`givenFor`, `powersFor`), so `heldFor` and `under` under another condition look it up rather than
  walk the grants giving it (`giving`). Of the conditional grants giving a permission, those under
  the condition `heldFor`
  asks about are found as it asks, from the grants read under it, or those giving it where they are
  fewer: kept for every condition of them, a change asking about 1,000 permissions, by an actor
  holding grants giving them under 300 conditions, kept 300 for each, twice, an eighth of its time.
  Whether a condition reads the subject, which tells whether holding under it is holding under it
  for whoever is granted it (`sameFor`), is parsed once for every authority of a call: parsed for
  each, adding a member to a group granted a role under a condition on 1,000 clusters parsed it
  2,000 times, a third of its time.
  Walking every grant the actor held for each, a change granting a role under 1,000 conditions, by
  an actor whose groups held 8,000 conditional grants of a role giving nothing it asked, took
  2.6 s against 0.3 s without them, and adding a member to a group holding 1,000 such grants 1.8 s
  against 40 ms, both before the transaction and again under its locks; and walking those giving
  what it asked, adding a member to a group holding 4,000, where the tenant's members held 4,000
  of a role giving it, 6.5 s, against 0.2 s. Reading for each grant again which unread grants it
  could tell apart by their ends, a change granting a role to 1,000 under a condition, each until
  its own time, by an actor holding a grant ending before them of each of 300 roles of 1,000
  permissions, asked every role what it gives for each, 8.2 s against 0.2 s without them, and
  walked 16,000 grants of a role giving what it asked, ending before them, for each, 1.7 s.
- **Standing.** The host's answers rest on who is a member of what. `stand` fingerprints the
  memberships behind them, and `stillStanding` refuses the change with `ErrConflict` if any changed
  while the change waited for its locks. Only memberships in force at the call's time count,
  suspended and guests' too, and a group's identities only while theirs is, as `Members` lists
  them: counted as stored, an identity whose membership had ended, in none of its groups, changed
  the fingerprint as `DeleteExpired` removed it and its places, so every run clearing a group's
  departed members had the changes asking the host about that group tried again, though nothing the
  host could read of it had changed.
- **Sources.** Grants, groups and members from a source in `Config.Sources` are the host's: only
  `Import`, `ImportGroups`, `ImportMembers` and the host's deletes change them.
- **Custom roles.** `SetRole` redefines a role in place for every grant of it, so it asks
  `ValidateGrant` about every grant and eligibility the new definition widens, before its
  transaction, and under the tenant's lock refuses with `ErrConflict` if those changed meanwhile.
  A grant widens by what it gives through its principal, as checks read it
  (`redefinition.widensTo`): one to the tenant's members of a privileged role, or to the public of
  a role not marked `Public`, gives nothing, and widens once the role gives it something, however
  the role changed, as narrowing it so that it is no longer privileged does. On each scope a grant
  that widens is on, the denies on its path that remove from the actor a permission the role will
  give refuse the change, as they would refuse `Apply` granting it there; on the others, only those
  removing its power to change grants there do. Scopes the actor's grants and the denies on their
  paths can't tell apart are decided once (`alike`), told apart by each grant's id and each deny's
  scope and id, whole: an id holds any text but NUL; and where a deny has a condition, by the
  resource, or a container's depth, as a deny's condition is evaluated within a budget for each
  scope of the path, which conditions stored past their bound can spend on a shorter path alone. A
  grant to the tenant's members of a privileged role is read there as one to a principal named one
  by one (`widenedTo.reaches`): a catalog change that has the role no longer be privileged gives
  them what it gives, what the redefinition added too, and asks no one. The constraints are decided
  so too where a grant widens, or a role listing it is granted, on that scope, as `Apply` asks them
  there, not only on the tenant, as `mayDefine` does: of each such scope as `Config.ResourceOf`
  gives it, once, whatever they would answer of no resource, as one that tells resources apart can
  answer nothing there, of the power to change grants there, which `changesStopped` asks only of no
  resource, and of what the role gives where the grant reaches, as `Apply` walks it: on a resource,
  for that resource's type alone, a `<type>:grant` of another type being a permission like any
  other there, which only the constraints are asked about, as `mayDefine` decides holding it
  (`handsOnAt`). So widening a role granted on a resource of one type to give another of its
  types' `:grant` needs only the power to change grants on that other type (`holdsRole`), but
  `Apply` granting the role again on such a resource asks the actor to hold that permission for the
  resource's type, as it asks of every permission, so it refuses an actor that holds it there only
  through the power, not through a grant giving it there as the widened role itself does: an
  accepted limit, failing closed, as the role can still be granted on a container or the tenant.
  A holder of the widened role on the resource holds that permission there but changes no grants
  with it, as nothing on a resource of one type is of another. Their answers are read back under the lock, where a scope it gives more on that
  they weren't asked about refuses it with `ErrConflict` (`handedOnStopped`, `handing`). Without
  `Config.ResourceOf`, a scope is asked about as stored where that is all of it (`resolves`), and
  otherwise of no resource, which stands for every such scope. A scope where a role listing it is
  granted counts only where its holders may grant it there: by a `<type>:grant` that role gives for
  that type, on scopes of the type the grant reaches, as nothing reaches the tenant but itself
  (`handingOn`). Each scope costs a `Config.ResourceOf` call and the walk `Apply` granting the role there
  makes, as `ValidateGrant` is asked about each grant it widens. A scope read as stored, as the host
  no longer has it, that the change comes to give more on while it waits refuses it with
  `ErrConflict`. A role's lists are compared sorted and without repeats (`canonical`), as one
  written around the package can hold them in any order, so renaming it is no redefinition, and
  setting a role, deny or eligibility again as it is stored changes nothing (`canonicalSQL`). A
  role lists in `GrantableRoles` only roles one of its `<type>:grant` permissions, on a type it is
  for, lets its holders grant (`lets`), so `holdsRole` checks the actor's power to grant each. It
  keeps a listing that already hands nothing on as stored, as once the role listed was narrowed, so
  renaming it needs only the power to define it.
- **Eligibilities.** `SetEligibility` lets a principal `Activate` a role for a while, perhaps
  only with approvers or a `requires` condition. An activation is a grant that ends no later than
  its eligibility expires, or its holder's membership or place in the group the eligibility names
  ends. It records the eligibility it was made through, by its principal's key
  (`activated_through`) and its id (`eligibility_id`), and rests on its holder reaching that
  principal: its own identity, through its membership, or a group, through the places in groups
  from it. Of the eligibilities that allow it, it is made through the one whose path from the
  holder lasts longest; of those lasting alike, one needing no approval, then its own, whose path
  every other rests on too, so leaving a group ends none its own eligibility would keep unless that
  needs an approval the group's doesn't; their requirements are evaluated cheapest first, as a
  check's conditions are, and the choice is made of those that hold. Between groups whose paths
  last alike it is by their approvers, requirements and keys, so leaving one can still end an
  activation another would keep. A change ending a membership or a place sooner, or removing it,
  holds it, in order, reads the activations of the identities it ends it for and holds them, before
  it reads the time it decides at, and once it has ended it, in a later statement, cuts each short
  to the latest end of the paths left to its principal, or ends it, whatever another eligibility
  would allow: worked out again from every eligibility the holder reaches, one whose requirement or
  approver it never met would count. Held, a change ending another of an activation's paths at
  once waits for it, and reads the paths it left: each reading them first would read the other's as
  left, and neither cut it. `Activate` holds the places it can rest on until it commits, in the
  statement that reads the keys it finds its subject eligible through, so the two wait for each
  other, and a place nested between them makes no one eligible. Setting the eligibility again or
  deleting it leaves its activations to their own ends, or to their holders leaving its group:
  where labels or a freeze can refuse it, `ChangeMembers` reads the activations of the members
  leaving made through the groups it reaches, each principal's once however many of its places end
  (`activatedBy`), and checks each one's scope as a revoke there, and `DeleteGroup` refuses a group
  they rest on. Both read them only once they hold the places they end (`restingIn`, and
  `unrested` once `holdGroups` holds them), so an activation `Activate` commits while one waits
  for them, through an eligibility deleted meanwhile, is read as one made before: `ChangeMembers`
  finds it in `stillReached`, which it hadn't checked, and is tried again (`ErrConflict`), and
  `DeleteGroup` refuses it. Read before them, it would be ended unchecked.
- **Approvals.** Approving decides access on the scope, so on a labeled one an approval counts
  only from an approver whose own label values satisfy the label: read before the transaction and
  again under its locks, with the constraints' answers on them sealed, as an actor's are, and
  with none of a request's attributes, as the one passed is the activator's: any read of
  `request.attributes` by a condition of them, a test of an attribute's presence included, fails,
  so a grant's gives nothing and a deny's applies. `SetEligibility` doesn't check the approvers it
  names, whose values, and their groups' members, change after it: `Activate` checks the one
  approving.
- **Activations stored before migration 0012** record what migrating found: the one eligibility
  for their role on their scope whose principal their holder reached then, or, where it reached
  several or none, nothing. The first change re-checking one that records nothing ends it, as which
  path it rested on can't be told; activating again until later records it. The package had no
  release before it, so only a developer's database holds them, and none lasts past
  `MaxActivation`.

## Lists and searches

```mermaid
flowchart LR
    subgraph hostq["Host's query, one statement"]
        rows[("Host table:<br/>tenant, id, path text[], labels text[]")]
        pred["WHERE Filter's predicate<br/>AND the host's own conditions<br/>ORDER BY ... LIMIT ..."]
    end
    filter["Filter(subject, permission,<br/>tenant, type, columns)"] -->|"SQL and arguments"| pred
    pred -->|"reads in the same snapshot"| g[("rbac_grants, rbac_denies, rbac_roles,<br/>rbac_memberships, rbac_members")]
    rows --> pred
    reach["Reachable"] -->|"scopes: All, Scopes, Conditional,<br/>Except, ConditionalExcept, Labels"| other[("Another store")]
    holders["Holders(permission, resource)"] -->|"each identity, its groups,<br/>the members, the public"| review["Access review"]
```

- **Filter** returns a condition for the host's own query, which reads the grants in the same
  statement as the rows, so sorting and pagination work and nothing changes between deciding and
  reading, for the query it was built for: build one for each. It never keeps a row Authorize would
  refuse, and none where the query's session limits GIN scans (`gin_fuzzy_search_limit` other than
  0), as the denies naming the subject are found through GIN indexes, which then return part of
  them, and the package doesn't set the host's session: a test of no row, which the plan makes once.
  Nor where its client_encoding isn't UTF8, in which PostgreSQL converts the condition's arguments,
  the subject's keys among them, which would then match none of the denies naming it. Nor, but for
  one built in `AsOf`'s read, where `AsOf`'s settings stand in the transaction (`rbac.as_of`), as
  history's views then stand in for the tables; and one built there keeps none but in a read of the
  same time of its own installation, the package's schema in one database of one cluster: the views'
  schema, by oid, as the current schema, the database, by oid (`databaseSQL`), as History's
  generation reads it, and the cluster (`rbac.as_of_cluster`). It names the tables by the read's
  path, so in another installation's read at the same time it read the other's views, and kept what
  the other's grants gave: a schema's oid is unique only within a database, and one made from
  another as its template copies them all, while every database of a cluster has its system
  identifier; and the views read every cluster's records, as another cluster's schema can have the
  oid. Not the timeline, which History's generation reads too: two copies promoted from one primary
  take the same, and a hot standby, where `AsOf` reads, can read only its last checkpoint's, minutes
  behind a promotion; a hot standby's history is the primary's as far as it has replayed, and a
  promoted copy's as far as it had when promoted, so a condition is built on the server its query
  runs on.
  The views read only their read's tenant, where one of another tenant finds nothing of its own.
  Its operators and functions are found by the host
  session's search_path, which can name a schema another role creates in: PostgreSQL takes one
  exact in its types there over pg_catalog's of any array or element wherever the path names it,
  after pg_catalog too, as `&&(text[], text[])` over `&&(anyarray, anyarray)`, which kept every row.
  So the condition names pg_catalog's for each function and each operator of arrays, as
  `OPERATOR(pg_catalog.&&)`, and for each comparison with a host's column, whose type is the
  host's: of a `varchar` or domain tenant column pg_catalog has no `=` exact in its type, so
  `=(varchar, varchar)` on the path was taken, ran in the host's query, and answering false kept no
  row; and of a `varchar[]` path a row's own key, read among the denies on resources of the type by
  `=(varchar, text)`, kept a row a deny on it denied. pg_catalog's `=` reaches text's through the
  column's cast, which an index on the column serves as before. It leaves to the path only those
  pg_catalog defines of the very types they compare, as `=` of text, which it finds in pg_catalog
  first unless the path names another schema before it (Database roles). The package's tables and
  `rbac_tenant_keys` it names by the schema whose `rbac_grants` its own count read
  (`packageNamespaceSQL`, `qualified`), not by the host session's path, which can name another
  schema first: an empty `rbac_denies` there kept a resource a deny denied, as did a
  `rbac_tenant_keys` giving no key, a `rbac_grants` kept what it granted, and a `rbac_memberships`
  what a suspended subject's grants give. A qualified name is the same table or function, so plans
  are unchanged, the GIN indexes of denies, which `rbac_tenant_keys` is matched by, too. One built in
  `AsOf`'s read names them by the path still: the read's names the views' schema first, holding a
  view of every table the condition reads, and then the session's, whose current schema `AsOf`
  requires be the package's, as it finds its views beside it, so no other schema stands in there;
  named by the views' schema, one run once the read returned read the views without its settings and
  failed, where its guard keeps no row, and named by the package's it read the tables as they are
  now. It keeps only the rows
  whose own key is of the listed type, as a grant on a container reaches every row under it, of any
  type, so one table can hold several.
  The planner has no statistics of a path's first key and counts a test of it alone as keeping one
  row in 200, which would turn a sorted page of a table of one type, whose condition no index
  serves, into a read and sort of the whole tenant. So the type picks the keys a row's denies are
  looked up by, which the planner counts alike whatever they are: a row of another type has none, so
  its lookup is unknown rather than false, and the row is left out. The subject's grants are matched
  through the path's
  GIN index, which merges the rows each finds, so its cost for each row grows with their number.
  Past a few on resources of the listed type, each row's own key is looked up in a hash of them, and
  past 128 on containers and the tenant, or past a few alongside those, each of its keys in one
  object of them all, so one with a grant on everything it created costs a row a few lookups; no
  index serves that, so the query reads every row of the tenant its other conditions keep. Denies
  are looked up so whatever their number: those on resources of the type by the row's own key, and
  those on containers and the tenant by each of its keys. Those naming the subject or its groups are
  read by those keys alone. Those naming the public or the tenant's members bind everyone, and any
  number of them can be on scopes of other types, which no index tells apart: while fewer than 16
  denies are on scopes of the types a list reads, it reads those by type, and otherwise finds the
  ones naming everyone by those keys, so a tenant with many of both has every list read every deny
  naming everyone. A row's label is tested by looking each of its values up, byte for byte, in
  objects the statement builds once of the values the subject's holding allows, and of each `AnyOf`
  dimension it holds some values of but not all, that dimension's values and those it holds, so a
  row costs a few comparisons for each of its values however many the dimensions declare, in a
  custom plan or a generic one: an array's containment or overlap would compare each with every
  value declared, and `= ANY` hashes only an array a plan holds as a constant. The planner counts
  each lookup as keeping a third of the rows, so a dimension held whole or not at all has no test of
  its own, which with many declared would have a sorted page planned to read every row.
- **Reachable** returns the same as scopes, for a host that keeps its resources elsewhere. They hold
  for resources of the listed type alone: a scope reaches everything under it, of any type, so a
  store holding several keeps to the type itself. Conditional grants and conditional denies come
  back apart, to check one by one.
- **Holders** lists who may do a permission on a resource, for an access review. That is each
  identity, through its own grants and its groups', with the tenant's members and the public as
  one holder each. It marks holders that hold only under a condition, or that a deny, a
  constraint or a label may refuse. It evaluates no condition, so it lists too many rather than
  too few: a conditional grant or deny marks its holder whatever the condition reads, the resource
  alone too, and a deny leaves out whom it binds only where it has no condition
  (`boundByDenies`). For a labeled resource it reads every identity's label values'
  grants and denies in one statement in the list's snapshot, and narrows that read once for all of
  them to the roles giving values (`valuesOfAll`), so each identity walks only its grants of those:
  narrowed for each, 1,000 holders, the tenant's members granted 300 roles of 1,000 other
  permissions, read every role again for each holder, 300 million entries, in seven seconds. It
  decides each one's values evaluating no condition either (`runs.unevaluated`): it keeps and marks
  a holder by its values a condition takes part in deciding, a grant's or a deny's, whatever the
  condition comes to (`listing`), so a conditional deny counts as one that can't be evaluated, and
  a conditional grant gives nothing beside them. Evaluated for each holder and set aside, a value
  granted to a group of 1,000 under a condition costing hundreds of steps took Holders a second,
  where granted under none it took 33 ms, to list the same.

## Labels and exclusive values

A label is mandatory access control above every grant. The host declares dimensions in
`Config.Labels`, with `Config.ResourceOf`, through which changes read the labels of the scopes they
reach, the tenant's and its groups' among them: `New` refuses labels without it. A subject holds a
dimension's values as permissions, `dimension:value`, which roles for the tenant alone give, granted
on it, and a labeled resource is allowed only to a subject whose values satisfy its label. A custom
role stored for another type too, as one defined before its dimension was declared can be, is read
as giving none of them (`current`), privileged and public as the whole role is, so no grant below
the tenant gives one, its grants count toward no exclusive dimension, and a check of a value and
`Permissions` decide it by the same grants.

```mermaid
flowchart TB
    subgraph dims["Config.Labels"]
        allof["AllOf: compartments,<br/>every one needed"]
        anyof["AnyOf: releasable-to,<br/>one is enough"]
        ordered["Ordered: levels,<br/>this one or a higher one"]
        excl["Exclusive, on an AllOf or AnyOf one:<br/>values that conflict, at most one held"]
    end
    grants["Grants on the tenant of roles<br/>giving dimension:value"] --> holding["Holding<br/>(holding, permissionsOf)"]
    holding --> sat{"Satisfies(resource.Labels)"}
    sat -->|"every dimension satisfied"| ok(["allowed, if the grants allow"])
    sat -->|"one not"| no(["refused, Decision.Label names it"])
    holding --> two{"Two values of an<br/>Exclusive dimension?"}
    two -->|yes| none(["holds none of them,<br/>Decision.Label names it"])
```

- **Values are decided on the bare tenant.** Every check decides a label value or a power to release
  on the tenant with no attributes or label, whatever tenant resource it is passed, as `Holding`
  reads them for a labeled check, which can't know what tenant the host means. So a check of a value
  and a check of a label agree, and an actor hands one on only as it holds it. A condition of theirs
  can't read the tenant's attributes: any read of them fails, a test of one's presence included, so
  a grant's gives nothing and a deny's denies, rather than hold or lift for what the bare tenant
  lacks. A constraint deciding them by the tenant's state reads it itself, through its `q`.
- **A change decides each value once.** A change checking the labels of many scopes by one read of
  the actor's values, as one to the members of many groups, decides each value once in each phase,
  when a label first asks for it (`decidedBy`), and shares what the conditions it evaluated came to
  across them (`runs`), so a condition that doesn't read the action runs once for all of them. Each
  value is still decided on budgets of its own, which pay for every condition they read, whether
  they ran it or a value before them did, so it decides as a check of it alone would, and what one
  label asked for first never changes what another is decided by. `ChangeMembers` decides the
  groups' labels and those of the scopes its members gain or lose access on by one such read in
  each phase: before its transaction, the values `mayManageGroups` read with its power over the
  members, which `mayReach` shares with the reads of its power on the scopes; and under its locks,
  one read of its power over the members and on every scope it checks (`reachAuthority`), whose
  values decide them all, so it held every power it acts by and every value a label asks for at
  one moment. Read again with its power on the scopes, a value was decided twice in each phase, and
  a condition of it that doesn't read the action ran twice. Each walks only the read's grants
  of roles giving values or powers to release, and of each role only those, privileged and public
  as the whole role is, which the first decision narrows the read to, reading each role once
  (`labeling`): a holding decides by nothing else, so the actor's grants of other roles, however
  many or large, cost a label nothing. A check deciding a subject's values, as `Authorize` of a
  labeled resource, `Holding`, `Filter` and `Reachable` do, narrows its read so too, and `Holders`
  its one read of every identity's values, once for all of them, so each identity's decision walks
  that read as it is (`narrowed`). `Reachable` and `Explain` narrow theirs before they read the
  conditions of its grants (`valuesOn`), so they look up those of roles giving values alone: read
  first, a group's grants of a role giving none on the tenant under a condition, 2,000 of them, cost
  each 6,200 pages, against 220 with no condition.
- **Releasing and writing.** `ReleasePermission(dimension)`, held on the tenant, is the power to
  release data to a looser label in that dimension, so only a holder of it can downgrade data. A
  `Holding`'s `MayWrite` and `MayRelease` say whether data read under one label may be written, or
  released, under another.
- **Exclusive values are checked when they change.** A change that would let anyone hold two
  values of an Exclusive dimension is refused, after its writes and under its locks. `Conflicts`
  lists anyone left able to, as a catalog change can leave them. Which values an actor holds none
  of, and so can't hand on, a change reaching many scopes decides from each path's grants
  (`authorities`), reading each of its roles' permissions once for all of them. Where no dimension
  is exclusive, nothing is read. Of the tenant's custom roles, the check reads only which values
  those giving one give, found by their permissions in the statement (`customExclusive`): read
  whole and derived under the tenant's lock on exclusive values, 299 roles of 1,000 permissions,
  giving none, had a `SetMemberships` of one member take 600 ms, against 6, while every change in
  the tenant waited.

## Transactions and locks

Changes take PostgreSQL advisory locks, named by the schema holding the tables, as every session
reaching them names it whatever its search_path, so two changes to the same rows run
one after the other, each taking its locks in one order. A name gives the schema and the tenant
each with its length, as either may hold `/`, so no two locks have one name (`lockName`). A lock's
key is the first 8 bytes of its name's SHA-256, computed in Go (`lockKey`), so the locks of two
tenants meet only where a name is found whose key is another's: some 2^64 hashes to match one
key, and 2^64/n to match any of n, which takes knowing their names. PostgreSQL's
`hashtextextended`, which keyed them before, can be inverted: a tenant's admin could name a group,
in a millisecond, whose lock was another tenant's own, and hold every change there back while
changing it. A lock no id names, a tenant's own, its exclusive values', its nesting's or
`Migrate`'s, takes its key as two int4 keys, which PostgreSQL holds apart from every bigint key,
as a scope's or a principal's lock takes: no id an actor chooses reaches one, however the hash
fares. The batch taking a change's locks reads the schema too, and names them by the schema the
process's last locks were taken in, taking each only where its statement finds the tables there:
unless each did, the change takes them all again by the schema the batch read first, a round trip
more (`takeLocks`), so a schema renamed while the batch waits leaves none of the later ones
untaken. The locks last until the transaction ends, so under `WithTx` two host transactions
changing the same scopes or principals in opposite orders can still deadlock, as can a change that
also writes rows it doesn't lock: PostgreSQL fails one, which matches `ErrConflict`.

```mermaid
flowchart TB
    excl["exclusive/tenant, two int4 keys<br/>first, where a dimension is Exclusive"] --> tshared["tenant/tenant, shared, two int4 keys<br/>every change but DeleteExpired, which takes none"]
    tshared --> scope["scope/tenant/type:id, exclusive, a bigint key<br/>each scope a change writes, and in their order<br/>nesting/tenant, two int4 keys, where it nests or deletes groups"]
    scope --> princ["principal/tenant/kind:id, exclusive, a bigint key<br/>each principal it names"]
    texcl["tenant/tenant, exclusive, two int4 keys<br/>SetRole, DeleteRole, DeleteTenant,<br/>and past 64 scopes and principals together"] -.->|"instead of the shared lock<br/>and the scope and principal locks"| tshared
```

- **READ COMMITTED.** A change runs at READ COMMITTED, as its checks under the locks must read what
  committed before the locks were taken. Under `WithTx` the host's transaction must be at READ
  COMMITTED too, as must one `Migrate` is given.
- **One goroutine at a time on a transaction.** An Authorizer bound to a transaction or a
  connection, as `WithTx` and AsOf's read give and `New` returns on a `pgx.Tx` or a `*pgx.Conn`,
  runs every call on that one connection, which pgx doesn't make safe for concurrent use: calls on
  it from several goroutines at once can panic in pgx's watch of a context, fail as the connection
  busy, or race on what the connection keeps, as the map of its cache of prepared statements,
  whose concurrent use the runtime ends the process for. The package adds no guard, as pgx adds
  none: one that made overlapping calls take turns, or refused them, made a hook's call back in
  wait for what its own goroutine held, some for good, where pgx failed fast or ran it. A hook
  calls back in one call at a time, between a call's statements, as constraints and `ValidateGrant`
  are asked, or in a change's savepoint, as `OnChange` is. For an access review in parallel, a
  host runs several `AsOf` calls on a pool's Authorizer, each in a transaction of its own. New's
  Authorizer on a pool is safe for concurrent use as the pool is, and one on a host's own DB as
  that is.
- **A host's own DB.** One that is neither a pool, a connection nor a `pgx.Tx` begins with `Begin`,
  and its first statement sets the isolation a change or a read of one snapshot needs (`isolated`):
  another level first, then that one. A savepoint of a transaction under way, as a wrapper around
  the host's own gives, may set the level its transaction has but no other, so it refuses one of
  the two, and the call runs on the host's transaction, as under `WithTx`; setting the one level
  alone, a savepoint of a transaction at it passed for a transaction of its own, and `Migrate`
  bounded its waits there and left them so in the host's transaction.
- **A savepoint that can't end.** Beside a query's rows left open, as by a hook returning early or
  panicking, or `AsOf`'s read, the connection runs nothing else, so pgx refuses the release or
  rollback of a savepoint the call began; it marks the savepoint ended all the same, so nothing can
  end it later. A transaction of the call's own whose end fails, pgx closes the connection of, and
  the server rolls back; but a savepoint of the host's stands with all the call did there, and the
  call ignored that: a change `OnChange` vetoed committed with the host's transaction, and `AsOf`
  left its settings, so checks on that transaction read every table as of its time and allowed what
  a grant deleted since gave. Every end of a savepoint, a change's (`savepoint`), a read's on a DB
  sending no batch (`plannedQueryOf`, `plannedStepsOf`), `AsOf`'s and the one `repeatableRead` rolls
  back, reads the connection once it fails (`stands`): still open, and in a transaction, it stands,
  and the call's error, or the error a panic through it panics with again, matches `ErrRollback`,
  which tells the host to roll back. But a commit or release PostgreSQL refused, of what isn't known
  to be a savepoint, as on a host's wrapper around a pool, isn't read (`released`): a transaction of
  its own then ended, and a pool's `Tx` has handed its connection back, so the read raced another
  goroutine beginning on it, and said its transaction stood; a savepoint's release refused aborts
  the host's transaction, so nothing in it can commit or be read. As a host may yet go on in that transaction, the statement
  setting planner settings that every read and change sends first (`settingBatch`) reads
  `rbac.as_of` too, in the same round trip, and every check, list, search and change refuses one
  where it is set (`settingsSet`), but those of the Authorizer `AsOf`'s read is given (`asOf`),
  which pass that to the statements they send (`plannedStepsOf`, `plannedQueryOf`): decided by the
  DB's type instead, every way a host's hook could make another Authorizer of the read's transaction
  carried it, `New` of it, of a DB wrapping it or of a savepoint begun on it, and read the time's rows
  by the present clock, allowing grants and label values revoked since; and a
  `Filter` condition of no time keeps no row there, and one `AsOf`'s read built none but where
  that read's `rbac.as_of`, `rbac.as_of_cluster`, database and views' schema stand, as once it
  returns it would read the tables as they are now by a time past, costing nothing measurable: 2,000
  `Authorize` under `WithTx` took 547 to 588 µs each with it, and 562 to 588 µs without.
- **Rows in one order.** Under its advisory locks, a change holds the rows it may wait for in one
  order of tables, each table's in its own order: eligibilities (by scope, principal and id), denies
  (by scope and id), memberships, places in groups (by group, principal and source), and grants (by
  scope, principal and id) last. A statement holding several of a table's rows finds them by their
  keys, sorts what it found by that order, and locks each by its key on its own, in a nested loop
  over the sorted rows, which takes them in the order it is given (`lockedInOrder`, `lockedDenies`,
  `revokedSQL`): so it locks the rows it found in the order it sorted them, as one locking them
  as a scan of the table found them, sorted, did, without a plan reading a whole index in that
  order to find them. `DeleteGroup` and `DeleteGroups` (`holdGroups`) hold eligibilities,
  denies, places and then grants with the activations resting on the places; `DeletePrincipal` the
  same, an identity's membership before its places; `DeleteScopes` eligibilities, denies and then
  grants; `SetMemberships` every membership it sets, places and then activations; `ChangeMembers`
  and `ImportMembers` the memberships they join with (`holdJoining`), the places they write
  (`restingIn`) and then the activations resting on those; `DeleteMembers` and `ImportGroups` places
  and then activations; `Activate` the places it can rest on, shared, and then its activation of the
  role; `Apply` the grants it revokes, and those it grants again until an end; `Import` those it
  grants again until an end; `DeleteRole` the role's eligibilities and then grants; and
  `SetEligibility`, `DeleteEligibility`, `SetDeny` and `DeleteDeny` the row they write. A membership
  is held only under its identity's lock, and by `DeleteExpired`, which waits on no row, so no two
  changes hold memberships and places in other orders; and a group's row only under the group's
  lock, which a change takes to write or delete the group, or a place in it, whose insert holds the
  group's key. `DeleteScopes` holds its scopes' locks and `DeletePrincipal` its principal's, so
  neither waits for the other, and both delete the principal's grants and eligibilities on those
  scopes: each locks them in the order of their scopes first, eligibilities before grants, so they
  don't deadlock. `DeletePrincipal` takes its principal out of the approvers and exemptions it
  locked alone, by their ids and the versions it locked, in its next round trip: `SetEligibility`
  and `SetDeny` take no lock of the identities they name, so one naming it can commit in between,
  which, matched again by its key, would be locked out of order, and two removals of identities it
  names both would deadlock. It is left naming it, as one set after the removal is, for a later
  removal. `DeleteGroups` needs no such care, as setting either takes the lock of each group it
  names, which the removal holds. A revoke locks the grants it deletes in that order too, as a
  change ending places in groups ends activations among them without their scope's lock.
  `DeleteRole` removes a role's grants before its eligibilities, which it holds already, and holds
  the tenant's lock exclusive, so no change runs beside it but `DeleteExpired`, which waits on no
  row. A host transaction making
  several changes takes each one's rows in this order, but not all of them together: two that make
  the same changes in opposite orders can deadlock (above). The order a statement locks its sorted
  rows in is how PostgreSQL plans it, not a promise of SQL: a subquery holding `FOR UPDATE`,
  `ORDER BY` or `DISTINCT` is never pulled up, a lateral reference into one makes it the inner side
  of a nested loop, and a statement locking rows is never planned in parallel. The tests hold each
  row a change locks in a transaction of their own, and check that it waits for them in this order
  under each plan.
- **One snapshot for reads in several statements.** Explain, Reachable and Holders read in one
  REPEATABLE READ, READ ONLY transaction of their own on a pool, and AsOf in a REPEATABLE READ, READ
  ONLY one it rolls back. Explain, Reachable and Holders read what label values are decided by in
  it, and decide them after it, as the constraints are asked outside it. Under `WithTx` they read on
  the host's transaction at its isolation, AsOf in a savepoint: at READ COMMITTED each statement
  reads a moment of its own, so a change committing between two can mix two states, and for AsOf,
  history of a time not yet final. A read that fails returns nothing beside its error, on the host's
  transaction as on a pool: what it had read by then, as Explain's grants allowing or Reachable's
  scopes, is no answer, as any error means no. A check on a pool, which reads the grants in one
  statement and, only where a conditional grant is all that gives something, their conditions in
  another (`conditionsOf`), as a snapshot's transaction would cost every check two round trips more,
  can find a grant read in the first gone by the second: revoked, or replaced by a new grant as a
  change extending a conditional grant stores one. Read as a condition nothing meets, a grant
  replaced by one under the same condition denied what every moment allowed, and Authorize
  disagreed with Explain. So the check reads the grants again and decides again (`reread`):
  `Authorize`, with the label values read with them, `Permissions`, `Holding`, `Filter`'s holding,
  `Grantable`, and a read of one snapshot under `WithTx` at READ COMMITTED. The first four do only
  where the grants found don't give what one gone gave (`conditionsFound`): a grant found, under
  the condition it has for good, gave it at the first statement's moment, so that decision stands,
  and a check beside a grant a change kept replacing doesn't lose the race every time. It stands
  only as that moment's check reached it: before each condition evaluated, the budget of each
  permission a gone grant gave is charged the most the gone one can have cost before it
  (`budget.owe`): sorted before it, the gone one's condition is no longer, so it cost at most
  compiling that many bytes and `maxCost`, and sorted after it, nothing yet. Read as a condition
  nothing meets alone, it cost 41 and sorted first, so with conditions stored past their bounds,
  what its own would have spent was left for the grants after it, and one past the budget at every
  moment allowed. Charged more than its own cost, it can only deny, which has the check read again;
  charged what 2 KiB of condition can cost whatever the grant evaluated, a dozen cheap grants a
  change kept replacing beside one that held used up a cluster's budget at every read, a few the
  tenant's, and the check ended as `ErrConflict`. Read
  again, a grant revoked for good is no longer read, and one replaced is read as its replacement;
  a race lost three times in a row is `ErrConflict`. Nothing is read twice unless a grant is found
  gone, so an ordinary check costs what it did. Conflicts reads in one statement, the custom roles with their
  grants, as a check and `broadExcludes` read them, so it lists what one moment held under `WithTx`
  too, with JIT off for it (`withoutJIT`). A read that sets planner settings for its own statements
  alone (`planned`, `plannedStepsOf`, `plannedQuery`), as that, `Holders`' read of label values, every
  read and change of the tables (`indexed`) and a change bounding a scope's conditions (`seeking`)
  do, sends them in one batch between a statement setting them, and `gin_fuzzy_search_limit` to 0
  (`exactly`), whatever the read's settings, which keeps each one's value in a variable of the
  package's own, and one putting them back, so the server puts the host's back
  however the call ends once it has sent the batch: where the statement fails, nothing after it
  runs, and the rollback puts them back; and the batch is read to its end where the call's reading
  of its rows fails or panics, so the pool, or a host recovering in its transaction, has the
  connection back. Set and put back in statements of their own, under `WithTx` a `Holders` refused
  for its ctx once its read had run left the host's transaction JIT off, as did one whose panic the
  host recovered from, as no savepoint of the call's rolls them back. Nothing else runs on the
  session within one batch, so no read, of the schema's tables or another's, can change the
  variables in between. A read holding settings across several statements (`planning`), as `AsOf`'s
  and `History`'s do, keeps the host's in the call instead, as a read between them may be planned,
  which changes the variables.
- **One time for a call.** A call reads `Config.Now` once, where it first needs the time: every
  statement it makes compares expiry with it, and every condition reads it as `request.time`, so a
  grant or a membership ending as the call runs can't meet a deny, a condition or label values of a
  later moment. A change reads it again in its transaction, once it holds every lock it waits for,
  advisory and on rows, where it decides again by what committed before them: read before a wait, it
  would decide at a time the wait left behind, as by an actor's power that ended while it waited,
  and store a place, a membership or an activation already ended. So a change holds first what it
  may wait for, the activations it may cut short and the grants it revokes, the eligibility or the
  deny it sets too, and picks what is in force to hold by its reading before the transaction
  (`callClock.earlier`), which is no later, so what was in force then is all that is when it
  decides, and perhaps more: `Activate` holds the places it can rest on as of then, and keeps of the
  paths through them those lasting until the activation's end from the time it reads once it holds
  them, as walking there would, and holds its activation of the role, which a change ending places
  holds with every activation of the identities it ends them for. `SetMemberships` holds the places
  of the memberships that had ended as of then, not those of every membership with an end: the
  places of one ending in between it removes without waiting (NOWAIT), or is tried again. Where the
  host's clock goes back between the two readings, what was in force at the first can be less than
  at the second, and the change is tried again (`wentBack`): a removal reads the second whether or
  not it found anything to hold by the first. A write's own locks take again what the change holds,
  an upsert's the row it conflicts with too: `DeleteExpired` takes no lock, and holds what it
  deletes until its transaction ends, a host's under `WithTx`, so a change holds first what it
  writes that one may be deleting, as ended by its clock: `SetMemberships` every membership it sets,
  `Apply` and `Import` each grant they grant again until an end, and `DeleteRole` the role's grants
  and eligibilities. A grant for good no expiry deletes, and a group's row, which a place's insert
  holds for its key, is held only under the group's lock. In the tests, a statement holding rows or
  taking an advisory lock once a change has read its time panics, and so does a change whose session
  waited for a row then, whatever the statement, as another session's watch of each one's wait
  events sees (`watched`). As of a time, it is that time.
- **No earlier than `DeleteExpired` deleted by.** `DeleteExpired` removes what has ended in
  transactions of its own, by its own clock: places in groups, then memberships with every place of
  theirs, each a batch at a time, passing over what a change holds (`SKIP LOCKED`). A change reads
  its time and then its actor in one statement (`readHeld`); a run by a later clock committing in
  between could leave that statement the place in a group a deny binds the actor by, which ended
  later, removed, and the membership or place its power comes through, which ended sooner, still
  there, as it hadn't reached it or passed over it: by its own time, the actor held the power and
  escaped the deny, a state no moment held. With no skew, `Apply` granting, `SetEligibility`,
  `Activate`'s check of its approver and a change to members read the time before the actor; with
  `DeleteExpired`'s clock ahead, every change and check could. So each batch records in
  `rbac_expired`, in the statement removing its rows (`expiredThroughSQL`), through
  `rbac_expired_through`, the latest time one of them ended at, which commits with them: a snapshot
  seeing any row a batch removed sees it. A read of an actor or a subject, `readHeld` and `keysOf`,
  decides at the later of the call's time and the latest time recorded that its snapshot sees
  (`decidedSQL`), and refuses where that is past the database's clock as it reads it once it has
  its snapshot (`expiredAhead`, `callClock.passed`), which no time a run recorded is while the clock
  doesn't go back, as none is past the clock as the run's statement began, before the snapshot that
  sees it is taken; the clock as the read's own statement began can be before its snapshot, as in a
  simple query, which plans a statement, and waits for its locks, first. Every
  expiry it compares is decided so too: every
  row it finds removed had ended by then, or is a place of an identity whose membership had, which
  gives nothing once it has, and the rows still there it decides by their ends, so it
  reads the state of that moment. The condition `Filter` gives the host decides so in the host's own
  statement (`filterAt`), which runs later than `Filter` read the time, and keeps no row where the
  time is past the clock (`filterHolding`). The call then decides at that
  time (`callClock.passed`): the conditions it evaluates, the label values the read decides and its
  statements after it read it as their time, `Explain` building what conditions read only once it
  has read the subject's keys. `Holders` reads the latest time first in its snapshot
  (`expiredBy`), so all its statements decide at it: by an earlier time, it would list an identity
  in a group whose place a run passed over, and named by a deny through a place the run removed,
  which at no moment held the permission and escaped the deny. A change's transaction in which a
  statement read the time before the read, as `stillStanding`, or a change to members reading its
  time before what the change reaches, decided that by the earlier time, so the change is tried
  again (`ErrConflict`); so is one whose last statement (`expiredBy`), in a transaction that read
  its actor, finds a later time, which a run committed after that read, as a statement after it
  could have read some of its removals by the earlier time: the check of an exclusive dimension
  would find a value an identity held until then removed, and pass a value the actor gave it by a
  power that had ended by then. The call reads the host's clock as no earlier than the latest time
  it found (`callClock.reading`), so the change's next try, which finds it before its transaction,
  decides there at it, and is refused again only where another run, while it runs, removes a row
  that ended after its time. What a change reads before its transaction only decides whether it
  goes on, which its transaction decides again, so there the call decides later where it finds a
  later time. The condition `Filter` gives with the label column holds the subject's label holding,
  which the query doesn't read, decided at `Filter`'s time. `Filter` reads with it when the
  subject's keys first change by time alone, the earliest end after then of its membership, or of
  its last path to one of its groups, as `endsSQL` walks them (`lapseSQL`): a place another path
  outlasts, from another source or through another group, changes none of them. The condition keeps
  no row where the query decides at that time or later (`filterHolding`): by then a run can have
  removed the place a deny binds it by and passed over the one its value came through. Before then
  its keys, and the denies binding and exempting it by them, are those of `Filter`'s time, and the
  grants in force at the query's time are no more than at `Filter`'s, so each row kept the subject
  could read at `Filter`'s time by the holding, with what runs removed since, which had all ended by
  then. Keeping no row at any later time, a run between `Filter` and the query would have emptied
  the result for any subject, though it removed nothing the subject held anything through.
  `Members`, `GroupsOf`, `Memberships`, `MembershipsOf` and `Conflicts` read by the call's time:
  each lists what only grows with the rows in force, so an element listed was in force then, and
  one left out had ended by then or by a run's time. A batch adds its own time and deletes those no
  later that no other run is deleting (`SKIP LOCKED`), through `rbac_expired_through`, which alone
  writes the table, as its owner, refusing a time past the database's clock, so runs never wait for
  each other, a run in a host's transaction left open too, the latest time stays,
  and a batch removing what ended sooner leaves it as it is. One time for every tenant: a run
  removes what has ended in every tenant, and recording a time for each would read them all first.
  The time is what the batch removed, not the run's clock: its rows ended by the run's `Config.Now`
  and by the database's clock both, so a host's clock set a year ahead can't have every later call
  of every host decide a year on, for good, as the latest time only moves on; and a call decides
  later than its own clock only where a run removed a row that ended after it. Recorded as the
  run's clock, every run, removing nothing or only what ended long before, had every call of a host
  whose clock is behind the run's decide later than it reads, and every change in flight as it
  committed tried again: with a run every 50 ms beside four sessions granting roles that end 200 ms
  on, 3.5% of changes, and none so. A place removed with its membership may end later, or never, but
  gives nothing once the membership has ended, which it records. `Activate`
  ends an activation its duration after the time it read once it held the places it rests on,
  which those places last until: deciding later shortens it, never extends it past them. History
  records each write to the table, as the entity `expired`, and `AsOf` doesn't read it: as of a
  time, a read decides at that time. Deciding at the latest time, unbounded, one row of a time far
  ahead, which the application's role could once write around the package, had every later call of
  every host decide then, for good, a deny binding through a place that ends before then lifted, and
  a condition reading `request.time` met; and bounded by the clock as a read reads it, as code
  before bounded it, a clock behind the one a run recorded the time by cut it to before what the run
  removed ended, and a read decided by the state the run left, which no moment held. So a read that
  finds the time past the clock refuses, as `ErrConflict`: a check, a list, `Holders`' snapshot
  (`expiredBy`) and a change alike; and `Filter`'s condition keeps no row, in the one test that
  keeps none past the holding's lapse too, which reads the clock once, while each use of the time
  (`filterAt`), reading only the snapshot, reads the same. A time is past the clock only where the
  table's owner disabled its trigger (`rbac_expired_until`), where the database's clock went back
  since a run recorded it, or on a hot standby whose clock is behind its primary's: there every call
  reading it is refused until the clock passes the time, and then decides at it. The comparison is
  exact, with no margin for drift between the clocks: however little the clock is behind the time, a
  row the run passed over could have ended between them, and deciding at the clock lets that through
  as any cut does.
- **Races** PostgreSQL refuses, such as a serialization failure, a deadlock between host
  transactions, or a lock waited for past `lock_timeout`, as one a migration holds, match
  `ErrConflict`, still wrapping PostgreSQL's error: try again. Every exported call maps them, as it
  returns (`conflicting`) where it queries outside `begin`, which maps its own, wherever an error
  holds one, beside others too, as `errors.As` reads one, reading the tree, however many errors it
  holds, in the order `errors.Is` reads it, to the first race or `ErrConflict` (`conflicted`), so
  one refused before a change's transaction, as in the reads that decide a change first, which under
  `WithTx` run on the host's transaction itself and can deadlock with a migration, in a read, or in
  a hook's statement, whose error a call returns as it is, matches too. Under `WithTx` the host runs
  its transaction again from its start: a statement refused on it outside a savepoint aborts it, and
  a savepoint, rolled back to, frees nothing taken before it, which the race can be over. The signer
  `Export` and `Checkpoint.Sign` are given is a hook too. Wherever a call reads a hook's error, for
  a race, for `ErrInvalid` or `ErrDenied`, as it reads `ValidateGrant`'s answer and decides what
  `OnRefused` is told of, or for `ErrNotFound`, it reads the tree in the order `errors.Is` and
  `errors.As` read it, and once it has read and queued ten thousand or so of its errors
  (`remembering`), each it can compare once (`holds`): one whose tree holds itself, as a host's type
  can by mistake, comes round again, which they read forever, so a call passes over what it has read
  and returns, though the host's own `errors.Is` of what it returns can still read it forever. Not
  from the first error: remembering one compares it whole, and a value wrapping an error holds all
  that one wraps, so a tree nesting such values thousands deep would cost the square of its depth.
- **Migrating.** `Migrate` applies each pending migration in a transaction of its own, under an
  advisory lock on the schema that holds another replica's migration back, and records it as it
  commits: so a migration takes its locks in the order it names them, the tables before history,
  whatever was pending before it, and a failure leaves the database at the last migration recorded,
  where code from before it can run on, so each migration must leave the tables as that code can
  use them. A migration waits at most 100 ms for any lock on the tables, as it holds those it took
  meanwhile, and gives way: `Migrate` rolls it back and tries it again, up to 10 times. That wait
  ends before PostgreSQL's deadlock check, which alone cancels an autovacuum worker blocking a lock,
  once a wait passes `deadlock_timeout`: where an autovacuum worker holds one of the tables as a
  migration gives way, the next try first takes each such table's `SHARE UPDATE EXCLUSIVE` lock,
  waiting a second past `deadlock_timeout` (`outwaitVacuum`, from `pg_locks` and the vacuum and
  analysis progress views, which any role reads), and then the migration's own. That lock conflicts
  with none a check, list or change takes, so none waits behind it while the migration holds none of
  its own. Each table is locked in a savepoint of its own: where its wait ends, as for a vacuum to
  prevent wraparound, which PostgreSQL never cancels, the try rolls back to that savepoint and goes
  on without that table's lock, to the next table's wait, and each try after waits so again, some 20
  seconds more over the 10 tries for each such table with the default `deadlock_timeout`. A wait for
  another replica's migration is bounded by the session's `lock_timeout` alone, and not tried again.
  On a host's transaction `Migrate` applies them all in one savepoint, with neither the bound nor
  the tries, as rolling back to the savepoint frees nothing the host took before. The schema's lock
  is named and keyed as a tenant's own is (above), by the schema it migrates. Only the role owning
  the tables migrates them, as a migration makes what it makes its maker's, and from
  `0028_as_of_views` on checks the schema of AsOf's views against it, which AsOf finds among that
  role's views (`asOwner`): another role is refused as `ErrInvalid` before the lock, but a
  superuser, which runs each migration as that role, by `SET LOCAL ROLE`, and is itself again after,
  where its login may set its role to that one, as PostgreSQL checks it against the login, and is
  refused as `ErrInvalid` too where it may not. It decides again once it holds the lock, before it
  reads what is applied, as the replica it waited for can have made the tables, or given them to
  another role, meanwhile: it reads the tables' owner by name at the statement's snapshot, as
  `to_regclass` reads the session's catalog cache, which keeps what it read before the lock until
  the session takes a relation's lock, which the advisory lock isn't, and only a table, not
  another relation so named. Where none are made, the role migrating makes them as itself, a
  superuser too, never as the schema's owner or the database's, which can be the application's
  role, and is refused where either is another role that may create there, below; under the lock it refuses any role, a superuser too, as `ErrInvalid`, naming the other,
  where `<schema>_as_of` is made and another role's, as `0028_as_of_views` would fail there after
  making every table before it the role migrating's, and before the lock and under it, where the
  schema is named in more than 57 bytes, which `0028_as_of_views` refuses for every role.
  Under the lock, and on a host's transaction before it too, where `historyUnwritten` reads the
  schema's tables there, it refuses as `ErrInvalid`, having made nothing, a schema holding
  what a migration would find in place of its own, run, or call as the role migrating, a superuser
  too, that neither the tables' owner (the role migrating, where none are made), nor history's once
  they are, nor a superuser owns (`plantedFor`): a relation, type or function named `rbac_`, in the
  schema or `<schema>_as_of`, and an `rbac_migrations` that isn't an ordinary table of the tables'
  owner, which `CREATE TABLE IF NOT EXISTS` would keep, with versions that skip migrations or a
  trigger that runs on each version recorded; a function or operator, which a statement whose
  arguments it matches better than pg_catalog's would call, as an overload of `hashtextextended`
  would be bound into `rbac_grants_key` and run as the tables' owner on every insert; any trigger
  on one of the tables, or on a relation in the views' schema, but those the migrations make, by
  table, name, function in the schema, timing and events, with no `WHEN` clause, arguments, column
  list or transition tables (`packageTriggers`), whoever made it: a trigger runs as the role
  migrating on a migration's writes and names no owner to trust. Refusing only one running another
  role's function let through, one review after another, what a trusted function runs: its `WHEN`
  clause, which ran another role's function as the administrator, or SQL text through pg_catalog's
  own functions, as `query_to_xml('SELECT f()', ...)`, depending on nothing another role owns; its
  arguments, which a superuser's function can run, as contrib `refint`'s `check_primary_key` reads
  the relation they name, which can be another role's view calling its function; and a table a
  superuser's function writes, as a host's audit trigger, whose own trigger is another role's. So a
  host's own trigger on a package table is dropped before migrating and made again after; and
  a type, domain, composite type, collation,
  conversion, text search configuration or dictionary, statistics object, foreign table or sequence
  no column owns. And it refuses a schema in which any other role, or `PUBLIC`, may create
  (`creatorIn`), as one could make such an object between the check and a migration's statement:
  the schema's owner counts, as the owner can grant itself `CREATE`, and so does a role that may act
  as it (`USAGE`, `SET` or `ADMIN` on it, not membership alone), as does the database's owner where
  `pg_database_owner` owns the schema, as it does `public`; roles that may `SET ROLE` to, or use
  the rights of, the tables' owner, history's or a superuser don't, as they could act as that one
  anyway, nor do those holding `ADMIN` on the tables' owner or history's, as the role that made it
  with `CREATEROLE` does, which can grant itself that role. On a schema holding none of the tables it refuses that only under
  the lock, as the replica it waited for can make them, whose owner may then create. Until those
  checks pass under the lock, the search_path is `pg_catalog, pg_temp`: the checks compare an oid
  with an integer or a regclass, for which pg_catalog has no operator taking both exactly, so an
  operator another role made in the schema, `=(oid, integer)`, was chosen, and ran as the role
  migrating, a superuser too, over a thousand times before the refusal (pinSchema). While
  migrating, the search_path is the schema and then `pg_temp`, after pg_catalog, so nothing in a
  schema later on the host's search_path is called in place of pg_catalog's, and no temporary
  table of the session is read in place of the schema's, as `pg_temp` named nowhere is searched
  first for relations, where a temporary `rbac_migrations` made `Migrate` apply nothing, and the migrations call PostgreSQL's
  functions by pg_catalog's name. Right after the advisory lock it locks the schema as an object
  (`pg_get_object_address`), which has the session take in the catalog changes committed while it
  waited, which the advisory lock doesn't: otherwise, where the replica it waited for gave the
  schema and the tables to another role, the session's search_path cache still reads that role as
  having no `USAGE` on the schema, and a superuser setting its role to it finds no current schema.

```mermaid
flowchart TB
    start(["Migrate on a pool or a connection"]) --> tx["migrateOnce: a transaction of its own,<br/>the schema's advisory lock, lock_timeout 100 ms"]
    tx -->|"the last try gave way"| vac["outwaitVacuum: SHARE UPDATE EXCLUSIVE on each<br/>table an autovacuum worker holds, waiting a second<br/>past deadlock_timeout, without each whose wait ends"]
    tx --> one["The first pending migration,<br/>recorded in rbac_migrations"]
    vac --> one
    one -->|"commits, more pending"| tx
    one -->|"commits, none pending"| done(["nil"])
    tx -->|"the advisory lock's wait<br/>ends (errReplica)"| conflict(["ErrConflict"])
    tx -->|"before the lock, and again under it: a role<br/>not owning the tables, unless a superuser whose<br/>login may SET ROLE to their owner; under it, none<br/>made and the views' schema another role's; none made<br/>and the schema named in over 57 bytes; under it, and before it<br/>on a host's transaction: another role's object<br/>a migration could find, run or call (plantedFor); another<br/>role or PUBLIC may create there, only under the lock where<br/>none are made (creatorIn) (asOwner)"| invalid(["ErrInvalid"])
    one -->|"55P03 or 40P01, after a backoff"| tx
    one -->|"its 10th try"| conflict
```

## History, export and AsOf

```mermaid
flowchart LR
    write["Any write to the<br/>package's tables"] -->|"trigger rbac_record,<br/>as history's owner"| hist[("rbac_history<br/>append-only")]
    ctxa["WithAudit(ctx, Audit)<br/>on behalf of, request, reason"] -.->|"set_config rbac.change"| write
    hist -->|"History(cursor): committed records<br/>in (txid, id) order"| exp["Export(from, limit, signer)"]
    exp -->|"records and a signed checkpoint:<br/>SHA-256 chain"| store[("Host's write-once store")]
    store -->|"VerifyChain(from, records, to, key)"| verify(["records unaltered,<br/>none dropped"])
    hist -->|"views of each table as it was at a time,<br/>first on its search_path"| asof["AsOf(tenant, time, read)"]
    hist -->|"PruneHistory(before, through)"| prune["superseded versions, and rows<br/>ended, that an export has read"]
    prune -->|"records the last it deleted;<br/>History refuses an earlier export's cursor before it"| hist
```

- **What a record holds.** Each holds the row as it was and as it became, when it took effect, the
  database role that wrote it, and the actor and call it was made through, with what the host
  attached. A change takes effect when its statement began, or its transaction where that began
  later, as in a procedure that commits as it goes, and an expiry when it expired, but never before
  the row's last record. A write that bypassed the package is recorded too, with no actor. So is
  each time `DeleteExpired` records in `rbac_expired`, as the entity `expired`, in no tenant, keyed
  by its row's id, as two rows can hold one time; its row holds the time, so the chain covers it.
  The tables bound its row as the package bounds what it writes, but for the ids in a deny's or an
  eligibility's lists of principals, which they count in characters rather than bytes. A row of
  more than 1 MiB as jsonb, or a context of more than 1 MiB, fails its write, so no record is one
  `History` can't return. A
  row written before history was installed has one record from migrating, its baseline, dated when
  it was created, or at the epoch where that was before year 1 or at its first instant.
- **Commit records.** No other session sees a change before its transaction commits, which a host's
  transaction, or the package's own while `Config.OnChange` runs, can put off. So each transaction
  that changes the tables writes, as it commits, a record of when it did (entity and op `commit`, in
  no tenant, keyed by nothing), and AsOf counts each change from it, or from the change's own date
  where that is later. The constraint trigger `rbac_history_committed`, deferred to the commit, runs
  `rbac_history_commit` as history's role for each record the transaction wrote, which looks for a
  later record of the transaction among the next 32 ids and then among all of its records, and the
  event of its last, by id, writes the commit record, dated by the clock then. Each event costs the
  commit about 8 µs where the transaction's records take ids one after another, or nearly, and 15.5
  where more than 32 sessions write history at once, record by record. A session can fire deferred
  triggers early with `SET CONSTRAINTS ... IMMEDIATE` and hold the transaction open: the commit
  record's own event fires inside the trigger that wrote it, a level deeper than at the commit, so
  there it defers the trigger again, by name, and writes a record dated -infinity, which no read
  counts from, whose event records the commit anew as it commits; AsOf counts from the latest. A
  cursor `WITH HOLD` the transaction declared, also in a procedure's or a `DO` block's later
  transaction, whose creation time is the block's, and an enabled deferrable trigger on a temporary
  table, would run the session's own code after the commit record as it commits, so a transaction
  with either is refused. So is one with a cursor `WITH HOLD` open that its block declared in an
  earlier transaction, whose commit ran it: its creation time is the block's too, and neither the
  cursors open at the transaction's first record nor a time that record took tells it from one
  declared in the transaction before its first change. Declared before the block, or closed first,
  it isn't. A query string of several statements, as the simple protocol sends one, is such a block:
  each of its statements, and each of its transactions, began when it did, so a cursor one
  transaction of it declared and committed is refused in a later one of it that changes the tables,
  and is declared in a query string of its own instead. The temporary-table check reads the
  catalog as the commit record is written, so it is a best-effort defense that assumes the README's
  roles: it holds against a session with no
  `TEMPORARY` privilege, which can make no temporary object, and is best-effort against one with it.
  The roles revoke `TEMPORARY` from `PUBLIC` and grant it to none of them, as no call of the
  package's makes a temporary object, `AsOf`'s included. What runs after the commit record is the
  rest of the commit: the host's own deferred triggers and constraints of statements after its last
  change, queued before the commit record's own event and so fired before it, which wait for a lock
  as long as the session's `lock_timeout` lets them, without end by default; and from that event on,
  which sets `lock_timeout` to 100 ms where the session's is longer or none, the session's temporary
  tables dropped or emptied, about half a millisecond each at the default `temp_buffers` but seconds
  at a large one (emptying an `ON COMMIT DELETE ROWS` table scans the temporary buffers; 2,000 held
  a commit about 5.4 s at `temp_buffers = 4GB`, which `lock_timeout` doesn't bound), waiting for no
  lock past 100 ms, as another session can hold one of those tables, writing the notifications the
  transaction queued to PostgreSQL's queue, which no SQL can see beforehand and any role can queue
  (about 1.6 ms a MB, up to some 13 s at the default 8 GB queue, which only `max_notify_queue_pages`
  bounds), each loaded extension's pre-commit callbacks,
  in which postgres_fdw commits the transaction's remote transactions, each waiting for what the
  remote server has it wait for, as a remote deferred foreign key's check, which no local
  `lock_timeout` bounds (1.5 s in a test), the wait for synchronous replication, and for a prepared
  transaction, everything until `COMMIT PREPARED`. The commit record doesn't refuse a transaction
  that used a foreign connection: no check of postgres_fdw's connections sees another extension's
  callbacks, or a connection a deferred trigger opens after the commit record, so the README's roles
  give the application's role no `USAGE` on a foreign-data wrapper or server, no privilege on a
  foreign table, nor `pg_read_all_data`, which reads every one, and no privilege on a view or a
  function that reaches one as its owner, through the owner's mapping. A transaction that
  committed before `0027_commit_dates` has none, and its changes count from their own dates.
  `History` returns no commit record, but each record with its transaction's (`Record.CommittedAt`),
  which the chain covers as every other field; a prune deletes it with the last of its
  transaction's other records.
  What AsOf reads of a time is final once every transaction whose commit record is dated by then is
  seen by others.
- **History's order.** `History` reads records in transaction order, by the id each transaction
  takes at its first write, and only those of transactions older than every transaction still
  running, which have all ended. So a cursor never passes a record that commits later. That is
  not each row's order: a transaction that took its id first and changed a row after another
  committed a change to it is read first, though its change came after. A row's versions are in
  the order of their records' ids, in which they were written, as AsOf and PruneHistory read
  them, and a consumer replaying an export applies them so. Any transaction holding an id holds
  every read back; AsOf's takes none. It, `Export` and `PruneHistory` name history
  by its
  schema, as `AsOf` does, and their types by pg_catalog's, so a session's temporary table or type
  stands in for none of it. A schema the application's role made or can create in, first on its
  search_path, would: that role can do neither.
- **Generations.** A cursor names its generation: the database cluster, by its system and
  timeline, and the database and schema. Failing over or recovering to a point in time starts a
  new generation, which an export starts again from `Genesis`, and so does a `pg_upgrade`, which
  gives the cluster a new identifier and starts its timeline at 1: the whole of history is exported
  again under a new chain. Keying a generation on an identifier the installation stores would keep
  it across a `pg_upgrade`, but a logical dump copies that row to a cluster whose transactions
  number anew, which must start one, and nothing SQL reads that a `pg_upgrade` keeps, as a table's
  OID, is sure to differ in such a copy. A restore that starts none, as
  from a disk snapshot, keeps the generation: where it lost a cursor's last record, `History`
  refuses that cursor, and history is exported again from the start. Where it kept that record
  and lost what came after, nothing in the database tells it from recovering from a crash, so a
  restore that should start a generation is a recovery to a point in time. A logical dump keeps
  each record's transaction id from its own cluster, and `History` reads only records of
  transactions older than every one running, so a record restored from a cluster that ran ahead
  comes after every change the restoring cluster makes until its ids pass it. Read as settled, it
  would put the cursor of an export that read it past those changes, which commit later with lower
  ids; left unread, it kept the restore out of every export with no word, and a prune it records
  read as one still running, which held every read from the start back. So `History`, and `Export`
  and `PruneHistory` through it, refuses (`AheadError`) while history holds a record, but a
  commit's, which `History` returns none of, of a transaction its snapshot hasn't numbered: no
  transaction of the cluster's own is so, but the reading one's, which a host's transaction at
  REPEATABLE READ takes after its snapshot, and which it passes over. Ordering such records before
  the cluster's own changes would need an order a cursor's txid and id can't hold, and telling
  them by their cluster would reorder the history of a `pg_upgrade`, whose records are another
  cluster's too but numbered in this one's order. Raising a stopped cluster's transaction id epoch
  past the source's with `pg_resetwal -e` puts every restored record before every change it
  makes, read at once, as a restore from a cluster behind is: but not one of a transaction left
  prepared across the stop, whose id is of the old epoch, which snapshots read in the new one, so
  every export reads past it while it is open; so none is left. A record restored behind a cursor
  of the same generation, as by restoring a dump's rows into a database an export follows, is
  never read: a restore goes into a new database, a new generation.
- **No record goes from under a cursor.** A prune records, for each of its transactions that
  deleted any, the last record it deleted in `History`'s order, and `History` refuses the cursor
  of an export that began before the prune where it is before that record, in the statement that
  checks the cursor and again in the one that reads after it, as a prune can commit between them:
  an export further behind than the cursor a prune went through would otherwise read on past what
  it deleted, and chain the rest as all history held. An export that began after the prune reads
  history as it left it, and stands where an earlier one could: its cursor's `Horizon`, the oldest
  transaction running as its first read from the start began, tells them apart, as a prune of an
  earlier transaction had ended by then. A read from the start reads nothing while a prune it sees
  is of a transaction no older than the oldest running, which it would count as one since.
  It counts the prunes of every transaction from the cursor's on, or from its horizon where that is
  later: a prune deletes only records of earlier transactions, so no earlier one can have deleted
  past the cursor. It counts them by transaction, not by where each prune's record stands, as the
  trigger below lets a delete through for any prune its transaction records, whatever id history's
  owner gives the record. History's index of prunes by the last record each deleted
  (`rbac_history_prune_lasts`) finds the first that reached past a cursor, in an order no scan of
  history's rows gives without reading them all, and tests its transaction among its own entries.
  Of the prunes since an export began, it reads only those that refuse it, however many went
  through its cursor as it caught up from the start or fell behind, each of which, found by where
  it was recorded, was read from history's rows. An export from the start also passes over, among
  the index's entries, the prunes from before it began that reached past its cursor, until it reads
  past them. Both statements run with sorting off (`unsorted`), so that index's order is the only
  plan: where history's statistics hold no prune, as until an analysis samples one, the planner
  counts the prunes as none, and read every one since the cursor by transaction
  (`rbac_history_prunes`) to sort them, in each read and each window of a prune. A test of the
  transaction no index serves leaves that read, as that index holds every prune. A delete from
  history, which only a role with the rights of history's owner gets past the append-only trigger,
  is refused as its transaction commits (`rbac_history_pruned`) unless a prune that transaction
  records reaches the record, by the last it deleted or, for a prune recorded before 0020, the
  cursor it went through, and the record is of an earlier transaction.
- **The export chain.** `Export` hashes each record onto the last checkpoint with SHA-256 and signs
  the checkpoint with the host's `crypto.Signer`: ECDSA on P-256, P-384 or P-521, Ed25519, or RSA
  of at least 3072 bits, each verified with the Go standard library. `VerifyChain` checks a run of
  records between two checkpoints.
- **AsOf** stands views of history in for the tables, so every check, list and search answers as it
  would have at a past time, with the catalog and the label dimensions as they are now. Migrating
  makes them (`0028_as_of_views`, and `rbac_as_of_views` again for a later migration that changes a
  table), in a schema beside the package's, named as it with `_as_of` after, one named as each
  table. PostgreSQL cuts a name to 63 bytes, so beside a package's schema named in more than 57 the
  views' would be named otherwise, and at 63 be the package's own: `rbac_as_of_views`, where it
  names the views' schema, refuses such a package's schema before it makes anything (SQLSTATE
  42622), and AsOf, finding no views beside one, says to rename it. AsOf names the views' schema
  first on the search_path of its transaction, or a savepoint of the host's, which it makes READ
  ONLY and rolls back: so the package's statements, a hook's on the `DB` it is given, the host's on
  that transaction and `rbac_group_members`, which reads by its caller's search_path, read the
  tables by name as they were. It makes no object and takes no transaction id, so the role reading
  needs no `TEMPORARY`, and the read holds no export back but
  where a statement in it writes a session's temporary table, which READ ONLY lets through; and it
  reads on a hot standby too, as of what the standby has replayed. Each view reads the tenant, the
  time and the cluster from settings of the transaction (`rbac.as_of_tenant`, `rbac.as_of`,
  `rbac.as_of_cluster`), with the reader's rights (`security_invoker`), so a session that sets them
  itself reads through the views only the history it may read anyway, as row security policies on
  history apply to it, and unset, outside a read, they read nothing or fail, never the tables. The
  views name history by its oid, so whoever reads them is asked for no `USAGE` on the package's
  schema: migrating gives them only to the roles that may read history and use that schema. The
  views are owned by the role that migrated, in a schema no other role may create in, as a function,
  operator or type made there would be found before the package's, and called as whoever reads;
  migrating refuses a schema made for it, or that it made, as by the role's default privileges, that
  holds anything, is another's, or another may create in, and one that came to be so since the views
  were made, and AsOf refuses alike one that holds more than its owner's views, another may create
  in, or isn't the role's that owns the package's tables, as a grant, an extension installed there
  or a change of owner can make it. AsOf finds the views by the history they read, whatever either
  schema is named, as `rbac_as_of_views` does by any of them left, among the views of the role
  owning the package's tables, or for `rbac_as_of_views` the role migrating, outside every session's
  temporary schema: a view of history another session made in its own, as any role with
  `TEMPORARY` that reads history can, or another role's, stood beside them, and every AsOf in the
  database and every remaking of the views failed while it stood. It refuses where one of the
  package's tables has none, which would be read as it is now, or where the role has no `USAGE` on
  their schema, which the search_path would leave out; it refuses a search_path that names pg_temp
  after the package's schema, as it reads the session's own tables after its views and before the
  session's schemas, as a search_path that doesn't name it does. A statement of the read that leaves
  the search_path, the role or those settings set otherwise, or another session revoking the role's
  `USAGE` on the views' schema or dropping one of the views, would read another tenant or time, or
  the tables as they are now, so AsOf fails once read returns where one did, by the settings, the
  current schema and the view each table's name finds; one made and undone within the read it can't
  tell, and the package's statements between the two read by it. A statement looks a name up by the
  catalog as it is, whatever its transaction's snapshot, so AsOf checks the views' schema again once
  read returns: in the savepoint under `WithTx`, and on its own transaction once that has rolled
  back, as a query of the catalog at its REPEATABLE READ reads the snapshot it began with. What was
  made there and dropped again as the read ran it can't tell, nor, under `WithTx` at REPEATABLE READ
  or SERIALIZABLE, what was made there since the host's transaction took its snapshot. Each read
  drops the session's plans (`DISCARD PLANS`), under `WithTx` the host's too: with the search_path
  alike in every read, a generic plan a host forced in an earlier one, made for its time and tenant,
  would stand. Every statement is planned for its arguments and runs without JIT, which such plans
  over history cost past `jit_above_cost` for any subject, and with `gin_fuzzy_search_limit` 0, as
  history's GIN index finds the denies naming a key; AsOf fails where a statement of the read left
  it otherwise, as for the search_path. It takes a time from PostgreSQL's
  earliest to 9999-12-30, to the microsecond, rounded down, as pgx sends it, and a later one as
  another.
  Each statement reads history by the rows it names, through
  history's indexes, as a search the custom roles its grants name, by their ids, and its principals'
  grants by principal and type, which history's index of a principal's versions holds beside the
  scope, as a check seeks them on its resource's path, and `Grants` and `Eligibilities` given both
  scopes and principals each principal's on the scopes' types, which history's index of scopes,
  holding no principal, would read every version on the scope for: a user's eligibilities on the
  tenant's root, 427 pages beside 3,000 others' there, where so they read 14; but only where history
  holds `versionsBySeek` versions on the scopes for each principal and scope, counted up to that, as
  a seek costs a few pages however few the scopes hold: seeking, 3,000 principals' on a path of 4
  read 36,000 pages, by the scope 600. A generic plan a host forces inside the read can read them by
  the scope still, once for each of the scopes' types. A version counts by a time from its date, or
  its transaction's commit record where that is later, looked up by its transaction in history's
  index of commit records for every version, as `History` reads `CommittedAt`, so what a time reads
  turns on nothing an export leaves out. Commit records held the oldest transaction then running,
  by which AsOf counted every older one's changes as committed without looking them up, as many as
  two fifths fewer pages for a check once a later transaction had committed, and a seventh fewer for
  a prune; but no export held that bound, and history's owner could insert a commit record bounding
  every transaction, which had a revoke held open read as in force while every record `History`
  returns read the same. Each record holds the cluster (`system_identifier`, a bigint the indexes
  of an entity's versions and of commit records hold beside each) that wrote it, and a commit
  record dates only versions of its own cluster: a logical dump restored into another cluster
  carries commit records whose xids restarted there, so one's txid, colliding with a new
  transaction's, would date a restored change by that transaction's commit. A restored version
  matches its own cluster's commit record, so it keeps its dates; one of a cluster whose commit
  records are gone, or written before `0027_commit_dates` (null cluster), counts from its own date.
  `History` tells generations apart the same way. A `pg_upgrade` gives the cluster a new identifier
  and keeps its xids, so versions from before it match their own commit records as before. A
  failover to a physical replica keeps both the identifier and the xids, as does a recovery to a
  point in time, whose new timeline numbers again only xids of what it lost, which history lost
  too: rows of a lost timeline brought back into it would match its new transactions' commit
  records. The trigger stamps a record from a setting of its transaction, read from the server
  once, which a session can set as well, so the commit record reads the server's identifier and
  refuses the commit (SQLSTATE 42501) where any record its transaction wrote names another: a
  version so stamped would count from its own date, before the commit. A restored record of
  another cluster, of a txid this cluster has since given the transaction, an earlier transaction
  wrote, which the record's `xmin` tells, so the transaction commits. Every comparison of two
  versions' transactions, and of a version's with the reading transaction's, is of txid and cluster
  both, as the restored txid is another transaction's. `History` returns the stamp
  (`Record.Cluster`), which the chain hashes as it does every field. Each version a view finds is
  its row's last where no later one, by id, counts by then, a test of each on its own, by its key in
  history's index of an entity's versions, which orders a row's versions by date and those of one
  date by id, latest first: since commits are recorded no version is dated before the one written
  before it, so the test reads the row's latest version dated by then after it, and only where that
  one doesn't count, its transaction committed later, reads on from the version in that order until
  the first that counts, each version between two counted read once, whatever their dates; a read on
  from the version alone, against the index's order, read the page before the version's, of another
  row, wherever a row's last was first on its page. One written before reads the row's versions
  dated by then from the latest, as a release before 0006 could date a version before one written
  earlier. A few pages for each version, however stale history's statistics. That index ordered
  versions of one date by their places, so versions dated alike, as every write of a `DO` block is,
  each read every one before it. As a join, by statistics from before most of history was written,
  as autovacuum leaves them until a tenth of it is new, it read every version of the entity in the
  tenant for each version found, the key only a filter, so a check took seconds; a read of thousands
  of rows costs more than such a join planned by fresh statistics, which reads their versions
  together. That index holds the versions of grants, eligibilities and places in groups only for a
  read that names their key, as PostgreSQL proves a partial index's predicate from a query's
  conditions, and history's index of scopes holds them only for one that names a scope, so a read of
  them by their principal, scope, role or group seeks them in the index leading to it: by statistics
  that counted the tenant's rows of them as a few, a plan read every one in the tenant through
  either instead. The test for a later version names its entity as the version's own, a value no
  partial index's predicate is proven from, as `PruneHistory`'s does, so history's indexes of
  denies by scope and of grants' and eligibilities' scopes, whose predicates name entities, can't
  serve it: by the tenant and the time alone, every scope skipped, a plan read every later deny
  version in the tenant for each deny, 18 million pages of history for a `Reachable` beside 6,000
  denies binding its subject. Naming the row's scope instead would have the scope index seek it, but
  a grant or an eligibility moved in place to another scope keeps its key, and its version before
  the move would read as its last at the scope it left. `Holders` looks each identity's membership
  of the tenant up on its own, by its key, which the view of memberships gives as the principal:
  joined to a group's members, or looked
  up by the principal history copies beside the entity, it read, by such statistics, every
  membership in the tenant again for each member. The view of custom roles takes each one's newest
  version, testing none for a later one, so `Grantable`, which can offer any, reads each version
  once.
- **PruneHistory** deletes only what an export has read and later versions supersede. It keeps
  each row's last version counted by its time, as AsOf counts it, so AsOf answers as before for any
  later time, and refuses an earlier one; of a row whose last version by then ended it, it deletes
  every version, the end last; and a transaction's commit record once no other record of the
  transaction stays. Each version is tested for a later one counted by then as AsOf's views test
  it, by its key and id, in the same SQL (`byTime`), which a test holds the views to, as migrating
  made them. It reads history `MaxPrune` records at a time, each in a transaction of
  its own, so none holds exports back for long however long history is, and each planned for its
  arguments: the plan cache gave a connection one plan for every window, and planned a window twice
  once history's statistics changed. Each that deleted records
  is recorded in history, in the statement that deletes and dated when it began, with the last
  record it deleted, and AsOf finds the latest prune's time by history's index of each entity's
  keys, as a prune finds where the last of its time and cursor stopped, each in that index's order
  with sorting off, so neither reads every prune where the statistics count none. With several
  exports, it prunes through the cursor of the one furthest behind.

## Database roles

The application's database role must not be able to rewrite history, so the schema is set up with
three roles, and that role is no superuser and holds no role with a superuser's power or a way to
it: not `pg_write_all_data` or `pg_create_subscription`, through which it could write history, nor
`pg_execute_server_program`, `pg_write_server_files` or `pg_read_server_files`, which run programs
and write and read files as the server; before PostgreSQL 16 it has no `CREATEROLE`, which makes it
a member of any role but a superuser; it has no `REPLICATION` attribute, which reads every data
file, nor `SET` or `ALTER SYSTEM` on a parameter only a superuser may set; and it has no `USAGE` on
a foreign-data wrapper or server, nor a privilege on a foreign table, or on a view or function that
reaches one as its owner, nor `pg_read_all_data`, which reads every one, as their remote
transactions commit after the commit record. The README's
[History](../README.md#history) section has the exact grants.

```mermaid
flowchart LR
    admin["Administrator's role<br/>runs Migrate, a superuser's as it,<br/>owns the tables, rbac_expired_through<br/>and AsOf's views"]
    histrole["History's role<br/>owns rbac_history, rbac_record<br/>and rbac_history_commit"]
    app["Application's role<br/>USAGE on the schema; SELECT, INSERT,<br/>UPDATE and DELETE on the tables but<br/>rbac_history, rbac_expired and rbac_migrations;<br/>EXECUTE on rbac_group_members, rbac_tenant_keys,<br/>rbac_text_array, rbac_changes_grants<br/>and rbac_expired_through; USAGE on the<br/>views' schema and SELECT on its views"]
    admin -->|"member of"| histrole
    app -->|"writes"| tables[("rbac_* tables")]
    tables -->|"rbac_record runs as"| histrole
    histrole -->|"inserts"| hist[("rbac_history")]
    app -.->|"SELECT only"| hist
    app -.->|"SELECT only"| expired[("rbac_expired")]
    app -->|"DeleteExpired, through<br/>rbac_expired_through, as its owner"| expired
    expired -->|"rbac_record runs as"| histrole
    admin -->|"PruneHistory"| hist
```

Every statement runs by its session's search_path, which names the package's schema first, and
pg_catalog before it unless it names pg_catalog itself. PostgreSQL chooses an operator or a function
by the types it is given before it looks at the path: one exact in them, in any schema the path
names, is taken over pg_catalog's of any array or element (`anyarray`, `anyelement`, `"any"`), or
over one reached through a cast, as `oid` from `regclass`. A role that may create in a schema on
the path, as one extensions are installed in, which the application's role may not (README, step
4), could so run its code as whoever runs a statement, and change what it decides: `&&` of text
arrays took the deny look-ups, so a check missed a deny naming the subject, and `Filter`'s overlap,
so its condition kept every row; `=` of text arrays, a row's IS DISTINCT FROM, so a change to a
deny's principals, a role's permissions or an eligibility's approvers was written as none; `unnest`
of a text array dropped the subject's keys. So every function a statement the package builds in Go
calls names pg_catalog's, `pg_catalog.unnest`, but `unnest` of several arrays in FROM, which
PostgreSQL expands only as so spelled, into pg_catalog's, and `hashtextextended`, which the key index
on grants is matched by, called with a bigint seed, the types of pg_catalog's; every operator of
arrays names pg_catalog's, `OPERATOR(pg_catalog.&&)`, `@>`, `<@`, `||`, and a stored list is
compared with the one a change writes by `OPERATOR(pg_catalog.<>)`, not in the row its other columns
are compared as. An operand of no type, as a literal, takes the other's type where pg_catalog has no
operator of the two: `->` and `->>` of JSON take a text key, so `->(jsonb, jsonb)` on the path took
history's reads of a prune's record by its keys, `after->'last'`, read the key as JSON, and failed
every `AsOf`, `History` from a cursor and `PruneHistory`; so each arrow with a literal key names
pg_catalog's, `OPERATOR(pg_catalog.->)`, which resolves to the operator and text constant the index
of prunes by the last record each deleted (`rbac_history_prune_lasts`) holds, so it still serves
them. A catalog's oid is compared with an oid, `'rbac_grants'::regclass::oid`, not the
`regclass`, which pg_catalog compares only through a cast: `=(oid, regclass)` on the path took the
schema a change keys its advisory locks by (`tablesSchema`), so changes in sessions with and without
it didn't wait for each other, History's generation, and `AsOf`'s finding of its views.
`rbac_as_of_views`, which the administrator runs by hand, on that session's path, and which can't
take a search_path of its own as it makes the views beside the schema first on its caller's, does
the same from `0035_pinned_member_reads`: it compares oids as oids and an oid with `0::oid`, reads
history's columns with `OPERATOR(pg_catalog.?)` and `OPERATOR(pg_catalog.->>)` of text, not of a
`name`, and the views it makes name `pg_catalog.max`; and from `0036_pinned_view_arrow` the deny
view reads a deny's principals by `OPERATOR(pg_catalog.->) 'principals'`, as the key, a literal of
no type, took a `->` of jsonb on both sides on the path, and making the views by hand failed. Every
other literal there meets a column of a type pg_catalog defines its operator for, both sides that
type, as text, `name`, `"char"` and `timestamptz`. A qualified name is the same operator or
function, so plans and the indexes they use are unchanged. `rbac_group_members` runs its statements by EXECUTE, parsed
by its caller's path, so from `0035_pinned_member_reads` they name pg_catalog's too, as the
package's other functions' bodies, parsed as they are made, do. Operators of the very types
pg_catalog defines them
for, as `=` of text, stay unqualified: an overload of those types in a schema named after
pg_catalog is never taken, and one named before pg_catalog takes the place of pg_catalog's in every
statement of the session, the host's own too, which no naming in the package's statements could
keep from the host's; so the application's search_path, and that of any session running `Filter`'s
condition, names no schema before pg_catalog that another role may create in. The package's own
tables and functions, which `AsOf`'s views stand in for by the path, every statement the package
sends finds by it, so each session one runs in, the application's pool and a host's transaction or DB
the package is given, names the package's schema first (README, step 5): a table of a package's
name in a schema named before it, after pg_catalog too, is read in its place, where an empty
`rbac_denies` lifted every deny. `Filter`'s condition alone runs in a session of the host's, whose
path the package doesn't set, so it names them by the package's schema (Filter).

A change can't name them by a schema, or the views couldn't stand in for them, so it refuses a
session that finds its tables apart, keeping nothing it wrote (`shadowsSQL`, shadows.go). Each table
is found by `to_regclass`, as a statement finds it, through the syscache, and their schemas read in
one scan of `pg_class` by oid. The package's functions it doesn't find by the session's path: each
batch of a change that calls one names on its search_path, as its statements run, the schema the
change found the tables in alone (`changePin`), by the oid its first check found, kept in
`rbac.search_path` and put back by the batch's last statement, as the planner settings are, so
pg_catalog stays first, the temporary schema is searched for no function, and a call of a package
function takes the package's whatever another schema on the session's path holds. PostgreSQL
analyzes a cached statement again where it runs on another search_path than it was planned on, so
the statements pgx prepares run against the named one too; one that prepares against a function of
an unreadable type fails, fail closed. Found by the path, a call took a function of its very
parameters in a schema named before the package's, or of those and one more, defaulted, or variadic,
whose elements stand for the package function's last parameters, and a check that listed the forms a
call could take missed those two: one of `rbac_tenant_keys` giving no key had
`DeletePrincipalEverywhere` leave the principal exempt from a deny, and one of
`rbac_expired_through(VARIADIC timestamptz[])` had `DeleteExpired` record no time it deleted by. So
the check finds each function only as the one of its signature in the tables' schema, by `pg_proc`'s
unique index, and where that holds none, where `to_regprocedure` finds one. It costs some 90 to 100
µs, as a column of the first statement the change sends anyway, the one setting its planner settings
(`settingBatch`), so no round trip, and, for a batch whose statements name a package function
(`pinning`), naming the schema two more columns of its first statement and one of its last: the
change's Authorizer (`forChange`, `guarded`), shared by its copies, holds the oid and whether the
next batch checks (`changing`), its method forms (`batchMode`) add both, and `begin` has the
transaction's first batch check again, as on a pool the statements before ran on another connection,
whose path a host can set apart. Where no batch of the transaction's checked, a check runs on its
own before the transaction ends, whose rollback undoes what the change wrote. It finds a table in
the session's temporary schema, which a path searches first unless it names it, but `PruneHistory`'s
(`pruneShadowsSQL`), which names history by the current schema and no other table, passes over the
temporary schema and checks the current schema instead. As of a time, where the views must stand in
for the tables, no change runs, and none checks (`writable`). A check, list or search doesn't check:
it would add about a third of `Authorize`'s 290 µs.

## Bounds

Every input that could grow without limit is bounded, so no call's cost depends on what a tenant
chose to store beyond these, but for the groups a subject is in through others (below) and for the
lists, which read what they list: `Filter` reads the subject's grants on the scopes that can reach
the listed type and the denies on them, and costs each row a few lookups among them however many
there are; and for the changes that check, once each, every scope what they change has access on:
`ChangeMembers` every scope the groups whose members change have access on, approve eligibilities on
or are named or exempt in a deny on, and `SetRole` changing what a role gives, and `DeleteRole`,
every scope it is granted on; and for the denies binding the actor of `ChangeMembers` or
`DeleteGroup` that remove a power to change grants, which they read wherever in the tenant they are,
as a deny on the path of a scope of a type one lists can stop them taking access away there, through
an index of those alone, so no other deny naming the actor, its groups, the tenant's members or the
public costs them anything; and for `ImportMembers`, which asks `ValidateGrant` once for each
member it adds and each grant or eligibility that member gains. The tables hold rows within the same
bounds, but for the ids in a deny's principals and exemptions and an eligibility's approvers: a
check can count an array element's bytes only with a function of the package's own, which every role
writing the table would need `EXECUTE` on, so the tables count those in characters, to `MaxID`, and
a role that writes around the package can store them at up to four times as many bytes. History
refuses a row of more than 1 MiB as jsonb all the same.

| Bound | Value | What it limits |
|---|---|---|
| `MaxID` | 512 bytes | A tenant's, scope's or principal's id. |
| `MaxBindings` | 1,000 | Bindings in one `Apply`, and the grants, memberships, groups or members one `Import`, `DeleteGrants`, `SetMemberships`, `ImportGroups`, `DeleteGroups`, `ImportMembers`, `ChangeMembers` or `DeleteMembers` takes, and the grants and eligibilities the members one `ChangeMembers` adds gain, each member's counted apart, by its principal, as `ValidateGrant` is asked about each, but no more than one place alone gains, whatever its group and those it is in hold. The host's own `ImportMembers` is asked about each with no such bound. |
| `MaxGrantsPerRole` | 20 | Grants in force of one role to one principal on one scope, differing by source, expiry or condition. Those from each source the host owns count apart. |
| `MaxDenies`, `MaxDenyEntries` | 100, 256 | Denies on a scope, and the principals, exemptions or permissions one names. A check, a list and a change's read of its actor's authority look each principal and exemption a deny names up in objects of the keys their subject is bound and exempted by, built once for the statement, so a deny costs them about its own length however many groups the subject is in; a check of a permission passes over a deny of another before looking any up, but on the tenant where it decides label values too, which every deny binding its subject there decides. `Permissions`, a check deciding label values and a change's read of its actor's authority read each such deny's permissions once however many permissions they decide, each entry looked up among those the grants give, or for fewer than four compared with each (`listedDenies`); a change, which doesn't know what it will hand on, compares the first three it asks about, and one its actor holds none of (`askingDenies`), and where the denies on its path list fewer entries than the roles of its actor's grants give, indexes them by what they list instead (`listOwn`): indexed by what each of 100 roles of 1,000 permissions gave, one deny binding a manager had adding a member to a group granted a role on 200 clusters read all of them for each, twice, 15.3 s, against 0.2 s without it. So each permission is decided by the denies listing it alone: compared with each permission's, `Permissions` of 300 beside 400 denies of 256 other permissions took 300 ms, and takes 12, and granting a role of 300 beside 368 such denies binding the actor took 350 ms, and takes 36. `Holders` of a labeled resource indexes once the keys that the denies on the tenant of a label value or a power to release name and exempt, and looks each holder's own keys up in them, so such a deny costs the list its length once however many holders it binds, and one of any other permission is matched to none: compared with each holder's keys, 100 denies of another permission, each naming 256 of 4,000 holders, took a second and a half. |
| `MaxCustomRoles`, `MaxRoleEntries`, `MaxGrantableRoles` | 300, 1,000, 64 | Custom roles in a tenant, the permissions one gives and the types it is for, and roles one lists in `GrantableRoles`. A read needing every role of a tenant reads at most these, and every other read those it names, with those they list, each once however many list it: a change's walk of those listed reads each role's list and row by its key once, so a tenant's 300 roles each listing 64 others cost it 600 lookups and 300 reads of their permissions, not a read of a role's permissions for each of the 19,200 listings. |
| `MaxApprovers`, `MaxActivation` | 16, 366 days | An eligibility's approvers, and its longest activation. |
| `MaxGroupDepth` | 8 | How deeply groups nest. |
| `MaxPlacesInGroup` | 20 | Places in force of one principal in one group, each from another source. Those from each source the host owns count apart. |
| `MaxGroupsOfPrincipal` | 1,000 | Groups one principal, an identity or a group, is in directly, by places in force. Those from each source the host owns count apart. A check reads every group its subject is in, and every group those are in, `MaxGroupDepth` deep, which this bounds only level by level (below). |
| `MaxExpression` | 2,048 bytes | A condition's or requirement's expression. Its cost is bounded too. |
| Time zones a process keeps | 1,024 | The zones conditions read times in, each loaded once, and the names found to name none, as requests can name a new one each time. Past it, one kept is dropped at random. |
| A hook's copy | `2 × 80,000` units, as a check converts | What a constraint is given of the subject's or the resource's attributes, ancestors or label, and `ValidateGrant` of the actor's, each made once for a call. Past it the hook can't be asked, and the call is refused. |
| What a check reads together | 80,000 units: hundreds of comparisons with literals, a hundred of an attribute with the subject's id, or three of the longest conditions that read a list or loop | The distinct conditions of an identity's conditional grants on a scope; of a scope's conditional grants to groups, the tenant's members and the public; each the tenant's and those from each source the host owns apart; of a scope's conditional denies; and the requirements of groups' eligibilities for a role on a scope. Each counts compiling it, 8 a byte, and the most evaluating it can cost, at most 10,000. On the tenant, one reading the action counts once for each label value it gives or denies. A check may spend this for each on each scope of its path. A change adding to one reads only its conditional grants or requirements, by indexes of those alone, however many unconditional grants or other eligibilities the scope holds. |
| `MaxConditionBytes` | 32 KiB | The conditions one `Apply` or `Import` carries, each distinct one counted once. |
| `MaxName`, `MaxDescription`, `MaxNote` | 128, 2,048, 2,048 characters | Names, titles and group ids, descriptions, and notes and justifications. |
| `MaxRequest` | 256 characters | A request id in `Audit`. |
| `MaxHistory`, `MaxHistoryBytes`, `MaxPrune` | 10,000, 64 MiB, 10,000 | Records read by one `History` call, the bytes of their rows' JSON and their text past the first, and records deleted by one prune. |

`MaxGroupsOfPrincipal` and `MaxGroupDepth` bound the groups a subject reaches only level by level. A
check reads every group its subject is in, and every group those are in, each once, so an identity
in 300 groups, each in 300 others, is within every bound, and each of its checks reads 90,300
groups, for over half a second: only the tenant's groups bound how many. The denies on its path cost
it no more for them: each key a deny names is looked up among the subject's, where an overlap of
arrays would compare it with every one of the 90,300. Bounding the groups reached would have each
change nesting a group read, for every identity under it, every other group that identity is in,
under the lock that serializes nesting in the tenant: nesting a group of 20,000 identities, each in
about 50 groups, would read a million rows, for seconds, while every other nesting in the tenant
waits. Keeping nesting narrow is the host's, and the group managers'.
