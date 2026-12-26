# XMPP Auth Backend — Design

**Status:** draft for review
**Date:** 2026-12-25
**Working name:** `xmpp-auth` (public prefix `xa_`), a sibling project to `XmppConnection` and `xmpp-persistence`
**Audience:** whoever plans and builds the backend library, and the server code that calls it

---

## 1. Intent and why

The server needs one place that owns accounts, credentials, roles, per-account restrictions, sanctions, invitations and server settings — and decides who may do what. None of that exists today: `XmppConnection` only asks the application for a credential, a bind decision and a certificate decision per connection, and `xmpp-persistence` owns archives and per-room affiliations/roles. Nothing owns server-wide identity or authority.

The backend is a **C11 library with a C API**. Every admin surface calls that API — in-band `/` commands (the main surface), and later a CLI and a web interface — and the server calls it in-process for authentication and for the per-stanza checks the XMPP layers need. The API is the only place the rules and invariants live.

## 2. Goals, non-goals, anti-goals

**Goals**

- Authenticate accounts: password logins through SCRAM, certificate logins through EXTERNAL, account state.
- Authorize requests: default-deny ACL built from admin-defined roles, narrowed by per-account restrictions and time-limited sanctions, under server-wide gates and ceilings.
- Administer: accounts, roles, role assignments, restrictions, sanctions, invitations, server settings, audit trail — all through the same API, all enforced by the library.
- Make privilege changes and sanctions take effect on the next authorization decision in every process sharing the store.
- Keep the store portable behind a small store interface, with SQLite as the shipped adapter, in the same style as `xmpp-persistence`.

**Non-goals**

- TLS, SASL wire protocol, XML parsing, stanza routing, stream management: `XmppConnection`.
- Room-level roles and affiliations (owner, moderator, participant, outcast), MUC behaviour, archives: `xmpp-persistence` and the server's MUC layer. The backend has no room-member knowledge; it only stores room JIDs as allowlist values.
- Enforcing numeric limits: the backend supplies the effective limit; live counters (rate buckets, open sessions, joined rooms, roster size) live in the server.
- Command syntax for in-band `/` commands; CLI and web UI presentation.
- Per-domain (virtual host) policy, multi-server/HA deployment, external directories (LDAP/RADIUS), OAuth or SASL2 tokens, account rename/merge.
- Retroactive archive retention enforcement; the server consults the limit value if it wants to.

**Anti-goals** (a design that does any of these has failed, even if it runs)

- A per-account *grant* that adds to the role baseline. Reductions only.
- Plaintext passwords, reversible password storage or offering PLAIN.
- A privilege change or sanction that a process can miss on its next decision.
- Any caller (in-band command, CLI, web) re-implementing a permission rule instead of calling the library.
- Admin lockout: losing the last admin bit, or bootstrap being possible on a populated store.
- Invitations redeemable twice, enumerable, or stored in the clear.
- A mutation committed without its audit record, or with an authorization decision made outside the write transaction.

## 3. Constraints

- C11, CMake, Windows (MSVC ARM64 and llvm-mingw) and Linux (GCC/Ninja) builds, `-Werror` clean; tests are assert-based CTest targets like the sibling projects.
- SQLite 3.55.0 vendored under `third_party/sqlite/` (no system SQLite). The auth store is its **own** database file, separate from the archive database.
- Public headers expose no SQL and no `sqlite3.h`; callers include only `xmpp_auth.h` (and `xmpp_auth_sqlite.h` for the SQLite opener), mirroring `xmpp_persistence.h` / `xmpp_persistence_sqlite.h`.
- The library creates no threads and does no network I/O. It is called synchronously from the server's event loop, from admin command handlers, and from CLI/web processes.
- The library does not depend on `XmppConnection`. It uses sibling `xmpp-i18n` for IDNA/UTS #46 domain processing and bare-JID canonicalization. Localpart-only and password inputs are **already PRECIS-prepared** by the caller (`xi_localpart_prepare`, `xi_opaque_prepare`); full JIDs and domains are prepared internally by `xmpp-i18n`.

## 4. Approaches considered

1. **Shared library over a shared SQLite database — chosen.** Every process links `libxmpp_auth` and opens the same database file. Multi-process writes are coordinated by SQLite (WAL, `BEGIN IMMEDIATE`, busy timeout); freshness is coordinated by a policy version (Section 7).
   *Why chosen:* matches "every interface calls the API" literally; no protocol to invent; admin tools work while the server is stopped or running; interfaces can be written in any language through FFI or a thin wrapper; the server's hot path stays in-process.
   *Cost accepted:* the database is a local file, every writer must go through the library, and cache freshness is a real design problem (Section 7).
2. **Server owns the store; admin tools go through the server.** Only the server links the library; CLI/web speak XMPP or a control socket to it.
   *Rejected:* needs an admin protocol now, tools only work while the server runs, and offline recovery needs a separate path anyway. It does not fit "all interfaces call the API" as directly.
3. **Standalone auth daemon.** A service owns the store; server and tools are clients.
   *Dropped:* every hot-path check becomes IPC or a replicated cache, plus a new service and protocol. It is the shape to grow into if the store moves to Postgres or several servers share it, which is out of scope.

## 5. Domain model

### 5.1 Accounts

- An account is identified by its canonical bare JID (`localpart@domain`, PRECIS-prepared localpart, canonical IDNA U-label domain). **One database serves several domains** (virtual hosting): a `domains` table registers each domain, **exactly one is the designated default**, and a localpart-only call completes the JID with it. Localparts are unique per domain (the bare JID is the unique key). Domain names are stored canonical as U-labels using `xmpp-i18n` (IDNA2008/UTS #46 nontransitional; A-label input is converted, and lookups compare A-label and U-label forms equally). Roles, grants, settings and `registration.default_role` remain server-wide; per-domain policy is still a non-goal.
- **Domain lifecycle** is reserved to the admin bit and audited: register a domain, remove a domain (only while it has no accounts; the default must be moved first), list domains, set the default. Removing a domain **deletes its pending invitations in the same transaction**; historical invitations keep the domain name as a label. Bootstrap registers its account's domain and makes it the default if no default is designated yet.
- State: **active** or **disabled**. Disabled means: credential lookup fails, bind fails, every authorization decision is deny. Re-enabling is an admin action. Disabling does not delete anything.
- An account holds: zero or more **roles**, zero or one standing **restriction overlay**, zero or more **sanctions**, an **admin bit** (`0`/`1`), a set of **SCRAM credentials**, and zero or more **certificate bindings**.
- An account with no roles has no grants. That is a valid state (e.g., a freshly created account before a role is assigned; admin-created accounts normally get a role at creation).

### 5.2 Credentials

- **Passwords** are stored only as per-mechanism SCRAM verifiers: for each of SCRAM-SHA-256 and SCRAM-SHA-1, a random salt, an iteration count, `stored_key` and `server_key`, derived at password-set time from the PRECIS-prepared password. Setting a password replaces both rows atomically. No plaintext or reversible form is ever stored. PLAIN is therefore not offered (the library never returns an `XM_SECRET_PLAIN` credential).
- Salt and iteration count are independent per mechanism. The iteration count is a library constant (≥ 4096; builder picks the value).
- **Certificate logins:** two routes, with a strict precedence so one certificate can never authenticate two accounts.
  - A certificate that carries an XmppAddr bare JID authenticates **only** the account with that bare JID (implicit match); no explicit binding is consulted for it, even if the certificate also has a CN and domain.
  - A certificate with no XmppAddr authenticates an account only through an explicit binding an admin created from the certificate's CN + matched domain pair to that account. Explicit bindings are unique across all accounts.
  TLS and identity extraction belong to `XmppConnection`; the library matches what the callback reports.
- Credential lookup for SASL takes the PRECIS-prepared authcid, the selected mechanism and an optional domain (`NULL` = the default domain; `XmppConnection` hands password mechanisms a localpart, and the server knows the stream's domain) and returns the matching verifier, or "no such account / disabled".
- **Account creation paths:**
  - *Bootstrap:* the first account, created only while the store has zero accounts. It takes a full bare JID (prepared localpart + domain), registers its domain and defaults it, and gets the admin bit and the built-in admin role. Audited.
  - *Admin creation:* an actor with the account-management grant creates the account with a role (checked against what the actor may assign). Credentials are set by the admin directly, or (recommended, same token machinery as invitations) by an account-bound single-use activation token. Until a credential or binding exists the account cannot log in.
  - *Invitation:* single-use opaque token, open code for a role in one specific domain (Section 5.6).
  - *Self-registration:* only when the server setting `registration.self` is on; the new account gets `registration.default_role`. It takes a prepared localpart and an optional domain (`NULL` = default); the domain must be registered. It is refused when the setting is off, the localpart is taken in that domain or invalid, or no usable default role is configured (the builtin `admin` role is refused, both when the setting is written and when a stored value is applied at registration). Audited.

### 5.3 Roles and grants

- A **role** is a named live template of grants. It is a set of rows `(grant, scope?, value?)`. Editing a role changes every holder's next decision; nothing is copied onto accounts.
- An account may hold **several roles**. Its **baseline** is the union of their grants. A second role can only add.
- The **built-in `admin` role** exists from the first migration, holds every grant the library knows (for scoped grants, with a `NULL` scope = any role), cannot be edited or deleted, and gains grants automatically when a later library version adds them. Its rows for `limit.*` grants mean **unlimited** (stored with a dedicated unlimited sentinel; server ceilings still apply, Section 6). The admin bit (5.5) is separate from this role.
- **Scoped grants:** `invite.create` and `role.assign` rows carry a scope role (or `NULL` = any role). A scoped row without a matching scope confers nothing. `role.assign` lets the holder assign and remove only the roles its rows name; a `NULL` scope makes it admin-equivalent.
- Roles are created, edited and deleted only by holders of the role-management grant. A role cannot be deleted while it is referenced by an account assignment, by a **pending** invitation (issued, not redeemed, revoked or expired), by the scope of any `role.assign` or `invite.create` row, or by `registration.default_role` (`CONFLICT`). Redeemed, revoked and expired invitations keep the role's name as a historical label and drop the reference. Scope references are never nulled on deletion — a `NULL` scope would widen to "any role".
- Grants are a fixed catalogue in code (unknown grant names are rejected at write time). Initial catalogue:

| Kind | Grant | Meaning |
|---|---|---|
| Messaging | `msg.send` | Send 1:1 messages |
| | `msg.federate` | Exchange stanzas with remote domains (also requires `federation.enabled`) |
| | `msg.roster` | Maintain roster and presence subscriptions |
| | `mam.query` | Query own message archive |
| Rooms | `room.join` | Join a room and read it (resource: room JID) |
| | `room.send` | Post messages in rooms (resource: room JID) |
| | `room.create` | Create rooms |
| | `room.invite` | Invite others into rooms |
| Account | `account.password` | Change own password |
| | `invite.create` | Issue invitations; **scoped**: each row names a role the holder may hand out (`NULL` scope = any) |
| | `invite.revoke` | Revoke any invitation (issuers may always revoke their own) |
| Administration | `account.read` | View accounts and their roles/restrictions/sanctions, list invitations |
| | `account.manage` | Create accounts, disable/enable/delete them, set passwords and certificate bindings |
| | `role.manage` | Create/edit/delete roles and their grants |
| | `role.assign` | Assign/remove roles; **scoped**: each row names a role the holder may assign or remove (`NULL` scope = any) |
| | `restriction.manage` | Set/clear standing per-account restrictions |
| | `sanction.manage` | Issue, lift and view sanctions |
| | `audit.read` | Read the audit log |
| Limits | `limit.msg_per_min` | Outbound messages per minute (all conversations) |
| | `limit.room_join_per_min` | Room joins per minute |
| | `limit.rooms_joined` | Concurrent rooms joined |
| | `limit.rooms_owned` | Rooms created/owned at once |
| | `limit.sessions` | Concurrent bound resources |
| | `limit.roster_size` | Roster entries |
| | `limit.archive_retention_days` | Archive retention the server should apply |

  The catalogue is expected to grow by library version; no schema change is needed to add a grant. Final names and any splits are the builder's to settle with the catalogue kept as data.

- `role.manage`, and `role.assign` with a `NULL` scope, are admin-equivalent in effect (a holder can give themselves every grant). They belong in the admin role, never in a helpdesk role. A narrowly scoped `role.assign` (say, only the `guest` role) is delegable.

### 5.4 Overlays: standing restrictions and sanctions

Both are the same object — a **reduction overlay** attached to one account. An overlay contains:

- `deny` grants: capability grants removed from the baseline;
- `limit` caps: `(limit grant, value)` pairs that lower that limit;
- an optional **room allowlist**: when present, `room.join` and `room.send` are permitted only for room JIDs listed; an allowlist with zero rooms means no rooms.

- A **standing restriction** is the account's single permanent overlay (zero or one), set or cleared by `restriction.manage`. It has no expiry and no reason field (the audit log records the change).
- A **sanction** is an overlay plus issuer, mandatory reason, `created_at`, mandatory future `expires_at`, and optional `lifted_at`/`lifted_by`. Issued and lifted by `sanction.manage`. A sanction is **active** at time `T` iff not lifted and `T < expires_at`. Expiry is evaluated at decision time (Section 7.4) — expiry needs no write, timer or wakeup. Lifting early is a write.
- **Combination:** every active overlay applies. Denied grants are unioned; limit caps are minimums; room allowlists intersect. Standing restrictions and sanctions are not ordered against each other.
- Sanctions target the account regardless of connection; they apply to existing bound streams at their next decision. Admin-bit accounts ignore restrictions and sanctions entirely.

### 5.5 The admin bit and server settings

- The **admin bit** is a top-level flag on an account, outside the ACL. It bypasses role grants, restrictions and sanctions: an admin-bit account passes every ACL check and needs no roles for them, and may hand out any role. Only an admin-bit account may grant or revoke the bit. No operation — revoking the bit, disabling, or deleting an account — may leave the store with zero **active** admin-bit accounts (`CONFLICT`); bootstrap is refused on a non-empty store, so that would be an unrecoverable lockout. Granting/revoking is audited.
- **Server settings** are server-wide global gates and ceilings, stored in the same database and changed only by an admin-bit account via the API (audited). They are not ACL entries, and **they bind admin-bit accounts too** — the admin changes the setting, not bypasses it:
  - `registration.self` (bool, default off) — enables self-registration;
  - `registration.default_role` (role name, required while self-registration is on; must be an existing non-builtin role — the builtin `admin` role is refused);
  - `federation.enabled` (bool, default off) — global gate for `msg.federate`;
  - `ceiling.<limit name>` (integer, optional) — server-wide ceiling for the matching `limit.<limit name>` grant (e.g. `ceiling.msg_per_min`);
  - `invite.default_ttl_seconds`, `invite.max_ttl_seconds` — invitation lifetime bounds.
- Known keys are typed and validated at write time; unknown keys are rejected.

### 5.6 Invitations

- An invitation is an **open code for one role in one domain**: a single-use, opaque, high-entropy token (160 bits from the CSPRNG, base32, 32 characters). The token carries no data; the record holds role, **domain**, issuer, timestamps and state.
- Only `SHA-256(token)` is stored (unique index). The clear token is returned exactly once, at issue. It is not recoverable or listable afterwards.
- Issuing requires `invite.create` with a scope row covering the chosen role (or the admin bit). The issuer also names the **domain** the invitation is for, which must be registered; grants are server-wide, so any registered domain is allowed. Expiry is chosen by the issuer within `invite.max_ttl_seconds` (default `invite.default_ttl_seconds`).
- An invitation is **tied to its domain**: the domain is fixed when the invitation is issued, and redemption uses it — the redeemer picks only the localpart (and a password), never the domain. Redemption takes the token, a chosen localpart and a PRECIS-prepared password. It runs as one `BEGIN IMMEDIATE` transaction: look up by hash; reject unknown, revoked, expired or already-redeemed tokens; validate and reserve the bare JID `localpart@invitation.domain`; create the active account with the invitation's role and the password verifiers; mark the invitation redeemed with the new account; bump the policy version; write audit rows; commit. Exactly one concurrent redemption can succeed.
- Revoking requires `invite.revoke` or being the issuer; issuers may always list and revoke their own invitations. Listing any invitation requires `account.read` or `invite.revoke`. Token material is never listed.
- Admin-created accounts may use the same token table with an **activation** purpose bound to an existing account (holder sets a password; role unchanged). Same one-time and storage rules.
- Removing the invitation's domain deletes the invitation if it is still pending, in the same transaction as the domain removal; it immediately becomes unredeemable. Redeemed, revoked and expired invitations are history and keep the domain name as a label.

### 5.7 Audit

- An append-only audit log records every mutation made through the API: actor (account JID label plus nullable id), time, action, target, optional reason, and a detail payload. Sanction reasons are also stored on the sanction; reasons are mandatory for sanctions.
- The audit row is inserted in the **same transaction** as the change. A mutation that cannot be audited does not commit. There is no API to edit or delete audit rows. Reading needs `audit.read`.
- Audit rows survive account and role deletion (labels, not cascading foreign keys).

### 5.8 Target privilege ceiling

An actor without the admin bit may **change** an account only when that target is not more privileged than the actor. "More privileged" means: the target has the admin bit, or the target's grant set is not a subset of the actor's own grant set (grant sets compared after scopes are expanded — a `NULL` scope covers every role). Admin-bit actors act on anyone. This applies to every operation that modifies another account: credential or certificate changes (including password resets), disable/enable/delete, role assignment, restrictions and sanctions; the check uses the actor's and target's fresh policy inside the write transaction, like every admin authorization.

- Helpdesk with `account.manage` can reset the password of, or disable, ordinary accounts and accounts whose permissions are a subset of its own. It cannot touch an admin-bit account, a role manager, a holder of the admin role, or any account holding a grant helpdesk lacks.
- Viewing an account (`account.read`) is not a change and is not subject to the ceiling.
- Changing one's own password under `account.password` is self-service, acts on no other account, and is not subject to the ceiling.
- A disabled admin-bit account can be re-enabled only by an admin-bit actor (the ceiling keeps helpdesk out, and the last-active-admin guard keeps the store administrable).

## 6. Evaluation rules

A decision is made from a **policy snapshot** for an account at a point in time (Section 7) and a caller-supplied `now_ms`; XMPP resources are passed only where an action takes one (room JID for room actions). Given account `A`, action grant `g`, optional resource `R`, time `T`:

1. Unknown account or account not active → **deny all**.
2. **Admin bit** → deny only if a server-wide gate for `g` is off (e.g., `federation.enabled` for `msg.federate`); otherwise allow. For limits, base is unbounded and the server ceiling still applies.
3. **Baseline**: `g` is in the union of grants of all roles held by `A`. Absent → deny.
4. **Gates**: if `g` has a server gate that is off → deny.
5. **Reductions**: if `g` is denied by the standing overlay or any active sanction → deny.
6. **Room allowlist**: for `room.join` / `room.send`, if any active overlay carries a room allowlist, `R` must be in every such list.
7. **Limits** (`limit.*`): effective value = min( ceiling if set, max over roles' rows for that limit, all overlay caps for that limit ). In the max, the unlimited sentinel counts as +∞, and a non-admin with no role granting that limit has base 0. An effective value of 0 permits nothing.
8. Otherwise allow.

- An allow/deny answer and effective limit values are available for an account as a whole; callers evaluate one action per call.
- **Division of enforcement:** the backend answers "allowed?" and "what is the limit?"; the server enforces, keeps counters in RAM, and chooses the XMPP error or throttling behaviour. A lowered limit applies on the next decision against the existing counter (a user already over the new cap is denied until usage falls under it); the backend never resets server counters.
- Worked example: `dana` holds role `guest` granting `room.join`, `room.send`, `limit.msg_per_min = 10`. Sanction with reason, expiry, reductions `{deny: [msg.send, msg.federate, room.create], room allowlist: {lobby@chat.example}, cap limit.msg_per_min = 2}`. One snapshot yields: `msg.send` deny (also not granted), `msg.federate` deny, `room.join` allowed only for `lobby@chat.example`, `room.send` allowed only there, message limit 2/min. When `T` reaches expiry the same cached snapshot yields 10/min and unrestricted rooms without any write.

## 7. Architecture

### 7.1 Components

- **`include/xmpp_auth.h`** — the C API: opaque `xa_db` handle, opaque policy snapshot, value types (account, role, grant, overlay, sanction, invitation, audit entry, settings catalogue), status/error codes.
- **`include/xmpp_auth_sqlite.h`** — opener for the SQLite adapter (database path, open config), mirroring `xmpp_persistence_sqlite.h`.
- **Store interface (internal)** — a narrow port the evaluation and admin logic use, so the same contract tests can run against another adapter. SQLite adapter under `src/sqlite/`; SQL stays there and in SQLite-specific tests.
- **Evaluation core** — pure logic over a compiled policy snapshot: gates, unions, reductions, allowlist intersection, limit arithmetic, sanction activity at `T`.
- **Policy cache** — per-process, version-keyed compiled snapshots (7.4).
- **Token material** — CSPRNG bytes, base32, SHA-256 hashing; wiping of token and password temporaries on the stack/heap before free.
- **PRECIS is outside:** callers hand in prepared localparts and passwords.

### 7.2 C API shape

Function names and signatures are the builder's; the surface must cover:

- **Open/close:** `xa_db` open for a database path; close. Handle is internally synchronized and safe to call from several threads at once; no callbacks into the application; no threads of its own.
- **Authentication helpers** matching `XmppConnection`'s callbacks: credential lookup by prepared authcid + mechanism + optional domain (`NULL` = default; returns SCRAM verifier rows); certificate-identity check by authzid + certificate identity (the authzid is a bare JID, so the domain is in it); account status/bind prerequisites. The server enforces `limit.sessions` using its own bound-session count.
- **Domains:** list domains and the default (for callers and interfaces); register, remove, set-default are admin-bit operations.
- **Policy:** open a policy snapshot for a bare JID; query allowed/denied for a grant (optional room JID), effective limit value, account state; release snapshot. One-shot convenience calls for single checks.
- **Unauthenticated account creation:** self-register(prepared localpart, optional domain, prepared password), redeem invitation(token, prepared localpart, prepared password), redeem activation(token, prepared password). Optional domain `NULL` means the default; an invitation's domain is fixed in its record. Each validates server settings and writes audit entries.
- **Admin operations**, each taking the **actor's** bare JID (no ambient authority; no implicit root):
  - accounts: create (full bare JID + initial role), read/list (filterable by domain), disable, enable, delete, set password, bind/unbind certificate — all target-account operations obey the privilege ceiling (5.8);
  - admin bit: grant, revoke;
  - roles: create, edit grants, delete, list; list grant catalogue and constraint rules (which scopes are required, which grants are numeric);
  - assignments: assign role, remove role — the actor needs `role.assign` covering that role, or the admin bit. The same scoping rule applies to the initial role chosen when an admin creates an account and to the role named when issuing an invitation;
  - restriction: set/replace standing overlay, clear, read;
  - sanctions: issue (account, overlay, reason, expires_at), lift, list active/all, read;
  - invitations: issue (role, domain, expiry — returns clear token once), list (filterable by domain/role/state), revoke; activation token issue;
  - settings: get, set, list keys;
  - audit: query (filters, pagination).
- **Errors:** a status enum plus a detail error (like `xmp_status` / `xmp_error`), covering at least OK, INVALID_ARGUMENT, NOT_FOUND, PERMISSION, CONFLICT (last admin, role in use), EXPIRED, ALREADY_USED, DISABLED, UNAVAILABLE, NO_MEMORY.
- **Time:** every time-dependent call takes the current time explicitly (`now_ms`, UTC milliseconds since epoch) so expiry and timestamps are deterministic in tests; callers pass the server's clock.

### 7.3 SQLite store (reference schema sketch)

Not final DDL, but the shape the design commits to:

```
meta(user_version)                     -- schema migrations
policy_version(version INTEGER)        -- single row, bumped in every mutating transaction
settings(key TEXT PK, value TEXT)
domains(name TEXT PK, is_default INTEGER NOT NULL, created_at INTEGER)   -- partial unique index: at most one is_default = 1
accounts(id PK, domain TEXT NOT NULL REFERENCES domains(name), localpart TEXT NOT NULL, jid TEXT UNIQUE NOT NULL, state TEXT, admin INTEGER, created_at INTEGER, disabled_at NULL, UNIQUE(domain, localpart))
scram_credentials(account_id, mechanism TEXT, salt BLOB, iterations INTEGER, stored_key BLOB, server_key BLOB, PK(account_id, mechanism))
cert_bindings(account_id, kind TEXT, value TEXT, created_at, UNIQUE(kind, value))
roles(id PK, name TEXT UNIQUE, builtin INTEGER)
role_grants(role_id, grant TEXT, scope_role_id NULL, value INTEGER NULL, UNIQUE(role_id, grant, scope_role_id))
account_roles(account_id, role_id, assigned_at, assigned_by, PK(account_id, role_id))
sanctions(id PK, account_id, issued_by, reason TEXT NOT NULL, created_at, expires_at NOT NULL, lifted_at NULL, lifted_by NULL)
overlays(id PK, account_id, sanction_id NULL, room_allowlist_active INTEGER)   -- one standing overlay (sanction_id NULL) or one per sanction
overlay_entries(overlay_id, kind TEXT, grant NULL, value NULL, room_jid NULL)   -- kind: deny | limit | room
invitations(id PK, purpose TEXT, token_hash BLOB UNIQUE, role_id NULL, domain TEXT NOT NULL, account_id NULL, issued_by, created_at, expires_at, redeemed_at NULL, redeemed_account_id NULL, revoked_at NULL, revoked_by NULL)   -- domain is a validated label, no FK: history survives domain removal
audit(id PK, ts INTEGER, actor_account_id NULL, actor_label TEXT, action TEXT, target TEXT, reason NULL, detail NULL)
```

SQLite settings: WAL; `synchronous=FULL`; `foreign_keys=ON`; `busy_timeout=5000`; `user_version` migrations (refuse unknown newer versions); debug integrity check at open. **No exclusive process lock** — unlike `xmpp-persistence`, several processes (server, CLI, web) open the file at once. Writes use one connection per process guarded by a mutex and `BEGIN IMMEDIATE`; reads use short read transactions on read connections. A `SQLITE_BUSY` that escapes the busy timeout is `UNAVAILABLE`, never retried silently in a loop. The database file is private to the library: direct SQL edits are outside the contract.

### 7.4 Freshness and the policy cache

The concern is a stale **allow**: a role edit, role removal, restriction, sanction, disable or admin-bit revocation commits in one process and another process keeps permitting on a cached decision. The protocol:

- **Version.** `policy_version` holds one integer. **Every mutating API call** — every admin operation, registration, redemption, sanction, setting change, credential write — increments it inside the same write transaction, before commit. One rule, no classification of which mutation "matters"; a test enumerates every mutating API function and asserts the version moved.
- **Compiled policy snapshot.** A snapshot for account `A` is compiled from account row + roles + role grants + standing overlay + all unlifted sanctions (with their overlays and `expires_at`) + the settings snapshot, all read **inside one read transaction** that also reads `version`. The snapshot is stamped with that version and is immutable. It stores sanction rows raw, not a precomputed allow/deny: time-dependent checks (`T < expires_at`) happen on every evaluation, so expiry needs no version change and no invalidation.
- **Freshness check on every use.** Inside a fresh read transaction: read `version`; if the cache holds a snapshot for `A` stamped with that version, use it (no row reads). Otherwise read the rows in that same snapshot, compile, store, drop entries stamped with older versions, and use it. Snapshot consistency is SQLite's: the version and the rows come from one WAL snapshot, so a snapshot can never pair new rules with an old version or the reverse.
- **Guarantee (linearization).** If a mutation commits at time `C`, every policy snapshot opened after `C` observes it. A snapshot opened before `C` may still be used for the decision or stanza already in flight; that is the boundary. "Next action" means the next snapshot taken after the commit, including on an already-open connection.
- **Cost of a cache hit:** one short read transaction and one single-row select (`version`) per snapshot open, not per check; the caller opens one snapshot per account per unit of work and runs its checks against it.
- **Writes authorize inside the transaction.** Mutating admin operations take `BEGIN IMMEDIATE` first, then load the actor's policy **fresh from the database** (never from cache), check the required grant or admin bit, perform the change, bump the version, write audit, commit. A helpdesk account whose role was just removed cannot get one more action through a cached decision. Unauthenticated creation (self-registration, redemption) checks server settings fresh in the same transaction.
- **Sanctions and expiry.** A newly issued sanction bumps the version → next snapshot contains it and denies from then on. A sanction's `expires_at` passing needs no write: the cached snapshot's row still exists but evaluates inactive at `T ≥ expires_at`. Lifting early is a write → bump.
- **Server counters** (rate buckets, sessions, joined rooms) are process-local RAM in the server and are never cached policy. A snapshot supplies the current limit each time; the server compares its counter against it.

### 7.5 Integration with the server

- `XmppConnection` callbacks (`xm_secret_fn`, `xm_bind_fn`, `xm_peer_auth_fn`) call the auth library's helpers synchronously on the drive thread. No network, no blocking beyond a local SQLite read.
- Per-stanza routing and MUC: the server opens a policy snapshot for the acting account (and, where relevant, the recipient), checks the grant and reads the limit, then enforces with its own counters/state. Denials become XMPP stanza or stream errors chosen by the server.
- In-band `/` commands: parsed by the server; each command calls one admin API function with the sender's bare JID as actor and passes through the result. The same is true for a future CLI or web interface: link the library, open the same database file, call with the operator's actor account. The library decides what that actor may do.
- Room roles (moderator/owner) stay with `xmpp-persistence`; a moderator's room powers (kick, mute, ban, room role) never call the auth ACL. Server-wide sanctions are `sanction.manage` actions on accounts.

## 8. What is left to the builder

- Exact C API signatures, type names, status codes and error struct; header layout.
- Final grant strings and catalogue splits; internal storage of the catalogue.
- Schema DDL and migration files; port interface shape and how contract tests run against adapters.
- Token encoding details (base32 variant), TTL defaults, iteration-count constant.
- Pagination and filter shape for lists and audit queries.
- Whether the built-in admin role is seeded by the first migration or by bootstrap; account deletion cascade details.
- XMPP error mapping, rate algorithm and other enforcement on the server side.
