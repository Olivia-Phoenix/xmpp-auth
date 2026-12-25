# XMPP Auth Backend Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `xmpp-auth`, a C11 library with a C API that owns accounts, credentials, ACL roles, per-account restrictions, sanctions, invitations and server settings for the XMPP server, with version-checked policy snapshots that stay fresh across processes sharing one SQLite database.

**Architecture:** Static C library (`xmpp_auth`) over a vendored SQLite database, one SQLite connection per `xa_db` handle guarded by a mutex. Mutations run in `BEGIN IMMEDIATE` transactions that authorize the actor from fresh rows, bump `policy_version`, and write audit rows before commit. Policy snapshots are compiled from one read transaction stamped with that version, cached per handle, and evaluated with the caller's `now_ms`; every mutation anywhere bumps the version so the next snapshot anywhere recompiles.

**Tech Stack:** C11, CMake ≥ 3.16, vendored SQLite 3.55.0 (copied from `../xmpp-persistence/third_party/sqlite/`), self-contained SHA-1/SHA-256/HMAC/PBKDF2 and platform RNG (`bcrypt` on Windows, `getrandom` on Linux), assert-based CTest executables, WSL GCC/Ninja and Windows MSVC ARM64.

**Spec:** `C:\Users\Olivi\Dev\Research\2026-12-25-xmpp-auth-backend-design.md` — read it alongside this plan; section numbers below refer to it.

## Global Constraints

- Repo root: `C:\Users\Olivi\Dev\xmpp-auth` (new local git repo, no remote). Build dirs `build/` and `build-win/` are ignored.
- C11, `CMAKE_C_STANDARD 11`, `CMAKE_C_STANDARD_REQUIRED ON`, `CMAKE_C_EXTENSIONS OFF`; `XA_WARNINGS` ON (`-Wall -Wextra -Wpedantic` / `/W4`), `XA_WARNINGS_AS_ERRORS` option (`-Werror` / `/WX`); tests ON via `XA_BUILD_TESTS`.
- Public headers: `include/xmpp_auth.h` and `include/xmpp_auth_sqlite.h` only. No SQL, no `sqlite3.h` in them. Internal headers live in `src/` and are includable by tests.
- **SQL lives only under `src/sqlite/`** (and SQLite-specific tests). Domain modules in `src/` (policy, authz, accounts, roles, overlays, invitations, auth helpers, audit) hold validation, decisions and orchestration and call store-port functions declared in `src/sqlite/xa_sqlite.h`; `src/sqlite/xa_sqlite_<domain>.c` files implement them with SQL. The port exists so a second adapter and adapter-agnostic contract tests stay possible; only SQLite ships in this plan.
- SQLite target `xa_sqlite3` compiled with `SQLITE_THREADSAFE=1`, `SQLITE_OMIT_LOAD_EXTENSION`, `SQLITE_DQS=0`, `SQLITE_DEFAULT_FOREIGN_KEYS=1`, warnings disabled for that target only.
- Every connection at open: `busy_timeout=5000`, `journal_mode=WAL` (verify result is `wal`), `synchronous=FULL`, `foreign_keys=ON`. No exclusive process lock; several processes/handles may open the file. Writes: `BEGIN IMMEDIATE`; reads: short deferred transactions (`BEGIN` … `COMMIT`).
- Every mutating API call, inside its transaction: performs the change, `UPDATE policy_version SET version = version + 1 WHERE id = 1`, inserts the audit row(s), then commits. On any error the transaction rolls back and nothing changed. No mutation succeeds without its audit row.
- Library creates no threads, does no network I/O, never depends on XmppConnection/StanzaParser/StanzaGenerator. A handle is safe for concurrent calls from several threads (one internal mutex). `xa_policy_can/limit/active/free` take no lock.
- All times are caller-supplied `int64_t now_ms` (UTC ms). No internal wall clock for decisions or timestamps.
- Callers pass PRECIS-prepared localparts/passwords. Validate: localpart 1..1023 bytes, domain 1..1023 bytes, password 1..1024 bytes, non-empty reason ≤ 512 bytes, role name 1..64 chars from `[a-z0-9._-]`.
- Account JID = `localpart@domain`; `domains` table with at most one `is_default = 1` (partial unique index). Account JID is unique; `(domain, localpart)` is unique.
- Tokens: 160 bits CSPRNG → lowercase RFC 4648 base32, 32 chars (`XA_TOKEN_LEN 32`, `XA_TOKEN_BUF 33`); only SHA-256 of the token string is stored.
- SCRAM: for each of `scram-sha-1` and `scram-sha-256`: independent 16-byte random salt (`XA_SCRAM_SALT_LEN`), `XA_SCRAM_ITERATIONS 4096`, raw `stored_key`/`server_key` (20/32 bytes). No plaintext ever stored. `XA_LIMIT_UNLIMITED` is `INT64_MAX`.
- Default settings seeded by migration: `registration.self=false`, `federation.enabled=false`, `invite.default_ttl_seconds=604800`, `invite.max_ttl_seconds=2592000`.
- All status-returning functions return `xa_status`; when `err != NULL` and status ≠ `XA_OK`, `err->code` is set and `err->detail` holds a NUL-terminated message. All `*_free` functions accept NULL/zero. No function aborts on bad input.
- Canonical check loop: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh` (configures if needed, builds all, runs all tests). Focused: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_<name>$'`. Windows MSVC ARM64 check is Task 11.

## Review Focus

1. **Cross-process freshness:** a sanction, disable, role edit or admin revoke committed through another handle/process must change the very next snapshot opened in a process that already cached the account. Test in Task 8 (two handles + a helper process).
2. **Sanction expiry on a held snapshot:** one snapshot, no write, decision at `expires_at - 1` restricted and at `expires_at` restored (and the reverse for a sanction creating a restriction). Test in Task 4.
3. **Live role templates:** editing a role's grants, or removing it from one holder, changes the next decision of every holder without touching their accounts. Test in Task 8.
4. **Concurrent single-use redemption:** one invitation token redeemed by two threads on two handles yields exactly one account and one `XA_ALREADY_USED`. Test in Task 9.
5. **Hostile token input:** empty, over-long, non-base32 and unknown tokens are rejected without crashing, and no API or listing exposes token material after issue. Test in Task 9.

---

### Task 1: Scaffold, public basics and catalogue

**Files:**
- Create: `CMakeLists.txt`, `.gitignore`, `scripts/build.sh`, `include/xmpp_auth.h`, `include/xmpp_auth_sqlite.h`, `src/internal.h`, `src/xa_util.c`, `src/catalogue.c`, `tests/test_util.h`, `tests/test_catalogue.c`
- Modify: `CMakeLists.txt` in every later task to add sources/tests

**Interfaces:**
- Produces: `XA_VERSION_STRING "0.1.0"`, `XA_TOKEN_LEN 32`, `XA_TOKEN_BUF 33`, `XA_LIMIT_UNLIMITED INT64_MAX`, `XA_SCRAM_ITERATIONS 4096`, `XA_SCRAM_SALT_LEN 16`, `XA_ERROR_DETAIL_MAX 256`; `xa_status` (`XA_OK, XA_NOT_FOUND, XA_INVALID_ARGUMENT, XA_PERMISSION, XA_CONFLICT, XA_EXPIRED, XA_ALREADY_USED, XA_DISABLED, XA_UNAVAILABLE, XA_NO_MEMORY`); `xa_error { xa_status code; char detail[XA_ERROR_DETAIL_MAX]; }`; `const char *xa_version(void)`; `void xa_error_clear(xa_error *err)`; `xa_grant_kind { XA_GRANT_BOOL, XA_GRANT_LIMIT, XA_GRANT_SCOPED }`; `xa_grant_info { const char *name; xa_grant_kind kind; }`; `size_t xa_grant_count(void)`; `const xa_grant_info *xa_grant_at(size_t index)`; `int xa_grant_is_known(const char *name)`; `xa_setting_kind { XA_SETTING_BOOL, XA_SETTING_INT, XA_SETTING_ROLE }`; `xa_setting_info { const char *key; xa_setting_kind kind; }`; `size_t xa_setting_count(void)`; `const xa_setting_info *xa_setting_at(size_t index)`.
- Internal (`src/internal.h`): `void xa__seterr(xa_error *err, xa_status code, const char *detail);`

- [ ] **Step 1: Create the repo and scaffold.** In `C:\Users\Olivi\Dev\xmpp-auth`: `git init`; write `.gitignore` (`build/`, `build-*/`, `*.db`, `*.db-wal`, `*.db-shm`); write `scripts/build.sh`:

```bash
#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [ ! -f build/wsl/build.ninja ]; then
  cmake -S . -B build/wsl -G Ninja -DCMAKE_BUILD_TYPE=Debug -DCMAKE_C_COMPILER=gcc -DXA_WARNINGS_AS_ERRORS=ON
fi
cmake --build build/wsl
if [ "${1:-}" != "" ]; then
  ctest --test-dir build/wsl --output-on-failure -R "$1"
else
  ctest --test-dir build/wsl --output-on-failure
fi
```

- [ ] **Step 2: Write the failing test** `tests/test_catalogue.c` (and `tests/test_util.h` with `#define T_ASSERT(cond) do { if (!(cond)) { fprintf(stderr, "%s:%d: assertion failed: %s\n", __FILE__, __LINE__, #cond); return 1; } } while (0)`):

```c
#include <string.h>
#include "xmpp_auth.h"
#include "test_util.h"

static xa_grant_kind kind_of(const char *name) {
    for (size_t i = 0; i < xa_grant_count(); i++)
        if (strcmp(xa_grant_at(i)->name, name) == 0) return xa_grant_at(i)->kind;
    return (xa_grant_kind)-1;
}

int main(void) {
    T_ASSERT(strcmp(xa_version(), "0.1.0") == 0);
    T_ASSERT(xa_grant_count() == 25);
    T_ASSERT(strcmp(xa_grant_at(0)->name, "msg.send") == 0);
    T_ASSERT(kind_of("msg.federate") == XA_GRANT_BOOL);
    T_ASSERT(kind_of("invite.create") == XA_GRANT_SCOPED);
    T_ASSERT(kind_of("role.assign") == XA_GRANT_SCOPED);
    T_ASSERT(kind_of("limit.msg_per_min") == XA_GRANT_LIMIT);
    T_ASSERT(kind_of("limit.archive_retention_days") == XA_GRANT_LIMIT);
    T_ASSERT(xa_grant_is_known("mam.query") == 1);
    T_ASSERT(xa_grant_is_known("nope") == 0);
    T_ASSERT(xa_grant_is_known(NULL) == 0);
    T_ASSERT(xa_setting_count() == 12);
    T_ASSERT(strcmp(xa_setting_at(0)->key, "registration.self") == 0);
    T_ASSERT(xa_setting_at(0)->kind == XA_SETTING_BOOL);
    T_ASSERT(strcmp(xa_setting_at(1)->key, "registration.default_role") == 0);
    T_ASSERT(xa_setting_at(1)->kind == XA_SETTING_ROLE);
    T_ASSERT(strcmp(xa_setting_at(2)->key, "federation.enabled") == 0);
    T_ASSERT(strcmp(xa_setting_at(3)->key, "ceiling.msg_per_min") == 0);
    T_ASSERT(xa_setting_at(3)->kind == XA_SETTING_INT);
    T_ASSERT(strcmp(xa_setting_at(11)->key, "invite.max_ttl_seconds") == 0);
    return 0;
}
```

- [ ] **Step 3: Write `CMakeLists.txt`** with options `XA_WARNINGS`, `XA_WARNINGS_AS_ERRORS`, `XA_BUILD_TESTS`; `add_library(xmpp_auth STATIC src/xa_util.c src/catalogue.c)`; public include dir; `add_executable(test_catalogue tests/test_catalogue.c)` linked to `xmpp_auth`; `add_test(NAME xa_catalogue COMMAND test_catalogue)`; `enable_testing()`.
- [ ] **Step 4: Implement** `include/xmpp_auth.h` (constants, `xa_status`, `xa_error`, catalogue declarations; `#ifdef __cplusplus` guards), `include/xmpp_auth_sqlite.h` (empty guard for now), `src/xa_util.c` (`xa_version`, `xa_error_clear`, `xa__seterr` — copies detail truncated to `XA_ERROR_DETAIL_MAX - 1`, clears detail when `detail == NULL`), and `src/catalogue.c`: two static tables in the exact order below (order is API: `xa_grant_at`/`xa_setting_at` index them).
  - Grants: `msg.send`, `msg.federate`, `msg.roster`, `mam.query`, `room.join`, `room.send`, `room.create`, `room.invite`, `account.password`, `invite.create` (SCOPED), `invite.revoke`, `account.read`, `account.manage`, `role.manage`, `role.assign` (SCOPED), `restriction.manage`, `sanction.manage`, `audit.read`, `limit.msg_per_min`, `limit.room_join_per_min`, `limit.rooms_joined`, `limit.rooms_owned`, `limit.sessions`, `limit.roster_size`, `limit.archive_retention_days` (last seven LIMIT, all earlier BOOL except the two SCOPED).
  - Settings: `registration.self` BOOL, `registration.default_role` ROLE, `federation.enabled` BOOL, `ceiling.msg_per_min`, `ceiling.room_join_per_min`, `ceiling.rooms_joined`, `ceiling.rooms_owned`, `ceiling.sessions`, `ceiling.roster_size`, `ceiling.archive_retention_days` (all INT), `invite.default_ttl_seconds` INT, `invite.max_ttl_seconds` INT.
- [ ] **Step 5: Run** `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_catalogue$'`; expected PASS.
- [ ] **Step 6: Commit:** `git add -A && git commit -m "scaffold xmpp-auth with catalogue and error types"`.

---

### Task 2: SQLite store, schema, built-in admin role, platform sync

**Files:**
- Create: `third_party/sqlite/{sqlite3.c,sqlite3.h,sqlite3ext.h,ORIGIN.txt}` (copied from `../xmpp-persistence/third_party/sqlite/`), `src/db_internal.h`, `src/sync.h`, `src/sync.c`, `src/sqlite/xa_sqlite.c`, `src/sqlite/xa_sqlite.h`, `tests/test_util.c`, `tests/test_store_open.c`
- Modify: `CMakeLists.txt` (add `xa_sqlite3`, sources, `Threads::Threads` on non-Windows, `bcrypt` on Windows, test), `include/xmpp_auth_sqlite.h`, `tests/test_util.h`

**Interfaces:**
- Produces (public): `typedef struct xa_db xa_db;` `xa_status xa_sqlite_open(const char *path, xa_db **out, xa_error *err);` `void xa_close(xa_db *db);`
- Produces (internal `src/db_internal.h`): `struct xa_db { sqlite3 *conn; xa_mutex mu; };` (later tasks append cache fields).
- Produces (internal `src/sync.h`): `xa_mutex` (`xa_mutex_init/lock/unlock/destroy`); `xa_refcount` (`xa_ref_init(xa_refcount*, long)`, `long xa_ref_inc(xa_refcount*)`, `long xa_ref_dec(xa_refcount*)` returning the new value); `typedef unsigned (XA_THREAD_CALL *xa_thread_fn)(void *);` `int xa_thread_start(xa_thread *t, xa_thread_fn fn, void *arg);` `void xa_thread_join(xa_thread *t);`. Windows: `SRWLOCK`, `InterlockedIncrement/Decrement`, `CreateThread` (trampoline translates `unsigned` to `DWORD`). POSIX: `pthread_mutex_t`, `__atomic_add_fetch/__atomic_sub_fetch`, `pthread_create` with trampoline.
- Produces (internal `src/sqlite/xa_sqlite.h`): `xa_status xa__tx_begin(xa_db *db, xa_error *err);` (`BEGIN IMMEDIATE`), `xa_status xa__tx_commit(xa_db *db, xa_error *err);`, `void xa__tx_rollback(xa_db *db);`, `xa_status xa__bump_version(xa_db *db, xa_error *err);`, `xa_status xa__audit(xa_db *db, int64_t ts, const char *actor, const char *action, const char *target, const char *reason_or_null, const char *detail_or_null, xa_error *err);`, `xa_status xa__sqlite_err(sqlite3 *conn, xa_status code, xa_error *err);` (sets detail from `sqlite3_errmsg`).
- Produces (tests `tests/test_util.h/.c`): `void xa_test_path(const char *name, char *out, size_t cap);` (writes `test_<name>.db` into the current directory), `int xa_test_open(const char *name, xa_db **db);` (removes `<path>`, `-wal`, `-shm`, then `xa_sqlite_open`).

- [ ] **Step 1: Vendor SQLite and add the `xa_sqlite3` target** (copy the four files; compile flags per Global Constraints; warnings off for `xa_sqlite3` only; link `xmpp_auth` PRIVATE to `xa_sqlite3`; link `Threads::Threads` when not WIN32; link `bcrypt` on WIN32). Test executables that use raw SQLite or `tests/fixture.c` link both `xmpp_auth` and `xa_sqlite3` and get `${CMAKE_CURRENT_SOURCE_DIR}/tests` and `${CMAKE_CURRENT_SOURCE_DIR}/src` on their include path; `test_store_open` is the first such target.
- [ ] **Step 2: Write the failing test** `tests/test_store_open.c` (ctest `xa_store_open`): open a fresh DB → `XA_OK`; with a raw `sqlite3_open_v2(path, ...)` connection (tests may use sqlite3 directly) assert `PRAGMA user_version` is 1, `PRAGMA journal_mode` is `wal`, tables `accounts, domains, roles, role_grants, scram_credentials, invitations, sanctions, overlays, overlay_entries, audit, settings, policy_version` exist, `policy_version.version` = 0, setting `registration.self` = `false`, setting `invite.max_ttl_seconds` = `2592000`, exactly one role `admin` with `builtin=1` and 25 `role_grants` rows (limit rows value `9223372036854775807`, scoped rows `scope_role_id=0`), and `SELECT COUNT(*) FROM domains` = 0. Re-open the same file → `XA_OK`, still one admin role. A file whose `user_version` was set to 99 with raw SQL → `xa_sqlite_open` returns `XA_UNAVAILABLE`. Two handles open on one file → both `XA_OK`. `xa_sqlite_open(NULL, &db, &err)` → `XA_INVALID_ARGUMENT`. `xa_close(NULL)` is safe.
- [ ] **Step 3: Write `xa_sqlite_open`/`xa_close`** with the schema DDL below, executed inside one `BEGIN IMMEDIATE` transaction when `user_version` is 0, followed by `PRAGMA user_version = 1`; if `user_version` is 1 just verify pragmas; anything else → `XA_UNAVAILABLE` and close. After the transaction, seed the built-in role by looping the catalogue (BOOL/SCOPED rows: `scope_role_id=0, value=NULL`; LIMIT rows: `scope_role_id=0, value=XA_LIMIT_UNLIMITED`). Check `PRAGMA journal_mode=WAL` returns `wal`.

```sql
CREATE TABLE policy_version (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL);
INSERT INTO policy_version (id, version) VALUES (1, 0);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO settings (key, value) VALUES ('registration.self','false'),('federation.enabled','false'),('invite.default_ttl_seconds','604800'),('invite.max_ttl_seconds','2592000');
CREATE TABLE domains (name TEXT PRIMARY KEY, is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0,1)), created_at INTEGER NOT NULL);
CREATE UNIQUE INDEX domains_one_default ON domains(is_default) WHERE is_default = 1;
CREATE TABLE accounts (id INTEGER PRIMARY KEY, domain TEXT NOT NULL REFERENCES domains(name), localpart TEXT NOT NULL, jid TEXT NOT NULL UNIQUE, state TEXT NOT NULL CHECK (state IN ('active','disabled')), admin INTEGER NOT NULL DEFAULT 0 CHECK (admin IN (0,1)), created_at INTEGER NOT NULL, disabled_at INTEGER, UNIQUE (domain, localpart));
CREATE TABLE scram_credentials (account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, mechanism TEXT NOT NULL CHECK (mechanism IN ('scram-sha-1','scram-sha-256')), salt BLOB NOT NULL, iterations INTEGER NOT NULL, stored_key BLOB NOT NULL, server_key BLOB NOT NULL, PRIMARY KEY (account_id, mechanism));
CREATE TABLE cert_bindings (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, cn TEXT NOT NULL, domain TEXT NOT NULL, created_by TEXT NOT NULL, created_at INTEGER NOT NULL, UNIQUE (cn, domain));
CREATE TABLE roles (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, builtin INTEGER NOT NULL DEFAULT 0 CHECK (builtin IN (0,1)));
CREATE TABLE role_grants (role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE, grant_name TEXT NOT NULL, scope_role_id INTEGER NOT NULL DEFAULT 0, value INTEGER, UNIQUE (role_id, grant_name, scope_role_id));
CREATE TABLE account_roles (account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, role_id INTEGER NOT NULL REFERENCES roles(id), assigned_at INTEGER NOT NULL, assigned_by TEXT NOT NULL, PRIMARY KEY (account_id, role_id));
CREATE TABLE sanctions (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, issued_by TEXT NOT NULL, reason TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, lifted_at INTEGER, lifted_by TEXT);
CREATE TABLE overlays (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, sanction_id INTEGER UNIQUE REFERENCES sanctions(id) ON DELETE CASCADE, room_allowlist_active INTEGER NOT NULL DEFAULT 0 CHECK (room_allowlist_active IN (0,1)));
CREATE UNIQUE INDEX overlays_one_standing ON overlays(account_id) WHERE sanction_id IS NULL;
CREATE TABLE overlay_entries (overlay_id INTEGER NOT NULL REFERENCES overlays(id) ON DELETE CASCADE, kind TEXT NOT NULL CHECK (kind IN ('deny','limit','room')), grant_name TEXT NOT NULL DEFAULT '', value INTEGER NOT NULL DEFAULT 0, room_jid TEXT NOT NULL DEFAULT '');
CREATE INDEX overlay_entries_overlay ON overlay_entries(overlay_id);
CREATE TABLE invitations (id INTEGER PRIMARY KEY, purpose TEXT NOT NULL CHECK (purpose IN ('invite','activate')), token_hash BLOB NOT NULL UNIQUE, role_id INTEGER REFERENCES roles(id), role_name TEXT, domain TEXT NOT NULL, account_id INTEGER REFERENCES accounts(id) ON DELETE CASCADE, issued_by TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, redeemed_at INTEGER, redeemed_account_id INTEGER REFERENCES accounts(id) ON DELETE SET NULL, revoked_at INTEGER, revoked_by TEXT);
CREATE TABLE audit (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', reason TEXT, detail TEXT);
```

- [ ] **Step 4: Implement** `xa__tx_begin/commit/rollback`, `xa__bump_version`, `xa__audit` (single prepared `INSERT INTO audit(ts,actor,action,target,reason,detail) VALUES(?,?,?,?,?,?)`), `xa__sqlite_err`, sync wrapper, and `tests/test_util.c`.
- [ ] **Step 5: Run** `... scripts/build.sh '^xa_(catalogue|store_open)$'`; expected PASS.
- [ ] **Step 6: Commit:** `git add -A && git commit -m "add sqlite store, schema v1 and sync primitives"`.

---

### Task 3: Crypto, SCRAM derivation, tokens

**Files:**
- Create: `src/crypto.h`, `src/crypto.c`, `src/random.h`, `src/random.c`, `src/scram.h`, `src/scram.c`, `src/token.h`, `src/token.c`, `tests/test_crypto.c`
- Modify: `CMakeLists.txt`, `include/xmpp_auth.h` (add `xa_scram_mech` and `xa_scram_verifier`)

**Interfaces:**
- Produces (public): `typedef enum { XA_SCRAM_SHA_1 = 1, XA_SCRAM_SHA_256 = 2 } xa_scram_mech;` `typedef struct { xa_scram_mech mech; unsigned char salt[XA_SCRAM_SALT_LEN]; size_t salt_len; uint32_t iterations; unsigned char stored_key[32]; size_t stored_key_len; unsigned char server_key[32]; size_t server_key_len; } xa_scram_verifier;`
- Produces (internal `src/crypto.h`): `void xa__sha1(const uint8_t *data, size_t len, uint8_t out[20]);` `void xa__sha256(const uint8_t *data, size_t len, uint8_t out[32]);` `void xa__hmac_sha1(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[20]);` `void xa__hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[32]);` `void xa__pbkdf2_sha1(const uint8_t *pw, size_t pw_len, const uint8_t *salt, size_t salt_len, uint32_t iterations, uint8_t out[20]);` `void xa__pbkdf2_sha256(const uint8_t *pw, size_t pw_len, const uint8_t *salt, size_t salt_len, uint32_t iterations, uint8_t out[32]);`
- Produces (internal `src/random.h`): `int xa__random_bytes(void *buf, size_t len);` (0 = OK; Windows `BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG)`; POSIX `getrandom` loop with `/dev/urandom` fallback).
- Produces (internal `src/scram.h`): `xa_status xa__scram_derive(const char *prepared_password, xa_scram_mech mech, const uint8_t salt[XA_SCRAM_SALT_LEN], uint32_t iterations, xa_scram_verifier *out, xa_error *err);` (copies salt into `out->salt`; sets `mech`, `salt_len=16`, `iterations`, key lengths 20/32; computes SaltedPassword = PBKDF2(HMAC-h, pw, salt, iter), ClientKey = HMAC(SaltedPassword,"Client Key"), StoredKey = H(ClientKey), ServerKey = HMAC(SaltedPassword,"Server Key")). `int xa__scram_mech_name(xa_scram_mech mech, const char **out);` (`"scram-sha-1"` / `"scram-sha-256"`), `int xa__scram_mech_parse(const char *name, xa_scram_mech *out);`
- Produces (internal `src/token.h`): `int xa__token_generate(char out[XA_TOKEN_BUF]);` (20 random bytes → 32 lowercase RFC 4648 base32 chars `a-z2-7`, NUL-terminated), `void xa__token_hash(const char *token, uint8_t out[32]);` (SHA-256 of the NUL-terminated token string).
- Test helper: `tests/test_crypto.c` contains its own `static void unhex(const char *hex, uint8_t *out)` and hex compares.

- [ ] **Step 1: Write the failing test** `tests/test_crypto.c` (ctest `xa_crypto`) asserting, with the exact hex values below:
  - SHA-1(`"abc"`) = `a9993e364706816aba3e25717850c26c9cd0d89d`; SHA-256(`"abc"`) = `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`.
  - HMAC-SHA1(key `"Jefe"`, msg `"what do ya want for nothing?"`) = `effcdf6ae5eb2fa2d27416d5f184df9c259a7c79`; HMAC-SHA256(same) = `5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843`.
  - PBKDF2-HMAC-SHA1(`"password"`, `"salt"`, 2) = `ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957`; PBKDF2-HMAC-SHA256(`"password"`, `"salt"`, 1) = `120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b`.
  - SCRAM derivation for password `"pencil"`, salt hex `5b6d99689d12358eeca04b141236fa81`, iterations 4096: SHA-256 `stored_key` = `586e5df283e6dceb5c3e791d8b8528ec191e664045ce971792e2e6b5bb13e2a6`, `server_key` = `c1f3cbc1c13a9d35a14c0990eed97629ea225863e566a4314ab99f3f00e5d9d5`; SHA-1 `stored_key` = `836a44cd7dad31aa226f14c3e187c1264ab5cbcc`, `server_key` = `64690d8ec98ac155f90b9cfcd2f1b11d9d368ce2`.
  - `xa__token_generate`: result `strlen == 32`, every char in `[a-z2-7]`, two calls differ; `xa__token_hash("test")` = `9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08`; `xa__random_bytes` fills 64 bytes with two calls differing; `xa__scram_mech_parse` round-trips both names and rejects `"plain"`.
- [ ] **Step 2: Run** `... scripts/build.sh '^xa_crypto$'`; expected FAIL (link errors for undefined internals).
- [ ] **Step 3: Implement** the four modules. Keep SHA/HMAC/PBKDF2 self-contained (no external crypto library); `xa__scram_derive` validates `prepared_password` non-empty ≤ 1024 and `iterations > 0` (`XA_INVALID_ARGUMENT` otherwise).
- [ ] **Step 4: Run** `... scripts/build.sh '^xa_crypto$'`; expected PASS.
- [ ] **Step 5: Commit:** `git add -A && git commit -m "add crypto primitives, SCRAM derivation and token material"`.

---

### Task 4: Policy snapshots and evaluation core

**Files:**
- Create: `src/policy.c`, `src/policy.h`, `src/sqlite/xa_sqlite_policy.c`, `tests/fixture.h`, `tests/fixture.c`, `tests/test_policy_eval.c`
- Modify: `CMakeLists.txt`, `include/xmpp_auth.h` (policy API), `src/sqlite/xa_sqlite.h` (snapshot loading functions)

**Interfaces:**
- Produces (public): `typedef struct xa_policy xa_policy;` `xa_status xa_policy_open(xa_db *db, const char *bare_jid, xa_policy **out, xa_error *err);` `void xa_policy_free(xa_policy *policy);` `int xa_policy_active(const xa_policy *policy);` `int xa_policy_can(const xa_policy *policy, const char *grant, const char *room_jid_or_null, int64_t now_ms);` `int64_t xa_policy_limit(const xa_policy *policy, const char *limit_grant, int64_t now_ms);`
- Produces (internal `src/policy.h`): `xa_status xa__policy_compile(xa_db *db, const char *bare_jid, xa_policy **out, xa_error *err);` (reads inside the caller's open transaction via store-port functions from `src/sqlite/xa_sqlite_policy.c`; no locking, no BEGIN/COMMIT, no cache). `xa__policy_has_scoped` and `xa__policy_grants_subset` are added to this header in Task 5.
- Store port additions (`src/sqlite/xa_sqlite_policy.c`, declared in `src/sqlite/xa_sqlite.h`): typed loaders for the account/state/admin row, settings needed by evaluation (`federation.enabled`, `ceiling.*`), all baseline grant rows for an account, and the account's standing overlay, unlifted sanctions and their overlay entries. `src/policy.c` contains no SQL.
- Produces (tests): `tests/fixture.h` with `void xa_fx_exec(const char *db_path, const char *sql);` and `long long xa_fx_int(const char *db_path, const char *sql);` (raw `sqlite3` connection; on error print and `exit(2)`), plus `xa_test_path` from Task 2.

- [ ] **Step 1: Write the failing test** `tests/test_policy_eval.c` (ctest `xa_policy_eval`). Fixture rows are inserted with `xa_fx_exec(path, "INSERT INTO ...")` after `xa_test_open`, e.g. domain `d.example` default, account `dana@d.example`, role `guest` (id 2) with `room.join`, `room.send`, `limit.msg_per_min=10`, and `account_roles`. Cover:
  1. Unknown account → `XA_NOT_FOUND`; account with no roles → every `can` 0 and every limit 0.
  2. Union: account with roles A (`msg.send`) and B (`msg.federate`) gets both; with only A lacks `msg.federate`; unknown grant → 0.
  3. Gates: `federation.enabled='false'` denies `msg.federate` even with the grant and for an admin-bit account; after setting `'true'` a fresh snapshot allows both.
  4. Admin bit: can `role.manage` with no roles; federation gate still applies; `limit.msg_per_min` is `XA_LIMIT_UNLIMITED` with no ceiling and equals the ceiling once `ceiling.msg_per_min` is set; denials, caps and room allowlists on that account are ignored.
  5. Overlays: standing deny `msg.send`; cap `limit.msg_per_min=2` over role 10 → 2; sanction deny/ cap / allowlist active; lifted sanction ignored; **expiry boundary (Review Focus 2): hold one snapshot, sanction with `expires_at = 1000`; at `now = 999` denied/limited, at `now = 1000` allowed/restored, with no write between calls**.
  6. Room allowlist: snapshot with allowlist `{lobby@d.example}` allows `room.join`/`room.send` for `lobby@d.example`, denies `other@d.example` and (for those two grants only) a NULL room; an allowlist with zero rooms denies all rooms; two active allowlists intersect (a room allowed only if in both); allowlist does not affect `msg.send`.
  7. Limits: no limit row → 0; roles 10 and 20 → 20; ceiling 15 over base 20 → 15; cap 5 over base 20 → 5; sanction cap 3 over cap 5 → 3; `xa_policy_limit(p, "msg.send", now)` → 0; ceiling larger than base leaves base.
  8. Disabled account: open succeeds, `xa_policy_active` 0, all `can` 0, all limits 0.
  9. Worked example of spec §6: `dana` (guest: `room.join`, `room.send`, `limit.msg_per_min=10`) with sanction `{deny: msg.send, msg.federate, room.create; room allowlist {lobby@chat.example}; cap limit.msg_per_min=2}` gives the spec's answers.
  10. NULL policy: `xa_policy_active(NULL)==0`, `xa_policy_can(NULL,...)==0`, `xa_policy_limit(NULL,...)==0`, `xa_policy_free(NULL)` safe.
- [ ] **Step 2: Run** `... scripts/build.sh '^xa_policy_eval$'`; expected FAIL.
- [ ] **Step 3: Implement `src/policy.c` and `src/sqlite/xa_sqlite_policy.c`.** `xa_policy_open` locks `db->mu`, opens a read transaction (`BEGIN`), calls `xa__policy_compile`, then `COMMIT`s (no cache yet). The compile gathers, through the store-port loaders: account row; `federation.enabled`; every `ceiling.<name>` setting; baseline grant rows (grant name, scope role name or NULL, value); the standing overlay and all unlifted sanctions with their overlays and entries. Store: active flag, admin flag, baseline rows, ceilings per limit-catalogue index, overlay list each `{int64_t expires_at /*0 = standing*/, int has_room_allowlist, deny set, limit caps, rooms}`. Evaluation implements spec §6 rules 1–8 exactly (`T < expires_at` = active; standing never expires). `xa__policy_compile` never filters sanctions by time — expiry is evaluated in `can`/`limit`/`has_scoped`.
- [ ] **Step 4: Run** `... scripts/build.sh '^xa_policy_eval$'`; expected PASS.
- [ ] **Step 5: Commit:** `git add -A && git commit -m "add policy snapshots and evaluation core"`.

---

### Task 5: Bootstrap, domains, settings, accounts, admin bit

**Files:**
- Create: `src/authz.h`, `src/authz.c`, `src/accounts.c`, `src/domains.c`, `src/settings.c`, `src/sqlite/xa_sqlite_admin.c`, `tests/test_accounts.c`, `tests/test_domains_settings.c`
- Modify: `CMakeLists.txt`, `include/xmpp_auth.h`, `src/policy.c`/`src/policy.h` (add `xa__policy_has_scoped` and `xa__policy_grants_subset`), `src/sqlite/xa_sqlite.h` (admin store-port functions)

**Interfaces:**
- Public types: `xa_domain { char *name; int is_default; }`, `xa_setting { char *key; char *value; }` (value NULL when unset), `xa_account_info { char *jid; int active; int admin; int64_t created_at; int64_t disabled_at; char **roles; size_t role_count; }` with `xa_domain_list_free`, `xa_setting_list_free`, `xa_account_info_free`, `xa_account_info_list_free`.
- Public functions: `xa_bootstrap`, `xa_domains_list`, `xa_domain_list_free`, `xa_domain_default`, `xa_domain_add`, `xa_domain_remove`, `xa_domain_set_default`, `xa_setting_get(xa_db*, const char *key, char *out, size_t cap, int *is_set, xa_error*)`, `xa_setting_set(xa_db*, const char *actor, const char *key, const char *value_or_null, int64_t now_ms, xa_error*)`, `xa_settings_list`, `xa_account_create(xa_db*, const char *actor, const char *jid, const char *role_or_null, const char *prepared_password_or_null, int64_t now_ms, xa_error*)`, `xa_account_get(xa_db*, const char *actor, const char *jid, xa_account_info *out, xa_error*)`, `xa_account_list(xa_db*, const char *actor, const char *domain_or_null, xa_account_info **out, size_t *count, xa_error*)`, `xa_account_disable`, `xa_account_enable`, `xa_account_delete`, `xa_account_set_password(xa_db*, const char *actor, const char *jid, const char *prepared_password, int64_t now_ms, xa_error*)`, `xa_account_change_password(xa_db*, const char *actor, const char *prepared_new_password, int64_t now_ms, xa_error*)`, `xa_account_bind_cert(xa_db*, const char *actor, const char *jid, const char *cn, const char *domain, int64_t now_ms, xa_error*)`, `xa_account_unbind_cert` (same args), `xa_admin_grant`, `xa_admin_revoke` (actor, jid, now_ms, err).
- Internal (`src/policy.h`, implemented in `src/policy.c`): `int xa__policy_grants_subset(const xa_policy *target, const xa_policy *actor);` (every baseline row of target has an actor row with the same grant and either actor scope NULL or target scope non-NULL and equal; limit values ignored) and `int xa__policy_has_scoped(const xa_policy *policy, const char *grant, const char *role_name, int64_t now_ms);` (1 if policy active and either admin bit, or some baseline row has `grant` with scope NULL or equal to `role_name`, and no active overlay denies `grant`; else 0).
- Internal (`src/authz.h`): `xa_status xa__actor_require(xa_db *db, const char *actor, int64_t now_ms, int admin_only, const char *grant_or_null, xa_policy **out, xa_error *err);` `xa_status xa__actor_require_any(xa_db *db, const char *actor, int64_t now_ms, const char *const *grants, xa_policy **out, xa_error *err);` `xa_status xa__target_require(xa_db *db, const xa_policy *actor, const char *target_jid, xa_policy **out, xa_error *err);` `int xa__other_active_admin_exists(xa_db *db, int64_t account_id, xa_error *err);` (1 yes, 0 no, -1 error) `xa_status xa__store_password(xa_db *db, int64_t account_id, const char *prepared_password, xa_error *err);` (validates, derives both mechanisms with fresh salts, replaces both rows) `xa_status xa__account_id_by_jid(xa_db *db, const char *jid, int64_t *out, xa_error *err);`
- Authorization helper semantics: actor is loaded with `xa__policy_compile` inside the caller's write transaction. Missing/disabled actor → `XA_PERMISSION`. `admin_only`: admin bit required, else `XA_PERMISSION`. With `grant_or_null != NULL`: admin bit OR `xa_policy_can(actor_policy, grant, NULL, now_ms)`. `any`: admin bit OR any list grant can. `xa__target_require`: compiles target (`XA_NOT_FOUND` if unknown), then requires actor admin OR (target not admin AND `xa__policy_grants_subset(target, actor)`), else `XA_PERMISSION`.

- [ ] **Step 1: Write the failing tests.** `tests/test_domains_settings.c` (ctest `xa_domains_settings`):
  - `xa_bootstrap(db, "admin@d.example", "pw", 100)` on an empty store → `XA_OK`; second call → `XA_CONFLICT`; default domain is `d.example`; account exists, active, admin, holds role `admin`; audit action `bootstrap`, actor `bootstrap`; `policy_version` = 1. `xa_bootstrap` with malformed JID (`"nodomain"`, `"@d"`, `"a@"`) or empty password → `XA_INVALID_ARGUMENT`.
  - Domains: `xa_domain_add(admin, "second.example", ...)` → listed, not default; duplicate → `XA_CONFLICT`; `xa_domain_set_default(admin, "second.example")` → default moves; default can't be removed (`XA_CONFLICT`); removing a domain with an account → `XA_CONFLICT`; removing an empty non-default domain → `XA_OK`, pending invitations deletion is tested in Task 9; non-admin actor → `XA_PERMISSION`; unknown domain remove/set-default → `XA_NOT_FOUND`.
  - Settings: defaults readable (`registration.self` → `"false"`, `is_set=1`); unset `ceiling.msg_per_min` → `is_set=0`; `xa_setting_set(admin, "ceiling.msg_per_min", NULL, ...)` on unset key → `XA_OK`; invalid: unknown key → `XA_INVALID_ARGUMENT`, `"registration.self"="yes"` → `XA_INVALID_ARGUMENT`, `"invite.default_ttl_seconds"="0"` → `XA_INVALID_ARGUMENT`, setting `invite.max_ttl_seconds` below default → `XA_INVALID_ARGUMENT`, setting `registration.self="true"` before `registration.default_role` is set → `XA_INVALID_ARGUMENT`, `registration.default_role="ghost"` → `XA_NOT_FOUND`, clearing `registration.self` → `XA_INVALID_ARGUMENT`. Seeding a role `guest` via fixture (or Task 6 API) then setting `registration.default_role="guest"` and `registration.self="true"` → `XA_OK`; `xa_settings_list` shows values; clearing `default_role` while self is on → `XA_INVALID_ARGUMENT`. Non-admin actor → `XA_PERMISSION`.
- [ ] **Step 2: Write the failing test** `tests/test_accounts.c` (ctest `xa_accounts`): bootstrap `admin@d.example` at t=100; add domain `second.example`; fixture checks that `scram_credentials` has 2 rows for the admin with iterations 4096, salt length 16, key lengths 20/32. Cases:
  - `xa_account_create(admin, "bob@d.example", NULL, "pw", 110)` → `XA_OK`; `xa_account_get(admin, "bob@d.example", ...)` shows active, admin 0, 0 roles, `disabled_at==0`; audit row action `account.create`; version bumped. Duplicate JID → `XA_CONFLICT`; unknown domain → `XA_NOT_FOUND`; malformed JID → `XA_INVALID_ARGUMENT`; create with role `guest` (fixture role) assigns it; create without password leaves 0 `scram_credentials` rows.
  - `xa_account_list(admin, NULL, ...)` sorted by JID; filter `"second.example"`.
  - Self-service: `xa_account_change_password(bob, "pw2", ...)` requires `account.password` (fixture grants it → OK; without grant → `XA_PERMISSION`); `admin` can always; audit `account.password.change`.
  - `xa_account_disable(admin, bob)` → active 0, `disabled_at` set, audit `account.disable`; disable again → `XA_CONFLICT`; `xa_account_enable` restores; enable active → `XA_CONFLICT`. `xa_account_set_password(admin, bob, "pw3")` works on disabled account and replaces both verifier rows. `xa_account_delete(admin, bob)` removes account; second delete → `XA_NOT_FOUND`.
  - Admin bit: `xa_admin_grant(admin, bob)` → bob admin; non-admin actor → `XA_PERMISSION`; `xa_admin_grant` again → `XA_CONFLICT`; `xa_admin_revoke` on non-admin → `XA_CONFLICT`. **Lockout guards:** revoking the only active admin bit → `XA_CONFLICT`; disabling the only active admin → `XA_CONFLICT`; deleting the only active admin → `XA_CONFLICT`; with two active admins, disabling one → `XA_OK`, then disabling/revoking/deleting the remaining active one → `XA_CONFLICT`; the disabled admin cannot act (`XA_PERMISSION` on any admin call) but can be re-enabled by the active admin.
  - **Ceiling (spec §5.8):** fixture sets helpdesk account `help@d.example` with role `helpdesk` granting `account.manage`, `account.read`, `invite.create` scoped to `guest`, `msg.send`, `room.join`, `limit.msg_per_min=10`; target `eve@d.example` with role `guest` (`msg.send`, `room.join`, `limit.msg_per_min=10` — a subset of helpdesk); target `power@d.example` with builtin `admin` role (no bit); target `root2@d.example` with admin bit. `xa_account_disable(help, eve)` → `XA_OK`; `xa_account_disable(help, power)` → `XA_PERMISSION`; `xa_account_disable(help, root2)` → `XA_PERMISSION`; `xa_account_set_password(help, root2, "x")` → `XA_PERMISSION`; `xa_admin_grant(help, eve)` → `XA_PERMISSION`; `xa_account_get(help, root2, ...)` → `XA_OK` (reads exempt) because `help` has `account.read`; with an extra role on `eve` granting `sanction.manage` that helpdesk lacks, `xa_account_disable(help, eve)` → `XA_PERMISSION`. A second helpdesk account (same grant set) can disable `help`.
  - Certificates: `xa_account_bind_cert(admin, bob, "bob-laptop", "d.example")` → `XA_OK`; duplicate (cn, domain) on another account → `XA_CONFLICT`; unbind missing → `XA_NOT_FOUND`; unbind → `XA_OK`.
- [ ] **Step 3: Run** the new tests; expected FAIL.
- [ ] **Step 4: Implement** the `src/policy.c` additions, `src/authz.c`, `src/domains.c`, `src/settings.c`, `src/accounts.c` (logic only) and `src/sqlite/xa_sqlite_admin.c` (all SQL for domains, settings, accounts, SCRAM rows, certificate bindings and admin-bit guard queries, behind store-port functions declared in `src/sqlite/xa_sqlite.h`) per the spec and the Interfaces block. Every mutation follows the lock → `xa__tx_begin` → authorize → validate → change → `xa__bump_version` → `xa__audit` → commit pattern, rolling back on error. Operation specifics:
  - `xa_bootstrap`: allowed only when `accounts` is empty (`XA_CONFLICT` otherwise); registers the JID's domain and defaults it if no default exists; creates the active admin account, assigns the builtin role (`assigned_by='bootstrap'`), stores the password; bumps version; audit `bootstrap` / actor `bootstrap` / target JID.
  - `xa_domain_add`: first domain becomes default if none exists. `xa_domain_remove`: deletes `invitations` rows for that domain where `redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > now_ms` (FK order: before nothing else references the domain); audit action `domain.remove`.
  - `xa_setting_set`: value `NULL` clears INT ceilings and `registration.default_role`; validation per key as in the settings test (BOOL `"true"`/`"false"`; ceiling integers `0 .. XA_LIMIT_UNLIMITED-1`; TTL seconds `1..31536000` with default ≤ max always; `registration.default_role` must exist; `registration.self="true"` requires a default role; clearing `default_role` while self-registration is on is refused). Audit `setting.set`, target = key, detail = new value or `(cleared)`.
  - `xa_account_create`: actor `account.manage`; domain must exist; if `role_or_null` given it must exist (`XA_NOT_FOUND`) and be assignable (`xa__policy_has_scoped(actor, "role.assign", role, now_ms)` or admin bit, else `XA_PERMISSION`); password stored if given; audit `account.create`.
  - `xa_account_disable`/`enable`/`delete`/`set_password`/`bind_cert`/`unbind_cert`: actor `account.manage` + `xa__target_require`; last-active-admin guard applies to disabling/deleting an active admin (`xa__other_active_admin_exists`). Audit actions `account.disable`, `account.enable`, `account.delete`, `account.password.set`, `account.cert.bind`, `account.cert.unbind`; never include password material in audit/detail.
  - `xa_admin_grant`: `xa__actor_require(..., admin_only=1, ...)`; target non-admin; `xa_admin_revoke`: admin only; target admin; guard when target active. Audit `admin.grant` / `admin.revoke`.
  - `xa_setting_get`/`xa_settings_list`/`xa_domains_list`/`xa_domain_default` take no actor. `xa_domain_default` returns `XA_NOT_FOUND` when no default exists and `XA_INVALID_ARGUMENT` when `cap` is too small.
- [ ] **Step 5: Run** `... scripts/build.sh '^xa_(catalogue|store_open|crypto|policy_eval|domains_settings|accounts)$'`; expected PASS.
- [ ] **Step 6: Commit:** `git add -A && git commit -m "add bootstrap, domains, settings, accounts and admin bit"`.

---

### Task 6: Roles and assignments

**Files:**
- Create: `src/roles.c`, `src/sqlite/xa_sqlite_roles.c`, `tests/test_roles.c`
- Modify: `CMakeLists.txt`, `include/xmpp_auth.h`, `src/sqlite/xa_sqlite.h`

**Interfaces:**
- Public types: `xa_grant_row { const char *grant; const char *scope_role; int has_value; int64_t value; }`; `xa_grant_row_owned { char *grant; char *scope_role; int has_value; int64_t value; }`; `xa_role { char *name; int builtin; xa_grant_row_owned *grants; size_t grant_count; }`; `void xa_role_free(xa_role *role);` `void xa_role_list_free(xa_role *items, size_t count);`
- Public functions: `xa_role_create(xa_db*, const char *actor, const char *name, int64_t now_ms, xa_error*)`, `xa_role_set_grants(xa_db*, const char *actor, const char *name, const xa_grant_row *grants, size_t count, int64_t now_ms, xa_error*)`, `xa_role_delete(xa_db*, const char *actor, const char *name, int64_t now_ms, xa_error*)`, `xa_role_get(xa_db*, const char *actor, const char *name, xa_role *out, xa_error*)`, `xa_role_list(xa_db*, const char *actor, xa_role **out, size_t *count, xa_error*)`, `xa_role_assign(xa_db*, const char *actor, const char *account_jid, const char *role, int64_t now_ms, xa_error*)`, `xa_role_unassign` (same args).

- [ ] **Step 1: Write the failing test** `tests/test_roles.c` (ctest `xa_roles`): bootstrap `admin@d.example`; create `guest`, `member`, `helpdesk`.
  - `xa_role_create` name validation (empty, >64, uppercase/space, `admin` duplicate → `XA_INVALID_ARGUMENT`/`XA_CONFLICT`, non-admin → `XA_PERMISSION`); create duplicate → `XA_CONFLICT`.
  - `xa_role_set_grants(admin, "guest", rows, n, ...)` accepts: `{msg.send, NULL, 0, 0}`, `{limit.msg_per_min, NULL, 1, 10}`, `{invite.create, "guest", 0, 0}`, `{role.assign, NULL, 0, 0}` (NULL scope = any role). Rejects with `XA_INVALID_ARGUMENT`: unknown grant; bool with `has_value=1`; limit with `has_value=0` or `value<0`; scoped with `has_value=1`; duplicate `(grant, scope_role)` rows; scoped row naming an unknown role → `XA_NOT_FOUND`. Editing builtin `admin` → `XA_CONFLICT`. `xa_role_get` returns rows sorted by `(grant, scope)` with `has_value`, `value`, `scope_role` (`NULL` for any); `xa_role_list` sorted by name and includes `admin`.
  - `xa_role_delete`: builtin → `XA_CONFLICT`; role assigned to an account → `XA_CONFLICT`; role named as scope by another role's `role.assign`/`invite.create` row → `XA_CONFLICT`; role set as `registration.default_role` (fixture setting) → `XA_CONFLICT`; after unassigning/clearing all → `XA_OK`; pending-invitation guard is tested in Task 9.
  - Assignments: `xa_role_assign(admin, "bob@d.example", "guest", ...)`; duplicate → `XA_CONFLICT`; unassign missing → `XA_NOT_FOUND`; helper `xa__actor_require_any` grants role listing for `account.read` or `role.manage` (helpdesk with only `account.read` can get/list roles; nobody without either → `XA_PERMISSION`).
  - Scoped assignment (fixture: `alice@d.example` with role `greeter` granting `role.assign` scoped to `guest`): `xa_role_assign(alice, bob, "guest")` → `XA_OK`; `xa_role_assign(alice, bob, "member")` → `XA_PERMISSION`; `xa_role_unassign(alice, bob, "guest")` → `XA_OK`; a second role `greeter2` with `role.assign` scope NULL can assign `member`. A helpdesk with `account.manage` but no `role.assign` cannot assign any role. Ceiling: an actor whose `role.assign` has scope NULL but whose own grants lack `room.create` gets `XA_PERMISSION` when assigning a role to a target that already holds a role granting `room.create`.
  - Live template: `xa_policy_open(admin, "bob@d.example")` shows `msg.send` allowed after guest has it; `xa_role_set_grants` removing `msg.send` → next `xa_policy_open` denies; adding again → allows.
- [ ] **Step 2: Run** `... scripts/build.sh '^xa_roles$'`; expected FAIL.
- [ ] **Step 3: Implement** `src/roles.c` (validation and orchestration) and `src/sqlite/xa_sqlite_roles.c` (all SQL behind store-port functions) per spec §5.3 and the Interfaces block. `role.manage` for create/set_grants/delete; `account.read` or `role.manage` (+ admin bit) for get/list; assign/unassign: `xa__target_require` (ceiling) + (admin bit or `xa__policy_has_scoped(actor, "role.assign", role, now_ms)`). Deleting a role sets `role_id = NULL` on its historical invitations (pending ones block deletion, see Task 9; in this task `role_id` references only matter once Task 9 exists — write the guard now as: pending invitation (`purpose='invite' AND role_id = ? AND redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > now_ms`) → `XA_CONFLICT`, and `UPDATE invitations SET role_id = NULL WHERE role_id = ?` before the delete). Audit actions `role.create`, `role.grants.set`, `role.delete`, `role.assign`, `role.unassign`.
- [ ] **Step 4: Run** `... scripts/build.sh '^xa_roles$'`; expected PASS.
- [ ] **Step 5: Commit:** `git add -A && git commit -m "add roles, scoped grants and assignments"`.

---

### Task 7: Restrictions and sanctions

**Files:**
- Create: `src/overlays.c`, `src/sqlite/xa_sqlite_overlays.c`, `tests/test_sanctions.c`
- Modify: `CMakeLists.txt`, `include/xmpp_auth.h`, `src/sqlite/xa_sqlite.h`

**Interfaces:**
- Public types: `xa_limit_cap { const char *grant; int64_t value; }`; `xa_overlay_input { const char *const *deny_grants; size_t deny_count; const xa_limit_cap *limits; size_t limit_count; int has_room_allowlist; const char *const *rooms; size_t room_count; }`; `xa_owned_limit_cap { char *grant; int64_t value; }`; `xa_overlay { char **deny_grants; size_t deny_count; xa_owned_limit_cap *limits; size_t limit_count; int has_room_allowlist; char **rooms; size_t room_count; }`; `xa_sanction { int64_t id; char *account_jid; char *issued_by; char *reason; int64_t created_at; int64_t expires_at; int lifted; char *lifted_by; int64_t lifted_at; xa_overlay overlay; }`; free functions `xa_overlay_free`, `xa_sanction_free`, `xa_sanction_list_free`.
- Public functions: `xa_restriction_set(xa_db*, const char *actor, const char *account_jid, const xa_overlay_input *overlay_or_null, int64_t now_ms, xa_error*)`, `xa_restriction_get(xa_db*, const char *actor, const char *account_jid, int *present, xa_overlay *out, xa_error*)`, `xa_sanction_issue(xa_db*, const char *actor, const char *account_jid, const xa_overlay_input *overlay, const char *reason, int64_t expires_at, int64_t now_ms, int64_t *id_out, xa_error*)`, `xa_sanction_lift(xa_db*, const char *actor, int64_t sanction_id, int64_t now_ms, xa_error*)`, `xa_sanction_list(xa_db*, const char *actor, const char *account_jid_or_null, int all, int64_t now_ms, xa_sanction **out, size_t *count, xa_error*)`.
- Internal (in `src/overlays.h`, implemented in `src/overlays.c` with SQL in `src/sqlite/xa_sqlite_overlays.c`): `xa_status xa__overlay_insert(xa_db *db, int64_t account_id, int64_t sanction_id_or_zero, const xa_overlay_input *in, xa_error *err);` (validates and writes `overlays` + `overlay_entries`) and `xa_status xa__overlay_load(xa_db *db, int64_t overlay_id, xa_overlay *out, xa_error *err);`
- Overlay validation (used for restrictions and sanctions): `deny_grants` each known and not LIMIT kind, no duplicates; `limits` each a LIMIT grant, `0 <= value < XA_LIMIT_UNLIMITED`, no duplicates; `has_room_allowlist == 0` requires `room_count == 0`; rooms non-empty ≤ 1023 bytes, no duplicates; an overlay with no denies, no limits and no allowlist is `XA_INVALID_ARGUMENT` (clear a restriction with `overlay_or_null = NULL`).

- [ ] **Step 1: Write the failing test** `tests/test_sanctions.c` (ctest `xa_sanctions`): bootstrap admin; create role `guest` with `msg.send`, `room.join`, `room.send`, `limit.msg_per_min=10`, account `dana@d.example` in it; fixture gives `help@d.example` a helpdesk role with `restriction.manage`, `sanction.manage`, `account.read` plus `guest`'s grants (`msg.send`, `room.join`, `room.send`, `limit.msg_per_min=10`) so the ceiling lets it act on `dana`; `root@d.example` has the admin bit.
  - Restrictions: `xa_restriction_set(admin, dana, &ov, 100)` with deny `msg.send`, cap `limit.msg_per_min=2`, allowlist `{lobby@chat.example}` → `xa_restriction_get` returns the same, `present=1`; policy snapshot then denies `msg.send`, allows `room.join` only for lobby, limit 2. Replace with `record {deny room.create}`, empty allowlist active → previous allowlist gone, rooms denied; `overlay_or_null=NULL` clears (`present=0`, next snapshot restores role baseline). Invalid overlays → `XA_INVALID_ARGUMENT`; non-matching grants (`deny limit.msg_per_min`, `cap msg.send`) → `XA_INVALID_ARGUMENT`; unknown account → `XA_NOT_FOUND`; helpdesk without `restriction.manage` → `XA_PERMISSION`; ceiling: help cannot restrict `root@d.example` (admin bit) → `XA_PERMISSION`.
  - Sanctions: `xa_sanction_issue(admin, dana, &ov, "spam", 1000, 100, &id, &err)` → `XA_OK`, id non-zero; policy snapshot at now 999 applies the overlay, at 1000 does not (same snapshot). Reason `NULL`/empty or > 512 bytes → `XA_INVALID_ARGUMENT`; `expires_at <= now_ms` → `XA_INVALID_ARGUMENT`; empty overlay → `XA_INVALID_ARGUMENT`. Two overlapping sanctions: deny union, caps min, allowlists intersect (policy test). `xa_sanction_list(admin, dana, 0, 1000, ...)` excludes expired and lifted; `all=1` includes them and lifted flags (`lifted=1`, `lifted_by`, `lifted_at`); `xa_sanction_lift(admin, id, 500)` → `XA_OK`, second lift → `XA_CONFLICT`; lift unknown → `XA_NOT_FOUND`; non-admin without `sanction.manage` → `XA_PERMISSION`; `xa_sanction_issue` reason stored; audit rows `restriction.set`, `restriction.clear`, `sanction.issue` (with reason), `sanction.lift`; list requires `sanction.manage` or `account.read`.
- [ ] **Step 2: Run** `... scripts/build.sh '^xa_sanctions$'`; expected FAIL.
- [ ] **Step 3: Implement** `src/overlays.c` (validation and orchestration) and `src/sqlite/xa_sqlite_overlays.c` (all SQL behind store-port functions) per spec §5.4 and the Interfaces block. `restriction_set`: `restriction.manage` + target ceiling; replace standing overlay atomically (delete old, insert new when non-NULL). `sanction_issue`: `sanction.manage` + target ceiling; insert sanction then overlay via `xa__overlay_insert`. `sanction_lift`: `sanction.manage`, load sanction, target ceiling on its account, refuse if already lifted. `restriction_get` / `sanction_list`: `account.read` or the matching manage grant (or admin bit). Reads/writes use `xa__target_require` for the target account.
- [ ] **Step 4: Run** `... scripts/build.sh '^xa_sanctions$'`; expected PASS.
- [ ] **Step 5: Commit:** `git add -A && git commit -m "add restrictions and sanctions"`.

---

### Task 8: Policy cache and cross-process freshness

**Files:**
- Create: `src/policy_cache.c`, `src/policy_cache.h`, `tests/helpers/xa_process_helper.c`, `tests/test_cache_freshness.c`
- Modify: `CMakeLists.txt`, `src/db_internal.h` (cache fields), `src/policy.c` (split compile from `xa_policy_open`), `src/xa_util.c`/`src/sqlite/xa_sqlite.c` (`xa_close` clears cache)

**Interfaces:**
- Internal `src/db_internal.h` adds to `struct xa_db`: `struct xa_cache_bucket *cache_buckets; size_t cache_nbuckets; size_t cache_count; int64_t cache_version;` (guarded by `db->mu`).
- Internal `src/policy_cache.h`: `xa_status xa__cache_policy_open(xa_db *db, const char *bare_jid, xa_policy **out, xa_error *err);` (caller holds `db->mu`; manages its own read transaction) and `void xa__cache_clear(xa_db *db);`
- `xa_policy` gains a refcount (`xa_refcount refs`) initialised to 1 before returning from `xa__cache_policy_open`; `xa_policy_free` decrements and frees compiled data + struct at 0. A policy snapshot never references `xa_db` or the cache, so a caller-held snapshot stays valid after cache eviction and after `xa_close`.
- Helper binary `xa_process_helper`: `xa_process_helper <db_path> disable <actor_jid> <target_jid> <now_ms>` opens the DB, calls `xa_account_disable`, closes, exits 0 on `XA_OK`, 2 otherwise.

- [ ] **Step 1: Write the failing test** `tests/test_cache_freshness.c` (ctest `xa_cache_freshness`) using two handles `a` and `b` on the same DB path (bootstrap via `a`; create roles `guest`/`helpdesk`, accounts `dana@d.example`, `help@d.example`, `root@d.example`; `dana` has `guest` granting `msg.send`, `room.join`, `limit.msg_per_min=10`; `help` has `helpdesk` granting `account.manage`, `account.read`, `msg.send`, `room.join`, `limit.msg_per_min=10`, so `guest`'s grants are a subset of `helpdesk`'s and the ceiling lets `help` act on `dana`):
  1. **Cross-handle sanction (Review Focus 1):** `xa_policy_open(a, dana, &p)` → `msg.send` allowed; `b` issues sanction denying `msg.send` → free `p`; `a`'s next `xa_policy_open` denies `msg.send`. Also the reverse direction (sanction issued via `a`, seen by `b`).
  2. **Cross-process sanction/disable (Review Focus 1):** parent (handle `a`) opens policy for dana (allowed `msg.send`); runs `system("\"<XA_HELPER_PATH>\" \"<db_path>\" disable \"root@d.example\" \"dana@d.example\" 500")` and asserts exit status 0; next `xa_policy_open(a, dana, ...)` has `xa_policy_active == 0` and all checks 0. Normalise `\` to `/` in the helper path before building the command; `<XA_HELPER_PATH>` comes from compile definition `XA_HELPER_PATH="$<TARGET_FILE:xa_process_helper>"`.
  3. **Live role edit (Review Focus 3):** `b` calls `xa_role_set_grants` on `guest` removing `msg.send`; `a`'s next snapshot denies for `dana`; `b` adds it back → `a`'s next snapshot allows. Then `b` unassigns `guest` from `dana` → deny.
  4. Admin-bit change: `b` grants the admin bit to `dana`; `a`'s next snapshot allows `xa_policy_can(p, "role.manage", NULL, now)`; `b` revokes the bit; `a`'s next snapshot denies it (dana holds no role granting `role.manage`).
  5. Setting change: `b` sets `ceiling.msg_per_min=4`; `a`'s next `xa_policy_limit` = 4; `b` clears it → 10.
  6. Held snapshot immunity: open `p_old` (allowed); `b` removes `msg.send`; `p_old` still allows; a new open denies; free both; `xa_policy_open` still works afterwards.
  7. **Stale-actor TOCTOU:** warm `a`'s cache for `help`; via `b`, admin removes `helpdesk` from `help`; then `xa_account_disable(a, "help@d.example", "dana@d.example", 600, &err)` → `XA_PERMISSION` (actor re-checked fresh in the write transaction) and dana unchanged.
  8. `xa_close(a)` with an outstanding snapshot `p` still allows `p` to be queried and freed.
- [ ] **Step 2: Add `xa_process_helper` executable + compile definition and run** `... scripts/build.sh '^xa_cache_freshness$'`; expected FAIL.
- [ ] **Step 3: Implement the cache.** Add `xa_status xa__store_policy_version(xa_db *db, int64_t *out, xa_error *err)` to `src/sqlite/xa_sqlite.c`/`.h` (single-row select). `xa__cache_policy_open` (inside `db->mu`): `BEGIN`; read the version through that store function; if version differs from `db->cache_version`, `xa__cache_clear` and set it; look up JID in the hash map (FNV-1a, chained buckets, start 64, double when `cache_count > 2 * cache_nbuckets`); hit → `xa_ref_inc`, `COMMIT`, return snapshot; miss → `xa__policy_compile` in the same transaction, `COMMIT`, on `XA_NOT_FOUND` return it, else insert entry (cache holds one ref, caller gets one), return. Clear on any compile error after `COMMIT`/`ROLLBACK`. `xa_policy_open` wraps lock/unlock; `xa__policy_compile` must no longer open transactions itself. `xa_close` clears the cache before closing SQLite. `xa_policy_free` uses `xa_ref_dec`.
- [ ] **Step 4: Run** `... scripts/build.sh '^xa_(policy_eval|cache_freshness)$'`; expected PASS.
- [ ] **Step 5: Commit:** `git add -A && git commit -m "add version-keyed policy cache with cross-process freshness"`.

---

### Task 9: Invitations, activation tokens, self-registration

**Files:**
- Create: `src/invitations.c`, `src/sqlite/xa_sqlite_invitations.c`, `tests/test_invitations.c`
- Modify: `CMakeLists.txt`, `include/xmpp_auth.h`, `src/sqlite/xa_sqlite.h`

**Interfaces:**
- Public types: `xa_invitation { int64_t id; int activation; char *role; char *domain; char *account_jid; char *issued_by; int64_t created_at; int64_t expires_at; char *state; char *redeemed_account; int64_t redeemed_at; }` (`role` NULL for activation; `account_jid` NULL for invitations; `domain` always set; `state` one of `"pending"`, `"redeemed"`, `"revoked"`, `"expired"` evaluated at the call's `now_ms`; `redeemed_account` NULL unless redeemed); `void xa_invitation_free(xa_invitation *invitation);` `void xa_invitation_list_free(xa_invitation *items, size_t count);`
- Public functions: `xa_invitation_issue(xa_db*, const char *actor, const char *role, const char *domain, int64_t ttl_seconds, int64_t now_ms, char token_out[XA_TOKEN_BUF], xa_error*)`, `xa_invitation_revoke(xa_db*, const char *actor, int64_t invitation_id, int64_t now_ms, xa_error*)`, `xa_invitation_list(xa_db*, const char *actor, const char *domain_or_null, const char *role_or_null, int pending_only, int64_t now_ms, xa_invitation **out, size_t *count, xa_error*)`, `xa_activation_issue(xa_db*, const char *actor, const char *account_jid, int64_t ttl_seconds, int64_t now_ms, char token_out[XA_TOKEN_BUF], xa_error*)`, `xa_invitation_redeem(xa_db*, const char *token, const char *prepared_localpart, const char *prepared_password, int64_t now_ms, xa_error*)`, `xa_activation_redeem(xa_db*, const char *token, const char *prepared_password, int64_t now_ms, xa_error*)`, `xa_register(xa_db*, const char *prepared_localpart, const char *domain_or_null, const char *prepared_password, int64_t now_ms, xa_error*)`.
- "Pending" everywhere means `redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > now_ms`. TTL rule: `ttl_seconds == 0` → setting `invite.default_ttl_seconds`; otherwise `1 ≤ ttl_seconds ≤ invite.max_ttl_seconds`; resulting `expires_at = now_ms + ttl * 1000`.

- [ ] **Step 1: Write the failing test** `tests/test_invitations.c` (ctest `xa_invitations`): bootstrap `admin@d.example` at t=1000, add domains `b.example`, `c.example`; roles `guest` (with `msg.send`), `member`; account `helper@d.example` with role `greeter` granting `invite.create` scope `guest`.
  - Issue: `xa_invitation_issue(admin, "guest", "b.example", 0, 1000, token, &err)` → `XA_OK`; `strlen(token)==32`, chars `[a-z2-7]`; another issue gives a different token; listing shows pending with role `guest`, domain `b.example`, default TTL (`expires_at == 1000 + 604800000`); ttl `> max` or negative → `XA_INVALID_ARGUMENT`; unknown domain or role → `XA_NOT_FOUND`; `helper` may issue `guest` but `member` → `XA_PERMISSION`; account without `invite.create` → `XA_PERMISSION`. Listing: `helper` sees only invitations it issued; `admin`/`account.read`/`invite.revoke` sees all; filters by domain/role/pending.
  - Redeem: `xa_invitation_redeem(db, token, "bob", "pw", 2000)` → `XA_OK`; account `bob@b.example` active with role `guest` and two SCRAM rows; invitation state `redeemed`; same token again → `XA_ALREADY_USED`; redeem with a taken localpart fails `XA_CONFLICT` and rolls back (the token stays redeemable with a free localpart); empty/overlong localpart or password → `XA_INVALID_ARGUMENT`; expired token (`now > expires_at`) → `XA_EXPIRED`; revoked token → `XA_NOT_FOUND`; unknown token → `XA_NOT_FOUND`.
  - **Concurrent single-use (Review Focus 4):** issue a token; start two `xa_thread`s, each with its own `xa_db` handle and a `xa_mutex`/flag start gate, redeeming the same token with different localparts; join; assert exactly one call returned `XA_OK`, the other `XA_ALREADY_USED`, and exactly one account was created.
  - **Hostile token input (Review Focus 5):** `xa_invitation_redeem`/`xa_activation_redeem` with `""`, a 10,000-char string, `"!!!!"`, a valid token with one char flipped, and `NULL` → error status, no crash; after issuing, `xa_invitation_list` exposes no token/hash fields and the DB stores only a 32-byte `token_hash` (raw query: no row contains the clear token).
  - Revoke: issuer can revoke own; non-issuer without `invite.revoke` → `XA_PERMISSION`; revoke pending → state `revoked`, token unredeemable; revoking a redeemed invite → `XA_ALREADY_USED`; revoking an already revoked invite → `XA_OK` without a new audit row; revoke unknown id → `XA_NOT_FOUND`.
  - Activation: `xa_account_create(admin, "carol@d.example", "member", NULL, 1000, &err)` → OK, 0 scram rows; `xa_activation_issue(admin, "carol@d.example", 0, 1000, token, &err)` → OK; issuing again revokes the earlier pending activation token; `xa_activation_redeem(db, old_token, "pw", 2000)` → `XA_NOT_FOUND`; new token → `XA_OK`, carol's password set (2 scram rows) and roles unchanged, token `ALREADY_USED` on reuse; redeeming an activation token for a disabled account → `XA_DISABLED`; non-admin without `account.manage` → `XA_PERMISSION` on issue; ceiling applies (helpdesk cannot issue activation for an admin-bit account).
  - Self-registration: with defaults (`registration.self=false`) `xa_register` → `XA_PERMISSION`; `xa_setting_set(admin, "registration.self", "true", ...)` before a default role → `XA_INVALID_ARGUMENT`; set `registration.default_role="guest"` then self=true; `xa_register(db, "dave", NULL, "pw", 3000)` → account `dave@d.example` active with role `guest`; `xa_register(db, "dave", "b.example", "pw", ...)` → `dave@b.example` OK (same localpart, different domain); duplicate in same domain → `XA_CONFLICT`; unknown domain → `XA_NOT_FOUND`; `xa_domain_set_default(admin, "b.example")` then `xa_register(db, "erin", NULL, ...)` lands in `b.example`.
  - Domain removal and pending invitations: with no accounts in `c.example`, issue invite to `c.example` expiring far in the future (t=5000, ttl 60) and one at t=5000 ttl 1; at `now=7000` (second expired, first pending) `xa_domain_remove(admin, "c.example", 7000)` → `XA_OK`; the pending invitation row is gone (raw count 0 for that unexpired token; redeem → `XA_NOT_FOUND`), the expired invitation is still listed as `"expired"` with domain `c.example`; removing a domain with accounts → `XA_CONFLICT`.
  - Role deletion with invitations: role `member` with a pending invitation → `xa_role_delete` → `XA_CONFLICT`; after revoking it → `XA_OK`; the revoked invitation still lists with `role == "member"` (label kept) and `role_id` null.
- [ ] **Step 2: Run** `... scripts/build.sh '^xa_invitations$'`; expected FAIL.
- [ ] **Step 3: Implement** `src/invitations.c` (validation and orchestration) and `src/sqlite/xa_sqlite_invitations.c` (all SQL behind store-port functions) per spec §5.5–5.6 and the Interfaces block: tokens via `xa__token_generate`/`xa__token_hash`; issue/auth: invitation needs (admin OR `xa__policy_has_scoped(actor, "invite.create", role, now_ms)`), role exists, domain exists; activation needs `account.manage` + `xa__target_require`; revoke: admin OR `invite.revoke` grant OR actor == `issued_by`; redeem and register follow the atomic patterns in the spec, create the account with the role/password via shared account-creation helpers, audit actions `invitation.issue`, `invitation.revoke`, `invitation.redeem` (actor `"invitation"`), `activation.issue`, `activation.redeem` (actor `"activation"`), `register.self` (actor `"self-registration"`). All mutations bump `policy_version`. Error precedence on redeem: unknown/revoked → `XA_NOT_FOUND`; redeemed → `XA_ALREADY_USED`; expired → `XA_EXPIRED`; then localpart/password validation and creation errors.
- [ ] **Step 4: Run** `... scripts/build.sh '^xa_(invitations|roles|sanctions|accounts)$'`; expected PASS.
- [ ] **Step 5: Commit:** `git add -A && git commit -m "add invitations, activation tokens and self-registration"`.

---

### Task 10: Auth helpers, audit query, mutation sweep

**Files:**
- Create: `src/auth_helpers.c`, `src/audit.c`, `src/sqlite/xa_sqlite_auth.c`, `src/sqlite/xa_sqlite_audit.c`, `tests/test_auth_helpers.c`, `tests/test_audit.c`, `tests/test_audit_sweep.c`
- Modify: `CMakeLists.txt`, `include/xmpp_auth.h`, `src/sqlite/xa_sqlite.h`

**Interfaces:**
- Public types: `xa_cert_identity { const char *jid; const char *domain; const char *cn; }`; `xa_audit_entry { int64_t id; int64_t ts; char *actor; char *action; char *target; char *reason; char *detail; }`; `void xa_audit_entry_list_free(xa_audit_entry *items, size_t count);`
- Public functions: `xa_auth_scram_lookup(xa_db*, const char *prepared_localpart, const char *domain_or_null, xa_scram_mech mech, xa_scram_verifier *out, xa_error*)`, `xa_auth_external_check(xa_db*, const char *authzid, const xa_cert_identity *identity, int *allowed, xa_error*)`, `xa_auth_bind_check(xa_db*, const char *bare_jid, int *allowed, xa_error*)`, `xa_audit_query(xa_db*, const char *actor, int64_t after_id, size_t limit, xa_audit_entry **out, size_t *count, xa_error*)`.

- [ ] **Step 1: Write the failing tests.**
  - `tests/test_auth_helpers.c` (ctest `xa_auth_helpers`): bootstrap `admin@d.example`, add `b.example`, create `alice@d.example` with password `"pencil"` and role (so it exists), create `alice@b.example` with a different password, create disabled account `off@d.example`.
    - `xa_auth_scram_lookup(db, "alice", NULL, XA_SCRAM_SHA_256, &v, &err)` → `XA_OK`; `v.mech == XA_SCRAM_SHA_256`, `v.iterations == 4096`, `v.salt_len == 16`, `stored_key_len == 32`, `server_key_len == 32`; recomputing with `xa__scram_derive("pencil", XA_SCRAM_SHA_256, v.salt, v.iterations, &expect, &err)` yields identical `stored_key`/`server_key`; same for `XA_SCRAM_SHA_1` (20-byte keys) with a different salt; `domain_or_null="b.example"` returns that account's verifier (differs from the d.example one); unknown localpart → `XA_NOT_FOUND`; disabled account → `XA_DISABLED`; changed password (via `xa_account_set_password`) changes the verifier; invalid mechanism value → `XA_INVALID_ARGUMENT`.
    - External: bind cert `("alice-laptop","d.example")` to alice@d.example. identity `{jid="alice@d.example", domain="d.example", cn=NULL}` + authzid `alice@d.example` → allowed 1; identity `{jid=NULL, domain="d.example", cn="alice-laptop"}` + authzid `alice@d.example` → 1; identity `{jid="bob@d.example", ...}` + authzid `alice@d.example` → 0 even with the CN binding present (XmppAddr takes precedence); identity with jid `alice@d.example` + authzid `bob@d.example` → 0; CN binding of alice + authzid `bob@d.example` → 0; `{jid=NULL, domain=NULL, cn="alice-laptop"}` → 0; disabled account → 0; unknown account → 0; `identity == NULL` or `allowed == NULL` → `XA_INVALID_ARGUMENT`.
    - Bind check: active → allowed 1; disabled → 0; unknown → 0; malformed JID → 0 (and `XA_OK`).
  - `tests/test_audit.c` (ctest `xa_audit`): bootstrap + a few operations; `xa_audit_query(admin, 0, 2, ...)` returns the first two rows ascending by id with all fields; `after_id` pagination continues without gaps/overlap; `limit == 0` → default 100; `limit > 1000` capped at 1000; helpdesk without `audit.read` → `XA_PERMISSION`; actor with `audit.read` → `XA_OK`; admin bit alone → `XA_OK`; `xa_audit_entry_list_free(NULL, 0)` safe. Assert one specific sanction audit carries `reason` and `target` = account JID, and `ts` = the `now_ms` passed.
  - `tests/test_audit_sweep.c` (ctest `xa_audit_sweep`): using `xa_fx_int(path, "SELECT version FROM policy_version")` and `SELECT COUNT(*) FROM audit`, run one helper macro `EXPECT_MUTATION(call)` that records version & audit count, performs the call, asserts `XA_OK`, version increased by exactly 1 and audit count increased by at least 1. Cover every mutating API: `xa_bootstrap`, `xa_domain_add`, `xa_domain_set_default`, `xa_domain_remove`, `xa_setting_set` (set + clear), `xa_account_create`, `xa_account_disable`, `xa_account_enable`, `xa_account_set_password`, `xa_account_change_password`, `xa_account_bind_cert`, `xa_account_unbind_cert`, `xa_admin_grant`, `xa_admin_revoke`, `xa_role_create`, `xa_role_set_grants`, `xa_role_assign`, `xa_role_unassign`, `xa_role_delete`, `xa_restriction_set` (set + clear), `xa_sanction_issue`, `xa_sanction_lift`, `xa_invitation_issue`, `xa_invitation_revoke`, `xa_activation_issue`, `xa_invitation_redeem`, `xa_activation_redeem`, `xa_register`, `xa_account_delete`. Also assert a failing call (e.g., duplicate `xa_role_create`) leaves version and audit count unchanged.
- [ ] **Step 2: Run** `... scripts/build.sh '^xa_(auth_helpers|audit|audit_sweep)$'`; expected FAIL.
- [ ] **Step 3: Implement** `src/auth_helpers.c` and `src/audit.c` (logic) with `src/sqlite/xa_sqlite_auth.c` and `src/sqlite/xa_sqlite_audit.c` (all SQL behind store-port functions). Reads take `db->mu` for a short read transaction; `xa_auth_scram_lookup` loads account + verifier rows by `(domain,localpart)` in one read txn; external rules per spec §5.2; bind check = account exists and `state='active'`; `xa_audit_query` requires `audit.read` or admin bit via `xa__actor_require` in a read transaction, selects `ORDER BY id ASC` with `id > ?` limit `min(limit or 100, 1000)`.
- [ ] **Step 4: Run** `... scripts/build.sh` (all tests); expected PASS. Fix any missed version bump/audit uncovered by the sweep.
- [ ] **Step 5: Commit:** `git add -A && git commit -m "add auth helpers, audit query and mutation sweep tests"`.

---

### Task 11: Cross-platform verification

**Files:**
- Create: `scripts/test-sanitize.sh`
- Modify: source files as needed for MSVC/ASan portability (no API changes)

**Interfaces:**
- Consumes: everything above. Produces: green WSL sanitizer run and green Windows MSVC ARM64 run.

- [ ] **Step 1: Write `scripts/test-sanitize.sh`** (`set -euo pipefail`; configure `build/asan` with `-G Ninja -DCMAKE_BUILD_TYPE=Debug -DCMAKE_C_COMPILER=gcc -DXA_WARNINGS_AS_ERRORS=ON -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"`, build, `ctest --test-dir build/asan --output-on-failure`), run it with `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/test-sanitize.sh`; expected PASS (fix leaks/UB in the library, not by disabling checks).
- [ ] **Step 2: Windows MSVC ARM64 check** from `C:\Users\Olivi\Dev\xmpp-auth` in PowerShell: `cmake -S . -B build-win -G "Visual Studio 17 2022" -A ARM64 -DXA_WARNINGS_AS_ERRORS=ON`; `cmake --build build-win --config Debug`; `ctest --test-dir build-win -C Debug --output-on-failure`. Expected: PASS. Fix portability issues (`sync.c`, `random.c`, `bcrypt` link, format specifiers, `_CRT_SECURE_NO_WARNINGS` only if a standard function triggers MSVC warnings) and re-run both checks.
- [ ] **Step 3: Run the canonical WSL loop one last time:** `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh`; expected all tests PASS.
- [ ] **Step 4: Commit:** `git add -A && git commit -m "verify MSVC ARM64 and sanitizer builds"` (add `.gitignore` entry `build-win/` if missing).
