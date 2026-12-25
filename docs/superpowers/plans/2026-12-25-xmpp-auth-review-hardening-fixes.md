# XMPP Auth Review Hardening Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix findings 1–8 from the 2026-12-25 full hardening and memory-safety review of `xmpp-auth` without changing the database schema or any public API signature.

**Architecture:** Eight focused changes: revoke pending activation tokens on credential/state changes; make the privilege ceiling honor active overlay denials with `now_ms`; fail closed on scoped grants in the public policy snapshot; restrict SQLite file permissions and refuse symlinks on POSIX; record bounded audit detail payloads for privilege/overlay mutations; run a debug-only SQLite integrity check at open; clear token output buffers on failed issue; and add a TSan mode to the sanitizer script. A final task verifies WSL, sanitizers and Windows MSVC ARM64.

**Tech Stack:** C11, CMake ≥ 3.16, vendored SQLite 3.55.0, WSL GCC/Ninja with `-Werror`, ASan+UBSan, TSan (GCC on WSL2), Windows MSVC ARM64 Debug with `/W4 /WX`.

**Spec:** `docs/superpowers/specs/2026-12-25-xmpp-auth-backend-design.md` (repo copy; Research copy at `C:\Users\Olivi\Dev\Research\2026-12-25-xmpp-auth-backend-design.md` is kept in sync). Findings source: the clean-reader review report from 2026-12-25; items 1–8 below are the renumbered findings after dropping the false-positive `xa_settings_list` leak.

## Global Constraints

- Repo root: `C:\Users\Olivi\Dev\xmpp-auth`. Base: `main` at `7ed8f72`; do the work on a dedicated branch (for example `review-hardening-fixes`) and commit each task separately.
- C11, `CMAKE_C_STANDARD 11`, `CMAKE_C_EXTENSIONS OFF`; warnings are errors under WSL (`-Wall -Wextra -Wpedantic -Werror`) and Windows (`/W4 /WX`).
- SQL lives only under `src/sqlite/`; public headers (`include/xmpp_auth.h`, `include/xmpp_auth_sqlite.h`) expose no SQL and do not include `sqlite3.h`.
- Every mutating API call authorizes from fresh rows inside its write transaction, bumps `policy_version`, writes audit in the same transaction, and rolls back on error.
- All times are caller-supplied `int64_t now_ms`; no internal wall clock for decisions or timestamps.
- `*_free` functions are NULL/zero safe; no function aborts on bad input; action functions initialize output arguments on entry.
- All times, token and password buffers remain bounded; audit detail output is capped at `XA_AUDIT_DETAIL_MAX` (4096) bytes including the NUL terminator.
- WSL canonical check loop: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh` (configures if needed, builds all, runs all tests). Focused: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_<name>$'`.
- Windows check: `cmake --build 'C:\Users\Olivi\Dev\xmpp-auth\build-win' --config Debug` and `ctest --test-dir 'C:\Users\Olivi\Dev\xmpp-auth\build-win' -C Debug --output-on-failure` (configure once with `-G "Visual Studio 17 2022" -A ARM64 -DXA_WARNINGS_AS_ERRORS=ON`).
- `scripts/test-sanitize.sh` stays LF-only (`*.sh text eol=lf`).
- Out of scope: non-ASCII/IDNA/PRECIS domain folding. A follow-up note for the required helper library is in `docs/follow-ups.md`.

## Review Focus

1. **Activation token after credential/state change:** a pending activation token issued before an admin password reset, a self-service password change, or a disable/re-enable cycle must no longer redeem (`XA_NOT_FOUND`). Covered in Task 1.
2. **Restricted actor at the privilege ceiling:** an actor whose standing restriction or active sanction denies a grant it nominally holds must not be able to manage a target holding that grant; once the sanction expires (`now_ms >= expires_at`), the action is allowed again. Covered in Task 2.
3. **Scoped grants on the public snapshot API:** a non-admin policy holding only scoped `role.assign`/`invite.create` rows must return 0 from `xa_policy_can` for those grants, an admin-bit policy returns 1, and scoped role assignment still enforces the role name. Covered in Task 3.
4. **Database file hardening on POSIX:** a newly created store and a reopened pre-existing 0644 store must both end up with no group/other permission bits, WAL/SHM sidecars must be private, and a symlink at the database path must be refused. Covered in Task 4.
5. **Corrupt database page at open in debug builds:** opening a store whose unused audit leaf page is corrupted must fail closed with `XA_UNAVAILABLE` instead of succeeding. Covered in Task 6.

---

### Task 1: Revoke pending activation tokens on password and disable changes

**Files:**
- Modify: `src/accounts.c` (`account_set_state`, `xa_account_set_password`, `xa_account_change_password`)
- Test: `tests/test_invitations.c`

**Interfaces:**
- Consumes: `xa_status xa__store_activation_revoke_pending(xa_db *db, int64_t account_id, int64_t now_ms, const char *revoked_by, xa_error *err)` (`src/sqlite/xa_sqlite.h:246`).
- Produces: `xa_account_set_password`, `xa_account_change_password`, and `xa_account_disable` revoke all pending unexpired activation tokens for the account inside the same transaction before `xa__bump_version` and audit; any revocation error rolls the whole mutation back.

- [ ] **Step 1: Write the failing test**

Add `case_activation_revoked_by_lifecycle` to `tests/test_invitations.c` and call `T_ASSERT(case_activation_revoked_by_lifecycle() == 0);` from `main`:

```c
static int case_activation_revoked_by_lifecycle(void) {
    static const xa_grant_row selfpw_grants[] = {
        { "account.password", NULL, 0, 0 }
    };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char token[XA_TOKEN_BUF] = { 0 };

    T_ASSERT(setup_base("invitations_activation_lifecycle", path, sizeof path, &db) == 0);
    T_ASSERT(add_role(db, "selfpw", selfpw_grants, COUNT_OF(selfpw_grants)) == 0);
    T_ASSERT(add_account_jid(db, "target@d.example", "selfpw", "pw", 1020) == 0);

    /* Admin password reset revokes a pending activation token. */
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "target@d.example", 0,
                                 1100, token, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "admin@d.example", "target@d.example",
                                     "newpw", 1200, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token, "via-token", 1300, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(err.code == XA_NOT_FOUND);

    /* Self-service password change revokes a pending activation token. */
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "target@d.example", 0,
                                 1400, token, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_change_password(db, "target@d.example", "selfpw", 1500,
                                        &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token, "via-token", 1600, &err) ==
             XA_NOT_FOUND);

    /* Disable revokes; re-enable does not revive the token. */
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "target@d.example", 0,
                                 1700, token, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_disable(db, "admin@d.example", "target@d.example", 1800,
                                &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_enable(db, "admin@d.example", "target@d.example", 1900,
                               &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_activation_redeem(db, token, "via-token", 2000, &err) ==
             XA_NOT_FOUND);
    T_ASSERT(xa_fx_int(path,
        "SELECT COUNT(*) FROM invitations WHERE purpose='activate' "
        "AND revoked_at IS NOT NULL") == 3);
    xa_close(db);
    return 0;
}
```

- [ ] **Step 2: Run the focused test to verify it fails**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_invitations$'`
Expected: FAIL at the first `xa_activation_redeem(...) == XA_NOT_FOUND` assertion (the token still redeems).

- [ ] **Step 3: Implement revocation in the three mutations**

In `src/accounts.c`:
- In `account_set_state`, after `xa__store_account_set_state` succeeds and before `xa__bump_version`, add:
  ```c
  if (!active) {
      status = xa__store_activation_revoke_pending(db, target_id, now_ms,
                                                    actor_jid, err);
      if (status != XA_OK) goto rollback;
  }
  ```
- In `xa_account_set_password`, after `xa__store_password(db, target_id, prepared_password, err)` succeeds and before `xa__bump_version`, call `xa__store_activation_revoke_pending(db, target_id, now_ms, actor_jid, err)`; on error `goto rollback`.
- In `xa_account_change_password`, after `xa__store_password(db, account_id, prepared_new_password, err)` succeeds and before `xa__bump_version`, call `xa__store_activation_revoke_pending(db, account_id, now_ms, actor_jid, err)`; on error `goto rollback`.

- [ ] **Step 4: Run the focused test to verify it passes**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_invitations$'`
Expected: PASS (`xa_invitations` 100%).

- [ ] **Step 5: Commit**

```bash
git add src/accounts.c tests/test_invitations.c
git commit -m "revoke activation tokens on password and disable changes"
```

---

### Task 2: Apply active overlay denials to the privilege ceiling

**Files:**
- Modify: `src/policy.h`, `src/policy.c`, `src/authz.h`, `src/authz.c`, `src/accounts.c`, `src/roles.c`, `src/overlays.c`, `src/invitations.c`
- Test: `tests/test_accounts.c`

**Interfaces:**
- Produces (internal):
  - `int xa__policy_grants_subset(const xa_policy *target, const xa_policy *actor, int64_t now_ms);`
  - `xa_status xa__target_require(xa_db *db, const xa_policy *actor, const char *target_jid, int64_t now_ms, xa_policy **out, xa_error *err);`
  - `static xa_status resolve_target(xa_db *db, const xa_policy *actor_pol, const char *jid_in, int64_t now_ms, char canon[XA_JID_BUF], int64_t *id_out, xa_policy **target_pol, xa_error *err);`
- Consumes: existing `overlay_active(const xa__store_overlay *, int64_t)` and `overlay_denies(const xa__store_overlay *, const char *)` in `src/policy.c`.

- [ ] **Step 1: Write the failing test**

Add `case_ceiling_overlay` to `tests/test_accounts.c` and call `T_ASSERT(case_ceiling_overlay() == 0);` from `main`:

```c
static int case_ceiling_overlay(void) {
    static const char *const deny_msg[] = { "msg.send" };
    xa_overlay_input deny = { deny_msg, 1, NULL, 0, 0, NULL, 0 };
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    int64_t sanction_id = 0;

    T_ASSERT(setup_store("accounts_ceiling_overlay", path, sizeof path, &db) == 0);
    xa_fx_exec(path, CEILING_FIXTURE);

    /* Standing restriction removing msg.send breaks the actor's subset cover. */
    xa_error_clear(&err);
    T_ASSERT(xa_restriction_set(db, "admin@d.example", "help@d.example", &deny,
                                300, &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "help@d.example", "eve@d.example", "x",
                                     310, &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    xa_error_clear(&err);
    T_ASSERT(xa_account_disable(db, "help@d.example", "eve@d.example", 320,
                                &err) == XA_PERMISSION);
    xa_error_clear(&err);
    T_ASSERT(xa_restriction_set(db, "admin@d.example", "help@d.example", NULL,
                                330, &err) == XA_OK);

    /* Expiring sanction denies the grant while active, not after expiry. */
    xa_error_clear(&err);
    T_ASSERT(xa_sanction_issue(db, "admin@d.example", "help@d.example", &deny,
                               "ceiling test", 500, 400, &sanction_id,
                               &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "help@d.example", "eve@d.example", "x",
                                     450, &err) == XA_PERMISSION);
    xa_error_clear(&err);
    T_ASSERT(xa_account_set_password(db, "help@d.example", "eve@d.example", "x",
                                     550, &err) == XA_OK);
    xa_close(db);
    return 0;
}
```

- [ ] **Step 2: Run the focused test to verify it fails**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_accounts$'`
Expected: FAIL at the first `XA_PERMISSION` assertion (currently `xa_account_set_password` succeeds because the actor's denied `msg.send` row still covers the target).

- [ ] **Step 3: Implement `now_ms`-aware subset filtering and thread it through**

In `src/policy.c`:
- Change `xa__policy_grants_subset` to take `int64_t now_ms`.
- When iterating `actor->grants`, skip a row if any overlay in `actor->overlays` satisfies `overlay_active(overlay, now_ms) && overlay_denies(overlay, a->grant)`. Keep the existing grant/scope comparison for the remaining rows.
- Update the declaration in `src/policy.h` to match.

In `src/authz.c` / `src/authz.h`:
- Add `int64_t now_ms` after `target_jid` in `xa__target_require` and update `authz.c:257` to pass it to `xa__policy_grants_subset(target, actor, now_ms)`.

Update all call sites:
- `src/accounts.c`: add `int64_t now_ms` after `jid_in` in `resolve_target`; pass it to `xa__target_require`; update the five `resolve_target(...)` calls in `account_set_state`, `xa_account_delete`, `xa_account_set_password`, `account_cert_change`, and `admin_bit_change` to pass their existing `now_ms`.
- `src/roles.c` (`role_assignment_change`), `src/overlays.c` (`xa_restriction_set`, `xa_sanction_issue`, `xa_sanction_lift`), `src/invitations.c` (`xa_activation_issue`): pass `now_ms` to `xa__target_require`.
- Verify with grep that no `xa__target_require` or `xa__policy_grants_subset` caller was missed.

- [ ] **Step 4: Run the focused test to verify it passes**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_accounts$'`
Expected: PASS (`xa_accounts` 100%).

- [ ] **Step 5: Commit**

```bash
git add src/policy.h src/policy.c src/authz.h src/authz.c src/accounts.c src/roles.c src/overlays.c src/invitations.c tests/test_accounts.c
git commit -m "apply active overlay denials to privilege ceiling"
```

---

### Task 3: Fail closed on scoped grants in `xa_policy_can`

**Files:**
- Modify: `src/policy.c`, `src/roles.c`, `include/xmpp_auth.h`
- Test: `tests/test_policy_eval.c`

**Interfaces:**
- Public signature unchanged: `int xa_policy_can(const xa_policy *policy, const char *grant, const char *room_jid_or_null, int64_t now_ms);`
- Behavior: for a non-admin policy, `XA_GRANT_SCOPED` grants (`invite.create`, `role.assign`) return 0 because the function has no role scope; admin-bit policies still return 1. Scoped decisions use the management APIs.
- `role_assignment_change` obtains the policy via `xa__actor_require(db, actor, now_ms, 0, NULL, &actor_pol, err)` and relies on `xa__policy_has_scoped(actor_pol, "role.assign", role, now_ms)`.

- [ ] **Step 1: Write the failing test**

Add `case_scoped_grants` to `tests/test_policy_eval.c` and call `T_ASSERT(case_scoped_grants() == 0);` from `main`:

```c
static int case_scoped_grants(void) {
    char path[512];
    xa_db *db = NULL;
    xa_policy *p = NULL;
    xa_error err;

    T_ASSERT(fresh_db("policy_eval_scoped", path, sizeof path, &db) == XA_OK);
    xa_fx_exec(path,
        DOMAIN_D
        "INSERT INTO roles(id,name,builtin) VALUES"
        "(2,'guest',0),(3,'member',0),(4,'delegator',0);"
        "INSERT INTO role_grants(role_id,grant_name,scope_role_id,value) VALUES"
        "(4,'role.assign',2,NULL),(4,'invite.create',2,NULL);"
        "INSERT INTO accounts(id,domain,localpart,jid,state,admin,created_at) VALUES"
        "(1,'d.example','dana','dana@d.example','active',0,1),"
        "(2,'d.example','bob','bob@d.example','active',0,1),"
        "(3,'d.example','root','root@d.example','active',1,1);"
        "INSERT INTO account_roles(account_id,role_id,assigned_at,assigned_by) VALUES"
        "(1,4,1,'fixture');"
        "UPDATE policy_version SET version = version + 1 WHERE id = 1;");

    T_ASSERT(xa_policy_open(db, "dana@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "role.assign", NULL, 100) == 0);
    T_ASSERT(xa_policy_can(p, "invite.create", NULL, 100) == 0);
    T_ASSERT(xa_policy_can(p, "msg.send", NULL, 100) == 0);
    xa_policy_free(p);
    p = NULL;

    T_ASSERT(xa_policy_open(db, "root@d.example", &p, &err) == XA_OK);
    T_ASSERT(xa_policy_can(p, "role.assign", NULL, 100) == 1);
    T_ASSERT(xa_policy_can(p, "invite.create", NULL, 100) == 1);
    xa_policy_free(p);
    p = NULL;

    /* Scoped role assignment still works after dropping the coarse check. */
    xa_error_clear(&err);
    T_ASSERT(xa_role_assign(db, "dana@d.example", "bob@d.example", "guest", 200,
                            &err) == XA_OK);
    xa_error_clear(&err);
    T_ASSERT(xa_role_assign(db, "dana@d.example", "bob@d.example", "member", 210,
                            &err) == XA_PERMISSION);
    T_ASSERT(err.code == XA_PERMISSION);
    xa_close(db);
    return 0;
}
```

- [ ] **Step 2: Run the focused test to verify it fails**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_policy_eval$'`
Expected: FAIL at `xa_policy_can(p, "role.assign", NULL, 100) == 0` (returns 1).

- [ ] **Step 3: Implement the fail-closed scoped answer and update callers/docs**

- In `src/policy.c` `xa_policy_can`, after `if (policy->admin) return 1;` and before `if (!baseline_has(policy, grant)) return 0;`, add:
  ```c
  if (info->kind == XA_GRANT_SCOPED) return 0;
  ```
- In `src/roles.c` `role_assignment_change`, change the `xa__actor_require` call at line 430 from `"role.assign"` to `NULL`; keep the `xa__policy_has_scoped` check at line 445. (Invitation issue already uses the scoped check directly.)
- In `include/xmpp_auth.h`, add a comment above `xa_policy_can`:
  ```c
  /* Boolean and limit grants are evaluated against the snapshot. Scoped grants
   * (invite.create, role.assign) need a role scope, so this function returns 0
   * for them on non-admin policies and 1 on admin-bit policies; use the
   * management APIs for scoped grant decisions. */
  ```

- [ ] **Step 4: Run the focused test to verify it passes**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_policy_eval$'`
Expected: PASS (`xa_policy_eval` 100%).

- [ ] **Step 5: Commit**

```bash
git add src/policy.c src/roles.c include/xmpp_auth.h tests/test_policy_eval.c
git commit -m "fail closed for scoped grants in xa_policy_can"
```

---

### Task 4: Restrict SQLite file permissions and refuse symlinks on POSIX

**Files:**
- Modify: `CMakeLists.txt`, `src/sqlite/xa_sqlite.c`, `include/xmpp_auth_sqlite.h`
- Test: `tests/test_store_open.c`

**Interfaces:**
- No public signature change. `xa_sqlite_open` adds `SQLITE_OPEN_NOFOLLOW` to its open flags. On POSIX it tightens the database file and any existing `-wal`/`-shm` files to mode 0600 and fails open with `XA_UNAVAILABLE` if `chmod` fails (missing sidecars are ignored); on Windows the helper is a no-op and the header documents the required directory ACL.
- CMake defines `SQLITE_DEFAULT_FILE_PERMISSIONS=0600` on `xa_sqlite3` when `NOT WIN32`.

- [ ] **Step 1: Write the failing test**

In `tests/test_store_open.c`, add POSIX-only includes and helpers, and call them from `main` under `#ifndef _WIN32`:

```c
#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif
```

```c
#ifndef _WIN32
static int check_private_file(const char *path) {
    struct stat st;

    T_ASSERT(stat(path, &st) == 0);
    T_ASSERT((st.st_mode & 077) == 0);
    return 0;
}

static int check_store_permissions(void) {
    char path[512];
    char aux[700];
    xa_db *db = NULL;
    xa_error err;

    T_ASSERT(xa_test_open("store_open_perms", &db) == XA_OK);
    xa_test_path("store_open_perms", path, sizeof path);
    T_ASSERT(check_private_file(path) == 0);
    snprintf(aux, sizeof aux, "%s-wal", path);
    T_ASSERT(check_private_file(aux) == 0);
    snprintf(aux, sizeof aux, "%s-shm", path);
    T_ASSERT(check_private_file(aux) == 0);
    xa_close(db);

    /* Re-opening tightens an existing permissive file. */
    T_ASSERT(chmod(path, 0644) == 0);
    db = NULL;
    xa_error_clear(&err);
    T_ASSERT(xa_sqlite_open(path, &db, &err) == XA_OK);
    T_ASSERT(check_private_file(path) == 0);
    xa_close(db);
    return 0;
}

static int check_symlink_refused(void) {
    char target[512];
    char link[512];
    xa_db *db = NULL;
    xa_error err;

    T_ASSERT(xa_test_open("store_open_symlink_target", &db) == XA_OK);
    xa_close(db);
    xa_test_path("store_open_symlink_target", target, sizeof target);
    xa_test_path("store_open_symlink_link", link, sizeof link);
    remove(link);
    T_ASSERT(symlink(target, link) == 0);

    db = NULL;
    xa_error_clear(&err);
    T_ASSERT(xa_sqlite_open(link, &db, &err) == XA_UNAVAILABLE);
    T_ASSERT(db == NULL);
    T_ASSERT(err.code == XA_UNAVAILABLE);
    remove(link);
    remove_db_files(target);
    return 0;
}
#endif
```

In `main`, before the first `xa_test_open` block, add:

```c
#ifndef _WIN32
    T_ASSERT(check_store_permissions() == 0);
    T_ASSERT(check_symlink_refused() == 0);
#endif
```

- [ ] **Step 2: Run the focused test to verify it fails**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_store_open$'`
Expected: FAIL at the first `check_private_file` mode assertion (file created with mode 0644 under the default umask).

- [ ] **Step 3: Implement the permission and symlink hardening**

- In `CMakeLists.txt`, after the existing `target_compile_definitions(xa_sqlite3 PRIVATE ...)` block, add:
  ```cmake
  if(NOT WIN32)
      target_compile_definitions(xa_sqlite3 PRIVATE
          SQLITE_DEFAULT_FILE_PERMISSIONS=0600)
  endif()
  ```
- In `src/sqlite/xa_sqlite.c`:
  - Add `#include <string.h>` and, inside `#ifndef _WIN32`, include `<errno.h>`, `<stdint.h>`, `<sys/stat.h>`.
  - Add POSIX helper `static xa_status harden_db_files(const char *path, xa_error *err)`:
    - `chmod(path, S_IRUSR | S_IWUSR)`; on failure set `XA_UNAVAILABLE` ("cannot restrict database file permissions") and return it.
    - Build `path + "-wal"` and `path + "-shm"` in a heap buffer of `strlen(path) + 5` bytes (reject `len > SIZE_MAX - 5` as `XA_INVALID_ARGUMENT`; malloc failure is `XA_NO_MEMORY`), call `chmod` with 0600 on each, ignore `ENOENT`, fail on any other error, then free the buffer.
  - Add a Windows `#else` implementation that ignores `path`/`err` and returns `XA_OK`.
  - Change the open call flags to `SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOFOLLOW`.
  - Right after `db->conn = conn;`, call `st = harden_db_files(path, err); if (st != XA_OK) goto fail;` before `sqlite3_busy_timeout` / `read_user_version` / `enable_wal`.
- In `include/xmpp_auth_sqlite.h`, document above `xa_sqlite_open`:
  ```c
  /* Opens or creates the private store at path. On POSIX the database and its
   * -wal/-shm companion files are restricted to owner read/write (0600) and a
   * symlink at path is refused. On Windows the store inherits the directory
   * ACL; keep it in a directory writable only by the service account and
   * administrators. */
  ```

- [ ] **Step 4: Run the focused test to verify it passes**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_store_open$'`
Expected: PASS (`xa_store_open` 100%).

- [ ] **Step 5: Commit**

```bash
git add CMakeLists.txt src/sqlite/xa_sqlite.c include/xmpp_auth_sqlite.h tests/test_store_open.c
git commit -m "restrict sqlite file permissions and refuse symlinks"
```

---

### Task 5: Record bounded audit details for grants and overlays

**Files:**
- Create: `src/audit_detail.h`, `src/audit_detail.c`
- Modify: `CMakeLists.txt`, `src/roles.c`, `src/overlays.c`, `tests/test_roles.c`, `tests/test_sanctions.c`, `tests/test_audit.c`

**Interfaces:**
- New internal header `src/audit_detail.h`:
  ```c
  #ifndef XA_AUDIT_DETAIL_INTERNAL_H
  #define XA_AUDIT_DETAIL_INTERNAL_H

  #include <stddef.h>

  #include "xmpp_auth.h"

  #define XA_AUDIT_DETAIL_MAX 4096

  void xa__audit_detail_grants(const xa_grant_row *grants, size_t count,
                               char *out, size_t cap);
  void xa__audit_detail_overlay(const xa_overlay_input *overlay,
                                char *out, size_t cap);

  #endif
  ```
- Encoding contract (inputs are validated before these helpers are called; parameters are written in input order):
  - Grants: `"grants="` followed by comma-separated `grant`, plus `@scope_role` when `scope_role != NULL`, plus `=<value>` when `has_value`. Empty set is `"grants="`.
  - Overlay: `"deny="` + comma-separated deny grants, then `";limits="` + comma-separated `grant=value`, then `";rooms="` + comma-separated rooms only when `has_room_allowlist != 0` (so an active empty allowlist is `rooms=` while an absent allowlist omits the field).
  - Both write a NUL-terminated string when `cap > 0`; output is capped at `cap - 1` characters. If content would overflow, truncate in place and, when `cap >= 4`, make the last three characters `...`.
- Mutations:
  - `xa_role_set_grants`: `role.grants.set` audit gets the encoded new grants.
  - `xa_restriction_set`: `restriction.set` audit gets the encoded new overlay; `restriction.clear` gets the detail string `"cleared"`.
  - `xa_sanction_issue`: `sanction.issue` audit gets the encoded new overlay (reason stays in the reason column).

- [ ] **Step 1: Write the failing tests**

`tests/test_roles.c` (`case_set_grants_and_get`):
- After the existing `ts=110` empty-set call, assert the empty-set detail:
  ```c
  T_ASSERT(xa_fx_int(path,
      "SELECT COUNT(*) FROM audit WHERE action='role.grants.set' "
      "AND target='guest' AND ts=110 AND detail='grants='") == 1);
  ```
- In the `ts=120` audit block, add:
  ```c
  T_ASSERT(xa_fx_int(path,
      "SELECT COUNT(*) FROM audit WHERE action='role.grants.set' "
      "AND target='guest' AND ts=120 AND detail="
      "'grants=msg.send,limit.msg_per_min=10,invite.create@guest,role.assign'") == 1);
  ```

`tests/test_sanctions.c` (`case_restrictions`):
- After the `ts=200` set, assert detail `deny=msg.send;limits=limit.msg_per_min=2;rooms=lobby@chat.example`.
- After the `ts=210` replacement, assert detail `deny=room.create;limits=;rooms=`.
- After the `ts=230` clear, assert detail `cleared`.
- Add a new `case_audit_detail_truncation` (register in `main`) that builds eight distinct 600-byte room strings in `char rooms[8][1024]`, sets an overlay with `has_room_allowlist = 1`, `rooms = room_ptrs`, `room_count = 8` on `dana@d.example`, and asserts:
  ```c
  T_ASSERT(xa_fx_int(path,
      "SELECT COUNT(*) FROM audit WHERE action='restriction.set' "
      "AND ts=260 AND length(detail)=4095 AND substr(detail,-3)='...'") == 1);
  ```

`tests/test_sanctions.c` (`case_sanctions`):
- After the first issue (`ts=100`), assert the audit detail equals `deny=msg.send;limits=limit.msg_per_min=2;rooms=lobby@chat.example`.
- After the second issue (`ts=200`), assert the audit detail equals `deny=room.send;limits=limit.msg_per_min=1;rooms=lobby@chat.example,hall@chat.example`.

`tests/test_audit.c` (`case_sanction_row`):
- Replace `T_ASSERT(items[i].detail == NULL);` with:
  ```c
  T_ASSERT(items[i].detail != NULL &&
           strcmp(items[i].detail, "deny=msg.send;limits=") == 0);
  ```

- [ ] **Step 2: Run the focused tests to verify they fail**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_roles$'`
Expected: FAIL on the new `detail='grants='` assertion (currently NULL).
Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_sanctions$'`
Expected: FAIL on the first new detail assertion.

- [ ] **Step 3: Implement the detail formatters and wire them into the mutations**

- Create `src/audit_detail.h` and `src/audit_detail.c` per the interface contract above. Use a small internal append helper that tracks bytes used, stops when the buffer is full, sets a `truncated` flag, and finishes with `"..."` in the last three bytes before the NUL when truncated and `cap >= 4`. Guard against `out == NULL`/`cap == 0` and NULL input arrays with nonzero counts.
- In `CMakeLists.txt`, add `src/audit_detail.c` to the `xmpp_auth` source list.
- In `src/roles.c` `xa_role_set_grants`, declare `char detail[XA_AUDIT_DETAIL_MAX];`, include `audit_detail.h`, call `xa__audit_detail_grants(grants, count, detail, sizeof detail);` after `resolve_grants` succeeds, and pass `detail` to `xa__audit` instead of `NULL`.
- In `src/overlays.c`:
  - In `xa_restriction_set`, declare `char overlay_detail[XA_AUDIT_DETAIL_MAX]; const char *audit_detail;`. When `overlay_or_null != NULL`, fill `overlay_detail` with `xa__audit_detail_overlay(overlay_or_null, overlay_detail, sizeof overlay_detail)` and set `audit_detail = overlay_detail`; otherwise set `audit_detail = "cleared"`. Pass `audit_detail` to `xa__audit` for both `restriction.set` and `restriction.clear`.
  - In `xa_sanction_issue`, declare `char detail[XA_AUDIT_DETAIL_MAX];`, fill it with `xa__audit_detail_overlay(overlay, detail, sizeof detail)`, and pass it to `xa__audit` in place of `NULL`.

- [ ] **Step 4: Run the focused tests to verify they pass**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_roles$'`
Expected: PASS.
Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_sanctions$'`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add CMakeLists.txt src/audit_detail.h src/audit_detail.c src/roles.c src/overlays.c tests/test_roles.c tests/test_sanctions.c tests/test_audit.c
git commit -m "record audit details for grants and overlays"
```

---

### Task 6: Run a debug SQLite integrity check at open

**Files:**
- Modify: `src/sqlite/xa_sqlite.c`, `tests/test_store_open.c`

**Interfaces:**
- No public signature change.
- New static helper (compiled only under `#ifndef NDEBUG`): `static xa_status check_integrity(sqlite3 *conn, xa_error *err);`
- `xa_sqlite_open` runs `PRAGMA quick_check` after `synchronous`/`foreign_keys` setup and before `migrate`/`seed_admin_role`; any error, empty result, or first result other than `"ok"` returns `XA_UNAVAILABLE`.

- [ ] **Step 1: Write the failing test**

In `tests/test_store_open.c`, add a helper after `remove_db_files` (before `main`) and call it from `main` under `#ifndef NDEBUG`:

```c
#ifndef NDEBUG
static int check_integrity_on_open(void) {
    char path[512];
    char aux[700];
    xa_db *db = NULL;
    xa_error err;
    sqlite3 *raw = NULL;
    FILE *f;
    unsigned char junk[4096];
    long size;

    xa_test_path("store_open_corrupt", path, sizeof path);
    T_ASSERT(xa_test_open("store_open_corrupt", &db) == XA_OK);
    xa_close(db);
    db = NULL;

    T_ASSERT(raw_open(path, &raw) == 0);
    T_ASSERT(exec_sql(raw,
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<500) "
        "INSERT INTO audit(ts,actor,action,target) "
        "SELECT i,'a','probe','t' FROM n") == 0);
    T_ASSERT(exec_sql(raw, "PRAGMA wal_checkpoint(TRUNCATE)") == 0);
    sqlite3_close(raw);
    snprintf(aux, sizeof aux, "%s-wal", path);
    remove(aux);
    snprintf(aux, sizeof aux, "%s-shm", path);
    remove(aux);

    f = fopen(path, "r+b");
    T_ASSERT(f != NULL);
    T_ASSERT(fseek(f, 0, SEEK_END) == 0);
    size = ftell(f);
    T_ASSERT(size > 5 * 4096L);
    T_ASSERT(fseek(f, size - 4096L, SEEK_SET) == 0);
    memset(junk, 0xFF, sizeof junk);
    T_ASSERT(fwrite(junk, 1, sizeof junk, f) == sizeof junk);
    T_ASSERT(fclose(f) == 0);

    xa_error_clear(&err);
    T_ASSERT(xa_sqlite_open(path, &db, &err) == XA_UNAVAILABLE);
    T_ASSERT(db == NULL);
    T_ASSERT(err.code == XA_UNAVAILABLE);
    remove_db_files(path);
    return 0;
}
#endif
```

In `main`:

```c
#ifndef NDEBUG
    T_ASSERT(check_integrity_on_open() == 0);
#endif
```

- [ ] **Step 2: Run the focused test to verify it fails**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_store_open$'`
Expected: FAIL at `xa_sqlite_open(...) == XA_UNAVAILABLE` (currently returns `XA_OK` because the corrupted page is an audit leaf not read during open).

- [ ] **Step 3: Implement the debug check**

- In `src/sqlite/xa_sqlite.c`, add `#include <string.h>` if not already present.
- Add under `#ifndef NDEBUG`:
  ```c
  static xa_status check_integrity(sqlite3 *conn, xa_error *err) {
      sqlite3_stmt *st = NULL;
      int rc;
      const unsigned char *text;
      xa_status status;
      int ok = 0;

      rc = sqlite3_prepare_v2(conn, "PRAGMA quick_check", -1, &st, NULL);
      if (rc != SQLITE_OK)
          return xa__sqlite_err(conn, XA_UNAVAILABLE, err);
      rc = sqlite3_step(st);
      if (rc == SQLITE_ROW) {
          text = sqlite3_column_text(st, 0);
          ok = text != NULL && strcmp((const char *)text, "ok") == 0;
          sqlite3_finalize(st);
          if (!ok) {
              xa__seterr(err, XA_UNAVAILABLE, "database integrity check failed");
              return XA_UNAVAILABLE;
          }
          return XA_OK;
      }
      if (rc == SQLITE_DONE) {
          sqlite3_finalize(st);
          xa__seterr(err, XA_UNAVAILABLE, "database integrity check failed");
          return XA_UNAVAILABLE;
      }
      status = xa__sqlite_err(conn, XA_UNAVAILABLE, err);
      sqlite3_finalize(st);
      return status;
  }
  #endif
  ```
- In `xa_sqlite_open`, after the `PRAGMA synchronous=FULL` / `foreign_keys=ON` check and before the `{ int fresh = version == 0; ... }` block, add:
  ```c
  #ifndef NDEBUG
      st = check_integrity(conn, err);
      if (st != XA_OK) goto fail;
  #endif
  ```

- [ ] **Step 4: Run the focused test to verify it passes**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_store_open$'`
Expected: PASS (`xa_store_open` 100%).

- [ ] **Step 5: Commit**

```bash
git add src/sqlite/xa_sqlite.c tests/test_store_open.c
git commit -m "run sqlite quick_check at open in debug builds"
```

---

### Task 7: Clear token output buffers on failed issue

**Files:**
- Modify: `src/invitations.c` (`xa_invitation_issue`, `xa_activation_issue`)
- Test: `tests/test_invitations.c`

**Interfaces:**
- No signature change. On every return path other than `XA_OK`, if `token_out != NULL`, `token_out[0]` is `'\0'`; success still writes the NUL-terminated 32-character token in `XA_TOKEN_BUF`.

- [ ] **Step 1: Write the failing test**

Add `case_token_buffers_cleared` to `tests/test_invitations.c` and call it from `main`:

```c
static int case_token_buffers_cleared(void) {
    char path[512];
    xa_db *db = NULL;
    xa_error err;
    char token[XA_TOKEN_BUF];

    T_ASSERT(setup_base("invitations_token_buffer", path, sizeof path, &db) == 0);
    T_ASSERT(add_role(db, "guest", NULL, 0) == 0);
    T_ASSERT(add_account_jid(db, "plain@d.example", NULL, "pw", 1020) == 0);

    memcpy(token, "stale-token", sizeof "stale-token");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, NULL, "guest", "b.example", 0, 1000, token,
                                 &err) == XA_INVALID_ARGUMENT);
    T_ASSERT(token[0] == '\0');

    memcpy(token, "stale-token", sizeof "stale-token");
    xa_error_clear(&err);
    T_ASSERT(xa_invitation_issue(db, "admin@d.example", "nosuch", "b.example", 0,
                                 1000, token, &err) == XA_NOT_FOUND);
    T_ASSERT(token[0] == '\0');

    memcpy(token, "stale-token", sizeof "stale-token");
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "plain@d.example", "plain@d.example", 0,
                                 1000, token, &err) == XA_PERMISSION);
    T_ASSERT(token[0] == '\0');

    memcpy(token, "stale-token", sizeof "stale-token");
    xa_error_clear(&err);
    T_ASSERT(xa_activation_issue(db, "admin@d.example", "nobody@d.example", 0,
                                 1000, token, &err) == XA_NOT_FOUND);
    T_ASSERT(token[0] == '\0');
    xa_close(db);
    return 0;
}
```

- [ ] **Step 2: Run the focused test to verify it fails**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_invitations$'`
Expected: FAIL at the first `token[0] == '\0'` assertion (buffer still contains `"stale-token"`).

- [ ] **Step 3: Implement failure clearing**

In both `xa_invitation_issue` and `xa_activation_issue` in `src/invitations.c`, immediately after `if (err != NULL) xa_error_clear(err);`, add:

```c
if (token_out != NULL) token_out[0] = '\0';
```

Keep the existing post-commit `memcpy(token_out, token, XA_TOKEN_BUF)` unchanged.

- [ ] **Step 4: Run the focused test to verify it passes**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh '^xa_invitations$'`
Expected: PASS (`xa_invitations` 100%).

- [ ] **Step 5: Commit**

```bash
git add src/invitations.c tests/test_invitations.c
git commit -m "clear token output buffer on failed issue"
```

---

### Task 8: Add a TSan mode to the sanitizer script

**Execution note (controller ruling):** GCC TSan reports four pre-existing false
positives in vendored SQLite 3.55.0 WAL-index functions (`walIndexWriteHdr`,
`walIndexTryHdr`, `walTryBeginRead`, `walIndexRecover`). The implemented script
therefore adds `scripts/tsan-suppressions.txt` containing `race:` suppressions
for those four functions and exports
`TSAN_OPTIONS="suppressions=$PWD/scripts/tsan-suppressions.txt${TSAN_OPTIONS:+:$TSAN_OPTIONS}"`
before CTest in TSan mode. `third_party/` remains untouched.

**Files:**
- Modify: `scripts/test-sanitize.sh`
- Add: `scripts/tsan-suppressions.txt`

**Interfaces:**
- CLI: default/no arg (or `asan`/`--asan`) runs ASan+UBSan in `build/asan` as before; `tsan`/`--tsan` configures/builds `build/tsan` with `-fsanitize=thread -fno-omit-frame-pointer` and runs the same CTest suite. Other arguments print `usage: scripts/test-sanitize.sh [--asan|--tsan]` and exit 2.
- Cache gate checks the build directory's `build.ninja`, the requested sanitizer marker in `CMakeCache.txt`, and `XA_WARNINGS_AS_ERRORS:BOOL=ON`.
- For TSan on Linux, run CTest through `setarch "$(uname -m)" -R` when `setarch` is available (WSL2 kernel 6.18 otherwise aborts with `FATAL: ThreadSanitizer: unexpected memory mapping`).

- [ ] **Step 1: Update `scripts/test-sanitize.sh`**

Also add `scripts/tsan-suppressions.txt` with the four `race:` suppressions from
the execution note, and in TSan mode export `TSAN_OPTIONS` with
`suppressions=$PWD/scripts/tsan-suppressions.txt` (appending any existing value)
before CTest.

Keep LF line endings. Replace the script body with:

```bash
#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-asan}" in
  asan|--asan)
    mode=asan
    build_dir=build/asan
    sanitize_flags="-fsanitize=address,undefined -fno-omit-frame-pointer"
    cache_marker="-fsanitize=address"
    ;;
  tsan|--tsan)
    mode=tsan
    build_dir=build/tsan
    sanitize_flags="-fsanitize=thread -fno-omit-frame-pointer"
    cache_marker="-fsanitize=thread"
    ;;
  *)
    echo "usage: $0 [--asan|--tsan]" >&2
    exit 2
    ;;
esac

# Configure when missing or when the cache is not the requested sanitizer
# -Werror build.
if [ ! -f "$build_dir/build.ninja" ] \
   || ! grep -q -- "$cache_marker" "$build_dir/CMakeCache.txt" 2>/dev/null \
   || ! grep -q 'XA_WARNINGS_AS_ERRORS:BOOL=ON' "$build_dir/CMakeCache.txt" 2>/dev/null; then
  cmake -S . -B "$build_dir" -G Ninja \
    -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_COMPILER=gcc \
    -DXA_WARNINGS_AS_ERRORS=ON \
    -DCMAKE_C_FLAGS="$sanitize_flags" \
    -DCMAKE_EXE_LINKER_FLAGS="$sanitize_flags"
fi
cmake --build "$build_dir"
if [ "$mode" = tsan ] && command -v setarch >/dev/null 2>&1; then
  setarch "$(uname -m)" -R ctest --test-dir "$build_dir" --output-on-failure
else
  ctest --test-dir "$build_dir" --output-on-failure
fi
```

- [ ] **Step 2: Run the TSan mode and verify the cache**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/test-sanitize.sh --tsan`
Expected: configures `build/tsan`, builds cleanly with `-Werror`, and prints `100% tests passed, 0 tests failed out of 13`.
Run: `wsl.exe -e bash -c "grep -q -- '-fsanitize=thread' /mnt/c/Users/Olivi/Dev/xmpp-auth/build/tsan/CMakeCache.txt && echo tsan-cache-ok"`
Expected: `tsan-cache-ok`.

- [ ] **Step 3: Verify the default ASan mode still selects `build/asan`**

Run: `wsl.exe -e bash -c "grep -q -- '-fsanitize=address' /mnt/c/Users/Olivi/Dev/xmpp-auth/build/asan/CMakeCache.txt && echo asan-cache-ok"`
Expected: `asan-cache-ok` (the full ASan run is in Task 9).

- [ ] **Step 4: Commit**

```bash
git add scripts/test-sanitize.sh
git commit -m "add tsan mode to sanitizer script"
```

---

### Task 9: Full cross-platform verification

**Files:** none (verification only).

- [ ] **Step 1: Run the full WSL GCC/Ninja suite**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/build.sh`
Expected: build succeeds with `-Werror` and `100% tests passed, 0 tests failed out of 13`.

- [ ] **Step 2: Run ASan+UBSan and TSan suites**

Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/test-sanitize.sh`
Expected: `100% tests passed, 0 tests failed out of 13`.
Run: `wsl.exe -e bash /mnt/c/Users/Olivi/Dev/xmpp-auth/scripts/test-sanitize.sh --tsan`
Expected: `100% tests passed, 0 tests failed out of 13`.

- [ ] **Step 3: Build and test on Windows MSVC ARM64 Debug**

Run (configure only if `build-win` is missing):
`cmake -S 'C:\Users\Olivi\Dev\xmpp-auth' -B 'C:\Users\Olivi\Dev\xmpp-auth\build-win' -G "Visual Studio 17 2022" -A ARM64 -DXA_WARNINGS_AS_ERRORS=ON`
Then:
`cmake --build 'C:\Users\Olivi\Dev\xmpp-auth\build-win' --config Debug`
`ctest --test-dir 'C:\Users\Olivi\Dev\xmpp-auth\build-win' -C Debug --output-on-failure`
Expected: build exit 0 with no warning lines; `100% tests passed out of 13`.

- [ ] **Step 4: Confirm the tree and report**

Run: `git -C 'C:\Users\Olivi\Dev\xmpp-auth' status --short`
Expected: no unexpected source changes beyond the task commits; `docs/follow-ups.md`, the one-line spec pointer, and this plan are the only documentation additions, and must be preserved (commit them with the branch if they are still untracked). Report the commands run, pass counts, and any skipped platform checks; do not claim a check that was not run.
