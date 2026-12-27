# xmpp-auth

C11 account, credential and ACL library over SQLite. SQLite 3.55.0 comes from
the sibling `xmpp-sqlite` (`XMPP_SQLITE_DIR`, default `../xmpp-sqlite`); no
system SQLite is used. Sibling dependencies: `xmpp-i18n` (JID and domain
canonicalization), `xmpp-crypto` (SCRAM key derivation over mbedTLS 3.6.4),
`op_hashtable` (JID-keyed policy cache) and `xmpp-platform` (`xp_mutex`).
Local-only repository, no remote.

## Public API

Include `include/xmpp_auth.h` (or `include/xmpp_auth_sqlite.h` for the SQLite
adapter) and link `xmpp_auth`. Callers pass PRECIS-prepared localparts
(`xi_localpart_prepare`) and opaque passwords (`xi_opaque_prepare`); passwords
are stored only as SCRAM verifiers.

Read-only helper queries need no actor and change no state:

- `xa_has_active_admin(db, &has_admin, err)` — sets `*has_admin` to 1 iff at
  least one account has `admin = 1` and `state = 'active'`, else 0. Used by
  `madrigald` startup readiness.
- `xa_account_exists(db, bare_jid, &exists, err)` — sets `*exists` to 1 iff an
  account row with `jid = bare_jid` and `state = 'active'` exists, else 0
  (absent or disabled). The JID is matched byte-exact with no canonicalization;
  the caller must pass a canonical bare JID. Returns `XA_INVALID_ARGUMENT` on
  NULL `db`, `bare_jid` or `exists`; `*exists` is zeroed on entry and on error.
  Used by `madrigal` presence and subscription target checks.

## Build and test

The build uses committed CMake presets (`CMakePresets.json`): Clang 18 + Ninja
on WSL/Linux and Visual Studio 2022 MSVC ARM64 on Windows, with warnings
treated as errors (`XA_WARNINGS_AS_ERRORS`). Both platforms expect the pinned
dependency prefix provisioned by the sibling `xmpp-build` repository: run
`../xmpp-build/scripts/provision-deps.sh` in WSL/Linux (`$HOME/.local/xmpp-deps`)
or `../xmpp-build/scripts/provision-deps.ps1` on Windows
(`C:\Users\Olivi\Dev\deps\msvc-arm64`).

From the repository root (WSL):

```sh
cmake --preset linux-debug
cmake --build --preset linux-debug
ctest --preset linux-debug --output-on-failure
```

The other Linux presets are `linux-release`, `linux-asan` (ASan+UBSan) and
`linux-tsan` (TSan; suppression file `scripts/tsan-suppressions.txt`).
Windows ARM64 (from PowerShell 5.1):

```powershell
cmake --preset win-debug
cmake --build --preset win-debug
ctest --preset win-debug --output-on-failure
```

The suite registers fifteen tests: `xa_catalogue`, `xa_store_open`,
`xa_crypto`, `xa_policy_eval`, `xa_domains_settings`, `xa_accounts`, `xa_roles`,
`xa_sanctions`, `xa_cache_freshness`, `xa_invitations`, `xa_auth_helpers`,
`xa_canonicalize`, `xa_audit`, `xa_audit_sweep` and `xa_internal`. The whole
workspace matrix runs with `../xmpp-build/scripts/run-tests.sh` or
`run-tests.ps1`.

## Boundaries

Public callers include only `include/xmpp_auth.h` and
`include/xmpp_auth_sqlite.h`; SQL and `sqlite3.h` live under `src/sqlite/`.
`docs/follow-ups.md` tracks remaining follow-ups.
