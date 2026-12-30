# AGENTS.md — xmpp-auth

C11 account/credential/ACL library over SQLite provided by sibling `xmpp-sqlite`
(`XMPP_SQLITE_DIR`, default `../xmpp-sqlite`; SQLite 3.55.0 is vendored there, not
here). Depends on sibling `xmpp-i18n` (`XMPP_I18N_DIR`, default `../xmpp-i18n`) for
JID/domain canonicalization; domains are stored as canonical U-labels and
A-label/U-label inputs compare equal. Depends on sibling `xmpp-crypto`
(`XMPP_CRYPTO_DIR`, default `../xmpp-crypto`) for SHA-1/256, HMAC, PBKDF2 and SCRAM
key derivation, which brings mbedTLS 3.6.4 privately. Depends on sibling
`op_hashtable` (`OP_HASHTABLE_DIR`, default `../op_hashtable`, linked PRIVATE) for
the JID-keyed policy cache. Depends on sibling `xmpp-platform`
(`XMPP_PLATFORM_DIR`, default `../xmpp-platform`, linked PRIVATE) for `xp_mutex`.
Depends on sibling `regionq` (`XMPP_REGIONQ_DIR`, default `../regionq`, linked
PRIVATE) as the ownership/arena foundation; compiled `xa_policy` snapshots are
one frozen `rq_shared` arena behind the opaque handle, and the link smoke test
is `xa_regionq_link` (`tests/test_xa_regionq_link.c`).
Localpart-only and password inputs are caller-prepared (`xi_localpart_prepare`,
`xi_opaque_prepare`); passwords are stored only as SCRAM verifiers. Exposes the
read-only queries `xa_has_active_admin(xa_db *, int *has_admin, xa_error *)`
(used by `madrigald` startup readiness) and `xa_account_exists(xa_db *,
const char *bare_jid, int *exists, xa_error *)` (active accounts only; the
caller passes a canonical bare JID and matching is byte-exact with no
canonicalization; used by `madrigal` presence and subscription checks).
`CMakeLists.txt` guards its
`xmpp-i18n` subproject with `if(NOT TARGET xmpp_i18n)` so it can be added
alongside `XmppConnection` as a subproject. Local-only repo, no remote.

- **Presets:** `linux-debug`, `linux-release`, `linux-asan`, `linux-tsan` and
  `win-debug`, all with `XA_WARNINGS_AS_ERRORS=ON`; mbedTLS comes from the shared
  dependency prefix (see the system-level AGENTS.md).
  From the repo: `cmake --preset <p>`, `cmake --build --preset <p>`,
  `ctest --preset <p> --output-on-failure` (16 tests each; focused adds a regex,
  e.g. `-R '^xa_canonicalize$'`). Or run `../xmpp-build/scripts/run-tests.sh` /
  `run-tests.ps1`. The `linux-tsan` test preset sets
  `TSAN_OPTIONS=suppressions=${sourceDir}/scripts/tsan-suppressions.txt`.
- **Tests:** `xa_catalogue xa_store_open xa_crypto xa_policy_eval xa_domains_settings
  xa_accounts xa_roles xa_sanctions xa_cache_freshness xa_invitations xa_auth_helpers
  xa_canonicalize xa_audit xa_audit_sweep xa_internal xa_regionq_link`.
- **Platform shim:** `xp_mutex` (`src/db_internal.h`, `src/sqlite/xa_sqlite.c`)
  comes from `xmpp_platform`; `src/sync.[ch]` keeps its sleep, refcount and thread
  helpers. `test_store_open` and `test_invitations` move their mutex gates/locals
  to `xp_mutex` and link `xmpp_platform` explicitly (they include
  `db_internal.h`/`xmpp_platform.h`).
- **Boundaries:** public callers include only `include/xmpp_auth.h` /
  `xmpp_auth_sqlite.h`; SQL and `sqlite3.h` live only under `src/sqlite/` (domain
  headers such as `src/db_internal.h` hold an opaque `xs_db *` and never include
  SQLite). `docs/follow-ups.md` tracks remaining follow-ups.
