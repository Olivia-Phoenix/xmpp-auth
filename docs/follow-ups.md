# Follow-ups

Tracked work deliberately left out of the current implementation.

## IDNA / PRECIS domain canonicalization helper library

Current domain canonicalization in `src/authz.c` (`xa__domain_canonical` and the
domain half of `xa__jid_canonical`) lowercases ASCII `A-Z` only and rejects
control characters, spaces, `@` and `/`. It does not handle non-ASCII case
folding, Unicode normalization, IDNA2008/UTS-46 mapping, A-label/U-label
equivalence (`xn--`) or bidi/context rules. Non-ASCII domain labels are
therefore left byte-exact and lookups fail closed on mismatch.

We need a small standalone helper library for XMPP JID/domain canonicalization
that covers:

- IDNA2008/UTS-46 domain processing: NFC normalization, case folding, label
  validation, A-label/U-label equivalence, bidi/context rules and length limits.
- PRECIS preparation where the spec requires it (for example localpart
  UsernameCaseMapped and other string preparation), kept separate from domain
  processing.
- A stable C API used by domain registration, JID canonicalization and lookup,
  invitation/domain validation, and certificate-binding normalization.

Until that helper exists, non-ASCII domain case variants remain unsupported
and must be treated as distinct byte strings; failures stay deny-by-default.
