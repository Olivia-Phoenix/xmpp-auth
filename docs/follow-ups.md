# Follow-ups

Tracked work deliberately left out of the current implementation.

## IDNA / PRECIS domain canonicalization helper library — resolved

The shared helper now lives in `../xmpp-i18n` (C11, vendored utf8proc
2.12.0 + generated Unicode 18.0.0 PRECIS/UTS #46 tables). `xmpp-auth`
delegates `xa__domain_canonical`, `xa__jid_canonical` and
`xa__localpart_valid` to it.

Stored identity keys are canonical U-labels (`domains.name`,
`accounts.domain`/`jid`, `cert_bindings.domain`, `invitations.domain`).
A-label (`xn--`) and U-label inputs compare equal. Existing valid lowercase
ASCII rows are unchanged; any existing non-ASCII or `xn--` rows must be
canonicalized by the operator (with collision checking) before upgrading.
