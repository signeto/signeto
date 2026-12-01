# @signeto/protocol

## 0.2.0

### Minor Changes

- fcafd0f: Alpaca order cards say the order's terms in words ("buy 3 AAPL at market", "limit 150.00, good till canceled")
  instead of "limit price null, time in force day", with the last trade on a second line: `alpaca.place_order` v3 and
  `alpaca.cancel_order` v2 are in the builtin registries, and the adapter sends them. The order's type, limit price and
  time in force stay signed; execute refuses an order whose signed terms don't match it. A buy limit order now reads
  the latest trade too (shown, not used to value it).
- 9bd05f0: `@signeto/protocol/androidkey`: Android Key Attestation verification (protocol.md §5.3 point 3) for the Android approver app, with Google's hardware attestation roots pinned by key, the revocation list parser, and `@signeto/protocol/androidkey/testing` for Keystore-shaped test chains. The DER reader shared with App Attest moved to an internal module; App Attest behaviour is unchanged.
- d1bee5b: `@signeto/protocol/androidkey`: `SIGNETO_ANDROID_SIGNERS` lists the Signeto Android app's Play App Signing certificate, so a statement from the app installed from Google Play verifies as `production` by default. `SIGNETO_ANDROID_PACKAGES` (the default accepted packages) adds the app's development flavour `dev.signeto.approver.dev`, which vouches only through a listed development signer.
- f6af569: New `@signeto/adapter-alpaca`, a custody adapter for Alpaca paper trading: place and cancel orders, read positions and orders. At most one write request per approval, with the action id as `client_order_id`; a lost order answer is looked up, never resent, and reported as an unknown outcome when it can't be confirmed. Orders are valued at the price they can trade at (a sell limit at the higher of its limit and the latest trade), sells must reduce a long position (no shorting), market orders need an open market and a recent trade, and orders valued from the market are refused past 5% drift. `@signeto/protocol` bundles the `alpaca.cancel_order`, `alpaca.read_positions` and `alpaca.read_orders` v1 templates.
- de22055: Security hardening from review SIG-92.

  - protocol: one display escape rule for every approver surface (`displayEscape`, §3.6); printable `requester.agent`; pairing proof v2 covering device name, platform and attestation (§5.3); small-order Ed25519 public keys refused; `verifyWebAuthnAssertion` exported; nested unreferenced-key rule for templates; `canonicalize` rejects lone surrogates (RFC 8785).
  - adapter-github: a merge re-reads the pull request and refuses unless base, base repository and head match the signed values; a workflow dispatch re-reads the ref afterwards and cancels runs not on the signed commit; `dispatch_workflow` v3 shows `inputs` in the sentence.
