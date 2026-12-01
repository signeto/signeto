# @signeto/adapter-github

## 0.2.0

### Minor Changes

- de22055: Security hardening from review SIG-92.

  - protocol: one display escape rule for every approver surface (`displayEscape`, §3.6); printable `requester.agent`; pairing proof v2 covering device name, platform and attestation (§5.3); small-order Ed25519 public keys refused; `verifyWebAuthnAssertion` exported; nested unreferenced-key rule for templates; `canonicalize` rejects lone surrogates (RFC 8785).
  - adapter-github: a merge re-reads the pull request and refuses unless base, base repository and head match the signed values; a workflow dispatch re-reads the ref afterwards and cancels runs not on the signed commit; `dispatch_workflow` v3 shows `inputs` in the sentence.

### Patch Changes

- c70bf2d: App JWTs expire 10 minutes after their backdated `iat` (9 minutes after now) instead of exactly 10 minutes after now. A machine whose clock ran even a second ahead of GitHub's got `401 'Expiration time' claim ('exp') is too far in the future` when minting an installation token or reading an App's installation.
- c8758de: A failed request to GitHub is reported by its error class only, never by fetch's own message: fetch rejects a header value with a line break with an error that quotes the whole value, which would have put a token into the error the agent and the ledger see.
- Updated dependencies [fcafd0f]
- Updated dependencies [9bd05f0]
- Updated dependencies [d1bee5b]
- Updated dependencies [f6af569]
- Updated dependencies [de22055]
  - @signeto/protocol@0.2.0
  - @signeto/adapter-sdk@0.1.1
