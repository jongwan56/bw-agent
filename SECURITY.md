# Security and release limits

`bw-agent` targets a single trusted workstation. Local processes can access the unauthenticated loopback API. Account and server comparisons catch some profile mix-ups. They cannot authenticate the listener. Treat the host, CLI binary, automation transport and every child command as trusted. Process environments and JavaScript strings can contain plaintext. Literal redaction cannot protect against deliberate disclosure or arbitrary transformations.

## Device owner approval

The host checks the top-level CDP frame, origin, RP ID, credential allow-list and deadline before prompting. One affirmative OS result authorizes a single challenge. The host checks the document again before signing. The browser receives a public assertion. The JS host and its dependencies still handle decrypted key material and must be trusted. The developer test replaces the OS verifier only inside the test process.

The passkey helper depends on a trusted CDP endpoint, a trusted JS process, and an honest vault backend. It does not isolate signing from code executing in that host or from other clients of an unlocked local vault. The system prompt's account label comes from vault metadata.

## Release criteria

- Require fresh interactive OS approval for each passkey request. Verify that refusal, cancellation and expiry prevent signing and that a previous approval cannot authorize another request. Confirm successful sign-in with a server-verified result at an authorized, isolated relying party using synthetic credentials.
- Keep private keys out of page scripts, CDP traces and logs. Verify origin and relying-party binding, expiry, cancellation and cleanup. The caller controls browser focus and lifecycle.
- Represent user presence and verification truthfully under [WebAuthn](https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data). Review the binding between the OS decision and the signed assertion, including cancellation, account identity and backup eligibility. Test physical approval and rejection on each supported OS before claiming support.
- Validate macOS Keychain access, restart and session handling with a disposable vault. Replace or isolate the unauthenticated API before claiming local process isolation.

## Reporting

Use [Report a vulnerability](https://github.com/jongwan56/bw-agent/security/advisories/new) under the repository’s **Security** tab to contact the maintainer privately. Keep vulnerability details out of public issues and pull requests. Include the version, platform and a minimal reproduction using synthetic data. Omit vault exports, credentials, debug traces and session values.

## Passkey test coverage

Run the optional Chrome test in the [README](README.md). It simulates denial, approval and a subsequent denial, checks for fixture key material in CDP messages, and verifies the signature locally. Physical OS prompts, real account sign-ins and other CDP implementations remain unverified. This test does not establish WebAuthn conformance.
