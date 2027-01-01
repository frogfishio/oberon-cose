# COSE · phase 5 · untagged Sign1

Planned package @oberon/cose depends on CBOR, Crypto and stdlib. The first customer is [Residiuum](../oberon-ecosystem/specifications/RESIDIUUM.md). Keep application-specific claim handling outside this package.

## Done in 0.1.0

The public interface is in [README.md](README.md) and [src/COSE.ob](src/COSE.ob). It replaces the interface first proposed here: arrays are passed whole or as a WINDOW, and the profile (algorithm, signature length, content type, limits) is the caller's.

- [x] Parse finds the protected header, the unprotected map, the payload and the signature as ranges, for an untagged message of exactly four elements. It refuses tags, trailing data, indefinite items, detached payloads and, by policy, non-minimal heads and noncanonical order. The result is left alone on failure, and the offset is absolute, or −1 when a parameter is to blame.
- [x] CheckProtected and WriteProtected hold the protected header to the profile. The original bytes are kept.
- [x] WriteToSign, FeedToSign and ToSignSize give the bytes to sign. The size is checked before writing.
- [x] WriteSign1 and Sign1Size write a whole message with a signature from the caller.
- [x] The private comparison reproduces both accepted cases and places the 14 rejected ones by layer: 3 in CBOR, 4 here, and 7 that only a signature check can refuse.

## Waiting for Ed25519 in Crypto

- [ ] Add Sign and Verify around Crypto's opaque Ed25519 keys. Parsing alone never authenticates a message. Only publish output on success. Refuse altered signatures and altered external data. A bad signature, an unavailable algorithm and a malformed message stay three different statuses.
- [ ] Replay the 7 private cases that wait for a signature check.

## 079 · cose · signed message consumer

Use native Oberon Crypto verification against published vectors. No foreign signing or verification backend.

Supplement the private fixtures with a redistribution-cleared published Sign1 vector for the selected algorithm profile. Record source, algorithm, key, detached or embedded payload and exact external AAD. Require verification, then change the payload and require failure. An unavailable algorithm must stay distinct from a bad signature. Wait for compatible CBOR and Crypto public clients before integration.

**Oberon Patterns.** Assess preflight and commit with this consumer. Use caller-selected limits for growth and separate portable fixture checks from native signing and platform checks.
