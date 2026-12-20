# COSE · phase 5 · untagged Sign1

Planned package @oberon/cose depends on CBOR, Crypto and stdlib. The first customer is [Residiuum](../oberon-ecosystem/specifications/RESIDIUUM.md). Keep application-specific claim handling outside this package.

## Proposed API

```oberon
PROCEDURE Parse*(src: ARRAY OF BYTE; live: Bytes.Range; VAR item: Sign1;
                 VAR errorAt: INTEGER): INTEGER;
PROCEDURE WriteProtected*(mediaType: STRING; VAR dst: ARRAY OF BYTE;
                          VAR used: INTEGER): INTEGER;
PROCEDURE WriteToSign*(src: ARRAY OF BYTE; item: Sign1; aad: ARRAY OF BYTE;
                       aadUsed: INTEGER; VAR dst: ARRAY OF BYTE; VAR used: INTEGER): INTEGER;
```

- [ ] Sign1 contains ranges for protected, payload and signature in the supplied live input. Require exactly four array elements, a protected byte string, an empty unprotected map, a payload byte string and a 64-byte signature. Reject a tag, trailing data, indefinite items, non-minimal heads and detached payloads in this profile. Preserve item on failure. Report the absolute byte offset or −1 for invalid caller ranges.
- [ ] Require the deterministic protected map {1: −8, 3: mediaType}. Its first bytes are A2 01 27 03. Compare the exact encoded header to the selected profile. Reject duplicate keys and extra protected parameters. Keep original signed byte strings untouched.
- [ ] Encode the signing array with text "Signature1", then the original protected bytes, external AAD and payload as byte strings. No implicit AAD or terminator. Validate all ranges and available room before writing. Return Ok, InvalidRange, NoSpace, Malformed, Unsupported, BadSignature or ProviderError. Preserve destination and used on refusal.
- [ ] Add Sign and Verify around Crypto's opaque Ed25519 keys with caller-owned signing scratch. Parsing alone never authenticates a certificate. Only publish output on success. Refuse altered signatures and altered AAD. Check exact capacity and one byte short. No retained borrowed data or implicit key ownership.
- [ ] In the private integration suite reproduce protected, payload, sig_structure, cose_sign1 and sha256 for both accepted fixtures from [vectors-v1.json](../../residiuum/spec/heap/vectors-v1.json). Classify all 14 rejected fixtures by layer, including claim-policy failures. Keep internal diagnostics and public rejection separate. No proprietary fixture copies in the reusable package.
