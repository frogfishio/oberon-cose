# What remains

- Let the caller name critical labels that it understands. Today a critical label other than 1 to 4 is refused.
- Private and symmetric keys as COSE_Key, read from and written to arrays that can be wiped.
- Key sets, with a search by key identifier.
- Write headers of the caller's own, protected and unprotected.
- COSE_Sign with several signers. Then encryption: COSE_Encrypt0 first.
- The newer algorithm numbers that also name the curve. Check them against the registry first.
- Sign with ES256, which `@oberon/crypto` 1.0.0 can do, and with ES384, which it cannot do yet.
