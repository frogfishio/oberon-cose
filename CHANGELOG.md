# Changelog

## 1.0.0

- `COSE` signs COSE_Sign1 messages with Ed25519 and verifies them with Ed25519, ES256 and ES384. Payloads can be detached.
- `COSE.Mac0` makes and checks COSE_Mac0 messages with HMAC 256/256.
- `COSE.Keys` reads and writes public keys as COSE_Key.
- `COSE.Strict` signs and accepts one exact form of COSE_Sign1.
