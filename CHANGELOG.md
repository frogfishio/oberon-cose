# Changelog

## 0.1.0

- The first version: COSE_Sign1 messages without a tag are parsed, their
  headers checked against a profile, their bytes to sign written or fed to a
  hash, and whole messages written from their parts. Signatures are not
  checked.
