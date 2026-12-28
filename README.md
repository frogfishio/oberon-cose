# @oberon/cose

Signed messages in the COSE format, RFC 9052 and RFC 9053, for Oberon-07z. Sign a payload with an Ed25519 key in one
call. Verify in one call, and get the payload only when the signature is right. COSE is a compact format for signed messages in CBOR,
made for devices and tokens.

**Nothing here is encrypted.** Everyone who gets a message can read its payload: it is signed, not hidden. To hide it, encrypt it first,
for example with `Crypto.SecretBox` of `@oberon/crypto`.

It is tested against a second implementation that shares no code with it, against OpenSSL 4.1.0, and against two examples of the
COSE working group. See [How it is checked](#how-it-is-checked).

```oberon
MODULE Main;
(* Sign a message, send it, and let someone who has only the public key read it. *)
IMPORT COSE, Crypto.Ed25519, IO, IO.Console, Text, Text.UTF8;

PROCEDURE main(): INTEGER;
VAR key: Ed25519.PrivateKey; public: Ed25519.PublicKey;
    message, payload: BYTES; text: STRING; status, at: INTEGER;
BEGIN
  ASSERT(Ed25519.Generate(key) = Ed25519.Ok);
  ASSERT(Ed25519.PublicOf(key, public) = Ed25519.Ok);

  (* The sender. *)
  status := COSE.Sign(key, Text.Encode("Pay Ada 5 coins"), message);
  Ed25519.Wipe(key);

  (* The receiver. payload is set only when the signature is right. *)
  IF status = COSE.Ok THEN status := COSE.Verify(public, message, payload) END;
  ASSERT(Console.PrintLine(COSE.Describe(status)) = IO.Ok);
  IF status = COSE.Ok THEN
    ASSERT(Text.Decode(payload, text, at) = UTF8.Ok);
    ASSERT(Console.PrintLine(text) = IO.Ok)
  END;
  RETURN status
END main;
END Main.
```

This program is [examples/Main.ob](examples/Main.ob).

## Getting started

The commands below use a Unix shell. Gritpack shows you the [Oberon](https://oberonlang.org) compiler licence and asks you to accept it.

```sh
curl -fsSL https://get.gritpack.org/install/gritpack | sh
export PATH="$HOME/.frogfish/gritpack/bin:$PATH"
gritpack install oberon
oberon new demo
cd demo
gritpack add @oberon/cose 1.0.0
gritpack add @oberon/crypto 1.0.0
gritpack add @oberon/stdlib 1.0.0
```

Then put the program above in `src/main.ob` and run it with `oberon run`. You need Oberon 1.2.0 or later.

On Linux add `--crt -l c` to `oberon build`, since the random numbers come from the C library there. macOS needs no such flag.

## Which one do I need?

| You want to | Use |
|---|---|
| Sign so that anyone with the public key can check it | `COSE.Sign`, `COSE.Verify` |
| Check what others signed with ES256 or ES384 | `COSE.VerifyECDSA` |
| Protect messages against changes, with a secret that both sides know | `COSE.Mac0` |
| Read a public key that came as a COSE_Key, or send one | `COSE.Keys` |
| Add a content type, a key identifier or additional data | `SignWith`, `VerifyWith` |
| Keep the payload out of the message | `SignWith`, `VerifyDetached` |
| Accept one exact spelling of a message only | `COSE.Strict` |

## COSE

```oberon
PROCEDURE Sign*(key: Ed25519.PrivateKey; payload: BYTES; VAR message: BYTES): INTEGER;
PROCEDURE Verify*(key: Ed25519.PublicKey; message: BYTES; VAR payload: BYTES): INTEGER;
PROCEDURE VerifyECDSA*(key: ECDSA.PublicKey; message: BYTES; VAR payload: BYTES): INTEGER;

PROCEDURE SignWith*(key: Ed25519.PrivateKey; payload: BYTES; options: SignOptions; VAR message: BYTES): INTEGER;
PROCEDURE VerifyWith*(key: Keys.PublicKey; message, associated: BYTES; VAR opened: Opened): INTEGER;
PROCEDURE VerifyDetached*(key: Keys.PublicKey; message, payload, associated: BYTES; VAR opened: Opened): INTEGER;
PROCEDURE PeekUnverified*(message: BYTES; VAR headers: UnverifiedHeaders): INTEGER;
PROCEDURE ErrorAt*(message: BYTES): INTEGER;
PROCEDURE Describe*(status: INTEGER): STRING;
```

The keys are those of `Crypto.Ed25519` and `Crypto.ECDSA`.

**The key decides the algorithm**, and the message must name the same one in its protected header. An algorithm in the
unprotected header is never believed. A key on P-256 checks ES256 only, and a key on P-384 checks ES384 only.

**Options.** A new `SignOptions` variable asks for a plain message. Set what you need:

| Field | Meaning |
|---|---|
| `contentType` | A media type such as `application/json` |
| `keyId` | Tells the receiver which key to take |
| `associated` | Signed but not sent. The receiver must give the same bytes. The RFC calls it external additional data |
| `detached` | Leave the payload out. The receiver gives it to `VerifyDetached` |
| `untagged` | Leave out the tag that says what kind of message this is |

The content type and the key identifier go into the protected header, so they are signed. Some programs look for the key
identifier in the unprotected header only.

**Opened** holds what the signature covers: `payload`, `contentType` (or `contentFormat`, a number, or -1), `keyId`, and
`protected`, the whole protected header as CBOR for entries of your own. What stands in the unprotected header is not signed and
is never in `Opened`.

**Entries that this library does not know.** `Ok` says that the signature is right and that the headers can be read. It does **not** say that
anybody looked at every header. An entry of the protected header that is not listed in `crit` is passed over, and you find it only
in `Opened.protected`. If a sender sets an expiry date there, an old message is still `Ok`: the date is yours to check. A sender who wants
to be sure lists the label in `crit`; then a message with a label other than 1 to 4 there is `Unsupported`.
This library then refuses such a message always, so between two programs that both use it, check the entry in your own code instead.

This program takes a message only if its expiry date has not come yet. The date is claim 4 in the header 15 (RFC 9597). It needs
`gritpack add @oberon/cbor 1.0.1`:

```oberon
IMPORT COSE, COSE.Keys, D := CBOR.Document, Time;

(* May this message still be used at `now`, in seconds from 1970? Only if its date can be read and is later. A message without a
   date, or with one that is no whole number, gives FALSE: say so in your own code if you want to take it. *)
PROCEDURE Fresh(opened: COSE.Opened; now: INTEGER): BOOLEAN;
VAR header: D.Value; err: D.Error; until: INTEGER;
BEGIN
  RETURN (D.Parse(opened.protected, header, err) = D.Ok) & (D.GetInt(header, "{15}{4}", until) = D.Ok) & (now < until)
END Fresh;

(* payload changes only if the signature is right and the date has not come yet. *)
PROCEDURE Accept(key: Keys.PublicKey; message, associated: BYTES; VAR payload: BYTES): BOOLEAN;
VAR opened: COSE.Opened; clock: Time.Clock; stamp: Time.Timestamp; good: BOOLEAN;
BEGIN
  Time.Wall(clock, stamp);
  good := (COSE.VerifyWith(key, message, associated, opened) = COSE.Ok) & Fresh(opened, Time.UnixNanos(stamp) DIV 1000000000);
  IF good THEN payload := opened.payload END;
  RETURN good
END Accept;
```

**Choosing a key.** `PeekUnverified` shows the key identifier, algorithm and content type from both headers before anything is
checked. Anyone can write anything there. Use it to choose a key and for nothing else. It does not show the payload.

Identifiers need not be unique, so try each key that has the one of the message. The key that fits says who sent it, not the identifier.

[examples/keys/Main.ob](examples/keys/Main.ob) does this with two senders, one of them with an old and a new key, a content type and
additional data.

COSE does not stop anyone from sending a right message twice, and it does not say when a message was made or for whom. Put
that into the payload or into `associated`.

## COSE.Mac0

The same calls with a `HMAC256.Key` of `Crypto.HMAC256`: `Sign`, `Verify`, `SignWith`, `VerifyWith` and `VerifyDetached`. The
algorithm is HMAC 256/256. Whoever can check such a message can also make one.

## COSE.Keys

```oberon
TYPE PublicKey* = RECORD id*: BYTES END;    (* and private fields *)
PROCEDURE Read*(data: BYTES; VAR key: PublicKey): INTEGER;
PROCEDURE Write*(key: PublicKey; VAR data: BYTES): INTEGER;
PROCEDURE FromEd25519*(public: Ed25519.PublicKey; VAR key: PublicKey);
PROCEDURE FromECDSA*(public: ECDSA.PublicKey; VAR key: PublicKey);
PROCEDURE AlgorithmOf*(key: PublicKey): INTEGER;
PROCEDURE Verify*(key: PublicKey; data, signature: BYTES): INTEGER;
```

- `Read` takes a COSE_Key on Ed25519, P-256 or P-384. Entries it does not know are skipped.
- `Unsupported`: another type or curve, a compressed point, a key whose operations do not include verifying, or a
  key that holds its private part. Do not hand private keys around as public ones.
- `WrongAlgorithm`: the key names an algorithm that is not the one of its curve.
- `Write` includes the algorithm, and the identifier unless it is empty.

**A key that came with a message proves nothing about its sender.** Whoever sends a wrong message can send the key that fits it. Take keys only
from a place that you trust for another reason: your own files, a connection to someone you know, or a certificate that you checked. `Read`
says that a key is well-formed, never whose it is.

## COSE.Strict

For protocols in which a message has exactly one spelling.

```oberon
PROCEDURE Sign*(key: Ed25519.PrivateKey; mediaType: STRING; payload, associated: BYTES; VAR message: BYTES): INTEGER;
PROCEDURE Verify*(key: Ed25519.PublicKey; mediaType: STRING; message, associated: BYTES; VAR payload: BYTES): INTEGER;
PROCEDURE Protected*(mediaType: STRING): BYTES;
PROCEDURE ToBeSigned*(mediaType: STRING; payload, associated: BYTES): BYTES;
```

The form is: no tag, the protected header `{1: -8, 3: mediaType}` and nothing else in it, an empty unprotected header, the
payload inside, 64 bytes of signature, and deterministic CBOR. Any other COSE message is `Unsupported`, also when its
signature is right.

`payload` is sent and `associated` is not. **If you exchange the two by mistake, `Sign` still gives `Ok`, and the message holds what was
meant to stay with you.** Nothing can notice this for you, since both are bytes. The receiver's `Verify` with the right `associated`
fails, but then the message has been sent. `COSE.SignWith` takes `associated` by name, in its options.

## Statuses

| Status | Meaning |
|---|---|
| `Ok` | Done |
| `Syntax` | Not a well-formed COSE message or key. Also a label that comes twice, or both IV and Partial IV |
| `Truncated` | The message ends early |
| `Unsupported` | Another kind of message, an algorithm given as text, or a critical header this library does not know |
| `TooLarge` | A header is over a limit |
| `WrongAlgorithm` | The protected header does not name the algorithm of the key |
| `NotAuthentic` | The signature is wrong. It never says in what way |
| `InvalidKey` | The key was never set, or is malformed or unsafe |
| `Detached` | The payload is not in the message. Use `VerifyDetached` |
| `Attached` | `VerifyDetached` was called, and the message has a payload of its own |

On failure every result variable is unchanged. Nothing here traps on a bad message. `ErrorAt(message)` gives the offset of the
item that cannot be read, or -1, to find a mistake.

## Limits

- One header has at most `MaxHeader` = 16384 encoded bytes and 32 levels of nesting. Both headers together have at most
  `MaxLabels` = 128 labels.
- The payload is limited by memory only. The whole message is held in memory, and signing or checking copies the payload.
- Time grows with the size of the message.

[LIMITS.md](LIMITS.md) gives the reason for each number.

## What is accepted

Reading takes every legal CBOR encoding: long forms, indefinite lengths, strings in pieces and any order of labels. The
protected header is checked in the bytes that came and never written again. So one signature can belong to messages that
differ in their unsigned parts. Do not use a message as a unique name, or use `COSE.Strict`.

What is written is deterministic CBOR (RFC 8949, 4.2.1).

A label that comes twice is refused, in one header or in both. Maps inside a header value are not searched for
repeated keys. `crit` may name labels 1 to 4 only, and each must be in the protected header.

IV and Partial IV, labels 5 and 6, may not both be in a message, in one header or spread over the two (RFC 9052, 3.1): that is `Syntax`.

## Not supported

COSE_Sign with several signers, COSE_Encrypt, COSE_Encrypt0 and COSE_Mac are `Unsupported`. So are countersignatures, signing with
ECDSA, private and symmetric COSE_Keys, key sets, writing headers of your own, and use without a heap. Certificates
in a header are skipped. See [TODO.md](TODO.md).

## How it is checked

On macOS arm64 and Linux x86-64 with Oberon 1.2.0, in debug and optimized builds. `tests/model` ran on macOS only, as it needs OpenSSL 4.

- `tests/model` wrote 1920 cases with a second implementation in Oberon, which shares no code with the library and has its own
  CBOR, SHA-2, HMAC, Ed25519 and ECDSA. `tests/cases` has 1020 made by hand. `tests/seeded` has 200 random messages in random legal
  encodings and 700 such messages damaged. OpenSSL 4.1.0 judges every signature of the right length, 510 in all, and agrees.
- `tests/model/same.sh` has the cases written again and compares them byte for byte. This needs OpenSSL 4, for example from Homebrew.
- Two of the cases are examples of the COSE working group, one with ES256 and one with HMAC 256/256. OpenSSL finds their signatures
  right.
- Every cut of a message, every other value of every byte of a COSE_Mac0 message, and every changed bit of a
  signed one are refused.
- Sizes on both sides of each limit, lengths that lie, a million levels of nesting, a payload in two million pieces, and 60,000 messages of noise.

## Running the tests

```sh
git clone https://github.com/frogfishio/oberon-cose.git
cd oberon-cose
gritpack sync
oberon run --member tests
oberon run --member tests/cases
oberon run --member tests/seeded --release
oberon run --member tests/bits --release
```

Exit status 0 means that every test passed. A failure names the line that failed. On Linux build each program first, for example
`oberon build --member tests --crt -l c -o build/tests`, and then run it.

The comparison with the second implementation and with OpenSSL 4:

```sh
oberon build --member tests/model --release -o build/model
sh tests/model/same.sh build/model "$(mktemp -d)"
```

## Licence

MIT, see [LICENSE](LICENSE).
