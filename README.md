# COSE for Oberon

Read and write the framing of signed messages: `COSE_Sign1` of
[RFC 9052](https://www.rfc-editor.org/rfc/rfc9052), one payload with one
signature, in [CBOR](https://www.rfc-editor.org/rfc/rfc8949). Give it a message
and it finds the protected header, the unprotected header, the payload and the
signature. It checks that the header is the kind you deal in, and gives you the
exact bytes the signature covers, to write into an array or to feed straight
into a hash. It writes whole messages too, from parts and a signature you bring.

**It does not check signatures, and it does not make them.** `Ok` from any
procedure here means that a message has the right form. It says nothing about
who wrote it, or whether it was changed. Do not act on a payload until its
signature has been checked, by something else, over the bytes from
`WriteToSign` or `FeedToSign`.

It reads messages without a CBOR tag, whole, in memory you own. It allocates
nothing, and results are places in your array, so nothing is copied. Messages
with several signers, encrypted ones and MACs are other formats, which it does
not read.

## Getting started

You need Oberon 1.3 or later, because the library and its callers use `WINDOW`.

The commands below use a Unix shell. Gritpack shows you the
[Oberon](https://oberonlang.org) compiler licence and asks you to accept it.

```sh
curl -fsSL https://get.gritpack.org/install/gritpack | sh
export PATH="$HOME/.frogfish/gritpack/bin:$PATH"
gritpack install oberon
oberon new demo
cd demo
gritpack add @oberon/cose '=0.1.0'
gritpack add @oberon/cbor '=0.1.0'
gritpack add @oberon/stdlib '=1.0.0'
```

Put this in `src/main.ob`. COSE uses the CBOR library and the standard library;
the example also uses them itself, to show headers and to print.

```oberon
MODULE Main;
(* Take a signed message apart, check that its header is the kind we deal in,
   and show the bytes its signature covers. The signature itself is NOT
   checked here, so nothing below shows who wrote the message. *)
IMPORT COSE, CBOR, Diag := CBOR.Diag, Bytes, IO, C := IO.Console, Text;

CONST
  (* {1: -8, 3: 0}, {4: '11'}, 'This is the content.' and a signature: an
     example of the COSE working group, without its tag. *)
  Sent = "8445a2012703 00a104423131 54546869732069732074686520636f6e74656e742e"
    + "58407142fd2ff96d56db85bee905a76ba1d0b7321a95c8c4d3607c5781932b7afb87"
    + "11497dfa751bf40b58b3bcc32300b1487f3db34085eef013bf08f4a44d6fef0d";

VAR message, toSign: ARRAY 256 OF BYTE;

PROCEDURE Print(line: STRING);
BEGIN ASSERT(C.PrintLine(line) = IO.Ok) END Print;

(* The bytes that hexadecimal digits stand for, and how many. *)
PROCEDURE Decode(hex: STRING; VAR dst: ARRAY OF BYTE): INTEGER;
VAR i, n, at, digit: INTEGER;
BEGIN
  n := 0;
  FOR i := 0 TO LEN(hex) - 1 DO
    IF hex[i] # " " THEN
      ASSERT(Text.ParseIntBase(STR(hex[i]), 16, digit, at) = 0);
      IF ODD(n) THEN dst[n DIV 2] := dst[n DIV 2] + digit ELSE dst[n DIV 2] := 16 * digit END;
      INC(n)
    END
  END
  RETURN n DIV 2
END Decode;

(* An encoded header, in CBOR's diagnostic notation. *)
PROCEDURE Shown(map: ARRAY OF BYTE): STRING;
VAR limits: CBOR.Limits; whole: Bytes.Range; text: ARRAY 256 OF BYTE;
    none: ARRAY 1 OF BYTE; n, at: INTEGER; line: STRING;
BEGIN
  CBOR.Defaults(limits); n := 0; line := "none";
  IF LEN(map) > 0 THEN
    ASSERT(Bytes.Prefix(map, LEN(map), whole));
    ASSERT(Diag.Render(map, whole, limits, none, text, n, at) = Diag.Ok);
    ASSERT(Bytes.Prefix(text, n, whole) & (Text.DecodeField(text, whole, line, at) = 0))
  END
  RETURN line
END Shown;

PROCEDURE Hex(bytes: ARRAY OF BYTE): STRING;
VAR line: STRING; i: INTEGER;
BEGIN
  line := "";
  FOR i := 0 TO LEN(bytes) - 1 DO
    line := line + Text.FromIntBase(bytes[i] DIV 16, 16) + Text.FromIntBase(bytes[i] MOD 16, 16)
  END
  RETURN line
END Hex;

PROCEDURE main(): INTEGER;
VAR profile: COSE.Profile; item: COSE.Sign1; scratch: ARRAY 576 OF BYTE;
    size, status, at, n, exit: INTEGER; payload: STRING;
BEGIN
  COSE.Defaults(profile, COSE.EdDSA, COSE.Ed25519Bytes);
  profile.content := COSE.Format; profile.format := 0;      (* text/plain *)

  size := Decode(Sent, message); exit := 0;
  status := COSE.Parse(WINDOW(message, 0, size), profile, scratch, item, at);
  IF status = COSE.Ok THEN
    status := COSE.CheckProtected(WINDOW(message, 0, size), item, profile, ""::bytes, at)
  END;
  IF status # COSE.Ok THEN
    Print("refused at byte " + Text.FromInt(at) + ", status " + Text.FromInt(status)); exit := 1
  ELSE
    ASSERT(Text.DecodeField(message, item.payload, payload, at) = 0);
    n := 0;
    ASSERT(COSE.WriteToSign(WINDOW(message, item.protected.start, item.protected.count), ""::bytes,
                            WINDOW(message, item.payload.start, item.payload.count), toSign, n) = COSE.Ok);
    Print("protected header:   " + Shown(WINDOW(message, item.protected.start, item.protected.count)));
    Print("unprotected header: " + Shown(WINDOW(message, item.unprotected.start, item.unprotected.count)));
    Print("payload:            " + payload);
    Print("signature:          " + Text.FromInt(item.signature.count) + " bytes, NOT checked by this program");
    Print("bytes to sign:      " + Hex(WINDOW(toSign, 0, n)))
  END
  RETURN exit
END main;
END Main.
```

`oberon run` shows the parts of the message, and the bytes whoever checks the
signature has to check it over:

```text
protected header:   {1: -8, 3: 0}
unprotected header: {4: h'3131'}
payload:            This is the content.
signature:          64 bytes, NOT checked by this program
bytes to sign:      846a5369676e61747572653145a2012703004054546869732069732074686520636f6e74656e742e
```

## What you accept

```oberon
PROCEDURE Defaults*(VAR profile: Profile; algorithm, signature: INTEGER);
PROCEDURE ValidProfile*(profile: Profile): BOOLEAN;
PROCEDURE Scratch*(profile: Profile): INTEGER;
```

A **`Profile`** says which messages you deal in. **`Defaults`** starts one from
an algorithm identifier and the length of its signatures; then change any field.
For Ed25519 the identifier is `EdDSA` (-8, which Ed448 shares) or `Ed25519`
(-19), as your messages have it, and the length is `Ed25519Bytes`. Any other
integer from the [COSE registry](https://www.iana.org/assignments/cose/) does as
well.

| Field | Meaning | From `Defaults` |
|---|---|---|
| `algorithm` | The value the protected header must have for the algorithm | yours |
| `signature` | The exact number of bytes in a signature | yours |
| `content` | The content type in the protected header: `NoContent`, `Format` for a CoAP number, or `Media` for a media type | `NoContent` |
| `format` | The number, when `content` is `Format` | 0 |
| `bare` | Whether the unprotected header must be empty | FALSE |
| `limits` | How large and how deep, and in which encodings, as `CBOR.Limits` | see below |

`limits` starts with room for `DefaultItems` (256) items, `DefaultDepth` (8) deep,
and `DefaultKeys` (64) bytes in a header label. Its `policy` decides about
encodings that mean the same:

- `Defaults` accepts only the deterministic encoding of RFC 8949 section 4.2.1:
  shortest heads, and header labels in order. One message then has one spelling.
- `profile.limits.policy := {CBOR.Strict}` accepts labels in any order. RFC 9052
  allows that, and many programs send it.
- `profile.limits.policy := {}` accepts heads longer than they need to be as well.
- Add `CBOR.Floats` or `CBOR.Simples` to the last two for headers that hold
  floats, undefined or other simple values.

Under every policy a label may appear only once in a header, and in only one of
the two. Without the deterministic order, finding out takes time that grows with
the square of the number of labels, so keep `limits.items` low for messages you
do not trust. Maps inside a header value are checked for repeated keys only under
the deterministic encoding. Indefinite lengths are never accepted, and
`ValidProfile` says no to a policy with `CBOR.Indefinite` or `CBOR.Sequence`.

**`Scratch`** says how many bytes of yours `Parse` and `WriteSign1` need to work
in: (depth + 1) * keys for the deterministic encoding, which is 576 to begin
with, and otherwise none. Nothing is kept there between calls.

## Reading

```oberon
PROCEDURE Parse*(message: ARRAY OF BYTE; profile: Profile; VAR scratch: ARRAY OF BYTE;
                 VAR item: Sign1; VAR errorAt: INTEGER): INTEGER;
PROCEDURE CheckProtected*(message: ARRAY OF BYTE; item: Sign1; profile: Profile;
                          mediaType: ARRAY OF BYTE; VAR errorAt: INTEGER): INTEGER;
```

**`Parse`** takes the array as one message, so pass a `WINDOW` of a longer one.
On `Ok` the **`Sign1`** holds four ranges of it: `protected`, `payload` and
`signature` are the contents of their byte strings, exactly as sent, and
`unprotected` is the whole encoded map. Any other status leaves `item` as it was.

`Parse` checks both headers as maps: labels that are integers or text, none
twice. It does not ask what they say. **`CheckProtected`** does: the
protected header must have the profile's algorithm, its content type, and
nothing else. `mediaType` is the media type for `Media`, such as
`"text/plain"::bytes`, and `""::bytes` otherwise.

Do you accept other parameters in the protected header? Then read that map
with `CBOR` instead of `CheckProtected`, refuse an algorithm you did not expect,
and refuse a message with a `crit` parameter (label 2) that names one you do not
understand. The unprotected header is not covered by the signature. Treat what
is in it, a key identifier for instance, as a hint.

## The bytes to sign

```oberon
PROCEDURE ToSignSize*(protected, external, payload: ARRAY OF BYTE): INTEGER;
PROCEDURE WriteToSign*(protected, external, payload: ARRAY OF BYTE;
                       VAR dst: ARRAY OF BYTE; VAR used: INTEGER): INTEGER;
PROCEDURE FeedToSign*(protected, external, payload: ARRAY OF BYTE; take: Take; VAR sink: Sink);
```

A signature covers neither the message nor the payload alone, but the
`Sig_structure` of RFC 9052: a fixed text, the protected header, external data
and the payload. `external` is what both sides know and the message does not
carry. Pass `""::bytes` if there is none, and never leave out something you
meant to have covered.

**`WriteToSign`** appends those bytes to `dst`, and **`ToSignSize`** says how
many they are. **`FeedToSign`** gives the same bytes in six parts, in order, to
a procedure of yours, a `Take`, so a large payload is not copied. `Sink` is an
empty record for you to extend with what the bytes go into, here a hash:

```oberon
TYPE Hashing = RECORD (COSE.Sink) state: Hash.State END;

PROCEDURE Absorb(VAR sink: COSE.Sink; part: ARRAY OF BYTE);
BEGIN Hash.Update(sink(Hashing).state, part) END Absorb;
```

Ed25519 reads what it signs twice; call `FeedToSign` twice, and it gives the same
bytes both times.

A protected header without parameters can be sent as no bytes or as an empty
map. RFC 9052 signs both as no bytes, and so do these. They take `protected` as
it is and do not check it: use a parsed message's, or one from `WriteProtected`.

## Writing

```oberon
PROCEDURE WriteProtected*(profile: Profile; mediaType: ARRAY OF BYTE;
                          VAR dst: ARRAY OF BYTE; VAR used: INTEGER): INTEGER;
PROCEDURE Sign1Size*(protected, unprotected, payload, signature: ARRAY OF BYTE): INTEGER;
PROCEDURE WriteSign1*(protected, unprotected, payload, signature: ARRAY OF BYTE;
                      profile: Profile; VAR scratch: ARRAY OF BYTE;
                      VAR dst: ARRAY OF BYTE; VAR used: INTEGER): INTEGER;
```

Write the header with **`WriteProtected`**, sign the bytes to sign with a library
that does that, and put it all together with **`WriteSign1`**. `unprotected` is an
encoded map, written with `CBOR`, or `""::bytes` for an empty one. `WriteSign1`
refuses parts that `Parse` would refuse under the same profile, and checks of the
signature only its length. **`Sign1Size`** is the size of the message.

Everything that writes appends to `dst` from `used` and moves `used` on, or
returns another status than `Ok` and changes neither.

## Arrays that are shared

Inputs may be the same array, or overlap. An output array may hold inputs where
the call writes nothing: before `dst[used]`, or past the bytes written. So a
header, the bytes to sign and the message can be made one after another in one
array. `scratch` must share no byte with the message or the parts, and every
`VAR` parameter of a call must be a variable of its own.

## What can go wrong

`errorAt` is the byte of `message` where the refused item starts, inside the
protected header too, or -1 when a parameter is to blame. `Parse` looks at the
array of four first, from left to right, then at the protected header, then at
the labels of the unprotected one, and stops at the first thing wrong.

The bytes are not the CBOR you accept. These have the values of `CBOR`'s:

| Status | What was found there |
|---|---|
| `Truncated` | An item that the bytes end in |
| `Malformed` | Something that is not CBOR |
| `Unsupported` | An indefinite length, or a float or simple value the policy leaves out |
| `NotMinimal` | A longer encoding than needed |
| `OutOfOrder` | A header label that belongs before the one ahead of it |
| `DuplicateKey` | A label for the second time |
| `InvalidText` | Text that is not UTF-8 |
| `TooLarge`, `TooDeep`, `TooMany` | More than the profile's limits |
| `Trailing` | Bytes after the message, or after the map in the protected header |

It is CBOR, but not a message you accept:

| Status | What was found there |
|---|---|
| `Tagged` | A tag, such as the 18 that some programs put before the array. If yours do, step over the byte D2 before `Parse` |
| `NotSign1` | Something other than an array of four |
| `WrongType` | An element, or the content of the protected header, of the wrong type |
| `Detached` | Null in place of the payload, which is then sent separately. It is not supported |
| `SignatureLength` | A signature of another length than the profile's |
| `BadLabel` | A header label that is neither an integer nor text |
| `SharedLabel` | A label that the protected header has too |
| `NotBare` | An unprotected header that is not empty, with `bare` |
| `WrongAlgorithm`, `WrongContent` | Another algorithm or content type than the profile's |
| `MissingHeader` | A protected header without the algorithm, or without the content type |
| `ExtraHeader` | A parameter in the protected header that the profile does not have |

None of these is about a signature being right or wrong: no status here is.

The call was wrong, and nothing changed:

| Status | What to do |
|---|---|
| `NoSpace` | Give `dst` more room |
| `InvalidRange` | `used` must lie within `dst`, and `item.protected` within `message` |
| `InvalidArgument` | The profile fails `ValidProfile`; or `mediaType` is given without `Media`, or is not of the form type/subtype |
| `ShortScratch` | Give `scratch` the bytes that `Scratch` asks for |

## What it costs

`Parse` reads a message once and each header once more. Without the
deterministic order it also rereads a header for each label. The library keeps
nothing between calls, and needs no memory but yours and the stack. Nothing has
been measured yet, so there is no figure for speed here.

[LIMITS.md](LIMITS.md) has every limit, why it is there, and what happens at it.

## Running the tests

With Oberon installed as above:

```sh
git clone https://github.com/frogfishio/oberon-cose
cd oberon-cose
gritpack sync
oberon run --member tests
```

It prints how many checks passed. A failure is printed by name, and the exit
status is then 1.

The tests hold every Sign1 message of the COSE working group's
[examples](https://github.com/cose-wg/Examples) and messages built, and damaged,
by a separate model written from the RFCs. They compare forms and bytes to sign;
the examples' signatures are not checked. They have been run on Linux on x86-64
only.

## Learn more

- [oberonlang.org](https://oberonlang.org) teaches the language and has its reference.
- [gritpack.org](https://gritpack.org/install/) explains the package manager.
- [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) defines COSE, and
  [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053) its first algorithms.

## Licence

[MIT](LICENSE). Copyright (c) 2026 Alexander R. Croft. Published by Frogfish LLC.
