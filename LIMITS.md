# Limits

Every number this library holds something to is here, with the reason its users
need it and what happens when it is reached. Standards fix most of them. The
others are where a `Profile` starts, and yours to change.

The library sets no limit on a message, a payload or the external data. Your
arrays hold them. CBOR, which reads and writes the messages, takes at most
`CBOR.MaxRoot` bytes, 1 GiB, in one item.

## defaults
- Value: 8, 256, 64
- Why: `Defaults` starts a profile's `limits` from these: 8 arrays, maps and tags inside one another, 256 items in one message and 64 bytes in one encoded header label. They suit headers that hold key identifiers, certificates and countersignatures: the IANA registry of COSE header parameters has fewer than 100 labels, and none takes more than 3 bytes. A smaller number needs less scratch, which is (depth + 1) * keys bytes, 576 here, and bounds the work a hostile header can cause. Your messages may need more, so each is a field for you to set.
- At the limit: `Parse` stops with TooDeep, TooMany or TooLarge at the byte that goes past it, and changes nothing. `WriteSign1` gives the same status and writes nothing.

## rfc-8949-head
- Value: 9
- Why: RFC 8949 section 3 writes every item as a head of at most 9 bytes: one, and up to 8 for a length or a value.
- At the limit: nothing is refused. The room set aside inside a call is enough for every head there can be.

## sig-structure
- Value: 39
- Why: RFC 9052 section 4.4 fixes what a signature covers besides your own bytes: the head of an array of four, the text "Signature1" of 10 bytes with a head of one, and the heads of 3 byte strings, up to 9 bytes each. That is 2 + 10 + 27. Another program builds the same bytes, or the signature does not hold.
- At the limit: nothing is refused. There is room for all of it.

## protected-header
- Value: 21
- Why: RFC 9052 section 3.1 numbers the algorithm header 1 and the content type 3. `WriteProtected` writes a map head and those two labels, a byte each, and the heads of their 2 values, up to 9 bytes each. That is 3 + 18.
- At the limit: nothing is refused. There is room for all of it.
