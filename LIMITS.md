# Limits

What a user can run into is in the README under "Limits". This page gives the reason for each number that stands in the code.

## size-of-a-header
- Value: 16384
- Why: a header is read before anybody knows whether the message is genuine, so a stranger chooses its size. It is read into an array of this
  length on the stack, and so takes no more memory than that, however long the message says it is. An algorithm, a content type
  and a key identifier usually need less than 200 bytes; the rest is room for a chain of certificates. The number was chosen, not measured. The payload has no
  such limit.
- At the limit: `TooLarge`, when reading and when writing. The limit is for each of the two headers, and for a COSE_Key.

## nesting
- Value: 32
- Why: this library uses nothing that is nested deeper than a list in the header, so deeper values are only skipped. The room for open lists and maps has a fixed
  length, because the reader of `@oberon/cbor` works without a heap; it could hold 64. 32 is the default of that reader. Chosen: it is far more than any
  header needs that we know.
- At the limit: `TooLarge`. The header itself is the first level, so a value in it may have 31.

## labels
- Value: 128
- Why: a label that comes twice must be refused, so each label is compared with all before it. With 128 that is at most 8,128 comparisons for a message. A header
  of 16,384 bytes could hold thousands of labels, and a stranger could make each message cost millions. Common messages have fewer
  than ten. Chosen.
- At the limit: `TooLarge`. Both headers of a message count together, and a COSE_Key counts alone.

## identifier-of-a-key
- Value: 16128
- Why: `COSE.Keys.Write` must not make a key that `Read` refuses. The largest key, on P-384, needs 114 bytes beside the identifier. That is rounded up to 256 and taken from the 16,384 bytes that a key may have.
- At the limit: `Write` gives `TooLarge` for an identifier of more than 16,128 bytes.

## blocks-for-copying
- Value: 4096, 9
- Why: bytes are gathered in an array and added to a value of type BYTES a block at a time, because a payload can come in millions of pieces. 9 is the longest head of
  a CBOR item, which has to fit in the block.
- At the limit: nothing happens. The block is handed over and the next one begins.

## fixed-by-the-standard
- Value: 2, 4, 7, 17, 18, 24, 28, 31, 32, 35, 48, 63, 64, 256, 36028797018963967, 9223372036854775807
- Why: RFC 9052 and 9053 give the numbers of the tags, the labels, the algorithms and the curves, and the length of a
  coordinate on each curve. RFC 8949 gives the layout of a head: three bits for the major type, five for the rest, and where a length begins to need more
  bytes. A SET holds the numbers 0 to 63, and the last number is the largest INTEGER; the one before it is that divided by 256, the most that can take one more byte.
- At the limit: a length over the largest INTEGER is read as that one, which is more than any message has, and gives `Truncated` or `TooLarge`.
