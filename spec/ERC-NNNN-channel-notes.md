---
eip: NNNN
title: Encrypted notes on pairwise channels
description: A usage profile of ERC-PPPP pairwise channels for short authenticated ciphertexts, carried by any delivery mechanism
author: namnc (@namnc)
discussions-to: <ethereum-magicians thread, to be opened>
status: Draft
type: Standards Track
category: ERC
created: 2026-12-16
requires: PPPP
---

## Abstract

This ERC specifies a usage profile of [ERC-PPPP](./eip-PPPP.md) pairwise channels: encrypted notes.
From each counter's secret on a note stream, both parties derive an AES-256-GCM-SIV key and an 8-byte tag.
A note is the tag followed by the sealed message,
so its receiver finds the note's counter with one lookup and authenticates it with the AEAD.
Notes carry no address and fix no delivery mechanism:
they can be published in a contract event or a blob, left in a mailbox, or passed directly.
One note type carries the spending key that [ERC-WWWW](./eip-WWWW.md)'s reply stream pays.

## Motivation

Once two parties share a channel, many messages between them need confidentiality and authenticity but not a payment:
an invoice, a receipt, the opening of a shielded note sent to its payee, or the key a payer wants refunds sent to.
A per-message key exchange would publish a post-quantum ciphertext with each of them.
A channel already gives each counter a fresh 32-byte secret,
so a symmetric AEAD is all a note needs,
and the channel's window finds a note's counter without a public-key operation.

ERC-5564's announcements need a stealth address, which a note does not have,
so notes are specified apart from ERC-WWWW's memos and leave their delivery to the deployment.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

### 1. Notation

The notation is ERC-PPPP's, and:

- `x[i..j]` is bytes `i` (inclusive) to `j` (exclusive) of `x`, and `0^n` is `n` zero bytes.
- `Seal(key, nonce, plaintext, aad)` is AEAD_AES_256_GCM_SIV as specified in [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452),
  with a 32-byte key and a 12-byte nonce, returning the ciphertext followed by the 16-byte tag.
  `Open(key, nonce, sealed, aad)` returns the plaintext, or fails.

### 2. Streams

This ERC defines two streams on a channel:

| label | direction |
|---|---|
| `"pq-stealth/pairwise-note/v1"` | initiator to responder |
| `"pq-stealth/pairwise-note-reply/v1"` | responder to initiator |

A party MAY use either stream, both or neither.
Each stream has its own counter and window (ERC-PPPP Sections 5 and 6), and starts at counter 1.

### 3. Note key and note tag

For the note at counter `i` on the stream labelled `L`:

```
s        = s(L, i)                                              ERC-PPPP Section 4     32 B
note_key = SHA256("pq-stealth/note-key/v1" || s)                                       32 B
note_tag = SHA256("pq-stealth/note-tag/v1" || s)[0..8]                                  8 B
```

### 4. Sender

A sender takes the stream's next unused counter `i` (ERC-PPPP Section 5), derives `note_key` and `note_tag` (Section 3), and sends

```
plaintext = type(1) || body
note      = note_tag || Seal(note_key, 0^12, plaintext, "")              len(body) + 25 B
```

1. The nonce MUST be twelve zero bytes and the associated data MUST be empty.
   Each `note_key` seals one note: a fresh counter gives a fresh key.
2. `type` is one byte:

   | type | body |
   |---|---|
   | `0x00` | reserved: a sender MUST NOT send it |
   | `0x01` | data: the application's bytes, of any length |
   | `0x02` | reply key: a 33-byte SEC1 compressed secp256k1 public key, the spending key ERC-WWWW's reply stream pays (ERC-WWWW Section 9) |
   | `0x03` to `0xff` | reserved for future ERCs |

3. A reply key MUST be sent only on the initiator-to-responder stream.
4. The application MAY pad a data body to hide its length; this ERC does not specify padding.

### 5. Scanner

A scanner keeps a window (ERC-PPPP Section 6) for each note stream it receives on:
the initiator-to-responder stream of every channel it opened as responder,
and the responder-to-initiator stream of every channel it opened as initiator and expects notes on.

A byte string `note` matches the stream labelled `L` of a channel at counter `c` in the stream's window if

```
len(note) ≥ 25
note_tag(s(L, c)) == note[0..8]
Open(note_key(s(L, c)), 0^12, note[8..], "") succeeds, giving type || body
```

On a match the scanner reports the channel, the stream, `c`, `type` and `body`,
and updates the window as ERC-PPPP Section 6 specifies.

1. The AEAD decides a match.
   A scanner MUST NOT report a note whose `Open` fails, even if its tag matched,
   and MUST NOT record its counter.
2. A scanner MUST NOT act on a type it does not implement, including `0x00`,
   though it records the counter as matched.
3. A reply-key note whose body is not a valid 33-byte compressed point other than the point at infinity,
   or that arrived on the responder-to-initiator stream, carries no reply key.
4. A scanner MAY derive each window's tags once and look each note's first 8 bytes up across every channel,
   so that a note costs one lookup, and an `Open` only when a tag matches.

### 6. Delivery

This ERC does not fix a delivery mechanism.
A deployment that carries notes MUST state, for each mechanism it uses, the items of ERC-PPPP Section 9.
A note has no stealth address, so it does not fit an ERC-5564 announcement.
A note is self-authenticating:
whoever delivers it, its receiver accepts it only if it matches a window (Section 5).
A recipient that scans the note streams on a key source's channels can say so with a SUITE record of that key source and notes, `0x0100`,
in its [ERC-DDDD](./eip-DDDD.md) descriptor.

### 7. Errors and skips

| condition | behaviour |
|---|---|
| `note` shorter than 25 bytes | skip |
| `note[0..8]` matches no tag in any open stream's window | skip |
| tag matches, `Open` fails | skip; the counter is not recorded |
| note matched at a counter already matched | not possible: matched counters leave the window (ERC-PPPP Section 6) |
| type not implemented by the scanner, or `0x00` | matched, not acted on |
| reply key malformed, or on the responder-to-initiator stream | matched, carries no reply key |
| `type` `0x00` to send | error, at the sender |

### 8. How notes meet ERC-PPPP Section 8

1. **Label and direction.** `"pq-stealth/pairwise-note/v1"` from the initiator, `"pq-stealth/pairwise-note-reply/v1"` from the responder.
2. **Use of the secret.** An AES-256-GCM-SIV key and an 8-byte tag (Section 3).
3. **Match test.** The AEAD's 128-bit tag decides; the 8-byte note tag only selects the candidate counter (Section 5).
4. **Repeated counter.** Two notes under one counter share a key and the fixed nonce.
   AES-256-GCM-SIV then shows whether the two plaintexts are equal and nothing else about them,
   and the repeated note tag links the two notes.
5. **Lost channel key.** Without `k_pairwise` a note can be neither read nor authenticated.
   What that costs is the application's: a note that carries the only copy of something needed to claim funds needs a key source the receiver can recover from (ERC-PPPP Section 3, item 5).
   Whoever holds `k_pairwise` can read every note on the channel and forge notes on it (Security Considerations).
6. **Wire format and delivery.** `note_tag || sealed`, by any mechanism a deployment states (Section 6).
7. **Other inputs.** None.
8. **Duplicates.** A note delivered again has a counter already matched, and matches no window.

## Rationale

### Why AES-256-GCM-SIV with a fixed nonce

Each note has its own key, derived from the channel key, the stream's label and the counter,
so a nonce adds no uniqueness and is fixed at zero.
A repeated counter is forbidden (ERC-PPPP Section 5), but it is the failure a lost sender state produces.
Under AES-GCM it would reuse a key and nonce, which reveals the XOR of the two plaintexts and lets anyone forge on that key.
AES-GCM-SIV resists nonce misuse: the same failure reveals only whether two plaintexts are equal.
A 256-bit key keeps the margin against Grover's algorithm, as the channel's other secrets do.

### Why an 8-byte note tag

Notes are not bound to ERC-5564's one-byte view tag,
and a scanner should not try an AEAD for each counter of each window.
Eight bytes make a false candidate rare enough to ignore, about one per 2^64 divided by the number of counters in all windows,
and leave the decision to the AEAD.
The tag is a pseudorandom function of the channel key and the counter, so it tells an observer without the key nothing.

### Why the type is inside the ciphertext

An observer then cannot tell a reply key from data, or one application's notes from another's.
A note still shows its length.

### Why the reply key is a note

ERC-WWWW's reply stream pays a spending key of the initiator.
An ERC-8441 opening does not authenticate the initiator, and the initiator may have no registration at all (ERC-KKKK Section 8, item 8),
so the key has to reach the responder under the channel.
A note is the channel's authenticated message, and the reply key is one byte of type and 33 bytes of key.

### Why the associated data is empty

The key already binds the channel, the stream and the counter.
Fields a delivery mechanism adds, such as the account that published a note, are not part of the note,
and a receiver gains nothing by binding them.

## Backwards Compatibility

This ERC defines no on-chain format, contract or `schemeId`.
It uses labels no other stream uses (ERC-PPPP Section 4),
so a channel that also carries ERC-WWWW's payments keeps every payment secret it had.

## Test Cases

Conformance vectors for this ERC are in [`vectors/section-5.json`](../assets/eip-NNNN/vectors/section-5.json).
They start from the channel key of ERC-KKKK's V5-12,
and the AEAD is checked against every AEAD_AES_256_GCM_SIV vector of RFC 8452 Appendix C,
vendored with the generator.

| row | what it pins |
|---|---|
| VN-01 | the note streams' secrets, `note_key` and `note_tag`, and that each label gives its own secret |
| VN-02 | a data note: the zero nonce, the empty associated data and the type byte inside the ciphertext |
| VN-03 | a reply-key note, and the key the responder takes from it |
| VN-04 | the window over notes: order, replay, and a note outside the window |
| VN-05 | the AEAD decides: a note whose tag matches and whose ciphertext was altered is a skip that records nothing |
| VN-06 | the two directions: a note on one stream never matches the other stream's window |
| VN-07 | short notes, unknown types, and reply keys that carry no key |

One vector from `section-5.json`:

```
VN-02  k_pairwise = d8e180fff65cb2c76e9d0c63b542927e53623ed101b479c3d25f5a2e9e171de0
       initiator to responder, counter 1, type 01, body "invoice 42" (696e766f696365203432)
       s          = 161b8ccec5edf8a25d1e09247b64beec4fcc3114f0a5f6b8249bae21c34380cc
       note_key   = f891e486b0a1c7f0cbb213f47088f356a30921c62777866ee1af141e30cce1ef
       note_tag   = d2b547e557af35e7
       note       = d2b547e557af35e7 c4e7e536a40b8863019847 91121b0bf4321ec5adf15a088a902ca9
                    note_tag         ciphertext             AEAD tag          35 B
```

## Security Considerations

### Notes are authenticated to the channel, not to a party

`Open` succeeds for a note sealed by anyone who holds `k_pairwise`.
That is the other party, and also anyone either party gave the channel key to,
and under ERC-KKKK anyone holding the responder's tracking key (ERC-KKKK, Security Considerations).
Such a holder can read every note on the channel and send notes that its receiver accepts as the other party's.
An application that acts on a note's content, for example by paying a reply key (ERC-WWWW Section 9),
inherits this, and SHOULD confirm consequential content by other means where the channel key may be held by others.

### What a note shows

Without the channel key, a note's tag and ciphertext are pseudorandom,
so an observer cannot tell which channel or stream a note is on, its counter, or its type.
It sees the note's length, its timing, and whatever the delivery mechanism shows (ERC-PPPP Section 9).

### No forward secrecy

A note's key is derived from the channel key, which is fixed for the channel's life (ERC-PPPP, Security Considerations).
Whoever obtains the channel key later reads every note on the channel that it can still retrieve.
A deployment that keeps notes retrievable for a long time keeps this exposure as long.

### Strength

A note is as confidential as the channel key, and as the AEAD.
SHA-256 and AES-256 keep about 128 bits of security against Grover's algorithm,
so a note's protection against a quantum adversary is the key source's (ERC-PPPP Section 3, item 7).

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
