---
eip: DDDD
title: Channel descriptors
description: A schemeId 5 registry entry that commits to an off-chain descriptor of a recipient's suites, delivery mechanisms and keys
author: namnc (@namnc)
discussions-to: <ethereum-magicians thread, to be opened>
status: Draft
type: Standards Track
category: ERC
created: 2026-12-16
requires: 5564, 6538, 8441, KKKK, PPPP, WWWW
---

## Abstract

[ERC-WWWW](./eip-WWWW.md)'s `schemeId` 5 registry entry lists, one byte each, the base schemes whose channels a recipient accepts memos on.
This ERC specifies a second form of that entry:
`0x00 || 0x01 || SHA256(descriptor) || uri`, a commitment to a descriptor kept off chain and, optionally, where to fetch it.
A descriptor is a canonical list of records.
Suite records name a key source and a usage profile the recipient accepts on that key source's channels;
delivery records name the mechanisms its scanner reads a key source's openings from;
and a keys record can carry a key source's keys, so that they need not be stored on chain.
A sender fetches the descriptor from the URI or from anywhere else and checks it against the commitment,
so whoever serves it can withhold it but cannot substitute it.
The list form reads as a descriptor of suite records, so a sender decides from one descriptor whichever form an entry has.

## Motivation

[ERC-PPPP](./eip-PPPP.md) separates a channel's key source from its usage profiles and from how openings are delivered.
A sender needs to learn all three about a recipient before it sends anything:
which usage profiles the recipient's scanner scans, on channels from which key sources,
and which delivery mechanisms it reads.
ERC-WWWW's entry says only the first, for SAP alone, in a namespace of ERC-5564 `schemeId`s.
[ERC-NNNN](./eip-NNNN.md)'s notes have no `schemeId`,
and [ERC-BBBB](./eip-BBBB.md)'s blob form requires a signal from the recipient that it leaves undefined.

The keys cost more than the signals.
[ERC-KKKK](./eip-KKKK.md)'s recipient registers ERC-8441's 1634-byte meta-address under `schemeId` 3,
which costs 1240259 gas against 115310 for a classical meta-address (Cost).
A commitment to the same keys costs 92339.
What the commitment gives up is availability:
the keys must be fetched from somewhere, and that place can be down or can see who fetches.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

### 1. Notation

- `||` is byte concatenation, and `x[i..j]` is bytes `i` (inclusive) to `j` (exclusive) of `x`.
- `u16be(i)` is the 2-byte big-endian encoding of `i`.
- `SHA256` is SHA-256 as specified in FIPS 180-4.
- Bytes are compared as unsigned integers, and byte strings lexicographically:
  of two strings, the one with the smaller byte at the first position where they differ is the smaller,
  and a proper prefix is smaller than the string it begins.
- An entry is the value a recipient registers with [ERC-6538](./eip-6538.md) `registerKeys(5, entry)`.
- A key source, a usage profile and a delivery mechanism are as in ERC-PPPP Sections 3, 8 and 9.

### 2. The entry

A `schemeId` 5 entry is in one of two forms, told apart by its first byte:

```
list form       : b_1 || ... || b_k                              ERC-WWWW Section 3, every b_i neither 0 nor 5
descriptor form : 0x00 || 0x01 || commitment || uri              commitment = SHA256(descriptor), 32 B
```

1. An entry whose first byte is not `0x00` is in the list form, and ERC-WWWW Section 3 states its rules.
2. An entry whose first byte is `0x00` is in the descriptor form.
   Its second byte is the version, `0x01`.
   A reader MUST treat a descriptor-form entry of another version as unsupported.
3. `commitment` is the 32 bytes after the version: `SHA256` of the descriptor (Section 3).
4. `uri` is every byte after the commitment, from 0 to 256 bytes, each from `0x21` to `0x7e`.
   A reader MUST treat an entry of version `0x01` that is shorter than 34 bytes, or whose `uri` breaks this rule, as malformed.
5. `uri` SHOULD be a URI as [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986) specifies, from which the descriptor can be fetched.
   An empty `uri` names no place.
   A reader checks only rule 4: `uri` is a hint, and the commitment decides what is the descriptor.

### 3. The descriptor

```
descriptor = 0x01 || record_1 || ... || record_n           n ≥ 0, at most 16384 B in all
record     = type || u16be(len(value)) || value             type: 1 B
```

1. The first byte is the format, `0x01`.
   A reader MUST treat a descriptor of another format as unsupported, and one of no bytes as malformed.
2. A descriptor MUST NOT exceed 16384 bytes, format byte included.
3. The records MUST appear in strictly increasing order of their encodings, `type || u16be(len(value)) || value`.
   So no record appears twice, and a set of records has one encoding.
4. The records MUST fill the descriptor exactly: no record's header or value may run past its end.
5. A record whose type is below `0x80` and is not defined in Section 4 is critical:
   a reader MUST treat the descriptor as unsupported.
   A record whose type is `0x80` or above and is not defined in Section 4 MUST be skipped.
6. A reader MUST treat a descriptor that breaks rule 2, 3 or 4, or any rule of Section 4, as malformed.
   It MUST NOT sort the records, drop a repeated one, or read the part it understands.

A sender's decision depends only on the records of Section 4.
A skipped record changes the commitment and nothing else.

### 4. Records

| type | name | value | meaning |
|---|---|---|---|
| `0x01` | SUITE | `u16be(key_source) \|\| u16be(profile)`, 4 B | the recipient accepts `profile` on channels opened under `key_source` |
| `0x02` | KEYS | `u16be(key_source) \|\| keys`, at least 3 B | `key_source`'s keys, the bytes the recipient would register with ERC-6538 under it |
| `0x03` | DELIVERY | `u16be(key_source) \|\| u16be(mechanism)`, 4 B | the recipient's scanner reads `key_source`'s openings carried by `mechanism` |

1. A SUITE or DELIVERY record's value MUST be 4 bytes, and a KEYS record's at least 3.
2. No record may name key source 0 or 5, profile 0, or mechanism 0 (Section 5).
3. A descriptor MUST NOT hold two KEYS records for one key source.
4. The keys of key source 3 are ERC-8441's 1634-byte meta-address (ERC-KKKK Section 3),
   and MUST pass ERC-8441's meta-address checks: its two points are SEC1-compressed points on secp256k1.
   For a key source whose keys a reader does not implement, the reader checks only rules 1 to 3.
5. A SUITE or DELIVERY record whose key source, profile or mechanism a reader does not implement is well formed,
   and the reader does not act on it.

### 5. Identifiers

Key sources and usage profiles share one rule:
an identifier below `0x0100` is the ERC-5564 `schemeId` of the same value,
and identifiers from `0x0100` are assigned by ERCs that specify key sources or usage profiles without a `schemeId`.

| kind | identifier | is |
|---|---|---|
| key source | `0x0003` | ERC-8441's keys, under ERC-KKKK |
| key source | `0x0001` to `0x00ff`, except 5 | the ERC-5564 `schemeId` of the same value, under the key-source profile an ERC specifies for it |
| usage profile | `0x0005` | SAP, ERC-WWWW: the payment stream, and the reply stream of ERC-WWWW Section 9 |
| usage profile | `0x0100` | encrypted notes, ERC-NNNN |
| mechanism | `0x0001` | ERC-BBBB's blob form, for key source 3 |

`schemeId` 5 is a usage profile, so it is no key source.
A key source's own announcement form, such as ERC-8441's calldata form, needs no DELIVERY record.

### 6. Sender

A sender reads the recipient's `schemeId` 5 entry as follows:

1. An empty entry is no entry.
   A list-form entry reads as the descriptor of one SUITE record `(b, 0x0005)` per listed base scheme `b`, and nothing else,
   if it is well formed under ERC-WWWW Section 3, and as no entry otherwise.
2. For a descriptor-form entry, the sender obtains copies of the descriptor:
   from `uri`, a cache, a mirror, the recipient, or anywhere else.
   It MUST discard a copy whose `SHA256` is not `commitment`,
   and reads the first copy whose `SHA256` is.
   With no such copy, it acts as on no entry.
3. A sender MUST act on an entry or a descriptor that is malformed or unsupported as on no entry.

Acting as on no entry means what ERC-WWWW Section 3 says of an unregistered recipient:
no memo, and a payment under the base scheme, which opens a new channel.
It also means no note, and a key source's own form of the opening.

From the descriptor it reads:

4. A sender MUST NOT start a stream of a usage profile on a channel unless the descriptor holds a SUITE record of that profile and the channel's key source.
   For SAP this is ERC-WWWW Section 3's rule, and the list form gives the same answer.
5. A sender MUST NOT carry an opening by a delivery mechanism other than the key source's own form
   unless the descriptor holds a DELIVERY record of that key source and that mechanism.
   For ERC-BBBB's blob form this is the signal of ERC-BBBB Section 8.
6. A sender that opens a channel under a key source uses the keys of the descriptor's KEYS record for it, if there is one,
   and otherwise the recipient's ERC-6538 registration under that key source.

A sender acts on the entry as it reads it at the time it sends.
It MAY keep a verified copy, keyed by its commitment, and use it while the entry still holds that commitment.

### 7. Recipient

1. A recipient MUST NOT register a descriptor-form entry whose descriptor is malformed under Sections 3 and 4,
   or whose `uri` breaks Section 2, rule 4.
2. A recipient MUST list a SUITE record only for a usage profile its scanner scans on that key source's channels,
   and only if the key source meets what the profile requires of a key source (ERC-PPPP Section 8, item 5).
   For SAP these are ERC-WWWW Section 3, item 3's conditions,
   with the key source's keys either registered under it or in a KEYS record.
3. A recipient MUST list a DELIVERY record only for a mechanism its scanner reads for that key source:
   for ERC-BBBB, as ERC-BBBB Sections 6 and 7 specify.
4. A recipient that registers a descriptor-form entry SHOULD keep the descriptor obtainable while the entry commits to it:
   at `uri` if it gives one, and from more than one place.
   Only a sender that implements this ERC reads a KEYS record (Backwards Compatibility),
   so a recipient that expects payments from other senders SHOULD keep its registration under the key source as well.
5. A recipient that registers a new entry,
   or removes a SUITE, DELIVERY or KEYS record,
   SHOULD keep scanning its open channels for messages sent before the change.
   It SHOULD keep the secret keys of any keys it published while openings made to them may still arrive,
   late or delivered again (ERC-PPPP Section 7, "Re-delivery"):
   a payment made to keys it no longer holds is lost.

### 8. Errors and skips

| condition | behaviour |
|---|---|
| entry empty | no entry |
| list-form entry malformed (ERC-WWWW Section 3) | no entry |
| descriptor-form entry of another version | unsupported: no entry |
| descriptor-form entry shorter than 34 bytes, or `uri` longer than 256 bytes or with a byte outside `0x21` to `0x7e` | malformed: no entry |
| a copy whose `SHA256` is not the commitment | discarded |
| no copy of the descriptor obtainable | no entry |
| descriptor of another format, or with a type below `0x80` not defined here | unsupported: no entry |
| descriptor of no bytes, over 16384 bytes, truncated, with records out of order or repeated, or breaking Section 4 | malformed: no entry |
| record of a type from `0x80` not defined here | skipped |
| SUITE or DELIVERY record of an identifier the reader does not implement | not acted on |
| KEYS record of a key source the reader does not implement | not acted on |
| usage profile not listed for the channel's key source | no stream of it (Section 6, item 4) |
| delivery mechanism not listed for the key source | the key source's own form (Section 6, item 5) |
| descriptor malformed, or `uri` invalid, at registration | error |

## Rationale

### Why a commitment and a URI

The commitment is what makes the descriptor safe to fetch from anyone.
A sender needs the recipient's keys to be the recipient's, not to come from a particular host,
so any copy that hashes to the commitment will do,
and the host's only power is to withhold.
That is the self-certifying descriptor `H3(desc)` of Kukreti, Gupta, Kaptchuk and Miers,
*A note on decomposing Zerocash and Zexe-style protocols for post-quantum and post-compromise security*
(v0.3.1, 12 December 2026, secparam.com), Section 7.1,
with the commitment in a registry entry keyed by the recipient's account rather than in the address itself.
The entry is already authenticated by ERC-6538: only the registrant, or a holder of its signature, can set it.

The URI is a hint and not a source of truth.
Because the commitment is a plain `SHA256` of the descriptor,
a content-addressed store keyed by SHA-256 can serve it by commitment alone,
and an empty URI is enough for a sender that uses one.
For example, the IPFS CIDv1 of the descriptor as one raw block, with the sha2-256 multihash, has the commitment as its digest.

### Why the `schemeId` 5 entry, and why `schemeId` 5 still holds no keys

ERC-6538 gives an account one entry per `schemeId`,
and the `schemeId` 5 entry is already where a recipient says what it accepts on its channels.
A separate registry, or an invented `schemeId` for descriptors, would add a lookup and a namespace for no gain.
The descriptor form reuses ERC-WWWW Section 3's rule that no list byte is 0,
so a reader that knows only the list form reads a descriptor-form entry as malformed and sends no memo.

A KEYS record publishes a key source's keys;
it does not give `schemeId` 5 keys of its own.
Every SAP secret still derives from a channel key and nothing else (ERC-WWWW Section 2),
and a key source's profile uses the keys of a KEYS record exactly as it would use them read from its own registration.

### Why records are refused, not repaired

Two senders must reach the same decision from one entry.
A reader that sorted records, or dropped a repeated one, would accept descriptors another reader refuses,
and two descriptors with the same records in different orders would have different commitments.
Requiring the order makes the encoding of a set of records unique,
which is also what lets two recipients who list the same records publish the same descriptor.
ERC-WWWW Section 3 refuses an unsorted list for the same reason.

### Why critical and skippable types

A later version may add a record that changes what other records mean,
for example one that restricts a SUITE record to some senders.
A reader that skipped it would act on records it no longer understands,
so a new type below `0x80` makes the descriptor unsupported, and the sender falls back to what it can do without it.
A new type from `0x80` is one whose omission is always safe, such as a recipient's mailbox for messages delivered off chain.
Unknown identifiers inside SUITE and DELIVERY records are safe to ignore for the same reason:
each record only permits, so ignoring one permits less.

### Why identifiers follow ERC-5564 below `0x0100`

Key sources and usage profiles that are ERC-5564 schemes already have numbers,
and the list form's bytes are those numbers,
so the list form maps to SUITE records with no table.
Key sources and usage profiles that are not ERC-5564 schemes,
such as ERC-NNNN's notes or a key exchange that makes no payment,
get identifiers from `0x0100`, where no `schemeId` can collide with them.

### Why the keys may sit in the descriptor

ERC-8441's meta-address is 1634 bytes, and storing it is most of what a post-quantum recipient's registration costs.
A KEYS record moves those bytes off chain under a commitment,
which is the saving this ERC is for.
It is optional: a recipient whose keys are registered under their key source can list suites and mechanisms alone,
and a sender then reads the keys where it always did.
A KEYS record takes precedence for a sender that reads the descriptor.
A recipient that keeps both, with different keys, has to scan for openings made to either (Section 7, item 5).

### Why the list form stays

The list form is 1 byte for a recipient that needs nothing else, and costs 47181 gas to register against 92339.
Existing entries and readers keep working,
and a list-form entry and a descriptor of the same suites lead a sender to the same decision (Test Cases).

### Cost

First registrations against the pinned ERC-6538 runtime under Prague rules, on the reference's recipient (`harness/registration`):

| entry | bytes | first registration, gas |
|---|---|---|
| ERC-WWWW's list form, `03` | 1 | 47181 |
| the descriptor form, no URI | 34 | 92339 |
| the descriptor form, with a 66-character `ipfs://` URI | 100 | 138281 |
| ERC-8441's meta-address under `schemeId` 3, for comparison | 1634 | 1240259 |
| ERC-5564's classical meta-address under `schemeId` 1, for comparison | 66 | 115310 |

A recipient who keeps its keys in the descriptor registers once, at 92339 gas,
where one who registers its keys under `schemeId` 3 and a list under `schemeId` 5 pays 1240259 and 47181.
The reference's descriptor, SUITE `(3, 5)`, DELIVERY `(3, 1)` and ERC-8441's keys, is 1654 bytes off chain.
Fetching it is the cost this moves the saving to (Security Considerations).

## Backwards Compatibility

The list form is unchanged, and so is every list-form entry.
A reader that implements ERC-WWWW and not this ERC reads a descriptor-form entry as malformed,
so it sends no memo and pays under the base scheme with the base scheme's own registration (ERC-WWWW Section 3).
A recipient whose keys are in a KEYS record and registered nowhere else cannot be paid by such a reader:
Section 7, item 4 is for that case.
ERC-8441's own registration and its senders are unaffected.

## Test Cases

Conformance vectors for this ERC are in [`vectors/section-7.json`](../assets/eip-DDDD/vectors/section-7.json).
They are built from the prose, with ERC-KKKK V5-10's meta-address as the keys:

| id | pins |
|---|---|
| VD-01 | the descriptor of SUITE `(3, 5)`, KEYS `(3, meta)` and DELIVERY `(3, 1)`, given out of order; its 1654 bytes, its commitment and the entry with and without a URI |
| VD-02 | which form each of 13 entries is, and that a list-form reader refuses the descriptor form |
| VD-03 | 25 descriptors that are well formed, malformed or unsupported, each for one rule |
| VD-04 | what a sender may do for key source 3 in 10 scenarios, including wrong copies, no copy and the list form |

VD-01's commitment is `db17f6a5a1ea42f7b3333aad52ce5d19698fafcdfb91d14de343902eaed569c8`,
and its descriptor, with the meta-address cut short, is

```
01                      format
01 0004 0003 0005       SUITE (3, SAP)
02 0664 0003 03…        KEYS (3, ERC-8441's 1634-byte meta-address)
03 0004 0003 0001       DELIVERY (3, ERC-BBBB's blob form)
```

## Security Considerations

### Withholding, not substitution

Whoever serves a descriptor can refuse to, and can serve stale or wrong bytes,
which a sender discards because they do not hash to the commitment.
It cannot make a sender use keys the recipient did not commit to.
A sender that finds no committed copy acts as on no entry,
so withholding costs the recipient its memos, its notes and the blob form,
and, if its only keys are in a KEYS record, every payment from that sender.
A recipient avoids this by publishing the descriptor in several places (Section 7, item 4).

### What fetching reveals

A host learns that someone fetched a recipient's descriptor, and when, and from where:
that someone is about to pay that recipient.
The commitments are public in ERC-6538's events,
so a mirror can hold every descriptor, and a sender can fetch through it, through an anonymising network,
by private information retrieval, or by downloading them all.
A sender SHOULD NOT fetch from the recipient's own `uri` if linking its network address to the recipient matters to it.
A sender that already holds a copy under the current commitment fetches nothing.

### Rotation and stale copies

A copy is valid only while the entry holds its commitment.
A sender that acts on a cached copy after the recipient has registered a new entry may use keys or suites the recipient has since dropped.
This is the same window as reading a list-form entry or a meta-address shortly before it changes,
and Section 7, item 5 asks the recipient to keep scanning, and to keep old decapsulation keys, for it.

### A descriptor names no registrant

Nothing in a descriptor binds it to the account that registers it,
so anyone can register another recipient's commitment.
Payments made to that account's entry are then made to the other recipient's keys and reach the other recipient.
ERC-6538 meta-addresses have the same property, and the registrant gains nothing by it.

### What a descriptor shows

A descriptor is public.
Its records say which profiles and mechanisms a recipient uses,
which distinguishes recipients as a list-form entry already does with its base schemes.
It holds no secret: KEYS records hold public keys.

### Downgrade

An attacker who can block a sender's fetches can force it to act as on no entry,
which is to pay under the base scheme in its own form, with the keys of the base scheme's registration.
That is a loss of availability, not of confidentiality:
the payment is still ERC-8441's, to keys the recipient registered.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
