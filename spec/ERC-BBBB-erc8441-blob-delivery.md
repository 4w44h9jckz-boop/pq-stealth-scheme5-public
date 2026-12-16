---
eip: BBBB
title: Blob delivery for ERC-8441 payments
description: A form of the ERC-8441 schemeId 3 announcement that carries its ML-KEM ciphertext in an EIP-4844 blob, with recovery once the blob is pruned
author: namnc (@namnc)
discussions-to: <ethereum-magicians thread, to be opened>
status: Draft
type: Standards Track
category: ERC
created: 2026-12-16
requires: 4844, 5564, 8441, DDDD, KKKK, PPPP
---

## Abstract

An [ERC-8441](./eip-8441.md) `schemeId` 3 announcement carries a 1568-byte ML-KEM-1024 ciphertext in calldata.
This ERC specifies a second form of the same announcement,
which carries the ciphertext in an [EIP-4844](./eip-4844.md) blob
and announces 67 bytes in its place: the sender's ephemeral key, the blob's versioned hash, and where in the blob the ciphertext starts.
The payment is unchanged:
its secret, its stealth address, its view tag and, under [ERC-KKKK](./eip-KKKK.md), the channel it opens are those of the calldata form.
Only the transport changes.
A blob is pruned after about 18 days,
so this ERC also specifies what a scanner does with an announcement whose blob it cannot obtain:
it holds it, reports nothing for it,
and resolves it when the ciphertext reaches it again, from anyone, and authenticates.

## Motivation

The ciphertext is almost all of an ERC-8441 announcement:
1568 of its 1602 bytes, which puts its gas on the [EIP-7623](./eip-7623.md) calldata floor at about three times a classical announcement's (Cost).
An ERC-KKKK channel removes the ciphertext from every later payment to the same recipient,
but not from the first, and not from payments to recipients who are paid once.
Blob space is priced apart from calldata and is meant for data that has to be available for a while, not forever.
A ciphertext a recipient decapsulates once is such data,
as long as a recipient who misses the window can still recover its payment.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

### 1. Notation

The notation is ERC-KKKK's, and:

- `x[i..j]` is bytes `i` (inclusive) to `j` (exclusive) of `x`, and `0^n` is `n` zero bytes.
- `u16be(i)` is the 2-byte big-endian encoding of `i`.
- A blob, a field element, `BLS_MODULUS`, `FIELD_ELEMENTS_PER_BLOB` (4096) and the versioned hash are EIP-4844's.
  A blob is 4096 field elements of 32 bytes each, `blob[32j..32j+32]` being field element `j`,
  each read as a big-endian integer that MUST be below `BLS_MODULUS`.
  A versioned hash is `0x01 || SHA256(commitment)[1..32]`, for the blob's KZG commitment.
- The calldata form is ERC-8441's announcement, `announce(3, address(ss_3), epk || ct, view_tag(ss_3))` (ERC-KKKK Section 7).

### 2. Overview

The blob form is a second wire form for an ERC-8441 payment.
The sender makes the payment as ERC-8441 and ERC-KKKK Section 5 specify,
then places `ct` in a blob (Section 3)
and announces `epk || versioned_hash || u16be(index)` where the calldata form has `epk || ct` (Section 4).
Every input to ERC-KKKK's combiner is the calldata form's,
so the payment secret `ss_3`, the stealth address, the view tag and `k_pairwise` are too.
The keys, the registration, the combiner, its domain separators and every channel and usage profile are unchanged.

A scanner reads `ct` from the blob and matches the payment as ERC-KKKK Section 6 does (Section 6).
An announcement whose blob it cannot obtain stays unresolved until the ciphertext is delivered again (Section 7).

In [ERC-PPPP](./eip-PPPP.md)'s terms this ERC is a delivery mechanism (ERC-PPPP Section 9) for ERC-KKKK's openings,
and it is how ERC-KKKK meets ERC-PPPP Section 3, item 6 for a ciphertext in a blob (Section 10).
It is also a proposed extension of ERC-8441:
a scanner that implements ERC-8441 alone skips the blob form,
so a sender uses it only to pay a recipient that has opted in (Section 8).
[ERC-WWWW](./eip-WWWW.md)'s `schemeId` 5 is unchanged: it holds no keys, and its entry and its memos are as before.

### 3. Blob layout

A ciphertext occupies 51 consecutive field elements of a blob, starting at field element `index`.
Each field element carries 31 bytes of it in its bytes 1 to 31,
and its byte 0 is zero, so that every field element is below `BLS_MODULUS`:

```
for j in 0 .. 51:
    blob[32(index+j)]                         = 0x00
    blob[32(index+j)+1 .. 32(index+j)+32]     = (ct || 0^13)[31j .. 31j+31]
```

51 field elements carry 1581 bytes, and the 13 after `ct` are zero.

1. `index` MUST be at most 4045, so that the ciphertext ends inside the blob.
2. The sender MUST write `0x00` in byte 0 of each of the 51 field elements, and `0^13` after `ct`.
3. A scanner reads
   ```
   ct = (blob[32(index+j)+1 .. 32(index+j)+32] for j in 0 .. 51, concatenated)[0 .. 1568]
   ```
   and MUST ignore byte 0 of each field element and the 13 bytes after `ct`.
4. The blob's other field elements are not this ERC's.
   A blob MAY carry several ciphertexts, up to 80, each named by its own announcement, and MAY carry other data.

### 4. The blob form

```
announce(3, address(ss_3), epk || versioned_hash || u16be(index), view_tag(ss_3))
ephemeralPubKey = epk(33) || versioned_hash(32) || index(2)                        67 B
```

1. `stealthAddress`, `epk` and `metadata` are the calldata form's,
   including ERC-5564's optional token metadata after the view tag.
2. `versioned_hash` is the versioned hash of the blob that carries `ct`.
   Its first byte MUST be `0x01`.
3. `index` is the field element at which `ct` starts (Section 3).

Under `schemeId` 3, a 1601-byte `ephemeralPubKey` is the calldata form and a 67-byte one is the blob form.
The blob form is defined under `schemeId` 3 only.

### 5. Sender

1. The sender MUST make the payment as ERC-8441 and ERC-KKKK Section 5 specify,
   and MUST NOT change any input to the combiner for the blob form.
   It keeps the channel `k_pairwise` as ERC-KKKK Section 5 says.
2. It places `ct` in a blob as Section 3 specifies, and computes the blob's versioned hash as EIP-4844 specifies.
3. The blob MUST be carried by a transaction included in the same block as the announcement.
   The announcing transaction SHOULD carry it.
4. It MUST NOT use the blob form unless the recipient has opted in (Section 8).
5. It SHOULD keep the opening's `epk || ct`, as ERC-KKKK Section 5 recommends.
   Once the blob is pruned, delivering it again is the cheapest way to recover a payment the recipient missed (Section 7).

### 6. Scanner

For a blob-form announcement published in block `B`:

```
epk, versioned_hash, index <- ephemeralPubKey[0..33], [33..65], [65..67]
blob <- the blob of block B whose versioned hash is versioned_hash
ct   <- Section 3, from blob at index
then ERC-KKKK Section 6 with epk || ct in place of ephemeralPubKey
```

1. **The blob is read.**
   With a blob that a consensus client served for block `B`,
   or that the scanner obtained elsewhere and checked against `versioned_hash`,
   the announcement is decided exactly as the calldata form with the same `epk || ct` would be:
   a match reports the payment at counter 0 and opens its channel (ERC-KKKK Section 6), and anything else is a skip.
2. **No such blob.** If the scanner has block `B`'s blobs and none has `versioned_hash`, the announcement is a skip.
3. **The blob cannot be obtained**, because it was pruned or is not served:
   the announcement is unresolved (Section 7).
   The scanner MUST NOT report a payment for it or open a channel from it,
   and MUST NOT treat it as a skip.

The view tag is a function of `ss_3`, which needs `ct`,
so a scanner reads the ciphertext of every blob-form announcement it scans before it can decide any of them.

A recipient SHOULD keep, with each payment it matched in the blob form, that payment's `ct` or its `ss_3`.
Once the blob is pruned, the recipient's keys and the chain no longer recompute them (Security Considerations).

### 7. Unresolved announcements and recovery

A scanner holds each unresolved announcement, with the block it was published in.
A held announcement may be a payment to the recipient or to anyone else:
the scanner reports nothing for it and opens no channel from it until it is resolved.
An announcement held already, published again, is held once, from its first block.

A held announcement is resolved by any of the following:

1. **Delivered `epk || ct`.**
   The 1601 bytes of the calldata form's `ephemeralPubKey`, delivered by the sender or by anyone, by any mechanism (ERC-PPPP Section 7).
   The scanner tries them against each held announcement with the same `epk`:
   with `ct` in place, the held announcement is a calldata form, and ERC-KKKK Section 6 decides it.
   On a match the announcement is resolved, and the payment is reported and the channel opened as for the calldata form.
   Data that does not match MUST NOT resolve anything, and every held announcement stays held.
2. **The calldata form of the same payment.**
   A `schemeId` 3 announcement with the same `stealthAddress`, `epk || ct` and view tag.
   It is ERC-KKKK's opening and is matched as one,
   and its `epk || ct` is also tried as in item 1.
   ERC-PPPP Section 7's replay rules apply across the two forms:
   the payment is reported once, and the channel opened once, whichever arrives first.
3. **A checked blob.**
   A blob obtained from any source, such as an archive, and checked against `versioned_hash` as EIP-4844 specifies.
   A checked blob decides every held announcement that names it, as Section 6, item 1 does.
   A blob that fails the check decides nothing.

A scanner that resolves an announcement with a match MUST then scan the channel's messages published since block `B`,
in order (ERC-PPPP Section 7).
A scanner MAY stop holding an unresolved announcement.
It can then no longer resolve it from delivered `epk || ct`:
only the calldata form of the same payment (item 2), or scanning the announcement again, recovers the payment.

### 8. Opt-in

A sender MUST NOT pay a recipient in the blob form unless the recipient has signalled that it scans the blob form.
A scanner that implements ERC-8441 and not this ERC skips a 67-byte `ephemeralPubKey`,
and a payment it skips stays lost to it until the payment is announced again in the calldata form.

The signal is a DELIVERY record of key source 3 and mechanism 1
in the descriptor the recipient's [ERC-DDDD](./eip-DDDD.md) entry commits to (ERC-DDDD Sections 4 and 6).
A recipient MUST list that record only if its scanner meets Sections 6 and 7.
If ERC-8441 defines a signal with its own registration, a sender MAY take that one instead.
A sender that finds no signal uses the calldata form,
and so does a sender that cannot obtain the recipient's descriptor.

### 9. Errors and skips

| condition | behaviour |
|---|---|
| `schemeId` 3 with an `ephemeralPubKey` of neither 1601 nor 67 bytes | skip, as ERC-8441 |
| blob form with empty `metadata` | skip |
| blob form whose `epk` is not a valid compressed point | skip |
| blob form whose versioned hash does not start with `0x01` | skip |
| blob form whose `index` is above 4045 | skip |
| a 67-byte `ephemeralPubKey` under any `schemeId` other than 3 | not this ERC's; under `schemeId` 5 a skip (ERC-WWWW Section 8) |
| no blob with the announcement's versioned hash in its block | skip |
| blob read, and the view tag or the address differs | skip (ERC-KKKK Section 6) |
| blob that cannot be obtained | unresolved, nothing reported (Section 7) |
| delivered data, or a blob not checked against the versioned hash, that does not match | no change: every held announcement stays held |

No condition here is an error at the scanner:
`announce()` is permissionless, so a scanner that raised on a malformed announcement could be stopped by anyone who published one.

### 10. How the blob form meets ERC-PPPP Section 3, item 6, and Section 9

1. **Retention.**
   Consensus clients serve a blob for at least 4096 epochs, about 18 days.
   After that it is kept only by whoever chose to keep it:
   archives, the sender (Section 5, item 5) and the recipient (Section 6).
   The announcement itself, with `epk`, `versioned_hash`, `index`, the address and the view tag, stays in the event log as chain history.
2. **Authentication.**
   Delivered `epk || ct` authenticates against the held announcement's `stealthAddress`:
   `ss_3` binds `epk` and `ct`, so data other than what the sender used fails ERC-KKKK Section 6's address check (ERC-PPPP Section 7).
   A blob also authenticates against its versioned hash, which the block committed to.
   Neither needs trust in whoever delivers it.
3. **Exposure.**
   The blob form shows what the calldata form shows: the address, `epk`, the view tag and the timing.
   It also shows the blob's versioned hash and the index,
   the account that sent the blob's transaction and the blob fee it paid,
   and which ciphertexts and other data share the blob.
   A calldata form announced again later carries the same `epk` and address, which links the two and shows a second delivery.
   A scanner that obtains the blob of every blob-form announcement it scans shows a blob server only that it scans the blob form.
   One that fetches a single blob, for example after a sender's message, shows interest in that blob.
4. **Recovery after pruning** (ERC-PPPP Section 3, item 6): Section 7.

## Rationale

### Why a delivery mechanism, not a key source or a new schemeId

The blob changes where `ct` is and nothing about what it is.
A new `schemeId` for blob openings would make them different payments from ERC-8441's,
with their own registrations, and would split a recipient's channels across two key sources.
Carrying blob openings under `schemeId` 5 would make `schemeId` 5's scanners hold ERC-8441's tracking keys,
where `schemeId` 5 holds no keys and assumes the channel key exists (ERC-WWWW).
As a second form of the same payment, the blob form needs no new key, registration or channel,
and its calldata form is always available as a fallback for the same payment.

### Why the same payment, under the same domain separators

If the blob form had its own payment secret, for example under its own domain separator,
announcing it again in calldata would be a different payment to a different address,
and the recipient could not recover the original from it.
With the same secret, re-delivery is ERC-PPPP Section 7's replay,
and a wallet implements one key exchange for both forms.
VB-02 shows the address a blob-only separator would pay.

### Why the view tag still needs the ciphertext

A view tag computed from the ECDH secret alone would let a scanner skip the blobs of announcements whose tag does not match.
It would also let an adversary that solves discrete logarithms compute every recipient's tag for every announcement,
and cut each payment's candidate recipients to about 1 in 256 from the log alone,
where ERC-8441's tag, a function of `ss_3`, tells such an adversary nothing.
It would also make the blob form a different payment from its calldata form.
So a scanner reads every blob-form ciphertext, which is the bandwidth the calldata form already costs it.

### Why field elements, byte 0 zero, and a two-byte index

A blob is a sequence of field elements, each below a modulus that is not a power of two.
Writing 31 bytes after a zero byte keeps every field element in range with no reduction and no encoding to undo,
and aligning a ciphertext to field elements means a reader never splits one.
32 bytes per field element, or the zero byte last, puts a field element out of range (VB-01).
An index in field elements fits two bytes for any blob, and lets a ciphertext sit anywhere in a blob shared with other data.

### Why the same block

A scanner has to know where to look.
With the blob in the announcement's block, it fetches that block's blobs and finds the one whose versioned hash the announcement names,
and the blob is retrievable for as long as the announcement is recent.
A blob in another block could be anywhere, and an announcement could name a blob that was never published.
With the blob in the announcing transaction itself, the transaction's own blob versioned hashes name it,
and a contract could check it with the `BLOBHASH` opcode.

### Why an unresolved announcement reports nothing, and wrong data leaves it held

A scanner without the ciphertext cannot tell a payment to its recipient from anyone else's.
Reporting the announcement would report others' payments,
and skipping it would lose the recipient's.
If data that fails to authenticate resolved an announcement as a skip,
anyone could cancel a recipient's recovery by delivering wrong data first,
so only a match, or a blob checked against the versioned hash, resolves one.

### Cost

These are Prague figures, measured by the same harness and against the same announcer as ERC-WWWW's (ERC-WWWW, Cost).
The blob-form rows use the harness's real `schemeId` 3 opening with `ct` replaced by a placeholder versioned hash and index 0;
the gas depends on the bytes announced, not on what they commit to.

| schemeId | `ephemeralPubKey` + `metadata` | calldata | gas | pricing rule | vs classical |
|---|---|---|---|---|---|
| 1 (classical) | 34 B | 292 B | 28313 | standard | 1.00x |
| 3 (calldata form) | 1602 B | 1860 B | 88170 | EIP-7623 floor | 3.11x |
| 3 (blob form) | 68 B | 324 B | 29169 | standard | 1.03x |
| 3 (blob form with token metadata) | 124 B | 356 B | 30001 | standard | 1.06x |

The announcement's gas falls by about two thirds, and leaves the calldata floor.
The blob is paid for separately, in blob gas:
<!-- gas-external: EIP-4844 GAS_PER_BLOB, priced by the blob fee market and not measured here -->
EIP-4844 charges 131072 blob gas per blob at the blob base fee, which moves with demand for blobs,
so an opening pays 1/80 of that when 80 openings share a blob, and all of it when it is alone.
This repository does not measure it.
The total therefore depends on the blob fee market and on how many ciphertexts share a blob.

## Backwards Compatibility

This ERC needs no consensus change, no new opcode and no new contract.
It uses EIP-4844 blobs as EIP-4844 specifies them, and the canonical ERC-5564 announcer.
It changes nothing in the calldata form, in ERC-8441's keys or registration, in ERC-KKKK's channel key, or in ERC-WWWW.
A scanner that implements ERC-8441 and not this ERC skips the blob form,
which is why a sender needs the recipient's opt-in (Section 8).

## Test Cases

Conformance vectors for this ERC are in [`vectors/section-6.json`](../assets/eip-BBBB/vectors/section-6.json).
They use the opening and recipient of ERC-KKKK's V5-14,
whose ciphertext and `ss_pq` are NIST's.
Their versioned hash is a placeholder:
computing a KZG commitment needs EIP-4844's trusted setup, which neither the generator nor the reference carries.

| row | what it pins |
|---|---|
| VB-01 | the layout: 51 field elements, byte 0 zero, the 13 padding bytes, every field element below the modulus |
| VB-02 | the 67-byte blob form, and that its payment, address, view tag and channel key are the calldata form's |
| VB-03 | which form a `schemeId` 3 announcement is, by length, version and index, and that the blob form is `schemeId` 3's alone |
| VB-04 | the scanner reads `ct` at the index and matches as ERC-KKKK does; no blob in the block is a skip; an unobtainable blob is held |
| VB-05 | recovery: delivered `epk \|\| ct`, the calldata form announced again, and an archived blob each resolve a held announcement once; wrong data leaves it held |

One vector from `section-6.json`:

```
VB-02  V5-14's payment, its ct in VB-01's blob at field element 7
       ephemeralPubKey = 02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27   epk
                         010f533dab9598cc1cdb57f7e51f4bc0bdd30c9d55afe0179be2b87a27726b75     versioned hash (placeholder)
                         0007                                                                 index 7          67 B
       stealthAddress  = 6b22737460657d298afef09fcd8a714fa65f6150     metadata = b0
       ss_3            = 7347651b1db71d68bf911711196d441d335d2398bb38d015b6c3f0d1bfe01a75     as V5-14
       k_pairwise      = 6b0926bd189d47959999305bedb434d284ee715af660c91df50a80af0503eb36     as V5-14
```

## Security Considerations

### Seed recovery ends when the blob is pruned

For a payment in the calldata form, a recipient's seed and the chain recompute everything it needs to spend.
For a payment in the blob form they do so only while the blob is retrievable:
after that, `ss_3`, and with it the stealth key and the channel, need `ct` from someone who kept it.
A recipient that restores from its seed alone, after the window, finds its blob-form payments unresolved (Section 7),
and spends them only once the sender, an archive or its own backup supplies the ciphertext.
This is why Section 6 asks a recipient to keep each matched payment's `ct` or `ss_3`,
and why opting in is the recipient's decision (Section 8).

### A recipient offline past the window

A recipient whose scanner was offline for longer than the blob's retention cannot tell which blob-form announcements in the gap are its own,
because the view tag needs `ct`.
It holds every one of them,
and learns of its payments only when the ciphertexts are delivered,
or by fetching every blob in the gap from an archive, which shows the archive nothing about which it wanted.
A sender learns that a recipient missed a payment only off chain.
Asking the sender to deliver again, or to announce again in the calldata form, is ERC-KKKK's re-delivery (ERC-KKKK, Rationale).

### Announcements naming no blob, and held-announcement cost

Anyone can publish a blob-form announcement, cheaply.
While the window is open, one naming a blob not in its block is a skip, after one lookup of the block's blobs.
Once the window has passed, a scanner cannot tell such an announcement from a real one,
and holds it: about a hundred bytes of public data, and one comparison of `epk` for each delivered `epk || ct`.
A scanner MAY bound what it holds, for example by dropping the oldest,
at the cost of no longer resolving what it dropped from delivered data alone (Section 7).

### What the blob shows

The blob form hides nothing the calldata form shows, and adds the blob transaction:
its sender's account, its blob fee, and the other data in the blob.
A sender that sends its own blob transaction links its account to the payment's announcement,
as a sender that sends its own announcement already does.
Openings from several senders in one blob show that they were collected together.

### KEM anonymity and strength

The blob form changes nothing that ERC-KKKK's security rests on:
the ciphertext, the combiner and the address check are the calldata form's.
ERC-KKKK's Security Considerations apply unchanged, including that ML-KEM-1024 is assumed anonymous under chosen-ciphertext attack (ANO-CCA).
A blob is public, and so is the ciphertext in calldata.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
