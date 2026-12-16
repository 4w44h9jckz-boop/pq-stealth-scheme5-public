---
eip: KKKK
title: Pairwise channel keys from ERC-8441 payments
description: A key-source profile under which every ERC-8441 schemeId 3 payment also opens a pairwise channel
author: namnc (@namnc)
discussions-to: <ethereum-magicians thread, to be opened>
status: Draft
type: Standards Track
category: ERC
created: 2026-12-16
requires: 5564, 6538, 8441, PPPP
---

## Abstract

[ERC-PPPP](./eip-PPPP.md) specifies a pairwise channel and leaves the key exchange to key-source profiles.
This ERC specifies one, for [ERC-8441](./eip-8441.md)'s `schemeId` 3.
Under it, every ERC-8441 payment also opens a channel:
both parties derive the channel key from the same hybrid secp256k1 and ML-KEM-1024 exchange as the payment's secret,
under a different domain separator.
The announcement is unchanged, and nothing on chain marks a payment as an opening.
As long as ML-KEM-1024 holds, an adversary who later gains a quantum computer
still cannot derive the channel key from the announcement log.

## Motivation

An ERC-8441 payment already performs a hybrid key exchange with its recipient.
Deriving a channel key from the same exchange gives the payer and the recipient a channel
without a second public-key operation, a second ciphertext, or a second registration.
A payer that will pay the same recipient again can then use a usage profile such as [ERC-WWWW](./eip-WWWW.md)'s,
whose later payments announce one byte instead of 1601.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

### 1. Notation

The notation is ERC-PPPP's and ERC-WWWW's Section 1, and:

- `SHA3-256` is SHA3-256 (FIPS 202).
- `ECDH(k, P).x` is the 32-byte big-endian x-coordinate of `k·P` on secp256k1.
- Points use the compressed encoding of Standards for Efficient Cryptography 1 (SEC1): 33 bytes with tag `0x02` or `0x03`.
- `H(ss)`, `view_tag(ss)` and `address(·)` are as defined in ERC-WWWW Section 1, which takes them from ERC-8441.

### 2. Overview

Under this profile, every ERC-8441 payment opens a channel.
The sender makes an ordinary `schemeId` 3 payment,
and both parties also derive `k_pairwise` from the same six inputs as its payment secret,
under a different domain separator.
The sender is the channel's initiator and the recipient its responder (ERC-PPPP Section 2).
Nothing is added to the announcement,
and nothing on chain marks a `schemeId` 3 payment as an opening.

[ERC-BBBB](./eip-BBBB.md) specifies a second form of the same announcement, which carries `ct` in an EIP-4844 blob.
It is the same payment, under the same keys and the same combiner, and opens the same channel.

This document restates the parts of ERC-8441 the profile depends on.
ERC-8441 is normative for them; the restatement fixes the version this profile was written against,
ERC-8441 at ML-KEM-1024.

### 3. Keys

ML-KEM-1024 is as specified in FIPS 203:

- Key generation starts from the 64-byte seed `(d, z)`: `(ek, dk) = ML-KEM.KeyGen_internal(d, z)` (FIPS 203 Algorithm 16).
- Encapsulation is FIPS 203 `ML-KEM.Encaps(ek)` (Algorithm 20).
The deterministic `ML-KEM.Encaps_internal(ek, m)` (Algorithm 17) is used only in the test vectors (Test Cases).
- Decapsulation is FIPS 203 `ML-KEM.Decaps(dk, ct)`, or `ML-KEM.Decaps_internal` on a `dk` expanded from `(d, z)`.
ML-KEM rejects implicitly:
a well-formed ciphertext that was not intended for `dk` decapsulates to a pseudorandom value, not to an error.

The recipient's keys are its ERC-8441 keys, registered under `schemeId` 3:

```
seed     = spending_seed(32) || viewing_ec_seed(32) || kem_seed(64)       key generation, 128 B
kem_seed = d(32) || z(32)
meta     = spending_pk(33) || viewing_pk_ec(33) || ek(1568)               registerKeys(3, meta), 1634 B
tracking = viewing_ec(32) || d(32) || z(32)                               96 B
```

`spending_pk` is the responder's spending key that ERC-WWWW's channels pay to (ERC-WWWW Section 2).
Key generation, the meta-address checks and the tracking key are ERC-8441's,
including its rules that the three seed components are independent
and that key generation fails if `spending_seed` equals `viewing_ec_seed`, `d` or `z`.
A recipient using this profile with ERC-WWWW registers `registerKeys(5, entry)` with an entry listing 3 (ERC-WWWW Section 3),
and has no `schemeId` 5 keys.
With [ERC-DDDD](./eip-DDDD.md), the recipient may instead publish `meta` in a KEYS record of the descriptor its `schemeId` 5 entry commits to,
and a sender that reads the descriptor encapsulates to those keys (ERC-DDDD Section 6).
They are the same keys, under the same checks;
in this document "registered" means registered under `schemeId` 3 or published in such a record.

### 4. Combiner

```
hybrid_combine(DS, ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek)
    = SHA3-256(DS || ss_ec || ss_pq || epk || ct || viewing_pk_ec || ek)               32 B

ss_3       = hybrid_combine("pq-stealth/hybrid-payment/v1", ...)      ERC-8441's payment secret
k_pairwise = hybrid_combine("pq-stealth/pairwise/v1", ...)            this profile's channel key
```

Both calls take the same six inputs.

1. `ss_ec` MUST be the 32-byte x-coordinate alone.
2. `epk` and `viewing_pk_ec` MUST be their 33-byte compressed encodings.
`ct` MUST be the 1568-byte ML-KEM ciphertext as announced,
and `ek` the 1568-byte encapsulation key as registered.
3. The input order MUST be exactly as shown,
with `DS` first,
and the output MUST be the full 32-byte digest.

Every field has a fixed length, so plain concatenation encodes the inputs unambiguously.

The combiner is ERC-8441's,
and has the shape of `KeyCombineCCA_H` in National Institute of Standards and Technology (NIST) Special Publication (SP) 800-227 §4.6.3 (an instance of Eq. (15)):

| SP 800-227 input | here | role |
|---|---|---|
| `K1`, `K2` | `ss_ec`, `ss_pq` | the two shared secrets |
| `c1` | `epk` | the ECDH "ciphertext": the sender's ephemeral public key |
| `c2` | `ct` | the ML-KEM ciphertext |
| `ek1` | `viewing_pk_ec` | the ECDH "encapsulation key": the recipient's viewing key |
| `ek2` | `ek` | the ML-KEM encapsulation key |
| `domain_sep` | `DS` | names the output |

It departs from the exact shape in three ways:
`DS` comes first rather than last;
the inputs are concatenated rather than given as a list,
which SP 800-227 §4.6.2 allows when the encoding is unambiguous;
and it is a bare hash, not SP 800-56C's one-step key derivation function (KDF), which prefixes a 32-bit counter.
With the hash modelled as a random oracle,
hashing both shared secrets together with both ciphertexts yields a KEM that is indistinguishable under adaptive chosen-ciphertext attack (IND-CCA)
if either component KEM is IND-CCA,
and the two domain separators make `ss_3` and `k_pairwise` independent outputs of it.

### 5. Opening, sender

The sender pays as ERC-8441 specifies:

```
esk, epk    <- a fresh secp256k1 key pair, drawn from a CSPRNG
ss_ec       = ECDH(esk, viewing_pk_ec).x                                      32 B
(ct, ss_pq) = ML-KEM-1024.Encaps(ek)                                1568 B / 32 B
ss_3        = hybrid_combine("pq-stealth/hybrid-payment/v1",
                             ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek)        32 B
announce(3, address(ss_3), epk || ct, view_tag(ss_3)); pay the address
```

and also computes

```
k_pairwise  = hybrid_combine("pq-stealth/pairwise/v1",
                             ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek)        32 B
```

It keeps the channel `k_pairwise`, with the recipient's `spending_pk`, if it may send on it (ERC-PPPP Section 5).
Each opening needs a fresh `esk` and fresh encapsulation randomness, as ERC-8441 requires.
If `H(ss_3)` fails, the sender discards both and draws again, as ERC-8441 does.

A sender that keeps the channel SHOULD keep the opening's `epk || ct`, 1601 bytes, with it,
so that it can deliver the opening again (ERC-PPPP Section 7).
They are public, and keeping them exposes nothing beyond the channel key the sender already holds.

### 6. Opening, scanner

The scanner matches the `schemeId` 3 announcement as ERC-8441 specifies:

```
epk        <- ephemeralPubKey[0..33];  ct <- ephemeralPubKey[33..1601]
ss_ec      <- ECDH(viewing_ec, epk).x
ss_pq      <- ML-KEM-1024.Decaps(dk, ct)                 dk expanded from (d, z)
ss_3       <- hybrid_combine("pq-stealth/hybrid-payment/v1",
                             ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek)
if view_tag(ss_3) != metadata[0]:                skip
if address(spending_pk + H(ss_3)·G) != stealthAddress:  skip
match (stealthAddress, ss_3), counter 0
```

and on a match also computes `k_pairwise` as in Section 5 and opens the channel (ERC-PPPP Section 6).
It reports the payment once, as ERC-8441 requires, and never again for a replay of the same opening (ERC-PPPP Section 7).
The combiner takes `viewing_pk_ec` and `ek` from the registered meta-address.
Before scanning, a scanner SHOULD recompute `viewing_ec·G` and `ek` from the tracking key
and compare them with the registered values.
Otherwise a corrupted tracking key fails silently, and opens no channel.
The view tag and the address are those of `ss_3`, not of `k_pairwise`,
so the match is exactly ERC-8441's, and adds one hash per matched payment.
For an announcement in ERC-BBBB's blob form, `ct` comes from the blob the announcement names (ERC-BBBB Section 6),
and the match is as above.

### 7. Wire format

An opening is an ERC-8441 announcement, unchanged:
`announce(3, address(ss_3), epk || ct, view_tag(ss_3))`, with a 1601-byte `ephemeralPubKey`.
In ERC-BBBB's blob form it is `announce(3, address(ss_3), epk || versioned_hash || u16be(index), view_tag(ss_3))`,
with a 67-byte `ephemeralPubKey` and `ct` in a blob (ERC-BBBB Section 4).
The `schemeId` 3 payment occupies counter 0 of the channel,
so a usage profile's streams start at counter 1 (ERC-PPPP Section 4).

### 8. How the profile meets ERC-PPPP Section 3

1. **Output.** `k_pairwise` is a 32-byte digest.
   Both parties also obtain the responder's `spending_pk`, the first field of the `schemeId` 3 meta-address.
2. **Opening on authentication only.** A channel is opened only after ERC-8441's view tag and address checks pass.
A ciphertext addressed to someone else decapsulates without error, and opens nothing.
3. **Domain separation.** `ss_3` and `k_pairwise` are outputs of one hash under different domain separators,
so neither gives the other.
Disclosing one payment's `ss_3`, for example to show an auditor that payment, does not disclose the channel.
4. **Freshness.** A fresh `esk` and fresh encapsulation randomness give a fresh `(epk, ct, ss_pq)`, and with it a fresh key.
The same `epk || ct` gives the same key.
5. **Recoverability.** The scanner needs only its tracking key, its meta-address and the announcement.
6. **Availability.** In the calldata form, `epk || ct` is in the announcement's calldata and in the `Announcement` event,
which stay retrievable for as long as the chain's history is.
In ERC-BBBB's blob form, `ct` is in a blob, which consensus clients serve for about 18 days.
ERC-BBBB Section 7 specifies how a responder obtains it after that and how it authenticates what it obtains,
and ERC-BBBB Section 10 states the rest of ERC-PPPP Section 9.
7. **Strength.** `k_pairwise` stays secret as long as either ML-KEM-1024 or secp256k1 ECDH does (Security Considerations).
8. **Authentication.** The opening authenticates the responder to the initiator, and nothing about the initiator to the responder.
   The initiator encapsulated to the responder's registered keys,
   so only the responder, or a holder of its tracking key, can derive `k_pairwise`.
   The responder learns only that the opening's sender holds `k_pairwise`: no key, account or registration of the initiator's.
   A usage profile that pays the initiator needs the initiator's key delivered under the channel,
   as [ERC-WWWW](./eip-WWWW.md)'s reply stream does with an [ERC-NNNN](./eip-NNNN.md) reply-key note.

## Rationale

### Why every schemeId 3 payment opens a channel, with no signal on chain

An opening that had to be marked, by a flag or a separate `schemeId`,
would show observers which payments start a channel,
and would make a sender choose between a plain payment and an opening before it knew whether it would pay again.
Deriving the channel key from every `schemeId` 3 payment costs a scanner one hash per payment it matched,
costs a sender one hash per payment,
and leaves the announcement byte for byte ERC-8441's.
A sender that implements only ERC-8441 interoperates unchanged: its payments open channels it never uses.
The cost is that a scanner opens a channel per matched payment,
including payments from senders that never send on the channel (Security Considerations).

### Why a hybrid, and why ERC-8441's primitives

ML-KEM is new, and so are its implementations.
With the ECDH half, recovering `k_pairwise` needs both secrets.
Against a classical adversary the channel is as hard to open as today's ECDH,
and against a quantum adversary as hard as ML-KEM-1024 alone.
Taking the key from the same exchange as the payment adds no public-key operation on either side,
and only the domain separator of the combiner differs from ERC-8441's,
so a wallet implements the exchange once.

### A profile for schemeId 1

A profile for `schemeId` 1 could take `k_pairwise` from ERC-5564's ECDH secret under its own domain separator.
Its channels would be classical: a quantum adversary who solves the discrete logarithm of the viewing key opens every one of them.
This ERC does not specify it.

### Ciphertext transport, re-delivery and key rotation

This section is not normative.

**Blobs.** Moving the ML-KEM ciphertext out of calldata, for example into an EIP-4844 blob,
and moving to a channel both reduce what a payment publishes,
but they act on different things.
A channel removes the ciphertext from every payment after the first to the same recipient.
A blob makes the ciphertext of each opening cheaper to carry,
and is the larger saving for payments to recipients who are paid once.
The two compose, and [ERC-BBBB](./eip-BBBB.md) specifies the blob form of this profile's opening:
the same payment and the same channel, with `ct` in a blob and the usage profiles unchanged.
It is a second form rather than this profile's only one,
because a blob is pruned by consensus clients after about 18 days (4096 epochs),
and a channel concentrates what is lost when an opening is:
the opening's own payment and every message on its channel stay unusable until the opening's data is recovered.
So the blob form needs the recipient's opt-in, and specifies recovery (ERC-BBBB Sections 7 and 8),
which is what ERC-PPPP Section 3, item 6 requires.
Calldata and event logs are not permanent either:
under [EIP-4444](./eip-4444.md), execution clients may stop serving old history,
and clients have begun to let operators drop the history from before the Merge.
The difference is the length of the window and who keeps the data after it, not permanence.

**A recipient offline past the window.**
Suppose an opening's `ct` is in a blob, in ERC-BBBB's blob form,
and the recipient was offline for longer than the blob's retention.
Under `schemeId` 3 the view tag is a function of `ss_3`, which needs `ct`,
so without the blob the recipient cannot tell which announcements in the gap are its own;
the announcement log alone tells it nothing.
It learns of a payment only off chain, or by fetching every blob-carried opening in the gap from an archive,
which reveals nothing about which ones it wanted.
To recover a specific opening it needs the data again (ERC-PPPP Section 7).
ERC-BBBB Section 7 makes these paths normative for the blob form:

- The sender sends `epk || ct` off chain.
This is the cheapest path, and needs only a channel between the two parties, such as the one the payment was arranged over.
- The sender announces the same opening again.
This works because a replay is idempotent for a scanner that holds the channel and opens it for one that does not (ERC-PPPP Section 7),
but it links the two announcements, which carry the same `epk` and `stealthAddress`,
and shows observers that the opening was delivered twice.
- Anyone who kept the data delivers it.
The recipient needs no trust in the deliverer:
it decapsulates, recomputes `ss_3`, and compares the address with the `stealthAddress` that the original announcement logged.
A blob's data can also be checked against the versioned hash its transaction committed to.
- A new opening does not help:
the old payment's stealth key needs the old payment secret.

This is why a sender keeps the opening's `epk || ct` (Section 5).
Keeping the 64 bytes of randomness `esk || m` instead would be smaller,
but rebuilding `ct` from `m` needs `ML-KEM.Encaps_internal`,
which FIPS 203 says should not be made available to applications other than for testing.
A scanner that recovers an opening late rescans the channel's messages since the opening, in order (ERC-PPPP Section 7).

**Viewing-key rotation and delegation.**
`k_pairwise` depends only on the opening,
so a recipient who registers new `schemeId` 3 keys keeps every open channel:
new openings use the new keys, and existing channels continue under their existing keys.
The converse is that rotating keys does not end what a delegated scanner already holds (Security Considerations).
A channel can be delegated on its own by handing over `k_pairwise` and what its usage profiles need,
which lets a watcher follow that channel and no others (ERC-PPPP, Security Considerations).

## Backwards Compatibility

This ERC needs no consensus change, no new opcode and no new contract.
It changes nothing in an ERC-8441 announcement, registration, match or spend.
An ERC-8441 sender or scanner that does not implement this ERC interoperates with one that does:
its payments open channels it never uses, and its scans ignore the channel key.

## Test Cases

Conformance vectors for this ERC are in [`vectors/section-4.json`](../assets/eip-KKKK/vectors/section-4.json).
Each row states the requirement it pins, its inputs and the expected output,
and, where a mistake is likely, the wrong output it distinguishes.

| row | what it pins |
|---|---|
| V5-10 | the recipient's keys, deterministic in the seed, with NIST's `ek` |
| V5-11, V5-12, V5-12a to V5-12c | the channel key: its domain separator, its input order, and that `ct`, `viewing_pk_ec` and `epk` are each bound |
| V5-13 | the opening is ERC-8441's announcement, unchanged, and its channel key is not its payment secret |
| V5-14, V5-15 | the announced address decides an opening, and a view-tag mismatch or implicit rejection opens nothing |
| V5-16 | a replayed opening opens one channel and reports no second payment, and delivers the channel again to a scanner that missed it |

ML-KEM-1024 values come from NIST's Automated Cryptographic Validation Protocol (ACVP) test data for FIPS 203,
and each row that uses one names its ACVP test case.
Every other value follows from this document.

- **Encapsulation is pinned through `Encaps_internal`.**
The rows fix `m` and use `ML-KEM.Encaps_internal(ek, m)`,
so they pin `ct`, `ss_pq`, `ss_3` and the channel key.
A sender using `ML-KEM.Encaps(ek)` opens different,
equally valid channels.
Every scanner-side vector applies to it unchanged.
- **ML-KEM's edge cases are NIST's own.**
V5-15 takes an ACVP `modified ciphertext` case,
so implicit rejection is checked against NIST's expected value,
and V5-14 and V5-16 a `valid decapsulation` case.
ACVP gives those keys only in expanded form,
so the rows also give `ss_pq` for an implementation that holds keys as `(d, z)` seeds.

V5-12's channel key is the one ERC-PPPP's and ERC-WWWW's rows start from.

## Security Considerations

### A channel is no stronger than its opening

Under this profile, a quantum adversary can compute `ss_ec` for every opening and every registered viewing key,
so `k_pairwise` relies entirely on `ss_pq`,
which relies on ML-KEM-1024's IND-CCA security and the combiner of Section 4.
Conversely, if ML-KEM-1024 is broken classically, `ss_ec` keeps `k_pairwise` secret from a classical adversary.
Breaking one opening opens every message on its channel, past and future,
while breaking one ERC-8441 payment without a channel opens one payment (ERC-PPPP, Security Considerations).

### KEM anonymity is assumed

The ERC-6538 registry gives an adversary every candidate encapsulation key.
If an ML-KEM-1024 ciphertext revealed which `ek` it was intended for,
every opening, and with it every channel, could be linked to its recipient without decrypting anything.
This profile therefore assumes that ML-KEM-1024 is ANO-CCA
(anonymous under chosen-ciphertext attack) as well as IND-CCA,
as ERC-8441 does and for the reasons it gives.
FIPS 203 does not claim anonymity.

### Unmarked openings

Every `schemeId` 3 payment opens a channel and none is marked,
so an observer cannot tell which `schemeId` 3 payments opened channels that carry messages.

### Delegated scanning

A scanning service given the tracking key matches every `schemeId` 3 payment,
so it derives every channel key and sees every message to the recipient on those channels, with its timing and count.
That includes every future message on channels opened while it held the key:
replacing the tracking key stops it from opening new channels, not from following existing ones,
which end only when every sender opens a new channel.
What it can do with a channel key is each usage profile's to state (ERC-WWWW, Security Considerations).

### Channel flooding

Every matched payment opens a channel,
so anyone can make a recipient open a channel at the cost of one `schemeId` 3 payment (ERC-PPPP, Security Considerations).
A `schemeId` 3 announcement that does not match costs a scanner what ERC-8441 already costs it, and opens nothing.

### Sender randomness

The openings of a sender rely on its random number generator, as ERC-8441's payments do.

### Downgrade

A recipient registered under `schemeId` 1 as well as `schemeId` 3
can be paid under `schemeId` 1 by any sender,
and that payment has no post-quantum announcement privacy and opens no channel under this profile.
ERC-8441's rules on scheme selection apply to openings.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
