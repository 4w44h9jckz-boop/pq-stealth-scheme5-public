---
eip: WWWW
title: Stealth address channels
description: ERC-5564 schemeId 5, one-byte memos on a pairwise channel opened by a base scheme's payment, with a profile for ERC-8441's schemeId 3
author: namnc (@namnc)
discussions-to: <ethereum-magicians thread, to be opened>
status: Draft
type: Standards Track
category: ERC
created: 2026-11-01
requires: 5564, 6538, 8441
---

## Abstract

[ERC-5564](./eip-5564.md) defines stealth addresses and a `schemeId` namespace.
In each of its schemes, every announcement carries the material a recipient needs to find the payment:
an ephemeral public key under `schemeId` 1,
and under [ERC-8441](./eip-8441.md)'s `schemeId` 3 a hybrid secp256k1 and ML-KEM-1024 encapsulation of about 1.6 kB.
This ERC specifies `schemeId` 5, a pairwise channel.
Once a sender and a recipient share a 32-byte channel key,
each later payment between them, a memo, announces only ERC-5564's one-byte view tag,
and costs less gas than a classical announcement.

The channel does not specify how the key is agreed.
A payment under another scheme, the base scheme, opens the channel,
and a profile specifies how both parties derive the channel key from that payment.
Section 2.1 lists what a profile has to guarantee.
This ERC specifies one profile, for `schemeId` 3:
every ERC-8441 payment opens a channel, its announcement is unchanged,
and the channel key comes from the same hybrid key exchange under its own domain separator.
As long as ML-KEM-1024 holds, an adversary who later gains a quantum computer
still cannot tell from the announcement log who received any payment on such a channel.

The scheme protects the announcement layer only.
Each stealth address is still an ordinary externally owned account (EOA) controlled by a secp256k1 key,
so spending stays vulnerable to a quantum attacker.
It uses the deployed ERC-5564 announcer and [ERC-6538](./eip-6538.md) registry as they are,
with no protocol change and no new contract.
In exchange, the sender and the recipient each keep a channel key and a counter per channel.

| | `schemeId` 5 with the `schemeId` 3 profile |
|---|---|
| opening | an ERC-8441 payment, unchanged: 1602 B, once per channel |
| later payments | a memo: 1 B, the view tag |
| channel key | from ERC-8441's hybrid ML-KEM-1024 and secp256k1 ECDH exchange, under its own domain separator |
| registration | ERC-8441's 1634 B meta-address under `schemeId` 3, and a 1 B entry under `schemeId` 5 |
| spending | secp256k1 Elliptic Curve Digital Signature Algorithm (ECDSA) from a plain EOA |

## Motivation

As defined in ERC-5564, stealth-address announcements are public, permanent, and centralized in one contract.
ERC-8441 moves the announcement layer to a post-quantum key-encapsulation mechanism (KEM).
Each of its announcements carries a 1568-byte ML-KEM ciphertext
and costs about 3.1 times the gas of a classical announcement.

Many payments go to a recipient the sender has paid before, e.g., salaries, subscriptions or regular suppliers.
For these payments the key exchange does not need to be repeated.
After one exchange both parties share a secret,
and each later payment can derive its stealth address from that secret and a counter.
Its announcement then carries only the one-byte view tag.

The channel needs only the shared secret, not the way it was agreed,
so this ERC separates the two.
The memo layer is specified once, for any base scheme that can give both parties a key.
The key agreement is a profile of a base scheme.
For `schemeId` 3 the profile adds nothing to the wire:
the first payment to a recipient is an ordinary ERC-8441 payment,
and it also opens the channel.
A profile can be written later for another base scheme,
for example one that carries its ciphertext outside calldata,
without changing the memo layer or the scanners that implement it.

On the other hand, both parties have to keep state, a channel has no forward secrecy,
and an observer can tell memos from other announcements.
A sender that cannot keep state pays under the base scheme alone.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

### 1. Common definitions

Notation:

- `a || b` is byte concatenation, and `x[i..j]` is bytes `i` (inclusive) to `j` (exclusive) of `x`.
- `u256be(b)` reads 32 bytes as an unsigned integer, most significant byte first.
`u128be(i)` is the integer `i` as 16 bytes, most significant byte first.
- `n` is the order of the secp256k1 group and `G` is its generator.
A valid scalar is an integer `k` with `0 < k < n`.
A secp256k1 private scalar MUST be encoded as a 32-byte big-endian integer in this range.
- Points use the compressed encoding of Standards for Efficient Cryptography 1 (SEC1): 33 bytes with tag `0x02` or `0x03`,
whereas `uncompressed(P)` is the 65-byte SEC1 form `0x04 || x || y`.
- `ECDH(k, P).x` is the 32-byte big-endian x-coordinate of `k·P`.
- `SHA256` is SHA-256 as specified in Federal Information Processing Standard (FIPS) 180-4,
and `SHA3-256` is SHA3-256 (FIPS 202)
while `keccak256` is Ethereum's original Keccak-256.
- Domain separators are ASCII strings used as written, with no length prefix and no terminator.

**Offset and view tag.** From a 32-byte payment secret `ss`:

```
base = SHA256("pq-stealth/offset/v1" || ss)
if 0 < u256be(base) < n:  H(ss) = u256be(base)
else:                     fail

view_tag(ss) = SHA256("pq-stealth/view-tag/v1" || ss)[0..1]                   1 B
```

Sender and recipient MUST both run exactly this procedure.
An implementation MUST NOT reduce `base` mod `n` or derive another candidate.
On failure, the sender does not use that payment secret (Sections 2.4 and 3.3),
and a scanner skips the announcement (Section 2.8).
As `base` is out of range with probability below 2^-127,
test vectors reach the failure by supplying `base` directly (Test Cases).

The stealth key pair and its address keep ERC-5564's structure:

```
stealth_pk          = spending_pk + H(ss)·G
stealth_sk          = (spending_sk + H(ss)) mod n
address(stealth_pk) = keccak256(uncompressed(stealth_pk)[1..65])[12..32]
```

These definitions are ERC-8441's, and differ from ERC-5564's `schemeId` 1 in four ways:

1. The hashed secret is a payment secret (Sections 2.2 and 3.2), not the ECDH shared point.
2. ERC-5564's hash function `h` is made explicit SHA-256 under the domain separator `"pq-stealth/offset/v1"`.
3. ERC-5564 takes the view tag from the first byte of the digest that also becomes the scalar.
Here the view tag is a separate digest under its own domain separator.
4. ERC-5564 uses the digest as the scalar with no range check.
Here the range check above yields a valid scalar or fails.

### 2. The channel

A channel is shared by one sender and one recipient.
It is opened by one payment under a base scheme, the opening,
from which both parties derive the channel key `k_pairwise` according to the base scheme's profile (Section 2.1).
The opening is the payment at counter 0,
and is announced, matched and spent under the base scheme's own rules.
Each later payment on the channel, a memo, uses the next counter
and is announced under `schemeId` 5 with only its view tag.
Spending stays secp256k1 ECDSA on an ordinary EOA,
so it needs no new verifier and no consensus change.

```
opening, counter 0, under the base scheme b:
  sender    : pay the recipient under b; derive k_pairwise from the payment     (profile of b)
  scanner   : match the payment under b's rules; derive k_pairwise; open the channel

memo, counter i = 1, 2, ...:
  sender    : announce(5, address(ss_i), empty, view_tag(ss_i)); pay the address
  scanner   : for each open channel, compare the view tag, then the address,
              of ss_c for each counter c in the channel's window              (Section 2.5)

where ss_i = SHA256("pq-stealth/pairwise-payment/v1" || k_pairwise || u128be(i))
recipient : stealth_sk = (spending_sk + H(ss_i)) mod n
```

#### 2.1 Channel key and profiles

A channel is the pair `(k_pairwise, spending_pk)`:
a 32-byte channel key, and the secp256k1 spending public key of the recipient under the base scheme.
A profile specifies, for one base scheme `b`,
how a sender derives `k_pairwise` when it pays under `b`,
and how a scanner derives it when it matches that payment.
A profile MUST satisfy the following:

1. **Output.** Both parties obtain the same 32-byte `k_pairwise`, and the recipient's `spending_pk` under `b`.
2. **Opening on a match only.** A scanner derives a channel only from a payment it has matched under `b`'s own rules,
which compare the announced `stealthAddress`.
It MUST NOT open a channel from a payment it has not matched,
for example because a decapsulation or a view tag succeeded.
3. **Domain separation.** `k_pairwise` and the payment secret of the opening under `b` MUST NOT be derivable from one another.
4. **Freshness.** Two openings made with independent randomness give independent channel keys.
The same opening, announced again, gives the same channel key.
5. **Recoverability.** The recipient can recompute `k_pairwise` from its own keys and the opening's public data alone.
6. **Availability.** The opening's public data that item 5 needs MUST remain retrievable by the recipient for as long as the recipient may need to rebuild the channel.
A profile that places any of it where it can be pruned,
such as an [EIP-4844](./eip-4844.md) blob,
MUST specify how a recipient obtains it after it is pruned,
and how the recipient authenticates what it obtains.
7. **Strength.** A profile MUST state against which adversaries `k_pairwise` stays secret.
A channel is no stronger than its opening.

One opening opens at most one channel.
This ERC specifies the profile for `schemeId` 3 (Section 3).
Profiles for other base schemes can be specified by other ERCs.
A profile for a base scheme `b` MUST NOT be applied to announcements under any other `schemeId`.

#### 2.2 Payment secrets

The payment at counter `i ≥ 1` on a channel uses the payment secret

```
ss_i = SHA256("pq-stealth/pairwise-payment/v1" || k_pairwise || u128be(i))    32 B
```

and derives its stealth key pair and address from `ss_i` as in Section 1.
Counter 0 is the opening, whose payment secret is the base scheme's own.
No memo uses counter 0.

The counter is derived on both sides and MUST NOT be published.
Both parties MUST encode it exactly as `u128be`,
since a different width or byte order derives a different payment secret.

#### 2.3 Discovery

A recipient that accepts memos MUST register with ERC-6538 `registerKeys(5, entry)`,
where `entry` lists the base schemes whose channels it accepts memos on:

```
entry = b_1 || b_2 || ... || b_k              one byte per base schemeId, k ≥ 1
```

1. `entry` MUST be non-empty, and its bytes MUST be strictly increasing.
2. No byte may be 0 or 5.
3. A recipient MUST list only base schemes for which it implements the profile,
is registered under the base scheme,
and opens a channel from every matched opening (Section 2.5).

The entry carries no key.
The channel's keys are the recipient's keys under the base scheme.

A sender MUST NOT send a memo on a channel unless the recipient's `schemeId` 5 entry lists the channel's base scheme.
A sender MUST treat an empty entry as unregistered,
and MUST treat a malformed entry as unregistered, not read the part it understands.
A sender that finds no such listing pays under the base scheme instead;
every such payment opens a new channel under a profile that opens one from every payment (Section 3).
A recipient who removes a base scheme from its entry, or clears the entry,
SHOULD keep scanning its open channels for memos sent before the change.

A scanner MUST process each announcement only under the rules of the `schemeId` it carries:
memos under Section 2.5, and openings under the base scheme and its profile.

#### 2.4 Sender

From an opening the sender keeps the channel: `k_pairwise`, the recipient's `spending_pk`, and the next counter, 1.
For each memo it takes the channel's next unused counter `i`, derives `ss_i` (Section 2.2)
and `address` from it (Section 1),
calls ERC-5564 `announce(5, address, ephemeralPubKey, view_tag(ss_i))` with an empty `ephemeralPubKey`,
and pays `address`.
The `stealthAddress` argument MUST be `address`, because scanners compare against it.
The sender MAY append ERC-5564's token metadata after the view tag.

The counter is per channel.
A sender MUST use each counter of a channel at most once, in increasing order:
a repeated counter repeats the stealth address, which links the two payments on chain and merges them onto one key.
A sender MUST persist the next unused counter before it announces the payment that uses it,
so that a crash cannot lead it to reuse a counter.
A counter persisted but never announced leaves a gap, which a scanner's window absorbs (Section 2.5).
If `H(ss_i)` fails (Section 1), the sender skips counter `i` and uses `i + 1`.
A counter MUST be less than 2^128 - 1, so that the next counter still fits in 16 bytes.

A sender MAY keep more than one channel to the same recipient.
A sender that loses a channel's state, or may have, SHOULD open a new channel.
A sender SHOULD also open a new channel after a long period without payments,
since a recipient MAY stop scanning an idle channel (Section 2.6).
A sender SHOULD keep what it needs to re-deliver the opening (Section 2.6) for as long as it keeps the channel.

#### 2.5 Scanner

A scanner processes each announcement under `schemeId` 5 whose `ephemeralPubKey` is empty
and whose `metadata` is non-empty (Section 4).

**Openings.** When a scanner matches a payment under a base scheme its entry lists,
it derives `k_pairwise` under the profile, and opens the channel with `h = 0` and counter 0 matched,
unless it already holds that channel (Section 2.6).
It reports the payment once, under the base scheme, as the base scheme requires.

**Memos.** For each open channel, a scanner keeps `h`, the highest counter it has matched on the channel,
and which counters in `(h - SCAN_LOOKAHEAD, h]` it has matched.
The channel's window is every counter `c` with

```
c ≥ 1,   h - SCAN_LOOKAHEAD < c ≤ h + SCAN_LOOKAHEAD,   and c not yet matched
SCAN_LOOKAHEAD = 20
```

A memo matches a channel at counter `c` in its window if

```
view_tag(ss_c) == metadata[0]   and   address(spending_pk + H(ss_c)·G) == stealthAddress
```

and a scanner MUST NOT report a memo that matches no channel.
On a match the scanner reports the payment `(stealthAddress, ss_c)`, records `c` as matched,
and sets `h` to `c` if `c` is greater.
A scanner MUST try every counter in the window of every open channel,
and MAY try more: a larger `SCAN_LOOKAHEAD`, or counters below the window.
The counters above `h` absorb gaps the sender left (Section 2.4),
and those below `h` find memos included out of order.

The address comparison decides a match.
The one-byte view tag only lets a scanner skip the offset,
the point arithmetic and the address hash for 255 of 256 candidates.
The view tag depends only on the channel key and the counter,
so a scanner MAY derive each channel's window of view tags once
and look each memo's `metadata[0]` up in it.
A memo then costs one lookup per channel,
plus an address derivation for each window entry whose tag matches, about 1 in 256.
A scanner MAY instead derive each window's addresses in advance and look each memo's `stealthAddress` up,
which costs one lookup per memo whatever the number of channels.

`announce()` is permissionless, so anyone can replay a real announcement.
A scanner SHOULD deduplicate matches by stealth address.

#### 2.6 Channel state

**Opening.** A scanner MUST NOT open a channel it already holds.
An opening for a channel the scanner already holds is a replay:
the scanner MUST NOT report its counter-0 payment a second time,
and MUST NOT reset the channel's `h` or matched counters.
An opening for a channel the scanner does not hold opens it,
whether it is the first announcement of that opening or a later one.

**Re-delivery.** A scanner can miss an opening,
for example because it was not running while the opening's data was retrievable (Section 2.1, item 6).
Anyone holding the opening's public data can then deliver it again:
the sender, off chain or by announcing the same opening again under the base scheme,
or anyone who kept a copy.
The recipient authenticates delivered data by matching it under the base scheme against the original announcement's `stealthAddress`.
A scanner that opens a channel from an opening announced again, or delivered off chain,
MUST then scan the memos announced since the opening's first announcement, in block order, with the window of Section 2.5.
A new opening does not re-deliver an old one:
it opens a different channel, and the old opening's payment still needs the old payment secret.

**Roles.** The channel key is symmetric,
so a sender's own memos match the sender's own derivation.
A wallet that both sends and receives MUST keep the channels it opened as a sender
apart from the channels it opened as a scanner,
and MUST NOT match announcements against channels it opened as a sender.
Otherwise it reports a payment it made to a counterparty as a payment it received.
Persisted channel state SHOULD record which of the two roles it belongs to,
and an implementation MUST NOT restore it into the other role.

**Idle channels.** A scanner MAY stop deriving the window of a channel that has had no memo for a period of its choosing.
A scanner that does so MUST NOT present the channel to its user as live,
and SHOULD keep enough to resume it, such as the channel key, the spending key and `h`.
Resuming then only needs a rescan of that channel's memos since it was retired.
This ERC does not specify the period.

**Recovery.** Channel state is derivable from the chain.
A recipient who has lost it SHOULD rebuild it by scanning every opening under each base scheme it lists
and then every memo against the channels opened,
in block order, with the window of Section 2.5.
A recovering scanner MAY use a larger `SCAN_LOOKAHEAD`.

#### 2.7 Recipient

```
stealth_sk = (spending_sk + H(ss_i)) mod n
```

The recipient SHOULD check that `stealth_sk·G` gives the matched address before using the key.

A one-time key and its `ss_i` together give the master spending key:
`spending_sk = (stealth_sk - H(ss_i)) mod n`.
Implementations MUST NOT disclose both for the same payment.
A channel key gives every `ss_i` on its channel,
so implementations MUST NOT disclose a channel key together with any one-time key from that channel.

#### 2.8 Errors and skips

| condition | behaviour |
|---|---|
| `schemeId` other than 5 | not processed as a memo (Section 2.3) |
| `metadata` empty | skip |
| `ephemeralPubKey` not empty | skip |
| view tag mismatch | skip |
| `H(ss_c)` fails its range check (Section 1) | skip |
| announced `stealthAddress` differs from the derived address | skip |
| memo matching no counter in any open channel's window | skip |
| opening for a channel already open | skip, with no payment reported (Section 2.6) |
| opening matched under the base scheme, `stealthAddress` check failed | skip, and no channel is opened (Section 2.1, item 2) |
| `schemeId` 5 entry empty or malformed | the sender sends no memo (Section 2.3) |
| entry to register not strictly increasing, or containing 0 or 5 | error, at registration |
| a sender's counter would repeat or reach 2^128 - 1 | error, at the sender |

A memo that matches no window can be a payment to someone else,
a payment from a sender that skipped past the window, or a payment on a channel the scanner retired.
A scanner cannot tell these apart, so it skips the memo.

### 3. The schemeId 3 profile

Under this profile, every ERC-8441 payment opens a channel.
The sender makes an ordinary `schemeId` 3 payment,
and both parties also derive `k_pairwise` from the same six inputs as its payment secret,
under a different domain separator.
Nothing is added to the announcement,
and nothing on chain marks a `schemeId` 3 payment as an opening.

This section restates the parts of ERC-8441 the profile depends on.
ERC-8441 is normative for them; the restatement fixes the version this profile was written against,
ERC-8441 at ML-KEM-1024.

#### 3.1 Keys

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

`spending_pk` is the channel's `spending_pk` (Section 2.1).
Key generation, the meta-address checks and the tracking key are ERC-8441's,
including its rules that the three seed components are independent
and that key generation fails if `spending_seed` equals `viewing_ec_seed`, `d` or `z`.
A recipient using this profile registers `registerKeys(5, entry)` with an entry listing 3 (Section 2.3),
and has no `schemeId` 5 keys.

#### 3.2 Combiner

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

#### 3.3 Opening, sender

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

It keeps the channel `(k_pairwise, spending_pk)` with next counter 1 (Section 2.4) if it may send memos.
Each opening needs a fresh `esk` and fresh encapsulation randomness, as ERC-8441 requires.
If `H(ss_3)` fails, the sender discards both and draws again, as ERC-8441 does.

A sender that keeps the channel SHOULD keep the opening's `epk || ct`, 1601 bytes, with it,
so that it can re-deliver the opening (Section 2.6).
They are public, and keeping them exposes nothing beyond the channel key the sender already holds.

#### 3.4 Opening, scanner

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

and on a match also computes `k_pairwise` as in Section 3.3 and opens the channel (Section 2.5).
The combiner takes `viewing_pk_ec` and `ek` from the registered meta-address.
Before scanning, a scanner SHOULD recompute `viewing_ec·G` and `ek` from the tracking key
and compare them with the registered values.
Otherwise a corrupted tracking key fails silently, and opens no channel.
The view tag and the address are those of `ss_3`, not of `k_pairwise`,
so the match is exactly ERC-8441's, and adds one hash per matched payment.

#### 3.5 How the profile meets Section 2.1

1. **Output.** `k_pairwise` is a 32-byte digest, and `spending_pk` is the first field of the `schemeId` 3 meta-address.
2. **Opening on a match only.** A channel is opened only after ERC-8441's view tag and address checks pass.
A ciphertext addressed to someone else decapsulates without error, and opens nothing.
3. **Domain separation.** `ss_3` and `k_pairwise` are outputs of one hash under different domain separators,
so neither gives the other.
Disclosing one payment's `ss_3`, for example to show an auditor that payment, does not disclose the channel.
4. **Freshness.** A fresh `esk` and fresh encapsulation randomness give a fresh `(epk, ct, ss_pq)`, and with it a fresh key.
The same `epk || ct` gives the same key.
5. **Recoverability.** The scanner needs only its tracking key, its meta-address and the announcement.
6. **Availability.** `epk || ct` is in the announcement's calldata and in the `Announcement` event,
which stay retrievable for as long as the chain's history is.
7. **Strength.** `k_pairwise` stays secret as long as either ML-KEM-1024 or secp256k1 ECDH does (Security Considerations).

### 4. Wire format

A memo uses ERC-5564's `announce(schemeId, stealthAddress, ephemeralPubKey, metadata)` unchanged:

| argument | memo |
|---|---|
| `schemeId` | 5 |
| `stealthAddress` | the address of `ss_i` (Section 2.2), 20 B |
| `ephemeralPubKey` | empty |
| `metadata` | `view_tag(ss_i)`, then optional ERC-5564 token metadata |

1. A memo's `ephemeralPubKey` MUST be empty.
2. The view tag MUST be the first byte of `metadata`, as ERC-5564 requires.
3. A sender MAY follow the view tag with the 56 bytes of token metadata ERC-5564 recommends.
   `schemeId` 5 gives no meaning to any byte after the first.
   A scanner MUST read only `metadata[0]`,
   and MUST NOT skip an announcement because `metadata` is longer than one byte.
   These bytes are not bound into any secret,
   so, as under `schemeId` 1, they are the sender's unauthenticated claim.
4. The counter appears in no field.

A scanner MUST skip a `schemeId` 5 announcement whose `ephemeralPubKey` is not empty
or whose `metadata` is empty (Section 2.8).
Under the `schemeId` 3 profile an opening is an ERC-8441 announcement, unchanged:
`announce(3, address(ss_3), epk || ct, view_tag(ss_3))`, with a 1601-byte `ephemeralPubKey`.
The registry entry is `registerKeys(5, entry)` (Section 2.3).

## Rationale

### Why a channel

The ML-KEM ciphertext is the bulk of an ERC-8441 announcement, and a per-payment scheme has to publish it on every payment.
A channel publishes it once per sender and recipient.
After the opening both parties share `k_pairwise`,
and a pseudorandom function (PRF) over a counter gives each later payment a fresh secret without another public-key operation.
The same construction is used by Bitcoin Improvement Proposal (BIP) 47 reusable payment codes,
which derive many addresses per sender and recipient from one notification and an index,
and by Aztec's tag hopping and Starknet's channels.
It matters more in the post-quantum setting:
ML-KEM has no small ciphertext and no cheap partial check,
so each per-payment announcement costs 1568 bytes to publish and a decapsulation to scan.

### Why the channel is generic over the base scheme

The memo layer needs only a shared key and the recipient's spending key.
It is the same whatever produced the key,
and so are the scanner's window, its state and its replay rules.
Specifying it once lets a base scheme gain channels by a profile of a few hashes,
lets a scanner support a new profile without a second memo format,
and keeps a choice that is still open,
such as where a post-quantum ciphertext is carried, out of the memo layer.
Section 2.1 states what a profile has to provide,
so a new one can be checked against a list rather than against this ERC's one example.

A profile for `schemeId` 1 could take `k_pairwise` from ERC-5564's ECDH secret under its own domain separator.
Its channels would be classical: a quantum adversary who solves the discrete logarithm of the viewing key opens every one of them.
This ERC does not specify it.

### Why every schemeId 3 payment opens a channel, with no signal on chain

An opening that had to be marked, by a flag or a separate `schemeId`,
would show observers which payments start a channel,
and would make a sender choose between a plain payment and an opening before it knew whether it would pay again.
Deriving the channel key from every `schemeId` 3 payment costs a scanner one hash per payment it matched,
costs a sender one hash per payment,
and leaves the announcement byte for byte ERC-8441's.
A sender that implements only ERC-8441 interoperates unchanged: its payments open channels it never uses.
The cost is that a scanner opens a channel per matched payment,
including payments from senders that never send a memo (Security Considerations).

### Why memos start at counter 1

The opening already has a payment secret, the base scheme's, and is matched and spent under the base scheme's rules.
Giving counter 0 a second secret derived from `k_pairwise` would put two addresses on one payment,
or make the opening's address a function of the channel key,
which the base scheme does not compute.
Memos therefore start at counter 1, and counter 0 names the opening.

### Why discovery is a list of base schemes

A sender needs to know that the recipient's scanner opens channels and scans memos before it sends one,
because a memo on a channel nobody scans is a lost payment.
The keys are already registered under the base scheme,
so the `schemeId` 5 entry only has to say which base schemes the recipient opens channels for.
One byte per base scheme keeps the registration to a single storage slot (Cost).
A malformed entry is treated as unregistered rather than read leniently,
so two senders cannot reach different decisions from one entry.

### Why ERC-5564's three methods are not defined

ERC-5564's `generateStealthAddress`, `checkStealthAddress` and `computeStealthKey` are stateless,
and a memo can only be checked with the state its opening created.
An opening is a base-scheme payment, whose methods the base scheme defines.
A `schemeId` 5 version of them would have nothing to check.

### Why the counter is not on the wire

A counter in each memo would show every observer the position of each payment in its channel,
and the age of a channel from a large counter.
Both sides derive the counter instead, so a memo carries only the view tag.
In turn, a scanner tries a window of counters,
and misses a sender that skips more than `SCAN_LOOKAHEAD` counters until it recovers (Section 2.6).
`SCAN_LOOKAHEAD` is fixed at 20, as BIP 44 fixes its gap limit at 20,
because wallets have to agree on it.
Each counter in a window costs two SHA-256 calls, and a window has at most `2 · SCAN_LOOKAHEAD` counters.

### Why the window extends below the highest matched counter

Memos are separate transactions.
A sender that announces from several accounts, or through a relayer, does not control the order in which they are included.
If the window only covered counters above the highest one matched,
a memo included after a later one would be missed.
The window therefore also covers `SCAN_LOOKAHEAD` counters below it,
and the scanner remembers which of those it has matched, so a replayed memo is not reported twice.

### Why the announced address decides, with a one-byte view tag

A memo carries only the view tag and the announced address, so one of them has to identify the payment.
The address has 20 bytes and is a function of the payment secret, so comparing it is exact.
The view tag can then stay the single byte of ERC-5564,
and ERC-5564's token metadata stays where it is.
A wider tag would let a scanner decide on the tag alone,
but would move the token metadata and add nothing the address comparison does not give.
In turn, a matching tag costs an address derivation, for about 1 in 256 counters in a window.
Openings are decided the same way, by the base scheme's address check,
so a ciphertext addressed to someone else opens nothing.

### Why the payment secret is SHA-256 of the channel key and counter

After the opening both parties hold `k_pairwise` and need a PRF over the counter.
SHA-256 under a domain separator, with fixed-length inputs, serves as that PRF,
and it is already used for the offset and the view tag.
The payment secret does not need to bind the opening's public data again,
since the profile binds it into `k_pairwise`.

### Why a hybrid, and why ERC-8441's primitives, in the schemeId 3 profile

ML-KEM is new, and so are its implementations.
With the ECDH half, recovering `k_pairwise` needs both secrets.
Against a classical adversary the channel is as hard to open as today's ECDH,
and against a quantum adversary as hard as ML-KEM-1024 alone.
Taking the key from the same exchange as the payment adds no public-key operation on either side,
and only the domain separator of the combiner differs from ERC-8441's,
so a wallet implements the exchange once.

### Ciphertext transport, re-delivery and key rotation

This section is not normative.

**Blobs.** Moving the ML-KEM ciphertext out of calldata, for example into an EIP-4844 blob,
and moving to a channel both reduce what a payment publishes,
but they act on different things.
A channel removes the ciphertext from every payment after the first to the same recipient.
A blob makes the ciphertext of each opening cheaper to carry,
and is the larger saving for payments to recipients who are paid once.
The two compose: a profile could carry its opening's ciphertext in a blob and keep the memo layer unchanged.
This ERC does not specify one,
because a blob is pruned by consensus clients after about 18 days (4096 epochs),
and a channel concentrates what is lost when an opening is:
the opening's own payment and every memo on its channel stay unspendable until the opening's data is recovered.
Section 2.1, item 6 is the requirement any such profile has to meet.
Calldata and event logs are not permanent either:
under [EIP-4444](./eip-4444.md), execution clients may stop serving old history,
and clients have begun to let operators drop the history from before the Merge.
The difference is the length of the window and who keeps the data after it, not permanence.

**A recipient offline past the window.**
Suppose a profile carries the opening's `ct` in a blob,
and the recipient was offline for longer than the blob's retention.
Under `schemeId` 3 the view tag is a function of `ss_3`, which needs `ct`,
so without the blob the recipient cannot tell which announcements in the gap are its own;
the announcement log alone tells it nothing.
It learns of a payment only off chain, or by fetching every blob-carried opening in the gap from an archive,
which reveals nothing about which ones it wanted.
To recover a specific opening it needs the data again (Section 2.6):

- The sender sends `epk || ct` off chain.
This is the cheapest path, and needs only a channel between the two parties, such as the one the payment was arranged over.
- The sender announces the same opening again.
This works because a replay is idempotent for a scanner that holds the channel and opens it for one that does not (Section 2.6),
but it links the two announcements, which carry the same `epk` and `stealthAddress`,
and shows observers that the opening was delivered twice.
- Anyone who kept the data delivers it.
The recipient needs no trust in the deliverer:
it decapsulates, recomputes `ss_3`, and compares the address with the `stealthAddress` that the original announcement logged.
A blob's data can also be checked against the versioned hash its transaction committed to.
- A new opening does not help:
the old payment's stealth key needs the old payment secret.

This is why a sender keeps the opening's `epk || ct` (Section 3.3).
Keeping the 64 bytes of randomness `esk || m` instead would be smaller,
but rebuilding `ct` from `m` needs `ML-KEM.Encaps_internal`,
which FIPS 203 says should not be made available to applications other than for testing.
A scanner that recovers an opening late rescans the channel's memos since the opening, in order (Section 2.6).

**Viewing-key rotation and delegation.**
`k_pairwise` depends only on the opening,
so a recipient who registers new `schemeId` 3 keys keeps every open channel:
new openings use the new keys, and existing channels continue under their existing keys.
The converse is that rotating keys does not end what a delegated scanner already holds (Security Considerations).
A channel can be delegated on its own by handing over `(k_pairwise, spending_pk)`,
which lets a watcher find that channel's memos and no others.
Such a watcher can derive every payment secret on the channel,
so the one-time keys of that channel must never be disclosed to it (Section 2.7).

**On-chain state.**
Announcements are event logs and calldata, which are history, not state.
The state a recipient adds is its ERC-6538 entries.
Under the `schemeId` 3 profile, a recipient adds one storage slot to its ERC-8441 registration (Cost);
a design in which `schemeId` 5 had its own keys would add a second 1634-byte meta-address.
A blob-carried profile would reduce history, not state.

### Cost

These are Prague figures:
the `gasUsed` of transactions executed under the Prague hardfork rules.
Both contracts run their canonical deployed runtime bytecode at their mainnet addresses:
the ERC-5564 announcer at `0x55649E01B5Df198D18D95b5cc5051630cfD45564`
and the ERC-6538 registry at `0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538`.
The `schemeId` 3 and `schemeId` 5 rows use a real opening, memo, meta-address and entry.
The `schemeId` 1 rows use constructed payloads of the same lengths with no zero byte.

**Announcement**, a standalone `announce()` call:

| schemeId | `ephemeralPubKey` + `metadata` | calldata | gas | pricing rule | vs classical |
|---|---|---|---|---|---|
| 1 (classical) | 34 B | 292 B | 28313 | standard | 1.00x |
| 3 (opening) | 1602 B | 1860 B | 88170 | [EIP-7623](./eip-7623.md) floor | 3.11x |
| 3 (opening with token metadata) | 1658 B | 1892 B | 89390 | EIP-7623 floor | 3.16x |
| 5 (memo) | 1 B | 228 B | 26961 | standard | 0.95x |
| 5 (memo with token metadata) | 57 B | 260 B | 27793 | standard | 0.98x |

The opening is an ERC-8441 announcement, and the profile adds nothing to it.
Its receipts equal the EIP-7623 calldata floor exactly: 21000 plus 10 per calldata token.
So execution is not charged, and the figure is set by calldata size alone.
The memo and classical receipts are above their floors and pay the standard rate.
The ratios therefore compare two pricing rules, and any calldata repricing will move them.
A memo costs less than a classical announcement because its empty `ephemeralPubKey`
is two 32-byte words shorter, in calldata and in the event data.

**Registration**, a first-time `registerKeys` call with a fresh registrant:

| schemeId | entry | vs schemeId 1's 66 B | gas |
|---|---|---|---|
| 1 (classical) | 66 B meta-address | 1.0x | 115310 |
| 3 | 1634 B meta-address, ERC-8441's | 24.8x | 1240259 |
| 5 | 1 B: the base scheme 3 | 0.0x | 47181 |

ERC-6538 writes the entry to contract storage, one slot per 32 bytes.
Storage writes make up most of this cost, and it is paid once per recipient.
A recipient using the `schemeId` 3 profile pays the `schemeId` 3 row, which ERC-8441 already requires,
and the one-slot `schemeId` 5 row.

**Payment end to end**, for native ETH only:

| schemeId | announce | fund | spend | total gas |
|---|---|---|---|---|
| 3 (the opening) | 88170 | 21000 | 21000 | 130170 |
| 5 (each memo) | 26961 | 21000 | 21000 | 68961 |

Each measured payment announces, funds the derived address, and spends from it with the derived key.
A token payment adds the token transfer.
Unless the sender sponsors gas, it also needs a transaction that funds the stealth EOA,
which links addresses (Security Considerations).

## Backwards Compatibility

This ERC needs no consensus change, no new opcode and no new contract.
It calls ERC-5564's `announce()` and ERC-6538's `registerKeys` as deployed.
Existing `schemeId` 1 and `schemeId` 3 deployments are unaffected,
and under the `schemeId` 3 profile an ERC-8441 sender or scanner that does not implement this ERC interoperates with one that does.
ERC-5564 requires the ERC that standardises a scheme to declare its `schemeId`,
and this ERC declares `schemeId` 5.

`schemeId` 5 departs from ERC-5564's conventions in three ways.
First, its registry entry is a list of base schemes, not a meta-address.
Second, a memo's `ephemeralPubKey` is empty,
so a tool that assumes `schemeId` 1 lengths has to branch on `schemeId` first.
Third, it defines none of ERC-5564's three methods,
since a memo cannot be checked without channel state.

It keeps ERC-5564's other conventions.
The view tag is the first byte of `metadata`,
which can carry ERC-5564's token metadata after it.

## Test Cases

Conformance vectors are in the two files below.
Each row states the requirement it pins, its inputs and the expected output,
and, where a mistake is likely, the wrong output it distinguishes.

| file | rows | what it pins |
|---|---|---|
| [`vectors/section-1.json`](../assets/eip-WWWW/vectors/section-1.json) | 6 | Section 1: the offset, its range check, byte order and the view tag |
| [`vectors/section-2.json`](../assets/eip-WWWW/vectors/section-2.json) | 19 | Sections 2 to 4: the payment secrets, memos and their wire shape, the scanner's window, the discovery entry, the `schemeId` 3 profile's keys, its channel key and the inputs it binds, the opening as an unchanged ERC-8441 payment, matching an opening, and replayed and re-delivered openings |

The `V5-` prefix identifies `schemeId` 5 vectors.
Section 1's rows are ERC-8441's, with the same values.
`V1-06` was withdrawn in ERC-8441 when counter-based offset retries were removed; the remaining vector identifiers are retained.

ML-KEM-1024 values come from NIST's Automated Cryptographic Validation Protocol (ACVP) test data for FIPS 203,
and each row that uses one names its ACVP test case.
Every other value follows from this document.

Four conventions apply to the vectors:

- **The range check's failure is tested synthetically.**
No findable `ss` produces a `base` that is 0 or at least `n`,
so V1-03 and V1-04 supply `base` directly.
- **The channel rows start from a channel key.**
V5-01 to V5-08 take V5-12's `k_pairwise` and V5-10's `spending_pk`,
so the payment secrets, memos and the window are pinned independently of any profile.
- **Encapsulation is pinned through `Encaps_internal`.**
The profile rows fix `m` and use `ML-KEM.Encaps_internal(ek, m)`,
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

Two vectors from `section-2.json`:

```
V5-01  k_pairwise = d8e180fff65cb2c76e9d0c63b542927e53623ed101b479c3d25f5a2e9e171de0
       ss_1       = 2bd6df09e08c918174c6bc74c14efc3f617257a5e86b0a633cb877452b58d3dc   view_tag c8
       ss_2       = 7ee5e4993c9427ca2a7977dc503f295c827af2ccce67c7fde2670133546d1758   view_tag 95
       ss_(2^64)  = 05c7a61bd215fede00f8a28c6f368fdb773b6d18c2ea7ce514ce868ad203413e   view_tag 88

V5-07  SCAN_LOOKAHEAD = 20, a channel just opened (h = 0); memos sent at counters 21, 20, 1, 1, 21, 41, 2, 22
       skip, match 20, match 1, skip, match 21, match 41, skip, match 22
```

## Security Considerations

### What this scheme protects, and what it does not

`schemeId` 5 protects the announcement layer:
the link between an announcement and its recipient,
against an adversary who reads every announcement and every registry entry.
Under the `schemeId` 3 profile this holds now and after the adversary builds a cryptographically relevant quantum computer (CRQC).
It does nothing for the rest of the on-chain transaction graph:

- The sender's funding transfer to the stealth address is public,
as in any stealth-address scheme.
- A recipient who spends from or sweeps several stealth addresses into one account links them,
to each other and to that account.
- A stealth EOA that receives only tokens needs ETH for gas.
Whoever funds it is linked to it,
so ERC-5564's discussion of recipients' transaction costs applies unchanged.
- Timing and amounts can correlate payments.

### A channel is no stronger than its opening

Every payment secret on a channel is derived from `k_pairwise`,
so whoever can derive `k_pairwise` from the opening can link every memo on the channel and derive its payment secret.
A profile's strength is the channel's (Section 2.1, item 7).
Under the `schemeId` 3 profile, a quantum adversary can compute `ss_ec` for every opening and every registered viewing key,
so `k_pairwise` relies entirely on `ss_pq`,
which relies on ML-KEM-1024's IND-CCA security and the combiner of Section 3.2.
Conversely, if ML-KEM-1024 is broken classically, `ss_ec` keeps `k_pairwise` secret from a classical adversary.
Breaking one opening opens every payment on its channel, past and future,
while breaking one ERC-8441 payment without a channel opens one payment.

### What the event shape reveals

A memo is a `schemeId` 5 announcement with an empty `ephemeralPubKey`,
so an observer can count memos.
Under the `schemeId` 3 profile an observer cannot tell which `schemeId` 3 payments opened channels that carry memos,
since every one of them opens a channel and none is marked.
Without the channel key,
an observer can neither tell which channel a memo belongs to nor link it to its opening,
since the view tag and address of each memo are derived from the channel key.

ERC-5564's `Announcement` event records the calling account as an indexed topic.
A sender that announces every payment from one account links its own announcements to each other,
under every scheme.
A sender that wants its payments to one recipient to be unlinkable to each other SHOULD announce from separate accounts or through a relayer.

### No forward secrecy within a channel

`k_pairwise` is fixed for the life of a channel and derives every payment secret on it.
Anyone who obtains a channel key can link every past and future payment on that channel,
and derive their payment secrets.
Under a per-payment scheme the same loss affects one payment.
A sender that wants to limit it SHOULD open a new channel from time to time,
at the cost of one opening each.

### KEM anonymity is assumed

The ERC-6538 registry gives an adversary every candidate encapsulation key.
If an ML-KEM-1024 ciphertext revealed which `ek` it was intended for,
every opening, and with it every channel, could be linked to its recipient without decrypting anything.
The `schemeId` 3 profile therefore assumes that ML-KEM-1024 is ANO-CCA
(anonymous under chosen-ciphertext attack) as well as IND-CCA,
as ERC-8441 does and for the reasons it gives.
FIPS 203 does not claim anonymity.

### Spending once a CRQC exists

Spending is secp256k1, so a CRQC breaks it the way it breaks every EOA.
A spend reveals the stealth address's public key, from which the private key can then be computed.
A CRQC also recovers `spending_sk` from the registered `spending_pk`.
From then on, anyone who holds a channel key can spend every payment on that channel,
and that includes a delegated scanner or anyone who has obtained the tracking key.
What survives a CRQC is the privacy of announcements already published,
for as long as ML-KEM-1024 holds.
Funds need a separate migration before that point.

### Delegated scanning

Under the `schemeId` 3 profile, a scanning service given the tracking key matches every `schemeId` 3 payment,
so it derives every channel key and sees every memo to the recipient, with its timing and count.
That includes every future memo on channels opened while it held the key:
replacing the tracking key stops it from opening new channels, not from following existing ones,
which end only when every sender opens a new channel.
Before a CRQC it cannot spend them.
Section 2.7 explains why disclosing a one-time key to it is forbidden.

### One-time key, payment secret and channel key

A leaked one-time key together with its `ss_i` yields the master spending key,
and so does a leaked one-time key together with its channel key.
A leaked one-time key alone yields nothing.
This follows from ERC-5564's additive derivation.
Under the `schemeId` 3 profile, ERC-8441's `ss_3` of an opening does not give its channel key (Section 3.5, item 3).

### Sender state

A sender that reuses a counter repeats a stealth address,
which links two payments on chain and puts both on one key (Section 2.4).
A sender that loses its counter and guesses too high is missed by scanners until they recover,
and one that guesses too low reuses a counter.
The recipient cannot detect either in time to warn the sender.
Hence a sender that may have lost state opens a new channel,
and persists the counter before each payment.
The openings of a sender also rely on its random number generator, as ERC-8441's payments do.

### Lost openings

A recipient that never processes an opening holds no channel,
and every memo on it is skipped as a memo that matches no window,
until the opening is delivered again (Section 2.6).
A profile that carries its opening data where it can be pruned makes this more likely,
which is why Section 2.1, item 6 requires it to specify recovery.

### Channel flooding and scanner cost

Under the `schemeId` 3 profile every matched payment opens a channel,
so anyone can make a recipient open a channel at the cost of one `schemeId` 3 payment.
Each open channel adds a window of up to `2 · SCAN_LOOKAHEAD` counters to derive,
and one lookup to every memo the scanner processes, for as long as it is kept live.
A scanner cannot tell an attacker's channels from real ones,
nor channels whose sender will send memos from channels whose sender never will.
Section 2.6 lets a scanner stop deriving idle channels,
and a scanner SHOULD limit the channels it keeps live with such a policy,
together with the denial-of-service countermeasures discussed in ERC-5564.
To keep a channel live under such a policy, an attacker has to pay for a memo in every period.
A scanner that derives window addresses in advance (Section 2.5)
pays for channels in memory, not in time per memo.
A `schemeId` 3 announcement that does not match costs a scanner what ERC-8441 already costs it, and opens nothing.
Every malformed field is a skip (Section 2.8),
so malformed input cannot halt a scan.

A match shows that an announcement was addressed to the recipient,
not that anything was paid:
as with `schemeId` 1, a wallet learns what arrived from the stealth address's balances.

### Downgrade

A recipient registered under `schemeId` 1 as well as `schemeId` 3
can be paid under `schemeId` 1 by any sender,
and that payment has no post-quantum announcement privacy and opens no channel.
ERC-8441's rules on scheme selection apply to openings.
Section 2.3 forbids memos on a channel whose base scheme the recipient's entry does not list,
so a recipient controls which profiles its channels can come from.

### View tag

The view tag is one byte of a digest of a payment secret,
separate from the digest that yields the offset.
It tells an observer without the payment secret nothing,
and unlike `schemeId` 1 it does not shorten the offset digest.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
