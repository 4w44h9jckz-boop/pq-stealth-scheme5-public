---
eip: WWWW
title: Stealth payments on pairwise channels
description: ERC-5564 schemeId 5, one-byte memos that pay a recipient on an ERC-PPPP pairwise channel opened by a payment under another scheme
author: namnc (@namnc)
discussions-to: <ethereum-magicians thread, to be opened>
status: Draft
type: Standards Track
category: ERC
created: 2026-11-01
requires: 5564, 6538, 8441, PPPP, NNNN
---

## Abstract

[ERC-5564](./eip-5564.md) defines stealth addresses and a `schemeId` namespace.
In each of its schemes, every announcement carries the material a recipient needs to find the payment:
an ephemeral public key under `schemeId` 1,
and under [ERC-8441](./eip-8441.md)'s `schemeId` 3 a hybrid secp256k1 and ML-KEM-1024 encapsulation of about 1.6 kB.
This ERC specifies `schemeId` 5, stealth payments on an [ERC-PPPP](./eip-PPPP.md) pairwise channel.
Once a sender and a recipient share a channel,
each later payment between them, a memo, announces only ERC-5564's one-byte view tag,
and costs less gas than a classical announcement.
The payer pays the recipient on the channel's payment stream,
and the recipient can pay back on its reply stream, to a key the payer sends it in an [ERC-NNNN](./eip-NNNN.md) note.

The channel is opened by a payment under another scheme, the base scheme,
under an ERC-PPPP key-source profile for that scheme.
[ERC-KKKK](./eip-KKKK.md) specifies the profile for `schemeId` 3:
every ERC-8441 payment opens a channel, its announcement is unchanged,
and the channel key comes from the same hybrid key exchange under its own domain separator.
With it, as long as ML-KEM-1024 holds, an adversary who later gains a quantum computer
still cannot tell from the announcement log who received any payment on such a channel.

The scheme protects the announcement layer only.
Each stealth address is still an ordinary externally owned account (EOA) controlled by a secp256k1 key,
so spending stays vulnerable to a quantum attacker.
It uses the deployed ERC-5564 announcer and [ERC-6538](./eip-6538.md) registry as they are,
with no protocol change and no new contract.
In exchange, the sender and the recipient each keep a channel key and a counter per channel.

| | `schemeId` 5 with ERC-KKKK's `schemeId` 3 key source |
|---|---|
| opening | an ERC-8441 payment, unchanged: 1602 B, once per channel |
| later payments | a memo: 1 B, the view tag |
| channel key | from ERC-8441's hybrid ML-KEM-1024 and secp256k1 ECDH exchange, under its own domain separator |
| registration | ERC-8441's 1634 B meta-address under `schemeId` 3, and a 1 B entry under `schemeId` 5; or, with [ERC-DDDD](./eip-DDDD.md), a 34 B entry under `schemeId` 5 that commits to a descriptor holding the meta-address |
| spending | secp256k1 Elliptic Curve Digital Signature Algorithm (ECDSA) from a plain EOA |

## Motivation

As defined in ERC-5564, stealth-address announcements are public, permanent, and centralized in one contract.
ERC-8441 moves the announcement layer to a post-quantum key-encapsulation mechanism (KEM).
Each of its announcements carries a 1568-byte ML-KEM ciphertext
and costs about 3.1 times the gas of a classical announcement.

Many payments go to a recipient the sender has paid before, e.g., salaries, subscriptions or regular suppliers.
For these payments the key exchange does not need to be repeated.
After one exchange both parties share an ERC-PPPP channel,
and each later payment can derive its stealth address from the channel key and a counter.
Its announcement then carries only the one-byte view tag.

This ERC specifies only what a payment on a channel is.
ERC-PPPP specifies the channel's state, its counters and its scanner's window,
and a key-source profile specifies how a payment under a base scheme opens a channel.
For `schemeId` 3 that profile, ERC-KKKK, adds nothing to the wire:
the first payment to a recipient is an ordinary ERC-8441 payment,
and it also opens the channel.
A key-source profile can be written later for another base scheme,
for example one that carries its ciphertext outside calldata,
without changing memos or the scanners that implement them.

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
- `SHA256` is SHA-256 as specified in Federal Information Processing Standard (FIPS) 180-4,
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
On failure, the sender does not use that payment secret (Section 4, and the key-source profile for an opening),
and a scanner skips the announcement (Section 8).
As `base` is out of range with probability below 2^-127,
test vectors reach the failure by supplying `base` directly (Test Cases).

The stealth key pair and its address keep ERC-5564's structure:

```
stealth_pk          = spending_pk + H(ss)·G
stealth_sk          = (spending_sk + H(ss)) mod n
address(stealth_pk) = keccak256(uncompressed(stealth_pk)[1..65])[12..32]
```

These definitions are ERC-8441's, and differ from ERC-5564's `schemeId` 1 in four ways:

1. The hashed secret is a payment secret (Section 2), not the ECDH shared point.
2. ERC-5564's hash function `h` is made explicit SHA-256 under the domain separator `"pq-stealth/offset/v1"`.
3. ERC-5564 takes the view tag from the first byte of the digest that also becomes the scalar.
Here the view tag is a separate digest under its own domain separator.
4. ERC-5564 uses the digest as the scalar with no range check.
Here the range check above yields a valid scalar or fails.

### 2. The payment stream

A **base scheme** is an ERC-5564 `schemeId` whose payments open ERC-PPPP channels under a key-source profile.
A payment under a base scheme `b`, the opening, opens a channel between its payer, the initiator,
and its recipient, the responder (ERC-PPPP Section 2).
The key-source profile for `b` MUST give both parties the responder's secp256k1 spending public key under `b`, `spending_pk`,
as well as `k_pairwise` (ERC-PPPP Section 3, item 1).
The opening is the payment at counter 0,
and is announced, matched and spent under the base scheme's own rules.

This ERC defines two streams on a channel:

| stream | label | direction | pays |
|---|---|---|---|
| payment | `"pq-stealth/pairwise-payment/v1"` | initiator to responder | the responder's `spending_pk`, from the key-source profile |
| reply | `"pq-stealth/pairwise-payment-reply/v1"` | responder to initiator | the initiator's `reply_pk`, from a reply-key note (Section 9) |

Every channel has a payment stream. The reply stream is OPTIONAL (Section 9).
Each payment on a stream after the opening, a memo, uses the stream's next counter `i ≥ 1` and the payment secret

```
ss_i = s(L, i) = SHA256(L || k_pairwise || u128be(i))                          32 B
```

where `L` is the stream's label,
and derives its stealth key pair and address from `ss_i` and the spending key the stream pays, as in Section 1.
On the payment stream this is

```
ss_i = SHA256("pq-stealth/pairwise-payment/v1" || k_pairwise || u128be(i))
```
Counter 0 of the payment stream is the opening, whose payment secret is the base scheme's own.
No memo uses counter 0 on either stream.
Spending stays secp256k1 ECDSA on an ordinary EOA,
so it needs no new verifier and no consensus change.

```
opening, counter 0, under the base scheme b:
  sender    : pay the recipient under b; derive k_pairwise from the payment     (key-source profile of b)
  scanner   : match the payment under b's rules; derive k_pairwise; open the channel

memo on the payment stream, counter i = 1, 2, ...:
  sender    : announce(5, address(ss_i), empty, view_tag(ss_i)); pay the address
  scanner   : for each open channel, compare the view tag, then the address,
              of ss_c for each counter c in the stream's window              (Section 5)
  recipient : stealth_sk = (spending_sk + H(ss_i)) mod n

memo on the reply stream: the same, from the responder to the initiator's reply_pk   (Section 9)
```

The counter, its encoding, the sender's persistence rules and the scanner's window are ERC-PPPP's (Sections 4 to 7).

### 3. Discovery

A recipient that accepts memos MUST register with ERC-6538 `registerKeys(5, entry)`,
where `entry` lists the base schemes whose channels it accepts memos on:

```
entry = b_1 || b_2 || ... || b_k              one byte per base schemeId, k ≥ 1
```

1. `entry` MUST be non-empty, and its bytes MUST be strictly increasing.
2. No byte may be 0 or 5.
3. A recipient MUST list only base schemes for which it implements the key-source profile,
is registered under the base scheme,
and opens a channel from every matched opening (Section 5).

The entry carries no key.
The channel's keys are the recipient's keys under the base scheme.

The entry MAY instead be in [ERC-DDDD](./eip-DDDD.md)'s descriptor form,
which starts with the byte 0 that item 2 excludes from the list:
a commitment to a descriptor, kept off chain, of the usage profiles the recipient accepts on each key source's channels.
A sender that implements ERC-DDDD reads either form under ERC-DDDD Section 6,
which reads a well-formed list as the base schemes it lists, each with this ERC's usage profile;
a sender that does not reads the descriptor form as malformed.
In the descriptor form, the base scheme's keys may be in the descriptor rather than registered under the base scheme (ERC-DDDD Section 4).

A sender MUST NOT send a memo on a channel unless the recipient's `schemeId` 5 entry lists the channel's base scheme:
in the list form by its byte, and in the descriptor form by a SUITE record of the base scheme and `schemeId` 5 (ERC-DDDD Section 6).
A sender MUST treat an empty entry as unregistered,
and MUST treat a malformed entry as unregistered, not read the part it understands.
A sender that finds no such listing pays under the base scheme instead;
every such payment opens a new channel under a key-source profile that opens one from every payment (ERC-KKKK).
A recipient who removes a base scheme from its entry, or clears the entry,
SHOULD keep scanning its open channels for memos sent before the change.

A scanner MUST process each announcement only under the rules of the `schemeId` it carries:
memos under Section 5, and openings under the base scheme and its key-source profile.

### 4. Sender

From an opening the sender keeps the channel as ERC-PPPP Section 5 specifies:
`k_pairwise`, the recipient's `spending_pk`, and the payment stream's next counter, 1.
A responder that sends on the reply stream keeps the reply stream's counter, from 1, and `reply_pk` (Section 9).
Both are memos, announced the same way.
For each memo it takes the stream's next unused counter `i`, derives `ss_i` (Section 2)
and `address` from it and the spending key the stream pays (Section 1),
calls ERC-5564 `announce(5, address, ephemeralPubKey, view_tag(ss_i))` with an empty `ephemeralPubKey`,
and pays `address`.
The `stealthAddress` argument MUST be `address`, because scanners compare against it.
The sender MAY append ERC-5564's token metadata after the view tag.

A repeated counter repeats the stealth address,
which links the two payments on chain and merges them onto one key (ERC-PPPP Section 5).
If `H(ss_i)` fails (Section 1), the sender skips counter `i` and uses `i + 1`.

### 5. Scanner

A scanner processes each announcement under `schemeId` 5 whose `ephemeralPubKey` is empty
and whose `metadata` is non-empty (Section 7).

**Openings.** When a scanner matches a payment under a base scheme its entry lists,
it derives `k_pairwise` under the key-source profile and opens the channel (ERC-PPPP Section 6),
unless it already holds that channel (ERC-PPPP Section 7).
It reports the payment once, under the base scheme, as the base scheme requires,
and never again for a replay of the same opening.

**Memos.** A scanner keeps a window (ERC-PPPP Section 6) for the payment stream of every channel it opened as responder,
and for the reply stream of every channel on which it sent a reply key (Section 9).
A memo matches a stream at counter `c` in the stream's window if

```
view_tag(ss_c) == metadata[0]   and   address(payee_pk + H(ss_c)·G) == stealthAddress
```

where `ss_c` is the stream's secret (Section 2) and `payee_pk` the key the stream pays:
`spending_pk` on the payment stream, `reply_pk` on the reply stream.
On a match the scanner reports the payment `(stealthAddress, ss_c)` and its stream, and updates the stream's window as ERC-PPPP Section 6 specifies.
Memos on both streams are announced under `schemeId` 5, so a scanner tries each memo against every window it keeps.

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

### 6. Recipient

```
stealth_sk = (payee_sk + H(ss_i)) mod n
```

where `payee_sk` is the secret key of the spending key the stream pays:
the responder's `spending_sk` on the payment stream, and the initiator's `reply_sk` on the reply stream.

The recipient SHOULD check that `stealth_sk·G` gives the matched address before using the key.

A one-time key and its `ss_i` together give the master spending key:
`spending_sk = (stealth_sk - H(ss_i)) mod n`.
Implementations MUST NOT disclose both for the same payment.
A channel key gives every `ss_i` on its channel,
so implementations MUST NOT disclose a channel key together with any one-time key from that channel.

### 7. Wire format

A memo uses ERC-5564's `announce(schemeId, stealthAddress, ephemeralPubKey, metadata)` unchanged:

| argument | memo |
|---|---|
| `schemeId` | 5 |
| `stealthAddress` | the address of `ss_i` and the stream's payee key (Section 2), 20 B |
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
4. The counter appears in no field, and neither does the stream: a reply memo has the same shape as a payment memo.

A scanner MUST skip a `schemeId` 5 announcement whose `ephemeralPubKey` is not empty
or whose `metadata` is empty (Section 8).
An opening is announced under its base scheme, in the base scheme's own format.
The registry entry is `registerKeys(5, entry)` (Section 3).

### 8. Errors and skips

| condition | behaviour |
|---|---|
| `schemeId` other than 5 | not processed as a memo (Section 3) |
| `metadata` empty | skip |
| `ephemeralPubKey` not empty | skip |
| view tag mismatch | skip |
| `H(ss_c)` fails its range check (Section 1) | skip |
| announced `stealthAddress` differs from the derived address | skip |
| memo matching no counter in any open channel's window | skip (ERC-PPPP Section 10) |
| opening for a channel already open | skip, with no payment reported (ERC-PPPP Section 7) |
| opening matched under the base scheme, `stealthAddress` check failed | skip, and no channel is opened (ERC-PPPP Section 3, item 2) |
| `schemeId` 5 entry empty or malformed | the sender sends no memo (Section 3) |
| `schemeId` 5 entry in ERC-DDDD's descriptor form | read under ERC-DDDD Section 6; malformed to a sender that does not implement ERC-DDDD (Section 3) |
| no reply key matched on the channel, or reply keys that differ | the responder sends no reply memo (Section 9) |
| entry to register not strictly increasing, or containing 0 or 5 | error, at registration |
| a sender's counter would repeat or reach 2^128 - 1 | error, at the sender (ERC-PPPP Section 5) |

### 9. The reply stream

The reply stream lets the responder pay the initiator back on the channel, for example a refund.
It pays `reply_pk`, a secp256k1 spending public key of the initiator, whose secret key is `reply_sk`.
The key-source profile does not give `reply_pk` to the responder (ERC-PPPP Section 3, item 8),
so the initiator sends it in an ERC-NNNN reply-key note on the channel's initiator-to-responder note stream.

1. An initiator that sends a reply key MUST scan the channel's reply stream, as Section 5 specifies,
   for as long as it keeps the channel. Sending a reply key is its consent to be paid on the reply stream.
2. `reply_pk` SHOULD be a key the initiator uses for this channel alone and registers nowhere:
   the responder, and anyone else holding `k_pairwise`, learns it.
3. A responder MUST NOT send a reply memo on a channel until it has matched a reply-key note on that channel.
4. If a responder has matched reply-key notes on one channel that carry different keys,
   it MUST NOT send reply memos on that channel, and SHOULD tell its user (Security Considerations).
   A reply-key note that repeats the key already held changes nothing.
5. A reply memo is a memo (Section 4) on the reply stream:
   its secret is `s("pq-stealth/pairwise-payment-reply/v1", i)` and it pays `reply_pk`.

The reply stream needs no registry entry: the initiator's consent is its reply key.
The responder sends on the reply stream and scans the payment stream, and the initiator the reverse;
the two labels give the two streams different secrets, so neither party's own payments match its own windows (ERC-PPPP Section 7).

### 10. How the payment streams meet ERC-PPPP Section 8

1. **Label and direction.** `"pq-stealth/pairwise-payment/v1"`, from the initiator to the responder,
   and `"pq-stealth/pairwise-payment-reply/v1"`, from the responder to the initiator.
2. **Use of the secret.** `ss_i` is the payment secret of the memo at counter `i` (Section 2).
3. **Match test.** The announced `stealthAddress` equals the address derived from `ss_c` and the stream's payee key.
   The one-byte view tag selects candidates and decides nothing (Section 5).
4. **Repeated counter.** It repeats the stealth address, linking two payments and putting both on one key (Section 4).
5. **Lost channel key.** Whoever holds `k_pairwise` can link every memo on the channel and derive its payment secret,
   and, with any one of its one-time keys, the payee's spending key (Section 6).
   A key-source profile used with this stream MUST state its strength (ERC-PPPP Section 3, item 7);
   ERC-KKKK's holds against a quantum adversary as long as ML-KEM-1024 does.
6. **Wire format and delivery.** An ERC-5564 announcement under `schemeId` 5 (Section 7),
   kept as the chain's history is, authenticated by the address comparison,
   and showing observers that a memo was sent, when, and from which account (Security Considerations).
7. **Other inputs.** On the payment stream, the responder's `spending_pk` under the base scheme, which the key-source profile gives (Section 2).
   On the reply stream, the initiator's `reply_pk`, from a reply-key note (Section 9).
8. **Duplicates.** By stealth address (Section 5), and by the window's matched counters (ERC-PPPP Section 6).

## Rationale

### Why the channel is a separate ERC

A memo needs only a shared key and the recipient's spending key.
The channel's counters, window, replay rules and recovery are the same whatever produced the key,
and whatever else the key is used for.
ERC-PPPP specifies them once, for this and any other usage profile,
and a key-source profile such as ERC-KKKK specifies how a base scheme's payment opens a channel.
This ERC is then the part that is specific to stealth payments:
the payment secret, the memo, its match test and the registry entry.

### Why memos start at counter 1

The opening already has a payment secret, the base scheme's, and is matched and spent under the base scheme's rules.
Giving counter 0 a second secret derived from `k_pairwise` would put two addresses on one payment,
or make the opening's address a function of the channel key,
which the base scheme does not compute.
Memos therefore start at counter 1, and counter 0 names the opening, as ERC-PPPP Section 4 requires of every stream.

### Why the reply stream has its own label, and its key comes in a note

A refund on the payment stream's label would be derived from the same secrets as the payments it refunds,
and a wallet could not tell its own outgoing payments from incoming ones.
A second label gives the reply stream its own secrets, counter and window.
Its payee key cannot come from the key source:
an ERC-8441 opening tells the recipient nothing about who sent it,
and the payer may not be registered anywhere.
So the payer sends the key under the channel, in an ERC-NNNN note,
and sending it is also how the payer says it will scan the reply stream.
A payer that does not want to be paid back sends no reply key, and reveals nothing.

### Why discovery is a list of base schemes

A sender needs to know that the recipient's scanner opens channels and scans memos before it sends one,
because a memo on a channel nobody scans is a lost payment.
The keys are already registered under the base scheme,
so the `schemeId` 5 entry only has to say which base schemes the recipient opens channels for.
One byte per base scheme keeps the registration to a single storage slot (Cost).
A malformed entry is treated as unregistered rather than read leniently,
so two senders cannot reach different decisions from one entry.

A recipient that needs to say more, such as which other usage profiles it accepts or which delivery mechanisms it reads,
uses ERC-DDDD's descriptor form instead.
The list form stays, because it is the cheaper entry for a recipient that needs nothing else,
and because a list-form entry and a descriptor of the same base schemes lead a sender to the same memos.

### Why ERC-5564's three methods are not defined

ERC-5564's `generateStealthAddress`, `checkStealthAddress` and `computeStealthKey` are stateless,
and a memo can only be checked with the state its opening created.
An opening is a base-scheme payment, whose methods the base scheme defines.
A `schemeId` 5 version of them would have nothing to check.

### Why the announced address decides, with a one-byte view tag

A memo carries only the view tag and the announced address, so one of them has to identify the payment.
The address has 20 bytes and is a function of the payment secret, so comparing it is exact.
The view tag can then stay the single byte of ERC-5564,
and ERC-5564's token metadata stays where it is.
A wider tag would let a scanner decide on the tag alone,
but would move the token metadata and add nothing the address comparison does not give.
In turn, a matching tag costs an address derivation, for about 1 in 256 counters in a window.
Each counter in a window then costs two SHA-256 calls: one for `ss_c` and one for its view tag.
Openings are decided the same way, by the base scheme's address check,
so a ciphertext addressed to someone else opens nothing.

### On-chain state

Announcements are event logs and calldata, which are history, not state.
The state a recipient adds is its ERC-6538 entries.
With ERC-KKKK's key source, a recipient adds one storage slot to its ERC-8441 registration (Cost);
a design in which `schemeId` 5 had its own keys would add a second 1634-byte meta-address.
ERC-DDDD's descriptor form can replace both registrations with a 34-byte commitment,
moving the meta-address off chain.
Carrying the opening's ciphertext in a blob, as [ERC-BBBB](./eip-BBBB.md) specifies for ERC-KKKK's openings,
reduces history, not state, and changes nothing in this ERC.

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

The opening is an ERC-8441 announcement, and ERC-KKKK adds nothing to it.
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
| 5, ERC-DDDD's descriptor form | 34 B: a commitment to a descriptor holding the meta-address | 0.5x | 92339 |

ERC-6538 writes the entry to contract storage, one slot per 32 bytes.
Storage writes make up most of this cost, and it is paid once per recipient.
A recipient using ERC-KKKK's key source pays the `schemeId` 3 row, which ERC-8441 already requires,
and the one-slot `schemeId` 5 row,
or, with its keys in an ERC-DDDD descriptor, the descriptor-form row alone.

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
and with ERC-KKKK's key source an ERC-8441 sender or scanner that does not implement this ERC interoperates with one that does.
ERC-5564 requires the ERC that standardises a scheme to declare its `schemeId`,
and this ERC declares `schemeId` 5.

`schemeId` 5 departs from ERC-5564's conventions in three ways.
First, its registry entry is a list of base schemes, or a commitment to an ERC-DDDD descriptor, not a meta-address.
Second, a memo's `ephemeralPubKey` is empty,
so a tool that assumes `schemeId` 1 lengths has to branch on `schemeId` first.
Third, it defines none of ERC-5564's three methods,
since a memo cannot be checked without channel state.

It keeps ERC-5564's other conventions.
The view tag is the first byte of `metadata`,
which can carry ERC-5564's token metadata after it.

## Test Cases

Conformance vectors for this ERC are in the two files below.
Each row states the requirement it pins, its inputs and the expected output,
and, where a mistake is likely, the wrong output it distinguishes.

| file | rows | what it pins |
|---|---|---|
| [`vectors/section-1.json`](../assets/eip-WWWW/vectors/section-1.json) | 6 | Section 1: the offset, its range check, byte order and the view tag |
| [`vectors/section-2.json`](../assets/eip-WWWW/vectors/section-2.json) | 10 | Sections 2 to 9: memos, their stealth keys and wire shape, the address as the deciding test, the discovery entry, and the reply stream |

ERC-PPPP's `section-3.json` pins the payment stream's secrets (V5-01) and the window (V5-07),
and ERC-KKKK's `section-4.json` the `schemeId` 3 key source (V5-10 to V5-16).
ERC-DDDD's `section-7.json` pins the entry's descriptor form and how a sender reads both forms (VD-01 to VD-04).
The `V5-` prefix identifies `schemeId` 5 vectors, and the identifiers are shared across the three files.
Section 1's rows are ERC-8441's, with the same values.
`V1-06` was withdrawn in ERC-8441 when counter-based offset retries were removed; the remaining vector identifiers are retained.

Two conventions apply to the vectors:

- **The range check's failure is tested synthetically.**
No findable `ss` produces a `base` that is 0 or at least `n`,
so V1-03 and V1-04 supply `base` directly.
- **The rows start from a channel.**
V5-02 to V5-08 and V5-17 to V5-19 take ERC-KKKK V5-12's `k_pairwise` and V5-10's `spending_pk`,
so memos are pinned independently of any key exchange.
The reply rows add an initiator's `reply_pk`.

One vector from `section-2.json`:

```
V5-02  k_pairwise  = d8e180fff65cb2c76e9d0c63b542927e53623ed101b479c3d25f5a2e9e171de0
       spending_pk = 03baf7689c0a3558fb604589036a8d1e4b685d909f6e0e2c6018a14049ae64ec26
       counter 1: announce(5, d8da099cb0113f356e21b639892353e944d5173a, empty, c8)
       counter 2: announce(5, 9965f37a01c871f620f27e55cd17969815d97c2d, empty, 95)
       counter 3: announce(5, f412ef441cd151f2a103618350edb39e76ca2304, empty, 32)
```

## Security Considerations

### What this scheme protects, and what it does not

`schemeId` 5 protects the announcement layer:
the link between an announcement and its recipient,
against an adversary who reads every announcement and every registry entry.
With ERC-KKKK's key source this holds now and after the adversary builds a cryptographically relevant quantum computer (CRQC).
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
A key-source profile's strength is the channel's (ERC-PPPP Section 3, item 7),
and ERC-KKKK states its own.
Breaking one opening opens every payment on its channel, past and future,
while breaking one ERC-8441 payment without a channel opens one payment.

### What the event shape reveals

A memo is a `schemeId` 5 announcement with an empty `ephemeralPubKey`,
so an observer can count memos.
With ERC-KKKK's key source an observer cannot tell which `schemeId` 3 payments opened channels that carry memos,
since every one of them opens a channel and none is marked.
Without the channel key,
an observer can neither tell which channel a memo belongs to nor link it to its opening,
since the view tag and address of each memo are derived from the channel key.

ERC-5564's `Announcement` event records the calling account as an indexed topic.
A sender that announces every payment from one account links its own announcements to each other,
under every scheme.
A sender that wants its payments to one recipient to be unlinkable to each other SHOULD announce from separate accounts or through a relayer.

### No forward secrecy within a channel

`k_pairwise` is fixed for the life of a channel and derives every payment secret on it (ERC-PPPP, Security Considerations).
Anyone who obtains a channel key can link every past and future payment on that channel,
and derive their payment secrets.
Under a per-payment scheme the same loss affects one payment.

### Spending once a CRQC exists

Spending is secp256k1, so a CRQC breaks it the way it breaks every EOA.
A spend reveals the stealth address's public key, from which the private key can then be computed.
A CRQC also recovers `spending_sk` from the registered `spending_pk`.
From then on, anyone who holds a channel key can spend every payment on that channel,
and that includes a delegated scanner or anyone who has obtained the tracking key.
What survives a CRQC is the privacy of announcements already published,
for as long as the key source holds.
Funds need a separate migration before that point.

### Delegated scanning and delegated channels

A scanning service that can derive a channel key sees every memo on that channel, with its timing and count.
ERC-KKKK states which channels a holder of the `schemeId` 3 tracking key can derive.
A channel can also be delegated on its own by handing over `(k_pairwise, spending_pk)`,
which lets a watcher find that channel's memos and no others.
Before a CRQC neither can spend them.
Such a watcher can derive every payment secret on the channel,
so Section 6 forbids disclosing any one-time key of that channel to it.

### One-time key, payment secret and channel key

A leaked one-time key together with its `ss_i` yields the master spending key,
and so does a leaked one-time key together with its channel key.
A leaked one-time key alone yields nothing.
This follows from ERC-5564's additive derivation.
A key-source profile keeps the opening's own payment secret from giving the channel key (ERC-PPPP Section 3, item 3).

### Reply keys are authenticated to the channel

A reply-key note opens for anyone who holds `k_pairwise` (ERC-NNNN, Security Considerations),
so whoever holds the channel key can send one.
With ERC-KKKK's key source that includes anyone holding the responder's tracking key, such as a delegated scanning service.
If such a holder sends a reply key before the initiator does, and the initiator sends none,
the responder's reply memos pay the holder.
If both send one, the keys differ and Section 9 stops the reply stream.
A responder whose channel keys others may hold SHOULD confirm a reply key by other means before a reply of consequence.

A reply key also identifies the initiator to anyone who has seen `reply_pk` elsewhere, which is why Section 9 asks for a key used on one channel only.
Reply memos look like payment memos on chain, so an observer cannot tell a refund from a payment.

### Sender state

A sender that reuses a counter repeats a stealth address,
which links two payments on chain and puts both on one key (Section 4).
ERC-PPPP's Security Considerations give the rest:
a sender that may have lost state opens a new channel, and persists the counter before each payment.

### Channel flooding and scanner cost

Each open channel adds a window of up to `2 · SCAN_LOOKAHEAD` counters to derive,
and one lookup to every memo the scanner processes, for as long as it is kept live (ERC-PPPP, Security Considerations).
A scanner that derives window addresses in advance (Section 5)
pays for channels in memory, not in time per memo.
A scanner SHOULD limit the channels it keeps live (ERC-PPPP Section 7),
together with the denial-of-service countermeasures discussed in ERC-5564.
Every malformed field is a skip (Section 8),
so malformed input cannot halt a scan.

A match shows that an announcement was addressed to the recipient,
not that anything was paid:
as with `schemeId` 1, a wallet learns what arrived from the stealth address's balances.

### Downgrade

A recipient registered under `schemeId` 1 as well as `schemeId` 3
can be paid under `schemeId` 1 by any sender,
and that payment has no post-quantum announcement privacy and opens no channel under ERC-KKKK.
Section 3 forbids memos on a channel whose base scheme the recipient's entry does not list,
so a recipient controls which key sources its channels can come from.
A sender that cannot obtain the descriptor an ERC-DDDD entry commits to sends no memo,
which an attacker who blocks the fetch can force; it pays under the base scheme instead (ERC-DDDD, Security Considerations).

### View tag

The view tag is one byte of a digest of a payment secret,
separate from the digest that yields the offset.
It tells an observer without the payment secret nothing,
and unlike `schemeId` 1 it does not shorten the offset digest.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
