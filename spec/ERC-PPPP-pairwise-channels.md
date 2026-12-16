---
eip: PPPP
title: Pairwise channels
description: The state and rules of a channel between two parties who share a 32-byte key, for any key source and any use
author: namnc (@namnc)
discussions-to: <ethereum-magicians thread, to be opened>
status: Draft
type: Standards Track
category: ERC
created: 2026-12-16
requires: 5564
---

## Abstract

This ERC specifies a pairwise channel:
the state two parties keep once they share a 32-byte channel key, and the rules for using it.
From the key, a label and a counter, both parties derive a fresh secret for each message,
with no public-key operation and nothing on the wire that names the counter.

The channel does not specify how the key is agreed, or what the secrets are used for.
A key-source profile specifies how both parties obtain the key from one message, the opening.
A usage profile specifies what each secret is used for and how a message is recognised.
This ERC states what each kind of profile has to guarantee.
[ERC-KKKK](./eip-KKKK.md) specifies a key-source profile for [ERC-8441](./eip-8441.md)'s `schemeId` 3,
[ERC-WWWW](./eip-WWWW.md) a usage profile, [ERC-5564](./eip-5564.md)'s `schemeId` 5, for stealth payments,
[ERC-NNNN](./eip-NNNN.md) a usage profile for encrypted notes,
[ERC-BBBB](./eip-BBBB.md) a delivery mechanism that carries ERC-KKKK's openings in blobs,
and [ERC-DDDD](./eip-DDDD.md) a registry entry that tells a sender which of these a recipient accepts.

## Motivation

A post-quantum key exchange is expensive to publish.
An ML-KEM-1024 ciphertext is 1568 bytes, cannot be compressed or aggregated,
and costs its recipient a decapsulation to scan.
Many messages go between parties who have exchanged before, e.g., salaries, subscriptions or regular suppliers.
For these the exchange does not need to be repeated:
after one exchange both parties share a secret,
and a pseudorandom function (PRF) over a counter gives each later message a fresh secret.

Where the key comes from, what the secrets are for, and how messages travel change for different reasons.
A cheaper or stronger exchange, a new way to carry a ciphertext,
and a new use such as payment notifications should each be possible without changing the others.
So this ERC specifies only the channel,
and leaves the key exchange to key-source profiles and the use of the secrets to usage profiles.

On the other hand, both parties have to keep state, and a channel has no forward secrecy.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

### 1. Notation

- `a || b` is byte concatenation.
- `u128be(i)` is the integer `i` as 16 bytes, most significant byte first.
- `SHA256` is SHA-256 as specified in Federal Information Processing Standard (FIPS) 180-4.
- Domain separators and labels are ASCII strings used as written, with no length prefix and no terminator.

### 2. Channels

A channel is shared by two parties.
Its state is a 32-byte channel key `k_pairwise`, the role each party holds,
and, for each stream the party uses, a sender's counter or a scanner's window.

- A **key-source profile** (Section 3) specifies how both parties obtain `k_pairwise` from one message, the **opening**.
  The party that sends the opening is the **initiator**, and the party it is addressed to is the **responder**.
- A **stream** is one usage profile used in one direction (Section 4).
  Each message on a stream uses the stream's next counter, and its secret is derived from `k_pairwise`, the stream's label and the counter.
- A **usage profile** (Section 8) specifies what each secret is used for,
  how the receiving party recognises a message,
  and how messages are carried.

```
opening, under a key-source profile:
  initiator : send the opening; derive k_pairwise from it
  responder : authenticate the opening; derive k_pairwise; open the channel

message on the stream labelled L, counter i = 1, 2, ...:
  sender    : s = SHA256(L || k_pairwise || u128be(i)); build and send the message    (usage profile)
  scanner   : for each open channel, try each counter c in the stream's window         (Section 6)
              with the usage profile's test under SHA256(L || k_pairwise || u128be(c))
```

### 3. Key-source profiles

A key-source profile specifies how the initiator derives `k_pairwise` when it sends an opening,
and how the responder derives it when it authenticates that opening.
A profile MUST satisfy the following:

1. **Output.** Both parties obtain the same 32-byte `k_pairwise`.
   The profile states what else each party obtains that a usage profile may need,
   such as the responder's secp256k1 spending public key.
2. **Opening on authentication only.** The responder derives a channel only from an opening it has authenticated under the profile's own rules.
   For an opening that is an ERC-5564 payment under a `schemeId` `b`,
   authenticating means matching the payment under `b`'s own rules, which compare the announced `stealthAddress`.
   The responder MUST NOT open a channel from an opening it has not authenticated,
   for example because a decapsulation or a view tag succeeded.
3. **Domain separation.** `k_pairwise` and any secret the opening itself uses,
   such as the payment secret of an opening that is a payment,
   MUST NOT be derivable from one another.
4. **Freshness.** Two openings made with independent randomness give independent channel keys.
   The same opening, delivered again, gives the same channel key.
5. **Recoverability.** The responder can recompute `k_pairwise` from its own keys and the opening's public data alone.
6. **Availability.** The opening's public data that item 5 needs MUST remain retrievable by the responder for as long as the responder may need to rebuild the channel.
   A profile that places any of it where it can be pruned,
   such as an [EIP-4844](./eip-4844.md) blob,
   MUST specify how a responder obtains it after it is pruned,
   and how the responder authenticates what it obtains (Section 9).
7. **Strength.** A profile MUST state against which adversaries `k_pairwise` stays secret.
   A channel is no stronger than its opening.
8. **Authentication.** A profile MUST state what the opening tells each party about the other:
   whether the initiator knows that only the responder, or holders of keys the responder delegated, can derive `k_pairwise`,
   and whether the responder learns anything about the initiator, such as a key.
   A usage profile whose stream runs from the responder to the initiator needs this to know what it must obtain by other means (Section 8, item 7).

One opening opens at most one channel.
A profile for openings announced under an ERC-5564 `schemeId` `b` MUST NOT be applied to announcements under any other `schemeId`.
ERC-KKKK specifies the profile for `schemeId` 3,
and ERC-BBBB a form of its opening that places its ciphertext in an EIP-4844 blob, as item 6 allows.
Profiles for other key sources can be specified by other ERCs.

### 4. Streams

A stream is named by its **label**, which its usage profile assigns,
and runs in one direction: from the initiator to the responder, or from the responder to the initiator.
The secret of the stream labelled `L` at counter `i` is

```
s(L, i) = SHA256(L || k_pairwise || u128be(i))        i ≥ 1                32 B
```

1. Labels MUST be distinct across all streams of all usage profiles.
   `k_pairwise` and the counter have fixed lengths, so distinct labels give distinct hash inputs.
2. Counter 0 is never derived on any stream.
   A stream's first counter is 1.
3. The counter is derived on both sides and MUST NOT be published.
   Both parties MUST encode it exactly as `u128be`,
   since a different width or byte order derives a different secret.

### 5. Sender

From an opening, a party that sends on a stream keeps the channel:
`k_pairwise`, what the usage profile needs from the opening,
and, for each stream it sends on, the next counter, 1.
For each message it takes the stream's next unused counter `i`, derives `s(L, i)`,
and builds and sends the message as the usage profile specifies.

The counter is per stream.
A sender MUST use each counter of a stream at most once, in increasing order.
What a repeated counter costs is the usage profile's to state (Section 8).
A sender MUST persist the next unused counter before it sends the message that uses it,
so that a crash cannot lead it to reuse a counter.
A counter persisted but never sent leaves a gap, which a scanner's window absorbs (Section 6).
A usage profile MAY require a sender to skip a counter whose secret it cannot use;
the sender then uses the next one.
A counter MUST be less than 2^128 - 1, so that the next counter still fits in 16 bytes.

A sender MAY keep more than one channel to the same party.
A sender that loses a channel's state, or may have, SHOULD open a new channel.
A sender SHOULD also open a new channel after a long period without messages,
since a scanner MAY stop scanning an idle channel (Section 7).
A sender SHOULD keep what it needs to deliver the opening again (Section 7) for as long as it keeps the channel.

### 6. Scanner

A party that receives on a stream, the **scanner**, keeps for that stream of each open channel
`h`, the highest counter it has matched on the stream,
and which counters in `(h - SCAN_LOOKAHEAD, h]` it has matched.
The stream's window is every counter `c` with

```
c ≥ 1,   h - SCAN_LOOKAHEAD < c ≤ h + SCAN_LOOKAHEAD,   and c not yet matched
SCAN_LOOKAHEAD = 20
```

A message matches a stream at counter `c` in its window if the usage profile's test accepts it under `s(L, c)`,
and a scanner MUST NOT report a message that matches no stream.
On a match the scanner reports the message as the usage profile specifies, records `c` as matched,
and sets `h` to `c` if `c` is greater.
A scanner MUST try every counter in the window of every open stream,
and MAY try more: a larger `SCAN_LOOKAHEAD`, or counters below the window.
The counters above `h` absorb gaps the sender left (Section 5),
and those below `h` find messages delivered out of order.

**Openings.** When a scanner authenticates an opening under a key-source profile it implements and accepts,
it derives `k_pairwise` and opens the channel,
with `h = 0` and counter 0 matched on each stream it receives on,
unless it already holds that channel (Section 7).

### 7. Channel state

**Opening.** A scanner MUST NOT open a channel it already holds.
An opening for a channel the scanner already holds is a replay:
the scanner MUST NOT report anything the opening carries a second time,
and MUST NOT reset any stream's `h` or matched counters.
An opening for a channel the scanner does not hold opens it,
whether it is the first delivery of that opening or a later one.

**Re-delivery.** A scanner can miss an opening,
for example because it was not running while the opening's data was retrievable (Section 3, item 6).
Anyone holding the opening's public data can then deliver it again:
the initiator, by any delivery mechanism or by publishing the same opening again where its key source allows it,
or anyone who kept a copy.
The responder authenticates delivered data under the key-source profile's rules (Section 3, item 2).
For an opening that is an ERC-5564 payment, that means matching it against the original announcement's `stealthAddress`.
A scanner that opens a channel from an opening published again, or delivered by another mechanism,
MUST then scan the messages published since the opening's first publication,
in the order they were published (block order, for messages on chain),
with the window of Section 6.
A new opening does not re-deliver an old one:
it opens a different channel, and whatever the old opening carried still needs the old opening.

**Roles.** The channel key is symmetric,
so a sender's own messages match the sender's own derivation.
A wallet that both sends and receives MUST keep the streams it sends on
apart from the streams it scans,
and MUST NOT match messages against a stream it sends on.
Otherwise it reports a message it sent to a counterparty as a message it received.
Persisted channel state SHOULD record which of the two roles it belongs to,
and an implementation MUST NOT restore it into the other role.

**Idle channels.** A scanner MAY stop deriving the windows of a channel that has had no message for a period of its choosing.
A scanner that does so MUST NOT present the channel to its user as live,
and SHOULD keep enough to resume it, such as the channel key, what the usage profile needs and each stream's `h`.
Resuming then only needs a rescan of that channel's messages since it was retired.
This ERC does not specify the period.

**Recovery.** Channel state is derivable from the openings and messages, for as long as their delivery mechanisms keep them.
A responder who has lost it SHOULD rebuild it by processing every opening under each key source it accepts
and then every message against the channels opened,
in the order they were published, with the window of Section 6.
A recovering scanner MAY use a larger `SCAN_LOOKAHEAD`.

### 8. Usage profiles

A usage profile specifies, for each of its streams:

1. **Label and direction.** The stream's label (Section 4), and whether it runs from the initiator or from the responder.
2. **Use of the secret.** What `s(L, i)` is used for, and the message a sender builds from it.
3. **Match test.** How a scanner decides that a message is on the stream at counter `c`, given `s(L, c)`.
   The test MUST be decided by a check that a message made under another channel key, label or counter passes with negligible probability.
   A short tag MAY select candidate counters, but MUST NOT decide a match by itself.
4. **Repeated counter.** What a repeated counter costs.
5. **Lost channel key.** What a lost `k_pairwise` costs,
   and so which key-source profiles it may be used with.
6. **Wire format and delivery.** How a message is encoded, and how it is delivered (Section 9).
7. **Other inputs.** What it needs beyond `k_pairwise`, such as a spending key, and where it obtains it.
8. **Duplicates.** How a scanner recognises a message delivered more than once.

ERC-WWWW specifies the usage profile of ERC-5564 `schemeId` 5, stealth payments,
and ERC-NNNN the usage profile of encrypted notes.
A recipient's ERC-DDDD descriptor lists, as suites, the usage profiles it accepts on each key source's channels.

### 9. Delivery

Openings and messages reach the other party by a delivery mechanism,
such as an ERC-5564 announcement, an EIP-4844 blob, a mailbox, or a direct transfer.
A profile that specifies one MUST state:

1. **Retention.** How long the mechanism keeps the data, and who keeps it after that.
2. **Authentication.** What lets the receiving party authenticate delivered data without trusting the deliverer.
3. **Exposure.** What the mechanism shows observers, such as timing, size, the sending account, and a second delivery of the same data.

A receiving party MUST accept a delivered opening only if it authenticates under its key-source profile (Section 3, item 2).
ERC-BBBB specifies blob delivery for ERC-KKKK's openings, and states these three items for it.
A recipient's ERC-DDDD descriptor lists the mechanisms it reads each key source's openings from.

### 10. Errors and skips

| condition | behaviour |
|---|---|
| message matching no counter in any open stream's window | skip |
| opening for a channel already open | skip, with nothing reported again (Section 7) |
| opening not authenticated under its key-source profile | skip, and no channel is opened (Section 3, item 2) |
| a sender's counter would repeat or reach 2^128 - 1 | error, at the sender |

A message that matches no window can be a message to someone else,
a message from a sender that skipped past the window, or a message on a channel the scanner retired.
A scanner cannot tell these apart, so it skips the message.

## Rationale

### Why a channel

A per-message key exchange publishes its ciphertext with every message.
A channel publishes it once per pair of parties.
After the opening both parties share `k_pairwise`,
and a PRF over a counter gives each later message a fresh secret without another public-key operation.
The same construction is used by Bitcoin Improvement Proposal (BIP) 47 reusable payment codes,
which derive many addresses per sender and recipient from one notification and an index,
and by Aztec's tag hopping and Starknet's channels.
It matters more in the post-quantum setting:
ML-KEM has no small ciphertext and no cheap partial check,
so each per-message exchange costs 1568 bytes to publish and a decapsulation to scan.

### Why the key source and the use are separate

The channel needs only a shared key.
It is the same whatever produced the key and whatever its secrets are for,
and so are the scanner's window, its state and its replay rules.
Specifying it once lets a key exchange gain channels by a profile of a few hashes,
lets a scanner support a new key source without a second message format,
and keeps choices that are still open, such as where a post-quantum ciphertext is carried,
out of the channel.
Sections 3 and 8 state what each kind of profile has to provide,
so a new one can be checked against a list rather than against one example.

### Why the counter is not on the wire

A counter in each message would show every observer the position of each message in its channel,
and the age of a channel from a large counter.
Both sides derive the counter instead.
In turn, a scanner tries a window of counters,
and misses a sender that skips more than `SCAN_LOOKAHEAD` counters until it recovers (Section 7).
`SCAN_LOOKAHEAD` is fixed at 20, as BIP 44 fixes its gap limit at 20,
because implementations have to agree on it.
Each counter in a window costs one SHA-256 call for its secret, plus what the usage profile's test costs,
and a window has at most `2 · SCAN_LOOKAHEAD` counters.

### Why the window extends below the highest matched counter

Messages are delivered separately.
A sender that publishes from several accounts, or through a relayer, does not control the order in which they are included.
If the window only covered counters above the highest one matched,
a message included after a later one would be missed.
The window therefore also covers `SCAN_LOOKAHEAD` counters below it,
and the scanner remembers which of those it has matched, so a replayed message is not reported twice.

### Why the secret is SHA-256 of the label, the channel key and the counter

After the opening both parties hold `k_pairwise` and need a PRF over the counter.
SHA-256 under a label, with fixed-length inputs, serves as that PRF.
The secret does not need to bind the opening's public data again,
since the key-source profile binds it into `k_pairwise`.
The label separates streams, so one channel key can serve several streams without two of them sharing a secret.

### Why counters start at 1

Counter 0 is left to the opening.
An opening may carry something of its own, such as a payment under its own secret,
and leaving counter 0 out of every stream keeps a usage profile from giving it a second secret derived from `k_pairwise`.
Every stream then starts at 1, and the window rules are the same on every stream.

### Why each stream has its own counter

Streams of different usage profiles have different send rates, delivery mechanisms and recovery paths.
With a counter shared by all streams, a gap in one stream would look like a gap in another,
and recovering any one stream would need all of them.
The cost is a window per stream on the scanner.

## Backwards Compatibility

This ERC defines no on-chain format, contract or `schemeId`.
Its key-source and usage profiles define those, together with their compatibility.

## Test Cases

Conformance vectors for this ERC are in [`vectors/section-3.json`](../assets/eip-PPPP/vectors/section-3.json).
Each row states the requirement it pins, its inputs and the expected output,
and, where a mistake is likely, the wrong output it distinguishes.

| row | what it pins |
|---|---|
| V5-01 | `s(L, i)` under ERC-WWWW's label, for counters 1, 2 and 2^64, and the `u128be` encoding of the counter |
| V5-07 | the window (Section 6): which counters a scanner tries, and the order-independence and replay rules, carried by ERC-WWWW memos |

Both rows start from the channel key of ERC-KKKK's V5-12,
so they pin the channel independently of any key exchange.
V5-07 carries its messages as ERC-WWWW memos, and its expected outcomes are the window's.

```
V5-01  k_pairwise = d8e180fff65cb2c76e9d0c63b542927e53623ed101b479c3d25f5a2e9e171de0
       s(L, 1)    = 2bd6df09e08c918174c6bc74c14efc3f617257a5e86b0a633cb877452b58d3dc
       s(L, 2)    = 7ee5e4993c9427ca2a7977dc503f295c827af2ccce67c7fde2670133546d1758
       s(L, 2^64) = 05c7a61bd215fede00f8a28c6f368fdb773b6d18c2ea7ce514ce868ad203413e
       where L = "pq-stealth/pairwise-payment/v1"

V5-07  SCAN_LOOKAHEAD = 20, a channel just opened (h = 0); messages sent at counters 21, 20, 1, 1, 21, 41, 2, 22
       skip, match 20, match 1, skip, match 21, match 41, skip, match 22
```

## Security Considerations

### A channel is no stronger than its opening

Every secret on a channel is derived from `k_pairwise`,
so whoever can derive `k_pairwise` from the opening can derive every secret on every stream of the channel.
A key-source profile's strength is the channel's (Section 3, item 7).
Breaking one opening opens every message on its channel, past and future,
while breaking one per-message exchange opens one message.

### No forward secrecy within a channel

`k_pairwise` is fixed for the life of a channel and derives every secret on it.
Anyone who obtains a channel key can link every past and future message on that channel,
and derive their secrets.
Under a per-message exchange the same loss affects one message.
A sender that wants to limit it SHOULD open a new channel from time to time,
at the cost of one opening each.

### One key, several streams

The label keeps the streams of one channel from sharing a secret,
but every stream is derived from the same `k_pairwise`.
A leaked channel key exposes every stream on the channel, whatever its usage profile.
A deployment that wants two uses kept apart opens a separate channel for each.

### Delegating a channel key

A party that hands `k_pairwise` to a watcher lets it derive every secret on every stream of that channel, and of no other.
Each usage profile states what such a watcher can then do,
and what must never be disclosed to it together with the channel key.

### Sender state

A sender that reuses a counter suffers what the usage profile states (Section 8, item 4).
A sender that loses its counter and guesses too high is missed by scanners until they recover,
and one that guesses too low reuses a counter.
The receiving party cannot detect either in time to warn the sender.
Hence a sender that may have lost state opens a new channel,
and persists the counter before each message.

### Lost openings

A responder that never processes an opening holds no channel,
and every message on it is skipped as a message that matches no window,
until the opening is delivered again (Section 7).
A key-source profile that carries its opening data where it can be pruned makes this more likely,
which is why Section 3, item 6 requires it to specify recovery.

### Channel flooding and scanner cost

Anyone who can make a responder authenticate an opening can make it open a channel.
Each open channel adds a window of up to `2 · SCAN_LOOKAHEAD` counters per stream to derive,
and work to every message the scanner processes, for as long as it is kept live.
A scanner cannot tell an attacker's channels from real ones,
nor channels whose sender will send messages from channels whose sender never will.
Section 7 lets a scanner stop deriving idle channels,
and a scanner SHOULD limit the channels it keeps live with such a policy.
To keep a channel live under such a policy, an attacker has to pay for a message in every period.
Every malformed field is a skip (Section 10),
so malformed input cannot halt a scan.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
