# Architecture: a pairwise channel core, with key-source and usage profiles

This note is not normative.
It describes how the draft splits into modules.
The specification is six documents, and nothing here changes what they require:

- [ERC-PPPP](./ERC-PPPP-pairwise-channels.md), pairwise channels: the core, C;
- [ERC-WWWW](./ERC-WWWW-schemeid5.md), stealth payments on pairwise channels: the SAP usage profile, `schemeId` 5, with its reply stream;
- [ERC-KKKK](./ERC-KKKK-erc8441-channel-keys.md), pairwise channel keys from ERC-8441 payments: a key-source profile, B;
- [ERC-NNNN](./ERC-NNNN-channel-notes.md), encrypted notes on pairwise channels: a second usage profile;
- [ERC-BBBB](./ERC-BBBB-erc8441-blob-delivery.md), blob delivery for ERC-8441 payments: a delivery mechanism, D, for ERC-KKKK's openings;
- [ERC-DDDD](./ERC-DDDD-channel-descriptors.md), channel descriptors: the registry, A, and the suites, E.

A section number such as ERC-PPPP §7 refers to that document, and "Section 3.2" to this note.
Where this note proposes something the specification does not say, it marks it **proposed**.

## 1. Why split

The first draft put five concerns under `schemeId` 5, in one document:

- **Where the channel key comes from.** An ERC-8441 opening, now ERC-KKKK.
- **The channel's state.** The counter, the window, and persistence, now ERC-PPPP §4 to §7.
- **What each counter's secret is for.** An ERC-5564 stealth payment, now ERC-WWWW §1, §2, §6 and §7.
- **How messages reach the recipient.** ERC-5564 event logs (ERC-WWWW §7, and ERC-KKKK's Rationale, "Ciphertext transport, re-delivery and key rotation").
- **Discovery.** The ERC-6538 entry, now ERC-WWWW §3, and its descriptor form, ERC-DDDD.

They change for different reasons:

- Moving the ML-KEM ciphertext into a blob changes delivery and nothing else (ERC-BBBB).
- Rotating a viewing key changes the registry and the key source, not the channels already open.
- A shielded pool's payment notification wants the counter and the window, but not an ERC-5564 address.
  That notification is Step 1 of Kukreti, Gupta, Kaptchuk and Miers,
  *A note on decomposing Zerocash and Zexe-style protocols for post-quantum and post-compromise security*
  (v0.3.1, 12 December 2026, secparam.com), cited below as "the secparam note".
- A different first contact wants the channel without ERC-8441.
  The first contact could use another KEM, or an existing messenger session.

The secparam note's property (5), cryptographic modularity, asks that the assumptions of each piece can be chosen independently.
That is the aim of this split.

## 2. The modules

```
 E  suite registry      which (key source, usage) pairs a recipient accepts
 A  registry            the recipient's keys: where they are published, how they are fetched and rotated
 ──────────────────────────────────────────────────────────────────────────────────────
 B  key-source profile  ERC-8441 opening | ERC-5564 schemeId 1 | messenger exporter | pq-envelope INIT
                          │  k (32 B), and the two roles
                          ▼
 C  pairwise core       streams; a counter and a window per stream; state; backup
                          │  s = SHA256(label ‖ k ‖ u128be(i))
                          ▼
    usage profile       SAP (schemeId 5) | encrypted note | tag only
 ──────────────────────────────────────────────────────────────────────────────────────
 D  delivery            ERC-5564 log | EIP-4844 blob | mailbox | out of band
                        carries a key source's messages and a usage profile's messages
```

| module | owns | in the specification |
|---|---|---|
| A, registry, retrieval and rotation | the recipient's keys; where they are published; how a sender fetches and checks them; rotation; delegation | ERC-8441's ERC-6538 entry under `schemeId` 3; ERC-DDDD, a commitment to a descriptor that can carry the keys; ERC-KKKK's Rationale, "Viewing-key rotation and delegation" |
| B, key-source profiles (the PKE handshake) | `k`, the two roles, recovery of `k` | ERC-PPPP §3 (the requirements); ERC-KKKK (the `schemeId` 3 profile) |
| C, core (the symmetric pairwise state) | streams, counters, windows, state, backup | ERC-PPPP §2 and §4 to §7 |
| usage profiles | what a stream secret is for, the match test, the wire format, what a reused counter costs | ERC-PPPP §8 (the requirements); SAP only: ERC-WWWW |
| D, delivery | carrying messages for B and for the usage profiles | ERC-5564 logs; ERC-BBBB, blobs for ERC-KKKK's openings; ERC-PPPP §3 item 6, §7 ("Re-delivery") and §9 |
| E, suite registry | which key sources, usage profiles and delivery mechanisms a recipient accepts | ERC-WWWW §3: the `schemeId` 5 entry lists key sources, and SAP is implied; ERC-DDDD: SUITE and DELIVERY records in a descriptor |

A stealth address protocol (SAP) is one usage profile.
`schemeId` 5 names that profile, not the core.
ERC-5564's `schemeId` namespace is for stealth address schemes,
and only SAP announces there.

## 3. C: the pairwise core

### 3.1 Inputs

A key-source profile gives the core three things:

- `k`, 32 bytes.
- Two roles: the **initiator**, who sent the key-source message, and the **responder**, who received it.
  Under an ERC-8441 opening, the payer is the initiator and the recipient is the responder.
- What each party learns about the other (Section 5).

The core identifies a channel by `k`, as the code does today (`ScannerChannels::holds`).
A key-source message that gives a `k` already held opens nothing (ERC-PPPP §7).

### 3.2 Streams

A stream is one usage profile used in one direction.
Each stream has a label, and its secret at counter `i` is

```
s(stream, i) = SHA256(label(stream) ‖ k ‖ u128be(i))        i ≥ 1
```

This is ERC-PPPP §4's construction, and under SAP's label it is ERC-WWWW §2's payment secret.
SAP's initiator-to-responder stream kept the label `"pq-stealth/pairwise-payment/v1"` through the split,
so every vector stayed valid.
Labels MUST be distinct across all streams of all usage profiles.
`k` and the counter have fixed lengths, so distinct labels give distinct hash inputs without a length prefix.

Counter 0 is never derived in any stream.
In SAP's forward stream it is the slot that the opening's own payment occupies.
Elsewhere it is unused, so every stream starts at 1 and follows the same window rules.

| stream | label | status |
|---|---|---|
| SAP, initiator to responder | `pq-stealth/pairwise-payment/v1` | specified (ERC-WWWW §2) |
| SAP, responder to initiator | `pq-stealth/pairwise-payment-reply/v1` | specified (ERC-WWWW §9) |
| note, initiator to responder | `pq-stealth/pairwise-note/v1` | specified (ERC-NNNN §2) |
| note, responder to initiator | `pq-stealth/pairwise-note-reply/v1` | specified (ERC-NNNN §2) |

**Direction.** With a label per direction, a wallet's outgoing and incoming streams on one channel derive different secrets.
So a wallet cannot match its own payments on that channel.
ERC-PPPP §7 ("Roles") gets the same result by requiring the streams a wallet sends on and the streams it scans to be stored apart.
The stored role is still needed: it says which of the two labels is outgoing.

**Replies under an ERC-8441 opening.**
A SAP payment from the responder to the initiator needs the initiator's `spending_pk`.
An ERC-8441 opening neither carries nor authenticates it: the payer is anonymous to the recipient.
So a reply stream needs one of two things:

- a key source that authenticates both parties, or
- the initiator's spending key sent to the responder, bound to the channel.

ERC-WWWW §9 takes the second, and the channel itself carries the key:
the initiator sends a reply key in an encrypted note (ERC-NNNN §4, type `0x02`),
which the AEAD authenticates to the channel.
The reply key SHOULD serve one channel only, so the initiator reveals no meta-address,
and sending it is the initiator's choice: no reply memo may be sent before it.
The key is authenticated to the channel, not to the initiator:
under ERC-KKKK a holder of the responder's tracking key can also send one,
which is why two different reply keys on one channel stop all replies (ERC-WWWW §9, item 4).

### 3.3 Counters and windows

**Each stream has its own counter and its own window.** This is decided.

Different streams have different send rates, different delivery, and different recovery.
A shared counter would cause two problems:

- A gap in one stream would show up as a gap in another.
  For example, notes delivered off chain never appear on chain.
- Recovering any one stream would mean rescanning all of them.

The cost is a window per live stream on the scanner, of `2 · SCAN_LOOKAHEAD` candidates.
A channel that only uses SAP's forward stream costs what it costs today.

The sender's rules are ERC-PPPP §5's, for each stream: use counters in increasing order, and persist the next counter before using it.
What a reused counter costs is set by the usage profile (Section 4).
The scanner's rules are ERC-PPPP §6's, for each stream: the window `(h − SCAN_LOOKAHEAD, h + SCAN_LOOKAHEAD]` and the set of matched counters.
The window logic does not depend on what is being matched.
The usage profile supplies the test.

### 3.4 State, backup and recovery

| state | held by | recoverable from | if it is lost |
|---|---|---|---|
| `k` | responder | the key-source message and the responder's keys (Section 5, item 5) | SAP: memo payments cannot be spent until `k` is recovered. Note: messages cannot be read |
| `k` | initiator | its own records only. Under ERC-8441 the payer cannot recompute `ss_ec` and `ss_pq` from public data | the initiator opens a new channel (ERC-PPPP §5) |
| next counter, per stream | sender | its own records. Rescanning its own on-chain stream is open (below) | SAP: a reused counter is fatal; a guess that is too high is missed by the scanner |
| `h` and the matched set, per stream | scanner | a rescan of the stream with the window (ERC-PPPP §7, "Recovery") | nothing, once rescanned |
| role | both | must be stored with the channel | a wallet matches its own payments |

**Sender counter recovery.**
A sender can derive the addresses of its own stream and look for them on chain, as a scanner would.
The danger is a payment that was signed but not yet included.
A sender that recovers its counter from the chain while such a payment is in flight reuses that payment's counter.
This is why ERC-PPPP §5 tells a sender that may have lost state to open a new channel instead.
A recovery rule would have to continue far enough above the highest counter found to clear every payment still in flight,
and stay within the scanner's window.
This is **open**.

**Backup in the secparam note's sense** (**proposed**).
The note's §7.1 backs up state with ciphertexts the owner writes to itself, under keys derived from the seed, and found by a PRF tag.
This is the core with a degenerate key source:

- `k` is derived from the wallet's own seed;
- the initiator and the responder are the same wallet;
- the usage profile is an encrypted note.

A sender would post its channel keys and stream counters this way.
That covers the part of its state that ERC-8441 cannot rebuild.
It costs one note per update.
It inherits the note's stated tension: whoever steals the seed reads the history.

### 3.5 One key, several usage profiles

**One `k` may serve several usage profiles, kept apart by their labels.** This is decided.

This needs one handshake per pair, not one per usage.
The consequence is that a leaked `k` exposes every stream on the channel:

- the links between its payments, and their payment secrets;
- the contents of its notes.

A deployment that wants these kept apart can open one channel per usage profile, which needs no change to the core.
ERC-PPPP's Security Considerations state this ("One key, several streams").

**Delegation granularity** (**open**).
Handing `k` to a watcher hands over every stream on the channel.
Delegating one stream on its own would need a key per stream, for example `k_stream = SHA256(label ‖ k)`.
That changes SAP's derivation, and with it the V5-01 to V5-08 vectors.
A narrower delegation that needs no change is a precomputed list of one stream's addresses for a range of counters.

## 4. Usage profiles

A usage profile states what ERC-PPPP §8 lists:

1. Its labels, one per direction it supports.
2. What a stream secret `s` is used for.
3. Its match test.
   The test must be decided by a check that a message on another channel cannot pass, not by a short tag alone.
4. What a reused counter costs.
5. What a lost `k` costs.
   This fixes the recoverability the profile needs from a key source (Section 8).
6. Its wire format, and the delivery mechanisms (Section 6) it allows.
7. What it needs beyond `k`, for example from the registry (Section 7).
8. How a scanner recognises a message delivered twice.

### 4.1 SAP: `schemeId` 5

- **Labels.** The forward label `"pq-stealth/pairwise-payment/v1"` (ERC-WWWW §2)
  and the reply label `"pq-stealth/pairwise-payment-reply/v1"` (ERC-WWWW §9).
- **Use of `s`.** An ERC-5564 stealth payment: the offset `H(s)`, the view tag and the address (ERC-WWWW §1 and §2).
  The spend key is `stealth_sk = spending_sk + H(s)` (ERC-WWWW §6).
- **Match.** The view tag, then the address.
  The address decides (ERC-WWWW §5).
- **Reused counter.** Fatal.
  The address repeats, so the two payments are linked on chain and sit on one key (ERC-WWWW §4).
- **Lost `k`.** Memo payments cannot be spent, because `stealth_sk` needs `H(s_i)`.
  So SAP may only be used with key sources whose `k` the recipient can recover from its own backup (Section 5, item 5),
  or with a backup of `k` (Section 3.4).
- **Wire.** `announce(5, address, empty, view_tag ‖ optional token metadata)` (ERC-WWWW §7), delivered as an ERC-5564 log.
- **From the registry.** The recipient's `spending_pk` under the key source.
  The reply stream pays the initiator's reply key instead, which a note carries (Section 3.2).

### 4.2 Encrypted note: ERC-NNNN

- **Labels.** `"pq-stealth/pairwise-note/v1"` from the initiator and `"pq-stealth/pairwise-note-reply/v1"` from the responder (ERC-NNNN §2).
- **Use of `s`.** An AES-256-GCM-SIV key and an 8-byte note tag, each `SHA256` of `s` under its own separator (ERC-NNNN §3).
- **Match.** The tag selects a candidate counter, and the AEAD decides.
  A tag match whose `Open` fails records nothing (ERC-NNNN §5).
- **Reused counter.** The AEAD is fixed as AES-256-GCM-SIV with a zero nonce, as pq-envelope uses it,
  so a reuse shows only whether two notes are identical; under AES-GCM it would be catastrophic.
  The repeated tag links the two notes (ERC-NNNN §8, item 4).
- **Lost `k`.** It depends on what the note carries.
  In the secparam note the notification carries the opening of a note, which the recipient needs to claim the funds.
  There, a lost notification is covered by expiry and reclaim.
- **Wire.** `note_tag ‖ Seal(note_key, 0^12, type ‖ body, "")`, at least 25 bytes.
  The type is inside the ciphertext: `0x01` data, `0x02` a reply key (ERC-NNNN §4).
  It can be delivered as a contract event, in a blob, through a mailbox, or out of band.
  It does not fit an ERC-5564 announcement, which needs a stealth address.

This is the secparam note's Step 1: the payer sends the opening of a note to the payee over a channel.
Here, that channel is symmetric and post-quantum, set up once by a key source,
and the same handshake can serve both ERC-5564 payments and the notifications of a shielded pool.

### 4.3 Tag only (**proposed**)

The secret gives a short tag, and the message is the tag.
A match is a tag equality, so it has false positives,
and the application must decide by a check of its own, as SAP decides by the address.
This is for detection hints that point at something else.

## 5. B: key-source profiles

A key-source profile states the following.
Items 1 to 7 are ERC-PPPP §3's requirements, which no longer assume an ERC-5564 base payment.
Item 8 is ERC-PPPP §3's last item, added with the reply stream.

1. **Output.** Both parties obtain the same 32-byte `k`, and the profile assigns the two roles.
2. **Opening on authentication only.** A party opens a channel only from a key-source message it has authenticated under the key source's own rules.
   For an ERC-5564 key source, authenticating means matching the announced stealth address (ERC-PPPP §3, item 2).
3. **Domain separation.** `k` and any secret the key source itself uses MUST NOT be derivable from one another.
4. **Freshness, and opening once.** Independent messages give independent keys.
   The same message, delivered again, gives the same `k` and opens nothing new.
5. **Recoverability.** The profile states from what the responder can recompute `k`.
6. **Availability.** The data item 5 needs stays retrievable, or the profile specifies how it is recovered and authenticated (ERC-PPPP §3, item 6).
7. **Strength.** The profile states against which adversaries `k` stays secret.
   A channel is no stronger than its opening.
8. **Authentication.** The profile states which party is authenticated to the other, and what each learns about the other.
   This decides whether reply streams are possible (Section 3.2).

| key source | `k` from | authenticates | the responder recovers `k` from | strength | status |
|---|---|---|---|---|---|
| ERC-8441 opening, `schemeId` 3 | `hybrid_combine("pq-stealth/pairwise/v1", …)` over the payment's six inputs | the responder only | its seed and the opening's announcement | hybrid: secp256k1 ECDH and ML-KEM-1024 | specified (ERC-KKKK) |
| ERC-5564 `schemeId` 1 | its ECDH shared secret, under a new separator | the responder only | its seed and the announcement | classical only: broken by a CRQC, and openings can be harvested now | possible |
| messenger exporter, for example `MLS-Exporter` (RFC 9420) | the session's exporter, under a label | both, as the session does | the messenger's own backup, if it has one | the session's | proposed |
| pq-envelope `INIT` | an HKDF expansion of its root, under a label | the responder; the initiator only through its optional `AUTH` message | its decapsulation key and the `INIT`, if the `INIT` is kept | X-Wing: ML-KEM-768 and X25519 | candidate |
| the wallet's own seed | a seed derivation | not applicable | the seed | symmetric | backup only (Section 3.4) |

**pq-envelope**, as reviewed at commit `eebf9b5`.
It would need two changes to serve as a key source:

- **Opening once (item 4).** Its `accept()` keeps no state, so accepting an `INIT` again resets the receive window and accepts old messages again.
  The core's rule that a `k` already held opens nothing covers this.
- **Sender recovery.** Its recovery field encrypts each channel's root under one sender-wide secret.
  So leaking that secret exposes every channel the sender opened.
  That is a choice of backup design (Section 3.4), not of key source.

The repository had no licence file at that commit.

## 6. D: delivery

A delivery mechanism states what ERC-PPPP §9 lists, items 1 to 3, and this note adds items 4 and 5:

1. **Retention.** How long it keeps the data, and who keeps it after that.
2. **Anchor.** What on chain lets the recipient authenticate data delivered to it,
   for example an announcement's `stealthAddress`, or a blob's versioned hash.
3. **Exposure.** What it shows observers: timing, size, the sender's account, and whether a message was delivered twice.
4. **Cost.**
5. **Spam rule.** The secparam note's filter, "accept a notification only if the note it opens is on the ledger", is ERC-PPPP §7's rule for openings delivered again.
   They are accepted only if they match an announcement on chain.

| delivery | carries | retention | anchor | status |
|---|---|---|---|---|
| ERC-5564 event log | ERC-8441 openings (a 1601-byte `ephemeralPubKey`); SAP memos | chain history, which EIP-4444 lets clients drop | the log itself | specified |
| EIP-4844 blob | an ERC-8441 opening's `ct`, in ERC-BBBB's blob form | about 18 days (4096 epochs) | the versioned hash, and the announcement's `stealthAddress` | specified (ERC-BBBB) |
| mailbox, run by the recipient or hosted | openings delivered again; notes | the operator's choice | an announcement on chain | not specified |
| out of band | openings delivered again; notes | none | an announcement on chain | re-delivery specified (ERC-PPPP §7) |

A key source's message is where the cost is.
A schemeId 3 opening costs 88170 gas,
while a schemeId 5 memo costs 26961 gas, which is already below a classical announcement (Cost).
So delivery matters mostly for key-source messages.
In ERC-BBBB's blob form the same schemeId 3 opening announces 68 bytes for 29169 gas,
plus its share of a blob's blob gas, which is priced apart and not measured (ERC-BBBB, Cost).

Delivery and detection are coupled.
Under `schemeId` 3 the view tag needs `ct`.
With `ct` in a blob, the announcement log alone does not tell a recipient which openings are its own
(ERC-KKKK's Rationale, "A recipient offline past the window").
ERC-BBBB's answer has two parts:

- **Inside the window,** a scanner reads the ciphertext of every blob-form announcement,
  which is the bandwidth the calldata form already costs it, and decides each as ERC-KKKK does.
  The tag stays a function of `ss_3`: a tag from ECDH alone would let a scanner skip blobs,
  but would let a quantum adversary narrow every payment's recipient from the log.
- **After it,** an announcement whose blob is gone is held unresolved and reports nothing.
  It is resolved by `epk ‖ ct` delivered by anyone, by the same payment announced again in the calldata form,
  or by a blob checked against its versioned hash (ERC-BBBB §7).
  Wrong data leaves it held, so nobody can cancel a recovery by delivering first.

Because the blob form is the same payment as the calldata form, under the same keys and separators,
none of this touches the key source, the core or a usage profile.
What it does cost is seed-only recovery: after the window, a recipient's seed and the chain no longer recompute a blob-form payment's secret,
so the recipient keeps each matched payment's `ct` or `ss_3`, and opts in (ERC-BBBB §8 and Security Considerations).

## 7. A: registry, retrieval and rotation

The registry states where the recipient's keys are published,
how a sender fetches and checks them, how they rotate, and what a fetch reveals.

**The entry on chain.**
ERC-DDDD gives the `schemeId` 5 entry a second form, `0x00 ‖ 0x01 ‖ SHA256(descriptor) ‖ uri`.
The descriptor, kept off chain, lists suites and delivery mechanisms, and can carry a key source's keys in a KEYS record.
These are first registrations against the pinned ERC-6538 runtime under Prague rules, on the reference's recipient (`harness/registration`):

| entry under ERC-6538 | bytes | first registration, gas |
|---|---|---|
| a list of base scheme ids, as the `schemeId` 5 entry is in ERC-WWWW | 1 | 47181 |
| ERC-DDDD's descriptor form, a commitment to a descriptor that holds the keys | 34 | 92339 |
| the same, and a 66-character `ipfs://` URI | 100 | 138281 |
| ERC-8441's meta-address inline, under `schemeId` 3 | 1634 | 1240259 |

**A commitment and a URI** (ERC-DDDD).
A sender fetches the descriptor from anywhere and checks it against the commitment.
So whoever hosts it can withhold it but cannot substitute it.
This is the secparam note's self-certifying descriptor `H3(desc)`,
except that the commitment sits in a registry entry keyed by the registrant's account, not in the address itself.
The URI is a hint: the commitment is a plain SHA-256, so a content-addressed store can serve the descriptor by it.

The saving moves cost from storage to retrieval:

- **Availability.** The keys depend on some copy being obtainable.
  A sender with no committed copy acts as on no entry (ERC-DDDD §6), so withholding costs the recipient its memos and, if its only keys are in the descriptor, its payments from that sender.
- **Privacy.** The host learns who fetches whose keys.
  The secparam note's options apply: PIR, a TEE, or downloading every descriptor, which the public commitments make possible.
  ERC-DDDD states them and specifies none.

ERC-8441's own 1634-byte entry is unchanged: a recipient that keeps its keys in a descriptor can be paid only by senders that read descriptors.
Moving ERC-8441's registration itself to a commitment is ERC-8441's decision.
A descriptor can also name a recipient's mailbox, for usage profiles that deliver off chain, in a record type a reader may skip (ERC-DDDD's Rationale); none is defined.
Names such as ENS names or `user@domain` are a way to look up the same descriptor.

**Rotation.**

- A key source's keys rotate by a new registration.
  Channels already open are unaffected, since `k` depends only on the opening
  (ERC-KKKK's Rationale, "Viewing-key rotation and delegation").
- A recipient keeps an old decapsulation key while openings made to it may still arrive, late or delivered again (ERC-PPPP §7).
  Openings in ERC-BBBB's blob form make that period longer, since they can arrive again long after the blob is gone.
- Rotation does not revoke a delegated scanner.
  It keeps the keys of every channel opened while it held the tracking key
  (ERC-KKKK's Security Considerations, "Delegated scanning").

**Delegation granularity.**

- The tracking key covers every channel of one key source.
- `k` covers one channel and all of its streams.
- A list of addresses covers one stream for a range of counters (Section 3.5).

## 8. E: suite registry

In its list form, `registerKeys(5, entry)` lists the key sources from which the recipient opens channels,
and `schemeId` 5 implies the SAP usage (ERC-WWWW §3).
In its descriptor form (ERC-DDDD), the entry commits to SUITE records, each a key source and a usage profile.
The contract stays as ERC-WWWW §3 states it: a sender MUST NOT start a stream that the recipient does not accept.

- **Keep the list form as SAP's list of key sources.**
  Its one-byte ids are ERC-5564 `schemeId`s.
  That works for key sources that are ERC-5564 schemes, 1 and 3, and no others,
  and a list reads as the descriptor of SUITE records of SAP on each (ERC-DDDD §6).
- **Key sources and usage profiles without a `schemeId` get identifiers in the descriptor** (ERC-DDDD §5).
  Below `0x0100` an identifier is the ERC-5564 `schemeId` of the same value, so the list form maps to SUITE records with no table.
  From `0x0100` identifiers are for key sources and usage profiles that are not ERC-5564 schemes:
  ERC-DDDD assigns `0x0100` to notes, and leaves the messenger exporter, pq-envelope and tags unassigned.
- **Delivery mechanisms are listed per key source** (ERC-DDDD §4).
  A DELIVERY record of key source 3 and mechanism 1 is ERC-BBBB's opt-in.
- **A suite is a pair of a key source and a usage profile.**
  A pair is acceptable only if the key source's recoverability meets what the usage profile needs,
  and ERC-DDDD §7 makes that a rule for the SUITE records a recipient lists.
  SAP needs a recoverable `k` (Section 4.1).
  So a messenger exporter paired with SAP also needs a backup of `k` (Section 3.4).

## 9. Mapping to the secparam note, §7.1

| the secparam note, §7.1 | here | status |
|---|---|---|
| Payment notifications kept on the ledger: a post-quantum ciphertext per payment | ERC-8441 alone: an opening per payment | the case the channel improves |
| Notifications moved off the ledger (Step 1), for example through Signal or MLS | a key source over D, then the note profile (Section 4.2); or the messenger as the key source (Section 5) | the note profile is specified (ERC-NNNN); the key sources are proposed |
| A mailbox for a recipient who is offline | D: mailbox | not specified |
| Spam filter: accept a notification only if its note is on the ledger | D, item 5: an opening delivered again must match its announcement on chain (ERC-PPPP §7) | specified, for openings |
| A data-availability layer with a fixed expiry | D: blob | specified for ERC-8441 openings (ERC-BBBB) |
| Discovery with no registry: hand over the address and a contact | A: a meta-address passed out of band | allowed |
| A registry mapping an address to a channel descriptor | A: the ERC-6538 entry; a commitment and URI (Section 7) | specified (ERC-DDDD) |
| Self-certifying addresses `(H1(msk, skaddr), H3(desc))` | A: the commitment, held in the registry entry, not the address (ERC-DDDD) | partial |
| PIR, a TEE, or downloading the registry | A: retrieval | stated as options, not specified (ERC-DDDD's Security Considerations) |
| Names such as `user@domain` | A: a way to look up the descriptor | not addressed |
| Unclaimed notes: expiry and reclaim | no equivalent: an ERC-5564 payment sits at its address, and the payer cannot take it back. The sender keeps an opening's data to deliver it again (ERC-PPPP §7) | different by design |
| Backup: ciphertexts the owner writes to itself under seed-derived keys | C: the self key source with the note profile (Section 3.4) | proposed |
| The tension with forward secrecy, options (a) to (d) | `k` is fixed, so this is option (a) in effect: whoever holds the seed re-derives every channel from its opening | stated (ERC-PPPP's Security Considerations, "No forward secrecy within a channel") |
| Several devices | C: two devices sending on one stream reuse counters, which is fatal under SAP; each device opens its own channel | proposed |

On the secparam note's properties:

- **(5) Cryptographic modularity.** This is the aim.
  Each module rests on assumptions of its own:
  - B rests on the key source's KEM or key exchange: ML-KEM-1024 and secp256k1 for ERC-8441.
  - C rests on SHA-256 as a PRF.
  - SAP rests on secp256k1 for spending.
  - The note profile rests on its AEAD.
  - A rests on a hash commitment.
  - D carries ciphertexts, so it needs no confidentiality assumption, only availability.
- **(6) Forward privacy and (7) post-compromise privacy.** Not provided within a channel, because `k` is fixed.
  Ratcheting `k` would not help against seed theft, since the seed and the opening re-derive the first key.
  It would help only against a holder of `k` who lacks the seed, such as a watcher delegated one channel.
- **(3) Counterparty privacy.** Not provided, as under any ERC-5564 scheme.
  A payer knows the address it paid and sees when it is spent.
  The channel adds nothing here: the payer sent every memo on its channel.

## 10. How the repository splits

The code and the specification are split (steps 1 and 2 below),
step 3 added SAP's reply stream (ERC-WWWW §9) and the note profile (ERC-NNNN),
step 4 added blob delivery for ERC-8441's openings (ERC-BBBB),
and step 5 added the descriptor form of the `schemeId` 5 entry (ERC-DDDD).
The first draft's sections went here:

| first draft | now |
|---|---|
| §1, common definitions | ERC-WWWW §1 |
| §2.1, profile requirements | ERC-PPPP §3 |
| §2.2, payment secrets | ERC-PPPP §4 (the stream secret) and ERC-WWWW §2 (SAP's label) |
| §2.3, discovery | ERC-WWWW §3 |
| §2.4 and §2.5, sender and scanner | ERC-PPPP §5 and §6 (counters, the window) and ERC-WWWW §4 and §5 (the announcement, the match test) |
| §2.6, channel state | ERC-PPPP §7 |
| §2.7, recipient | ERC-WWWW §6 |
| §2.8, errors and skips | ERC-PPPP §10 and ERC-WWWW §8 |
| §3, the `schemeId` 3 profile | ERC-KKKK §2 to §6 and §8 |
| §4, wire format | ERC-WWWW §7 and ERC-KKKK §7 |
| Rationale, "Ciphertext transport, re-delivery and key rotation" | ERC-KKKK's Rationale |

No requirement changed in the split.
ERC-PPPP states the requirements on key sources and usage profiles without assuming an ERC-5564 payment,
and adds the list a usage profile has to state (ERC-PPPP §8) and the one a delivery mechanism has to state (ERC-PPPP §9);
ERC-WWWW §9 checks SAP against the first, and ERC-KKKK §8 checks the `schemeId` 3 key source against ERC-PPPP §3.

The vectors keep their ids and their values, and each moves to the file of the document it pins.
Three rows' notes changed, to cite the new sections.

| rows | file | document |
|---|---|---|
| V1-01 to V1-07 | `section-1.json` | ERC-WWWW §1 |
| V5-02 to V5-06, V5-08, V5-09: memos, the address, the entry | `section-2.json` | ERC-WWWW |
| V5-01, V5-07: secrets per counter, the window | `section-3.json` | ERC-PPPP, with SAP's label and match test |
| V5-10 to V5-16: keys, combiner and opening | `section-4.json` | ERC-KKKK |
| V5-17 to V5-19: the reply stream, its separation from the payment stream, the reply-key rule (step 3) | `section-2.json` | ERC-WWWW §9 |
| VN-01 to VN-07: note keys, tags, notes, the window and the AEAD's decision (step 3) | `section-5.json` | ERC-NNNN |
| VB-01 to VB-05: the blob layout, the blob form, which form an announcement is, the scanner, and recovery (step 4) | `section-6.json` | ERC-BBBB |
| VD-01 to VD-04: the descriptor and the entry, the two forms, what a reader refuses, and what a sender reads (step 5) | `section-7.json` | ERC-DDDD |

Steps 3 to 5 added rows and changed none.
The notes' AEAD is checked against RFC 8452's own vectors, vendored as a second tier-1 file:
the generator's standard-library AES-256-GCM-SIV (`tools/gcmsiv.py`) on every run,
and the reference's `aes-gcm-siv` crate in its tests.

The code in `crates/channel` is split this way:

| module | part | holds |
|---|---|---|
| `pairwise.rs` | C, the core, ERC-PPPP | `stream_secret`; `Counter`, a sender's counter on one stream; `Window`, a scanner's window on one stream; `SCAN_LOOKAHEAD`; the role tags |
| `sap.rs` | SAP, `schemeId` 5, ERC-WWWW | the offset and view tag (ERC-WWWW §1); `Stream`, the payment and reply streams, and `payment_secret`, which is `stream_secret` under SAP's forward label; the registry entry (ERC-WWWW §3); `Memo`; `SenderChannel`, `ScannerChannel` and `ScannerChannels`, each on one stream; `Match`; `spend_key`; `ReplyKeys`, the rule of ERC-WWWW §9 |
| `notes.rs` | the note profile, ERC-NNNN (step 3) | `Direction`, the two note streams; `note_key` and `note_tag`; `seal` and `open`; `Note`; `NoteSender`, `NoteScanner` and `NoteScanners` |
| `scheme3.rs` | B, the ERC-8441 key source, ERC-KKKK | unchanged, apart from its imports, the stream a `Match` names, and `authenticate`: §6's match without the book (step 4) |
| `blob.rs` | D, blob delivery for ERC-8441 openings, ERC-BBBB (step 4) | the layout (`place`, `ct_at`); the blob form, `Announcement`; `admit` for a blob read, absent or unobtainable; `UnresolvedOpenings` and the three ways to resolve one |
| `descriptor.rs` | A and E, channel descriptors, ERC-DDDD (step 5) | the descriptor form of the entry, `Entry`, and `entry`; `Descriptor` and its `Record`s; the identifiers; `read`, which gives a sender one `Descriptor` from either form |

This differs from the first plan in two places:

- `SenderChannel` and `ScannerChannel` are in `sap`, not the core.
  They hold the recipient's spending point and apply SAP's match test.
  Each is a channel key and a spending point around the core's `Counter` or `Window`.
- The registry entry is in `sap`, because the `schemeId` 5 entry is SAP's list of key sources (Section 8).
  Its descriptor form is in `descriptor`, which reads both forms.

There is still no usage-profile trait.
With two profiles, what one would abstract is visible:
both put the core's `Counter` and `Window` around a channel key and a label,
and differ in the match test (an address against an AEAD), the message (a memo against bytes)
and what a scanner keeps per candidate (a one-byte view tag against an 8-byte note tag).
The code they duplicate is the book of open streams, about a hundred lines each,
which is less than a trait over those three differences would cost.
A third profile, such as tags (Section 4.3), is where to decide.

Persisted records keep their role tag in the low nibble of their first byte and name the stream in the high one:
`0x0_` SAP's payment stream, `0x1_` its reply stream, `0x2_` and `0x3_` the two note streams.
The payment stream's records are byte-for-byte what they were before the split, and a unit test pins them;
each `from_bytes` refuses another role's or another stream's record.

The steps, in order.
Each step keeps every existing vector passing.

1. Split the code into core, `sap` and a key-source module, with no change in behaviour. **Done.**
2. Split the specification the same way, with no change to what it requires. **Done.**
3. Add SAP's reply stream and the note profile, with new vectors. **Done.**
4. Add blob delivery for ERC-8441's openings, with its detection and recovery paths (Section 6). **Done:** ERC-BBBB.
   It is a delivery mechanism rather than a key source: the blob form is the same payment as the calldata form.
5. Add the commitment-and-URI entry to A and E. **Done:** ERC-DDDD.
   The entry's descriptor form commits to SUITE, DELIVERY and KEYS records, and the list form reads as SUITE records,
   so the change adds a form and changes no existing entry.

## 11. Decisions and open questions

Decided:

- **One counter and one window per stream** (Section 3.3).
- **One `k` may serve several usage profiles**, separated by their labels (Section 3.5).
- **SAP's forward stream keeps its label**, so the V5 vectors stand (Section 3.2).
- **The reply key travels in a note**, authenticated to the channel, and two different reply keys on one channel stop replies (Section 3.2).
- **Notes use AES-256-GCM-SIV with a zero nonce**, keyed per counter, so a reused counter shows only equality (Section 4.2).
- **Blob carriage is delivery, not a key source.** ERC-BBBB's blob form is ERC-8441's payment with `ct` moved to a blob,
  under the same keys and domain separators, so `schemeId` 5 holds no keys and is unchanged,
  and the calldata form remains a fallback for the same payment (Section 6).
- **The registry commits to a descriptor** (ERC-DDDD, Section 7).
  The `schemeId` 5 entry gains a form that holds `SHA256(descriptor)` and a URI;
  the descriptor lists suites and delivery mechanisms, and can carry a key source's keys.
  A KEYS record publishes the key source's keys; `schemeId` 5 still has none of its own.
  ERC-BBBB's opt-in is a DELIVERY record (Section 8).

Open:

1. **Assigning identifiers** for key sources and usage profiles outside ERC-5564.
   ERC-DDDD §5 reserves those from `0x0100` and assigns one, to notes; who assigns the rest is open (Section 8).
2. **Sender counter recovery** from the chain, given payments still in flight (Section 3.4).
3. **Reply keys and other holders of `k`.** A reply key is authenticated to the channel, not to the initiator.
   Whether a deployment that refunds large amounts should require a key source that authenticates the initiator (Section 3.2).
4. **Delegating one stream on its own.** This needs a key per stream, which changes SAP's derivation (Section 3.5).
5. **ERC-8441's 1634-byte entry.** A recipient can publish ERC-8441's keys in an ERC-DDDD descriptor instead,
   for senders that read descriptors.
   Whether ERC-8441's own registration moves to a commitment is ERC-8441's decision (Section 7).
6. **Forward secrecy within a channel.** Against whom it could hold, given that the seed re-derives every channel (Section 9).
7. **The blob form's opt-in for senders that implement ERC-8441 alone.** ERC-DDDD's DELIVERY record is the signal (ERC-BBBB §8),
   but only a sender that reads descriptors sees it.
   Whether ERC-8441 defines a signal with its own registration is ERC-8441's decision.
