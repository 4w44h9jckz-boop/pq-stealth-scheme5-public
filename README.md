# PQ Stealth Addresses - schemeId 5

Pairwise stealth-address channels for Ethereum:
one `schemeId` extending [ERC-5564](https://eips.ethereum.org/EIPS/eip-5564)
in which a sender and a recipient who already share a 32-byte channel key pay each other with
one-byte memos. A memo costs less gas than a classical ERC-5564 announcement.
No protocol change.
**Spending stays ordinary secp256k1 ECDSA** -
hence, the announcement layer is post-quantum, the spending is NOT.

The channel does not say how the key was agreed. A payment under another scheme, the base
scheme, opens the channel, and a key-source profile says how both sides derive the key from it;
ERC-PPPP Section 3 lists what a key-source profile must guarantee. ERC-KKKK gives one, for
[ERC-8441 (schemeId 3)](https://github.com/ethereum/ERCs/pull/2059): every schemeId 3
payment opens a channel. The announcement stays exactly ERC-8441's, and the channel key comes
from the same hybrid ML-KEM-1024 and secp256k1 ECDH exchange under its own domain separator.
This tree assumes ERC-8441's move from ML-KEM-768 to ML-KEM-1024 (see Compatibility with
schemeId 3).

| | |
|---|---|
| keys, registered once via ERC-6538 | ERC-8441's meta-address under schemeId 3, `spending_pk(33) ‖ viewing_pk_ec(33) ‖ ek(1568)` = **1 634 B**; under schemeId 5, the list of base schemes = **1 B** (`0x03`); or, with ERC-DDDD, under schemeId 5 alone `0x00 ‖ 0x01 ‖ SHA256(descriptor)` = **34 B**, the meta-address in the descriptor off chain |
| opening, once per channel | an ERC-8441 payment, unchanged: `epk ‖ ct` 1 601 B in `ephemeralPubKey`, `view_tag` 1 B in `metadata` = **1 602 B** |
| opening in the blob form (ERC-BBBB, if the recipient opts in) | the same payment: `epk ‖ versioned_hash ‖ index` 67 B in `ephemeralPubKey`, `view_tag` 1 B = **68 B**, with `ct` in an EIP-4844 blob |
| memo, each later payment | empty `ephemeralPubKey`, `view_tag` 1 B in `metadata` = **1 B** |
| announcement gas, Prague | schemeId 3 opening **88 170**, or **29 169** in the blob form plus its blob gas; schemeId 5 memo **26 961** |
| first-time registration gas | schemeId 3 meta-address **1 240 259** (ERC-8441's own), schemeId 5 entry **47 181**; or the descriptor form alone **92 339** |
| a whole payment (announce, fund, spend) | schemeId 3 opening **130 170**, schemeId 5 memo **68 961** |

The all-nonzero classical baseline is 28 313 gas for a 34 B announcement, so an opening
costs 3.11x a classical announcement, 1.03x in the blob form before its blob gas, and a memo 0.95x. In exchange, both sides keep a channel
key and a counter per channel, and a channel has no forward secrecy.

The same channel key carries traffic in both directions. The responder can pay the initiator
back with memos on a second stream, the reply stream, once the initiator has sent it a reply
key; and either side can send the other encrypted notes, short AES-256-GCM-SIV ciphertexts
that need no address and no particular delivery mechanism. The reply key travels in a note.

An opening's ML-KEM ciphertext can also travel in an EIP-4844 blob instead of calldata. The
blob form is the same ERC-8441 payment, under the same keys and domain separators, and opens the
same channel; only the announcement's `ephemeralPubKey` changes, to name the blob. A blob is
pruned after about 18 days, so a scanner holds an announcement whose blob it cannot obtain,
reports nothing for it, and resolves it when the ciphertext is delivered again by anyone and
authenticates against the announced address. A sender uses the blob form only for a recipient
that has opted in.

The schemeId 5 entry also has a second form: a SHA-256 commitment to a descriptor kept off
chain, and optionally a URI to fetch it from. The descriptor lists the usage profiles a recipient
accepts on each key source's channels, the delivery mechanisms its scanner reads (the blob form's
opt-in is one), and optionally the key source's keys, so the 1 634-byte meta-address need not be
stored on chain. A sender checks any copy against the commitment, so whoever serves it can
withhold it but not substitute it, and one who finds no copy acts as on no entry.

The specification is six drafts, split as `spec/ARCHITECTURE.md` describes:

| draft | what it specifies | vectors |
|---|---|---|
| ERC-PPPP, `spec/ERC-PPPP-pairwise-channels.md` | the pairwise channel: stream secrets, counters, the scanner's window, channel state, and what a key-source or usage profile must state | `section-3.json` |
| ERC-WWWW, `spec/ERC-WWWW-schemeid5.md` | schemeId 5, stealth payments on a channel: the memo, its match test, the discovery entry, the reply stream, and the gas figures | `section-1.json`, `section-2.json` |
| ERC-KKKK, `spec/ERC-KKKK-erc8441-channel-keys.md` | the key-source profile for ERC-8441's schemeId 3: every schemeId 3 payment opens a channel | `section-4.json` |
| ERC-NNNN, `spec/ERC-NNNN-channel-notes.md` | encrypted notes on a channel: the note key and tag, the note, its match test, and the reply-key note | `section-5.json` |
| ERC-BBBB, `spec/ERC-BBBB-erc8441-blob-delivery.md` | blob delivery for ERC-8441 payments: the ciphertext's layout in a blob, the 67-byte blob form, the scanner, and recovery once the blob is pruned | `section-6.json` |
| ERC-DDDD, `spec/ERC-DDDD-channel-descriptors.md` | channel descriptors: the schemeId 5 entry's commitment form, the descriptor's suite, delivery and keys records, and what a sender reads from either form | `section-7.json` |

They are drafts: none has an ERC number or a `discussions-to` thread yet, and `schemeId` 5 is
not reserved with the ERC-5564 authors.

## What is here

| path | what it is |
|---|---|
| `spec/ERC-*.md` | the six drafts, in the ERCs repository format; their links resolve once each is at `ERCS/erc-NNNN.md` with its vector files (table above) under `assets/eip-NNNN/vectors/` |
| `spec/ARCHITECTURE.md` | a non-normative design note: how the draft splits into a pairwise core, key-source and usage profiles (SAP is one), delivery, a registry and a suite registry, and how that maps to the secparam note's §7.1 |
| `crates/core` | errors, the delegation check, the deterministic seed streams used by the vectors and the harness, and schemeId 3's `StealthScheme` trait |
| `crates/ec` | secp256k1: SEC1 decoding, ECDH, scalar and point addition, the address |
| `crates/kem` | ML-KEM-1024, over `ml-kem`, checked against NIST's own ACVP cases |
| `crates/channel` | the channel, split as `spec/ARCHITECTURE.md` describes: the pairwise core (`pairwise`, ERC-PPPP): stream secrets, the sender's counter, the scanner's window, role tags; the SAP usage profile, schemeId 5 (`sap`, ERC-WWWW): the payment and reply streams, memos, the discovery entry, the sender's and scanner's channels, persistence, the spend key, the reply-key rule; the encrypted-note usage profile (`notes`, ERC-NNNN): note keys and tags, sealing and opening, the note sender and scanner, the reply-key note; the schemeId 3 key source (`scheme3`, ERC-KKKK): ERC-8441's keys, combiner, payment and match, and the channel key; blob delivery for its openings (`blob`, ERC-BBBB): the layout, the blob form, and held announcements and their recovery; and channel descriptors (`descriptor`, ERC-DDDD): the entry's descriptor form, the records, and a sender's reading of either form |
| `vectors/` | the fixtures, each row saying what it pins and which wrong output it catches |
| `harness/` | the gas harnesses: real transactions against the pinned contracts, with their receipts |
| `tools/` | fixture generation, size derivation, and offline snapshot/document checks |
| `contracts/` | a readable ERC-5564 announcer source counterpart; the harness pins deployed runtime bytes |

`crates/core`, `crates/ec`, `crates/kem`, `tools/vecprim.py`, the ACVP file, the pinned
contract bytecode and three harness modules are shared with the schemeId 3 repository, so their
comments cite ERC-8441's sections. `tools/shared_with_scheme3.json` records the schemeId 3 commit
they match and a sha256 per file, and `tools/check_shared.py` checks them. Five of them --
`crates/core/src/lib.rs`, the two `crates/kem` sources, `tools/vecprim.py` and the ACVP file --
carry the move to ML-KEM-1024 ahead of the schemeId 3 tree, which is meant to take them
unchanged; the manifest lists them as `ahead_of_scheme3`.
`pqsa-channel` does not implement `StealthScheme`, which is stateless, and has its own API
because a channel keeps state. `scheme3` implements only the parts of ERC-8441 an opening needs;
the schemeId 3 tree is the ERC-8441 implementation.

## Tests

Test with
```bash
cargo test --workspace
python3 tools/run_selftests.py
python3 tools/gen_vectors.py --check
```

`cargo test` runs the unit tests and `crates/channel/src/spec_vectors.rs`, which runs all 44
committed vector rows through the implementation, and RFC 8452's AES-256-GCM-SIV vectors through
the AEAD it uses.
`run_selftests.py` runs the three `tools/test-*.py` scripts (sizes, vector generator, snapshot and docs).
`gen_vectors.py --check` regenerates `vectors/` and compares it to what is committed.
`check_measured.py` and `check_shared.py` are included in `run_selftests.py`.
`python3 tools/check_shared.py --against ../pq-stealth-scheme3-public` compares the shared files
with a schemeId 3 checkout directly.

Gas, against a local Anvil node:

```bash
python3 harness/bench.py all --check
```

The committed receipts were measured on Anvil from Foundry 1.5.1-stable (see `harness/README.md`).

The fixtures are generated from `tools/vecprim.py`, `tools/gcmsiv.py` and `tools/gen_vectors.py`,
which are **independent** from the reference implementation that they test:
the payment secrets, the scanner's window, the discovery entry, the reply stream and its key
rule, the notes, the schemeId 3 profile, the replay rules, the blob layout and recovery, and the
descriptor and both forms of the entry are implemented once in Python from the specification and
once in Rust.
For ML-KEM: the ciphertexts are of **NIST's own ACVP file**, vendored at `vectors/tier1/`.
For AES-256-GCM-SIV: `tools/gcmsiv.py` is written from RFC 8452 in the standard library, the
reference uses the `aes-gcm-siv` crate, and both are checked against **RFC 8452's own
vectors**, vendored beside the ACVP file; the generator refuses to run if its AEAD disagrees.

## Compatibility with schemeId 3

- An opening is an ERC-8441 payment, byte for byte, announced under schemeId 3. An ERC-8441
  sender that knows nothing of schemeId 5 opens channels it never uses; an ERC-8441 scanner
  that knows nothing of it finds the opening's payment as usual. V5-13 pins the opening
  against ERC-8441's payment secret, view tag and address.
- The recipient's keys are its ERC-8441 keys, registered under schemeId 3. schemeId 5 has no
  keys of its own: its registry entry only lists the base schemes the recipient opens channels
  for, and a sender sends memos only if the entry lists 3 (ERC-WWWW Section 3, V5-09). In
  ERC-DDDD's descriptor form the same keys can be published in the descriptor instead, for
  senders that read descriptors; an ERC-8441 sender that does not still needs the schemeId 3
  registration (VD-04).
- `ss_3`, ERC-8441's payment secret, and `k_pairwise` are the same combiner over the same six
  inputs under different domain separators (`pq-stealth/hybrid-payment/v1` and
  `pq-stealth/pairwise/v1`), so neither gives the other. Disclosing one payment's `ss_3` does not
  disclose its channel.
- Both use ML-KEM-1024. This tree assumes ERC-8441 moves to it from ML-KEM-768; until that
  lands, the profile does not apply to deployed schemeId 3 payments.
- The vectors in `section-1.json` have the same values as ERC-8441's.
- `crates/core`, `crates/ec` and `crates/kem` are meant to be byte-identical to the schemeId 3
  repository's, so a wallet that uses both schemes can build one copy of them, for example with
  a Cargo `[patch]` section pointing both at the same source. `crates/ec` is identical now;
  `crates/core` (its `KEM_NAME` seed label) and `crates/kem` carry the ML-KEM-1024 move first,
  and `check_shared.py --against` reports them as ahead until the schemeId 3 tree takes them.

## Changes from the earlier schemeId 5 draft

The previous draft of this repository (branch `claude/brave-faraday-hwdun7`) specified schemeId 5
as a complete scheme with its own keys and its own first-contact announcement. This draft
splits it:

| | earlier draft | here |
|---|---|---|
| what opens a channel | a schemeId 5 first contact, the same shape as a schemeId 3 announcement, under its own keys | any base scheme's payment, through a profile; under the schemeId 3 profile, every ERC-8441 payment, unchanged |
| schemeId 5 registry entry | its own 1 634 B meta-address, which the recipient must not share with schemeId 3 | 1 B per base scheme it accepts memos for |
| counter 0 | the first contact, with a payment secret derived from the channel key | the opening, with the base scheme's own payment secret; memos start at 1 |
| ERC-5564's methods | defined for first contacts | not defined: memos need channel state, openings are base-scheme payments |
| vectors | 31 Section 2 rows | 19, renumbered and spread over three files by document; ERC-8441's own key and `ek` checks are no longer restated |

## Differences from the reference channel draft

The pairwise channel was first drafted, as schemeIds 4 and 5, in the PQ_SA_Reference
repository (`ERC-WWWW-channel.md`). This repository specifies schemeId 5 only, and follows
ERC-8441's conventions instead of that draft's:

| | reference draft | here |
|---|---|---|
| view tag | 8 bytes, the only check on a memo | 1 byte at `metadata[0]`, as in ERC-5564; the announced `stealthAddress` decides every match |
| first contact | a separate announcement: `epk` in `ephemeralPubKey`, `view_tag ‖ ct` in `metadata`, 1 129 B | none: a base scheme's payment opens the channel; under the schemeId 3 profile it is ERC-8441's announcement, 1 602 B at ML-KEM-1024, so ERC-5564's token metadata keeps its place |
| memo | 8 B | 1 B, the view tag |
| sender randomness | derived from a persisted index | drawn from a CSPRNG, as in ERC-8441 |
| offset | counter-based retry | range check that fails, as in ERC-8441; a sender skips a counter whose offset fails |
| scanner window | above the highest matched counter | also `SCAN_LOOKAHEAD` below it, to find memos included out of order; matched counters are remembered, so replays are not reported twice |
| `SCAN_LOOKAHEAD` | left open | 20, as BIP 44 fixes its gap limit |
| watch delegation | per-channel `(k_pairwise, next)`, matched on the 8-byte tag | not specified: with a 1-byte tag a watcher would need the addresses |
| idle channels | three named constants and a margin | a scanner MAY retire an idle channel, MUST NOT show it as live, and SHOULD be able to resume it; no constants |
| ERC-5564 methods | not defined | not defined |

## Secret ownership

Owned seeds, shared secrets, channel keys and offsets use `zeroize::Zeroizing`; spending keys use
`secrecy::SecretBox<[u8; 32]>`. Borrow signer input with
`pqsa_channel::sap::spend_key_bytes(&key)`. Persisted channel records
(`sap::SenderChannel::to_bytes`, `sap::ScannerChannel::to_bytes`) are secret and are returned as
`Zeroizing<Vec<u8>>`. Their bytes are pinned by a unit test. The aggregate secret types redact
their `Debug` output.

## Sender and scanner channels

`SenderChannel` and `ScannerChannel` are separate types with no conversion between them, and
each persisted record starts with a role byte that the other type refuses. So a wallet that
both sends and receives cannot report its own memos as incoming payments by mistake.

## Randomness and key seeds

`scheme3::open_random` is the sender: it draws `esk` and ML-KEM's `m` from the operating
system's CSPRNG, as ERC-8441 and ERC-KKKK Section 5 require. The seeded `scheme3::open` takes
that randomness as input so the vectors and the gas harness are reproducible; it is not a sender
for real payments. The harness feeds it seeds from SHAKE256 over a fixed secret and a counter.
Its keygen seed is derived with `keygen_seed` from a fixed master key under this tree's own
label, so its keys are not the schemeId 3 fixture's.

`keygen_seed` in `crates/core` derives a keygen seed from a 32-byte master key with HKDF-SHA256.
It is one way to meet ERC-8441's key-generation rules, not part of either standard.

A sender that keeps a channel should also keep the opening's `epk ‖ ct` (1 601 B), so it can
re-deliver the opening to a recipient who missed it (ERC-KKKK Section 5, ERC-PPPP Section 7, and
ERC-KKKK's non-normative "Ciphertext transport, re-delivery and key rotation"). For an opening
in the blob form this is the cheapest recovery once the blob is pruned, and the recipient should
keep each matched payment's `ct` or `ss_3`, since its seed no longer recovers them after that
(ERC-BBBB Sections 6 and 7).

## Licence

Apache-2.0 for the code (`LICENSE`), CC0 for the specification text (`LICENSE-CC0`) per EIP-1.
