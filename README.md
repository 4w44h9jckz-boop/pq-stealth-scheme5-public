# PQ stealth addresses: schemeId 5

Pairwise stealth-address channels for Ethereum:
one `schemeId` extending [ERC-5564](https://eips.ethereum.org/EIPS/eip-5564)
in which a sender pays a recipient with one-byte memos, using a 32-byte channel key the two
already share. A memo costs less gas than a classical ERC-5564 announcement, and needs no
protocol change. Only the announcement layer is post-quantum: spending is still ordinary
secp256k1 ECDSA.

schemeId 5 does not say how the key was established: any source that meets ERC-WWWW
Section 2 can be used, including a key the two parties agreed in person. ERC-KKKK gives one
source, as an option of
[ERC-8441 (schemeId 3)](https://github.com/ethereum/ERCs/pull/2059): a recipient that takes it
opens a channel from every schemeId 3 payment it receives. The announcement stays exactly
ERC-8441's, and the channel key comes from the same hybrid ML-KEM-1024 and secp256k1 ECDH
exchange under its own domain separator. ERC-KKKK's second option carries a schemeId 3
payment's ML-KEM ciphertext in an EIP-4844 blob instead of calldata. A recipient takes either
by setting a bit of a one-byte entry it registers under schemeId 5. This tree assumes
ERC-8441's move from ML-KEM-768 to ML-KEM-1024 (see Compatibility with schemeId 3).

| | |
|---|---|
| keys, registered once via ERC-6538 | ERC-8441's meta-address under schemeId 3, `spending_pk(33) ‖ viewing_pk_ec(33) ‖ ek(1568)` = 1 634 B; under schemeId 5, the options = 1 B (`0x01` channel, `0x02` blob) |
| opening, once per channel | an ERC-8441 payment, unchanged: `epk ‖ ct` 1 601 B in `ephemeralPubKey`, `view_tag` 1 B in `metadata` = 1 602 B |
| the same payment in the blob form (if the recipient takes the blob option) | `epk ‖ versioned_hash ‖ index` 67 B in `ephemeralPubKey`, `view_tag` 1 B = 68 B, with `ct` in an EIP-4844 blob |
| memo, each later payment | empty `ephemeralPubKey`, `view_tag` 1 B in `metadata` = 1 B |
| announcement gas, Prague | schemeId 3 opening 88 170, or 29 169 in the blob form plus its blob gas; schemeId 5 memo 26 961 |
| first-time registration gas | schemeId 3 meta-address 1 240 259 (ERC-8441's own), schemeId 5 options 47 181 |
| a whole payment (announce, fund, spend) | schemeId 3 opening 130 170, schemeId 5 memo 68 961 |

The all-nonzero classical baseline is 28 313 gas for a 34 B announcement, so an opening
costs 3.11x a classical announcement, 1.03x in the blob form before its blob gas, and a memo
0.95x. The cost is that both sides keep a channel key and a counter per channel, and a channel
has no forward secrecy.

A channel runs one way. Two parties who pay each other use a channel each way, with
independent keys, from whatever source they use.

The blob form is the same ERC-8441 payment, under the same keys and domain separators, and opens
the same channel; only the announcement's `ephemeralPubKey` changes, to name the blob. A blob is
pruned after about 18 days, so a scanner holds an announcement whose blob it cannot obtain,
reports nothing for it, and resolves it when the ciphertext is delivered again by anyone and
authenticates against the announced address.

The specification is two drafts:

| draft | what it specifies | vectors |
|---|---|---|
| ERC-WWWW, `spec/ERC-WWWW-schemeid5.md` | schemeId 5, stealth payments on a channel whose key is already shared: what a key source must guarantee, the payment secret, the sender's counter, the scanner's window, channel state, the memo and its match test | `section-1.json`, `section-2.json`, `section-3.json` |
| ERC-KKKK, `spec/ERC-KKKK-erc8441-options.md` | two options for ERC-8441's schemeId 3 recipients: the one-byte options entry; the channel option, under which every schemeId 3 payment opens a channel; and the blob option, the ciphertext's layout in a blob, the 67-byte blob form, the scanner, and recovery once the blob is pruned | `section-4.json`, `section-5.json` |

They are drafts: neither has an ERC number or a `discussions-to` thread yet, and `schemeId` 5 is
not reserved with the ERC-5564 authors.

## What is here

| path | what it is |
|---|---|
| `spec/ERC-*.md` | the two drafts, in the ERCs repository format; their links resolve once each is at `ERCS/erc-NNNN.md` with its vector files (table above) under `assets/eip-NNNN/vectors/` |
| `crates/core` | errors, the delegation check, the deterministic seed streams used by the vectors and the harness, and schemeId 3's `StealthScheme` trait |
| `crates/ec` | secp256k1: SEC1 decoding, ECDH, scalar and point addition, the address |
| `crates/kem` | ML-KEM-1024, over `ml-kem`, checked against NIST's own ACVP cases |
| `crates/channel` | schemeId 5 and ERC-8441's options. `pairwise` and `sap` (ERC-WWWW): the payment secret, the sender's counter, the scanner's window, role tags, memos, the sender's and scanner's channels, persistence and the spend key, from any 32-byte key; `scheme3` (ERC-KKKK Sections 2 to 6): the options entry, ERC-8441's keys, combiner, payment and match, and the channel key; `blob` (ERC-KKKK Sections 7 to 11): the layout, the blob form, and held announcements and their recovery |
| `vectors/` | the fixtures, each row saying what it pins and which wrong output it catches |
| `harness/` | the gas harnesses: real transactions against the pinned contracts, with their receipts |
| `tools/` | fixture generation, size derivation, and offline snapshot/document checks |
| `contracts/` | a readable ERC-5564 announcer source counterpart; the harness pins deployed runtime bytes |

`crates/core`, `crates/ec`, `crates/kem`, `tools/vecprim.py`, the ACVP file, the pinned
contract bytecode and three harness modules are shared with the schemeId 3 repository, so their
comments cite ERC-8441's sections. `tools/shared_with_scheme3.json` records the schemeId 3 commit
they match and a sha256 per file, and `tools/check_shared.py` checks them. Five of them
(`crates/core/src/lib.rs`, the two `crates/kem` sources, `tools/vecprim.py` and the ACVP file)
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

`cargo test` runs the unit tests and `crates/channel/src/spec_vectors.rs`, which runs all 30
committed vector rows through the implementation.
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

The fixtures are generated by `tools/vecprim.py` and `tools/gen_vectors.py`, which share no
code with the Rust implementation they test: the payment secrets, the scanner's window, the
options entry, the channel option, the replay rules, and the blob layout and recovery are
implemented once in Python from the specification and once in Rust.
The ML-KEM values come from NIST's ACVP file, vendored at `vectors/tier1/`.

## Compatibility with schemeId 3

- An opening is an ERC-8441 payment, byte for byte, announced under schemeId 3. An ERC-8441
  sender that knows nothing of schemeId 5 opens channels it never uses; an ERC-8441 scanner
  that knows nothing of it finds the opening's payment as usual. V5-13 pins the opening
  against ERC-8441's payment secret, view tag and address.
- The recipient's keys are its ERC-8441 keys, registered under schemeId 3. schemeId 5 has no
  keys of its own: its registry slot holds ERC-KKKK's one-byte options, and a sender sends
  memos only if the channel bit is set, and uses the blob form only if the blob bit is
  (ERC-KKKK Section 2, V5-09). ERC-8441's own registration is untouched; a flag in it is the
  alternative ERC-KKKK's Rationale names. Once secp256k1 signatures can be forged, a sender
  ignores options set by a later change to the entry, so a forged entry can only turn options
  off (ERC-KKKK Section 2, item 7).
- `ss_3`, ERC-8441's payment secret, and `k_pairwise` are the same combiner over the same six
  inputs under different domain separators (`pq-stealth/hybrid-payment/v1` and
  `pq-stealth/pairwise/v1`), so neither gives the other. Disclosing one payment's `ss_3` does not
  disclose its channel.
- Both use ML-KEM-1024. This tree assumes ERC-8441 moves to it from ML-KEM-768; until that
  lands, the options do not apply to deployed schemeId 3 payments.
- The vectors in `section-1.json` have the same values as ERC-8441's.
- `crates/core`, `crates/ec` and `crates/kem` are meant to be byte-identical to the schemeId 3
  repository's, so a wallet that uses both schemes can build one copy of them, for example with
  a Cargo `[patch]` section pointing both at the same source. `crates/ec` is identical now;
  `crates/core` (its `KEM_NAME` seed label) and `crates/kem` carry the ML-KEM-1024 move first,
  and `check_shared.py --against` reports them as ahead until the schemeId 3 tree takes them.

## Changes from the earlier schemeId 5 drafts

The first draft of this repository (branch `claude/brave-faraday-hwdun7`) specified schemeId 5
as a complete scheme with its own keys and its own first-contact announcement. A later draft
(branch `claude/generic-pairwise-channel`) split it into six documents: a generic pairwise
channel, key-source and usage profiles, encrypted notes, a reply stream, blob delivery and
channel descriptors. This draft keeps three of them, in two documents: schemeId 3 as first
contact, blob delivery as an opt-in, and a channel from a key that already exists.

| | first draft | six-document draft | here |
|---|---|---|---|
| what establishes the key | a schemeId 5 first contact, under its own keys | a key-source profile of a base scheme's payment | not schemeId 5's concern; ERC-KKKK's channel option derives one from every schemeId 3 payment |
| schemeId 5 registry entry | its own 1 634 B meta-address | 1 B per base scheme, or a 34 B commitment to a descriptor | ERC-KKKK's 1 B options: channel and blob |
| counter 0 | the first contact | the opening | the opening, if the key came with one; memos start at 1 |
| reply payments, encrypted notes, descriptors | none | specified | dropped: a channel runs one way, and a reply is a second channel |
| vectors | 31 Section 2 rows | 44 rows in seven files | 30 rows in five files |

## Differences from the reference channel draft

The pairwise channel was first drafted, as schemeIds 4 and 5, in the PQ_SA_Reference
repository (`ERC-WWWW-channel.md`). Here schemeId 5 does not depend on how the key was
established, so a channel opened by another first-contact scheme uses the same memos and needs
no schemeId of its own; ERC-KKKK specifies only the opening by an ERC-8441 payment. This
repository follows ERC-8441's conventions instead of that draft's:

| | reference draft | here |
|---|---|---|
| view tag | 8 bytes, the only check on a memo | 1 byte at `metadata[0]`, as in ERC-5564; the announced `stealthAddress` decides every match |
| first contact | a separate announcement: `epk` in `ephemeralPubKey`, `view_tag ‖ ct` in `metadata`, 1 129 B | none in schemeId 5: the key comes from any source; under ERC-KKKK's channel option the opening is ERC-8441's announcement, 1 602 B at ML-KEM-1024, so ERC-5564's token metadata keeps its place |
| memo | 8 B | 1 B, the view tag |
| sender randomness | derived from a persisted index | drawn from a CSPRNG, as in ERC-8441 |
| offset | counter-based retry | range check that fails, as in ERC-8441; a sender skips a counter whose offset fails |
| scanner window | above the highest matched counter | also `SCAN_LOOKAHEAD` below it, to find memos included out of order; matched counters are remembered, so replays are not reported twice |
| `SCAN_LOOKAHEAD` | left open | 20, as BIP 44 fixes its gap limit |
| watch delegation | per-channel `(k_pairwise, next)`, matched on the 8-byte tag | per-channel `(k_pairwise, spending_pk)`, matched on the address, which a watcher derives |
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
re-deliver the opening to a recipient who missed it (ERC-KKKK Sections 5 and 11, and its
non-normative "Re-delivery, retention and key rotation"). For a payment in the blob form this is
the cheapest recovery once the blob is pruned, and the recipient should keep each matched
payment's `ct` or `ss_3`, since its seed no longer recovers them after that (ERC-KKKK Sections
10 and 11).

## License

Apache-2.0 for the code (`LICENSE`), CC0 for the specification text (`LICENSE-CC0`) per EIP-1.
