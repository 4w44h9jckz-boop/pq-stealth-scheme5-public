# Conformance vector plan — pairwise channels, schemeId 5 payments and the schemeId 3 key source

## 1. Each test vector is explainable

Each file is `{"section": ..., "vectors": {id: row}}`,
and each row states the claim,
its inputs, the expected output and the wrong outputs it distinguishes, e.g. V1-03:

```json
"V1-03": {
  "claim":  "the range check MUST reject base = 0",
  "given":  { "base": "0000…0000" },
  "expect": { "outcome": "fail" },
  "wrong":  { "offset": "0000…0000",
              "note": "no range check: offset 0 makes the stealth address the address of
                       spending_pk itself, which links the payment to the registered key" }
}
```

`wrong` is left out where no likely mistake needs naming (V1-01).
A row whose constant is still a proposal also carries `"provisional":
true` and a `provisional_because`.

### Two tiers of test vectors

| tier | covers | oracle | who generates it |
|---|---|---|---|
| 1 | ML-KEM-1024 itself | **FIPS 203 / NIST ACVP** | nobody — vendored at a pinned commit |
| 2 | **everything below** | the specification text | a standalone generator, no project code |

### One recipient, three KEM keys

NIST's ACVP keygen, encapsulation and decapsulation cases use different keys, and the
generator runs no KEM, so the rows use three keys:

- **V5-10's recipient** holds the `(d, z)` of an ACVP keygen case, so its schemeId 3
  meta-address carries NIST's `ek`. It is not ERC-8441's V3-09 recipient.
- **V5-12's channel key** comes from an ACVP encapsulation case (`ek`, `m`, `ct`, `ss_pq`) and
  a fixed `esk`. The channel and memo rows V5-01 to V5-08 start from that key and V5-10's
  `spending_pk`, so they pin the channel and its memos without any KEM.
- **V5-14, V5-15 and V5-16** take an ACVP decapsulation case, whose `dk` exists only in
  expanded form, as the recipient's KEM key, and give `ss_pq` for an implementation that holds
  keys as `(d, z)` seeds.

---

## 2. Section1 — common definitions

| id | claim | given | expect | wrong |
|---|---|---|---|---|
| V1-01 | `H(ss) = SHA256(DS_offset ‖ ss)`, range-checked | a fixed `ss` | `base`, and `offset = base` | — |
| V1-02 | **every digest is big-endian** | an `ss` whose digest starts `0x01` and ends `0x80` | the integer, MSB first | little-endian read gives a different scalar, therefore a different address, therefore **funds the recipient cannot spend**. Silent and total |
| V1-03 | the range check MUST reject `base = 0` | `base = 0x00…00` | failure | `offset = 0` — no range check, and the stealth address is then the address of `spending_pk` itself |
| V1-04 | the range check MUST reject `base = n` | `base = n_secp256k1` | failure | reduced mod n to 0, which some libraries do silently |
| V1-05 | `base = n − 1` is **valid** | `base = n − 1` | `offset = n − 1` | rejected — an off-by-one in the bound loses a legitimate payment |
| V1-06 | ~~the counter byte is a single byte appended~~ WITHDRAWN: Section 1 does not retry with a counter, as in ERC-8441 | — | — | — |
| V1-07 | `view_tag = SHA256(DS_viewtag ‖ ss)[0]` | a fixed `ss` | one byte | an eight-byte tag, `[0..8]`, which matches nothing a conforming sender emits; taking `[31]` instead of `[0]`; or the leading byte of `H(ss)` instead of a separate digest |

Section1 is ERC-8441's, row for row: every value in `section-1.json` is the same, and only
V1-07's note differs, because it cites this document's sections.

## 3. Section2 — schemeId 5 payments (ERC-WWWW)

ERC-WWWW Sections 2 to 7: memos, their stealth keys and wire shape, the address as the deciding
test, and the discovery entry. ERC-8441's own rows (its key generation, meta-address decoding,
encapsulation key check and announcement parsing) are ERC-8441's vectors and are not repeated.

| id | claim | given | expect | wrong |
|---|---|---|---|---|
| V5-02 | a memo is `stealthAddress`, an empty `ephemeralPubKey` and the view tag, and memos start at counter 1 | V5-12's key and V5-10's `spending_pk`, counters 1 to 3 | three memos of 1-byte payload | a memo at counter 0, which no scanner tries; or the counter on the wire |
| V5-03 | the stealth key pair of a memo | V5-10's spending key and `ss_1`; then `spending_sk = n − 1` | `H(ss_1)`, `stealth_pk`, `stealth_sk`, the address; the sum past `n` reduced mod `n` | a multiplicative tweak; hashing `k_pairwise` instead of `ss_1`, which gives one address for the whole channel; reducing mod 2^256 |
| V5-04 | `address = keccak256(uncompressed(pk)[1..])[12..32]` | V5-03's `stealth_pk`, both encodings | the 20-byte address and its EIP-55 form | keccak of the compressed form; with the `0x04` prefix; `[0..20]` |
| V5-05 | under schemeId 5 a memo is the only shape: an empty `ephemeralPubKey` and a non-empty `metadata`, and any other shape is a skip at the entry point | `ephemeralPubKey` of 0, 1, 33, 1 601 B; `metadata` of 0, 1, 57 B | memo for 0 B with non-empty `metadata`; skip otherwise | raising on a stranger's bytes; or reading a 1 601-byte field under schemeId 5 as an opening, which only its base scheme's `schemeId` carries |
| V5-06 | the view tag is `metadata[0]`, and later bytes are ignored | a memo's `metadata` = the tag alone, then the tag and ERC-5564's 56-byte native-token block | both parse, to the same tag | requiring `metadata` to be exactly one byte, which skips every sender following ERC-5564's token-metadata recommendation |
| V5-08 | the announced `stealthAddress` decides a memo | V5-12's channel at `h = 0`; the memo at counter 1, then with another address | match; skip, and `h` stays 0 | matching memos on the one-byte tag, which foreign memos carry 1 time in 256 per counter tried |
| V5-09 | the schemeId 5 registry entry is a non-empty, strictly increasing list of one-byte base `schemeId`s, none 0 or 5; a sender sends memos on a channel only if the entry lists its base scheme | entries `03`, `0103`, `01`, empty, `00`, `0303`, `0301`, `0305`, for a channel opened under schemeId 3 | memos, memos, no memos, then no memos for the empty and the four malformed entries | sending memos to a recipient that does not list the base scheme, whose scanner opened no channel; or reading a malformed entry leniently |

## 4. Section3 — pairwise channels (ERC-PPPP)

ERC-PPPP Sections 4 and 6: the stream secret and the window. Both rows use the payment stream's
label, and V5-07 carries its messages as memos, because a stream needs a usage profile to be
tested at all; what they pin is the channel's rule.

| id | claim | given | expect | wrong |
|---|---|---|---|---|
| V5-01 | `ss_i = SHA256("pq-stealth/pairwise-payment/v1" ‖ k_pairwise ‖ u128be(i))` | V5-12's key, counters 1, 2 and 2^64 | three payment secrets and view tags | an 8-byte counter, a little-endian one, or the separator appended: each a different secret, and the counter is never published to correct it |
| V5-07 | the window: a memo is tried at every unmatched counter `c ≥ 1` with `h − SCAN_LOOKAHEAD < c ≤ h + SCAN_LOOKAHEAD` | V5-12's channel just opened, `h = 0`, `SCAN_LOOKAHEAD = 20`, memos sent at counters 21, 20, 1, 1, 21, 41, 2, 22 | skip, match 20, match 1, skip, match 21, match 41, skip, match 22 | trying only counters above `h`, which loses out-of-order memos; an unbounded window below `h`; or matching a replayed memo twice |

## 5. Section4 — the schemeId 3 key source (ERC-KKKK)

ERC-KKKK Sections 3 to 7: the recipient's keys, the channel key and the inputs it binds, the
opening as an unchanged ERC-8441 payment, matching an opening, and replayed and re-delivered
openings.

| id | claim | given | expect | wrong |
|---|---|---|---|---|
| V5-10 | the schemeId 3 profile's recipient keys are ERC-8441's, deterministic in the seed | a 128-byte seed whose `kem_seed` is ACVP keygen `(d, z)` | the 1 634-byte schemeId 3 meta-address, the 96-byte tracking key, the 32-byte master | calling the KEM's randomness-taking keygen and ignoring `kem_seed`: undetectable until the owner restores from seed and can open no channel |
| V5-11 | the channel-key domain separator `"pq-stealth/pairwise/v1"` is the first input, neither appended nor length-prefixed | the IKM | `k_pairwise` | appending it, or length-prefixing it |
| V5-12 | IKM is exactly `ss_ec ‖ ss_pq ‖ epk ‖ ct ‖ viewing_pk_ec ‖ ek`, in that order, with `ss_ec` the x-coordinate alone | the six parts, from `esk` and ACVP encapsulation tcId 51 | `k_pairwise` | any other order, and any omission; the three-field form; the KEM-only key `SHA3-256("pq-stealth/pairwise-pq/v1" ‖ ss_pq)`; `ss_ec` as a 33-byte compressed point |
| V5-12a | `ct` is bound in | two openings with the same `epk` and `ss_ec` but different `ct` | different keys | the same key, which loses the combiner's IND-CCA argument |
| V5-12b | `viewing_pk_ec` is bound in | one `ss_ec` against two registered viewing keys | different keys | the same key |
| V5-12c | `epk` is bound in | the parity byte flipped `0x02`↔`0x03` | a different key | the same key: the flipped point has the same x-coordinate |
| V5-13 | the opening is ERC-8441's schemeId 3 announcement, unchanged, and the channel key is not its payment secret | V5-12's parts | ERC-8441's `ss_3`, its view tag and address, the announcement `announce(3, …)`; `k_pairwise` different from `ss_3` | reusing `"pq-stealth/hybrid-payment/v1"`, which makes the channel key the base payment's secret; or deriving the channel key from `ss_3` alone, which hands the channel to anyone given one payment's secret |
| V5-14 | the announced `stealthAddress` decides an opening: a matched schemeId 3 payment opens its channel at `h = 0`, and a view-tag match with another address opens nothing | ACVP decapsulation tcId 96, `valid decapsulation`, as the recipient's KEM key; the honest address, then the one a sender that hashed the `0x04` prefix announces | match at counter 0 and the channel opened, its first memo at counter 1; skip, nothing opened | deciding on the one-byte tag, which lets 1 in 256 foreign payments open a channel |
| V5-15 | a view-tag mismatch is a skip that opens nothing, and decapsulation does not fail | ACVP decapsulation tcId 97, `modified ciphertext`, as the recipient's KEM key; an opening with the derived address and a wrong tag | 32 bytes and no error; skip, nothing opened; match and open after correcting only the tag | opening a channel because decapsulation succeeded, which keeps a channel for every schemeId 3 payment anyone publishes |
| V5-16 | a replayed opening opens one channel and reports no second payment, and re-delivers the channel to a scanner that missed it | V5-14's opening and its memo at counter 1, in two orders: opening, memo, opening; then memo, opening, memo | match 0, match 1, skip; one channel, `h = 1`. Then skip, match 0, match 1 | opening the channel again, which rewinds `h` or reports counter 0 twice; or refusing a replay outright, which leaves a scanner that missed the opening without its channel |

## 6. Deliverables, in order

1. `tools/gen_vectors.py`: standalone, Python standard library only, with its arithmetic in
   `tools/vecprim.py`. It imports nothing from the implementation in `crates/`, and emits one
   JSON file per section plus a manifest with a sha256 per file.
2. `vectors/*.json`: the sets above, committed.
3. `crates/channel/src/spec_vectors.rs`: runs every row through the reference implementation.

## 7. What no fixture can check

| | why a fixture cannot reach it |
|---|---|
| role separation (ERC-PPPP Section 7) | a requirement on the shape of state, not an input/output pair. The reference has separate sender and scanner types and role-tagged persistence, unit-tested |
| a counter whose offset fails | no findable counter makes `H(ss_i)` fail, so the sender's skip (ERC-WWWW Section 4) has no input to pin |
| sender randomness and counter non-reuse | properties of a sequence of calls |
| the master-recovery hazard | an assertion about what an implementation must not disclose |
| recovery with a wider window | a choice of the recovering scanner; the reference tests it as a unit |
