# Conformance vector plan — pairwise channels, schemeId 5 payments, the schemeId 3 key source, encrypted notes, blob delivery and channel descriptors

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
| 1 | AES-256-GCM-SIV itself | **RFC 8452 Appendix C**, all 26 AEAD_AES_256_GCM_SIV vectors | nobody — vendored with the RFC text's sha256 |
| 2 | **everything below** | the specification text | a standalone generator, no project code |

### One recipient, three KEM keys

NIST's ACVP keygen, encapsulation and decapsulation cases use different keys, and the
generator runs no KEM, so the rows use three keys:

- **V5-10's recipient** holds the `(d, z)` of an ACVP keygen case, so its schemeId 3
  meta-address carries NIST's `ek`. It is not ERC-8441's V3-09 recipient. The descriptor rows
  VD-01 to VD-04 carry its meta-address as their keys.
- **V5-12's channel key** comes from an ACVP encapsulation case (`ek`, `m`, `ct`, `ss_pq`) and
  a fixed `esk`. The channel and memo rows V5-01 to V5-08 start from that key and V5-10's
  `spending_pk`, so they pin the channel and its memos without any KEM. The reply rows
  V5-17 to V5-19 and the note rows VN-01 to VN-07 start from the same key, with an
  initiator's reply key `reply_sk = 0x61…61`.
- **V5-14, V5-15 and V5-16** take an ACVP decapsulation case, whose `dk` exists only in
  expanded form, as the recipient's KEM key, and give `ss_pq` for an implementation that holds
  keys as `(d, z)` seeds. The blob rows VB-01 to VB-05 carry V5-14's opening in ERC-BBBB's
  blob form, so they need no further KEM case.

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

ERC-WWWW Sections 2 to 9: memos, their stealth keys and wire shape, the address as the deciding
test, the discovery entry, and the reply stream. ERC-8441's own rows (its key generation, meta-address decoding,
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
| V5-17 | a reply memo is a memo on the stream `"pq-stealth/pairwise-payment-reply/v1"` paying the initiator's `reply_pk`, and its stealth key is `(reply_sk + H(ss_i)) mod n` | V5-12's key and `reply_sk = 0x61…61`, counters 1 to 3 | three reply memos and their secrets; the stealth key at counter 1 | the payment stream's label, or the responder's `spending_pk`: each an address the initiator never derives |
| V5-18 | the payment and reply streams are separate: the initiator's reply window matches reply memos only, and the responder's payment window payment memos only | both windows at `h = 0`; a reply memo, a payment memo, and `reply_pk` paid under the payment label, each at counter 1 | initiator: match 1, skip, skip. Responder: skip, match 1, skip | one label for both directions, which gives two payments one secret; or scanning the reply key under the payment label |
| V5-19 | a responder sends reply memos only once it has matched a reply-key note, and never on a channel whose reply-key notes carried different keys | reply keys matched in order: none; A; A, A; A, B; A, B, A | none, A, A, none, none | the latest key wins, which lets another holder of the channel key redirect replies; or the first key wins, which ignores the conflict |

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

## 6. Section5 — encrypted notes (ERC-NNNN)

ERC-NNNN Sections 2 to 7: the note streams, the note key and tag, the note, the scanner's match
test, and the reply-key note. Every row starts from V5-12's key; the AEAD is
`tools/gcmsiv.py`, checked against the tier-1 RFC 8452 file.

| id | claim | given | expect | wrong |
|---|---|---|---|---|
| VN-01 | `s = SHA256(label ‖ k_pairwise ‖ u128be(i))` under each note label, `note_key = SHA256("pq-stealth/note-key/v1" ‖ s)`, `note_tag = SHA256("pq-stealth/note-tag/v1" ‖ s)[0..8]` | V5-12's key, both note streams, counters 1 and 2 | `s`, `note_key` and `note_tag` for each | the payment stream's secret; a tag cut from the key; `s` as the key |
| VN-02 | a note is `note_tag ‖ Seal(note_key, 0^12, type ‖ body, "")` under AEAD_AES_256_GCM_SIV | forward stream, counter 1, type `01`, body `"invoice 42"` | the key, tag, RFC 8452's intermediate keys and tag, and the 35-byte note | the counter as the nonce; the note tag as associated data; the type outside the ciphertext: each fails `Open` at a conforming scanner |
| VN-03 | a reply-key note is type `02` with the 33-byte compressed `reply_pk`, on the forward stream, and the responder takes the key from it | forward stream, counter 2, V5-17's `reply_pk`, after VN-02's note | the 58-byte note; the responder reads VN-02's data and then the reply key | an uncompressed 65-byte key, from which no key is taken |
| VN-04 | notes use the channel's window: any order inside it, a replay matches once, a note past `h + SCAN_LOOKAHEAD` waits | forward stream at `h = 0`, notes sent at counters 2, 1, 1, 23, 22, 23 | match 2, match 1, skip, skip, match 22, match 23 | trying only counters above `h`; matching a replay twice |
| VN-05 | the AEAD decides: a note whose tag matches and whose `Open` fails is a skip that records nothing | VN-02's note with a ciphertext byte flipped, an AEAD-tag byte flipped, one byte short, a zero ciphertext; then VN-02's note | four skips, then match 1 | accepting on the 8-byte note tag; recording the counter on a tag match |
| VN-06 | each direction has its own stream: a note on one never matches the other's window | one body at counter 1 on both streams | each window: the other party's note matches at 1, its own is a skip | one label for both directions, which makes the two parties' notes byte-identical |
| VN-07 | a note under 25 bytes is a skip; an unknown or reserved type is matched and not acted on; a reply-key note carries no key if its body is not a valid compressed point or it is on the reply stream | 24 bytes; types `00` and `07`; type `02` with an off-curve and a 32-byte body; type `02` with a valid key on the reply stream | skip; then matches at 1 to 4 with no reply key; the reply-stream note matched with no reply key | raising on a short note; leaving an unknown type's counter in the window; taking a key from a malformed body or from the responder |

## 7. Section6 — blob delivery (ERC-BBBB)

ERC-BBBB Sections 3 to 7: the layout of a ciphertext in a blob, the 67-byte blob form, which
form an announcement is, the scanner with and without the blob, and recovery. Every row uses
V5-14's opening and recipient. The versioned hash is a placeholder (Section 10).

| id | claim | given | expect | wrong |
|---|---|---|---|---|
| VB-01 | a ciphertext takes 51 field elements from its index, 31 bytes into bytes 1 to 31 of each, byte 0 zero and the 13 bytes after it zero | V5-14's `ct`, index 7 | the 51 field elements, each below the BLS12-381 modulus; the blob zero elsewhere | 32 bytes per field element, or the zero byte last: either puts a field element at or above the modulus, which no blob may carry |
| VB-02 | the blob form is `announce(3, address(ss_3), epk ‖ versioned_hash ‖ u16be(index), view_tag(ss_3))`, the calldata form's payment with `ct` moved | V5-14's opening, a placeholder versioned hash, index 7 | the 67-byte `ephemeralPubKey`; V5-14's `ss_3`, address, view tag and `k_pairwise` | the index little-endian, which reads zeros; a blob-only domain separator, which pays an address no ERC-8441 scanner derives |
| VB-03 | an announcement is the calldata form at 1601 bytes, the blob form at 67 with version `0x01` and an index of at most 4045, and otherwise a skip; the blob form is schemeId 3's alone | 18 announcements: each length near both forms, indices 4045, 4046 and 65535, versions `00` and `02`, an off-curve `epk`, no metadata, schemeIds 5 and 1 | the form of each, and its index | reading a 67-byte field under schemeId 5; accepting an index whose ciphertext runs off the blob |
| VB-04 | a scanner reads `ct` at the announcement's index and matches the payment as ERC-KKKK does; no blob of that hash in the block is a skip; an unobtainable blob is held and reports nothing | VB-02's blob form, VB-01's blob, V5-14's recipient | V5-14's `ct`, the match at counter 0 and its channel, the first memo at counter 1; skip; held | an index off by one, which reads `ct[31..]` and zeros; treating an unobtainable blob as a skip, which loses the payment |
| VB-05 | a held announcement reports nothing until delivered data authenticates: `epk ‖ ct` from anyone, the calldata form announced again, or a blob checked against its hash; data that does not authenticate leaves it held, and the channel opens once | four sequences: late delivery with a rescan, the calldata form first, wrong data, an archived blob | each step's outcome, and how many stay held | reporting before anything authenticates; dropping a held announcement on wrong data; reporting the payment twice |

## 8. Section7 — channel descriptors (ERC-DDDD)

ERC-DDDD Sections 2 to 6: the descriptor's encoding and commitment, the two forms of the
`schemeId` 5 entry, the rules a reader refuses a descriptor by, and what a sender may do. The
keys are V5-10's meta-address. No row needs a KEM or a curve operation beyond checking that a
point decodes.

| id | claim | given | expect | wrong |
|---|---|---|---|---|
| VD-01 | a descriptor is `01` and its records, each `type ‖ u16be(length) ‖ value`, in increasing byte order; the entry is `00 ‖ 01 ‖ SHA256(descriptor) ‖ uri` | `SUITE(3, 5)`, V5-10's meta-address in `KEYS(3, ·)` and `DELIVERY(3, 1)`, given out of order, and a URI | the 1654-byte descriptor, its commitment, and the entry with and without the URI | the records in the order given; the length little-endian; the commitment without the format byte: each another commitment for the same content |
| VD-02 | an entry starting `00` is the descriptor form, 34 bytes and a URI of at most 256 bytes in `0x21` to `0x7e`, at version `01`; any other first byte is ERC-WWWW's list form, and a list-form reader refuses the descriptor form | 13 entries: two lists, the descriptor form with no URI, a URI, 256 and 257 bytes of URI, a space, `0x7f` and `0xe9` in it, 33 bytes, `00` alone, version `02`, and empty | the form of each, and whether ERC-WWWW Section 3's rule reads it as well formed | reading a `00` entry as a list; reading the URI in some text encoding; reading version `02` as `01` |
| VD-03 | a descriptor that breaks a rule of Sections 3 and 4 is malformed; another format, or an unknown type below `80`, is unsupported; an unknown type from `80`, an unknown profile or mechanism, and keys of an unknown key source are skipped | 25 descriptors, each breaking one rule or showing one skip, two of them 16384 and 16385 bytes, given by construction | ok, malformed or unsupported for each; an ok one re-encodes to its own bytes | sorting or de-duplicating rather than refusing; skipping an unknown type below `80`; refusing an unknown profile |
| VD-04 | a sender reads the list form as `SUITE(b, 5)` for each `b`, and the descriptor form as the first copy whose SHA-256 is the commitment; with none, or a descriptor it refuses, it acts as on no entry; it sends memos, notes or the blob form only as records allow, and opens to a `KEYS` record's keys if there is one | 10 scenarios: the list form, the same suite committed, right and wrong copies, no copy, a descriptor with notes and the blob form and no SAP, a skippable record, a malformed and an unsupported descriptor, entry version `02` | for key source 3: memos, notes, the blob form, and where the keys come from; what the list forms `03` and `0103` read as | using a copy without checking the commitment; falling back to another descriptor; sending memos where only notes are listed |

## 9. Deliverables, in order

1. `tools/gen_vectors.py`: standalone, Python standard library only, with its arithmetic in
   `tools/vecprim.py` and its AEAD in `tools/gcmsiv.py`. It imports nothing from the
   implementation in `crates/`, and emits one JSON file per section plus a manifest with a
   sha256 per file.
2. `vectors/*.json`: the sets above, committed.
3. `crates/channel/src/spec_vectors.rs`: runs every row through the reference implementation.

## 10. What no fixture can check

| | why a fixture cannot reach it |
|---|---|
| role separation (ERC-PPPP Section 7) | a requirement on the shape of state, not an input/output pair. The reference has separate sender and scanner types and role-tagged persistence, unit-tested |
| a counter whose offset fails | no findable counter makes `H(ss_i)` fail, so the sender's skip (ERC-WWWW Section 4) has no input to pin |
| sender randomness and counter non-reuse | properties of a sequence of calls |
| the master-recovery hazard | an assertion about what an implementation must not disclose |
| recovery with a wider window | a choice of the recovering scanner; the reference tests it as a unit |
| what a repeated note counter reveals (ERC-NNNN Section 8, item 4) | a property of two notes under one key; the reference's sender takes each counter once, unit-tested |
| a blob's KZG commitment and versioned hash (ERC-BBBB Section 4) | the commitment needs EIP-4844's trusted setup, which neither the generator nor the reference carries; a consensus client checks a blob against its versioned hash, and the rows use a placeholder hash |
| retrieving a descriptor, and what its host learns (ERC-DDDD Section 6 and Security Considerations) | a network interaction; the rows give the copies a sender holds, and the reference reads only what it is handed |
| a wrong ciphertext delivered for a held announcement (ERC-BBBB Section 7) | V5-14's KEM key is NIST's expanded `dk`, with one ciphertext and its `ss_pq`, so another ciphertext's implicit-rejection value under it is not NIST's; the reference tests the case with keys it generates, unit-tested |
