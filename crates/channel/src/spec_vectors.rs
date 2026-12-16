//! Spec vectors from `vectors/section-*.json`.
//!
//! Expected bytes come from the committed fixtures, which `tools/gen_vectors.py` builds without
//! this crate. The module sits under `src/` so it can reach the crate-private seams the
//! expanded-key rows need (they start from a given `ss_pq`).

use super::blob::{self, UnresolvedOpenings};
use super::descriptor::{self, Descriptor, Entry, Invalid, KeySource, Mechanism, Profile, Record};
use super::notes::*;
use super::pairwise::*;
use super::sap::*;
use super::scheme3::{self, MetaAddress, Opening};
use pqsa_core::{Bytes32, Error};
use pqsa_ec::CompressedPoint;
use pqsa_kem::{Kem, MlKem1024};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use std::collections::BTreeSet;
use std::sync::OnceLock;
use zeroize::Zeroizing;

const SECTION_1: &str = include_str!("../../../vectors/section-1.json");
const SECTION_2: &str = include_str!("../../../vectors/section-2.json");
const SECTION_3: &str = include_str!("../../../vectors/section-3.json");
const SECTION_4: &str = include_str!("../../../vectors/section-4.json");
const SECTION_5: &str = include_str!("../../../vectors/section-5.json");
const SECTION_6: &str = include_str!("../../../vectors/section-6.json");
const SECTION_7: &str = include_str!("../../../vectors/section-7.json");
const ACVP: &str = include_str!("../../../vectors/tier1/ml-kem-1024-acvp.json");
const RFC_8452: &str = include_str!("../../../vectors/tier1/aes-256-gcm-siv-rfc8452.json");

// ERC-WWWW §1. V1-06 is withdrawn: §1 does not retry with a counter.
const SECTION_1_CASES: &[&str] = &["V1-01", "V1-02", "V1-03", "V1-04", "V1-05", "V1-07"];
// ERC-WWWW's memos, discovery entry and reply stream.
const SECTION_2_CASES: &[&str] = &[
    "V5-02", "V5-03", "V5-04", "V5-05", "V5-06", "V5-08", "V5-09", "V5-17", "V5-18", "V5-19",
];
// ERC-PPPP's stream secret and window.
const SECTION_3_CASES: &[&str] = &["V5-01", "V5-07"];
// ERC-KKKK's schemeId 3 key source.
const SECTION_4_CASES: &[&str] = &[
    "V5-10", "V5-11", "V5-12", "V5-12a", "V5-12b", "V5-12c", "V5-13", "V5-14", "V5-15", "V5-16",
];
// ERC-NNNN's encrypted notes.
const SECTION_5_CASES: &[&str] = &[
    "VN-01", "VN-02", "VN-03", "VN-04", "VN-05", "VN-06", "VN-07",
];
// ERC-BBBB's blob delivery.
const SECTION_6_CASES: &[&str] = &["VB-01", "VB-02", "VB-03", "VB-04", "VB-05"];
// ERC-DDDD's channel descriptors.
const SECTION_7_CASES: &[&str] = &["VD-01", "VD-02", "VD-03", "VD-04"];

fn parse(raw: &str) -> Value {
    serde_json::from_slice(raw.as_bytes()).expect("committed fixture is JSON")
}

fn section_1() -> &'static Value {
    static DOC: OnceLock<Value> = OnceLock::new();
    DOC.get_or_init(|| parse(SECTION_1))
}

fn section_2() -> &'static Value {
    static DOC: OnceLock<Value> = OnceLock::new();
    DOC.get_or_init(|| parse(SECTION_2))
}

fn section_3() -> &'static Value {
    static DOC: OnceLock<Value> = OnceLock::new();
    DOC.get_or_init(|| parse(SECTION_3))
}

fn section_4() -> &'static Value {
    static DOC: OnceLock<Value> = OnceLock::new();
    DOC.get_or_init(|| parse(SECTION_4))
}

fn section_5() -> &'static Value {
    static DOC: OnceLock<Value> = OnceLock::new();
    DOC.get_or_init(|| parse(SECTION_5))
}

fn section_6() -> &'static Value {
    static DOC: OnceLock<Value> = OnceLock::new();
    DOC.get_or_init(|| parse(SECTION_6))
}

fn section_7() -> &'static Value {
    static DOC: OnceLock<Value> = OnceLock::new();
    DOC.get_or_init(|| parse(SECTION_7))
}

fn acvp() -> &'static Value {
    static DOC: OnceLock<Value> = OnceLock::new();
    DOC.get_or_init(|| parse(ACVP))
}

fn acvp_case(section: &str, tc_id: u64) -> &'static Value {
    obj(acvp(), section)
        .as_array()
        .unwrap_or_else(|| panic!("ACVP {section} is an array"))
        .iter()
        .find(|case| u64_field(case, "tcId") == tc_id)
        .unwrap_or_else(|| panic!("no ACVP {section} case has tcId {tc_id}"))
}

/// `ek` out of an ACVP decapsulation case's 3 168-byte expanded `dk`: FIPS 203 puts it at
/// `dk[1536..3104]`, followed by `H(ek)`.
fn acvp_ek_of_expanded_dk(case: &Value) -> Vec<u8> {
    let dk = hx(case, "dk");
    assert_eq!(dk.len(), 3168, "expanded dk");
    let ek = &dk[1536..3104];
    assert_eq!(Sha3_256::digest(ek).as_slice(), &dk[3104..3136], "H(ek)");
    ek.to_vec()
}

fn row<'a>(doc: &'a Value, id: &str) -> &'a Value {
    doc.get("vectors")
        .and_then(|v| v.get(id))
        .unwrap_or_else(|| panic!("fixture missing {id}"))
}

fn obj<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or_else(|| panic!("missing {key}"))
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    obj(v, key)
        .as_str()
        .unwrap_or_else(|| panic!("{key} is not a string"))
}

fn u64_field(v: &Value, key: &str) -> u64 {
    obj(v, key)
        .as_u64()
        .unwrap_or_else(|| panic!("{key} is not a u64"))
}

fn bool_field(v: &Value, key: &str) -> bool {
    obj(v, key)
        .as_bool()
        .unwrap_or_else(|| panic!("{key} is not a bool"))
}

fn u64_array(v: &Value, key: &str) -> Vec<u64> {
    obj(v, key)
        .as_array()
        .unwrap_or_else(|| panic!("{key} is not an array"))
        .iter()
        .map(|x| x.as_u64().expect("u64"))
        .collect()
}

fn str_array<'a>(v: &'a Value, key: &str) -> Vec<&'a str> {
    obj(v, key)
        .as_array()
        .unwrap_or_else(|| panic!("{key} is not an array"))
        .iter()
        .map(|x| x.as_str().expect("string"))
        .collect()
}

fn hx(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(s(v, key)).unwrap_or_else(|e| panic!("{key}: {e}"))
}

fn address(v: &Value, key: &str) -> [u8; 20] {
    hx(v, key)
        .try_into()
        .unwrap_or_else(|b: Vec<u8>| panic!("{key} is {} bytes, not 20", b.len()))
}

fn b32(v: &Value, key: &str) -> Bytes32 {
    hx(v, key)
        .try_into()
        .unwrap_or_else(|b: Vec<u8>| panic!("{key} is {} bytes, not 32", b.len()))
}

fn point(bytes: &[u8]) -> CompressedPoint {
    pqsa_ec::decode_point(bytes).expect("fixture point is SEC1 compressed")
}

fn encode<T: AsRef<[u8]> + ?Sized>(bytes: &T) -> String {
    hex::encode(bytes.as_ref())
}

fn resized(bytes: &[u8], len: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out.resize(len, 0x11);
    out
}

fn v5_10() -> &'static Value {
    obj(row(section_4(), "V5-10"), "expect")
}

fn v5_10_point(key: &str) -> CompressedPoint {
    point(&hx(v5_10(), key))
}

fn v5_12_parts() -> &'static Value {
    obj(obj(row(section_4(), "V5-12"), "given"), "parts")
}

fn channel_key_of(parts: &Value) -> Zeroizing<Bytes32> {
    scheme3::channel_key(
        &b32(parts, "ss_ec"),
        &b32(parts, "ss_pq"),
        &point(&hx(parts, "epk")),
        &hx(parts, "ct"),
        &point(&hx(parts, "viewing_pk_ec")),
        &hx(parts, "ek"),
    )
    .expect("V5-12 parts have the right lengths")
}

/// A book holding V5-12's channel, just opened: `h = 0`.
fn v5_12_book() -> (ScannerChannels, Zeroizing<Bytes32>) {
    let k = channel_key_of(v5_12_parts());
    let mut book = ScannerChannels::default();
    assert!(book.open(&k, v5_10_point("spending_pk")));
    (book, k)
}

fn memo(v: &Value) -> Memo {
    let (addr, metadata) = (address(v, "stealthAddress"), hx(v, "metadata"));
    Memo::from_bytes(&addr, &[], &metadata).expect("a memo")
}

fn opening(v: &Value, addr: &[u8; 20]) -> Opening {
    assert_eq!(u64_field(v, "schemeId"), scheme3::SCHEME_ID);
    Opening::from_event(
        scheme3::SCHEME_ID,
        addr,
        &hx(v, "ephemeralPubKey"),
        &hx(v, "metadata"),
    )
    .expect("an opening")
}

/// `scheme3::admit` for a recipient whose KEM key exists only in expanded form: the ECDH half
/// from V5-10's viewing key, the KEM half from the row's given `ss_pq`, which is NIST's.
struct ExpandedRecipient {
    ss_ec: Bytes32,
    ss_pq: Bytes32,
    viewing: CompressedPoint,
    ek: Vec<u8>,
    spending: CompressedPoint,
}

impl ExpandedRecipient {
    fn of(given: &Value, expect: &Value, op: &Opening, nist: &Value) -> Self {
        let ss_pq = b32(expect, "ss_pq");
        assert_eq!(ss_pq.as_slice(), hx(nist, "k"), "ss_pq is NIST's");
        assert_eq!(op.ct(), hx(nist, "c"), "ct is NIST's");
        let ek = acvp_ek_of_expanded_dk(nist);
        assert_eq!(ek, hx(given, "ek"));
        let viewing_ec = b32(given, "viewing_ec");
        let viewing = point(&hx(given, "viewing_pk_ec"));
        assert_eq!(pqsa_ec::public_point(&viewing_ec), Ok(viewing));
        assert_eq!(viewing, v5_10_point("viewing_pk_ec"));
        let ss_ec = pqsa_ec::ecdh(&viewing_ec, &op.epk).expect("valid scalar and point");
        assert_eq!(encode(&*ss_ec), s(expect, "ss_ec"));
        Self {
            ss_ec: *ss_ec,
            ss_pq,
            viewing,
            ek,
            spending: point(&hx(given, "spending_pk")),
        }
    }

    fn matches(&self, op: &Opening) -> Option<Match> {
        scheme3::match_secrets(
            &self.ss_ec,
            &self.ss_pq,
            op,
            &self.viewing,
            &self.ek,
            &self.spending,
        )
    }

    fn admit(&self, book: &mut ScannerChannels, op: &Opening) -> Option<Match> {
        let m = self.matches(op)?;
        book.open(&m.channel_key, self.spending).then_some(m)
    }
}

fn vector_ids(doc: &Value) -> BTreeSet<&str> {
    obj(doc, "vectors")
        .as_object()
        .expect("vectors is an object")
        .keys()
        .map(String::as_str)
        .collect()
}

#[test]
fn vector_ids_match_inventory() {
    assert_eq!(
        vector_ids(section_1()),
        SECTION_1_CASES.iter().copied().collect()
    );
    assert_eq!(
        vector_ids(section_2()),
        SECTION_2_CASES.iter().copied().collect()
    );
    assert_eq!(
        vector_ids(section_3()),
        SECTION_3_CASES.iter().copied().collect()
    );
    assert_eq!(
        vector_ids(section_4()),
        SECTION_4_CASES.iter().copied().collect()
    );
    assert_eq!(
        vector_ids(section_5()),
        SECTION_5_CASES.iter().copied().collect()
    );
    assert_eq!(
        vector_ids(section_6()),
        SECTION_6_CASES.iter().copied().collect()
    );
    assert_eq!(
        vector_ids(section_7()),
        SECTION_7_CASES.iter().copied().collect()
    );
}

// --- ERC-WWWW §1 -------------------------------------------------------------

#[test]
fn v1_01_offset_of_ss() {
    let v = row(section_1(), "V1-01");
    let ss = b32(obj(v, "given"), "ss");
    let expect = obj(v, "expect");
    let base: Bytes32 = Sha256::digest([DS_OFFSET, &ss].concat()).into();
    assert_eq!(encode(&base), s(expect, "base"));
    let offset = offset_of(&ss).expect("this base is in range");
    assert_eq!(encode(&*offset), s(expect, "offset"));
}

#[test]
fn v1_02_to_v1_05_the_range_check() {
    let base = |id: &str| b32(obj(row(section_1(), id), "given"), "base");
    let v2 = row(section_1(), "V1-02");
    assert_eq!(
        encode(&base("V1-02")),
        s(obj(v2, "expect"), "offset_big_endian")
    );
    assert!(pqsa_ec::validate_scalar(&base("V1-02")).is_ok());
    assert_ne!(
        s(obj(v2, "expect"), "offset_big_endian"),
        s(obj(v2, "wrong"), "offset_little_endian")
    );
    for id in ["V1-03", "V1-04"] {
        assert_eq!(s(obj(row(section_1(), id), "expect"), "outcome"), "fail");
        assert_eq!(
            pqsa_ec::validate_scalar(&base(id)),
            Err(Error::NoValidScalar),
            "{id}"
        );
    }
    let v5 = row(section_1(), "V1-05");
    assert!(pqsa_ec::validate_scalar(&base("V1-05")).is_ok());
    assert_eq!(encode(&base("V1-05")), s(obj(v5, "expect"), "offset"));
}

#[test]
fn v1_07_view_tag_byte() {
    let v = row(section_1(), "V1-07");
    let tag = view_tag_of(&b32(obj(v, "given"), "ss"));
    assert_eq!(encode(&tag), s(obj(v, "expect"), "view_tag"));
    let wrong = obj(v, "wrong");
    for key in [
        "superseded_eight_byte_width",
        "trailing_byte_of_own_digest",
        "leading_byte_of_H_ss",
    ] {
        assert_ne!(encode(&tag), s(wrong, key));
    }
}

// --- ERC-PPPP and ERC-WWWW §2 to §7: the channel and its memos, from a key ------

#[test]
fn v5_01_payment_secrets() {
    let v = row(section_3(), "V5-01");
    let given = obj(v, "given");
    let expect = obj(v, "expect");
    let k = b32(given, "k_pairwise");
    assert_eq!(
        encode(&k),
        s(obj(row(section_4(), "V5-12"), "expect"), "k_pairwise")
    );
    for c in str_array(given, "counters") {
        let ss = payment_secret(&k, c.parse::<u128>().expect("decimal"));
        assert_eq!(encode(&*ss), s(obj(expect, "ss_by_counter"), c));
        assert_eq!(
            encode(&view_tag_of(&ss)),
            s(obj(expect, "view_tag_by_counter"), c)
        );
    }
    let one = encode(&*payment_secret(&k, 1));
    let wrong = obj(v, "wrong");
    for key in [
        "counter_8_bytes",
        "counter_little_endian",
        "separator_appended",
    ] {
        assert_ne!(one, s(wrong, key));
    }
}

#[test]
fn v5_02_memos_start_at_counter_1() {
    let v = row(section_2(), "V5-02");
    let given = obj(v, "given");
    let k = Zeroizing::new(b32(given, "k_pairwise"));
    let spending = point(&hx(given, "spending_pk"));
    let mut sender = SenderChannel::new(k.clone(), spending);
    for want in obj(obj(v, "expect"), "memos").as_array().unwrap() {
        assert_eq!(
            sender.next_counter(),
            u128::from(u64_field(want, "counter"))
        );
        let (a, e, md) = sender.pay().unwrap().to_bytes();
        assert_eq!(encode(&a), s(want, "stealthAddress"));
        assert_eq!(encode(&e), s(want, "ephemeralPubKey"));
        assert_eq!(encode(&md), s(want, "metadata"));
        assert_eq!(
            md.len() as u64,
            u64_field(obj(v, "expect"), "payload_bytes")
        );
    }
    // Counter 0 is never a memo: a scanner holding the channel does not try it.
    let at0 = obj(obj(v, "wrong"), "memo_at_counter_0");
    let (tag0, addr0) = payment_at(&k, 0, &spending).unwrap();
    assert_eq!(encode(&tag0), s(at0, "metadata"));
    assert_eq!(encode(&addr0), s(at0, "stealthAddress"));
    let mut book = ScannerChannels::default();
    assert!(book.open(&k, spending));
    assert!(book.match_memo(&memo(at0)).is_none());
}

#[test]
fn v5_03_v5_04_stealth_key_pair_and_address() {
    let v = row(section_2(), "V5-03");
    let given = obj(v, "given");
    let expect = obj(v, "expect");
    let ss_1 = b32(given, "ss_1");
    assert_eq!(
        encode(&ss_1),
        s(
            obj(obj(row(section_3(), "V5-01"), "expect"), "ss_by_counter"),
            "1"
        )
    );
    let h = offset_of(&ss_1).unwrap();
    assert_eq!(encode(&*h), s(expect, "H_ss_1"));
    let spending = point(&hx(given, "spending_pk"));
    let stealth = pqsa_ec::add_points(&spending, &pqsa_ec::public_point(&h).unwrap()).unwrap();
    assert_eq!(encode(stealth.as_bytes()), s(expect, "stealth_pk"));
    let sk = pqsa_ec::add_scalars(&b32(given, "spending_sk"), &h).unwrap();
    assert_eq!(encode(&*sk), s(expect, "stealth_sk"));
    assert_eq!(pqsa_ec::public_point(&sk), Ok(stealth));
    assert_eq!(encode(&pqsa_ec::address_of(&stealth)), s(expect, "address"));
    let near = obj(expect, "near_n");
    let near_sk = pqsa_ec::add_scalars(&b32(given, "spending_sk_near_n"), &h).unwrap();
    assert_eq!(encode(&*near_sk), s(near, "stealth_sk"));
    assert_eq!(
        encode(pqsa_ec::public_point(&near_sk).unwrap().as_bytes()),
        s(near, "stealth_pk")
    );
    let master = Master {
        spending_seed: Zeroizing::new(b32(given, "spending_sk")),
    };
    let m = Match {
        stealth_address: address(expect, "address"),
        shared_secret: Zeroizing::new(ss_1),
        counter: 1,
        stream: Stream::Payment,
        channel_key: Zeroizing::new([0; 32]),
    };
    assert_eq!(
        spend_key_bytes(&spend_key(&master, &m).unwrap()),
        sk.as_slice()
    );

    let v4 = row(section_2(), "V5-04");
    let g4 = obj(v4, "given");
    let e4 = obj(v4, "expect");
    let p4 = point(&hx(g4, "stealth_pk_compressed"));
    assert_eq!(p4, stealth);
    assert_eq!(encode(&pqsa_ec::address_of(&p4)), s(e4, "address"));
    let w4 = obj(v4, "wrong");
    for key in [
        "keccak_of_compressed",
        "keccak_with_0x04_prefix",
        "first_20_bytes_not_last_20",
    ] {
        assert_ne!(s(e4, "address"), s(w4, key));
    }
}

#[test]
fn v5_05_a_memo_is_the_only_shape() {
    let given = obj(row(section_2(), "V5-05"), "given");
    let parts = v5_12_parts();
    let epk_ct = [hx(parts, "epk"), hx(parts, "ct")].concat();
    let tag1 = hx(
        &obj(obj(row(section_2(), "V5-02"), "expect"), "memos")[0],
        "metadata",
    );
    for epk_len in u64_array(given, "ephemeralPubKey_lengths") {
        for md_len in u64_array(given, "metadata_lengths") {
            let epk = hx(obj(given, "ephemeralPubKeys"), &epk_len.to_string());
            let md = hx(obj(given, "metadatas"), &md_len.to_string());
            let (epk_len, md_len) = (epk_len as usize, md_len as usize);
            assert_eq!(epk, resized(&epk_ct, epk_len));
            assert_eq!(md, resized(&tag1, md_len));
            let want = epk_len == 0 && md_len > 0;
            assert_eq!(
                Memo::from_event(SCHEME_ID, &[0; 20], &epk, &md).is_some(),
                want,
                "ephemeralPubKey {epk_len} metadata {md_len}"
            );
        }
    }
}

#[test]
fn v5_06_view_tag_at_index_0() {
    let v = row(section_2(), "V5-06");
    let given = obj(v, "given");
    let addr = address(given, "stealthAddress");
    for key in ["metadata_view_tag_only", "metadata_with_token_block"] {
        let m = Memo::from_bytes(&addr, &[], &hx(given, key)).expect(key);
        assert_eq!(
            encode(&m.view_tag),
            s(obj(v, "expect"), "view_tag_at_index_0")
        );
    }
}

#[test]
fn v5_07_the_window() {
    let v = row(section_3(), "V5-07");
    let given = obj(v, "given");
    assert_eq!(u64_field(given, "SCAN_LOOKAHEAD"), SCAN_LOOKAHEAD as u64);
    let (mut book, _k) = v5_12_book();
    let outcomes = str_array(obj(v, "expect"), "outcomes");
    let memos = obj(given, "memos_in_order").as_array().unwrap();
    assert_eq!(memos.len(), outcomes.len());
    for (m, want) in memos.iter().zip(outcomes) {
        let got = match book.match_memo(&memo(m)) {
            Some(hit) => format!("match at counter {}", hit.counter),
            None => "skip".to_owned(),
        };
        assert_eq!(
            got,
            want,
            "memo sent at counter {}",
            u64_field(m, "sent_at_counter")
        );
    }
}

#[test]
fn v5_08_the_address_decides_a_memo() {
    let given = obj(row(section_2(), "V5-08"), "given");
    let (mut book, _k) = v5_12_book();
    assert!(book.match_memo(&memo(obj(given, "memo_lie"))).is_none());
    assert_eq!(book.iter().next().unwrap().highest_counter(), 0);
    assert_eq!(
        book.match_memo(&memo(obj(given, "memo_honest")))
            .unwrap()
            .counter,
        1
    );
}

#[test]
fn v5_09_the_registry_entry() {
    let v = row(section_2(), "V5-09");
    let given = obj(v, "given");
    let expect = obj(v, "expect");
    let base = u64_field(given, "base_scheme");
    assert_eq!(base, scheme3::SCHEME_ID);
    let entries = obj(given, "entries").as_object().expect("an object");
    assert_eq!(entries.len(), 8);
    for (name, entry) in entries {
        let entry = hex::decode(entry.as_str().expect("hex")).expect("hex");
        assert_eq!(
            base_schemes(&entry).is_some(),
            bool_field(obj(expect, "well_formed"), name),
            "{name}"
        );
        assert_eq!(
            accepts_memos(&entry, base),
            bool_field(obj(expect, "memos"), name),
            "{name}"
        );
    }
}

// --- ERC-KKKK: the schemeId 3 key source -------------------------------------

#[test]
fn v5_10_recipient_keys_match_nist_ek() {
    let seed = hx(obj(row(section_4(), "V5-10"), "given"), "keygen_seed");
    let (meta, master, tracking) = scheme3::keygen(&seed).unwrap();
    let expect = v5_10();
    assert_eq!(encode(&meta.to_bytes()), s(expect, "meta_address"));
    assert_eq!(
        MetaAddress::from_bytes(&hx(expect, "meta_address")),
        Some(meta.clone())
    );
    assert_eq!(encode(meta.spending.as_bytes()), s(expect, "spending_pk"));
    assert_eq!(
        encode(meta.viewing_ec.as_bytes()),
        s(expect, "viewing_pk_ec")
    );
    assert_eq!(encode(&*tracking.to_bytes()), s(expect, "tracking"));
    assert_eq!(encode(&*master.spending_seed), s(expect, "master"));
    let nist = obj(acvp(), "keygen")
        .as_array()
        .unwrap()
        .iter()
        .find(|c| [hx(c, "d"), hx(c, "z")].concat() == seed[64..])
        .expect("an ACVP keygen case");
    assert_eq!(meta.ek(), hx(nist, "ek").as_slice(), "ek is NIST's");
}

#[test]
fn v5_11_v5_12_the_channel_key() {
    let v11 = row(section_4(), "V5-11");
    let given = obj(v11, "given");
    assert_eq!(s(given, "domain_separator").as_bytes(), scheme3::DS_CHANNEL);
    let direct: Bytes32 =
        Sha3_256::digest([scheme3::DS_CHANNEL, &hx(given, "ikm")].concat()).into();
    assert_eq!(encode(&direct), s(obj(v11, "expect"), "k_pairwise"));

    let v12 = row(section_4(), "V5-12");
    let k = channel_key_of(v5_12_parts());
    assert_eq!(encode(&*k), s(obj(v12, "expect"), "k_pairwise"));
    assert_eq!(*k, direct);
    let wrong = obj(v12, "wrong");
    for key in ["three_field_form", "kem_only", "ss_ec_compressed_33"] {
        assert_ne!(encode(&*k), s(wrong, key), "{key}");
    }

    // The parts are what they say: epk = esk·G, ss_ec = ECDH(esk, viewing_pk_ec).x, and
    // (ct, ss_pq) = Encaps_internal(ek, m) for NIST's case.
    let g = obj(v12, "given");
    let parts = v5_12_parts();
    let esk = b32(g, "esk");
    assert_eq!(pqsa_ec::public_point(&esk), Ok(point(&hx(parts, "epk"))));
    let ss_ec = pqsa_ec::ecdh(&esk, &point(&hx(parts, "viewing_pk_ec"))).unwrap();
    assert_eq!(encode(&*ss_ec), s(parts, "ss_ec"));
    let nist = acvp_case("encapsulation", u64_field(g, "acvp_encapsulation_tcId"));
    let (ct, ss_pq) =
        MlKem1024::encapsulate(&hx(parts, "ek"), &hex::decode(s(g, "m")).unwrap()).unwrap();
    assert_eq!(ct, hx(nist, "c"));
    assert_eq!(encode(&*ss_pq), s(parts, "ss_pq"));
}

#[test]
fn v5_12a_12b_12c_every_public_input_is_bound() {
    let parts = v5_12_parts();
    let k = |epk: &[u8], ct: &[u8], vpk: &[u8]| {
        scheme3::channel_key(
            &b32(parts, "ss_ec"),
            &b32(parts, "ss_pq"),
            &point(epk),
            ct,
            &point(vpk),
            &hx(parts, "ek"),
        )
        .unwrap()
    };
    let (epk, ct, vpk) = (
        hx(parts, "epk"),
        hx(parts, "ct"),
        hx(parts, "viewing_pk_ec"),
    );

    let a = obj(row(section_4(), "V5-12a"), "given");
    let ea = obj(row(section_4(), "V5-12a"), "expect");
    assert_eq!(encode(&*k(&epk, &hx(a, "ct_a"), &vpk)), s(ea, "k_a"));
    assert_eq!(encode(&*k(&epk, &hx(a, "ct_b"), &vpk)), s(ea, "k_b"));
    assert_ne!(s(ea, "k_a"), s(ea, "k_b"));

    let b = obj(row(section_4(), "V5-12b"), "given");
    let eb = obj(row(section_4(), "V5-12b"), "expect");
    assert_eq!(
        pqsa_ec::public_point(&b32(b, "viewing_ec_b")),
        Ok(point(&hx(b, "viewing_pk_ec_b")))
    );
    assert_eq!(
        encode(&*k(&epk, &ct, &hx(b, "viewing_pk_ec_b"))),
        s(eb, "k_b")
    );
    assert_ne!(s(eb, "k_a"), s(eb, "k_b"));

    let c = obj(row(section_4(), "V5-12c"), "given");
    let ec = obj(row(section_4(), "V5-12c"), "expect");
    let flipped = hx(c, "epk_parity_flipped");
    assert_eq!(flipped[1..], epk[1..]);
    assert_eq!(encode(&*k(&flipped, &ct, &vpk)), s(ec, "k_b"));
    assert_ne!(s(ec, "k_a"), s(ec, "k_b"));
}

#[test]
fn v5_13_the_opening_is_erc8441s_announcement() {
    let v = row(section_4(), "V5-13");
    let given = obj(v, "given");
    let expect = obj(v, "expect");
    assert_eq!(
        s(given, "erc8441_domain_separator").as_bytes(),
        scheme3::DS_PAYMENT
    );
    let parts = v5_12_parts();
    let (ss_ec, ss_pq) = (b32(parts, "ss_ec"), b32(parts, "ss_pq"));
    let (epk, ct) = (point(&hx(parts, "epk")), hx(parts, "ct"));
    let (vpk, ek) = (point(&hx(parts, "viewing_pk_ec")), hx(parts, "ek"));
    let ss_3 = scheme3::payment_secret(&ss_ec, &ss_pq, &epk, &ct, &vpk, &ek).unwrap();
    assert_eq!(encode(&*ss_3), s(expect, "ss_3"));
    let k = channel_key_of(parts);
    assert_eq!(encode(&*k), s(expect, "k_pairwise"));
    assert_ne!(*k, *ss_3);
    for key in ["k_from_erc8441_separator", "k_from_ss_3"] {
        assert_ne!(encode(&*k), s(obj(v, "wrong"), key), "{key}");
    }

    // The announcement a sender makes is ERC-8441's, and a scanner holding these secrets
    // matches it as counter 0 and opens the channel.
    let ann = obj(expect, "announcement");
    let op = opening(ann, &address(ann, "stealthAddress"));
    let (a, e, md) = op.to_bytes();
    assert_eq!(encode(&a), s(ann, "stealthAddress"));
    assert_eq!(encode(&e), s(ann, "ephemeralPubKey"));
    assert_eq!(encode(&md), s(ann, "metadata"));
    let spending = point(&hx(given, "spending_pk"));
    let m = scheme3::match_secrets(&ss_ec, &ss_pq, &op, &vpk, &ek, &spending).expect("ours");
    assert_eq!(
        (m.counter, *m.shared_secret, *m.channel_key),
        (0, *ss_3, *k)
    );
}

#[test]
fn v5_14_the_address_decides_an_opening() {
    let v = row(section_4(), "V5-14");
    let given = obj(v, "given");
    let expect = obj(v, "expect");
    let nist = acvp_case("decapsulation", u64_field(given, "acvp_decapsulation_tcId"));
    assert_eq!(s(nist, "reason"), s(given, "acvp_reason"));
    let og = obj(given, "opening");
    let honest = opening(og, &address(given, "stealthAddress_honest"));
    let lie = opening(og, &address(given, "stealthAddress_lie"));
    assert_eq!(lie.view_tag, honest.view_tag, "the tag passes in both");
    let r = ExpandedRecipient::of(given, expect, &honest, nist);

    let mut book = ScannerChannels::default();
    assert!(r.admit(&mut book, &lie).is_none());
    assert!(book.is_empty(), "the lie opens nothing");
    let m = r.admit(&mut book, &honest).expect("honest");
    assert_eq!(m.counter, 0);
    assert_eq!(encode(&*m.shared_secret), s(expect, "ss_3"));
    assert_eq!(
        encode(&view_tag_of(&m.shared_secret)),
        s(expect, "view_tag")
    );
    assert_eq!(encode(&m.stealth_address), s(expect, "address"));
    assert_eq!(encode(&*m.channel_key), s(expect, "k_pairwise"));
    assert_eq!(book.iter().next().unwrap().highest_counter(), 0);
    let first = memo(obj(expect, "first_memo"));
    assert_eq!(book.match_memo(&first).unwrap().counter, 1);
}

#[test]
fn v5_15_a_tag_mismatch_opens_nothing() {
    let v = row(section_4(), "V5-15");
    let given = obj(v, "given");
    let expect = obj(v, "expect");
    let nist = acvp_case("decapsulation", u64_field(given, "acvp_decapsulation_tcId"));
    assert_eq!(s(nist, "reason"), s(given, "acvp_reason"));
    let og = obj(given, "opening");
    let op = opening(og, &address(og, "stealthAddress"));
    let r = ExpandedRecipient::of(given, expect, &op, nist);
    let ss_3 =
        scheme3::payment_secret(&r.ss_ec, &r.ss_pq, &op.epk, op.ct(), &r.viewing, &r.ek).unwrap();
    assert_eq!(encode(&*ss_3), s(expect, "ss_3"));
    let derived = view_tag_of(&ss_3);
    assert_eq!(encode(&derived), s(expect, "derived_view_tag"));
    assert_ne!(op.view_tag, derived);

    let mut book = ScannerChannels::default();
    assert!(r.admit(&mut book, &op).is_none());
    assert!(book.is_empty(), "skip, and no channel is opened");

    let mut corrected = op.clone();
    corrected.view_tag = derived;
    let m = r.admit(&mut book, &corrected).expect("positive control");
    assert_eq!(encode(&*m.channel_key), s(expect, "k_pairwise_if_matched"));
    assert_eq!((m.counter, book.len()), (0, 1));
}

#[test]
fn v5_16_a_replayed_opening_and_re_delivery() {
    let v = row(section_4(), "V5-16");
    let given = obj(v, "given");
    let expect = obj(v, "expect");
    let v14 = row(section_4(), "V5-14");
    let nist = acvp_case(
        "decapsulation",
        u64_field(obj(v14, "given"), "acvp_decapsulation_tcId"),
    );
    let og = obj(given, "opening");
    let op = opening(og, &address(og, "stealthAddress"));
    let r = ExpandedRecipient::of(obj(v14, "given"), obj(v14, "expect"), &op, nist);
    let mg = obj(given, "memo_at_counter_1");
    assert_eq!(u64_field(mg, "schemeId"), SCHEME_ID);
    let m1 = memo(mg);

    let orders = obj(given, "received_in_order");
    let outcomes = obj(expect, "outcomes");
    for case in ["one_scanner", "missed_opening"] {
        let mut book = ScannerChannels::default();
        let wants = str_array(outcomes, case);
        for (item, want) in str_array(orders, case).into_iter().zip(wants) {
            let got = match item {
                "opening" => match r.admit(&mut book, &op) {
                    Some(m) => {
                        assert_eq!(encode(&*m.channel_key), s(expect, "k_pairwise"));
                        format!("match at counter {}, channel opened", m.counter)
                    }
                    None if !book.is_empty() => "skip: the channel is already open".to_owned(),
                    None => "skip".to_owned(),
                },
                "memo_at_counter_1" => match book.match_memo(&m1) {
                    Some(m) => format!("match at counter {}", m.counter),
                    None if book.is_empty() => "skip: no open channel".to_owned(),
                    None => "skip".to_owned(),
                },
                other => panic!("unknown item {other}"),
            };
            assert_eq!(got, want, "{case}");
        }
        assert_eq!(book.len() as u64, u64_field(expect, "channels_open"));
        assert_eq!(
            book.iter().next().unwrap().highest_counter() as u64,
            u64_field(expect, "highest_counter")
        );
    }
}

// --- ERC-WWWW §9: the reply stream --------------------------------------------

/// V5-12's channel key, checked against the `k_pairwise` a row states.
fn v5_12_key(given: &Value) -> Zeroizing<Bytes32> {
    let k = channel_key_of(v5_12_parts());
    assert_eq!(encode(&*k), s(given, "k_pairwise"));
    k
}

fn outcome_of(counter: Option<u128>) -> String {
    counter.map_or_else(|| "skip".to_owned(), |c| format!("match at counter {c}"))
}

#[test]
fn v5_17_reply_memos_pay_the_reply_key() {
    let v = row(section_2(), "V5-17");
    let (given, expect) = (obj(v, "given"), obj(v, "expect"));
    let k = v5_12_key(given);
    let initiator = Master {
        spending_seed: Zeroizing::new(b32(given, "reply_sk")),
    };
    let reply_pk = point(&hx(given, "reply_pk"));
    assert_eq!(
        pqsa_ec::public_point(&initiator.spending_seed),
        Ok(reply_pk)
    );

    let mut back = SenderChannel::reply(k.clone(), reply_pk);
    let mut book = ScannerChannels::default();
    assert!(book.open_reply(&k, reply_pk));
    for want in obj(expect, "memos").as_array().unwrap() {
        let c = u128::from(u64_field(want, "counter"));
        assert_eq!(encode(&*Stream::Reply.secret(&k, c)), s(want, "ss"));
        assert_eq!(back.next_counter(), c);
        let m = back.pay().unwrap();
        let (a, e, md) = m.to_bytes();
        assert_eq!(encode(&a), s(want, "stealthAddress"));
        assert_eq!(encode(&e), s(want, "ephemeralPubKey"));
        assert_eq!(encode(&md), s(want, "metadata"));
        let hit = book.match_memo(&m).unwrap();
        assert_eq!((hit.stream, hit.counter), (Stream::Reply, c));
        if c == 1 {
            let key = spend_key(&initiator, &hit).unwrap();
            assert_eq!(
                encode(spend_key_bytes(&key)),
                s(expect, "stealth_sk_at_counter_1")
            );
        }
    }
    let wrong = obj(v, "wrong");
    let (_, a) = Stream::Payment.payment_at(&k, 1, &reply_pk).unwrap();
    assert_eq!(encode(&a), s(wrong, "payment_label_address_at_counter_1"));
    let (_, a) = Stream::Reply
        .payment_at(&k, 1, &v5_10_point("spending_pk"))
        .unwrap();
    assert_eq!(encode(&a), s(wrong, "responders_key_address_at_counter_1"));
}

#[test]
fn v5_18_the_payment_and_reply_streams_stay_apart() {
    let v = row(section_2(), "V5-18");
    let (given, expect) = (obj(v, "given"), obj(v, "expect"));
    let k = v5_12_key(given);
    let spending = point(&hx(given, "spending_pk"));
    assert_eq!(spending, v5_10_point("spending_pk"));
    let reply_pk = point(&hx(given, "reply_pk"));
    let mut initiator = ScannerChannels::default();
    assert!(initiator.open_reply(&k, reply_pk));
    let mut responder = ScannerChannels::default();
    assert!(responder.open(&k, spending));
    for m in obj(given, "memos_in_order").as_array().unwrap() {
        let name = s(m, "name");
        let got = outcome_of(initiator.match_memo(&memo(m)).map(|h| h.counter));
        assert_eq!(
            got,
            s(obj(expect, "initiator_reply_window"), name),
            "{name}"
        );
        let got = outcome_of(responder.match_memo(&memo(m)).map(|h| h.counter));
        assert_eq!(
            got,
            s(obj(expect, "responder_payment_window"), name),
            "{name}"
        );
    }
}

#[test]
fn v5_19_the_reply_key_rule() {
    let v = row(section_2(), "V5-19");
    let (given, expect) = (obj(v, "given"), obj(v, "expect"));
    let sequences = obj(given, "reply_keys_matched_in_order")
        .as_object()
        .unwrap();
    assert_eq!(sequences.len(), 5);
    for (name, keys) in sequences {
        let mut state = ReplyKeys::default();
        for key in keys.as_array().unwrap() {
            state.observe(point(&hex::decode(key.as_str().unwrap()).unwrap()));
        }
        let want = obj(obj(expect, "reply_memos_pay"), name).as_str();
        let got = state.usable().map(|key| encode(key.as_bytes()));
        assert_eq!(got.as_deref(), want, "{name}");
    }
}

// --- ERC-NNNN: encrypted notes ------------------------------------------------

/// What a scanner reports for a note, in the fixtures' shape.
fn read_of(n: Option<&Note>) -> Value {
    match n {
        None => serde_json::json!({"outcome": "skip"}),
        Some(n) => {
            let type_known = [TYPE_DATA, TYPE_REPLY_KEY].contains(&n.kind);
            serde_json::json!({
                "outcome": outcome_of(Some(n.counter)),
                "type": format!("{:02x}", n.kind),
                "body": encode(&*n.body),
                "type_known": type_known,
                "reply_key": n.reply_key().map(|key| encode(key.as_bytes())),
            })
        }
    }
}

fn inbox(direction: Direction, k: &Bytes32) -> NoteScanners {
    let mut inbox = NoteScanners::default();
    assert!(inbox.open(direction, k));
    inbox
}

#[test]
fn vn_01_note_secrets_keys_and_tags() {
    let v = row(section_5(), "VN-01");
    let (given, expect) = (obj(v, "given"), obj(v, "expect"));
    let k = v5_12_key(given);
    for (name, direction) in [("forward", Direction::Forward), ("reply", Direction::Reply)] {
        assert_eq!(s(obj(given, "labels"), name).as_bytes(), direction.label());
        for c in u64_array(given, "counters") {
            let want = obj(
                obj(obj(expect, "by_stream_and_counter"), name),
                &c.to_string(),
            );
            let secret = note_secret(direction, &k, u128::from(c));
            assert_eq!(encode(&*secret), s(want, "s"));
            assert_eq!(encode(&*note_key(&secret)), s(want, "note_key"));
            assert_eq!(encode(&note_tag(&secret)), s(want, "note_tag"));
        }
    }
    let wrong = obj(v, "wrong");
    assert_eq!(
        encode(&*payment_secret(&k, 1)),
        s(wrong, "payment_label_secret_at_counter_1")
    );
    assert_ne!(
        s(wrong, "payment_label_secret_at_counter_1"),
        encode(&*note_secret(Direction::Forward, &k, 1))
    );
}

#[test]
fn vn_02_a_data_note() {
    let v = row(section_5(), "VN-02");
    let (given, expect) = (obj(v, "given"), obj(v, "expect"));
    let k = v5_12_key(given);
    let body = hx(given, "body");
    assert_eq!(body, s(given, "body_ascii").as_bytes());
    let secret = note_secret(Direction::Forward, &k, 1);
    assert_eq!(encode(&*secret), s(expect, "s"));
    assert_eq!(encode(&*note_key(&secret)), s(expect, "note_key"));
    let mut out = NoteSender::new(k.clone(), Direction::Forward);
    let n = out.send(TYPE_DATA, &body).unwrap();
    assert_eq!(encode(&n), s(expect, "note"));
    assert_eq!(n.len() as u64, u64_field(expect, "note_bytes"));
    assert_eq!(encode(&n[..NOTE_TAG_BYTES]), s(expect, "note_tag"));
    let tag = obj(obj(expect, "rfc8452_intermediates"), "tag");
    assert_eq!(
        encode(&n[n.len() - AEAD_TAG_BYTES..]),
        tag.as_str().unwrap()
    );
    let opened = open(&note_key(&secret), &n[NOTE_TAG_BYTES..]).unwrap();
    assert_eq!(encode(&*opened), s(expect, "plaintext"));

    // Each wrong note carries the right tag and does not open: a skip, and nothing recorded.
    let mut scanner = inbox(Direction::Forward, &k);
    for name in [
        "counter_as_nonce",
        "note_tag_as_associated_data",
        "type_outside_the_ciphertext",
    ] {
        let wrong = hx(obj(v, "wrong"), name);
        assert_eq!(wrong[..NOTE_TAG_BYTES], n[..NOTE_TAG_BYTES], "{name}");
        assert!(scanner.match_note(&wrong).is_none(), "{name}");
    }
    let got = scanner.match_note(&n).unwrap();
    assert_eq!(
        (got.counter, got.kind, &got.body[..]),
        (1, TYPE_DATA, &body[..])
    );
}

#[test]
fn vn_03_a_reply_key_note() {
    let v = row(section_5(), "VN-03");
    let (given, expect) = (obj(v, "given"), obj(v, "expect"));
    let k = v5_12_key(given);
    let reply_pk = point(&hx(given, "reply_pk"));
    assert_eq!(
        reply_pk,
        point(&hx(obj(row(section_2(), "V5-17"), "given"), "reply_pk"))
    );
    let mut out = NoteSender::new(k.clone(), Direction::Forward);
    let data = out
        .send_data(&hx(obj(row(section_5(), "VN-02"), "given"), "body"))
        .unwrap();
    let n = out.send_reply_key(&reply_pk).unwrap();
    assert_eq!(encode(&n), s(expect, "note"));
    assert_eq!(n.len() as u64, u64_field(expect, "note_bytes"));

    let mut scanner = inbox(Direction::Forward, &k);
    let reads = [&data, &n].map(|x| scanner.match_note(x));
    let want = obj(expect, "responder_reads").as_array().unwrap();
    for (got, want) in reads.iter().zip(want) {
        assert_eq!(&read_of(got.as_ref()), want);
    }
    let mut keys = ReplyKeys::default();
    keys.observe(reads[1].as_ref().unwrap().reply_key().unwrap());
    assert_eq!(
        keys.usable().map(|key| encode(key.as_bytes())).as_deref(),
        Some(s(expect, "reply_memos_pay"))
    );

    let uncompressed = hx(obj(v, "wrong"), "uncompressed_key_body");
    let n = inbox(Direction::Forward, &k)
        .match_note(&uncompressed)
        .expect("matched, at counter 2");
    assert_eq!((n.counter, n.kind, n.body.len()), (2, TYPE_REPLY_KEY, 65));
    assert!(n.reply_key().is_none());
}

#[test]
fn vn_04_the_window_over_notes() {
    let v = row(section_5(), "VN-04");
    let given = obj(v, "given");
    let k = v5_12_key(given);
    assert_eq!(u64_field(given, "SCAN_LOOKAHEAD"), SCAN_LOOKAHEAD as u64);
    let mut scanner = inbox(Direction::Forward, &k);
    let notes = obj(given, "notes_in_order").as_array().unwrap();
    let outcomes = str_array(obj(v, "expect"), "outcomes");
    assert_eq!(notes.len(), outcomes.len());
    for (n, want) in notes.iter().zip(outcomes) {
        let c = u128::from(u64_field(n, "sent_at_counter"));
        let note = hx(n, "note");
        assert_eq!(
            note,
            note_at(
                Direction::Forward,
                &k,
                c,
                TYPE_DATA,
                format!("note {c}").as_bytes()
            )
            .unwrap()
        );
        let got = outcome_of(scanner.match_note(&note).map(|x| x.counter));
        assert_eq!(got, want, "note sent at counter {c}");
    }
}

#[test]
fn vn_05_the_aead_decides() {
    let v = row(section_5(), "VN-05");
    let given = obj(v, "given");
    let k = v5_12_key(given);
    let mut scanner = inbox(Direction::Forward, &k);
    let want = obj(obj(v, "expect"), "outcomes");
    let notes = obj(given, "notes_in_order").as_array().unwrap();
    assert_eq!(s(notes.last().unwrap(), "name"), "genuine");
    for n in notes {
        let name = s(n, "name");
        let got = outcome_of(scanner.match_note(&hx(n, "note")).map(|x| x.counter));
        assert_eq!(got, s(want, name), "{name}");
    }
}

#[test]
fn vn_06_each_direction_has_its_own_stream() {
    let v = row(section_5(), "VN-06");
    let (given, expect) = (obj(v, "given"), obj(v, "expect"));
    let k = v5_12_key(given);
    let body = hx(given, "body");
    let ours = NoteSender::new(k.clone(), Direction::Forward)
        .send_data(&body)
        .unwrap();
    let theirs = NoteSender::new(k.clone(), Direction::Reply)
        .send_data(&body)
        .unwrap();
    assert_eq!(encode(&ours), s(given, "initiator_note"));
    assert_eq!(encode(&theirs), s(given, "responder_note"));
    for (window, direction) in [
        ("responder_forward_window", Direction::Forward),
        ("initiator_reply_window", Direction::Reply),
    ] {
        let mut scanner = inbox(direction, &k);
        // Each party's own note first: a window that matched it would report the party's
        // own message as one received.
        let order = if direction == Direction::Forward {
            [("responder_note", &theirs), ("initiator_note", &ours)]
        } else {
            [("initiator_note", &ours), ("responder_note", &theirs)]
        };
        for (name, note) in order {
            let got = outcome_of(scanner.match_note(note).map(|x| x.counter));
            assert_eq!(got, s(obj(expect, window), name), "{window} {name}");
        }
    }
    assert_eq!(
        s(obj(v, "wrong"), "one_label_responder_note"),
        encode(&ours)
    );
}

#[test]
fn vn_07_short_notes_unknown_types_and_reply_keys_without_a_key() {
    let v = row(section_5(), "VN-07");
    let (given, expect) = (obj(v, "given"), obj(v, "expect"));
    let k = v5_12_key(given);
    let mut forward = inbox(Direction::Forward, &k);
    for n in obj(given, "forward_notes_in_order").as_array().unwrap() {
        let name = s(n, "name");
        let got = read_of(forward.match_note(&hx(n, "note")).as_ref());
        assert_eq!(&got, obj(obj(expect, "forward_window"), name), "{name}");
    }
    let got = read_of(
        inbox(Direction::Reply, &k)
            .match_note(&hx(given, "reply_stream_note"))
            .as_ref(),
    );
    assert_eq!(&got, obj(obj(expect, "reply_window"), "reply_stream_note"));
}

/// The AEAD the reference uses is RFC 8452's: every AEAD_AES_256_GCM_SIV vector of its
/// Appendix C, with their nonces and associated data, through the crate's general interface.
#[test]
fn the_aead_is_rfc_8452s() {
    use aes_gcm_siv::aead::{Aead, Payload};
    use aes_gcm_siv::{Aes256GcmSiv, KeyInit, Nonce};
    let cases = obj(&parse(RFC_8452), "aes_256_gcm_siv")
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(cases.len(), 26);
    for c in &cases {
        let cipher = Aes256GcmSiv::new_from_slice(&hx(c, "key")).unwrap();
        let nonce = Nonce::try_from(hx(c, "nonce").as_slice()).unwrap();
        let (aad, pt, result) = (hx(c, "aad"), hx(c, "plaintext"), hx(c, "result"));
        let sealed = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &pt,
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(sealed, result);
        let opened = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &result,
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(opened, pt);
        if nonce == Nonce::default() && aad.is_empty() {
            // The note profile's own entry points, where the RFC case fits them.
            let key: Bytes32 = hx(c, "key").try_into().unwrap();
            assert_eq!(seal(&key, &pt).unwrap(), result);
            assert_eq!(open(&key, &result).as_deref(), Some(&pt));
        }
    }
}

// --- ERC-BBBB: blob delivery ---------------------------------------------------

/// VB-01's blob: zero except the field elements it lists.
fn vb_blob() -> Vec<u8> {
    let expect = obj(row(section_6(), "VB-01"), "expect");
    let from = u64_field(expect, "field_elements_from") as usize;
    let mut data = vec![0u8; blob::BYTES_PER_BLOB];
    for (j, fe) in str_array(expect, "field_elements").into_iter().enumerate() {
        let at = (from + j) * blob::BYTES_PER_FIELD_ELEMENT;
        data[at..at + 32].copy_from_slice(&hex::decode(fe).unwrap());
    }
    data
}

/// An ERC-5564 event as a row gives it: (schemeId, stealthAddress, ephemeralPubKey, metadata).
fn event(v: &Value) -> (u64, [u8; 20], Vec<u8>, Vec<u8>) {
    (
        u64_field(v, "schemeId"),
        address(v, "stealthAddress"),
        hx(v, "ephemeralPubKey"),
        hx(v, "metadata"),
    )
}

fn blob_announcement(v: &Value) -> blob::Announcement {
    let (id, addr, epk, md) = event(v);
    blob::Announcement::from_event(id, &addr, &epk, &md).expect("a blob form")
}

/// V5-14's recipient, for the rows that reuse its opening.
fn v5_14_recipient(op: &Opening) -> ExpandedRecipient {
    let v14 = row(section_4(), "V5-14");
    let given = obj(v14, "given");
    let nist = acvp_case("decapsulation", u64_field(given, "acvp_decapsulation_tcId"));
    ExpandedRecipient::of(given, obj(v14, "expect"), op, nist)
}

/// V5-14's opening, the calldata form every VB row starts from.
fn v5_14_opening() -> Opening {
    let given = obj(row(section_4(), "V5-14"), "given");
    opening(
        obj(given, "opening"),
        &address(given, "stealthAddress_honest"),
    )
}

#[test]
fn vb_01_the_layout() {
    let v = row(section_6(), "VB-01");
    let given = obj(v, "given");
    let expect = obj(v, "expect");
    let ct = hx(given, "ct");
    assert_eq!(ct, v5_14_opening().ct(), "V5-14's ct");
    let index = u64_field(given, "index") as u16;
    let mut data = vec![0u8; blob::BYTES_PER_BLOB];
    blob::place(&mut data, index, &ct).unwrap();
    assert_eq!(data, vb_blob(), "the blob, zero elsewhere");
    assert_eq!(blob::ct_at(&data, index).unwrap(), ct);
    let fes = str_array(expect, "field_elements");
    assert_eq!(fes.len(), blob::FIELD_ELEMENTS_PER_CT);
    let last = hex::decode(fes[fes.len() - 1]).unwrap();
    let padding = u64_field(expect, "padding_bytes") as usize;
    assert!(last[32 - padding..].iter().all(|&b| b == 0));

    // Big-endian below the modulus: byte 0 zero is enough, and the wrong layouts are not.
    let r = hex::decode(s(expect, "bls_modulus")).unwrap();
    assert!(bool_field(expect, "every_field_element_below_the_modulus"));
    assert!(fes.iter().all(|fe| hex::decode(fe).unwrap() < r));
    let wrong = obj(v, "wrong");
    for (layout, chunk) in [
        ("thirty_two_bytes_per_field_element", 32usize),
        ("zero_byte_last", 31),
    ] {
        let w = obj(wrong, layout);
        let j = u64_field(w, "field_element") as usize;
        let value = hx(w, "value");
        let mut want = ct[chunk * j..chunk * (j + 1)].to_vec();
        want.resize(32, 0);
        assert_eq!(value, want, "{layout}");
        assert!(value >= r, "{layout} is out of range");
    }
}

#[test]
fn vb_02_the_blob_form() {
    let v = row(section_6(), "VB-02");
    let given = obj(v, "given");
    let expect = obj(v, "expect");
    let (id, addr, epk_ct, md) = event(obj(given, "calldata_form"));
    let op = Opening::from_event(id, &addr, &epk_ct, &md).unwrap();
    assert_eq!(op, v5_14_opening());
    let vh: blob::VersionedHash = hx(given, "versioned_hash").try_into().unwrap();
    let index = u64_field(given, "index") as u16;
    let a = blob::Announcement::of(&op, vh, index).unwrap();
    let want = obj(expect, "blob_form");
    let (addr, epk, md) = a.to_bytes();
    assert_eq!(u64_field(want, "schemeId"), scheme3::SCHEME_ID);
    assert_eq!(addr, address(want, "stealthAddress"));
    assert_eq!(epk, hx(want, "ephemeralPubKey"));
    assert_eq!(
        epk.len() as u64,
        u64_field(expect, "ephemeral_pub_key_bytes")
    );
    assert_eq!(md, hx(want, "metadata"));
    assert_eq!(blob_announcement(want), a);

    // The same payment and channel as V5-14's, through the blob.
    let r = v5_14_recipient(&op);
    let m = r.matches(&a.opening_in(&vb_blob()).unwrap()).unwrap();
    assert_eq!(encode(&*m.shared_secret), s(expect, "ss_3"));
    assert_eq!(encode(&*m.channel_key), s(expect, "k_pairwise"));
    let v14 = obj(row(section_4(), "V5-14"), "expect");
    assert_eq!(s(expect, "ss_3"), s(v14, "ss_3"));
    assert_eq!(s(expect, "k_pairwise"), s(v14, "k_pairwise"));

    let wrong = obj(v, "wrong");
    let le = obj(wrong, "index_little_endian");
    let swapped =
        blob::Announcement::from_event(3, &addr, &hx(le, "ephemeralPubKey"), &md).unwrap();
    assert_eq!(
        u64::from(swapped.index),
        u64_field(le, "reads_field_element")
    );
    assert!(
        swapped
            .opening_in(&vb_blob())
            .unwrap()
            .ct()
            .iter()
            .all(|&b| b == 0)
    );
    let other = obj(wrong, "blob_domain_separator");
    let ss = scheme3::hybrid_combine(
        s(other, "domain_separator").as_bytes(),
        &r.ss_ec,
        &r.ss_pq,
        &op.epk,
        op.ct(),
        &r.viewing,
        &r.ek,
    )
    .unwrap();
    assert_eq!(encode(&*ss), s(other, "ss_3"));
    let elsewhere = stealth_address_of(&r.spending, &ss).unwrap();
    assert_eq!(encode(&elsewhere), s(other, "stealthAddress"));
    assert_ne!(elsewhere, op.stealth_address);
}

#[test]
fn vb_03_which_form_an_announcement_is() {
    let v = row(section_6(), "VB-03");
    let given = obj(v, "given");
    let announcements = obj(given, "announcements").as_array().unwrap();
    let forms = obj(obj(v, "expect"), "forms").as_array().unwrap();
    assert_eq!(announcements.len(), forms.len());
    for (a, want) in announcements.iter().zip(forms) {
        let name = s(a, "name");
        assert_eq!(name, s(want, "name"));
        let (id, addr, epk, md) = event(a);
        let as_blob = blob::Announcement::from_event(id, &addr, &epk, &md);
        let as_calldata = Opening::from_event(id, &addr, &epk, &md);
        assert!(Memo::from_event(id, &addr, &epk, &md).is_none(), "{name}");
        let got = match (&as_blob, &as_calldata) {
            (Some(_), None) => "blob form",
            (None, Some(_)) => "calldata form",
            (None, None) => "skip",
            (Some(_), Some(_)) => panic!("{name}: both forms"),
        };
        assert_eq!(got, s(want, "form"), "{name}");
        if let Some(b) = as_blob {
            assert_eq!(u64::from(b.index), u64_field(want, "index"), "{name}");
        }
    }
}

#[test]
fn vb_04_the_scanner_with_and_without_the_blob() {
    let v = row(section_6(), "VB-04");
    let given = obj(v, "given");
    let expect = obj(v, "expect");
    let a = blob_announcement(obj(given, "blob_form"));
    let data = vb_blob();
    let op = a.opening_in(&data).unwrap();
    assert_eq!(op, v5_14_opening(), "ct_read_is V5-14's ct");
    let r = v5_14_recipient(&op);

    let by_lookup = obj(expect, "by_lookup");
    let mut book = ScannerChannels::default();
    let m = r.admit(&mut book, &op).expect("read");
    assert_eq!(
        format!("match at counter {}, channel opened", m.counter),
        s(by_lookup, "read")
    );
    assert_eq!(encode(&*m.shared_secret), s(expect, "ss_3"));
    assert_eq!(
        encode(&view_tag_of(&m.shared_secret)),
        s(expect, "view_tag")
    );
    assert_eq!(encode(&m.stealth_address), s(expect, "address"));
    assert_eq!(encode(&*m.channel_key), s(expect, "k_pairwise"));
    let first = obj(expect, "first_memo");
    assert_eq!(
        book.match_memo(&memo(first)).unwrap().counter as u64,
        u64_field(first, "counter")
    );

    // Without the blob: a skip that holds nothing, or a hold that reports nothing.
    assert_eq!(s(by_lookup, "not_in_block"), "skip");
    assert_eq!(
        s(by_lookup, "unavailable"),
        "held unresolved, nothing reported"
    );
    let mut held = UnresolvedOpenings::default();
    assert!(held.hold(1, a.clone()));
    assert_eq!(held.len(), 1);

    let off = obj(obj(v, "wrong"), "index_off_by_one");
    let read = blob::ct_at(&data, u64_field(off, "index") as u16).unwrap();
    assert_eq!(s(off, "ct_read"), "ct[31..1568] followed by 31 zero bytes");
    assert_eq!(read, [&op.ct()[31..], &[0u8; 31]].concat());
}

#[test]
fn vb_05_held_announcements_and_their_recovery() {
    let v = row(section_6(), "VB-05");
    let given = obj(v, "given");
    let expect = obj(v, "expect");
    let r = v5_14_recipient(&v5_14_opening());
    let held_forms = obj(given, "held");
    let delivered = obj(given, "delivered");
    let (id, addr, epk_ct, md) = event(obj(given, "calldata_form"));
    let calldata = Opening::from_event(id, &addr, &epk_ct, &md).unwrap();
    let mg = obj(given, "memo_at_counter_1");
    let m1 = memo(mg);
    let data = vb_blob();
    let k = s(expect, "k_pairwise");

    let sequences = obj(given, "sequences").as_array().unwrap();
    let outcomes = obj(expect, "outcomes").as_array().unwrap();
    assert_eq!(sequences.len(), outcomes.len());
    for (seq, want) in sequences.iter().zip(outcomes) {
        let name = s(seq, "name");
        assert_eq!(name, s(want, "name"));
        let mut book = ScannerChannels::default();
        let mut held = UnresolvedOpenings::default();
        let mut got = Vec::new();
        for step in obj(seq, "steps").as_array().unwrap() {
            got.push(match s(step, "item") {
                "blob form, blob unavailable" => {
                    let a = blob_announcement(obj(held_forms, s(step, "announcement")));
                    let block = u64_field(step, "block");
                    if held.hold(block, a.clone()) {
                        "held unresolved, nothing reported".to_owned()
                    } else {
                        let first = held.iter().find(|h| h.announcement == a).unwrap().block;
                        format!("held already, from block {first}")
                    }
                }
                "memo at counter 1" => match book.match_memo(&m1) {
                    Some(m) => format!("match at counter {}", m.counter),
                    None if book.is_empty() => "skip: no open channel".to_owned(),
                    None => "skip".to_owned(),
                },
                "delivered" => {
                    let bytes = hx(delivered, s(step, "data"));
                    match held.deliver(&bytes, |op| r.matches(op)) {
                        None => "skip: authenticates against nothing held".to_owned(),
                        Some((h, m)) => {
                            assert_eq!(encode(&*m.channel_key), k);
                            if book.open(&m.channel_key, r.spending) {
                                format!(
                                    "match at counter {}, channel opened, rescan from block {}",
                                    m.counter, h.block
                                )
                            } else {
                                "skip: the channel is already open, and the held announcement \
                                 is resolved"
                                    .to_owned()
                            }
                        }
                    }
                }
                "calldata form" => {
                    let mut text = match r.admit(&mut book, &calldata) {
                        Some(m) => format!("match at counter {}, channel opened", m.counter),
                        None => "skip: the channel is already open".to_owned(),
                    };
                    let (_, epk_ct, _) = calldata.to_bytes();
                    if held.deliver(&epk_ct, |op| r.matches(op)).is_some() {
                        text += ", and the held announcement is resolved";
                    }
                    text
                }
                "verified blob" => {
                    let vh = held.iter().next().unwrap().announcement.versioned_hash;
                    let before = held.len();
                    let found = held.decide(&vh, &data, |op| r.matches(op));
                    assert_eq!(found.len(), before - held.len(), "{name}: all matched");
                    found
                        .into_iter()
                        .map(|(h, m)| {
                            assert!(book.open(&m.channel_key, r.spending));
                            format!(
                                "match at counter {}, channel opened, rescan from block {}",
                                m.counter, h.block
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                }
                other => panic!("unknown step {other}"),
            });
        }
        assert_eq!(got, str_array(want, "outcomes"), "{name}");
        assert_eq!(held.len() as u64, u64_field(want, "held_after"), "{name}");
        assert!(book.len() <= 1, "{name}: one channel at most");
    }
}

// --- ERC-DDDD ----------------------------------------------------------------

fn id16(v: &Value, key: &str) -> u16 {
    u16::try_from(u64_field(v, key)).expect("a 16-bit identifier")
}

fn invalid_name(e: Invalid) -> &'static str {
    match e {
        Invalid::Malformed => "malformed",
        Invalid::Unsupported => "unsupported",
        Invalid::NotCommitted => "not committed",
    }
}

#[test]
fn vd_01_the_descriptor_and_the_entry() {
    let v = row(section_7(), "VD-01");
    let given = obj(v, "given");
    let expect = obj(v, "expect");
    let records: Vec<Record> = obj(given, "records_in_any_order")
        .as_array()
        .expect("records")
        .iter()
        .map(|r| {
            let source = KeySource(id16(r, "source"));
            match s(r, "type") {
                "SUITE" => Record::suite(source, Profile(id16(r, "profile"))),
                "KEYS" => Record::keys(source, &hx(r, "keys")),
                "DELIVERY" => Record::delivery(source, Mechanism(id16(r, "mechanism"))),
                other => panic!("unknown record type {other}"),
            }
        })
        .collect();
    let given_order: Vec<u8> = [vec![descriptor::FORMAT]]
        .into_iter()
        .chain(records.iter().map(Record::to_bytes))
        .flatten()
        .collect();
    let d = Descriptor::new(records).unwrap();
    let bytes = d.to_bytes();
    assert_eq!(encode(&bytes), s(expect, "descriptor"));
    assert_eq!(bytes.len() as u64, u64_field(expect, "descriptor_bytes"));
    let kinds: Vec<&str> = d
        .records()
        .iter()
        .map(|r| match r.kind {
            descriptor::SUITE => "SUITE",
            descriptor::KEYS => "KEYS",
            descriptor::DELIVERY => "DELIVERY",
            _ => "other",
        })
        .collect();
    assert_eq!(kinds, str_array(expect, "record_order"));
    let encoded: Vec<String> = d.records().iter().map(|r| encode(&r.to_bytes())).collect();
    assert_eq!(encoded, str_array(expect, "records"));
    assert_eq!(encode(&d.commitment()), s(expect, "commitment"));
    let bare = descriptor::entry(&bytes, "").unwrap();
    assert_eq!(encode(&bare), s(expect, "entry_without_uri"));
    assert_eq!(
        bare.len() as u64,
        u64_field(expect, "entry_without_uri_bytes")
    );
    let located = descriptor::entry(&bytes, s(given, "uri")).unwrap();
    assert_eq!(encode(&located), s(expect, "entry"));
    assert_eq!(located.len() as u64, u64_field(expect, "entry_bytes"));
    assert_eq!(
        d.meta_address().map(|m| m.to_bytes()),
        d.keys(KeySource::SCHEME_3).map(<[u8]>::to_vec)
    );

    let wrong = obj(v, "wrong");
    let as_given = descriptor::commitment(&given_order);
    assert_eq!(encode(&as_given), s(wrong, "records_as_given"));
    assert_ne!(as_given, d.commitment());
    assert_eq!(
        Descriptor::from_bytes(&given_order),
        Err(Invalid::Malformed)
    );
    let little = hx(wrong, "length_little_endian");
    assert_eq!(
        Descriptor::from_bytes(&[&[descriptor::FORMAT][..], &little].concat()),
        Err(Invalid::Malformed)
    );
    assert_eq!(
        encode(&descriptor::commitment(&bytes[1..])),
        s(wrong, "commitment_without_format_byte")
    );
}

#[test]
fn vd_02_the_two_forms_of_the_entry() {
    let v = row(section_7(), "VD-02");
    let given = obj(obj(v, "given"), "entries").as_array().expect("entries");
    let want = obj(obj(v, "expect"), "forms").as_array().expect("forms");
    assert_eq!(given.len(), want.len());
    for (g, w) in given.iter().zip(want) {
        let name = s(g, "name");
        assert_eq!(name, s(w, "name"));
        let entry = hx(g, "entry");
        match Entry::parse(&entry) {
            Ok(Entry::List(bases)) => {
                assert_eq!(s(w, "form"), "list", "{name}");
                let want_bases: Vec<u64> = u64_array(w, "bases");
                assert_eq!(
                    bases.iter().map(|&b| u64::from(b)).collect::<Vec<_>>(),
                    want_bases,
                    "{name}"
                );
            }
            Ok(Entry::Committed { commitment, uri }) => {
                assert_eq!(s(w, "form"), "descriptor", "{name}");
                assert_eq!(encode(&commitment), s(w, "commitment"), "{name}");
                assert_eq!(uri, s(w, "uri"), "{name}");
            }
            Err(e) => assert_eq!(invalid_name(e), s(w, "form"), "{name}"),
        }
        assert_eq!(
            base_schemes(&entry).is_some(),
            bool_field(w, "list_reader_well_formed"),
            "{name}"
        );
    }
}

#[test]
fn vd_03_what_a_reader_refuses_and_skips() {
    let v = row(section_7(), "VD-03");
    let given = obj(obj(v, "given"), "descriptors")
        .as_array()
        .expect("descriptors");
    let want = obj(obj(v, "expect"), "outcomes")
        .as_array()
        .expect("outcomes");
    assert_eq!(given.len(), want.len());
    for (g, w) in given.iter().zip(want) {
        let name = s(g, "name");
        assert_eq!(name, s(w, "name"));
        let bytes = if g.get("descriptor").is_some() {
            hx(g, "descriptor")
        } else {
            // "01, then one record of type 80 whose value is n - 4 zero bytes"
            let n = usize::try_from(u64_field(g, "bytes")).unwrap();
            let value = vec![0u8; n - 4];
            [
                vec![descriptor::FORMAT],
                Record { kind: 0x80, value }.to_bytes(),
            ]
            .concat()
        };
        let got = Descriptor::from_bytes(&bytes);
        let outcome = match &got {
            Ok(_) => "ok",
            Err(e) => invalid_name(*e),
        };
        assert_eq!(outcome, s(w, "outcome"), "{name}");
        if let Ok(d) = got {
            assert_eq!(d.to_bytes(), bytes, "{name}: re-encodes to its own bytes");
        }
    }
}

#[test]
fn vd_04_what_a_sender_reads() {
    let v = row(section_7(), "VD-04");
    let scenarios = obj(obj(v, "given"), "scenarios")
        .as_array()
        .expect("scenarios");
    let expect = obj(v, "expect");
    let want = obj(expect, "decisions").as_array().expect("decisions");
    assert_eq!(scenarios.len(), want.len());
    let keys_given = hx(
        &obj(row(section_7(), "VD-01"), "given")["records_in_any_order"][1],
        "keys",
    );
    for (g, w) in scenarios.iter().zip(want) {
        let name = s(g, "name");
        assert_eq!(name, s(w, "name"));
        let entry = hx(g, "entry");
        let copies: Vec<Vec<u8>> = str_array(g, "copies")
            .into_iter()
            .map(|c| hex::decode(c).unwrap())
            .collect();
        let read = descriptor::read(&entry, copies.iter().map(Vec::as_slice));
        let (outcome, d) = match read {
            Ok(d) => match Entry::parse(&entry).unwrap() {
                Entry::List(_) => ("list form".to_owned(), Some(d)),
                Entry::Committed { .. } => ("descriptor form".to_owned(), Some(d)),
            },
            Err(e) => (format!("{}: as if no entry", invalid_name(e)), None),
        };
        assert_eq!(outcome, s(w, "outcome"), "{name}");
        let sap = d
            .as_ref()
            .is_some_and(|d| d.accepts(KeySource::SCHEME_3, Profile::SAP));
        let notes = d
            .as_ref()
            .is_some_and(|d| d.accepts(KeySource::SCHEME_3, Profile::NOTES));
        let blob_form = d
            .as_ref()
            .is_some_and(|d| d.delivers(KeySource::SCHEME_3, Mechanism::BLOB));
        let keys = d.as_ref().and_then(Descriptor::meta_address);
        assert_eq!(sap, bool_field(w, "memos"), "{name}");
        assert_eq!(notes, bool_field(w, "notes"), "{name}");
        assert_eq!(blob_form, bool_field(w, "blob_form"), "{name}");
        let keys_from = if keys.is_some() {
            "the descriptor"
        } else {
            "the schemeId 3 registration"
        };
        assert_eq!(keys_from, s(w, "keys_from"), "{name}");
        if let Some(m) = keys {
            assert_eq!(m.to_bytes(), keys_given, "{name}: VD-01's keys");
        }
        // A list-form entry agrees with ERC-WWWW §3's reading of it.
        if let Ok(Entry::List(_)) = Entry::parse(&entry) {
            assert_eq!(accepts_memos(&entry, scheme3::SCHEME_ID), sap, "{name}");
        }
    }
    let of = |bases: &[u8]| encode(&Descriptor::of_list(bases).unwrap().to_bytes());
    assert_eq!(of(&[3]), s(expect, "list_form_3_reads_as"));
    assert_eq!(of(&[1, 3]), s(expect, "list_form_1_and_3_reads_as"));
}
