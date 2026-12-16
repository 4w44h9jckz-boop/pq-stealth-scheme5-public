//! Deterministic fixture for the gas benchmarks: a recipient's schemeId 3 meta-address and
//! schemeId 5 registry entry in both forms (ERC-WWWW's list, and ERC-DDDD's commitment to a
//! descriptor that carries the meta-address), then one channel: the schemeId 3 payment that
//! opens it (counter 0) and its first memo (counter 1), each with the one-time key that spends
//! it.
//!
//! The keys and seeds are fixed demonstration values, so this prints REAL private keys for
//! the demonstration recipient. Never fund them anywhere but a local node.
use pqsa_channel::descriptor::{self, Descriptor, KeySource, Mechanism, Profile, Record};
use pqsa_channel::sap::{Match, NAME, SCHEME_ID, ScannerChannels};
use pqsa_channel::{sap, scheme3};
use pqsa_core::SenderState;
use serde_json::{Value, json};

fn prefixed_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn payment(
    (address, ephemeral_pub_key, metadata): ([u8; 20], Vec<u8>, Vec<u8>),
    scheme_id: u64,
    m: &Match,
    master: &sap::Master,
) -> Value {
    assert_eq!(
        address, m.stealth_address,
        "the scanner derives the announced address"
    );
    let key = sap::spend_key(master, m).expect("fixture spend key");
    json!({
        "scheme_id": scheme_id,
        "counter": u64::try_from(m.counter).expect("small counter"),
        "stealth_address": prefixed_hex(&address),
        "spend_key": prefixed_hex(sap::spend_key_bytes(&key)),
        "ephemeral_pub_key": prefixed_hex(&ephemeral_pub_key),
        "metadata": prefixed_hex(&metadata),
    })
}

fn main() {
    // The demonstration keygen seed, derived from a fixed master key.
    let seed = pqsa_core::keygen_seed(
        &[0x5a; 32],
        SCHEME_ID,
        NAME.as_bytes(),
        0,
        scheme3::KEYGEN_SEED_BYTES,
    )
    .expect("fixture keygen seed");
    let (meta, master, tracking) = scheme3::keygen(&seed).expect("fixture key generation");
    let entry = sap::registry_entry(&[scheme3::SCHEME_ID]).expect("fixture entry");
    assert!(sap::accepts_memos(&entry, scheme3::SCHEME_ID));
    // The same recipient in the descriptor form: SAP and the blob form on its schemeId 3
    // channels, and its meta-address in the descriptor. No URI: one is the recipient's choice.
    let published = Descriptor::new([
        Record::suite(KeySource::SCHEME_3, Profile::SAP),
        Record::delivery(KeySource::SCHEME_3, Mechanism::BLOB),
        Record::keys(KeySource::SCHEME_3, &meta.to_bytes()),
    ])
    .expect("fixture descriptor")
    .to_bytes();
    let committed = descriptor::entry(&published, "").expect("fixture descriptor entry");
    let read = descriptor::read(&committed, [published.as_slice()]).expect("it reads back");
    assert_eq!(read.meta_address().as_ref(), Some(&meta));
    let mut sender = SenderState::resume(&[0x5a; 32], 0);
    // Draw the next seed until one opens a channel. A rejected seed (about 2^-128) is never
    // reused.
    let (opening, mut channel) = loop {
        let seed = sender
            .draw_seed_untyped(SCHEME_ID, NAME, scheme3::OPENING_SEED_BYTES)
            .expect("fixture seed");
        match scheme3::open(&meta, &seed) {
            Err(pqsa_core::Error::SeedRejected) => continue,
            other => break other.expect("fixture opening"),
        }
    };
    let memo = channel.pay().expect("fixture memo");

    let scanner = scheme3::bind(&tracking, &meta).expect("fixture scanner binding");
    let mut book = ScannerChannels::default();
    let m0 = scheme3::admit(&mut book, &scanner, &opening).expect("the opening must scan");
    let m1 = book.match_memo(&memo).expect("the memo must scan");
    println!(
        "{}",
        json!({
            "name": "scheme5-demo-v3",
            "scheme_id": SCHEME_ID,
            "base_scheme_id": scheme3::SCHEME_ID,
            "meta_address": prefixed_hex(&meta.to_bytes()),
            "registry_entry": prefixed_hex(&entry),
            "descriptor": prefixed_hex(&published),
            "descriptor_entry": prefixed_hex(&committed),
            "opening": payment(opening.to_bytes(), scheme3::SCHEME_ID, &m0, &master),
            "memo": payment(memo.to_bytes(), SCHEME_ID, &m1, &master),
        })
    );
}
