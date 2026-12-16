//! Unit tests. The conformance vectors run in `spec_vectors.rs`.

use super::blob::{self, BlobLookup, UnresolvedOpenings};
use super::notes::*;
use super::pairwise::*;
use super::sap::*;
use super::scheme3::{self, MetaAddress, Opening, Scanner};
use pqsa_core::{Bytes32, Error};
use pqsa_ec::CompressedPoint;
use pqsa_kem::{Kem, MlKem1024};
use zeroize::Zeroizing;

/// Spending scalar 0x11.., viewing scalar, then the `(d, z)` of ACVP keygen tcId 51.
fn seed128() -> Vec<u8> {
    let mut out = vec![0x11u8; 32];
    out.extend((0u8..32).map(|i| i.wrapping_mul(7).wrapping_add(3)));
    out.extend(
        hex::decode(concat!(
            "7c8871d318c2c067887104c7e51c86d10f91ce1ebbfdc1c05584468e878d1114",
            "ef0634e59c78932b723a17fd4053a08b61ceaa9abef3b2b16e0d4babee33a2a0"
        ))
        .unwrap(),
    );
    out
}

fn stranger() -> Vec<u8> {
    [[0x21u8; 32].as_slice(), &[0x42; 32], &[0x63; 64]].concat()
}

/// A channel opened by a schemeId 3 payment from a fixed seed, with the recipient's scanner.
fn fixture() -> (MetaAddress, Master, Scanner, Opening, SenderChannel) {
    let (meta, master, tracking) = scheme3::keygen(&seed128()).unwrap();
    let scanner = scheme3::bind(&tracking, &meta).unwrap();
    let (opening, ch) = scheme3::open(&meta, &[0x33; 64]).unwrap();
    (meta, master, scanner, opening, ch)
}

/// A book holding the fixture's channel.
fn opened() -> (Master, Scanner, Opening, SenderChannel, ScannerChannels) {
    let (_, master, scanner, opening, ch) = fixture();
    let mut book = ScannerChannels::default();
    scheme3::admit(&mut book, &scanner, &opening).expect("the fixture opening is ours");
    (master, scanner, opening, ch, book)
}

fn wire(m: &Memo) -> Memo {
    let (addr, epk, metadata) = m.to_bytes();
    Memo::from_bytes(&addr, &epk, &metadata).expect("round trip")
}

fn address_of_key(key: &SpendKey) -> [u8; 20] {
    pqsa_ec::address_of(&pqsa_ec::public_point(spend_key_bytes(key).try_into().unwrap()).unwrap())
}

// --- the generic channel ----------------------------------------------------------------

#[test]
fn a_channel_from_any_shared_key_carries_memos_from_counter_1() {
    // No key source: the two sides already share a key (ERC-PPPP §3).
    let spending = pqsa_ec::public_point(&[0x11; 32]).unwrap();
    let k = [0x5c; 32];
    let mut sender = SenderChannel::new(Zeroizing::new(k), spending);
    assert_eq!(sender.next_counter(), FIRST_COUNTER);
    let mut book = ScannerChannels::default();
    assert!(book.open(&k, spending));
    assert!(!book.open(&k, spending), "a key is held once");
    for want in 1..=3u128 {
        let memo = sender.pay().unwrap();
        assert_eq!(
            (memo.view_tag, memo.stealth_address),
            payment_at(&k, want, &spending).unwrap()
        );
        assert_eq!(book.match_memo(&wire(&memo)).unwrap().counter, want);
    }
    let at_zero = payment_at(&k, 0, &spending).unwrap();
    let memo0 = Memo {
        view_tag: at_zero.0,
        stealth_address: at_zero.1,
    };
    assert!(
        book.match_memo(&memo0).is_none(),
        "counter 0 is never a memo"
    );
}

#[test]
fn the_registry_entry_lists_base_schemes() {
    assert_eq!(registry_entry(&[3]).unwrap(), vec![3]);
    assert_eq!(registry_entry(&[1, 3]).unwrap(), vec![1, 3]);
    for bad in [&[][..], &[0], &[5], &[3, 3], &[3, 1], &[3, 256]] {
        assert!(registry_entry(bad).is_err(), "{bad:?}");
    }
    assert!(accepts_memos(&[3], 3));
    assert!(accepts_memos(&[1, 3], 3));
    assert!(!accepts_memos(&[1], 3));
    assert!(!accepts_memos(&[], 3), "empty is unregistered");
    for malformed in [&[0x00][..], &[3, 3], &[3, 1], &[3, 5]] {
        assert!(base_schemes(malformed).is_none(), "{malformed:?}");
        assert!(!accepts_memos(malformed, 3), "{malformed:?}");
    }
    assert!(
        !accepts_memos(&[3], 259),
        "a schemeId above 255 is never listed"
    );
}

#[test]
fn memo_wire_shape_and_skips() {
    let (_, _, _, mut ch, _) = opened();
    let memo = ch.pay().unwrap();
    let (addr, epk, metadata) = memo.to_bytes();
    assert!(epk.is_empty());
    assert_eq!(metadata.len(), 1, "the one-byte view tag and nothing else");
    let token = [metadata.as_slice(), &[0xee; 56]].concat();
    assert_eq!(Memo::from_bytes(&addr, &epk, &token), Some(memo));
    assert!(Memo::from_bytes(&addr, &epk, &[]).is_none());
    assert!(Memo::from_bytes(&addr, &[0x02], &metadata).is_none());
    assert!(Memo::from_event(3, &addr, &epk, &metadata).is_none());
    assert!(Memo::from_event(5, &addr, &epk, &metadata).is_some());
}

// --- the schemeId 3 profile --------------------------------------------------------------

#[test]
fn secret_fields_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let (_, master, _, _, ch) = fixture();
    assert_zeroize_on_drop(&master.spending_seed);
    assert_zeroize_on_drop(&ch.k_pairwise);
    assert_zeroize_on_drop(&ch.to_bytes());
}

#[test]
fn redaction_leaks_no_secret() {
    let (_, master, scanner, opening, ch) = fixture();
    let (_, _, tracking) = scheme3::keygen(&seed128()).unwrap();
    let mut book = ScannerChannels::default();
    let m = scheme3::admit(&mut book, &scanner, &opening).unwrap();
    let secrets = [
        hex::encode(*master.spending_seed),
        hex::encode(*tracking.viewing_ec_seed),
        hex::encode(&*tracking.kem_seed),
        hex::encode(*m.shared_secret),
        hex::encode(*m.channel_key),
    ];
    let printed = format!(
        "{master:?} {tracking:?} {scanner:?} {m:?} {ch:?} {book:?} {:?}",
        book.iter().next().unwrap()
    );
    for s in secrets {
        assert!(!printed.contains(&s), "Debug output leaks a secret");
    }
    assert!(printed.contains("[REDACTED]"));
}

#[test]
fn bind_catches_a_corrupt_kem_seed_and_a_wrong_viewing_seed() {
    let (meta, _, tracking) = scheme3::keygen(&seed128()).unwrap();
    let mut bad = tracking.clone();
    bad.kem_seed[0] ^= 1;
    assert!(matches!(
        scheme3::bind(&bad, &meta),
        Err(Error::TrackingKeyMismatch)
    ));
    let mut bad = tracking.clone();
    bad.viewing_ec_seed[31] ^= 1;
    assert!(matches!(
        scheme3::bind(&bad, &meta),
        Err(Error::TrackingKeyMismatch)
    ));
    let (_, _, theirs) = scheme3::keygen(&stranger()).unwrap();
    assert!(matches!(
        scheme3::bind(&theirs, &meta),
        Err(Error::TrackingKeyMismatch)
    ));
}

#[test]
fn keygen_rejects_bad_seeds() {
    let s = seed128();
    assert!(matches!(scheme3::keygen(&s[..96]), Err(Error::Malformed)));
    assert!(matches!(
        scheme3::keygen(&[s.as_slice(), &[0]].concat()),
        Err(Error::Malformed)
    ));
    for at in [32usize, 64, 96] {
        let mut t = s.clone();
        let spending = t[..32].to_vec();
        t[at..at + 32].copy_from_slice(&spending);
        assert!(
            matches!(scheme3::keygen(&t), Err(Error::SpendingKeyDelegated)),
            "{at}"
        );
    }
    let mut t = s.clone();
    t[..32].fill(0);
    assert!(matches!(scheme3::keygen(&t), Err(Error::NoValidScalar)));
}

#[test]
fn the_opening_is_an_unchanged_schemeid3_payment() {
    // The announcement is ERC-8441's: its address and view tag are those of ERC-8441's payment
    // secret, and the channel key is a different value from the same inputs.
    let (meta, master, scanner, opening, ch) = fixture();
    let (_, _, tracking) = scheme3::keygen(&seed128()).unwrap();
    let ss_ec = pqsa_ec::ecdh(&tracking.viewing_ec_seed, &opening.epk).unwrap();
    let ss_pq = MlKem1024::decapsulate(&tracking.kem_seed, opening.ct()).unwrap();
    let args = (&opening.epk, opening.ct(), &meta.viewing_ec, meta.ek());
    let ss_3 = scheme3::payment_secret(&ss_ec, &ss_pq, args.0, args.1, args.2, args.3).unwrap();
    let k = scheme3::channel_key(&ss_ec, &ss_pq, args.0, args.1, args.2, args.3).unwrap();
    assert_ne!(*ss_3, *k);
    assert_eq!(*k, ch.k_pairwise[..]);
    assert_eq!(opening.view_tag, view_tag_of(&ss_3));
    assert_eq!(
        opening.stealth_address,
        stealth_address_of(&meta.spending, &ss_3).unwrap()
    );
    let (addr, epk_ct, tag) = opening.to_bytes();
    assert_eq!(epk_ct.len(), scheme3::EPHEMERAL_PUB_KEY_BYTES);
    assert_eq!(tag.len(), 1);

    // The scanner reports it as counter 0, spendable with the same ERC-WWWW §1 formula.
    let mut book = ScannerChannels::default();
    let base = scheme3::admit(&mut book, &scanner, &opening).unwrap();
    assert_eq!(base.counter, 0);
    assert_eq!(*base.shared_secret, *ss_3);
    assert_eq!(*base.channel_key, *k);
    assert_eq!(address_of_key(&spend_key(&master, &base).unwrap()), addr);
}

#[test]
fn a_channel_round_trips_over_the_wire() {
    let (_, master, scanner, opening, mut ch) = fixture();
    let (addr, epk, metadata) = opening.to_bytes();
    let parsed = Opening::from_event(3, &addr, &epk, &metadata).unwrap();
    let mut book = ScannerChannels::default();
    let base = scheme3::admit(&mut book, &scanner, &parsed).expect("the opening is ours");
    assert_eq!(book.len(), 1);
    for i in 1..=50u128 {
        let memo = ch.pay().unwrap();
        let m = book
            .match_memo(&wire(&memo))
            .unwrap_or_else(|| panic!("memo at counter {i}"));
        assert_eq!(m.counter, i);
        assert_eq!(*m.channel_key, *base.channel_key);
        let key = spend_key(&master, &m).unwrap();
        assert_eq!(address_of_key(&key), memo.stealth_address);
    }
    assert_eq!(ch.next_counter(), 51);
}

#[test]
fn a_strangers_payment_opens_nothing() {
    let (_, _, scanner, _, _) = fixture();
    let (theirs, _, _) = scheme3::keygen(&stranger()).unwrap();
    let mut book = ScannerChannels::default();
    for i in 0..8u8 {
        let (opening, _) = scheme3::open(&theirs, &[i + 1; 64]).unwrap();
        assert!(scheme3::admit(&mut book, &scanner, &opening).is_none());
    }
    assert!(
        book.is_empty(),
        "decapsulation alone MUST NOT open a channel"
    );
}

#[test]
fn an_opening_with_a_lying_address_opens_nothing() {
    let (_, _, scanner, mut opening, _) = fixture();
    opening.stealth_address[0] ^= 1;
    let mut book = ScannerChannels::default();
    assert!(scheme3::admit(&mut book, &scanner, &opening).is_none());
    assert!(book.is_empty());
}

#[test]
fn a_replayed_opening_is_one_channel_and_no_second_payment() {
    let (_, scanner, opening, mut ch, mut book) = opened();
    let memo = ch.pay().unwrap();
    assert_eq!(book.match_memo(&memo).unwrap().counter, 1);
    assert!(
        scheme3::admit(&mut book, &scanner, &opening).is_none(),
        "the replay reports no payment"
    );
    assert_eq!(book.len(), 1);
    assert_eq!(
        book.iter().next().unwrap().highest_counter(),
        1,
        "and does not rewind the channel"
    );
}

#[test]
fn a_replayed_opening_re_delivers_to_a_scanner_that_missed_it() {
    // The scanner never saw the opening (say its ciphertext was unavailable), and the memos
    // arrived first. A byte-for-byte replay opens the same channel, and the memos then match
    // when rescanned in order.
    let (meta, _, scanner, opening, mut ch) = fixture();
    let memos: Vec<Memo> = (0..3).map(|_| ch.pay().unwrap()).collect();
    let mut book = ScannerChannels::default();
    assert!(memos.iter().all(|m| book.match_memo(m).is_none()));
    let (rebuilt, _) = scheme3::open(&meta, &[0x33; 64]).unwrap();
    assert_eq!(
        rebuilt, opening,
        "the sender rebuilds it from the opening seed"
    );
    assert_eq!(
        scheme3::admit(&mut book, &scanner, &rebuilt)
            .unwrap()
            .counter,
        0
    );
    for (i, m) in memos.iter().enumerate() {
        assert_eq!(book.match_memo(m).unwrap().counter, i as u128 + 1);
    }
}

#[test]
fn a_replayed_memo_matches_once() {
    let (_, _, _, mut ch, mut book) = opened();
    let memo = ch.pay().unwrap();
    assert!(book.match_memo(&memo).is_some());
    assert!(book.match_memo(&memo).is_none());
}

#[test]
fn a_memo_with_a_lying_address_is_a_skip() {
    let (_, _, _, mut ch, mut book) = opened();
    let mut memo = ch.pay().unwrap();
    memo.stealth_address[5] ^= 0x40;
    assert!(book.match_memo(&memo).is_none());
    assert_eq!(book.iter().next().unwrap().highest_counter(), 0);
}

#[test]
fn out_of_order_memos_inside_the_band_are_found() {
    let (_, _, _, mut ch, mut book) = opened();
    let memos: Vec<Memo> = (0..5).map(|_| ch.pay().unwrap()).collect();
    // Counters 1..=5 arrive as 5, 3, 1, 4, 2.
    for (idx, want) in [(4usize, 5u128), (2, 3), (0, 1), (3, 4), (1, 2)] {
        assert_eq!(book.match_memo(&memos[idx]).unwrap().counter, want);
    }
}

#[test]
fn the_window_edges() {
    let (_, scanner, opening, mut ch, _) = opened();
    let l = SCAN_LOOKAHEAD as u128;
    let memos: Vec<Memo> = (0..3 * l).map(|_| ch.pay().unwrap()).collect();
    let memo_at = |c: u128| memos[(c - 1) as usize];
    let fresh = || {
        let mut book = ScannerChannels::default();
        scheme3::admit(&mut book, &scanner, &opening).unwrap();
        book
    };

    // Above: counter L is the last one tried from high = 0; L + 1 is not.
    let mut book = fresh();
    assert!(book.match_memo(&memo_at(l + 1)).is_none());
    assert_eq!(book.match_memo(&memo_at(l)).unwrap().counter, l);

    // Below: with high = 2L, counter L + 1 is in the band and counter L is not.
    let mut book = fresh();
    for c in (l..=2 * l).step_by(l as usize) {
        book.match_memo(&memo_at(c)).unwrap();
    }
    assert_eq!(book.iter().next().unwrap().highest_counter(), 2 * l);
    assert_eq!(book.match_memo(&memo_at(l + 1)).unwrap().counter, l + 1);
    assert!(book.match_memo(&memo_at(l - 1)).is_none());
}

#[test]
fn a_wider_window_recovers_what_the_default_misses() {
    let (_, _, scanner, opening, mut ch) = fixture();
    for _ in 0..40 {
        ch.pay().unwrap();
    }
    let late = ch.pay().unwrap(); // counter 41
    let mut book = ScannerChannels::default();
    scheme3::admit(&mut book, &scanner, &opening).unwrap();
    assert!(book.match_memo(&late).is_none());

    let mut wide = ScannerChannels::with_lookahead(64).unwrap();
    scheme3::admit(&mut wide, &scanner, &opening).unwrap();
    assert_eq!(wide.match_memo(&late).unwrap().counter, 41);
    assert!(ScannerChannels::with_lookahead(SCAN_LOOKAHEAD - 1).is_err());
}

#[test]
fn two_channels_to_one_recipient_stay_apart() {
    let (meta, _, scanner, op_a, mut a) = fixture();
    let (op_b, mut b) = scheme3::open(&meta, &[0x44; 64]).unwrap();
    let mut book = ScannerChannels::default();
    let ka = scheme3::admit(&mut book, &scanner, &op_a)
        .unwrap()
        .channel_key;
    let kb = scheme3::admit(&mut book, &scanner, &op_b)
        .unwrap()
        .channel_key;
    assert_ne!(*ka, *kb);
    for _ in 0..5 {
        assert_eq!(
            *book.match_memo(&b.pay().unwrap()).unwrap().channel_key,
            *kb
        );
        assert_eq!(
            *book.match_memo(&a.pay().unwrap()).unwrap().channel_key,
            *ka
        );
    }
}

#[test]
fn persistence_is_role_tagged_and_round_trips() {
    let (_, _, _, mut ch, mut book) = opened();
    let memos: Vec<Memo> = (0..6).map(|_| ch.pay().unwrap()).collect();
    for i in [0usize, 1, 4] {
        book.match_memo(&memos[i]).unwrap();
    }

    let sender_bytes = ch.to_bytes();
    assert_eq!(sender_bytes.len(), 82);
    assert_eq!(sender_bytes[0], ROLE_SENDER);
    let scanner_bytes = book.iter().next().unwrap().to_bytes();
    assert_eq!(scanner_bytes[0], ROLE_SCANNER);
    assert_eq!(scanner_bytes.len(), 86 + SCAN_LOOKAHEAD.div_ceil(8));

    assert!(ScannerChannel::from_bytes(&sender_bytes).is_err());
    assert!(SenderChannel::from_bytes(&scanner_bytes).is_err());
    let mut relabelled = scanner_bytes.to_vec();
    relabelled[0] = ROLE_SENDER;
    assert!(
        SenderChannel::from_bytes(&relabelled).is_err(),
        "and the lengths differ"
    );

    let mut restored_sender = SenderChannel::from_bytes(&sender_bytes).unwrap();
    assert_eq!(restored_sender.next_counter(), 7);
    let restored = ScannerChannel::from_bytes(&scanner_bytes).unwrap();
    let mut book2 = ScannerChannels::default();
    assert!(book2.restore(restored.clone()));
    assert!(!book2.restore(restored), "a key is held once");
    // Counters 3, 4 and 6 are still owed; 1, 2 and 5 were matched before the restart.
    assert!(book2.match_memo(&memos[0]).is_none());
    assert_eq!(book2.match_memo(&memos[3]).unwrap().counter, 4);
    assert_eq!(book2.match_memo(&memos[2]).unwrap().counter, 3);
    assert_eq!(book2.match_memo(&memos[5]).unwrap().counter, 6);
    assert_eq!(
        book2
            .match_memo(&restored_sender.pay().unwrap())
            .unwrap()
            .counter,
        7
    );
}

#[test]
fn corrupt_scanner_records_are_refused() {
    let (_, _, _, _, book) = opened();
    let good = book.iter().next().unwrap().to_bytes().to_vec();
    // `high` not marked matched.
    let mut b = good.clone();
    b[86] = 0;
    assert!(ScannerChannel::from_bytes(&b).is_err());
    // A bit for a counter below 0 (high = 0, bit 1).
    let mut b = good.clone();
    b[86] |= 0b10;
    assert!(ScannerChannel::from_bytes(&b).is_err());
    // Lookahead 0, and one past the ceiling, before any allocation.
    let mut b = good.clone();
    b[82..86].copy_from_slice(&0u32.to_be_bytes());
    assert!(ScannerChannel::from_bytes(&b).is_err());
    let mut b = good.clone();
    b[82..86].copy_from_slice(&((SCAN_LOOKAHEAD_MAX + 1) as u32).to_be_bytes());
    assert!(ScannerChannel::from_bytes(&b).is_err());
    assert!(ScannerChannel::from_bytes(&good[..good.len() - 1]).is_err());
    assert!(ScannerChannel::from_bytes(&good).is_ok());
}

#[test]
fn a_sender_record_at_counter_zero_or_the_top_is_refused_or_exhausted() {
    let (_, _, _, _, ch) = fixture();
    let mut b = ch.to_bytes().to_vec();
    b[66..82].copy_from_slice(&0u128.to_be_bytes());
    assert!(SenderChannel::from_bytes(&b).is_err());
    b[66..82].copy_from_slice(&u128::MAX.to_be_bytes());
    let mut top = SenderChannel::from_bytes(&b).unwrap();
    assert!(matches!(top.pay(), Err(Error::CounterExhausted)));
    assert_eq!(
        top.next_counter(),
        u128::MAX,
        "a refused payment consumes nothing"
    );
}

#[test]
fn open_rejects_bad_seed_lengths_and_invalid_ephemeral_scalars() {
    let (meta, _, _) = scheme3::keygen(&seed128()).unwrap();
    assert!(matches!(
        scheme3::open(&meta, &[0x33; 63]),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        scheme3::open(&meta, &[0x33; 65]),
        Err(Error::Malformed)
    ));
    let mut zero = [0x33u8; 64];
    zero[..32].fill(0);
    assert!(matches!(
        scheme3::open(&meta, &zero),
        Err(Error::SeedRejected)
    ));
    let mut big = [0xffu8; 64];
    big[32..].fill(0x33);
    assert!(matches!(
        scheme3::open(&meta, &big),
        Err(Error::SeedRejected)
    ));
}

#[test]
fn a_random_opening_round_trips_and_is_fresh() {
    let (meta, _, tracking) = scheme3::keygen(&seed128()).unwrap();
    let scanner = scheme3::bind(&tracking, &meta).unwrap();
    let (a, _) = scheme3::open_random(&meta).unwrap();
    let (b, _) = scheme3::open_random(&meta).unwrap();
    assert_ne!(a.epk, b.epk);
    assert_ne!(a.ct(), b.ct());
    let mut book = ScannerChannels::default();
    assert!(scheme3::admit(&mut book, &scanner, &a).is_some());
    assert!(scheme3::admit(&mut book, &scanner, &b).is_some());
    assert_eq!(book.len(), 2);
}

#[test]
fn opening_wire_shapes_and_skips() {
    let (_, _, _, opening, _) = fixture();
    let (addr, epk_ct, tag) = opening.to_bytes();
    // ERC-5564 token metadata after the tag is ignored.
    let token = [tag.as_slice(), &[0xee; 56]].concat();
    assert_eq!(
        Opening::from_bytes(&addr, &epk_ct, &token),
        Some(opening.clone())
    );
    assert!(Opening::from_bytes(&addr, &epk_ct, &[]).is_none());
    for n in [0usize, 1, 33, 1600, 1602] {
        let field = epk_ct
            .iter()
            .copied()
            .chain(std::iter::repeat(0x11))
            .take(n)
            .collect::<Vec<_>>();
        assert!(Opening::from_bytes(&addr, &field, &tag).is_none(), "{n}");
    }
    let compact = [&[0x05][..], &epk_ct[1..]].concat();
    assert!(Opening::from_bytes(&addr, &compact, &tag).is_none());
    assert!(Opening::from_event(5, &addr, &epk_ct, &tag).is_none());
    assert!(Opening::from_event(3, &addr, &epk_ct, &tag).is_some());
}

#[test]
fn a_retired_channel_resumes_without_rescanning_openings() {
    let (_, _, _, mut ch, mut book) = opened();
    let key = *book.iter().next().unwrap().key();
    let retired = book.retire(Stream::Payment, &key).unwrap();
    let saved = retired.to_bytes();
    let memo = ch.pay().unwrap();
    assert!(
        book.match_memo(&memo).is_none(),
        "a retired channel is not derived"
    );
    book.restore(ScannerChannel::from_bytes(&saved).unwrap());
    assert_eq!(book.match_memo(&memo).unwrap().counter, 1);
}

#[test]
fn a_counter_whose_offset_fails_is_skipped_by_the_sender() {
    // No findable counter fails ERC-WWWW §1's range check, so the skip is exercised on its own: the
    // sender's loop only advances `next` past such a counter, and the scanner's window derives
    // tags without the offset. What is checkable is that counters are consumed one at a time.
    let (_, _, _, _, mut ch) = fixture();
    for want in 1..=5u128 {
        assert_eq!(ch.next_counter(), want);
        ch.pay().unwrap();
    }
}

/// The persisted records' bytes, pinned. They were recorded before the crate was split into
/// `pairwise` and `sap`, so the split, and any later refactor, cannot change them unnoticed:
/// a wallet restores what an earlier build wrote.
#[test]
fn persisted_records_keep_their_bytes() {
    // The crate example's public seed, and a fixed opening seed.
    let seed: Vec<u8> = (0u8..128)
        .map(|i| i.wrapping_mul(7).wrapping_add(3))
        .collect();
    let (meta, _, tracking) = scheme3::keygen(&seed).unwrap();
    let (opening, mut ch) = scheme3::open(&meta, &[0x11; 64]).unwrap();
    let memos: Vec<Memo> = (0..4).map(|_| ch.pay().unwrap()).collect();
    let scanner = scheme3::bind(&tracking, &meta).unwrap();
    let mut book = ScannerChannels::default();
    scheme3::admit(&mut book, &scanner, &opening).unwrap();
    book.match_memo(&memos[0]).unwrap();
    book.match_memo(&memos[3]).unwrap();
    // Sender: role, key, spending point, next counter 5.
    assert_eq!(
        hex::encode(&*ch.to_bytes()),
        "017632edf758361155ce9da490b781321e4fe4a35cafee6a2fbaa24f2913c8dfe703f324133f92f203537cd7f9c4f1cf1078020159111a18457809ce3c11950d87eb00000000000000000000000000000005"
    );
    // Scanner: role, key, spending point, then the window: high 4, lookahead 20, and the
    // bitmap 0x19 marking counters 4, 1 and 0 matched (bits 0, 3 and 4). Counter 0 is the
    // opening's.
    assert_eq!(
        hex::encode(&*book.iter().next().unwrap().to_bytes()),
        "027632edf758361155ce9da490b781321e4fe4a35cafee6a2fbaa24f2913c8dfe703f324133f92f203537cd7f9c4f1cf1078020159111a18457809ce3c11950d87eb0000000000000000000000000000000400000014190000"
    );
}

// --- the reply stream, ERC-WWWW §9 ------------------------------------------------------

/// A channel key, the responder's spending key and the initiator's reply key, with no key
/// source: the two sides already share `k` (ERC-PPPP §3).
fn reply_fixture() -> (Bytes32, Master, CompressedPoint, Master, CompressedPoint) {
    let responder = Master {
        spending_seed: Zeroizing::new([0x11; 32]),
    };
    let initiator = Master {
        spending_seed: Zeroizing::new([0x61; 32]),
    };
    let spending = pqsa_ec::public_point(&responder.spending_seed).unwrap();
    let reply_pk = pqsa_ec::public_point(&initiator.spending_seed).unwrap();
    ([0x5c; 32], responder, spending, initiator, reply_pk)
}

#[test]
fn the_reply_stream_pays_the_reply_key_under_its_own_label() {
    let (k, responder, spending, initiator, reply_pk) = reply_fixture();
    let mut back = SenderChannel::reply(Zeroizing::new(k), reply_pk);
    assert_eq!(back.stream(), Stream::Reply);
    let memos: Vec<Memo> = (0..3).map(|_| back.pay().unwrap()).collect();

    // The responder's own book holds only the payment stream: its replies are not its funds.
    let mut responder_book = ScannerChannels::default();
    assert!(responder_book.open(&k, spending));
    assert!(memos.iter().all(|m| responder_book.match_memo(m).is_none()));

    let mut initiator_book = ScannerChannels::default();
    assert!(initiator_book.open_reply(&k, reply_pk));
    for (i, memo) in memos.iter().enumerate() {
        let m = initiator_book.match_memo(&wire(memo)).unwrap();
        assert_eq!((m.stream, m.counter), (Stream::Reply, i as u128 + 1));
        let key = spend_key(&initiator, &m).unwrap();
        assert_eq!(address_of_key(&key), m.stealth_address);
        assert!(matches!(
            spend_key(&responder, &m),
            Err(Error::MasterKeyMismatch)
        ));
    }

    // Same key and counter, other label: a different secret, so a different address.
    let (_, forward) = Stream::Payment.payment_at(&k, 1, &reply_pk).unwrap();
    assert_ne!(forward, memos[0].stealth_address);
    assert_ne!(*Stream::Payment.secret(&k, 1), *Stream::Reply.secret(&k, 1));
    assert_eq!(Stream::Payment.secret(&k, 1), payment_secret(&k, 1));
}

#[test]
fn one_book_holds_both_streams_of_a_channel_apart() {
    let (k, _, spending, _, reply_pk) = reply_fixture();
    let mut book = ScannerChannels::default();
    assert!(book.open(&k, spending));
    assert!(book.open_reply(&k, reply_pk));
    assert!(!book.open_reply(&k, reply_pk), "a stream is held once");
    assert_eq!(book.len(), 2);
    assert!(book.holds(Stream::Payment, &k) && book.holds(Stream::Reply, &k));

    let mut forward = SenderChannel::new(Zeroizing::new(k), spending);
    let mut back = SenderChannel::reply(Zeroizing::new(k), reply_pk);
    let f = book.match_memo(&forward.pay().unwrap()).unwrap();
    let b = book.match_memo(&back.pay().unwrap()).unwrap();
    assert_eq!((f.stream, f.counter), (Stream::Payment, 1));
    assert_eq!((b.stream, b.counter), (Stream::Reply, 1));

    let retired = book.retire(Stream::Reply, &k).unwrap();
    assert_eq!(retired.highest_counter(), 1);
    assert!(book.holds(Stream::Payment, &k) && !book.holds(Stream::Reply, &k));
    assert!(book.match_memo(&back.pay().unwrap()).is_none());
    assert_eq!(book.match_memo(&forward.pay().unwrap()).unwrap().counter, 2);
}

#[test]
fn reply_stream_records_carry_their_stream() {
    let (k, _, _, _, reply_pk) = reply_fixture();
    let mut back = SenderChannel::reply(Zeroizing::new(k), reply_pk);
    let memo = back.pay().unwrap();
    let mut book = ScannerChannels::default();
    book.open_reply(&k, reply_pk);
    book.match_memo(&memo).unwrap();

    let sender = back.to_bytes();
    assert_eq!((sender.len(), sender[0]), (82, 0x10 | ROLE_SENDER));
    let restored = SenderChannel::from_bytes(&sender).unwrap();
    assert_eq!(
        (restored.stream(), restored.next_counter()),
        (Stream::Reply, 2)
    );
    let scanner = book.iter().next().unwrap().to_bytes();
    assert_eq!(scanner[0], 0x10 | ROLE_SCANNER);
    let restored = ScannerChannel::from_bytes(&scanner).unwrap();
    assert_eq!(restored.stream(), Stream::Reply);

    assert!(ScannerChannel::from_bytes(&sender).is_err());
    assert!(SenderChannel::from_bytes(&scanner).is_err());
    for byte in [0x00, 0x03, 0x21, 0x22, 0x31, 0xf1] {
        let mut b = sender.to_vec();
        b[0] = byte;
        assert!(SenderChannel::from_bytes(&b).is_err(), "{byte:#04x}");
        let mut b = scanner.to_vec();
        b[0] = byte;
        assert!(ScannerChannel::from_bytes(&b).is_err(), "{byte:#04x}");
    }

    let mut fresh = ScannerChannels::default();
    assert!(fresh.restore(restored));
    assert!(fresh.match_memo(&memo).is_none(), "counter 1 was matched");
    assert_eq!(fresh.match_memo(&back.pay().unwrap()).unwrap().counter, 2);
}

#[test]
fn reply_keys_follow_section_9() {
    let a = pqsa_ec::public_point(&[0x61; 32]).unwrap();
    let b = pqsa_ec::public_point(&[0x62; 32]).unwrap();
    let after = |keys: &[CompressedPoint]| {
        let mut r = ReplyKeys::default();
        for k in keys {
            r.observe(*k);
        }
        r
    };
    assert_eq!(after(&[]).usable(), None);
    assert_eq!(after(&[a]).usable(), Some(a));
    assert_eq!(after(&[a, a]).usable(), Some(a));
    assert_eq!(after(&[a, b]), ReplyKeys::Conflict);
    assert_eq!(after(&[a, b, a]).usable(), None, "a conflict is final");

    for r in [after(&[]), after(&[a]), after(&[a, b])] {
        assert_eq!(ReplyKeys::from_bytes(&r.to_bytes()), Ok(r));
    }
    assert_eq!(after(&[a]).to_bytes().len(), 34);
    for bad in [&[][..], &[0x03], &[0x00, 0x00], &[0x01], &[0x02, 0x00]] {
        assert!(ReplyKeys::from_bytes(bad).is_err());
    }
    let mut off_curve = after(&[a]).to_bytes();
    off_curve[1] = 0x04;
    assert!(ReplyKeys::from_bytes(&off_curve).is_err());
}

// --- notes, ERC-NNNN --------------------------------------------------------------------

/// A compressed encoding whose x is above the field prime: no point.
const OFF_CURVE: [u8; 33] = {
    let mut b = [0xff; 33];
    b[0] = 0x02;
    b
};

fn note_pair(direction: Direction) -> (NoteSender, NoteScanners) {
    let k = [0x5c; 32];
    let mut inbox = NoteScanners::default();
    assert!(inbox.open(direction, &k));
    (NoteSender::new(Zeroizing::new(k), direction), inbox)
}

#[test]
fn a_note_round_trips_and_the_aead_decides() {
    let (mut out, mut inbox) = note_pair(Direction::Forward);
    let note = out.send_data(b"invoice 42").unwrap();
    assert_eq!(note.len(), b"invoice 42".len() + NOTE_MIN_BYTES);

    // Altered after the tag: the tag still points at counter 1, and the AEAD refuses it.
    for i in [NOTE_TAG_BYTES, note.len() - 1] {
        let mut bad = note.clone();
        bad[i] ^= 1;
        assert!(inbox.match_note(&bad).is_none());
    }
    assert_eq!(
        inbox.iter().next().unwrap().highest_counter(),
        0,
        "nothing recorded"
    );

    let n = inbox.match_note(&note).unwrap();
    assert_eq!(
        (n.direction, n.counter, n.kind, &n.body[..]),
        (Direction::Forward, 1, TYPE_DATA, &b"invoice 42"[..])
    );
    assert_eq!(*n.channel_key, [0x5c; 32]);
    assert!(n.reply_key().is_none());
    assert!(
        inbox.match_note(&note).is_none(),
        "a replayed note matches once"
    );
}

#[test]
fn notes_find_their_counter_in_the_window() {
    let (mut out, mut inbox) = note_pair(Direction::Forward);
    let notes: Vec<Vec<u8>> = (1..=SCAN_LOOKAHEAD as u128 + 3)
        .map(|i| out.send_data(&i.to_be_bytes()).unwrap())
        .collect();
    let counter =
        |inbox: &mut NoteScanners, i: usize| inbox.match_note(&notes[i]).map(|n| n.counter);
    assert_eq!(counter(&mut inbox, 1), Some(2));
    assert_eq!(
        counter(&mut inbox, 0),
        Some(1),
        "out of order, below the highest"
    );
    assert_eq!(counter(&mut inbox, 0), None, "replayed");
    assert_eq!(counter(&mut inbox, 22), None, "23 is past 2 + L");
    assert_eq!(counter(&mut inbox, 21), Some(22), "22 is 2 + L");
    assert_eq!(counter(&mut inbox, 22), Some(23), "and now 23 is inside");
    assert_eq!(counter(&mut inbox, 2), None, "3 is not above 23 - L");
    assert_eq!(counter(&mut inbox, 3), Some(4));
}

#[test]
fn note_directions_and_payments_stay_apart() {
    let k = [0x5c; 32];
    let mut forward = NoteSender::new(Zeroizing::new(k), Direction::Forward);
    let mut reply = NoteSender::new(Zeroizing::new(k), Direction::Reply);
    let f = forward.send_data(b"same body").unwrap();
    let r = reply.send_data(b"same body").unwrap();
    assert_ne!(f[..NOTE_TAG_BYTES], r[..NOTE_TAG_BYTES]);

    let mut responder = NoteScanners::default();
    responder.open(Direction::Forward, &k);
    let mut initiator = NoteScanners::default();
    initiator.open(Direction::Reply, &k);
    assert!(responder.match_note(&r).is_none());
    assert!(initiator.match_note(&f).is_none());
    assert_eq!(
        responder.match_note(&f).unwrap().direction,
        Direction::Forward
    );
    assert_eq!(
        initiator.match_note(&r).unwrap().direction,
        Direction::Reply
    );

    // Notes and SAP's payments on one key never share a secret.
    for c in 1..=3 {
        let notes = [Direction::Forward, Direction::Reply].map(|d| *note_secret(d, &k, c));
        let payments = [Stream::Payment, Stream::Reply].map(|s| *s.secret(&k, c));
        for n in notes {
            assert!(!payments.contains(&n));
        }
        assert_ne!(notes[0], notes[1]);
    }
}

#[test]
fn the_sender_refuses_reserved_types_and_misplaced_reply_keys() {
    let reply_pk = pqsa_ec::public_point(&[0x61; 32]).unwrap();
    let (mut out, mut inbox) = note_pair(Direction::Forward);
    assert!(matches!(
        out.send(TYPE_RESERVED, b""),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        out.send(TYPE_REPLY_KEY, &OFF_CURVE),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        out.send(TYPE_REPLY_KEY, &reply_pk.as_bytes()[..32]),
        Err(Error::Malformed)
    ));
    assert_eq!(out.next_counter(), 1, "a refused note consumes nothing");

    let (mut back, _) = note_pair(Direction::Reply);
    assert!(matches!(
        back.send_reply_key(&reply_pk),
        Err(Error::Malformed)
    ));
    assert_eq!(back.next_counter(), 1);

    // A type this scanner does not implement still matches and takes its counter.
    let unknown = out.send(0x07, b"later").unwrap();
    let n = inbox.match_note(&unknown).unwrap();
    assert_eq!((n.counter, n.kind), (1, 0x07));
    assert!(n.reply_key().is_none());

    let key_note = out.send_reply_key(&reply_pk).unwrap();
    assert_eq!(key_note.len(), 33 + NOTE_MIN_BYTES);
    assert_eq!(
        inbox.match_note(&key_note).unwrap().reply_key(),
        Some(reply_pk)
    );
}

#[test]
fn a_reply_key_note_carries_a_key_only_when_well_formed() {
    let k = [0x5c; 32];
    let reply_pk = pqsa_ec::public_point(&[0x61; 32]).unwrap();
    // Built below the sender's checks, as a misbehaving peer would.
    let cases: [(Direction, &[u8]); 4] = [
        (Direction::Forward, reply_pk.as_bytes()),
        (Direction::Reply, reply_pk.as_bytes()),
        (Direction::Forward, &OFF_CURVE),
        (Direction::Forward, &reply_pk.as_bytes()[..32]),
    ];
    for (i, (direction, body)) in cases.into_iter().enumerate() {
        let note = note_at(direction, &k, 1, TYPE_REPLY_KEY, body).unwrap();
        let mut inbox = NoteScanners::default();
        inbox.open(direction, &k);
        let n = inbox.match_note(&note).expect("matched whatever the body");
        assert_eq!(n.reply_key().is_some(), i == 0, "case {i}");
    }

    let reserved = note_at(Direction::Forward, &k, 1, TYPE_RESERVED, b"").unwrap();
    assert_eq!(reserved.len(), NOTE_MIN_BYTES);
    let (_, mut inbox) = note_pair(Direction::Forward);
    assert!(
        inbox.match_note(&reserved[..NOTE_MIN_BYTES - 1]).is_none(),
        "short"
    );
    assert_eq!(inbox.match_note(&reserved).unwrap().kind, TYPE_RESERVED);
}

#[test]
fn note_records_carry_their_stream_and_round_trip() {
    let (mut out, mut inbox) = note_pair(Direction::Forward);
    let notes: Vec<Vec<u8>> = (0..3).map(|_| out.send_data(b"x").unwrap()).collect();
    inbox.match_note(&notes[1]).unwrap();

    let sender = out.to_bytes();
    assert_eq!((sender.len(), sender[0]), (49, 0x20 | ROLE_SENDER));
    assert_eq!(NoteSender::from_bytes(&sender).unwrap().next_counter(), 4);
    let scanner = inbox.iter().next().unwrap().to_bytes();
    assert_eq!(scanner[0], 0x20 | ROLE_SCANNER);
    assert_eq!(
        scanner.len(),
        33 + WINDOW_HEADER_BYTES + SCAN_LOOKAHEAD.div_ceil(8)
    );
    let (back, _) = note_pair(Direction::Reply);
    assert_eq!(back.to_bytes()[0], 0x30 | ROLE_SENDER);

    assert!(NoteScanner::from_bytes(&sender).is_err());
    assert!(NoteSender::from_bytes(&scanner).is_err());
    for byte in [0x01, 0x02, 0x11, 0x12, 0x23, 0x41] {
        let mut b = scanner.to_vec();
        b[0] = byte;
        assert!(NoteScanner::from_bytes(&b).is_err(), "{byte:#04x}");
    }
    let mut zero = sender.to_vec();
    zero[33..].copy_from_slice(&0u128.to_be_bytes());
    assert!(NoteSender::from_bytes(&zero).is_err());

    // SAP's records are not notes', and notes' are not SAP's.
    let (_, _, _, ch, book) = opened();
    assert!(NoteSender::from_bytes(&ch.to_bytes()).is_err());
    assert!(NoteScanner::from_bytes(&book.iter().next().unwrap().to_bytes()).is_err());
    assert!(ScannerChannel::from_bytes(&scanner).is_err());

    let mut fresh = NoteScanners::default();
    let restored = NoteScanner::from_bytes(&scanner).unwrap();
    assert!(fresh.restore(restored.clone()));
    assert!(!fresh.restore(restored));
    assert!(fresh.match_note(&notes[1]).is_none());
    assert_eq!(fresh.match_note(&notes[0]).unwrap().counter, 1);
    assert_eq!(fresh.match_note(&notes[2]).unwrap().counter, 3);
    assert!(fresh.retire(Direction::Forward, &[0x5c; 32]).is_some() && fresh.is_empty());
}

#[test]
fn note_types_redact_secrets() {
    let (mut out, mut inbox) = note_pair(Direction::Forward);
    let n = inbox
        .match_note(&out.send_data(b"a secret body").unwrap())
        .unwrap();
    let printed = format!("{n:?} {out:?} {inbox:?} {:?}", inbox.iter().next().unwrap());
    assert!(!printed.contains(&hex::encode([0x5c; 32])));
    assert!(
        !printed.contains("a secret body") && !printed.contains(&hex::encode(b"a secret body"))
    );
    assert!(printed.contains("[REDACTED]"));
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    assert_zeroize_on_drop(&n.body);
    assert_zeroize_on_drop(&out.to_bytes());
}

// --- blob delivery (ERC-BBBB) -----------------------------------------------------------

/// A versioned hash for tests. Not a KZG commitment's: the crate never computes one.
fn test_versioned_hash(tag: u8) -> blob::VersionedHash {
    let mut vh = [tag; 32];
    vh[0] = blob::VERSIONED_HASH_VERSION_KZG;
    vh
}

/// The fixture's opening in the blob form, at `index` of a blob holding nothing else.
fn blob_fixture(index: u16) -> (Scanner, Opening, blob::Announcement, Vec<u8>) {
    let (_, _, scanner, opening, _) = fixture();
    let mut data = vec![0u8; blob::BYTES_PER_BLOB];
    blob::place(&mut data, index, opening.ct()).unwrap();
    let announcement = blob::Announcement::of(&opening, test_versioned_hash(0xb1), index).unwrap();
    (scanner, opening, announcement, data)
}

#[test]
fn the_blob_layout_constants() {
    assert_eq!(blob::BYTES_PER_BLOB, 131_072);
    assert_eq!(blob::FIELD_ELEMENTS_PER_CT, 51);
    assert_eq!(blob::FIELD_ELEMENTS_PER_CT * 31 - MlKem1024::CT_BYTES, 13);
    assert_eq!(blob::MAX_INDEX, 4045);
    assert_eq!(blob::CTS_PER_BLOB, 80);
    assert_eq!(blob::EPHEMERAL_PUB_KEY_BYTES, 67);
}

#[test]
fn a_ct_round_trips_through_a_blob_at_every_edge() {
    let ct: Vec<u8> = (0..MlKem1024::CT_BYTES)
        .map(|i| (i * 31 + 7) as u8 | 0x80)
        .collect();
    for index in [0, 1, 51, blob::MAX_INDEX] {
        let mut data = vec![0xffu8; blob::BYTES_PER_BLOB];
        blob::place(&mut data, index, &ct).unwrap();
        assert_eq!(blob::ct_at(&data, index).unwrap(), ct, "index {index}");
        let start = usize::from(index) * 32;
        let span = &data[start..start + 51 * 32];
        // Byte 0 of every field element is zero, so each is below the BLS12-381 modulus.
        assert!(span.chunks(32).all(|fe| fe[0] == 0));
        // The 13 bytes after ct are zero; outside the span nothing was touched.
        assert!(
            span[50 * 32 + 1 + (MlKem1024::CT_BYTES - 50 * 31)..]
                .iter()
                .all(|&b| b == 0)
        );
        assert!(data[..start].iter().all(|&b| b == 0xff));
        assert!(data[start + 51 * 32..].iter().all(|&b| b == 0xff));
    }
    let mut data = vec![0u8; blob::BYTES_PER_BLOB];
    let past = blob::MAX_INDEX + 1;
    assert_eq!(blob::place(&mut data, past, &ct), Err(Error::Malformed));
    assert_eq!(blob::ct_at(&data, past), None);
    assert_eq!(blob::place(&mut data[1..], 0, &ct), Err(Error::Malformed));
    assert_eq!(blob::place(&mut data, 0, &ct[1..]), Err(Error::Malformed));
    assert_eq!(blob::ct_at(&data[1..], 0), None);
}

#[test]
fn eighty_cts_share_one_blob() {
    let mut data = vec![0u8; blob::BYTES_PER_BLOB];
    let cts: Vec<Vec<u8>> = (0..blob::CTS_PER_BLOB)
        .map(|n| vec![n as u8 + 1; MlKem1024::CT_BYTES])
        .collect();
    for (n, ct) in cts.iter().enumerate() {
        blob::place(&mut data, (n * blob::FIELD_ELEMENTS_PER_CT) as u16, ct).unwrap();
    }
    for (n, ct) in cts.iter().enumerate() {
        let index = (n * blob::FIELD_ELEMENTS_PER_CT) as u16;
        assert_eq!(&blob::ct_at(&data, index).unwrap(), ct);
    }
}

#[test]
fn ct_at_ignores_byte_0_and_the_padding() {
    let (_, opening, announcement, mut data) = blob_fixture(9);
    let start = 9 * 32;
    data[start] = 0x01;
    data[start + 50 * 32 + 31] = 0xaa;
    assert_eq!(blob::ct_at(&data, 9).unwrap(), opening.ct());
    assert_eq!(announcement.opening_in(&data).unwrap(), opening);
}

#[test]
fn versioned_hash_is_eip_4844s() {
    let commitment = [0x42u8; 48];
    let vh = blob::versioned_hash(&commitment);
    let digest = <sha2::Sha256 as sha2::Digest>::digest(commitment);
    assert_eq!(vh[0], 0x01);
    assert_eq!(&vh[1..], &digest[1..]);
}

#[test]
fn blob_form_wire_shape_and_skips() {
    let (_, opening, announcement, _) = blob_fixture(7);
    let (addr, epk, metadata) = announcement.to_bytes();
    assert_eq!(addr, opening.stealth_address);
    assert_eq!(epk.len(), 67);
    assert_eq!(&epk[..33], opening.epk.as_bytes());
    assert_eq!(&epk[33..65], &announcement.versioned_hash);
    assert_eq!(&epk[65..], &[0, 7]);
    assert_eq!(metadata, opening.view_tag);
    let parse = |id: u64, e: &[u8], m: &[u8]| blob::Announcement::from_event(id, &addr, e, m);
    assert_eq!(parse(3, &epk, &metadata), Some(announcement.clone()));
    let mut token = metadata.clone();
    token.extend([0xee; 56]);
    assert_eq!(parse(3, &epk, &token), Some(announcement.clone()));
    // The blob form is schemeId 3's alone, and the calldata parser refuses it.
    assert_eq!(parse(5, &epk, &metadata), None);
    assert_eq!(parse(1, &epk, &metadata), None);
    assert!(Opening::from_event(3, &addr, &epk, &metadata).is_none());
    assert!(Memo::from_event(5, &addr, &epk, &metadata).is_none());
    // ... and the calldata form is not a blob form.
    let (_, calldata, _) = opening.to_bytes();
    assert_eq!(parse(3, &calldata, &metadata), None);
    assert_eq!(parse(3, &epk, &[]), None);
    for len in [0, 33, 66, 68, 1600, 1601, 1602] {
        let mut e = epk.clone();
        e.resize(len, 0);
        assert_eq!(parse(3, &e, &metadata), None, "length {len}");
    }
    for (index, ok) in [(4045u16, true), (4046, false), (u16::MAX, false)] {
        let mut e = epk.clone();
        e[65..].copy_from_slice(&index.to_be_bytes());
        assert_eq!(parse(3, &e, &metadata).is_some(), ok, "index {index}");
    }
    for version in [0x00u8, 0x02, 0xff] {
        let mut e = epk.clone();
        e[33] = version;
        assert_eq!(parse(3, &e, &metadata), None, "version {version:#04x}");
    }
    let mut e = epk.clone();
    e[..33].copy_from_slice(&OFF_CURVE);
    assert_eq!(parse(3, &e, &metadata), None);
    assert_eq!(
        blob::Announcement::of(&opening, test_versioned_hash(0xb1), 4046),
        Err(Error::Malformed)
    );
    let mut wrong_version = test_versioned_hash(0xb1);
    wrong_version[0] = 0x02;
    assert_eq!(
        blob::Announcement::of(&opening, wrong_version, 7),
        Err(Error::Malformed)
    );
}

#[test]
fn the_blob_form_is_the_same_payment_and_channel() {
    let (scanner, opening, announcement, data) = blob_fixture(7);
    let mut calldata_book = ScannerChannels::default();
    let by_calldata = scheme3::admit(&mut calldata_book, &scanner, &opening).unwrap();
    let mut book = ScannerChannels::default();
    let mut unresolved = UnresolvedOpenings::default();
    let by_blob = blob::admit(
        &mut book,
        &mut unresolved,
        &scanner,
        100,
        &announcement,
        BlobLookup::Read(&data),
    )
    .unwrap();
    assert_eq!(by_blob.stealth_address, by_calldata.stealth_address);
    assert_eq!(*by_blob.shared_secret, *by_calldata.shared_secret);
    assert_eq!(*by_blob.channel_key, *by_calldata.channel_key);
    assert_eq!(by_blob.counter, 0);
    assert!(unresolved.is_empty());
    // A replay of the blob form, or the calldata form after it, reports nothing again.
    for again in [
        blob::admit(
            &mut book,
            &mut unresolved,
            &scanner,
            101,
            &announcement,
            BlobLookup::Read(&data),
        ),
        scheme3::admit(&mut book, &scanner, &opening),
    ] {
        assert!(again.is_none());
    }
    assert_eq!(book.len(), 1);
}

#[test]
fn a_wrong_index_or_a_foreign_recipient_opens_nothing() {
    let (scanner, _, announcement, mut data) = blob_fixture(7);
    // Another ciphertext to the same recipient sits beside it.
    let (meta, _, _) = scheme3::keygen(&seed128()).unwrap();
    let (other, _) = scheme3::open(&meta, &[0x44; 64]).unwrap();
    blob::place(&mut data, 58, other.ct()).unwrap();
    let mut book = ScannerChannels::default();
    let mut unresolved = UnresolvedOpenings::default();
    for index in [6u16, 8, 58] {
        let mut shifted = announcement.clone();
        shifted.index = index;
        let got = blob::admit(
            &mut book,
            &mut unresolved,
            &scanner,
            1,
            &shifted,
            BlobLookup::Read(&data),
        );
        assert!(got.is_none(), "index {index}");
    }
    let (stranger_meta, _, stranger_tracking) = scheme3::keygen(&stranger()).unwrap();
    let stranger_scanner = scheme3::bind(&stranger_tracking, &stranger_meta).unwrap();
    let got = blob::admit(
        &mut book,
        &mut unresolved,
        &stranger_scanner,
        1,
        &announcement,
        BlobLookup::Read(&data),
    );
    assert!(got.is_none());
    assert!(book.is_empty() && unresolved.is_empty());
    // A blob that is not in the announcement's block is a skip, not a hold.
    let got = blob::admit(
        &mut book,
        &mut unresolved,
        &scanner,
        1,
        &announcement,
        BlobLookup::NotInBlock,
    );
    assert!(got.is_none() && unresolved.is_empty());
}

#[test]
fn an_unobtainable_blob_is_held_and_reports_nothing_until_delivered() {
    let (scanner, opening, announcement, _) = blob_fixture(7);
    let (meta, _, _) = scheme3::keygen(&seed128()).unwrap();
    let (other, _) = scheme3::open(&meta, &[0x44; 64]).unwrap();
    let mut book = ScannerChannels::default();
    let mut unresolved = UnresolvedOpenings::default();
    let unavailable = BlobLookup::Unavailable;
    assert!(
        blob::admit(
            &mut book,
            &mut unresolved,
            &scanner,
            100,
            &announcement,
            unavailable
        )
        .is_none()
    );
    assert!(
        blob::admit(
            &mut book,
            &mut unresolved,
            &scanner,
            140,
            &announcement,
            unavailable
        )
        .is_none()
    );
    assert_eq!(unresolved.len(), 1, "a replay is held once");
    assert_eq!(
        unresolved.iter().next().unwrap().block,
        100,
        "at its first block"
    );
    assert!(book.is_empty(), "nothing opened");

    let (_, epk_ct, _) = opening.to_bytes();
    let (_, other_epk_ct, _) = other.to_bytes();
    // The right epk with another opening's ct; another opening entirely; a truncation.
    let wrong_ct = [&epk_ct[..33], &other_epk_ct[33..]].concat();
    for wrong in [&wrong_ct, &other_epk_ct, &epk_ct[..1600].to_vec()] {
        assert!(blob::admit_delivered(&mut book, &mut unresolved, &scanner, wrong).is_none());
        assert_eq!(unresolved.len(), 1, "wrong data leaves it held");
    }
    let (block, m) = blob::admit_delivered(&mut book, &mut unresolved, &scanner, &epk_ct).unwrap();
    assert_eq!((block, m.counter), (100, 0));
    assert!(unresolved.is_empty() && book.len() == 1);
    // Delivered again, or announced again in calldata: one channel, nothing reported twice.
    assert!(blob::admit_delivered(&mut book, &mut unresolved, &scanner, &epk_ct).is_none());
    assert!(scheme3::admit(&mut book, &scanner, &opening).is_none());
}

#[test]
fn a_calldata_re_announcement_resolves_a_held_announcement() {
    let (scanner, opening, announcement, _) = blob_fixture(7);
    let mut book = ScannerChannels::default();
    let mut unresolved = UnresolvedOpenings::default();
    blob::admit(
        &mut book,
        &mut unresolved,
        &scanner,
        100,
        &announcement,
        BlobLookup::Unavailable,
    );
    // The sender announces the same payment in the calldata form: it is matched as ERC-KKKK's,
    // and its epk || ct, tried against what is held, resolves the blob form without a second
    // report.
    let m = scheme3::admit(&mut book, &scanner, &opening).unwrap();
    assert_eq!(m.counter, 0);
    let (_, epk_ct, _) = opening.to_bytes();
    assert!(blob::admit_delivered(&mut book, &mut unresolved, &scanner, &epk_ct).is_none());
    assert!(unresolved.is_empty());
    assert_eq!(book.len(), 1);
}

#[test]
fn a_held_announcement_with_a_lying_address_stays_held() {
    let (scanner, opening, mut announcement, _) = blob_fixture(7);
    announcement.stealth_address[0] ^= 0x01;
    let mut book = ScannerChannels::default();
    let mut unresolved = UnresolvedOpenings::default();
    blob::admit(
        &mut book,
        &mut unresolved,
        &scanner,
        5,
        &announcement,
        BlobLookup::Unavailable,
    );
    let (_, epk_ct, _) = opening.to_bytes();
    assert!(blob::admit_delivered(&mut book, &mut unresolved, &scanner, &epk_ct).is_none());
    assert_eq!(unresolved.len(), 1);
    assert!(book.is_empty());
}

#[test]
fn a_verified_blob_decides_every_announcement_that_names_it() {
    let (scanner, opening, announcement, mut data) = blob_fixture(7);
    let (stranger_meta, _, _) = scheme3::keygen(&stranger()).unwrap();
    let (foreign, _) = scheme3::open(&stranger_meta, &[0x55; 64]).unwrap();
    blob::place(&mut data, 58, foreign.ct()).unwrap();
    let vh = announcement.versioned_hash;
    let foreign_announcement = blob::Announcement::of(&foreign, vh, 58).unwrap();
    let elsewhere = blob::Announcement::of(&opening, test_versioned_hash(0xc2), 0).unwrap();
    let mut book = ScannerChannels::default();
    let mut unresolved = UnresolvedOpenings::default();
    for (block, a) in [
        (10, &foreign_announcement),
        (11, &announcement),
        (12, &elsewhere),
    ] {
        blob::admit(
            &mut book,
            &mut unresolved,
            &scanner,
            block,
            a,
            BlobLookup::Unavailable,
        );
    }
    assert_eq!(unresolved.len(), 3);
    let found = blob::admit_verified_blob(&mut book, &mut unresolved, &scanner, &vh, &data);
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].0, found[0].1.counter), (11, 0));
    // Both announcements naming the blob are decided; the third names another blob.
    assert_eq!(unresolved.len(), 1);
    assert_eq!(unresolved.iter().next().unwrap().announcement, elsewhere);
    assert_eq!(book.len(), 1);
    assert!(
        blob::admit_verified_blob(&mut book, &mut unresolved, &scanner, &vh, &data[1..]).is_empty()
    );
}

// ------------------------------------------------------------------------------------------
// Descriptors, ERC-DDDD
// ------------------------------------------------------------------------------------------

use super::descriptor::{self, Descriptor, Entry, Invalid, KeySource, Mechanism, Profile, Record};

/// SAP and the blob form on ERC-8441's channels, with the fixture's keys.
fn published(meta: &MetaAddress) -> Descriptor {
    Descriptor::new([
        Record::keys(KeySource::SCHEME_3, &meta.to_bytes()),
        Record::delivery(KeySource::SCHEME_3, Mechanism::BLOB),
        Record::suite(KeySource::SCHEME_3, Profile::SAP),
    ])
    .unwrap()
}

/// `type ‖ u16be(len) ‖ value`.
fn raw_record(kind: u8, value: &[u8]) -> Vec<u8> {
    let len = u16::try_from(value.len()).unwrap();
    [&[kind][..], &len.to_be_bytes(), value].concat()
}

#[test]
fn a_descriptor_encodes_its_records_in_increasing_byte_order() {
    let (meta, ..) = fixture();
    let d = published(&meta);
    let bytes = d.to_bytes();
    let suite = raw_record(descriptor::SUITE, &[0, 3, 0, 5]);
    let keys = raw_record(descriptor::KEYS, &[&[0, 3][..], &meta.to_bytes()].concat());
    let delivery = raw_record(descriptor::DELIVERY, &[0, 3, 0, 1]);
    assert_eq!(
        bytes,
        [&[descriptor::FORMAT][..], &suite, &keys, &delivery].concat()
    );
    assert_eq!(bytes.len(), 1 + 7 + 3 + 2 + scheme3::META_ADDRESS_BYTES + 7);
    assert_eq!(Descriptor::from_bytes(&bytes).unwrap(), d);
    assert_eq!(d.commitment(), descriptor::commitment(&bytes));
    // The order records are given in does not matter; the encoding is canonical.
    let reordered = Descriptor::new(d.records().iter().rev().cloned()).unwrap();
    assert_eq!(reordered.to_bytes(), bytes);
    // Out of order on the wire is malformed, not re-sorted.
    let swapped = [&[descriptor::FORMAT][..], &keys, &suite, &delivery].concat();
    assert_eq!(Descriptor::from_bytes(&swapped), Err(Invalid::Malformed));
}

#[test]
fn a_descriptor_answers_what_it_lists_and_nothing_else() {
    let (meta, ..) = fixture();
    let d = published(&meta);
    assert!(d.accepts(KeySource::SCHEME_3, Profile::SAP));
    assert!(!d.accepts(KeySource::SCHEME_3, Profile::NOTES));
    assert!(!d.accepts(KeySource::of_scheme(1), Profile::SAP));
    assert!(d.delivers(KeySource::SCHEME_3, Mechanism::BLOB));
    assert!(!d.delivers(KeySource::of_scheme(1), Mechanism::BLOB));
    assert_eq!(
        d.keys(KeySource::SCHEME_3),
        Some(meta.to_bytes().as_slice())
    );
    assert_eq!(d.keys(KeySource::of_scheme(1)), None);
    assert_eq!(d.meta_address(), Some(meta));
    // A descriptor with no records is well formed and accepts nothing.
    let empty = Descriptor::from_bytes(&[descriptor::FORMAT]).unwrap();
    assert!(empty.records().is_empty() && !empty.accepts(KeySource::SCHEME_3, Profile::SAP));
}

#[test]
fn the_list_form_reads_as_the_descriptor_of_its_suites() {
    let list = registry_entry(&[1, 3]).unwrap();
    let from_list = descriptor::read(&list, []).unwrap();
    let suites = Descriptor::new([
        Record::suite(KeySource::of_scheme(1), Profile::SAP),
        Record::suite(KeySource::SCHEME_3, Profile::SAP),
    ])
    .unwrap();
    assert_eq!(from_list, suites);
    assert_eq!(Entry::parse(&list), Ok(Entry::List(&list)));
    for base in [1u64, 3] {
        assert_eq!(
            accepts_memos(&list, base),
            from_list.accepts(
                KeySource::of_scheme(u8::try_from(base).unwrap()),
                Profile::SAP
            )
        );
    }
    assert!(from_list.keys(KeySource::SCHEME_3).is_none());
    assert!(!from_list.delivers(KeySource::SCHEME_3, Mechanism::BLOB));
    for malformed in [&[][..], &[3, 1], &[3, 3], &[5], &[3, 5]] {
        assert_eq!(descriptor::read(malformed, []), Err(Invalid::Malformed));
    }
}

#[test]
fn the_descriptor_form_of_the_entry() {
    let (meta, ..) = fixture();
    let bytes = published(&meta).to_bytes();
    let bare = descriptor::entry(&bytes, "").unwrap();
    assert_eq!(bare.len(), descriptor::ENTRY_HEADER_BYTES);
    assert_eq!(&bare[..2], &[0x00, 0x01]);
    assert_eq!(bare[2..], descriptor::commitment(&bytes));
    let uri = "https://example.org/d";
    let located = descriptor::entry(&bytes, uri).unwrap();
    assert_eq!(located, [bare.as_slice(), uri.as_bytes()].concat());
    assert_eq!(
        Entry::parse(&located),
        Ok(Entry::Committed {
            commitment: descriptor::commitment(&bytes),
            uri
        })
    );
    // The list form reads the descriptor form as malformed, so a sender that knows only the
    // list form sends no memo.
    assert_eq!(base_schemes(&located), None);
    assert!(!accepts_memos(&located, 3));

    let longest = "a".repeat(descriptor::MAX_URI_BYTES);
    assert!(descriptor::entry(&bytes, &longest).is_ok());
    for bad in [
        &*"a".repeat(descriptor::MAX_URI_BYTES + 1),
        "a b",
        "caf\u{e9}",
        "a\u{7f}",
    ] {
        assert_eq!(
            descriptor::entry(&bytes, bad),
            Err(Error::Malformed),
            "{bad:?}"
        );
        let raw = [bare.as_slice(), bad.as_bytes()].concat();
        assert_eq!(Entry::parse(&raw), Err(Invalid::Malformed), "{bad:?}");
    }
    assert_eq!(Entry::parse(&bare[..33]), Err(Invalid::Malformed));
    assert_eq!(Entry::parse(&[0x00]), Err(Invalid::Malformed));
    let mut next = bare.clone();
    next[1] = 0x02;
    assert_eq!(Entry::parse(&next), Err(Invalid::Unsupported));
    // An entry is refused for a descriptor this implementation would not read in full.
    assert_eq!(
        descriptor::entry(&[0x01, 0x04, 0, 0], ""),
        Err(Error::Malformed)
    );
}

#[test]
fn a_sender_reads_only_the_committed_copy() {
    let (meta, ..) = fixture();
    let bytes = published(&meta).to_bytes();
    let entry = descriptor::entry(&bytes, "").unwrap();
    let other = Descriptor::new([Record::suite(KeySource::SCHEME_3, Profile::SAP)])
        .unwrap()
        .to_bytes();
    assert_eq!(descriptor::read(&entry, []), Err(Invalid::NotCommitted));
    assert_eq!(
        descriptor::read(&entry, [other.as_slice()]),
        Err(Invalid::NotCommitted)
    );
    let read = descriptor::read(&entry, [other.as_slice(), bytes.as_slice()]).unwrap();
    assert_eq!(read.meta_address(), Some(meta));
    let c = descriptor::commitment(&bytes);
    assert_eq!(Descriptor::verified(&c, &other), Err(Invalid::NotCommitted));
    // A committed descriptor that is malformed is still refused.
    let broken = [descriptor::FORMAT, descriptor::SUITE, 0, 4, 0, 0, 0, 5];
    let entry = [&[0x00, 0x01][..], &descriptor::commitment(&broken)].concat();
    assert_eq!(
        descriptor::read(&entry, [&broken[..]]),
        Err(Invalid::Malformed)
    );
}

#[test]
fn descriptor_reading_rules() {
    let (meta, ..) = fixture();
    let fmt = descriptor::FORMAT;
    let suite = raw_record(descriptor::SUITE, &[0, 3, 0, 5]);
    let with = |records: &[&[u8]]| -> Vec<u8> {
        let mut out = vec![fmt];
        records.iter().for_each(|r| out.extend_from_slice(r));
        out
    };
    let meta_bytes = meta.to_bytes();
    let mut off_curve = meta_bytes.clone();
    off_curve[1..33].fill(0xff);
    let keys = |source: u16, k: &[u8]| {
        raw_record(descriptor::KEYS, &[&source.to_be_bytes()[..], k].concat())
    };
    let cases: Vec<(&str, Vec<u8>, Result<(), Invalid>)> = vec![
        ("empty", vec![], Err(Invalid::Malformed)),
        ("format 2", vec![0x02], Err(Invalid::Unsupported)),
        (
            "truncated header",
            [with(&[&suite]), vec![0x01, 0x00]].concat(),
            Err(Invalid::Malformed),
        ),
        (
            "value overruns",
            with(&[&[0x01, 0x00, 0x05, 0, 3, 0, 5]]),
            Err(Invalid::Malformed),
        ),
        ("repeated", with(&[&suite, &suite]), Err(Invalid::Malformed)),
        (
            "suite of 5 bytes",
            with(&[&raw_record(descriptor::SUITE, &[0, 3, 0, 5, 0])]),
            Err(Invalid::Malformed),
        ),
        (
            "source 0",
            with(&[&raw_record(descriptor::SUITE, &[0, 0, 0, 5])]),
            Err(Invalid::Malformed),
        ),
        (
            "source 5",
            with(&[&raw_record(descriptor::SUITE, &[0, 5, 0, 5])]),
            Err(Invalid::Malformed),
        ),
        (
            "profile 0",
            with(&[&raw_record(descriptor::SUITE, &[0, 3, 0, 0])]),
            Err(Invalid::Malformed),
        ),
        (
            "mechanism 0",
            with(&[&raw_record(descriptor::DELIVERY, &[0, 3, 0, 0])]),
            Err(Invalid::Malformed),
        ),
        (
            "unknown profile",
            with(&[&raw_record(descriptor::SUITE, &[0, 3, 0x7f, 0x7f])]),
            Ok(()),
        ),
        (
            "unknown mechanism",
            with(&[&raw_record(descriptor::DELIVERY, &[0, 3, 0, 9])]),
            Ok(()),
        ),
        (
            "keys short",
            with(&[&keys(3, &meta_bytes[1..])]),
            Err(Invalid::Malformed),
        ),
        (
            "keys off curve",
            with(&[&keys(3, &off_curve)]),
            Err(Invalid::Malformed),
        ),
        (
            "keys empty",
            with(&[&keys(0x0100, &[])]),
            Err(Invalid::Malformed),
        ),
        ("keys unread", with(&[&keys(0x0100, &[0xaa; 40])]), Ok(())),
        (
            "keys twice",
            with(&[&keys(0x0100, &[0xaa]), &keys(0x0100, &[0xbb])]),
            Err(Invalid::Malformed),
        ),
        (
            "critical 0x04",
            with(&[&suite, &raw_record(0x04, &[])]),
            Err(Invalid::Unsupported),
        ),
        (
            "critical 0x00",
            with(&[&raw_record(0x00, &[]), &suite]),
            Err(Invalid::Unsupported),
        ),
        (
            "skippable 0x80",
            with(&[&suite, &raw_record(0x80, &[1, 2, 3])]),
            Ok(()),
        ),
        (
            "too long",
            with(&[&raw_record(
                0x80,
                &vec![0; descriptor::MAX_DESCRIPTOR_BYTES - 3],
            )]),
            Err(Invalid::Malformed),
        ),
        (
            "longest",
            with(&[&raw_record(
                0x80,
                &vec![0; descriptor::MAX_DESCRIPTOR_BYTES - 4],
            )]),
            Ok(()),
        ),
    ];
    for (name, bytes, expect) in cases {
        let got = Descriptor::from_bytes(&bytes);
        assert_eq!(got.as_ref().map(|_| ()).map_err(|e| *e), expect, "{name}");
        if let Ok(d) = got {
            assert_eq!(d.to_bytes(), bytes, "{name}: re-encodes byte for byte");
        }
    }
    // A record a reader skips changes the commitment but nothing a sender decides.
    let plain = Descriptor::from_bytes(&with(&[&suite])).unwrap();
    let extra = Descriptor::from_bytes(&with(&[&suite, &raw_record(0x80, &[1])])).unwrap();
    assert_ne!(plain.commitment(), extra.commitment());
    assert!(extra.accepts(KeySource::SCHEME_3, Profile::SAP));
    // The builder refuses what the reader would.
    assert!(
        Descriptor::new([Record {
            kind: 0x04,
            value: vec![]
        }])
        .is_err()
    );
    assert!(Descriptor::new(vec![Record::suite(KeySource::SCHEME_3, Profile::SAP); 2]).is_err());
    assert!(Descriptor::new([Record::keys(KeySource::SCHEME_3, &off_curve)]).is_err());
}

#[test]
fn a_descriptors_keys_open_the_same_channel_as_the_registration() {
    let (meta, _, scanner, ..) = fixture();
    let read = descriptor::read(
        &descriptor::entry(&published(&meta).to_bytes(), "").unwrap(),
        [published(&meta).to_bytes().as_slice()],
    )
    .unwrap();
    let from_descriptor = read.meta_address().unwrap();
    let (a, _) = scheme3::open(&from_descriptor, &[0x33; 64]).unwrap();
    let (b, _) = scheme3::open(&meta, &[0x33; 64]).unwrap();
    assert_eq!(a.to_bytes(), b.to_bytes());
    let mut book = ScannerChannels::default();
    assert_eq!(
        scheme3::admit(&mut book, &scanner, &a).map(|m| m.counter),
        Some(0)
    );
}
