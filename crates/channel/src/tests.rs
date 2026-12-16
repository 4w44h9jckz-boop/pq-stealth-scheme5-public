//! Unit tests. The conformance vectors run in `spec_vectors.rs`.

use super::pairwise::*;
use super::sap::*;
use super::scheme3::{self, MetaAddress, Opening, Scanner};
use pqsa_core::Error;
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
    let retired = book.retire(&key).unwrap();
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
