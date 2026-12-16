//! Encrypted notes: the usage profile of `spec/ERC-NNNN-channel-notes.md`. A bare section
//! number in this module is that document's.
//!
//! A note stream ([`Direction`], §2) derives from each counter's secret an AES-256-GCM-SIV key
//! and an 8-byte tag (§3). A note is the tag followed by the sealed `type ‖ body` (§4); the
//! receiver finds the counter by the tag and the AEAD decides the match (§5). Notes carry no
//! address and fix no delivery mechanism (§6): this module produces and consumes byte strings.
//!
//! The counters, the window and their persistence are the core's ([`crate::pairwise`]), as in
//! [`crate::sap`]. Notes and SAP's payments use different labels, so one channel key carries
//! both without sharing a secret.
//!
//! The reply-key note ([`TYPE_REPLY_KEY`]) carries the key SAP's reply stream pays: the
//! responder feeds [`Note::reply_key`] to [`crate::sap::ReplyKeys`].

use std::collections::BTreeMap;

use aes_gcm_siv::aead::Aead;
use aes_gcm_siv::{Aes256GcmSiv, KeyInit, Nonce};
use pqsa_core::{Bytes32, Error};
use pqsa_ec::CompressedPoint;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::pairwise::{
    COUNTER_BYTES, Counter, ROLE_SCANNER, ROLE_SENDER, SCAN_LOOKAHEAD, SCAN_LOOKAHEAD_MAX,
    WINDOW_HEADER_BYTES, Window, stream_secret,
};

/// The label of the initiator-to-responder note stream (§2).
pub const DS_NOTE: &[u8] = b"pq-stealth/pairwise-note/v1";
/// The label of the responder-to-initiator note stream (§2).
pub const DS_NOTE_REPLY: &[u8] = b"pq-stealth/pairwise-note-reply/v1";
/// Domain separator of [`note_key`] (§3).
pub const DS_NOTE_KEY: &[u8] = b"pq-stealth/note-key/v1";
/// Domain separator of [`note_tag`] (§3).
pub const DS_NOTE_TAG: &[u8] = b"pq-stealth/note-tag/v1";

/// Width of a note tag (§3).
pub const NOTE_TAG_BYTES: usize = 8;
/// Width of the AEAD's authentication tag (RFC 8452).
pub const AEAD_TAG_BYTES: usize = 16;
/// The shortest note: a tag, a type byte and the AEAD's tag (§5).
pub const NOTE_MIN_BYTES: usize = NOTE_TAG_BYTES + 1 + AEAD_TAG_BYTES;

/// Type `0x00`: reserved. A sender never sends it, and a scanner never acts on it (§4, §5).
pub const TYPE_RESERVED: u8 = 0x00;
/// Type `0x01`: the application's bytes (§4).
pub const TYPE_DATA: u8 = 0x01;
/// Type `0x02`: a reply key, the 33-byte compressed point ERC-WWWW §9's reply stream pays
/// (§4). Sent on the initiator-to-responder stream only.
pub const TYPE_REPLY_KEY: u8 = 0x02;

/// One of the two note streams on a channel (§2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Direction {
    /// Initiator to responder, under [`DS_NOTE`]. The only stream a reply key is sent on.
    Forward,
    /// Responder to initiator, under [`DS_NOTE_REPLY`].
    Reply,
}

impl Direction {
    /// The stream's label in [`stream_secret`].
    #[must_use]
    pub const fn label(self) -> &'static [u8] {
        match self {
            Self::Forward => DS_NOTE,
            Self::Reply => DS_NOTE_REPLY,
        }
    }

    /// The high nibble of a persisted record's role byte ([`ROLE_SENDER`]): SAP's streams use 0
    /// and 1, the note streams 2 and 3.
    const fn record_nibble(self) -> u8 {
        match self {
            Self::Forward => 0x20,
            Self::Reply => 0x30,
        }
    }

    /// The direction and the role in a record's first byte, if it is a note record.
    fn of_record(byte: u8, role: u8) -> Option<Self> {
        [Self::Forward, Self::Reply]
            .into_iter()
            .find(|d| byte == d.record_nibble() | role)
    }
}

/// `s(L, counter)` on the note stream `direction`. ERC-PPPP §4.
#[must_use]
pub fn note_secret(
    direction: Direction,
    k_pairwise: &Bytes32,
    counter: u128,
) -> Zeroizing<Bytes32> {
    stream_secret(direction.label(), k_pairwise, counter)
}

/// `note_key = SHA256("pq-stealth/note-key/v1" ‖ s)`. §3.
#[must_use]
pub fn note_key(s: &Bytes32) -> Zeroizing<Bytes32> {
    Zeroizing::new(
        Sha256::new()
            .chain_update(DS_NOTE_KEY)
            .chain_update(s)
            .finalize()
            .into(),
    )
}

/// `note_tag = SHA256("pq-stealth/note-tag/v1" ‖ s)[0..8]`. §3.
#[must_use]
pub fn note_tag(s: &Bytes32) -> [u8; NOTE_TAG_BYTES] {
    let h = Sha256::new()
        .chain_update(DS_NOTE_TAG)
        .chain_update(s)
        .finalize();
    let mut tag = [0; NOTE_TAG_BYTES];
    tag.copy_from_slice(&h[..NOTE_TAG_BYTES]);
    tag
}

/// `Seal(key, 0^12, plaintext, "")`: AEAD_AES_256_GCM_SIV with the zero nonce and empty
/// associated data, ciphertext then tag. §4.
///
/// # Errors
///
/// [`Error::Malformed`] if the plaintext is longer than RFC 8452 allows (2^36 bytes).
pub fn seal(key: &Bytes32, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let cipher = Aes256GcmSiv::new(key.into());
    cipher
        .encrypt(&Nonce::default(), plaintext)
        .map_err(|_| Error::Malformed)
}

/// `Open(key, 0^12, sealed, "")`: the plaintext, or `None` if authentication fails. §5.
#[must_use]
pub fn open(key: &Bytes32, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let cipher = Aes256GcmSiv::new(key.into());
    cipher
        .decrypt(&Nonce::default(), sealed)
        .ok()
        .map(Zeroizing::new)
}

/// The note at `counter` on `direction`: `note_tag ‖ Seal(note_key, 0^12, kind ‖ body, "")`.
/// §4. Checks nothing about `kind`: [`NoteSender`] applies §4's rules.
///
/// # Errors
///
/// [`Error::Malformed`] if the body is longer than the AEAD allows.
pub fn note_at(
    direction: Direction,
    k_pairwise: &Bytes32,
    counter: u128,
    kind: u8,
    body: &[u8],
) -> Result<Vec<u8>, Error> {
    let s = note_secret(direction, k_pairwise, counter);
    let plaintext = Zeroizing::new([&[kind][..], body].concat());
    let sealed = seal(&note_key(&s), &plaintext)?;
    Ok([&note_tag(&s)[..], &sealed].concat())
}

/// A note a scanner matched (§5).
#[derive(Clone)]
pub struct Note {
    /// The stream it arrived on.
    pub direction: Direction,
    /// Its counter on that stream: 1 or more.
    pub counter: u128,
    /// Its type byte. Act on it only if the type is implemented (§5, item 2).
    pub kind: u8,
    /// Its body. Secret.
    pub body: Zeroizing<Vec<u8>>,
    /// The channel it arrived on. Secret.
    pub channel_key: Zeroizing<Bytes32>,
}

impl Note {
    /// The reply key this note carries, if it carries one: a [`TYPE_REPLY_KEY`] note on the
    /// [`Direction::Forward`] stream whose body is a valid compressed point (§5, item 3).
    #[must_use]
    pub fn reply_key(&self) -> Option<CompressedPoint> {
        if self.kind != TYPE_REPLY_KEY || self.direction != Direction::Forward {
            return None;
        }
        pqsa_ec::decode_point(&self.body).ok()
    }
}

// ------------------------------------------------------------------------------------------
// Sender, §4
// ------------------------------------------------------------------------------------------

/// Bytes of a [`NoteSender`] record: `role ‖ k_pairwise(32) ‖ next(16)`.
const NOTE_SENDER_RECORD_BYTES: usize = 1 + 32 + COUNTER_BYTES;

/// One note stream as its SENDER holds it. ERC-PPPP §5.
#[derive(Clone)]
pub struct NoteSender {
    k_pairwise: Zeroizing<Bytes32>,
    direction: Direction,
    /// The core's counter on this stream. Persist it before sending (ERC-PPPP §5): a repeated
    /// counter shows whether two notes are equal and links them (§8, item 4).
    counter: Counter,
}

impl NoteSender {
    /// A fresh note stream on a channel: next counter [`crate::pairwise::FIRST_COUNTER`].
    /// Restore a stream already used with [`Self::from_bytes`].
    #[must_use]
    pub fn new(k_pairwise: Zeroizing<Bytes32>, direction: Direction) -> Self {
        Self {
            k_pairwise,
            direction,
            counter: Counter::new(),
        }
    }

    /// Seal the next note: `type ‖ body` under the stream's next counter. §4.
    ///
    /// # Errors
    ///
    /// - [`Error::Malformed`] for [`TYPE_RESERVED`], for [`TYPE_REPLY_KEY`] on
    ///   [`Direction::Reply`] or with a body that is not a valid compressed point, or for a body
    ///   longer than the AEAD allows. The counter is not taken.
    /// - [`Error::CounterExhausted`] if the stream has no counter left.
    pub fn send(&mut self, kind: u8, body: &[u8]) -> Result<Vec<u8>, Error> {
        match kind {
            TYPE_RESERVED => return Err(Error::Malformed),
            TYPE_REPLY_KEY => {
                if self.direction != Direction::Forward {
                    return Err(Error::Malformed);
                }
                pqsa_ec::decode_point(body)?;
            }
            _ => {}
        }
        let mut next = self.counter.clone();
        let counter = next.take()?;
        let note = note_at(self.direction, &self.k_pairwise, counter, kind, body)?;
        self.counter = next;
        Ok(note)
    }

    /// A [`TYPE_DATA`] note.
    ///
    /// # Errors
    ///
    /// As [`Self::send`].
    pub fn send_data(&mut self, body: &[u8]) -> Result<Vec<u8>, Error> {
        self.send(TYPE_DATA, body)
    }

    /// A [`TYPE_REPLY_KEY`] note carrying `reply_key` (ERC-WWWW §9). Once it is sent, scan the
    /// reply stream it opens ([`crate::sap::ScannerChannels::open_reply`]).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on [`Direction::Reply`]; otherwise as [`Self::send`].
    pub fn send_reply_key(&mut self, reply_key: &CompressedPoint) -> Result<Vec<u8>, Error> {
        self.send(TYPE_REPLY_KEY, reply_key.as_bytes())
    }

    /// The counter the next note will use.
    #[must_use]
    pub fn next_counter(&self) -> u128 {
        self.counter.next()
    }

    /// Which stream this sender sends on.
    #[must_use]
    pub fn direction(&self) -> Direction {
        self.direction
    }

    /// Persisted form, role tag first. 49 bytes: `role ‖ k_pairwise(32) ‖ next(16,
    /// big-endian)`, where `role` is `0x21` on the forward stream and `0x31` on the reply
    /// stream. Secret.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            [
                &[self.direction.record_nibble() | ROLE_SENDER][..],
                &self.k_pairwise[..],
                &self.counter.to_bytes(),
            ]
            .concat(),
        )
    }

    /// Restore from [`Self::to_bytes`].
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on a wrong role or length, or `next = 0`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != NOTE_SENDER_RECORD_BYTES {
            return Err(Error::Malformed);
        }
        let direction = Direction::of_record(bytes[0], ROLE_SENDER).ok_or(Error::Malformed)?;
        let k: Bytes32 = bytes[1..33].try_into().map_err(|_| Error::Malformed)?;
        let counter = Counter::from_bytes(&bytes[33..])?;
        Ok(Self {
            k_pairwise: Zeroizing::new(k),
            direction,
            counter,
        })
    }
}

// ------------------------------------------------------------------------------------------
// Scanner, §5
// ------------------------------------------------------------------------------------------

/// One note stream as its SCANNER holds it. ERC-PPPP §6 and §7.
///
/// The core's [`Window`] says which counters to try; this profile finds the counter by note tag
/// and lets the AEAD decide.
#[derive(Clone)]
pub struct NoteScanner {
    k_pairwise: Zeroizing<Bytes32>,
    direction: Direction,
    window: Window,
    /// Note tag → candidate counters. Derived from the window; not persisted.
    tags: BTreeMap<[u8; NOTE_TAG_BYTES], Vec<u128>>,
}

impl NoteScanner {
    fn new(k_pairwise: Zeroizing<Bytes32>, direction: Direction, window: Window) -> Self {
        let mut sc = Self {
            k_pairwise,
            direction,
            window,
            tags: BTreeMap::new(),
        };
        sc.reindex();
        sc
    }

    fn reindex(&mut self) {
        let mut tags: BTreeMap<[u8; NOTE_TAG_BYTES], Vec<u128>> = BTreeMap::new();
        for c in self.window.candidates() {
            let tag = note_tag(&note_secret(self.direction, &self.k_pairwise, c));
            tags.entry(tag).or_default().push(c);
        }
        self.tags = tags;
    }

    /// The match this note would be on this stream, without changing anything. A tag that
    /// matches with an `Open` that fails is no match (§5, item 1).
    fn probe(&self, note: &[u8]) -> Option<Note> {
        if note.len() < NOTE_MIN_BYTES {
            return None;
        }
        let (tag, sealed) = note.split_at(NOTE_TAG_BYTES);
        for &counter in self.tags.get(tag)? {
            let s = note_secret(self.direction, &self.k_pairwise, counter);
            let Some(plaintext) = open(&note_key(&s), sealed) else {
                continue;
            };
            let (&kind, body) = plaintext.split_first()?;
            return Some(Note {
                direction: self.direction,
                counter,
                kind,
                body: Zeroizing::new(body.to_vec()),
                channel_key: self.k_pairwise.clone(),
            });
        }
        None
    }

    fn commit(&mut self, counter: u128) {
        self.window.commit(counter);
        self.reindex();
    }

    /// Match a note against this stream. A hit records the counter and moves the window; a
    /// miss, including an `Open` that fails, changes nothing.
    pub fn match_note(&mut self, note: &[u8]) -> Option<Note> {
        let n = self.probe(note)?;
        self.commit(n.counter);
        Some(n)
    }

    /// The highest counter matched on this stream. 0 until a note matches.
    #[must_use]
    pub fn highest_counter(&self) -> u128 {
        self.window.highest()
    }

    /// The channel key. Secret.
    #[must_use]
    pub fn key(&self) -> &Bytes32 {
        &self.k_pairwise
    }

    /// Which stream this scanner matches.
    #[must_use]
    pub fn direction(&self) -> Direction {
        self.direction
    }

    /// Persisted form, role tag first: `role ‖ k_pairwise(32) ‖ window`, where `role` is
    /// `0x22` on the forward stream and `0x32` on the reply stream, and `window` is the core's
    /// [`Window::to_bytes`]. Secret.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            [
                &[self.direction.record_nibble() | ROLE_SCANNER][..],
                &self.k_pairwise[..],
                &self.window.to_bytes(),
            ]
            .concat(),
        )
    }

    /// Restore from [`Self::to_bytes`].
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on a wrong role, a short record, or a window the core rejects.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < 33 + WINDOW_HEADER_BYTES {
            return Err(Error::Malformed);
        }
        let direction = Direction::of_record(bytes[0], ROLE_SCANNER).ok_or(Error::Malformed)?;
        let k: Bytes32 = bytes[1..33].try_into().map_err(|_| Error::Malformed)?;
        let window = Window::from_bytes(&bytes[33..])?;
        Ok(Self::new(Zeroizing::new(k), direction, window))
    }
}

/// A scanner's open note streams, keyed by direction and channel key. §5.
///
/// The responder opens the [`Direction::Forward`] stream of each channel its key source
/// admitted; the initiator opens the [`Direction::Reply`] stream of a channel it expects notes
/// on. Matching tries each stream's tag index: one lookup per stream, and an `Open` only on a
/// tag hit.
#[derive(Clone)]
pub struct NoteScanners {
    streams: BTreeMap<(Direction, Bytes32), NoteScanner>,
    lookahead: usize,
}

impl Default for NoteScanners {
    fn default() -> Self {
        Self {
            streams: BTreeMap::new(),
            lookahead: SCAN_LOOKAHEAD,
        }
    }
}

impl NoteScanners {
    /// An empty set whose windows use `lookahead` instead of [`SCAN_LOOKAHEAD`].
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `lookahead` is below [`SCAN_LOOKAHEAD`] or above
    /// [`SCAN_LOOKAHEAD_MAX`].
    pub fn with_lookahead(lookahead: usize) -> Result<Self, Error> {
        if !(SCAN_LOOKAHEAD..=SCAN_LOOKAHEAD_MAX).contains(&lookahead) {
            return Err(Error::Malformed);
        }
        Ok(Self {
            streams: BTreeMap::new(),
            lookahead,
        })
    }

    /// Start scanning a note stream of a channel: `h = 0`. Open the forward stream only for a
    /// channel a key source admitted (ERC-PPPP §3). `false`, and nothing changed, if the
    /// stream is already held.
    pub fn open(&mut self, direction: Direction, k_pairwise: &Bytes32) -> bool {
        let id = (direction, *k_pairwise);
        if self.streams.contains_key(&id) {
            return false;
        }
        let Ok(window) = Window::opened(self.lookahead) else {
            return false;
        };
        self.streams.insert(
            id,
            NoteScanner::new(Zeroizing::new(*k_pairwise), direction, window),
        );
        true
    }

    /// Whether a note stream of a channel key is held.
    #[must_use]
    pub fn holds(&self, direction: Direction, k_pairwise: &Bytes32) -> bool {
        self.streams.contains_key(&(direction, *k_pairwise))
    }

    /// Match a note against every open stream. The AEAD decides, so at most one stream and
    /// counter can match.
    pub fn match_note(&mut self, note: &[u8]) -> Option<Note> {
        let n = self.streams.values().find_map(|sc| sc.probe(note))?;
        self.streams
            .get_mut(&(n.direction, *n.channel_key))?
            .commit(n.counter);
        Some(n)
    }

    /// Hold a persisted stream. `false`, and nothing changed, if it is already held.
    pub fn restore(&mut self, scanner: NoteScanner) -> bool {
        let id = (scanner.direction(), *scanner.key());
        if self.streams.contains_key(&id) {
            return false;
        }
        self.streams.insert(id, scanner);
        true
    }

    /// Stop scanning a stream and return it, so it can be persisted and resumed.
    pub fn retire(&mut self, direction: Direction, key: &Bytes32) -> Option<NoteScanner> {
        self.streams.remove(&(direction, *key))
    }

    /// Every open stream, for persistence.
    pub fn iter(&self) -> impl Iterator<Item = &NoteScanner> {
        self.streams.values()
    }

    /// How many streams are open.
    #[must_use]
    pub fn len(&self) -> usize {
        self.streams.len()
    }

    /// Whether no stream is open.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }
}

redacted_debug!(Note, secrets: [body, channel_key], shown: [direction, counter, kind]);
redacted_debug!(NoteSender, secrets: [k_pairwise], shown: [direction, counter]);
redacted_debug!(NoteScanner, secrets: [k_pairwise, tags], shown: [direction, window]);

impl core::fmt::Debug for NoteScanners {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The map's keys are channel keys, so only the count prints.
        f.debug_struct("NoteScanners")
            .field("open", &self.streams.len())
            .field("lookahead", &self.lookahead)
            .finish()
    }
}
