//! schemeId 5: a pairwise stealth-address channel. A sender and a recipient who already share
//! a 32-byte channel key pay each other with one-byte memos.
//!
//! Specification: three documents, one per module. `spec/ARCHITECTURE.md` describes the split.
//!
//! | module | specified by | in `spec/ARCHITECTURE.md` | what it holds |
//! |---|---|---|---|
//! | [`pairwise`] | ERC-PPPP, `spec/ERC-PPPP-pairwise-channels.md` | the core (C) | stream secrets, the sender's counter, the scanner's window, role tags |
//! | [`sap`] | ERC-WWWW, `spec/ERC-WWWW-schemeid5.md` | the SAP usage profile, schemeId 5 | the offset and view tag (§1), the registry entry (§3), memos, the sender's and scanner's channels, the spend key |
//! | [`scheme3`] | ERC-KKKK, `spec/ERC-KKKK-erc8441-channel-keys.md` | a key-source profile (B) | ERC-8441's keys, combiner, payment and match, and the channel key |
//!
//! A bare section number in a module is its own document's.
//!
//! A key source hands the channel a key and the recipient's spending point:
//! [`sap::SenderChannel::new`] on the sender's side, [`sap::ScannerChannels::open`] on the
//! recipient's. [`scheme3`] is the key source for ERC-8441's schemeId 3: every schemeId 3
//! payment opens a channel, and its announcement is unchanged.
//!
//! | | opening | later payments | account |
//! |---|---|---|---|
//! | ERC-KKKK's schemeId 3 key source | a schemeId 3 payment, 1 602 B, unchanged | **1 B** memo, the view tag | plain EOA |
//!
//! # Role separation
//!
//! ERC-PPPP §7 requires that a scanner's channel state cannot hold a channel opened as a sender: the
//! channel key is symmetric, so a sender's own memos match its own derivation, and a shared
//! list reports the counterparty's funds as the user's own. [`sap::SenderChannel`] and
//! [`sap::ScannerChannel`] are different types with no conversion between them, and the
//! persistence path is role-tagged: each `to_bytes` writes its role first
//! ([`pairwise::ROLE_SENDER`], [`pairwise::ROLE_SCANNER`]) and each `from_bytes` refuses the
//! other role. The tag catches a wrong file being restored; it cannot stop a holder of the
//! secrets from relabelling them on purpose.
//!
//! # Example
//!
//! ```
//! use pqsa_channel::{sap, scheme3};
//! use zeroize::Zeroizing;
//!
//! # fn main() -> Result<(), pqsa_core::Error> {
//! // Public example seed.
//! let seed = Zeroizing::new((0u8..128).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect::<Vec<_>>());
//! let (meta, master, tracking) = scheme3::keygen(&seed)?;
//!
//! // Sender: a schemeId 3 payment, which also opens a channel, then a memo on the channel.
//! let (opening, mut channel) = scheme3::open_random(&meta)?;
//! let memo = channel.pay()?;
//!
//! // Recipient: bind the tracking key once, then scan.
//! let scanner = scheme3::bind(&tracking, &meta)?;
//! let mut book = sap::ScannerChannels::default();
//! let base = scheme3::admit(&mut book, &scanner, &opening).expect("ours");
//! let later = book.match_memo(&memo).expect("ours");
//! assert_eq!((base.counter, later.counter), (0, 1));
//!
//! let key = sap::spend_key(&master, &later)?;
//! assert_eq!(sap::spend_key_bytes(&key).len(), 32);
//! # Ok(())
//! # }
//! ```

/// `Debug` that prints secrets as `[REDACTED]`. Wire types keep derived `Debug`.
macro_rules! redacted_debug {
    ($ty:ident, secrets: [$($sf:ident),*], shown: [$($pf:ident),*]) => {
        impl core::fmt::Debug for $ty {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                let mut d = f.debug_struct(stringify!($ty));
                $( d.field(stringify!($pf), &self.$pf); )*
                $( d.field(stringify!($sf), &"[REDACTED]"); let _ = &self.$sf; )*
                d.finish()
            }
        }
    };
}

pub mod pairwise;
pub mod sap;
pub mod scheme3;

#[cfg(test)]
mod spec_vectors;

#[cfg(test)]
mod tests;
