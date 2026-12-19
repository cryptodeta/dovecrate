//! RFC 4314 IMAP Access Control List (ACL) rights model and parser.
//!
//! Reference: Dovecot src/plugins/acl/acl-rights.c and RFC 4314 section 2.1.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::store::error::{StoreError, StoreResult};

/// Canonical RFC 4314 standard right characters in deterministic display order.
pub const ALL_STANDARD_RIGHTS: &str = "lrswipkxtea";

/// Single RFC 4314 IMAP ACL right.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AclRight {
    /// l -- lookup (mailbox is visible to LIST/LSUB/SUBSCRIBE).
    Lookup,
    /// r -- read (SELECT, STATUS, FETCH, SEARCH, SORT, THREAD).
    Read,
    /// s -- keep seen/unseen information (\Seen flag).
    Seen,
    /// w -- write flags other than \Seen and \Deleted.
    Write,
    /// i -- insert (APPEND, COPY/MOVE destination).
    Insert,
    /// p -- post (LMTP delivery to mailbox).
    Post,
    /// k -- create child mailboxes (CREATE, RENAME).
    CreateMailbox,
    /// x -- delete/rename mailbox (DELETE, RENAME).
    DeleteMailbox,
    /// t -- delete messages (\Deleted flag).
    DeleteMessages,
    /// e -- perform EXPUNGE and expunge on CLOSE.
    Expunge,
    /// a -- administer (SETACL, DELETEACL, GETACL).
    Admin,
}

impl AclRight {
    /// Returns the single-character RFC 4314 wire representation.
    pub const fn as_char(self) -> char {
        match self {
            Self::Lookup => 'l',
            Self::Read => 'r',
            Self::Seen => 's',
            Self::Write => 'w',
            Self::Insert => 'i',
            Self::Post => 'p',
            Self::CreateMailbox => 'k',
            Self::DeleteMailbox => 'x',
            Self::DeleteMessages => 't',
            Self::Expunge => 'e',
            Self::Admin => 'a',
        }
    }

    /// Parses a single RFC 4314 right character (legacy c and d expand via `AclRights::parse_chars`).
    pub const fn from_char(c: char) -> Option<Self> {
        match c {
            'l' => Some(Self::Lookup),
            'r' => Some(Self::Read),
            's' => Some(Self::Seen),
            'w' => Some(Self::Write),
            'i' => Some(Self::Insert),
            'p' => Some(Self::Post),
            'k' => Some(Self::CreateMailbox),
            'x' => Some(Self::DeleteMailbox),
            't' => Some(Self::DeleteMessages),
            'e' => Some(Self::Expunge),
            'a' => Some(Self::Admin),
            _ => None,
        }
    }
}

/// Set of RFC 4314 ACL rights granted to an identifier on a mailbox.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclRights {
    rights: BTreeSet<AclRight>,
}

impl AclRights {
    /// Returns an empty rights set.
    pub fn empty() -> Self {
        Self {
            rights: BTreeSet::new(),
        }
    }

    /// Returns the full set of RFC 4314 rights (lrswipkxtea), granted to mailbox owners.
    pub fn all() -> Self {
        let mut set = BTreeSet::new();
        for ch in ALL_STANDARD_RIGHTS.chars() {
            if let Some(r) = AclRight::from_char(ch) {
                set.insert(r);
            }
        }
        Self { rights: set }
    }

    /// Parses a raw RFC 4314 rights string (supporting legacy RFC 2086 c -> kx and d -> xte).
    pub fn parse_chars(spec: &str) -> StoreResult<Self> {
        let mut rights = BTreeSet::new();
        for ch in spec.chars() {
            match ch {
                'c' => {
                    rights.insert(AclRight::CreateMailbox);
                    rights.insert(AclRight::DeleteMailbox);
                }
                'd' => {
                    rights.insert(AclRight::DeleteMailbox);
                    rights.insert(AclRight::DeleteMessages);
                    rights.insert(AclRight::Expunge);
                }
                other => {
                    let r = AclRight::from_char(other).ok_or_else(|| {
                        StoreError::InvalidArgument(format!("unknown IMAP ACL right '{other}'"))
                    })?;
                    rights.insert(r);
                }
            }
        }
        Ok(Self { rights })
    }

    /// Applies an RFC 4314 SETACL modifier (+rights, -rights, or replacement rights).
    pub fn apply_modifier(&self, modifier: &str) -> StoreResult<Self> {
        if let Some(add) = modifier.strip_prefix('+') {
            let delta = Self::parse_chars(add)?;
            let mut next = self.clone();
            next.rights.extend(delta.rights);
            Ok(next)
        } else if let Some(rem) = modifier.strip_prefix('-') {
            let delta = Self::parse_chars(rem)?;
            let mut next = self.clone();
            for r in delta.rights {
                next.rights.remove(&r);
            }
            Ok(next)
        } else {
            Self::parse_chars(modifier)
        }
    }

    /// Returns true if this rights set contains right.
    pub fn contains(&self, right: AclRight) -> bool {
        self.rights.contains(&right)
    }

    /// Returns true if no rights are granted.
    pub fn is_empty(&self) -> bool {
        self.rights.is_empty()
    }

    /// Computes the union of two rights sets.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        let mut rights = self.rights.clone();
        rights.extend(other.rights.iter().copied());
        Self { rights }
    }

    /// Formats rights in canonical RFC 4314 order (lrswipkxtea).
    pub fn to_rfc4314_string(&self) -> String {
        let mut out = String::with_capacity(self.rights.len());
        for ch in ALL_STANDARD_RIGHTS.chars() {
            if let Some(r) = AclRight::from_char(ch) {
                if self.rights.contains(&r) {
                    out.push(ch);
                }
            }
        }
        out
    }
}

impl fmt::Display for AclRights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc4314_string())
    }
}

/// Single ACL entry binding an identifier (email or anyone) to rights on a mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclEntry {
    pub identifier: String,
    pub rights: AclRights,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acl_rights_parse_legacy_and_modifiers() {
        let base = AclRights::parse_chars("lrs").unwrap();
        assert!(base.contains(AclRight::Lookup));
        assert!(base.contains(AclRight::Read));
        assert!(base.contains(AclRight::Seen));
        assert!(!base.contains(AclRight::Write));
        assert_eq!(base.to_rfc4314_string(), "lrs");

        let added = base.apply_modifier("+wi").unwrap();
        assert_eq!(added.to_rfc4314_string(), "lrswi");

        let removed = added.apply_modifier("-s").unwrap();
        assert_eq!(removed.to_rfc4314_string(), "lrwi");

        let legacy = AclRights::parse_chars("cd").unwrap();
        assert!(legacy.contains(AclRight::CreateMailbox));
        assert!(legacy.contains(AclRight::DeleteMailbox));
        assert!(legacy.contains(AclRight::DeleteMessages));
        assert!(legacy.contains(AclRight::Expunge));
    }
}
