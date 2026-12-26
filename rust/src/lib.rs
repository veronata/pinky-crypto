// SPDX-License-Identifier: Apache-2.0
// pinky-ratchet, as the apps build it (in store releases since 2026-12-21).

//! pinky-ratchet: a thin UniFFI wrapper around [vodozemac]'s Olm for a
//! two-party chat (one account per phone, one session per pair).
//!
//! Scope, on purpose:
//! - Olm v1 only (`SessionConfig::version_1()`, vodozemac's default). Olm v2
//!   sits behind vodozemac's `experimental-session-config` feature and has no
//!   published specification, so two independent implementations could not
//!   be checked against each other.
//! - No one-time keys: there is no key server. Each side publishes one
//!   fallback key over an already-authenticated channel.
//! - No Megolm, no SAS, no `low-level-api`, no `insecure-pk-encryption`.
//!
//! State rule: a failed decrypt, or a failed inbound session creation, never
//! changes the object it was called on. Work happens on a copy that replaces
//! the original only on success.
//!
//! Every exported call returns `Result<_, RatchetError>`; nothing in here
//! unwraps on caller-controlled input.

use std::sync::{Arc, Mutex, MutexGuard};

use vodozemac::Curve25519PublicKey;
use vodozemac::olm::{
    Account, AccountPickle, DecryptionError, OlmMessage, Session, SessionConfig,
    SessionCreationError, SessionPickle,
};

uniffi::setup_scaffolding!();

/// The vodozemac version this build is pinned to (Cargo.toml `=0.12.0`).
pub const VODOZEMAC_VERSION: &str = "0.12.0";

/// Olm message type of a pre-key message (the first messages of a session,
/// until the sender has decrypted a reply).
pub const MESSAGE_TYPE_PRE_KEY: u8 = 0;
/// Olm message type of a normal message.
pub const MESSAGE_TYPE_NORMAL: u8 = 1;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum RatchetError {
    /// A public key had the wrong length or encoding.
    #[error("invalid key: {reason}")]
    InvalidKey { reason: String },
    /// A Diffie-Hellman step produced an all-zero secret (low-order or
    /// all-zero partner key). The partner key must be refused.
    #[error("key does not contribute to the shared secret")]
    NonContributoryKey,
    /// The bytes are not an Olm message of the stated type.
    #[error("malformed message: {reason}")]
    MalformedMessage { reason: String },
    /// A message that cannot start a session was given to `create_inbound_session`.
    #[error("not a pre-key message")]
    NotPreKeyMessage,
    /// Authentication or decryption failed. State is unchanged.
    #[error("decryption failed: {reason}")]
    DecryptionFailed { reason: String },
    /// A pre-key message could not start a session. State is unchanged.
    #[error("session creation failed: {reason}")]
    SessionCreationFailed { reason: String },
    /// The account has no fallback key to publish.
    #[error("no unpublished fallback key")]
    NoFallbackKey,
    /// The pickle key was not exactly 32 bytes.
    #[error("pickle key must be 32 bytes, got {length}")]
    InvalidPickleKey { length: u32 },
    /// The pickle could not be decrypted or parsed (wrong key or corrupt).
    #[error("unpickling failed: {reason}")]
    UnpickleFailed { reason: String },
    /// Encryption failed (should not happen with a well-formed session).
    #[error("encryption failed: {reason}")]
    EncryptionFailed { reason: String },
    /// A previous call panicked while holding this object's lock.
    #[error("object state is unusable after an internal error")]
    Poisoned,
}

/// Public identity keys of an account, raw 32-byte keys.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct IdentityKeys {
    pub curve25519: Vec<u8>,
    pub ed25519: Vec<u8>,
}

/// One Olm message: `message_type` is 0 (pre-key) or 1 (normal), `body` is
/// the binary Olm message.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OlmCiphertext {
    pub message_type: u8,
    pub body: Vec<u8>,
}

/// What a pre-key message says about the session it starts, read without
/// decrypting anything: which session it belongs to (so a receiver can tell a
/// repeat of the current session's pre-key messages from a new session) and
/// who claims to have sent it (checked against the partner's authenticated
/// identity key before any session is created).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PreKeyInfo {
    /// Same value as `RatchetSession::session_id` on both ends of that session.
    pub session_id: String,
    /// The sender's Curve25519 identity key (raw 32 bytes).
    pub identity_key: Vec<u8>,
    /// The receiver's one-time or fallback key the sender used (raw 32 bytes).
    pub one_time_key: Vec<u8>,
}

/// Result of accepting a pre-key message: the new session and the first
/// message's plaintext.
#[derive(uniffi::Record)]
pub struct InboundSession {
    pub session: Arc<RatchetSession>,
    pub plaintext: Vec<u8>,
}

fn pickle_key(key: &[u8]) -> Result<[u8; 32], RatchetError> {
    key.try_into().map_err(|_| RatchetError::InvalidPickleKey {
        length: key.len() as u32,
    })
}

fn curve_key(bytes: &[u8]) -> Result<Curve25519PublicKey, RatchetError> {
    Curve25519PublicKey::from_slice(bytes).map_err(|e| RatchetError::InvalidKey {
        reason: e.to_string(),
    })
}

fn olm_message(ct: &OlmCiphertext) -> Result<OlmMessage, RatchetError> {
    if ct.message_type != MESSAGE_TYPE_PRE_KEY && ct.message_type != MESSAGE_TYPE_NORMAL {
        return Err(RatchetError::MalformedMessage {
            reason: format!("unknown message type {}", ct.message_type),
        });
    }
    OlmMessage::from_parts(ct.message_type as usize, &ct.body).map_err(|e| {
        RatchetError::MalformedMessage {
            reason: e.to_string(),
        }
    })
}

fn creation_error(e: SessionCreationError) -> RatchetError {
    match e {
        SessionCreationError::NonContributoryKey => RatchetError::NonContributoryKey,
        SessionCreationError::Decryption(DecryptionError::NonContributoryKey) => {
            RatchetError::NonContributoryKey
        }
        other => RatchetError::SessionCreationFailed {
            reason: other.to_string(),
        },
    }
}

fn lock<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>, RatchetError> {
    m.lock().map_err(|_| RatchetError::Poisoned)
}

fn copy_account(a: &Account) -> Account {
    Account::from_pickle(a.pickle())
}

fn copy_session(s: &Session) -> Session {
    Session::from_pickle(s.pickle())
}

/// An Olm account: this phone's long-term identity for one pairing.
#[derive(uniffi::Object)]
pub struct RatchetAccount {
    inner: Mutex<Account>,
}

#[uniffi::export]
impl RatchetAccount {
    /// A new account with fresh random identity keys.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Account::new()),
        })
    }

    /// Restore an account from `pickle()` output with the same 32-byte key.
    #[uniffi::constructor]
    pub fn from_pickle(pickle: String, key: Vec<u8>) -> Result<Arc<Self>, RatchetError> {
        let key = pickle_key(&key)?;
        let p = AccountPickle::from_encrypted(&pickle, &key).map_err(|e| {
            RatchetError::UnpickleFailed {
                reason: e.to_string(),
            }
        })?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Account::from_pickle(p)),
        }))
    }

    /// Encrypted snapshot of the whole account (secret keys included).
    pub fn pickle(&self, key: Vec<u8>) -> Result<String, RatchetError> {
        let key = pickle_key(&key)?;
        Ok(lock(&self.inner)?.pickle().encrypt(&key))
    }

    pub fn identity_keys(&self) -> Result<IdentityKeys, RatchetError> {
        let a = lock(&self.inner)?;
        let ids = a.identity_keys();
        Ok(IdentityKeys {
            curve25519: ids.curve25519.to_vec(),
            ed25519: ids.ed25519.as_bytes().to_vec(),
        })
    }

    /// Generate a new fallback key (replacing the unpublished one, keeping
    /// the previous published one so in-flight pre-key messages still work)
    /// and return its public half.
    pub fn generate_fallback_key(&self) -> Result<Vec<u8>, RatchetError> {
        let mut a = lock(&self.inner)?;
        a.generate_fallback_key();
        a.fallback_key()
            .values()
            .next()
            .map(|k| k.to_vec())
            .ok_or(RatchetError::NoFallbackKey)
    }

    /// Call after the fallback key has been delivered to the partner.
    pub fn mark_keys_as_published(&self) -> Result<(), RatchetError> {
        lock(&self.inner)?.mark_keys_as_published();
        Ok(())
    }

    /// Start a session to the partner from their identity key and fallback key.
    pub fn create_outbound_session(
        &self,
        partner_identity_key: Vec<u8>,
        partner_fallback_key: Vec<u8>,
    ) -> Result<Arc<RatchetSession>, RatchetError> {
        let identity = curve_key(&partner_identity_key)?;
        let fallback = curve_key(&partner_fallback_key)?;
        let a = lock(&self.inner)?;
        let s = a
            .create_outbound_session(SessionConfig::version_1(), identity, fallback)
            .map_err(creation_error)?;
        Ok(Arc::new(RatchetSession {
            inner: Mutex::new(s),
        }))
    }

    /// Accept the partner's first (pre-key) message. On failure the account
    /// is unchanged.
    pub fn create_inbound_session(
        &self,
        partner_identity_key: Vec<u8>,
        message: OlmCiphertext,
    ) -> Result<InboundSession, RatchetError> {
        let identity = curve_key(&partner_identity_key)?;
        let OlmMessage::PreKey(pre_key) = olm_message(&message)? else {
            return Err(RatchetError::NotPreKeyMessage);
        };
        let mut guard = lock(&self.inner)?;
        let mut work = copy_account(&guard);
        let result = work
            .create_inbound_session(SessionConfig::version_1(), identity, &pre_key)
            .map_err(creation_error)?;
        *guard = work;
        Ok(InboundSession {
            session: Arc::new(RatchetSession {
                inner: Mutex::new(result.session),
            }),
            plaintext: result.plaintext,
        })
    }
}

/// An Olm session (double ratchet) with the partner.
#[derive(uniffi::Object)]
pub struct RatchetSession {
    inner: Mutex<Session>,
}

#[uniffi::export]
impl RatchetSession {
    /// Restore a session from `pickle()` output with the same 32-byte key.
    #[uniffi::constructor]
    pub fn from_pickle(pickle: String, key: Vec<u8>) -> Result<Arc<Self>, RatchetError> {
        let key = pickle_key(&key)?;
        let p = SessionPickle::from_encrypted(&pickle, &key).map_err(|e| {
            RatchetError::UnpickleFailed {
                reason: e.to_string(),
            }
        })?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Session::from_pickle(p)),
        }))
    }

    /// Encrypted snapshot of the session. Persist it before sending what
    /// `encrypt` returned.
    pub fn pickle(&self, key: Vec<u8>) -> Result<String, RatchetError> {
        let key = pickle_key(&key)?;
        Ok(lock(&self.inner)?.pickle().encrypt(&key))
    }

    /// Stable id shared by both ends of the session (base64).
    pub fn session_id(&self) -> Result<String, RatchetError> {
        Ok(lock(&self.inner)?.session_id())
    }

    /// Encrypt with a fresh message key. Advances the sending chain.
    pub fn encrypt(&self, plaintext: Vec<u8>) -> Result<OlmCiphertext, RatchetError> {
        let mut s = lock(&self.inner)?;
        let msg = s
            .encrypt(&plaintext)
            .map_err(|e| RatchetError::EncryptionFailed {
                reason: e.to_string(),
            })?;
        let (t, body) = msg.to_parts();
        Ok(OlmCiphertext {
            message_type: t as u8,
            body,
        })
    }

    /// Decrypt a message from the partner. Decrypts on a copy; the session
    /// changes only if authentication and decryption succeed.
    pub fn decrypt(&self, message: OlmCiphertext) -> Result<Vec<u8>, RatchetError> {
        let msg = olm_message(&message)?;
        let mut guard = lock(&self.inner)?;
        let mut work = copy_session(&guard);
        let plaintext = work.decrypt(&msg).map_err(|e| match e {
            DecryptionError::NonContributoryKey => RatchetError::NonContributoryKey,
            other => RatchetError::DecryptionFailed {
                reason: other.to_string(),
            },
        })?;
        *guard = work;
        Ok(plaintext)
    }
}

/// Read the session id and sender identity of a pre-key message. Pure: no
/// state anywhere changes. Errors on a normal message or malformed bytes.
#[uniffi::export]
pub fn pre_key_info(message: OlmCiphertext) -> Result<PreKeyInfo, RatchetError> {
    let OlmMessage::PreKey(m) = olm_message(&message)? else {
        return Err(RatchetError::NotPreKeyMessage);
    };
    Ok(PreKeyInfo {
        session_id: m.session_id(),
        identity_key: m.identity_key().to_vec(),
        one_time_key: m.one_time_key().to_vec(),
    })
}

/// The pinned vodozemac version, for logs and capability strings.
#[uniffi::export]
pub fn vodozemac_version() -> String {
    VODOZEMAC_VERSION.to_string()
}
