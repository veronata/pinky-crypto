// SPDX-License-Identifier: Apache-2.0
// pinky-ratchet, as the apps build it (in store releases since 2026-12-21).

//! Behaviour tests for the exported API (the same calls Swift and Kotlin make).

use std::sync::Arc;

use pinky_ratchet::{
    MESSAGE_TYPE_NORMAL, MESSAGE_TYPE_PRE_KEY, OlmCiphertext, RatchetAccount, RatchetError,
    RatchetSession, pre_key_info,
};

const KEY: [u8; 32] = [7u8; 32];

struct Pair {
    alice: Arc<RatchetAccount>,
    bob: Arc<RatchetAccount>,
    a: Arc<RatchetSession>,
    b: Arc<RatchetSession>,
}

/// Bob publishes identity + fallback; Alice starts; Bob accepts her pre-key
/// message; Bob replies so Alice leaves pre-key mode.
fn handshake() -> Pair {
    let alice = RatchetAccount::new();
    let bob = RatchetAccount::new();
    let bob_ids = bob.identity_keys().unwrap();
    let bob_fallback = bob.generate_fallback_key().unwrap();
    bob.mark_keys_as_published().unwrap();

    let a = alice
        .create_outbound_session(bob_ids.curve25519.clone(), bob_fallback)
        .unwrap();
    let first = a.encrypt(b"hello bob".to_vec()).unwrap();
    assert_eq!(first.message_type, MESSAGE_TYPE_PRE_KEY);

    let alice_ids = alice.identity_keys().unwrap();
    let inbound = bob
        .create_inbound_session(alice_ids.curve25519.clone(), first)
        .unwrap();
    assert_eq!(inbound.plaintext, b"hello bob");
    let b = inbound.session;
    assert_eq!(a.session_id().unwrap(), b.session_id().unwrap());

    let reply = b.encrypt(b"hi alice".to_vec()).unwrap();
    assert_eq!(reply.message_type, MESSAGE_TYPE_NORMAL);
    assert_eq!(a.decrypt(reply).unwrap(), b"hi alice");
    assert_eq!(
        a.encrypt(b"x".to_vec()).unwrap().message_type,
        MESSAGE_TYPE_NORMAL
    );
    Pair { alice, bob, a, b }
}

/// Minimal reader for Olm's protobuf-like framing: version byte, then
/// (tag, varint length, bytes) fields. Returns the byte range of `tag`.
fn field_range(body: &[u8], tag: u8) -> Option<std::ops::Range<usize>> {
    let mut i = 1;
    while i < body.len() {
        let t = body[i];
        i += 1;
        if t & 0x07 == 0 {
            // varint field
            while body[i] & 0x80 != 0 {
                i += 1;
            }
            i += 1;
            continue;
        }
        let mut len = 0usize;
        let mut shift = 0;
        loop {
            let b = body[i];
            i += 1;
            len |= ((b & 0x7f) as usize) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                break;
            }
        }
        if t == tag {
            return Some(i..i + len);
        }
        i += len;
    }
    None
}

#[test]
fn thousand_messages_both_directions_with_reordering() {
    let p = handshake();
    let mut count = 0;
    for round in 0..100 {
        // Each direction sends a burst of 5 in one chain; the receiver reads
        // them in a shuffled order (out of order within a chain).
        for (tx, rx) in [(&p.a, &p.b), (&p.b, &p.a)] {
            let msgs: Vec<(Vec<u8>, OlmCiphertext)> = (0..5)
                .map(|i| {
                    let pt = format!("round {round} msg {i}").into_bytes();
                    (pt.clone(), tx.encrypt(pt).unwrap())
                })
                .collect();
            for &j in &[3usize, 0, 4, 2, 1] {
                let (pt, ct) = &msgs[j];
                assert_eq!(&rx.decrypt(ct.clone()).unwrap(), pt);
                count += 1;
            }
        }
    }
    assert_eq!(count, 1000);
}

#[test]
fn replay_is_rejected() {
    let p = handshake();
    let ct = p.a.encrypt(b"once".to_vec()).unwrap();
    assert_eq!(p.b.decrypt(ct.clone()).unwrap(), b"once");
    assert!(matches!(
        p.b.decrypt(ct),
        Err(RatchetError::DecryptionFailed { .. })
    ));
}

#[test]
fn failed_decrypt_leaves_state_unchanged() {
    let p = handshake();
    // A message far ahead in the chain, tampered: if anything were committed
    // before the MAC check, skipped keys would be stored and the pickle would differ.
    let mut cts: Vec<OlmCiphertext> = (0..10).map(|i| p.a.encrypt(vec![i]).unwrap()).collect();
    let before = p.b.pickle(KEY.to_vec()).unwrap();
    let mut bad = cts[9].clone();
    let last = bad.body.len() - 1;
    bad.body[last] ^= 0x01; // flip a MAC bit
    assert!(matches!(
        p.b.decrypt(bad),
        Err(RatchetError::DecryptionFailed { .. })
    ));
    // Truncated and garbage input too.
    let mut short = cts[0].clone();
    short.body.truncate(5);
    assert!(p.b.decrypt(short).is_err());
    assert!(
        p.b.decrypt(OlmCiphertext {
            message_type: 9,
            body: vec![1, 2, 3]
        })
        .is_err()
    );
    assert_eq!(
        p.b.pickle(KEY.to_vec()).unwrap(),
        before,
        "state changed after failed decrypts"
    );
    for (i, ct) in cts.drain(..).enumerate() {
        assert_eq!(p.b.decrypt(ct).unwrap(), vec![i as u8]);
    }
}

#[test]
fn tampered_ciphertext_rejected_everywhere() {
    let p = handshake();
    let ct = p.a.encrypt(b"tamper me please".to_vec()).unwrap();
    for i in 0..ct.body.len() {
        let mut bad = ct.clone();
        bad.body[i] ^= 0x40;
        assert!(p.b.decrypt(bad).is_err(), "flip at byte {i} accepted");
    }
    assert_eq!(p.b.decrypt(ct).unwrap(), b"tamper me please");
}

#[test]
fn failed_inbound_creation_leaves_account_unchanged() {
    let alice = RatchetAccount::new();
    let bob = RatchetAccount::new();
    let fb = bob.generate_fallback_key().unwrap();
    bob.mark_keys_as_published().unwrap();
    let a = alice
        .create_outbound_session(bob.identity_keys().unwrap().curve25519, fb)
        .unwrap();
    let mut first = a.encrypt(b"x".to_vec()).unwrap();
    let before = bob.pickle(KEY.to_vec()).unwrap();
    let n = first.body.len();
    first.body[n - 1] ^= 1;
    let r = bob.create_inbound_session(alice.identity_keys().unwrap().curve25519, first);
    assert!(matches!(r, Err(RatchetError::SessionCreationFailed { .. })));
    // Wrong partner identity.
    let first = a.encrypt(b"y".to_vec()).unwrap();
    let r = bob.create_inbound_session(
        RatchetAccount::new().identity_keys().unwrap().curve25519,
        first,
    );
    assert!(matches!(r, Err(RatchetError::SessionCreationFailed { .. })));
    assert_eq!(bob.pickle(KEY.to_vec()).unwrap(), before);
}

#[test]
fn pickle_roundtrip_account_and_session() {
    let p = handshake();
    let ap = p.alice.pickle(KEY.to_vec()).unwrap();
    let alice2 = RatchetAccount::from_pickle(ap, KEY.to_vec()).unwrap();
    assert_eq!(
        alice2.identity_keys().unwrap(),
        p.alice.identity_keys().unwrap()
    );
    let bp = p.bob.pickle(KEY.to_vec()).unwrap();
    let bob2 = RatchetAccount::from_pickle(bp, KEY.to_vec()).unwrap();
    assert_eq!(
        bob2.identity_keys().unwrap(),
        p.bob.identity_keys().unwrap()
    );

    let a2 = RatchetSession::from_pickle(p.a.pickle(KEY.to_vec()).unwrap(), KEY.to_vec()).unwrap();
    let b2 = RatchetSession::from_pickle(p.b.pickle(KEY.to_vec()).unwrap(), KEY.to_vec()).unwrap();
    assert_eq!(a2.session_id().unwrap(), p.a.session_id().unwrap());
    let ct = a2.encrypt(b"after restore".to_vec()).unwrap();
    assert_eq!(b2.decrypt(ct).unwrap(), b"after restore");
    let ct = b2.encrypt(b"and back".to_vec()).unwrap();
    assert_eq!(a2.decrypt(ct).unwrap(), b"and back");

    // Wrong key, wrong key length, corrupt pickle.
    let sp = p.a.pickle(KEY.to_vec()).unwrap();
    assert!(matches!(
        RatchetSession::from_pickle(sp.clone(), vec![8u8; 32]),
        Err(RatchetError::UnpickleFailed { .. })
    ));
    assert!(matches!(
        RatchetSession::from_pickle(sp, vec![7u8; 31]),
        Err(RatchetError::InvalidPickleKey { length: 31 })
    ));
    assert!(matches!(
        p.a.pickle(vec![]),
        Err(RatchetError::InvalidPickleKey { length: 0 })
    ));
    assert!(RatchetAccount::from_pickle("not a pickle".into(), KEY.to_vec()).is_err());
}

/// Low-order Curve25519 points (u-coordinates) whose X25519 output is all
/// zero for every scalar: 0, 1, and the order-8 points.
fn low_order_points() -> Vec<[u8; 32]> {
    let hex = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    hex.iter()
        .map(|h| {
            let mut out = [0u8; 32];
            for i in 0..32 {
                out[i] = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
            }
            out
        })
        .collect()
}

#[test]
fn low_order_partner_keys_rejected_outbound() {
    let alice = RatchetAccount::new();
    let bob = RatchetAccount::new();
    let good_id = bob.identity_keys().unwrap().curve25519;
    let good_fb = bob.generate_fallback_key().unwrap();
    for bad in low_order_points() {
        let r = alice.create_outbound_session(bad.to_vec(), good_fb.clone());
        assert!(
            matches!(r, Err(RatchetError::NonContributoryKey)),
            "identity {bad:02x?}"
        );
        let r = alice.create_outbound_session(good_id.clone(), bad.to_vec());
        assert!(
            matches!(r, Err(RatchetError::NonContributoryKey)),
            "fallback {bad:02x?}"
        );
    }
    // Wrong length is a key error, not a panic.
    assert!(matches!(
        alice.create_outbound_session(vec![1; 31], good_fb),
        Err(RatchetError::InvalidKey { .. })
    ));
}

#[test]
fn low_order_base_key_in_pre_key_message_rejected_inbound() {
    let alice = RatchetAccount::new();
    let bob = RatchetAccount::new();
    let fb = bob.generate_fallback_key().unwrap();
    bob.mark_keys_as_published().unwrap();
    let a = alice
        .create_outbound_session(bob.identity_keys().unwrap().curve25519, fb)
        .unwrap();
    let first = a.encrypt(b"x".to_vec()).unwrap();
    // Pre-key message fields: 0x0A one-time key, 0x12 base key, 0x1A identity key, 0x22 message.
    let base = field_range(&first.body, 0x12).expect("base key field");
    assert_eq!(base.len(), 32);
    for bad in low_order_points() {
        let mut m = first.clone();
        m.body[base.clone()].copy_from_slice(&bad);
        let r = bob.create_inbound_session(alice.identity_keys().unwrap().curve25519, m);
        assert!(
            matches!(r, Err(RatchetError::NonContributoryKey)),
            "base key {bad:02x?}"
        );
    }
}

#[test]
fn low_order_ratchet_key_in_normal_message_rejected() {
    let p = handshake();
    // Bob has decrypted Alice's chain; a new message with a fresh (here:
    // low-order) ratchet key forces a DH ratchet step on his side.
    let ct = p.b.encrypt(b"new chain".to_vec()).unwrap();
    let _ = p.a.decrypt(ct).unwrap();
    let ct = p.a.encrypt(b"from alice's new chain".to_vec()).unwrap();
    assert_eq!(ct.message_type, MESSAGE_TYPE_NORMAL);
    // Normal message fields: 0x0A ratchet key, 0x10 chain index, 0x22 ciphertext, then 8-byte MAC.
    let rk = field_range(&ct.body, 0x0A).expect("ratchet key field");
    let before = p.b.pickle(KEY.to_vec()).unwrap();
    for bad in low_order_points() {
        let mut m = ct.clone();
        m.body[rk.clone()].copy_from_slice(&bad);
        let r = p.b.decrypt(m);
        assert!(
            matches!(r, Err(RatchetError::NonContributoryKey)),
            "ratchet key {bad:02x?}"
        );
    }
    assert_eq!(p.b.pickle(KEY.to_vec()).unwrap(), before);
    assert_eq!(p.b.decrypt(ct).unwrap(), b"from alice's new chain");
}

#[test]
fn inbound_requires_pre_key_message() {
    let p = handshake();
    let normal = p.a.encrypt(b"n".to_vec()).unwrap();
    let r = p
        .bob
        .create_inbound_session(p.alice.identity_keys().unwrap().curve25519, normal);
    assert!(matches!(r, Err(RatchetError::NotPreKeyMessage)));
}

#[test]
fn gap_beyond_limit_fails_cleanly() {
    let p = handshake();
    let mut last = None;
    for i in 0..2100u32 {
        last = Some(p.a.encrypt(i.to_le_bytes().to_vec()).unwrap());
    }
    let before = p.b.pickle(KEY.to_vec()).unwrap();
    assert!(p.b.decrypt(last.unwrap()).is_err());
    assert_eq!(p.b.pickle(KEY.to_vec()).unwrap(), before);
}

#[test]
fn identity_keys_are_32_bytes_and_distinct() {
    let a = RatchetAccount::new().identity_keys().unwrap();
    let b = RatchetAccount::new().identity_keys().unwrap();
    assert_eq!(a.curve25519.len(), 32);
    assert_eq!(a.ed25519.len(), 32);
    assert_ne!(a, b);
    assert_eq!(pinky_ratchet::vodozemac_version(), "0.12.0");
}

#[test]
fn pre_key_info_names_session_and_sender_without_changing_state() {
    let alice = RatchetAccount::new();
    let bob = RatchetAccount::new();
    let bob_ids = bob.identity_keys().unwrap();
    let fallback = bob.generate_fallback_key().unwrap();
    bob.mark_keys_as_published().unwrap();
    let a = alice
        .create_outbound_session(bob_ids.curve25519, fallback.clone())
        .unwrap();
    let first = a.encrypt(b"one".to_vec()).unwrap();
    let second = a.encrypt(b"two".to_vec()).unwrap();
    let before = a.pickle(KEY.to_vec()).unwrap();

    let info = pre_key_info(first.clone()).unwrap();
    assert_eq!(info.session_id, a.session_id().unwrap());
    assert_eq!(info.identity_key, alice.identity_keys().unwrap().curve25519);
    assert_eq!(info.one_time_key, fallback);
    // Every pre-key message of one session names the same session.
    assert_eq!(pre_key_info(second).unwrap().session_id, info.session_id);
    assert_eq!(a.pickle(KEY.to_vec()).unwrap().len(), before.len());

    // A normal message is not a pre-key message.
    let inbound = bob
        .create_inbound_session(alice.identity_keys().unwrap().curve25519, first)
        .unwrap();
    let reply = inbound.session.encrypt(b"r".to_vec()).unwrap();
    assert!(matches!(pre_key_info(reply), Err(RatchetError::NotPreKeyMessage)));
    assert!(matches!(
        pre_key_info(OlmCiphertext { message_type: 0, body: vec![3, 1, 2] }),
        Err(RatchetError::MalformedMessage { .. })
    ));
}
