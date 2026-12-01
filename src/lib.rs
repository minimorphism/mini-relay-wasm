// Copyright (c) 2026 minimorphism — Zero-glue WASM verifier for VOLT ID Cloudflare Relay
// License AGPLv3

use core::slice;
use std::alloc::{Layout, alloc, dealloc};

use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use k256::schnorr::{Signature as SchnorrSig, VerifyingKey as SchnorrVk};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature as MlDsaSignature,
    VerifyingKey as MlDsaVerifyingKey, signature::Verifier as MlDsaVerifier,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

// === ПРОВЕРЬ И ПОДСТАВЬ ТОЧНЫЕ ЗНАЧЕНИЯ ИЗ volt-core/src/aid/defines.rs ===
const ACCOUNT_SIG_VERSION: u8 = 0x01; // <-- сверь с defines.rs
const IPFS_ACCOUNT_DOMAIN: &[u8] = b"volt-wallet:volt-id:v1\0";

const MAX_RECORD_PAYLOAD_LEN: usize = 1024 * 1024;

const ED25519_SPKI_DER_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

const ED25519_SIG_LEN: usize = 64;
const ML_DSA_87_SIG_LEN: usize = 4627;
const HYBRID_ACCOUNT_SIG_LEN: usize = 1 + ED25519_SIG_LEN + ML_DSA_87_SIG_LEN; // 4692
// =========================================================================

#[unsafe(no_mangle)]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return core::ptr::null_mut();
    }
    let Ok(layout) = Layout::from_size_align(len, 8) else {
        return core::ptr::null_mut();
    };
    unsafe { alloc(layout) }
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 8) {
        unsafe { dealloc(ptr, layout) };
    }
}

/// Проверка BIP-340 Schnorr-подписи Nostr над 32-байтным event_id (без двойного хеширования).
#[unsafe(no_mangle)]
pub extern "C" fn verify_bip340(
    pub_ptr: *const u8,
    msg_ptr: *const u8,
    sig_ptr: *const u8,
) -> i32 {
    if pub_ptr.is_null() || msg_ptr.is_null() || sig_ptr.is_null() {
        return 0;
    }
    let pub_bytes = unsafe { slice::from_raw_parts(pub_ptr, 32) };
    let msg_bytes = unsafe { slice::from_raw_parts(msg_ptr, 32) };
    let sig_bytes = unsafe { slice::from_raw_parts(sig_ptr, 64) };

    let Ok(vk) = SchnorrVk::from_bytes(pub_bytes) else {
        return 0;
    };
    let Ok(sig) = SchnorrSig::try_from(sig_bytes) else {
        return 0;
    };
    if vk.verify_raw(msg_bytes, &sig).is_ok() {
        1
    } else {
        0
    }
}

/// Полная проверка гибридной подписи VOLT ID (1-в-1 с AccountVerifier::verify_ipfs_record).
#[unsafe(no_mangle)]
pub extern "C" fn verify_volt_hybrid(
    pub_ptr: *const u8,
    pub_len: usize,
    payload_ptr: *const u8,
    payload_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> i32 {
    if pub_ptr.is_null()
        || payload_ptr.is_null()
        || sig_ptr.is_null()
        || pub_len == 0
        || payload_len == 0
        || sig_len == 0
        {
            return 0;
        }
        let account_public_key = unsafe { slice::from_raw_parts(pub_ptr, pub_len) };
    let record_payload = unsafe { slice::from_raw_parts(payload_ptr, payload_len) };
    let signature_bytes = unsafe { slice::from_raw_parts(sig_ptr, sig_len) };

    if verify_ipfs_record_exact(account_public_key, record_payload, signature_bytes) {
        1
    } else {
        0
    }
}

fn verify_ipfs_record_exact(
    account_public_key: &[u8],
    record_payload: &[u8],
    signature_bytes: &[u8],
) -> bool {
    if account_public_key.len() != 2636 {
        return false;
    }
    if !bool::from(account_public_key[0..12].ct_eq(&ED25519_SPKI_DER_PREFIX)) {
        return false;
    }
    if bool::from(account_public_key[12..44].ct_eq(&[0u8; 32])) {
        return false;
    }
    if record_payload.is_empty() || record_payload.len() > MAX_RECORD_PAYLOAD_LEN {
        return false;
    }
    if signature_bytes.len() != HYBRID_ACCOUNT_SIG_LEN {
        return false;
    }
    if signature_bytes[0] != ACCOUNT_SIG_VERSION {
        return false;
    }

    let pubkey_hash = Sha256::digest(account_public_key);
    let mut transcript =
    Vec::with_capacity(IPFS_ACCOUNT_DOMAIN.len() + 32 + 8 + record_payload.len());
    transcript.extend_from_slice(IPFS_ACCOUNT_DOMAIN);
    transcript.extend_from_slice(&pubkey_hash);
    transcript.extend_from_slice(&(record_payload.len() as u64).to_be_bytes());
    transcript.extend_from_slice(record_payload);

    let mut ed_pub_raw = [0u8; 32];
    ed_pub_raw.copy_from_slice(&account_public_key[12..44]);
    let Ok(ed_vk) = Ed25519VerifyingKey::from_bytes(&ed_pub_raw) else {
        return false;
    };

    let mut ed_sig_raw = [0u8; ED25519_SIG_LEN];
    ed_sig_raw.copy_from_slice(&signature_bytes[1..1 + ED25519_SIG_LEN]);
    let ed_sig = Ed25519Signature::from_bytes(&ed_sig_raw);

    if ed_vk.verify_strict(&transcript, &ed_sig).is_err() {
        return false;
    }

    let Ok(encoded_ml_vk) = EncodedVerifyingKey::<MlDsa87>::try_from(&account_public_key[44..])
    else {
        return false;
    };
    let ml_vk = MlDsaVerifyingKey::<MlDsa87>::decode(&encoded_ml_vk);

    let Ok(encoded_ml_sig) =
    EncodedSignature::<MlDsa87>::try_from(&signature_bytes[1 + ED25519_SIG_LEN..])
    else {
        return false;
    };
    let Some(ml_sig) = MlDsaSignature::<MlDsa87>::decode(&encoded_ml_sig) else {
        return false;
    };

    <MlDsaVerifyingKey<MlDsa87> as MlDsaVerifier<MlDsaSignature<MlDsa87>>>::verify(
        &ml_vk,
        &transcript,
        &ml_sig,
    )
    .is_ok()
}
