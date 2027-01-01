//! Thread-safe SFrame media encryptor/decryptor wrappers for native WebRTC
//! (`libwebrtc` / `webrtc-rs` `FrameEncryptor` / `FrameDecryptor` callbacks).

use std::fmt;
use std::sync::{Arc, Mutex};

pub use ap2p_core::media::{
    compute_group_safety_number, compute_peer_safety_number, decode_sframe_header,
    derive_media_epoch_key, derive_sframe_key_salt, encode_sframe_header, format_u64_hex,
    make_sframe_kid, media_step_base_key, media_step_next_rk, member_media_commitment,
    parse_u64_hex, sframe_nonce, split_sframe_kid, DerivedSFrameKey, MediaEpochKey,
    MemberIdentityBind, SFrameHeader, SFrameReceiver, SFrameSender, MAX_ACTIVE_STREAM_SLOTS,
    MAX_MEDIA_FRAME_BYTES, MAX_MEDIA_RATCHET_SKIP, MAX_MEDIA_RATCHET_STEP,
    MAX_RETAINED_MEDIA_STEPS, MAX_SFRAME_HEADER_LEN, MAX_UNENCRYPTED_PREFIX_BYTES,
    MEDIA_AUTO_RATCHET_CTR, MEDIA_PRIOR_EPOCH_GRACE_MS, MEDIA_PRIOR_EPOCH_MAX_FRAMES,
    MEDIA_REPLAY_WINDOW, SFRAME_CIPHER_SUITE_AES_256_GCM_SHA512_128, SFRAME_KEY_LEN,
    SFRAME_SALT_LEN, SFRAME_TAG_LEN,
};
pub use ap2p_core::{CoreError, MediaRtcPolicy};

/// Thread-safe handle wrapping `SFrameSender` for WebRTC audio/video sender hooks.
#[derive(Clone)]
pub struct FrameEncryptor {
    inner: Arc<Mutex<SFrameSender>>,
}

impl fmt::Debug for FrameEncryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FrameEncryptor(<redacted>)")
    }
}

impl FrameEncryptor {
    pub fn new(epoch_key: &MediaEpochKey, stream_slot: u8) -> Result<Self, CoreError> {
        Ok(Self {
            inner: Arc::new(Mutex::new(SFrameSender::new(epoch_key, stream_slot)?)),
        })
    }

    pub fn new_empty(stream_slot: u8) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SFrameSender::new_empty(stream_slot))),
        }
    }

    pub fn install_epoch(&self, epoch_key: &MediaEpochKey) -> Result<u64, CoreError> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .install_epoch(epoch_key)
    }

    pub fn ratchet_forward(&self) -> Result<u64, CoreError> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ratchet_forward()
    }

    pub fn is_active(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_active()
    }

    pub fn clear(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub fn encrypt(
        &self,
        frame: &[u8],
        metadata: &[u8],
        unencrypted_prefix_bytes: usize,
    ) -> Result<Vec<u8>, CoreError> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .seal(frame, metadata, unencrypted_prefix_bytes)
    }
}

/// Thread-safe handle wrapping `SFrameReceiver` for WebRTC audio/video receiver hooks.
#[derive(Clone)]
pub struct FrameDecryptor {
    inner: Arc<Mutex<SFrameReceiver>>,
}

impl fmt::Debug for FrameDecryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FrameDecryptor(<redacted>)")
    }
}

impl FrameDecryptor {
    pub fn new(sender_peer_id: impl Into<String>) -> Result<Self, CoreError> {
        Ok(Self {
            inner: Arc::new(Mutex::new(SFrameReceiver::new(sender_peer_id)?)),
        })
    }

    pub fn install_epoch(
        &self,
        epoch_key: &MediaEpochKey,
        now_ms: u64,
        purge_prior: bool,
    ) -> Result<bool, CoreError> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .install_epoch(epoch_key, now_ms, purge_prior)
    }

    pub fn purge_prior_epochs(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .purge_prior_epochs();
    }

    pub fn clear(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub fn decrypt(
        &self,
        now_ms: u64,
        frame: &[u8],
        metadata: &[u8],
        unencrypted_prefix_bytes: usize,
    ) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .open(now_ms, frame, metadata, unencrypted_prefix_bytes)
    }
}
