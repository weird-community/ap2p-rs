use core::fmt;
use std::collections::{BTreeMap, VecDeque};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::NamespaceConfig;
use crate::derivations::{hkdf_sha256_32, is_valid_peer_id};
use crate::envelope::{
    aes256gcm_open, aes256gcm_seal, data_aad, direct_data_aad, JsonEnvelope, ENVELOPE_VERSION,
    MIN_BINARY_FRAME_LEN, PREFIX_BINARY_DC, PREFIX_BINARY_DIRECT,
};
use crate::error::CoreError;
use crate::identity::SkeyIdentitySig;
use crate::padding::{pad, unpad};
use crate::pq::{
    ed25519_public, ed25519_sign, ed25519_verify, xwing_decaps, xwing_encaps_from_seed,
    xwing_public, EntropySource, ED25519_PUB_LEN, ED25519_SIG_LEN, XWING_CT_LEN, XWING_PUB_LEN,
};
use crate::replay::{join_iv, split_iv};
use crate::transcript::transcript_hash;

pub const SENDER_KEY_MAX_SKIP: u32 = 4096;
pub const SENDER_KEY_WINDOW: usize = 64;
pub const MAX_BINARY_DC_PAYLOAD: usize = 16_000;
pub const MAX_PRIOR_SKEY_RATCHETS: usize = 4;
const MAX_RETIRED_SKEY_EPOCHS: usize = 32;

type HmacSha256 = Hmac<Sha256>;

fn hmac_step(chain_key: &[u8; 32], label: u8) -> Zeroizing<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(chain_key).expect("HMAC key");
    mac.update(&[label]);
    let out = mac.finalize().into_bytes();
    let mut res = Zeroizing::new([0u8; 32]);
    res.copy_from_slice(&out);
    res
}

fn step_chain(ck: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mk = hmac_step(ck, 0x01);
    let next_ck = hmac_step(ck, 0x02);
    (mk, next_ck)
}

#[allow(clippy::too_many_arguments)]
fn key_wrap_aad(
    cfg: &NamespaceConfig,
    label: &str,
    room_id: &str,
    from: &str,
    to: &str,
    epoch: &[u8; 4],
    gen: u64,
    counter: u32,
    spk: &[u8; 32],
) -> Vec<u8> {
    let mut aad = format!("{}|{label}|{room_id}|{from}|{to}", cfg.namespace()).into_bytes();
    aad.extend_from_slice(epoch);
    aad.extend_from_slice(&gen.to_be_bytes());
    aad.extend_from_slice(&counter.to_be_bytes());
    aad.extend_from_slice(spk);
    aad
}

fn data_sig_digest(
    cfg: &NamespaceConfig,
    room_id: &str,
    from: &str,
    direct_to: Option<&str>,
    iv: &[u8; 12],
    inner_bytes: &[u8],
) -> [u8; 32] {
    match direct_to {
        None => transcript_hash(&[
            cfg.namespace().as_bytes(),
            b"room/data-sig/v1",
            room_id.as_bytes(),
            from.as_bytes(),
            iv,
            inner_bytes,
        ]),
        Some(to) => transcript_hash(&[
            cfg.namespace().as_bytes(),
            b"room/ddata-sig/v1",
            room_id.as_bytes(),
            from.as_bytes(),
            to.as_bytes(),
            iv,
            inner_bytes,
        ]),
    }
}

/// Extracts the `(epoch, counter)` pair from a canonical JSON data envelope (`cn == None`).
pub fn extract_json_data_iv(env: &JsonEnvelope) -> Option<([u8; 4], u32)> {
    if env.v != ENVELOPE_VERSION || env.cn.is_some() {
        return None;
    }
    let iv: [u8; 12] = STANDARD.decode(&env.iv).ok()?.try_into().ok()?;
    let (epoch, ctr64) = split_iv(&iv);
    let ctr = u32::try_from(ctr64).ok()?;
    Some((epoch, ctr))
}

/// Extracts the 4-byte key epoch from a canonical JSON data envelope (`cn == None`).
pub fn extract_json_data_epoch(env: &JsonEnvelope) -> Option<[u8; 4]> {
    extract_json_data_iv(env).map(|(ep, _)| ep)
}

/// Extracts the `(epoch, counter)` pair from a binary data frame matching `expected_prefix`.
pub fn extract_binary_iv(frame: &[u8], expected_prefix: u8) -> Option<([u8; 4], u32)> {
    if frame.len() < MIN_BINARY_FRAME_LEN || frame[0] != expected_prefix {
        return None;
    }
    let iv: [u8; 12] = frame[1..13].try_into().ok()?;
    let (epoch, ctr64) = split_iv(&iv);
    let ctr = u32::try_from(ctr64).ok()?;
    Some((epoch, ctr))
}

/// Extracts the 4-byte key epoch from a binary data frame matching `expected_prefix`.
pub fn extract_binary_epoch(frame: &[u8], expected_prefix: u8) -> Option<[u8; 4]> {
    extract_binary_iv(frame, expected_prefix).map(|(ep, _)| ep)
}

/// Ephemeral per-connection X-Wing receiver keypair announced in `hello.rk`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EphemeralRoomKem {
    seed: [u8; 32],
    #[zeroize(skip)]
    pub_key: [u8; XWING_PUB_LEN],
}

impl EphemeralRoomKem {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let pub_key = xwing_public(&seed);
        Self { seed, pub_key }
    }

    pub fn generate(rng: &mut dyn EntropySource) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut seed[..]);
        Self::from_seed(*seed)
    }

    pub fn public_bytes(&self) -> &[u8; XWING_PUB_LEN] {
        &self.pub_key
    }

    pub fn public_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.pub_key)
    }

    pub fn decaps(&self, ct: &[u8; XWING_CT_LEN]) -> Option<Zeroizing<[u8; 32]>> {
        xwing_decaps(&self.seed, ct)
    }
}

impl fmt::Debug for EphemeralRoomKem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralRoomKem")
            .field("seed", &"<redacted>")
            .field("pub_len", &self.pub_key.len())
            .finish()
    }
}

/// Wire payload of an inner `skey` control message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkeyMessage {
    pub kind: String,
    pub epoch: String,
    pub gen: u64,
    pub counter: u32,
    pub spk: String,
    pub kem_ct: String,
    pub wrapped_ck: String,
    pub id_sig: Option<SkeyIdentitySig>,
    pub purge_prior: bool,
}

impl Serialize for SkeyMessage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let len = 7 + usize::from(self.id_sig.is_some()) + usize::from(self.purge_prior);
        let mut s = serializer.serialize_struct("SkeyMessage", len)?;
        s.serialize_field("kind", &self.kind)?;
        s.serialize_field("epoch", &self.epoch)?;
        s.serialize_field("gen", &self.gen)?;
        s.serialize_field("counter", &self.counter)?;
        s.serialize_field("spk", &self.spk)?;
        s.serialize_field("kem_ct", &self.kem_ct)?;
        s.serialize_field("wrapped_ck", &self.wrapped_ck)?;
        if let Some(ref sig) = self.id_sig {
            s.serialize_field("id_sig", sig)?;
        }
        if self.purge_prior {
            s.serialize_field("purge_prior", &true)?;
        }
        s.end()
    }
}

impl<'de> Deserialize<'de> for SkeyMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        let o = v
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("expected object"))?;
        let req_str = |k: &str| {
            o.get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| serde::de::Error::custom("missing string field"))
        };
        let gen = o
            .get("gen")
            .and_then(Value::as_u64)
            .ok_or_else(|| serde::de::Error::custom("missing gen"))?;
        let counter_raw = o
            .get("counter")
            .and_then(Value::as_u64)
            .ok_or_else(|| serde::de::Error::custom("missing counter"))?;
        let counter =
            u32::try_from(counter_raw).map_err(|_| serde::de::Error::custom("invalid counter"))?;
        let id_sig = match o.get("id_sig") {
            None | Some(Value::Null) => None,
            Some(sv) => Some(
                SkeyIdentitySig::deserialize(sv)
                    .map_err(|_| serde::de::Error::custom("invalid id_sig"))?,
            ),
        };
        let purge_prior = match o.get("purge_prior") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            _ => return Err(serde::de::Error::custom("purge_prior must be a bool")),
        };
        Ok(Self {
            kind: req_str("kind")?,
            epoch: req_str("epoch")?,
            gen,
            counter,
            spk: req_str("spk")?,
            kem_ct: req_str("kem_ct")?,
            wrapped_ck: req_str("wrapped_ck")?,
            id_sig,
            purge_prior,
        })
    }
}

/// Sender's forward-secret room Sender Key state for one epoch.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OutboundSenderKey {
    epoch: [u8; 4],
    #[zeroize(skip)]
    gen: u64,
    counter: u32,
    ck: [u8; 32],
    media_secret: [u8; 32],
    ssk: [u8; 32],
    #[zeroize(skip)]
    spk: [u8; ED25519_PUB_LEN],
    #[zeroize(skip)]
    created_at_ms: u64,
    #[zeroize(skip)]
    frames_sent: u32,
}

impl OutboundSenderKey {
    pub fn from_parts_with_gen(
        epoch: [u8; 4],
        gen: u64,
        ck: [u8; 32],
        ssk: [u8; 32],
        created_at_ms: u64,
    ) -> Self {
        let spk = ed25519_public(&ssk);
        let media_secret = *hmac_step(&ck, 0x03);
        Self {
            epoch,
            gen: gen.max(1),
            counter: 0,
            ck,
            media_secret,
            ssk,
            spk,
            created_at_ms,
            frames_sent: 0,
        }
    }

    pub fn from_parts(epoch: [u8; 4], ck: [u8; 32], ssk: [u8; 32], created_at_ms: u64) -> Self {
        Self::from_parts_with_gen(epoch, 1, ck, ssk, created_at_ms)
    }

    pub fn generate_with_gen(gen: u64, now_ms: u64, rng: &mut dyn EntropySource) -> Self {
        let mut epoch = [0u8; 4];
        rng.fill_bytes(&mut epoch);
        let mut ck = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut ck[..]);
        let mut ssk = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut ssk[..]);
        Self::from_parts_with_gen(epoch, gen, *ck, *ssk, now_ms)
    }

    pub fn generate(now_ms: u64, rng: &mut dyn EntropySource) -> Self {
        Self::generate_with_gen(1, now_ms, rng)
    }

    pub fn epoch(&self) -> [u8; 4] {
        self.epoch
    }

    pub fn gen(&self) -> u64 {
        self.gen
    }

    pub fn counter(&self) -> u32 {
        self.counter
    }

    pub fn spk(&self) -> &[u8; ED25519_PUB_LEN] {
        &self.spk
    }

    pub fn media_secret(&self) -> &[u8; 32] {
        &self.media_secret
    }

    pub fn needs_rotation(&self, now_ms: u64, max_frames: u32, max_age_ms: u64) -> bool {
        self.frames_sent >= max_frames
            || now_ms.saturating_sub(self.created_at_ms) >= max_age_ms
            || self.counter >= u32::MAX - 1
    }

    #[allow(clippy::too_many_arguments)]
    fn wrap_inner_with_seed(
        &self,
        cfg: &NamespaceConfig,
        kind: &str,
        hkdf_info: &[u8],
        aad_label: &str,
        room_id: &str,
        from: &str,
        to: &str,
        their_rk: &[u8; XWING_PUB_LEN],
        encap_seed: &[u8; 64],
        wrap_iv: &[u8; 12],
    ) -> Result<SkeyMessage, CoreError> {
        if !is_valid_peer_id(from) || !is_valid_peer_id(to) {
            return Err(CoreError::InvalidPeerId);
        }
        let (kem_ct, kem_ss) = xwing_encaps_from_seed(their_rk, encap_seed)
            .ok_or(CoreError::CryptoFailure("invalid peer X-Wing key"))?;
        let wrap_key = hkdf_sha256_32(&kem_ss[..], cfg.namespace().as_bytes(), hkdf_info);
        let aad = key_wrap_aad(
            cfg,
            aad_label,
            room_id,
            from,
            to,
            &self.epoch,
            self.gen,
            self.counter,
            &self.spk,
        );
        let ct = aes256gcm_seal(&wrap_key, wrap_iv, &aad, &self.ck);
        let mut wrapped = Vec::with_capacity(12 + ct.len());
        wrapped.extend_from_slice(wrap_iv);
        wrapped.extend_from_slice(&ct);
        Ok(SkeyMessage {
            kind: kind.to_string(),
            epoch: STANDARD.encode(self.epoch),
            gen: self.gen,
            counter: self.counter,
            spk: URL_SAFE_NO_PAD.encode(self.spk),
            kem_ct: STANDARD.encode(kem_ct),
            wrapped_ck: STANDARD.encode(wrapped),
            id_sig: None,
            purge_prior: false,
        })
    }

    /// Encapsulates the current `(epoch, counter, ck, spk)` to a peer's `hello.rk`.
    #[allow(clippy::too_many_arguments)]
    pub fn wrap_for_peer_with_seed(
        &self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        their_rk: &[u8; XWING_PUB_LEN],
        encap_seed: &[u8; 64],
        wrap_iv: &[u8; 12],
    ) -> Result<SkeyMessage, CoreError> {
        self.wrap_inner_with_seed(
            cfg,
            "skey",
            b"room/skey-wrap/v1",
            "skey/v1",
            room_id,
            from,
            to,
            their_rk,
            encap_seed,
            wrap_iv,
        )
    }

    pub fn wrap_for_peer(
        &self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        their_rk: &[u8; XWING_PUB_LEN],
        rng: &mut dyn EntropySource,
    ) -> Result<SkeyMessage, CoreError> {
        let mut encap_seed = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut encap_seed[..]);
        let mut wrap_iv = [0u8; 12];
        rng.fill_bytes(&mut wrap_iv);
        self.wrap_for_peer_with_seed(cfg, room_id, from, to, their_rk, &encap_seed, &wrap_iv)
    }

    /// Encapsulates a dedicated pairwise direct Sender Key (`kind: "dskey"`) to one peer's `hello.rk`.
    #[allow(clippy::too_many_arguments)]
    pub fn wrap_direct_for_peer_with_seed(
        &self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        their_rk: &[u8; XWING_PUB_LEN],
        encap_seed: &[u8; 64],
        wrap_iv: &[u8; 12],
    ) -> Result<SkeyMessage, CoreError> {
        self.wrap_inner_with_seed(
            cfg,
            "dskey",
            b"room/dskey-wrap/v1",
            "dskey/v1",
            room_id,
            from,
            to,
            their_rk,
            encap_seed,
            wrap_iv,
        )
    }

    pub fn wrap_direct_for_peer(
        &self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        their_rk: &[u8; XWING_PUB_LEN],
        rng: &mut dyn EntropySource,
    ) -> Result<SkeyMessage, CoreError> {
        let mut encap_seed = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut encap_seed[..]);
        let mut wrap_iv = [0u8; 12];
        rng.fill_bytes(&mut wrap_iv);
        self.wrap_direct_for_peer_with_seed(cfg, room_id, from, to, their_rk, &encap_seed, &wrap_iv)
    }

    fn take_message_key(&mut self) -> Result<([u8; 12], Zeroizing<[u8; 32]>), CoreError> {
        if self.counter >= u32::MAX - 1 {
            return Err(CoreError::CounterOverflow);
        }
        let iv = join_iv(self.epoch, u64::from(self.counter));
        let (mk, next_ck) = step_chain(&self.ck);
        self.ck.zeroize();
        self.ck.copy_from_slice(&next_ck[..]);
        self.counter += 1;
        self.frames_sent += 1;
        Ok((iv, mk))
    }

    fn seal_inner(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        direct_to: Option<&str>,
        payload: &[u8],
    ) -> Result<([u8; 12], Vec<u8>), CoreError> {
        let (iv, mk) = self.take_message_key()?;
        let digest = data_sig_digest(cfg, room_id, from, direct_to, &iv, payload);
        let sig = ed25519_sign(&self.ssk, &digest);
        let mut signed = Zeroizing::new(Vec::with_capacity(ED25519_SIG_LEN + payload.len()));
        signed.extend_from_slice(&sig);
        signed.extend_from_slice(payload);
        let padded = Zeroizing::new(pad(&signed));
        let aad = match direct_to {
            None => data_aad(cfg, room_id, from),
            Some(to) => direct_data_aad(cfg, room_id, from, to),
        };
        let ct = aes256gcm_seal(&mk, &iv, &aad, &padded);
        Ok((iv, ct))
    }

    /// Signs `inner_json`, pads `sig64 || inner_json`, and seals as a canonical JSON envelope.
    pub fn seal_data_json(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        inner_json: &str,
    ) -> Result<JsonEnvelope, CoreError> {
        let (iv, ct) = self.seal_inner(cfg, room_id, from, None, inner_json.as_bytes())?;
        Ok(JsonEnvelope {
            v: ENVELOPE_VERSION,
            cn: None,
            iv: STANDARD.encode(iv),
            ct: STANDARD.encode(ct),
        })
    }

    /// Signs raw bytes (<= 16,000 B), pads `sig64 || payload`, and seals as `0x01 || iv || ct||tag`.
    pub fn seal_data_binary(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        if payload.len() > MAX_BINARY_DC_PAYLOAD {
            return Err(CoreError::PayloadTooLarge);
        }
        let (iv, ct) = self.seal_inner(cfg, room_id, from, None, payload)?;
        let mut out = Vec::with_capacity(1 + 12 + ct.len());
        out.push(PREFIX_BINARY_DC);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Signs and seals a pairwise direct JSON frame bound strictly to `(from, to)`.
    pub fn seal_direct_json(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        inner_json: &str,
    ) -> Result<JsonEnvelope, CoreError> {
        let (iv, ct) = self.seal_inner(cfg, room_id, from, Some(to), inner_json.as_bytes())?;
        Ok(JsonEnvelope {
            v: ENVELOPE_VERSION,
            cn: None,
            iv: STANDARD.encode(iv),
            ct: STANDARD.encode(ct),
        })
    }

    /// Signs and seals a pairwise direct binary frame (`0x03 || iv || ct||tag`) bound strictly to `(from, to)`.
    pub fn seal_direct_binary(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        if payload.len() > MAX_BINARY_DC_PAYLOAD {
            return Err(CoreError::PayloadTooLarge);
        }
        let (iv, ct) = self.seal_inner(cfg, room_id, from, Some(to), payload)?;
        let mut out = Vec::with_capacity(1 + 12 + ct.len());
        out.push(PREFIX_BINARY_DIRECT);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

impl fmt::Debug for OutboundSenderKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundSenderKey")
            .field("epoch", &STANDARD.encode(self.epoch))
            .field("counter", &self.counter)
            .field("ck", &"<redacted>")
            .field("ssk", &"<redacted>")
            .finish()
    }
}

#[allow(clippy::too_many_arguments)]
fn unwrap_key_msg(
    cfg: &NamespaceConfig,
    expected_kind: &str,
    hkdf_info: &[u8],
    aad_label: &str,
    room_id: &str,
    from: &str,
    to: &str,
    our_kem: &EphemeralRoomKem,
    msg: &SkeyMessage,
) -> Option<InboundSenderKey> {
    if msg.kind != expected_kind || msg.gen == 0 || !is_valid_peer_id(from) || !is_valid_peer_id(to)
    {
        return None;
    }
    let epoch: [u8; 4] = STANDARD.decode(&msg.epoch).ok()?.try_into().ok()?;
    let spk: [u8; ED25519_PUB_LEN] = URL_SAFE_NO_PAD.decode(&msg.spk).ok()?.try_into().ok()?;
    let kem_ct: [u8; XWING_CT_LEN] = STANDARD.decode(&msg.kem_ct).ok()?.try_into().ok()?;
    let wrapped = STANDARD.decode(&msg.wrapped_ck).ok()?;
    if wrapped.len() != 12 + 32 + 16 {
        return None;
    }
    let wrap_iv: [u8; 12] = wrapped[..12].try_into().ok()?;
    let kem_ss = our_kem.decaps(&kem_ct)?;
    let wrap_key = hkdf_sha256_32(&kem_ss[..], cfg.namespace().as_bytes(), hkdf_info);
    let aad = key_wrap_aad(
        cfg,
        aad_label,
        room_id,
        from,
        to,
        &epoch,
        msg.gen,
        msg.counter,
        &spk,
    );
    let ck_vec = aes256gcm_open(&wrap_key, &wrap_iv, &aad, &wrapped[12..])?;
    let mut ck = Zeroizing::new([0u8; 32]);
    if ck_vec.len() != 32 {
        return None;
    }
    ck.copy_from_slice(&ck_vec);
    Some(InboundSenderKey::new_with_gen(
        epoch,
        msg.gen,
        msg.counter,
        *ck,
        spk,
    ))
}

/// Unwraps a received `skey` control message using our ephemeral X-Wing keypair.
pub fn unwrap_skey(
    cfg: &NamespaceConfig,
    room_id: &str,
    from: &str,
    to: &str,
    our_kem: &EphemeralRoomKem,
    msg: &SkeyMessage,
) -> Option<InboundSenderKey> {
    unwrap_key_msg(
        cfg,
        "skey",
        b"room/skey-wrap/v1",
        "skey/v1",
        room_id,
        from,
        to,
        our_kem,
        msg,
    )
}

/// Unwraps a received pairwise direct `dskey` control message using our ephemeral X-Wing keypair.
pub fn unwrap_direct_skey(
    cfg: &NamespaceConfig,
    room_id: &str,
    from: &str,
    to: &str,
    our_kem: &EphemeralRoomKem,
    msg: &SkeyMessage,
) -> Option<InboundSenderKey> {
    unwrap_key_msg(
        cfg,
        "dskey",
        b"room/dskey-wrap/v1",
        "dskey/v1",
        room_id,
        from,
        to,
        our_kem,
        msg,
    )
}

struct EpochRatchet {
    epoch: [u8; 4],
    gen: u64,
    min_counter: u32,
    next_counter: u32,
    ck: Zeroizing<[u8; 32]>,
    spk: [u8; ED25519_PUB_LEN],
    skipped_mks: BTreeMap<u32, Zeroizing<[u8; 32]>>,
}

impl Drop for EpochRatchet {
    fn drop(&mut self) {
        self.skipped_mks.clear();
    }
}

impl EpochRatchet {
    /// Verifies cryptographic chain continuity from `(inc_ctr, inc_ck)` up to `(next_counter, ck)`
    /// and backfills only previously unseen message keys in `[inc_ctr, min_counter)`.
    #[inline(never)]
    fn backfill_earlier_counter(
        &mut self,
        inc_ctr: u32,
        inc_ck: &[u8; 32],
        inc_spk: &[u8; ED25519_PUB_LEN],
    ) -> bool {
        if *inc_spk != self.spk || inc_ctr >= self.min_counter {
            return false;
        }
        let Some(total_gap) = self.next_counter.checked_sub(inc_ctr) else {
            return false;
        };
        if total_gap > SENDER_KEY_MAX_SKIP {
            return false;
        }
        let mut temp_ck = Zeroizing::new(*inc_ck);
        let mut new_skipped: Vec<(u32, Zeroizing<[u8; 32]>)> = Vec::new();
        for idx in inc_ctr..self.next_counter {
            if idx < self.min_counter {
                let (mk, next_ck) = step_chain(&temp_ck);
                temp_ck.copy_from_slice(&next_ck[..]);
                if self.next_counter - idx <= SENDER_KEY_WINDOW as u32
                    && !self.skipped_mks.contains_key(&idx)
                {
                    new_skipped.push((idx, mk));
                }
            } else {
                let (_, next_ck) = step_chain(&temp_ck);
                temp_ck.copy_from_slice(&next_ck[..]);
            }
        }
        if *temp_ck != *self.ck {
            return false;
        }
        for (idx, mk) in new_skipped {
            self.skipped_mks.insert(idx, mk);
        }
        while self.skipped_mks.len() > SENDER_KEY_WINDOW {
            if let Some((&oldest, _)) = self.skipped_mks.iter().next() {
                if let Some(mut k) = self.skipped_mks.remove(&oldest) {
                    k.zeroize();
                }
            }
        }
        self.min_counter = inc_ctr;
        true
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn open_frame(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        direct_to: Option<&str>,
        iv: &[u8; 12],
        ct: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        let (epoch, counter64) = split_iv(iv);
        if epoch != self.epoch {
            return None;
        }
        let counter = u32::try_from(counter64).ok()?;
        let aad = match direct_to {
            None => data_aad(cfg, room_id, from),
            Some(to) => direct_data_aad(cfg, room_id, from, to),
        };

        // Case 1: out-of-order key already cached in sliding window.
        if let Some(mk) = self.skipped_mks.get(&counter) {
            let padded = aes256gcm_open(mk, iv, &aad, ct)?;
            let unpadded = Zeroizing::new(unpad(&padded)?);
            if unpadded.len() < ED25519_SIG_LEN {
                return None;
            }
            let sig: [u8; ED25519_SIG_LEN] = unpadded[..ED25519_SIG_LEN].try_into().ok()?;
            let inner = &unpadded[ED25519_SIG_LEN..];
            let digest = data_sig_digest(cfg, room_id, from, direct_to, iv, inner);
            if !ed25519_verify(&self.spk, &digest, &sig) {
                return None;
            }
            let mut removed = self.skipped_mks.remove(&counter);
            if let Some(ref mut k) = removed {
                k.zeroize();
            }
            return Some(Zeroizing::new(inner.to_vec()));
        }

        // Case 2: already seen / expired.
        if counter < self.next_counter {
            return None;
        }

        let gap = counter - self.next_counter;
        if gap > SENDER_KEY_MAX_SKIP {
            return None;
        }

        // Compute candidate key & skipped keys on a temporary copy so auth failure mutates nothing.
        let mut temp_ck = Zeroizing::new(*self.ck);
        let mut new_skipped: Vec<(u32, Zeroizing<[u8; 32]>)> = Vec::new();
        for idx in self.next_counter..counter {
            let (mk, next_ck) = step_chain(&temp_ck);
            temp_ck.copy_from_slice(&next_ck[..]);
            if counter - idx <= SENDER_KEY_WINDOW as u32 {
                new_skipped.push((idx, mk));
            }
        }
        let (target_mk, after_ck) = step_chain(&temp_ck);

        let padded = aes256gcm_open(&target_mk, iv, &aad, ct)?;
        let unpadded = Zeroizing::new(unpad(&padded)?);
        if unpadded.len() < ED25519_SIG_LEN {
            return None;
        }
        let sig: [u8; ED25519_SIG_LEN] = unpadded[..ED25519_SIG_LEN].try_into().ok()?;
        let inner = &unpadded[ED25519_SIG_LEN..];
        let digest = data_sig_digest(cfg, room_id, from, direct_to, iv, inner);
        if !ed25519_verify(&self.spk, &digest, &sig) {
            return None;
        }

        // Commit ratchet strictly after AEAD + unpad + Ed25519 inner signature verify.
        self.ck.copy_from_slice(&after_ck[..]);
        self.next_counter = counter.checked_add(1)?;
        for (idx, mk) in new_skipped {
            self.skipped_mks.insert(idx, mk);
        }
        while self.skipped_mks.len() > SENDER_KEY_WINDOW {
            if let Some((&oldest, _)) = self.skipped_mks.iter().next() {
                if let Some(mut k) = self.skipped_mks.remove(&oldest) {
                    k.zeroize();
                }
            }
        }

        Some(Zeroizing::new(inner.to_vec()))
    }
}

/// Receiver state for one peer's forward-secret Sender Key epochs.
pub struct InboundSenderKey {
    current: EpochRatchet,
    media_secret: Option<Zeroizing<[u8; 32]>>,
    prior_ratchets: Vec<EpochRatchet>,
    retired_epochs: VecDeque<[u8; 4]>,
}

// Note: EpochRatchet implements Drop (clearing skipped_mks), and ck / media_secret
// are Zeroizing<[u8; 32]>, so all key material is zeroized automatically on drop
// while keeping `incoming.current` movable in `install_update_with_policy`.

impl fmt::Debug for InboundSenderKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundSenderKey")
            .field("epoch", &STANDARD.encode(self.current.epoch))
            .field("next_counter", &self.current.next_counter)
            .field("ck", &"<redacted>")
            .field("skipped_count", &self.current.skipped_mks.len())
            .field("prior_count", &self.prior_ratchets.len())
            .finish()
    }
}

impl InboundSenderKey {
    pub fn new_with_gen(
        epoch: [u8; 4],
        gen: u64,
        counter: u32,
        ck: [u8; 32],
        spk: [u8; ED25519_PUB_LEN],
    ) -> Self {
        let media_secret = if counter == 0 {
            Some(hmac_step(&ck, 0x03))
        } else {
            None
        };
        Self {
            current: EpochRatchet {
                epoch,
                gen,
                min_counter: counter,
                next_counter: counter,
                ck: Zeroizing::new(ck),
                spk,
                skipped_mks: BTreeMap::new(),
            },
            media_secret,
            prior_ratchets: Vec::new(),
            retired_epochs: VecDeque::new(),
        }
    }

    pub fn new(epoch: [u8; 4], counter: u32, ck: [u8; 32], spk: [u8; ED25519_PUB_LEN]) -> Self {
        Self::new_with_gen(epoch, 1, counter, ck, spk)
    }

    pub fn epoch(&self) -> [u8; 4] {
        self.current.epoch
    }

    pub fn gen(&self) -> u64 {
        self.current.gen
    }

    pub fn spk(&self) -> &[u8; ED25519_PUB_LEN] {
        &self.current.spk
    }

    pub fn media_secret(&self) -> Option<&[u8; 32]> {
        self.media_secret.as_deref()
    }

    pub fn retired_epochs(&self) -> &VecDeque<[u8; 4]> {
        &self.retired_epochs
    }

    #[inline(never)]
    fn retire_epoch(&mut self, ep: [u8; 4]) {
        if self.retired_epochs.contains(&ep) {
            return;
        }
        if self.retired_epochs.len() >= MAX_RETIRED_SKEY_EPOCHS {
            self.retired_epochs.pop_front();
        }
        self.retired_epochs.push_back(ep);
    }

    /// Returns true if `epoch` is the current epoch, in the grace ring, or already retired.
    pub fn knows_epoch(&self, epoch: &[u8; 4]) -> bool {
        self.current.epoch == *epoch
            || self.prior_ratchets.iter().any(|r| r.epoch == *epoch)
            || self.retired_epochs.contains(epoch)
    }

    /// Returns true if an inbound frame `(epoch, counter)` is still awaiting an unseen epoch key
    /// or an earlier-counter backfill of a known active/grace epoch.
    #[inline(never)]
    pub fn awaits_key_for_frame(&self, epoch: &[u8; 4], counter: u32) -> bool {
        if self.retired_epochs.contains(epoch) {
            return false;
        }
        let ratchet = if self.current.epoch == *epoch {
            Some(&self.current)
        } else {
            self.prior_ratchets.iter().find(|r| r.epoch == *epoch)
        };
        match ratchet {
            None => true,
            Some(r) => {
                counter < r.min_counter
                    && r.next_counter.saturating_sub(counter) <= SENDER_KEY_WINDOW as u32
            }
        }
    }

    /// Returns retired, grace, and current epochs (bounded to `MAX_RETIRED_SKEY_EPOCHS`) for departed-peer floors.
    #[inline(never)]
    pub fn all_known_epochs(&self) -> VecDeque<[u8; 4]> {
        let mut out = self.retired_epochs.clone();
        for ep in self
            .prior_ratchets
            .iter()
            .map(|r| r.epoch)
            .chain(core::iter::once(self.current.epoch))
        {
            if !out.contains(&ep) {
                if out.len() >= MAX_RETIRED_SKEY_EPOCHS {
                    out.pop_front();
                }
                out.push_back(ep);
            }
        }
        out
    }

    pub fn with_retired_epochs(mut self, retired: VecDeque<[u8; 4]>) -> Self {
        self.retired_epochs = retired;
        self
    }

    /// Installs an incoming Sender Key epoch with a bounded grace ring for dual-path reordering.
    /// Returns `Some(true)` if `incoming` became `current`, `Some(false)` if inserted into
    /// `prior_ratchets`, or `None` if rejected as duplicate/retired/too-old.
    #[inline(never)]
    pub fn install_update_with_policy(
        &mut self,
        mut incoming: InboundSenderKey,
        purge_prior: bool,
    ) -> Option<bool> {
        let inc_epoch = incoming.current.epoch;
        let inc_gen = incoming.current.gen;
        if !self.retired_epochs.contains(&inc_epoch) {
            if inc_epoch == self.current.epoch && inc_gen == self.current.gen {
                if self.current.backfill_earlier_counter(
                    incoming.current.next_counter,
                    &incoming.current.ck,
                    &incoming.current.spk,
                ) {
                    if self.media_secret.is_none() {
                        self.media_secret = incoming.media_secret.take();
                    }
                    if purge_prior {
                        while let Some(r) = self.prior_ratchets.pop() {
                            self.retire_epoch(r.epoch);
                        }
                    }
                    return Some(true);
                }
                return None;
            }
            if let Some(pos) = self
                .prior_ratchets
                .iter()
                .position(|r| r.epoch == inc_epoch && r.gen == inc_gen)
            {
                if self.prior_ratchets[pos].backfill_earlier_counter(
                    incoming.current.next_counter,
                    &incoming.current.ck,
                    &incoming.current.spk,
                ) {
                    if purge_prior {
                        for i in (0..self.prior_ratchets.len()).rev() {
                            if self.prior_ratchets[i].gen < inc_gen {
                                let evicted = self.prior_ratchets.remove(i);
                                self.retire_epoch(evicted.epoch);
                            }
                        }
                    }
                    return Some(false);
                }
                return None;
            }
        }
        if self.knows_epoch(&inc_epoch)
            || inc_gen == self.current.gen
            || self.prior_ratchets.iter().any(|r| r.gen == inc_gen)
        {
            return None;
        }
        if inc_gen > self.current.gen {
            let old_current = core::mem::replace(&mut self.current, incoming.current);
            if let Some(ref mut ms) = self.media_secret {
                ms.zeroize();
            }
            self.media_secret = incoming.media_secret.take();
            if purge_prior {
                self.retire_epoch(old_current.epoch);
                while let Some(r) = self.prior_ratchets.pop() {
                    self.retire_epoch(r.epoch);
                }
            } else {
                if self.prior_ratchets.len() >= MAX_PRIOR_SKEY_RATCHETS {
                    let evicted = self.prior_ratchets.remove(0);
                    self.retire_epoch(evicted.epoch);
                }
                self.prior_ratchets.push(old_current);
            }
            return Some(true);
        }

        // Out-of-order late key (gen < current.gen) within grace ring window.
        if purge_prior {
            for i in (0..self.prior_ratchets.len()).rev() {
                if self.prior_ratchets[i].gen < inc_gen {
                    let evicted = self.prior_ratchets.remove(i);
                    self.retire_epoch(evicted.epoch);
                }
            }
        }
        if self.prior_ratchets.len() >= MAX_PRIOR_SKEY_RATCHETS {
            if inc_gen < self.prior_ratchets[0].gen {
                self.retire_epoch(inc_epoch);
                return None;
            }
            let evicted = self.prior_ratchets.remove(0);
            self.retire_epoch(evicted.epoch);
        }
        let pos = self
            .prior_ratchets
            .iter()
            .position(|r| r.gen > inc_gen)
            .unwrap_or(self.prior_ratchets.len());
        self.prior_ratchets.insert(pos, incoming.current);
        Some(false)
    }

    /// Replaces the current epoch on rotation; rejects duplicate and retired epochs.
    pub fn install_update(&mut self, incoming: InboundSenderKey) -> bool {
        self.install_update_with_policy(incoming, false).is_some()
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn open_with_ratchet(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        direct_to: Option<&str>,
        iv: &[u8; 12],
        ct: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        let (epoch, _) = split_iv(iv);
        let ratchet = if epoch == self.current.epoch {
            &mut self.current
        } else {
            self.prior_ratchets.iter_mut().find(|r| r.epoch == epoch)?
        };
        ratchet.open_frame(cfg, room_id, from, direct_to, iv, ct)
    }

    pub fn open_data_json(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        env: &JsonEnvelope,
    ) -> Option<Zeroizing<Vec<u8>>> {
        if env.v != ENVELOPE_VERSION || !is_valid_peer_id(from) {
            return None;
        }
        let iv: [u8; 12] = STANDARD.decode(&env.iv).ok()?.try_into().ok()?;
        let ct = STANDARD.decode(&env.ct).ok()?;
        self.open_with_ratchet(cfg, room_id, from, None, &iv, &ct)
    }

    pub fn open_data_binary(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        frame: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        if frame.len() < MIN_BINARY_FRAME_LEN
            || frame[0] != PREFIX_BINARY_DC
            || !is_valid_peer_id(from)
        {
            return None;
        }
        let iv: [u8; 12] = frame[1..13].try_into().ok()?;
        self.open_with_ratchet(cfg, room_id, from, None, &iv, &frame[13..])
    }

    pub fn open_direct_json(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        env: &JsonEnvelope,
    ) -> Option<Zeroizing<Vec<u8>>> {
        if env.v != ENVELOPE_VERSION || !is_valid_peer_id(from) || !is_valid_peer_id(to) {
            return None;
        }
        let iv: [u8; 12] = STANDARD.decode(&env.iv).ok()?.try_into().ok()?;
        let ct = STANDARD.decode(&env.ct).ok()?;
        self.open_with_ratchet(cfg, room_id, from, Some(to), &iv, &ct)
    }

    pub fn open_direct_binary(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        frame: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        if frame.len() < MIN_BINARY_FRAME_LEN
            || frame[0] != PREFIX_BINARY_DIRECT
            || !is_valid_peer_id(from)
            || !is_valid_peer_id(to)
        {
            return None;
        }
        let iv: [u8; 12] = frame[1..13].try_into().ok()?;
        self.open_with_ratchet(cfg, room_id, from, Some(to), &iv, &frame[13..])
    }
}
