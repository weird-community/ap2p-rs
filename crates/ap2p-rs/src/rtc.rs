use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;

/// Events emitted by an `RtcBackend` back into `Room`.
#[derive(Clone, Debug)]
pub enum RtcEvent {
    LocalOffer {
        peer_id: String,
        sdp: String,
    },
    LocalAnswer {
        peer_id: String,
        sdp: String,
    },
    LocalIceCandidate {
        peer_id: String,
        candidate: Option<String>,
        sdp_mid: Option<String>,
        sdp_mline_index: Option<u32>,
    },
    DcOpen {
        peer_id: String,
    },
    DcClosed {
        peer_id: String,
    },
    DcText {
        peer_id: String,
        text: String,
    },
    DcBinary {
        peer_id: String,
        data: Vec<u8>,
    },
}

/// Pluggable WebRTC peer-connection backend driven by `ap2p_core::RoomEngine`.
pub trait RtcBackend: Send + Sync {
    fn create_peer(
        &self,
        peer_id: &str,
        channel_label: &str,
        relay_only: bool,
        ice_restart: bool,
        events: mpsc::UnboundedSender<RtcEvent>,
    );
    fn create_offer(&self, peer_id: &str);
    fn create_answer(&self, peer_id: &str, remote_sdp: &str);
    fn set_remote_answer(&self, peer_id: &str, remote_sdp: &str);
    fn add_ice_candidate(
        &self,
        peer_id: &str,
        candidate: Option<&str>,
        sdp_mid: Option<&str>,
        sdp_mline_index: Option<u32>,
    );
    fn send_text(&self, peer_id: &str, text: &str);
    fn send_binary(&self, peer_id: &str, data: &[u8]);
    fn close_peer(&self, peer_id: &str);
}

#[derive(Clone, Debug)]
pub struct RecordedPeerConfig {
    pub channel_label: String,
    pub relay_only: bool,
    pub ice_restart: bool,
}

/// Deterministic in-memory `RtcBackend` hub for testing multi-peer WebRTC negotiation,
/// `trusted_direct` isolation, promotion, and SDP/ICE firewall enforcement without STUN/UDP.
#[derive(Clone, Default)]
pub struct LoopbackRtcRegistry {
    inner: Arc<Mutex<RegistryInner>>,
}

#[derive(Default)]
struct RegistryInner {
    endpoints: HashMap<String, mpsc::UnboundedSender<RtcEvent>>,
    peer_configs: HashMap<(String, String), RecordedPeerConfig>,
    open_links: HashMap<(String, String), bool>,
}

impl LoopbackRtcRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn backend_for(&self, self_peer_id: impl Into<String>) -> LoopbackRtcBackend {
        LoopbackRtcBackend {
            self_peer_id: self_peer_id.into(),
            registry: self.clone(),
        }
    }

    pub fn recorded_config(&self, owner: &str, remote: &str) -> Option<RecordedPeerConfig> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .peer_configs
            .get(&(owner.to_string(), remote.to_string()))
            .cloned()
    }

    pub fn is_open(&self, a: &str, b: &str) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .open_links
            .get(&(a.to_string(), b.to_string()))
            .copied()
            .unwrap_or(false)
    }
}

/// Per-peer handle created from `LoopbackRtcRegistry`.
pub struct LoopbackRtcBackend {
    self_peer_id: String,
    registry: LoopbackRtcRegistry,
}

fn synthetic_sdp(peer_id: &str) -> String {
    let mut fp_bytes = [0u8; 32];
    let src = if peer_id.is_empty() {
        b"0"
    } else {
        peer_id.as_bytes()
    };
    for (i, b) in fp_bytes.iter_mut().enumerate() {
        *b = src[i % src.len()];
    }
    let fp = fp_bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    format!(
        "v=0\r\n\
o=- 1 2 IN IP4 192.0.2.55\r\n\
s=-\r\n\
c=IN IP4 192.0.2.55\r\n\
a=setup:actpass\r\n\
a=fingerprint:sha-256 {fp}\r\n\
a=candidate:1 1 udp 2122260223 192.0.2.55 54321 typ host\r\n\
a=candidate:2 1 udp 1686052607 198.51.100.10 54322 typ srflx raddr 192.0.2.55 rport 54321\r\n\
a=candidate:3 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.55 rport 54321\r\n"
    )
}

impl RtcBackend for LoopbackRtcBackend {
    fn create_peer(
        &self,
        peer_id: &str,
        channel_label: &str,
        relay_only: bool,
        ice_restart: bool,
        events: mpsc::UnboundedSender<RtcEvent>,
    ) {
        let mut g = self.registry.inner.lock().expect("lock");
        g.endpoints.insert(self.self_peer_id.clone(), events);
        g.peer_configs.insert(
            (self.self_peer_id.clone(), peer_id.to_string()),
            RecordedPeerConfig {
                channel_label: channel_label.to_string(),
                relay_only,
                ice_restart,
            },
        );
    }

    fn create_offer(&self, peer_id: &str) {
        let tx = self
            .registry
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .endpoints
            .get(&self.self_peer_id)
            .cloned();
        if let Some(tx) = tx {
            let _ = tx.send(RtcEvent::LocalOffer {
                peer_id: peer_id.to_string(),
                sdp: synthetic_sdp(&self.self_peer_id),
            });
            let _ = tx.send(RtcEvent::LocalIceCandidate {
                peer_id: peer_id.to_string(),
                candidate: Some(
                    "candidate:1 1 udp 2122260223 192.0.2.55 54321 typ host".to_string(),
                ),
                sdp_mid: Some("0".to_string()),
                sdp_mline_index: Some(0),
            });
            let _ = tx.send(RtcEvent::LocalIceCandidate {
                peer_id: peer_id.to_string(),
                candidate: Some(
                    "candidate:3 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.55 rport 54321".to_string(),
                ),
                sdp_mid: Some("0".to_string()),
                sdp_mline_index: Some(0),
            });
        }
    }

    fn create_answer(&self, peer_id: &str, _remote_sdp: &str) {
        let tx = self
            .registry
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .endpoints
            .get(&self.self_peer_id)
            .cloned();
        if let Some(tx) = tx {
            let _ = tx.send(RtcEvent::LocalAnswer {
                peer_id: peer_id.to_string(),
                sdp: synthetic_sdp(&self.self_peer_id),
            });
            let _ = tx.send(RtcEvent::LocalIceCandidate {
                peer_id: peer_id.to_string(),
                candidate: Some(
                    "candidate:3 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.55 rport 54321".to_string(),
                ),
                sdp_mid: Some("0".to_string()),
                sdp_mline_index: Some(0),
            });
        }
    }

    fn set_remote_answer(&self, peer_id: &str, _remote_sdp: &str) {
        let (tx_a, tx_b) = {
            let mut g = self.registry.inner.lock().expect("lock");
            g.open_links
                .insert((self.self_peer_id.clone(), peer_id.to_string()), true);
            g.open_links
                .insert((peer_id.to_string(), self.self_peer_id.clone()), true);
            (
                g.endpoints.get(&self.self_peer_id).cloned(),
                g.endpoints.get(peer_id).cloned(),
            )
        };
        if let Some(tx) = tx_a {
            let _ = tx.send(RtcEvent::DcOpen {
                peer_id: peer_id.to_string(),
            });
        }
        if let Some(tx) = tx_b {
            let _ = tx.send(RtcEvent::DcOpen {
                peer_id: self.self_peer_id.clone(),
            });
        }
    }

    fn add_ice_candidate(
        &self,
        _peer_id: &str,
        _candidate: Option<&str>,
        _sdp_mid: Option<&str>,
        _sdp_mline_index: Option<u32>,
    ) {
    }

    fn send_text(&self, peer_id: &str, text: &str) {
        let tx = self
            .registry
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .endpoints
            .get(peer_id)
            .cloned();
        if let Some(tx) = tx {
            let _ = tx.send(RtcEvent::DcText {
                peer_id: self.self_peer_id.clone(),
                text: text.to_string(),
            });
        }
    }

    fn send_binary(&self, peer_id: &str, data: &[u8]) {
        let tx = self
            .registry
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .endpoints
            .get(peer_id)
            .cloned();
        if let Some(tx) = tx {
            let _ = tx.send(RtcEvent::DcBinary {
                peer_id: self.self_peer_id.clone(),
                data: data.to_vec(),
            });
        }
    }

    fn close_peer(&self, peer_id: &str) {
        let mut g = self.registry.inner.lock().expect("lock");
        g.open_links
            .remove(&(self.self_peer_id.clone(), peer_id.to_string()));
        g.open_links
            .remove(&(peer_id.to_string(), self.self_peer_id.clone()));
    }
}
