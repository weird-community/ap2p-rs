> **Warranty Disclaimer:** This software is provided **"AS IS"**, without warranty
> of any kind, express or implied, including but not limited to merchantability,
> fitness for a particular purpose, and non-infringement. It has **not** undergone
> an independent security audit, may contain bugs, and is published with no support
> guarantee or SLA. See [LICENSE](LICENSE) (Apache License 2.0).

# ap2p-rs

Native async Rust SDK for the white-label AP2P E2E v1 protocol, built directly on
`ap2p-core` (`#![forbid(unsafe_code)]`).

## Highlights

- **White-label only:** callers must supply an explicit `NamespaceConfig`.
- **Hybrid post-quantum E2E:** `X25519 + ML-KEM-1024` key agreement, `Ed25519 + ML-DSA-65` signatures, 60-digit safety numbers, `Room`, `Session`, and `MailboxClient`.
- **Private by default:** `IpPrivacy::TrustedDirect` with default-deny `allows_direct`, plus `TurnOnly` and `WsOnly`.
- **Proxy support for `ws_only`:** SOCKS5 (RFC 1928 domain-name `ATYP=0x03`) and HTTP `CONNECT` via `ProxyConfig`.
- **Anti-rollback custody:** `KeyfileCustody` enforces `0600` Unix keyfile permissions and atomic `export_sealed` / `import_sealed` persistence with `SealedStateGuard`.
- **Pluggable WebRTC:** implement `RtcBackend` (or use `LoopbackRtcRegistry` in tests).
- **Multi-home striping & failover:** configure `1..N` `RoomEndpoint`, `MailboxEndpoint`, or `PinEndpoint` entries (plus `encode_multi_invite_fragment` / `parse_multi_invite_fragment`) for automatic failover and AEAD-verified deduplication across independent operators.
- **Encrypted blobs & CAR/CID pinning:** `PinClient` encrypts chunks client-side with a Merkle tree, uses single-shot CARv1 (`<= 64 MiB`) on fast links, and falls back to resumable block-by-block transfers with atomic `POST /pins/v1/pins/<cid>` commits (`<= 256 MiB`). Also provides `PinBlobStore` and DataChannel `BlobSender` / `BlobReceiver`.
- **CRDT sync (`AP2C` v1):** `CrdtSync`, `CrdtDocument`, `BlobStore`, and `LwwMapCrdt` bind local-first documents to `Room` and `MailboxClient` with optional blob offload and segmented snapshot fallback.
- **Opt-in cover traffic:** `CoverTrafficConfig` (`CoverSchedule::Steady` or `Poisson`) emits padded AEAD-encrypted chaff frames driven by room ticks.
- **Multi-device delegation & revocation:** root `HybridIdentity` signs `DelegationCert`s from `DeviceLinkRequest`s (verified with `pairing_safety_number`) and propagates monotonic `RevocationTombstone`s via `RevocationStore`.
- **Post-quantum E2E media (`SFrame`):** RFC 9605 `AES_256_GCM_SHA512_128` frame encryption bound to verified room sender keys via `MediaEpochKey`, `SFrameSender`, `SFrameReceiver`, `FrameEncryptor`, and `FrameDecryptor`.
- **Full SDK parity:** pairwise unicast (`send_json_to` / `send_binary_to` / `send_blob`), raw key-seed import (`HybridIdentity::from_key_seeds`), verified peer keys and transport status (`peer_public_keys`, `peer_identity`, `peer_transport`), auto-reconnect with `wake()` and `RelayError`, persistent mailbox cursors / `poll_messages` / paged `replay` / shared `OpenMintMailboxTokenProvider`, `64 MiB` default stream ceiling, and `TurnCredentialsProvider`.

## Verification

```sh
cargo test --workspace
```
