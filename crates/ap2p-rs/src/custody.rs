use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use ap2p_core::derivations::to_hex;
use ap2p_core::{CoreError, NamespaceConfig, SealedStateGuard, Session};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::rng::OsRng;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

#[derive(Serialize, Deserialize)]
struct PersistedRecord {
    generation: u64,
    save_token_b64: String,
    blob_b64: String,
}

/// File-backed `0600` custody helper enforcing `export_sealed` / `import_sealed`
/// anti-rollback persistence and atomic save-before-send writes.
pub struct KeyfileCustody {
    dir: PathBuf,
    storage_key: Zeroizing<[u8; 32]>,
    revocations: Option<std::sync::Arc<std::sync::Mutex<ap2p_core::RevocationStore>>>,
}

impl std::fmt::Debug for KeyfileCustody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyfileCustody")
            .field("dir", &self.dir)
            .field("storage_key", &"<redacted>")
            .finish()
    }
}

impl KeyfileCustody {
    /// Opens (or initializes) a custody directory with a `0600` 32-byte keyfile.
    /// On Unix, refuses any existing keyfile readable by group or others.
    pub fn open(dir: impl Into<PathBuf>, cfg: &NamespaceConfig) -> io::Result<Self> {
        let dir = dir.into();
        #[cfg(unix)]
        {
            if dir.exists() {
                let dmeta = fs::symlink_metadata(&dir)?;
                if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "custody directory must be a real directory, not a symlink",
                    ));
                }
            } else {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&dir)?;
            }
            let dmode = fs::symlink_metadata(&dir)?.permissions().mode() & 0o777;
            if dmode & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("custody directory permissions {dmode:o} are too permissive (expected 0700)"),
                ));
            }
        }
        #[cfg(not(unix))]
        fs::create_dir_all(&dir)?;

        let key_hash = to_hex(&Sha256::digest(cfg.storage_prefix().as_bytes()));
        let key_path = dir.join(format!("{key_hash}.key"));
        let key = if key_path.exists() {
            #[cfg(unix)]
            {
                let meta = fs::symlink_metadata(&key_path)?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "keyfile must be a regular file, not a symlink",
                    ));
                }
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("keyfile permissions {mode:o} are too permissive (expected 0600)"),
                    ));
                }
            }
            let bytes = Zeroizing::new(fs::read(&key_path)?);
            let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "keyfile must be 32 bytes")
            })?;
            Zeroizing::new(arr)
        } else {
            let mut key = Zeroizing::new([0u8; 32]);
            getrandom::getrandom(&mut key[..])
                .map_err(|e| io::Error::other(format!("rng failed: {e}")))?;
            write_private_atomic(&key_path, &key[..])?;
            key
        };
        Ok(Self {
            dir,
            storage_key: key,
            revocations: None,
        })
    }

    /// Attaches a shared `RevocationStore` consulted automatically by `load_session`
    /// and `seal_and_save`.
    pub fn with_revocations(
        mut self,
        revocations: std::sync::Arc<std::sync::Mutex<ap2p_core::RevocationStore>>,
    ) -> Self {
        self.revocations = Some(revocations);
        self
    }

    fn record_path(&self, session_id: &str) -> PathBuf {
        let digest = Sha256::digest(session_id.as_bytes());
        self.dir.join(format!("{}.sealed", to_hex(&digest)))
    }

    /// Exports and atomically persists `session` before transmitting any outbound message.
    pub fn save_session(
        &self,
        session_id: &str,
        session: &Session,
        guard: &mut SealedStateGuard,
    ) -> Result<(), CoreError> {
        if let Some(existing_slot) = guard.slot() {
            if existing_slot != session_id {
                return Err(CoreError::SealedStateRejected("guard slot mismatch"));
            }
        } else {
            *guard = guard.clone().with_slot(session_id);
        }
        let mut rng = OsRng;
        let (blob, generation, save_token) =
            session.export_sealed(&self.storage_key, guard, &mut rng)?;
        let rec = PersistedRecord {
            generation,
            save_token_b64: STANDARD.encode(save_token),
            blob_b64: STANDARD.encode(blob),
        };
        let bytes = Zeroizing::new(
            serde_json::to_vec(&rec).map_err(|_| CoreError::CryptoFailure("serialize record"))?,
        );
        write_private_atomic(&self.record_path(session_id), &bytes)
            .map_err(|_| CoreError::CryptoFailure("persist sealed session failed"))
    }

    /// Loads a sealed session, rejecting rollbacks below `expected` and cross-slot swaps,
    /// and enforcing wall-clock delegation validity.
    pub fn load_session(
        &self,
        session_id: &str,
        cfg: &NamespaceConfig,
        expected: &SealedStateGuard,
    ) -> Result<(Session, SealedStateGuard), CoreError> {
        if let Some(ref store_arc) = self.revocations {
            let guard = store_arc.lock().unwrap_or_else(|e| e.into_inner());
            self.load_session_with_revocations(session_id, cfg, expected, Some(&guard))
        } else {
            self.load_session_with_revocations(session_id, cfg, expected, None)
        }
    }

    /// Loads a sealed session, rejecting rollbacks below `expected`, cross-slot swaps,
    /// expired delegations, and delegations revoked in `revocations`.
    pub fn load_session_with_revocations(
        &self,
        session_id: &str,
        cfg: &NamespaceConfig,
        expected: &SealedStateGuard,
        revocations: Option<&ap2p_core::RevocationStore>,
    ) -> Result<(Session, SealedStateGuard), CoreError> {
        if let Some(existing_slot) = expected.slot() {
            if existing_slot != session_id {
                return Err(CoreError::SealedStateRejected("guard slot mismatch"));
            }
        }
        let slot_guard = expected.clone().with_slot(session_id);
        let path = self.record_path(session_id);
        #[cfg(unix)]
        {
            let meta = fs::symlink_metadata(&path)
                .map_err(|_| CoreError::SealedStateRejected("missing session record"))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CoreError::SealedStateRejected(
                    "session record is not a regular file",
                ));
            }
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(CoreError::SealedStateRejected(
                    "session record permissions too permissive",
                ));
            }
        }
        let bytes = fs::read(&path)
            .map_err(|_| CoreError::SealedStateRejected("missing session record"))?;
        let rec: PersistedRecord = serde_json::from_slice(&bytes)
            .map_err(|_| CoreError::SealedStateRejected("corrupt session record"))?;
        let blob = STANDARD
            .decode(&rec.blob_b64)
            .map_err(|_| CoreError::SealedStateRejected("corrupt blob encoding"))?;
        crate::import_sealed_session(cfg, &self.storage_key, &blob, &slot_guard, revocations)
    }

    /// Save-before-send helper: seals `plaintext` (enforcing wall-clock delegation validity),
    /// persists the updated session state to disk atomically **first**, and returns the
    /// envelope only if persistence succeeds.
    pub fn seal_and_save(
        &self,
        session_id: &str,
        session: &mut Session,
        guard: &mut SealedStateGuard,
        their_bundle_for_pretag: Option<(&ap2p_core::PublicBundle, &str)>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        if let Some(ref store_arc) = self.revocations {
            let rev = store_arc.lock().unwrap_or_else(|e| e.into_inner());
            self.seal_and_save_with_revocations(
                session_id,
                session,
                guard,
                their_bundle_for_pretag,
                plaintext,
                Some(&rev),
            )
        } else {
            self.seal_and_save_with_revocations(
                session_id,
                session,
                guard,
                their_bundle_for_pretag,
                plaintext,
                None,
            )
        }
    }

    /// Save-before-send helper enforcing both wall-clock delegation validity and `revocations`.
    pub fn seal_and_save_with_revocations(
        &self,
        session_id: &str,
        session: &mut Session,
        guard: &mut SealedStateGuard,
        their_bundle_for_pretag: Option<(&ap2p_core::PublicBundle, &str)>,
        plaintext: &[u8],
        revocations: Option<&ap2p_core::RevocationStore>,
    ) -> Result<Vec<u8>, CoreError> {
        let env = crate::seal_session(session, their_bundle_for_pretag, plaintext, revocations)?;
        self.save_session(session_id, session, guard)?;
        Ok(env)
    }

    /// Returns the raw sealed blob bytes (for negative anti-rollback tests).
    #[doc(hidden)]
    pub fn read_raw_blob(&self, session_id: &str) -> io::Result<Vec<u8>> {
        let bytes = fs::read(self.record_path(session_id))?;
        let rec: PersistedRecord = serde_json::from_slice(&bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        STANDARD
            .decode(&rec.blob_b64)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Writes raw sealed blob bytes directly (for simulating rollback attacks in tests).
    #[doc(hidden)]
    pub fn overwrite_raw_blob(&self, session_id: &str, blob: &[u8]) -> io::Result<()> {
        let rec = PersistedRecord {
            generation: 0,
            save_token_b64: String::new(),
            blob_b64: STANDARD.encode(blob),
        };
        let bytes = serde_json::to_vec(&rec).map_err(io::Error::other)?;
        write_private_atomic(&self.record_path(session_id), &bytes)
    }
}

fn write_private_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut rand_bytes = [0u8; 16];
    getrandom::getrandom(&mut rand_bytes)
        .map_err(|e| io::Error::other(format!("rng failed: {e}")))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("record");
    let tmp = parent.join(format!(".{name}.{}.tmp", to_hex(&rand_bytes)));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(&tmp)?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
        return write_res;
    }
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}
