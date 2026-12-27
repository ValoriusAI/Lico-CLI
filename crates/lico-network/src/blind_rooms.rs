//! Layer 2 multi-party blind-room sync (`cordinary.room.v1`) and end-side
//! encrypted snapshot compaction for Lico conversations and Prism workcards.
//!
//! Composes:
//! - Layer 1 pure crypto & `Pactium` light-client verification from
//!   [`lico_custody::domain::blind_room_crypto`];
//! - Layer 2 async WebSocket carrier (`BlindRoomClient`) & compactor
//!   (`BlindRoomCompactor`) from `cordinary-client`.
//!
//! All state lives under `<data_home>/client-state/blind-rooms/` (`0700` dir,
//! `0600` files) and never touches `~/.lico-up` or `~/.lico` when `data_home`
//! is isolated.

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD as BASE64URL};
use cordinary::blind_room::{
    EventDisclosureGrant, SealedRoomEvent, SealedRoomSnapshot, open_room_event, open_room_snapshot,
};
use cordinary::pactium::{
    EpochTransitionPayload, EpochTransitionQuorumPolicy, EpochTransitionQuorumSigner,
    RoomConfigPayload, SnapshotApplyStatus, SnapshotConsistencyProof, SnapshotEpochPolicy,
    compute_dag_event_hash, encode_hex, hash_write_token_key, parse_snapshot_proof_with_chain,
    sign_epoch_transition_envelope, sign_room_config_envelope, verify_epoch_transition_envelope,
    verify_snapshot_compacted_anchors_with_epoch_policy,
    verify_snapshot_header_chain_with_epoch_policy,
};
use cordinary_client::room::{
    BlindRoomClient, BlindRoomCompactor, RoomError, RoomInboundEvent, RoomInboundSnapshot,
    RoomTransportConfig,
};
use fs2::FileExt as _;
use lico_custody::domain::blind_room_crypto::{
    BlindRoomEpochState, BlindRoomMemberKey, BlindRoomMemberRole, BlindRoomWrappedEpochKey,
    EndpointPqIdentity, QuorumMember, QuorumPolicy, QuorumReceipt, QuorumSignature,
    create_room_genesis, disclose_event_to_summoned_agent, join_room_epoch,
    open_disclosed_event_as_agent, open_local_custody_blob, rewrap_epoch_key_for_recipient,
    rotate_room_epoch, seal_event, seal_local_custody_blob, verify_hitl_quorum,
};
use lico_foundation::platform::file_security::{
    atomic_write_private_text, ensure_private_dir as foundation_ensure_private_dir,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use zeroize::Zeroize;

const BLIND_ROOMS_DIR: &str = "client-state/blind-rooms";
const IDENTITY_FILE: &str = "identity.json";
const CUSTODY_KEY_FILE: &str = ".custody.key";
const ROOMS_SUBDIR: &str = "rooms";
const EPOCH_TRANSITION_EVENT_KIND: &str = "lico.blind_room.epoch_transition.v1";
const PLAN_LINKS_EVENT_KIND: &str = "lico.blind_room.plan_links.v1";

/// Directory holding all blind-room state for one Lico data home.
pub fn blind_rooms_dir(data_home: &Path) -> PathBuf {
    data_home.join(BLIND_ROOMS_DIR)
}

fn data_home() -> Result<PathBuf> {
    lico_foundation::platform::paths::portable_data_dir()
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    foundation_ensure_private_dir(dir)
}

fn write_private_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let text = serde_json::to_string_pretty(value)?;
    atomic_write_private_text(path, &text)
        .map_err(|e| anyhow!("blind_room_private_write_failed: {e}"))?;
    Ok(())
}

/// Encrypted local custody envelope sealed under the per-data-home custody key
/// via `lico-custody` (HKDF-SHA256 + ChaCha20-Poly1305).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealedCustodyEnvelope {
    schema_version: u32,
    nonce_hex: String,
    ciphertext_b64: String,
}

fn load_or_create_custody_key(data_home: &Path) -> Result<[u8; 32]> {
    let root = blind_rooms_dir(data_home);
    ensure_private_dir(&root)?;
    let path = root.join(CUSTODY_KEY_FILE);
    if path.is_file() {
        let raw = fs::read_to_string(&path).context("blind_room_custody_key_read_failed")?;
        return decode_hex_fixed::<32>(raw.trim(), "custodyKeyHex");
    }
    let mut key = random_bytes::<32>();
    let hex_key = encode_hex(&key);
    atomic_write_private_text(&path, &hex_key)
        .map_err(|e| anyhow!("blind_room_custody_key_write_failed: {e}"))?;
    // Re-read in case of benign race with another thread/process.
    if let Ok(raw) = fs::read_to_string(&path)
        && let Ok(parsed) = decode_hex_fixed::<32>(raw.trim(), "custodyKeyHex")
    {
        key.zeroize();
        return Ok(parsed);
    }
    Ok(key)
}

fn seal_custody_json<T: Serialize>(
    data_home: &Path,
    context: &str,
    value: &T,
) -> Result<SealedCustodyEnvelope> {
    let mut master = load_or_create_custody_key(data_home)?;
    let mut plaintext = serde_json::to_vec(value)?;
    let sealed_res = seal_local_custody_blob(&master, context.as_bytes(), &plaintext);
    master.zeroize();
    plaintext.zeroize();
    let (nonce, ciphertext) = sealed_res?;
    Ok(SealedCustodyEnvelope {
        schema_version: 2,
        nonce_hex: encode_hex(&nonce),
        ciphertext_b64: BASE64.encode(&ciphertext),
    })
}

fn open_custody_json<T: serde::de::DeserializeOwned>(
    data_home: &Path,
    context: &str,
    envelope: &SealedCustodyEnvelope,
) -> Result<T> {
    ensure!(
        envelope.schema_version == 2,
        "blind_room_custody_schema_unsupported"
    );
    let mut master = load_or_create_custody_key(data_home)?;
    let nonce = decode_hex_fixed::<12>(&envelope.nonce_hex, "custodyNonceHex")?;
    let ciphertext = BASE64
        .decode(&envelope.ciphertext_b64)
        .context("blind_room_custody_ciphertext_invalid")?;
    let open_res = open_local_custody_blob(&master, context.as_bytes(), &nonce, &ciphertext);
    master.zeroize();
    let mut plaintext = open_res?;
    let parsed = serde_json::from_slice::<T>(&plaintext).context("blind_room_custody_json_invalid");
    plaintext.zeroize();
    parsed
}

/// Exclusive per-room lock combining an in-process mutex with a cross-process
/// `flock` lockfile so concurrent same-room mutations never clobber each other.
struct RoomLockGuard {
    _file: File,
    _guard: std::sync::MutexGuard<'static, ()>,
}

fn in_process_room_mutex(key: &Path) -> &'static Mutex<()> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, &'static Mutex<()>>>> = OnceLock::new();
    let table = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = table.lock().unwrap_or_else(|p| p.into_inner());
    guard
        .entry(key.to_path_buf())
        .or_insert_with(|| Box::leak(Box::new(Mutex::new(()))))
}

fn lock_room(data_home: &Path, room_id_hex: &str) -> Result<RoomLockGuard> {
    let _ = decode_hex_fixed::<32>(room_id_hex, "roomId")?;
    let rooms_dir = blind_rooms_dir(data_home).join(ROOMS_SUBDIR);
    ensure_private_dir(&rooms_dir)?;
    let lock_path = rooms_dir.join(format!("{}.lock", room_id_hex.trim().to_ascii_lowercase()));
    let mutex_static = in_process_room_mutex(&lock_path);
    let mem_guard = mutex_static.lock().unwrap_or_else(|p| p.into_inner());
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
    }
    file.lock_exclusive().context("blind_room_lock_failed")?;
    Ok(RoomLockGuard {
        _file: file,
        _guard: mem_guard,
    })
}

fn decode_hex_fixed<const N: usize>(hex_str: &str, field: &str) -> Result<[u8; N]> {
    let trimmed = hex_str.trim();
    ensure!(
        trimmed.len() == N * 2,
        "blind_room_invalid_hex: {field} must be {} hex chars",
        N * 2
    );
    let mut out = [0_u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = &trimmed[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|_| anyhow!("blind_room_invalid_hex: invalid hex in {field}"))?;
    }
    Ok(out)
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0_u8; N];
    OsRng.fill_bytes(&mut buf);
    buf
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn build_tokio_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("blind_room_tokio_runtime_failed")
}

// ============================================================================
// Persisted Records
// ============================================================================

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedIdentity {
    x25519_secret_hex: String,
    ml_kem_768_seed_b64: String,
    ml_dsa_87_seed_hex: String,
}

impl PersistedIdentity {
    fn from_identity(identity: &EndpointPqIdentity) -> Self {
        Self {
            x25519_secret_hex: encode_hex(identity.x25519_secret()),
            ml_kem_768_seed_b64: BASE64.encode(identity.ml_kem_768_seed()),
            ml_dsa_87_seed_hex: encode_hex(identity.ml_dsa_87_seed()),
        }
    }

    fn to_identity(&self) -> Result<EndpointPqIdentity> {
        let x25519_secret = decode_hex_fixed::<32>(&self.x25519_secret_hex, "x25519SecretHex")?;
        let kem_vec = BASE64
            .decode(&self.ml_kem_768_seed_b64)
            .context("blind_room_kem_seed_corrupt")?;
        let ml_kem_768_seed: [u8; 64] = kem_vec
            .try_into()
            .map_err(|_| anyhow!("blind_room_kem_seed_len_invalid"))?;
        let ml_dsa_87_seed = decode_hex_fixed::<32>(&self.ml_dsa_87_seed_hex, "mlDsa87SeedHex")?;
        Ok(EndpointPqIdentity::from_secrets(
            x25519_secret,
            ml_kem_768_seed,
            ml_dsa_87_seed,
        ))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedHistoricalEpoch {
    members: Vec<MemberDescriptor>,
    wrapped_epoch_key: WrappedEpochKeyWire,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quorum_policy: Option<EpochTransitionQuorumPolicy>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PendingEpochTransition {
    prev_epoch: u64,
    next_epoch: u64,
    envelope_json: Value,
    transition_payload: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    station_url: Option<String>,
    #[serde(default)]
    bundle_appended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bundle_payload_cid_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bundle_sealed_event_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bundle_sealed_event_id_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bundle_parent_hashes_hex: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bundle_base_state_root_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bundle_event_hash_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bundle_state_root_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_members: Option<Vec<MemberDescriptor>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_self_wrapped_epoch_key: Option<WrappedEpochKeyWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_quorum_policy: Option<EpochTransitionQuorumPolicy>,
}

impl PendingEpochTransition {
    fn bundle_appended_for_station(&self, station_identity: &str) -> bool {
        self.bundle_appended
            && self
                .station_url
                .as_deref()
                .is_some_and(|s| normalized_station_identity(s) == station_identity)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberDescriptor {
    pub endpoint_id_hex: String,
    #[serde(default = "default_member_role")]
    pub role: String,
    #[serde(default = "default_member_kind")]
    pub member_kind: String,
    #[serde(default)]
    pub key_id: Option<String>,
    pub x25519_public_hex: String,
    pub ml_kem_768_public_b64: String,
    pub ml_dsa_87_public_b64: String,
}

fn default_member_role() -> String {
    "member".to_owned()
}

fn default_member_kind() -> String {
    "human".to_owned()
}

impl MemberDescriptor {
    pub fn from_identity(
        identity: &EndpointPqIdentity,
        role: BlindRoomMemberRole,
        member_kind: &str,
        key_id: Option<String>,
    ) -> Self {
        Self {
            endpoint_id_hex: identity.endpoint_id_hex(),
            role: match role {
                BlindRoomMemberRole::StateAuthority => "state_authority".to_owned(),
                BlindRoomMemberRole::Member => "member".to_owned(),
            },
            member_kind: member_kind.to_owned(),
            key_id,
            x25519_public_hex: encode_hex(&identity.x25519_public),
            ml_kem_768_public_b64: BASE64.encode(&identity.ml_kem_768_public),
            ml_dsa_87_public_b64: BASE64.encode(&identity.ml_dsa_87_public),
        }
    }

    pub fn to_room_member_key(&self) -> Result<BlindRoomMemberKey> {
        let role = match self.role.as_str() {
            "state_authority" | "owner" | "authority" => BlindRoomMemberRole::StateAuthority,
            _ => BlindRoomMemberRole::Member,
        };
        Ok(BlindRoomMemberKey {
            endpoint_id: decode_hex_fixed::<32>(&self.endpoint_id_hex, "endpointIdHex")?,
            role,
            x25519_public: decode_hex_fixed::<32>(&self.x25519_public_hex, "x25519PublicHex")?,
            ml_kem_768_public: BASE64
                .decode(&self.ml_kem_768_public_b64)
                .context("blind_room_invalid_ml_kem_public")?,
            ml_dsa_87_public: BASE64
                .decode(&self.ml_dsa_87_public_b64)
                .context("blind_room_invalid_ml_dsa_public")?,
        })
    }

    pub fn to_quorum_member(&self) -> Result<QuorumMember> {
        Ok(QuorumMember {
            key_id: self
                .key_id
                .clone()
                .unwrap_or_else(|| self.endpoint_id_hex.clone()),
            role: self.role.clone(),
            ml_dsa_87_public_key: BASE64
                .decode(&self.ml_dsa_87_public_b64)
                .context("blind_room_invalid_ml_dsa_public")?,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WrappedEpochKeyWire {
    pub recipient_endpoint_hex: String,
    pub sender_x25519_public_hex: String,
    pub ml_kem_ciphertext_b64: String,
    pub nonce_hex: String,
    pub wrapped_epoch_secret_b64: String,
}

impl WrappedEpochKeyWire {
    fn from_core(wrapped: &BlindRoomWrappedEpochKey) -> Self {
        Self {
            recipient_endpoint_hex: encode_hex(&wrapped.recipient_endpoint),
            sender_x25519_public_hex: encode_hex(&wrapped.sender_x25519_public),
            ml_kem_ciphertext_b64: BASE64.encode(&wrapped.ml_kem_ciphertext),
            nonce_hex: encode_hex(&wrapped.nonce),
            wrapped_epoch_secret_b64: BASE64.encode(&wrapped.wrapped_epoch_secret),
        }
    }

    fn to_core(&self) -> Result<BlindRoomWrappedEpochKey> {
        Ok(BlindRoomWrappedEpochKey {
            recipient_endpoint: decode_hex_fixed::<32>(
                &self.recipient_endpoint_hex,
                "recipientEndpointHex",
            )?,
            sender_x25519_public: decode_hex_fixed::<32>(
                &self.sender_x25519_public_hex,
                "senderX25519PublicHex",
            )?,
            ml_kem_ciphertext: BASE64
                .decode(&self.ml_kem_ciphertext_b64)
                .context("blind_room_invalid_ml_kem_ciphertext")?,
            nonce: decode_hex_fixed::<12>(&self.nonce_hex, "nonceHex")?,
            wrapped_epoch_secret: BASE64
                .decode(&self.wrapped_epoch_secret_b64)
                .context("blind_room_invalid_wrapped_epoch_secret")?,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedEventRecord {
    event_id_hex: String,
    event_hash_hex: String,
    epoch: u64,
    sequence: u64,
    parent_hashes_hex: Vec<String>,
    payload_cid_hex: String,
    state_root_hex: String,
    sealed_event_b64: String,
    plaintext_utf8: String,
    #[serde(default)]
    undisclosed: bool,
    #[serde(default)]
    synced_to_station: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedSnapshotRecord {
    snapshot_id_hex: String,
    epoch: u64,
    prev_state_root_hex: String,
    delta_merkle_root_hex: String,
    next_state_root_hex: String,
    snapshot_cid_hex: String,
    folded_event_count: u64,
    sealed_snapshot_b64: String,
    proof: SnapshotConsistencyProof,
    plaintext_utf8: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    compacted_parent_hashes_hex: Vec<String>,
    #[serde(default)]
    synced_to_station: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedRoom {
    room_id_hex: String,
    #[serde(default)]
    conversation_id: Option<String>,
    epoch: u64,
    #[serde(default)]
    station_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bearer_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bearer_token_sealed: Option<SealedCustodyEnvelope>,
    #[serde(default)]
    station_configured: bool,
    #[serde(default)]
    allow_insecure_loopback: bool,
    #[serde(default)]
    extra_roots: Vec<PathBuf>,
    #[serde(default = "default_quorum_threshold")]
    quorum_threshold: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quorum_policy: Option<EpochTransitionQuorumPolicy>,
    members: Vec<MemberDescriptor>,
    self_wrapped_epoch_key: WrappedEpochKeyWire,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seat_identity_sealed: Option<SealedCustodyEnvelope>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    historical_epoch_keys: BTreeMap<u64, PersistedHistoricalEpoch>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    historical_quorum_policies: BTreeMap<u64, EpochTransitionQuorumPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_epoch_transition: Option<PendingEpochTransition>,
    initial_state_root_hex: String,
    current_state_root_hex: String,
    head_hashes_hex: Vec<String>,
    last_sequence: u64,
    pending_delta_cids_hex: Vec<String>,
    events: Vec<PersistedEventRecord>,
    snapshots: Vec<PersistedSnapshotRecord>,
}

fn default_quorum_threshold() -> usize {
    1
}

fn identity_custody_context() -> &'static str {
    "lico.blind_room.identity.v2"
}

fn room_seat_custody_context(room_id_hex: &str) -> String {
    format!("lico.blind_room.seat.v2:{room_id_hex}")
}

fn room_bearer_custody_context(room_id_hex: &str) -> String {
    format!("lico.blind_room.bearer.v2:{room_id_hex}")
}

fn seal_bearer_token(
    data_home: &Path,
    room_id_hex: &str,
    token: Option<String>,
) -> Result<Option<SealedCustodyEnvelope>> {
    match token.filter(|s| !s.trim().is_empty()) {
        Some(t) => Ok(Some(seal_custody_json(
            data_home,
            &room_bearer_custody_context(room_id_hex),
            &t,
        )?)),
        None => Ok(None),
    }
}

fn resolve_room_bearer_token(data_home: &Path, room: &PersistedRoom) -> Result<Option<String>> {
    if let Some(ref sealed) = room.bearer_token_sealed {
        let token: String = open_custody_json(
            data_home,
            &room_bearer_custody_context(&room.room_id_hex),
            sealed,
        )?;
        return Ok(Some(token));
    }
    Ok(room.bearer_token.clone())
}

fn load_or_create_identity(data_home: &Path) -> Result<EndpointPqIdentity> {
    let root = blind_rooms_dir(data_home);
    ensure_private_dir(&root)?;
    let path = root.join(IDENTITY_FILE);
    if path.is_file() {
        let raw = fs::read(&path)?;
        if let Ok(sealed) = serde_json::from_slice::<SealedCustodyEnvelope>(&raw)
            && sealed.schema_version == 2
        {
            let persisted: PersistedIdentity =
                open_custody_json(data_home, identity_custody_context(), &sealed)?;
            return persisted.to_identity();
        }
        // Backward-compatible read migration for legacy plaintext identity.json fixtures.
        let persisted: PersistedIdentity =
            serde_json::from_slice(&raw).context("blind_room_identity_corrupt")?;
        let identity = persisted.to_identity()?;
        if let Ok(sealed) = seal_custody_json(data_home, identity_custody_context(), &persisted) {
            let _ = write_private_json(&path, &sealed);
        }
        return Ok(identity);
    }
    let identity = EndpointPqIdentity::generate();
    let persisted = PersistedIdentity::from_identity(&identity);
    let sealed = seal_custody_json(data_home, identity_custody_context(), &persisted)?;
    write_private_json(&path, &sealed)?;
    Ok(identity)
}

fn load_room_identity(data_home: &Path, room: &PersistedRoom) -> Result<EndpointPqIdentity> {
    if let Some(ref sealed) = room.seat_identity_sealed {
        let persisted: PersistedIdentity = open_custody_json(
            data_home,
            &room_seat_custody_context(&room.room_id_hex),
            sealed,
        )?;
        return persisted.to_identity();
    }
    load_or_create_identity(data_home)
}

fn room_file_path(data_home: &Path, room_id_hex: &str) -> Result<PathBuf> {
    let _ = decode_hex_fixed::<32>(room_id_hex, "roomId")?;
    Ok(blind_rooms_dir(data_home)
        .join(ROOMS_SUBDIR)
        .join(format!("{}.json", room_id_hex.trim().to_ascii_lowercase())))
}

fn load_room(data_home: &Path, room_id_hex: &str) -> Result<PersistedRoom> {
    let path = room_file_path(data_home, room_id_hex)?;
    if !path.is_file() {
        bail!("blind_room_not_found: {room_id_hex}");
    }
    let raw = fs::read(&path)?;
    serde_json::from_slice(&raw).context("blind_room_state_corrupt")
}

fn save_room(data_home: &Path, room: &PersistedRoom) -> Result<()> {
    let path = room_file_path(data_home, &room.room_id_hex)?;
    write_private_json(&path, room)
}

fn reconstruct_epoch_state(
    room: &PersistedRoom,
    identity: &EndpointPqIdentity,
) -> Result<BlindRoomEpochState> {
    let room_id = decode_hex_fixed::<32>(&room.room_id_hex, "roomId")?;
    let members = room
        .members
        .iter()
        .map(MemberDescriptor::to_room_member_key)
        .collect::<Result<Vec<_>>>()?;
    let wrapped = room.self_wrapped_epoch_key.to_core()?;
    join_room_epoch(room_id, room.epoch, members, identity, &wrapped)
}

fn reconstruct_historical_epoch_states(
    room: &PersistedRoom,
    identity: &EndpointPqIdentity,
) -> BTreeMap<u64, BlindRoomEpochState> {
    let Ok(room_id) = decode_hex_fixed::<32>(&room.room_id_hex, "roomId") else {
        return BTreeMap::new();
    };
    let mut map = BTreeMap::new();
    for (&epoch, entry) in &room.historical_epoch_keys {
        if let Ok(members) = entry
            .members
            .iter()
            .map(MemberDescriptor::to_room_member_key)
            .collect::<Result<Vec<_>>>()
            && let Ok(wrapped) = entry.wrapped_epoch_key.to_core()
            && let Ok(state) = join_room_epoch(room_id, epoch, members, identity, &wrapped)
        {
            map.insert(epoch, state);
        }
    }
    map
}

fn record_current_epoch_in_history(room: &mut PersistedRoom) {
    let policy = room.quorum_policy.clone();
    if let Some(ref pol) = policy {
        room.historical_quorum_policies
            .entry(room.epoch)
            .or_insert_with(|| pol.clone());
    }
    room.historical_epoch_keys
        .entry(room.epoch)
        .or_insert_with(|| PersistedHistoricalEpoch {
            members: room.members.clone(),
            wrapped_epoch_key: room.self_wrapped_epoch_key.clone(),
            quorum_policy: policy,
        });
}

enum AdmittedRoomEvent {
    Opened(Vec<u8>),
    PriorEpochSealed,
}

fn admit_event_for_compactor(
    compactor: &mut BlindRoomCompactor,
    historical_epochs: &BTreeMap<u64, BlindRoomEpochState>,
    event_hash: [u8; 32],
    sequence: u64,
    sealed: &SealedRoomEvent,
    claimed_state_root: [u8; 32],
    enforce_event_hash: bool,
) -> Result<AdmittedRoomEvent> {
    ensure!(
        sealed.room_id == compactor.epoch_state().room_id,
        "blind_room_event_room_id_mismatch"
    );
    match compactor.admit_and_open_event(
        event_hash,
        sequence,
        sealed,
        claimed_state_root,
        enforce_event_hash,
    ) {
        Ok(plaintext) => Ok(AdmittedRoomEvent::Opened(plaintext)),
        Err(RoomError::Crypto(_)) if sealed.epoch < compactor.epoch_state().epoch => {
            // `BlindRoomCompactor::admit_and_open_event` already verified Hash-DAG
            // parent linkage and fork-freedom before attempting decryption. If this
            // device holds the historical epoch key (e.g. same-owner multi-device
            // `includeHistory: true`), decrypt using that historical epoch state!
            if let Some(hist_state) = historical_epochs.get(&sealed.epoch)
                && let Ok(plaintext) = open_room_event(hist_state, sealed)
            {
                return Ok(AdmittedRoomEvent::Opened(plaintext));
            }
            Ok(AdmittedRoomEvent::PriorEpochSealed)
        }
        Err(err) => Err(anyhow!("{err}")),
    }
}

fn compute_key_bundle_cid(
    room_id_hex: &str,
    prev_epoch: u64,
    next_epoch: u64,
    members: &[MemberDescriptor],
    wrapped_keys: &[WrappedEpochKeyWire],
) -> Result<String> {
    use sha2::{Digest, Sha256};
    let canonical = serde_json::to_vec(&json!({
        "roomId": room_id_hex,
        "prevEpoch": prev_epoch,
        "nextEpoch": next_epoch,
        "members": members,
        "wrappedKeys": wrapped_keys,
    }))?;
    let digest = Sha256::digest(&canonical);
    Ok(format!("cid:sha256:{}", encode_hex(&digest)))
}

fn build_authority_key_map(policy: &EpochTransitionQuorumPolicy) -> BTreeMap<String, Vec<u8>> {
    let mut key_map = BTreeMap::new();
    for signer in &policy.eligible_signers {
        if let Ok(pk) = cordinary::pactium::decode_hex(&signer.pubkey_hex)
            && !pk.is_empty()
        {
            key_map.insert(signer.key_id.clone(), pk);
        }
    }
    key_map
}

fn validate_quorum_policy_structure(policy: &EpochTransitionQuorumPolicy) -> bool {
    if policy.eligible_signers.is_empty()
        || policy.min_signers == 0
        || policy.min_signers > policy.eligible_signers.len()
    {
        return false;
    }
    let mut seen = std::collections::BTreeSet::new();
    for signer in &policy.eligible_signers {
        let kid = signer.key_id.trim();
        if kid.is_empty() || !seen.insert(kid.to_owned()) {
            return false;
        }
        let Ok(signer_pk) = cordinary::pactium::decode_hex(&signer.pubkey_hex) else {
            return false;
        };
        if signer_pk.is_empty() {
            return false;
        }
    }
    true
}

fn validate_and_match_quorum_policy(
    policy: &EpochTransitionQuorumPolicy,
    members: &[MemberDescriptor],
) -> bool {
    if !validate_quorum_policy_structure(policy) {
        return false;
    }
    for signer in &policy.eligible_signers {
        let kid = signer.key_id.trim();
        let Ok(signer_pk) = cordinary::pactium::decode_hex(&signer.pubkey_hex) else {
            return false;
        };
        let matched = members.iter().any(|m| {
            let member_kid = m.key_id.as_deref().unwrap_or(&m.endpoint_id_hex);
            member_kid == kid
                && BASE64
                    .decode(&m.ml_dsa_87_public_b64)
                    .is_ok_and(|pk| pk == signer_pk)
        });
        if !matched {
            return false;
        }
    }
    true
}

fn effective_quorum_policy(room: &PersistedRoom) -> Result<EpochTransitionQuorumPolicy> {
    let Some(ref policy) = room.quorum_policy else {
        bail!("blind_room_quorum_policy_missing");
    };
    ensure!(
        validate_and_match_quorum_policy(policy, &room.members),
        "blind_room_quorum_policy_invalid"
    );
    Ok(policy.clone())
}

fn effective_epoch_quorum_policy(
    room: &PersistedRoom,
    epoch: u64,
) -> Result<EpochTransitionQuorumPolicy> {
    if epoch == room.epoch {
        return effective_quorum_policy(room);
    }
    if let Some(hist) = room.historical_epoch_keys.get(&epoch) {
        let Some(ref policy) = hist.quorum_policy else {
            bail!("blind_room_historical_quorum_policy_missing: epoch={epoch}");
        };
        ensure!(
            validate_and_match_quorum_policy(policy, &hist.members),
            "blind_room_historical_quorum_policy_invalid: epoch={epoch}"
        );
        return Ok(policy.clone());
    }
    if let Some(policy) = room.historical_quorum_policies.get(&epoch) {
        ensure!(
            validate_quorum_policy_structure(policy),
            "blind_room_historical_quorum_policy_invalid: epoch={epoch}"
        );
        return Ok(policy.clone());
    }
    if epoch > room.epoch {
        bail!(
            "blind_room_future_epoch_policy_unknown: epoch={epoch} roomEpoch={}",
            room.epoch
        );
    }
    bail!(
        "blind_room_historical_epoch_policy_missing: epoch={epoch} roomEpoch={}",
        room.epoch
    )
}

fn try_apply_inband_epoch_transition(
    room: &mut PersistedRoom,
    compactor: &mut BlindRoomCompactor,
    identity: &EndpointPqIdentity,
    historical_epochs: &mut BTreeMap<u64, BlindRoomEpochState>,
    plaintext_utf8: &str,
) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(plaintext_utf8) else {
        return false;
    };
    if val.get("kind").and_then(Value::as_str) != Some(EPOCH_TRANSITION_EVENT_KIND) {
        return false;
    }
    let Some(next_epoch) = val.get("nextEpoch").and_then(Value::as_u64) else {
        return false;
    };
    if next_epoch != room.epoch.saturating_add(1) {
        return false;
    }
    let Some(envelope_json) = val.get("pactiumEnvelope") else {
        // Fail closed: never advance membership or epoch without a verified
        // `pactium.v1.epoch-transition` quorum envelope (`P0-02`).
        return false;
    };
    let Ok(room_id) = decode_hex_fixed::<32>(&room.room_id_hex, "roomId") else {
        return false;
    };

    // Verify `pactium.v1.epoch-transition` envelope strictly against `prevEpoch`'s
    // authoritative `quorum_policy` (`eligibleSigners` + `minSigners`), NOT
    // arbitrary room members or a lowered default threshold (`R4-P0-02`).
    let Ok(prev_policy) = effective_quorum_policy(room) else {
        return false;
    };
    let prev_key_map = build_authority_key_map(&prev_policy);
    if prev_policy.min_signers == 0 || prev_policy.min_signers > prev_key_map.len() {
        return false;
    }
    let resolver = |key_id: &str| prev_key_map.get(key_id).cloned();
    let Ok(verified_payload) = verify_epoch_transition_envelope(
        envelope_json,
        &room_id,
        room.epoch,
        &resolver,
        prev_policy.min_signers,
    ) else {
        return false;
    };

    let Ok(next_members) = serde_json::from_value::<Vec<MemberDescriptor>>(
        val.get("members").cloned().unwrap_or(Value::Null),
    ) else {
        return false;
    };
    let Ok(wrapped_keys) = serde_json::from_value::<Vec<WrappedEpochKeyWire>>(
        val.get("wrappedKeys").cloned().unwrap_or(Value::Null),
    ) else {
        return false;
    };
    // Require non-empty `key_bundle_cid` for all in-band transitions (`R4-P0-02`).
    let Some(ref expected_cid) = verified_payload.key_bundle_cid else {
        return false;
    };
    if expected_cid.trim().is_empty() {
        return false;
    }
    let Ok(computed_cid) = compute_key_bundle_cid(
        &room.room_id_hex,
        room.epoch,
        next_epoch,
        &next_members,
        &wrapped_keys,
    ) else {
        return false;
    };
    if &computed_cid != expected_cid {
        return false;
    }

    // Require and validate `next_quorum_policy` for `nextEpoch` (`R4-P0-02`).
    let Some(next_policy) = verified_payload.next_quorum_policy else {
        return false;
    };
    if !validate_and_match_quorum_policy(&next_policy, &next_members) {
        return false;
    }

    let self_hex = identity.endpoint_id_hex();
    let Some(my_wrapped) = wrapped_keys
        .into_iter()
        .find(|w| w.recipient_endpoint_hex == self_hex)
    else {
        return false;
    };
    let Ok(core_members) = next_members
        .iter()
        .map(MemberDescriptor::to_room_member_key)
        .collect::<Result<Vec<_>>>()
    else {
        return false;
    };
    let Ok(core_wrapped) = my_wrapped.to_core() else {
        return false;
    };
    let Ok(next_state) =
        join_room_epoch(room_id, next_epoch, core_members, identity, &core_wrapped)
    else {
        return false;
    };

    // Bind unwrapped epoch key to the signed envelope's public write-token-key hash
    // and mandatory non-empty `next_tree_root_hex` (`R4-P0-01`, `R4-P0-02`).
    if hash_write_token_key(next_state.write_token_key())
        != verified_payload.next_write_token_key_hash
    {
        return false;
    }
    let Some(ref expected_tree_root) = verified_payload.next_tree_root_hex else {
        return false;
    };
    if expected_tree_root.trim().is_empty()
        || encode_hex(&next_state.tree_root_digest) != *expected_tree_root
    {
        return false;
    }

    record_current_epoch_in_history(room);
    if let Ok(prev_state) = reconstruct_epoch_state(room, identity) {
        historical_epochs.insert(room.epoch, prev_state);
    }
    room.epoch = next_epoch;
    room.members = next_members;
    room.self_wrapped_epoch_key = my_wrapped;
    room.quorum_threshold = next_policy.min_signers;
    room.quorum_policy = Some(next_policy);
    record_current_epoch_in_history(room);
    historical_epochs.insert(next_epoch, next_state.clone());
    compactor.advance_epoch(next_state);
    true
}

fn apply_inbound_room_event(
    room: &mut PersistedRoom,
    compactor: &mut BlindRoomCompactor,
    identity: &EndpointPqIdentity,
    historical_epochs: &mut BTreeMap<u64, BlindRoomEpochState>,
    ev: &RoomInboundEvent,
) -> Result<(Value, bool)> {
    let sealed = SealedRoomEvent::decode(&ev.encrypted_event)
        .map_err(|e| anyhow!("blind_room_remote_event_decode_failed: {e}"))?;
    let mut ev_parents = ev.parent_hashes.clone();
    ev_parents.sort();
    ev_parents.dedup();
    let mut sealed_parents = sealed.parent_hashes.clone();
    sealed_parents.sort();
    sealed_parents.dedup();
    ensure!(
        sealed.room_id == compactor.epoch_state().room_id
            && sealed.epoch == ev.epoch
            && sealed.payload_cid == ev.payload_cid
            && sealed_parents == ev_parents,
        "blind_room_remote_event_header_mismatch"
    );
    let admitted = admit_event_for_compactor(
        compactor,
        historical_epochs,
        ev.event_hash,
        ev.delivery_sequence,
        &sealed,
        ev.state_root,
        false,
    )
    .map_err(|e| anyhow!("blind_room_remote_event_rejected: {e}"))?;
    let ev_hash_hex = encode_hex(&ev.event_hash);
    let payload_cid_hex = encode_hex(&ev.payload_cid);
    let (undisclosed, plaintext_utf8, plaintext_json) = match admitted {
        AdmittedRoomEvent::Opened(plaintext) => {
            let text = String::from_utf8_lossy(&plaintext).into_owned();
            try_apply_inband_epoch_transition(room, compactor, identity, historical_epochs, &text);
            (false, text.clone(), json!(text))
        }
        AdmittedRoomEvent::PriorEpochSealed => (true, String::new(), Value::Null),
    };
    let mut is_new = false;
    if !room.events.iter().any(|e| e.event_hash_hex == ev_hash_hex) {
        room.last_sequence = room.last_sequence.max(ev.delivery_sequence);
        if !undisclosed {
            room.pending_delta_cids_hex.push(payload_cid_hex.clone());
        }
        room.events.push(PersistedEventRecord {
            event_id_hex: encode_hex(&sealed.event_id),
            event_hash_hex: ev_hash_hex.clone(),
            epoch: ev.epoch,
            sequence: ev.delivery_sequence,
            parent_hashes_hex: ev_parents.iter().map(|h| encode_hex(h)).collect(),
            payload_cid_hex: payload_cid_hex.clone(),
            state_root_hex: encode_hex(&ev.state_root),
            sealed_event_b64: BASE64.encode(&ev.encrypted_event),
            plaintext_utf8,
            undisclosed,
            synced_to_station: true,
        });
        is_new = true;
    }
    Ok((
        json!({
            "deliverySequence": ev.delivery_sequence,
            "eventHashHex": ev_hash_hex,
            "payloadCidHex": payload_cid_hex,
            "epoch": ev.epoch,
            "undisclosed": undisclosed,
            "plaintext": plaintext_json,
        }),
        is_new,
    ))
}

fn effective_snapshot_min_signers(room: &PersistedRoom, epoch: u64) -> Result<usize> {
    let policy = effective_epoch_quorum_policy(room, epoch)?;
    ensure!(
        policy.min_signers >= 1,
        "blind_room_snapshot_min_signers_invalid: epoch={epoch}"
    );
    Ok(policy.min_signers)
}

fn build_snapshot_epoch_policies(
    room: &PersistedRoom,
) -> Result<BTreeMap<u64, SnapshotEpochPolicy>> {
    let mut map = BTreeMap::new();
    let cur_pol = effective_quorum_policy(room)?;
    ensure!(
        cur_pol.min_signers >= 1,
        "blind_room_snapshot_min_signers_invalid: epoch={}",
        room.epoch
    );
    map.insert(
        room.epoch,
        SnapshotEpochPolicy::new(build_authority_key_map(&cur_pol), cur_pol.min_signers),
    );
    for &ep in room
        .historical_epoch_keys
        .keys()
        .chain(room.historical_quorum_policies.keys())
    {
        if map.contains_key(&ep) {
            continue;
        }
        let pol = effective_epoch_quorum_policy(room, ep)?;
        ensure!(
            pol.min_signers >= 1,
            "blind_room_snapshot_min_signers_invalid: epoch={ep}"
        );
        map.insert(
            ep,
            SnapshotEpochPolicy::new(build_authority_key_map(&pol), pol.min_signers),
        );
    }
    Ok(map)
}

fn apply_inbound_room_snapshot(
    room: &mut PersistedRoom,
    compactor: &mut BlindRoomCompactor,
    historical_epochs: &BTreeMap<u64, BlindRoomEpochState>,
    snap: &RoomInboundSnapshot,
) -> Result<Option<Value>> {
    let snap_cid_hex = encode_hex(&snap.snapshot_cid);
    let (proof, chain) = parse_snapshot_proof_with_chain(&snap.pactium_proof_json)
        .map_err(|e| anyhow!("blind_room_remote_snapshot_proof_json_invalid: {e}"))?;
    ensure!(
        proof.envelope.is_some(),
        "blind_room_remote_snapshot_unsigned"
    );
    let _ = effective_snapshot_min_signers(room, snap.epoch)?;
    let epoch_policies = build_snapshot_epoch_policies(room)?;
    let resolve_epoch_policy =
        |ep: u64| -> Option<SnapshotEpochPolicy> { epoch_policies.get(&ep).cloned() };
    // Authenticate `compactedParentHashes` strictly against per-epoch
    // signature-verified `proof.envelope` + `header_chain` envelopes (`R4-P0-03`).
    let compacted_anchors = verify_snapshot_compacted_anchors_with_epoch_policy(
        &snap.pactium_proof_json,
        &proof,
        &chain,
        snap.epoch,
        &resolve_epoch_policy,
    )
    .map_err(|e| anyhow!("blind_room_remote_snapshot_anchors_invalid: {e}"))?;
    let compacted_parent_hashes_hex: Vec<String> =
        compacted_anchors.iter().map(|h| encode_hex(h)).collect();
    if let Some(existing_idx) = room
        .snapshots
        .iter()
        .position(|s| s.snapshot_cid_hex == snap_cid_hex)
    {
        // Verified duplicate snapshot may supplement missing causal anchors (`R4-P0-03`).
        if !compacted_anchors.is_empty() {
            let local_root = compactor.current_state_root();
            let _ = verify_snapshot_header_chain_with_epoch_policy(
                &chain,
                &proof,
                snap.epoch,
                &local_root,
                &resolve_epoch_policy,
            )
            .map_err(|e| anyhow!("blind_room_remote_snapshot_rejected: {e}"))?;
            let existing = &mut room.snapshots[existing_idx];
            existing.synced_to_station = true;
            let mut added = Vec::new();
            for (h, h_hex) in compacted_anchors
                .iter()
                .zip(compacted_parent_hashes_hex.iter())
            {
                if !existing.compacted_parent_hashes_hex.contains(h_hex) {
                    existing.compacted_parent_hashes_hex.push(h_hex.clone());
                    added.push(*h);
                }
            }
            if !added.is_empty() {
                compactor.add_compacted_anchors(&added);
            }
        }
        return Ok(None);
    }

    let sealed = SealedRoomSnapshot::decode(&snap.encrypted_snapshot)
        .map_err(|e| anyhow!("blind_room_remote_snapshot_decode_failed: {e}"))?;

    // Try standard current-epoch verify & open (handles direct transition,
    // idempotent AlreadyApplied, AND chained SnapshotTransitionHeader).
    match compactor.verify_and_apply_inbound_snapshot_with_epoch_policy(snap, &resolve_epoch_policy)
    {
        Ok((plaintext, status)) => {
            let plaintext_utf8 = String::from_utf8_lossy(&plaintext).into_owned();
            if matches!(status, SnapshotApplyStatus::Advance { .. })
                || room.head_hashes_hex.is_empty()
            {
                room.current_state_root_hex = encode_hex(&snap.next_state_root);
                room.head_hashes_hex = vec![snap_cid_hex.clone()];
            }
            let covered: std::collections::HashSet<String> =
                proof.delta_cids.iter().map(|c| encode_hex(c)).collect();
            if covered.is_empty() {
                room.pending_delta_cids_hex.clear();
            } else {
                room.pending_delta_cids_hex
                    .retain(|cid| !covered.contains(cid));
            }
            room.snapshots.push(PersistedSnapshotRecord {
                snapshot_id_hex: encode_hex(&sealed.snapshot_id),
                epoch: snap.epoch,
                prev_state_root_hex: encode_hex(&snap.prev_state_root),
                delta_merkle_root_hex: encode_hex(&snap.delta_merkle_root),
                next_state_root_hex: encode_hex(&snap.next_state_root),
                snapshot_cid_hex: snap_cid_hex.clone(),
                folded_event_count: sealed.folded_event_count,
                sealed_snapshot_b64: BASE64.encode(&snap.encrypted_snapshot),
                proof,
                plaintext_utf8: plaintext_utf8.clone(),
                compacted_parent_hashes_hex,
                synced_to_station: true,
            });
            Ok(Some(json!({
                "epoch": snap.epoch,
                "nextStateRootHex": encode_hex(&snap.next_state_root),
                "snapshotCidHex": snap_cid_hex,
                "undisclosed": false,
                "plaintext": plaintext_utf8,
            })))
        }
        Err(RoomError::Crypto(_)) if sealed.epoch < compactor.epoch_state().epoch => {
            // Historical-epoch snapshot: verify proof chain first (fail-closed!),
            // then open with historical epoch key if held (same-owner multi-device
            // `includeHistory: true`), or anchor as undisclosed if external peer.
            let local_root = compactor.current_state_root();
            let _status = verify_snapshot_header_chain_with_epoch_policy(
                &chain,
                &proof,
                snap.epoch,
                &local_root,
                &resolve_epoch_policy,
            )
            .map_err(|e| anyhow!("blind_room_remote_snapshot_rejected: {e}"))?;
            let (undisclosed, plaintext_utf8, plaintext_json) =
                if let Some(hist_state) = historical_epochs.get(&sealed.epoch) {
                    let pt = open_room_snapshot(hist_state, &sealed)
                        .map_err(|e| anyhow!("blind_room_historical_snapshot_open_failed: {e}"))?;
                    let text = String::from_utf8_lossy(&pt).into_owned();
                    (false, text.clone(), json!(text))
                } else {
                    (true, String::new(), Value::Null)
                };
            // Re-anchor compactor to the verified post-snapshot root & snapshotCidHex parent!
            let cur_epoch_state = compactor.epoch_state().clone();
            if let Some(hist_state) = historical_epochs.get(&sealed.epoch) {
                let mut hist_compactor =
                    BlindRoomCompactor::new(hist_state.clone(), sealed.prev_state_root);
                let _ = hist_compactor.verify_and_apply_remote_snapshot(&sealed, &proof, None, 0);
                hist_compactor.advance_epoch(cur_epoch_state);
                if !compacted_anchors.is_empty() {
                    hist_compactor.add_compacted_anchors(&compacted_anchors);
                }
                *compactor = hist_compactor;
            } else {
                // Prior-epoch undisclosed snapshot: anchor snapshot_cid + next_state_root
                // so post-snapshot Epoch E+1 events chaining on snapshot_cid pass
                // Hash-DAG parent linkage (`R2-CARBON-P0-3`).
                let mut anchored = BlindRoomCompactor::new(cur_epoch_state, snap.next_state_root);
                anchored.anchor_external_checkpoint(
                    snap.snapshot_cid,
                    snap.next_state_root,
                    snap.epoch,
                    0,
                );
                if !compacted_anchors.is_empty() {
                    anchored.add_compacted_anchors(&compacted_anchors);
                }
                *compactor = anchored;
            }
            room.current_state_root_hex = encode_hex(&snap.next_state_root);
            room.head_hashes_hex = vec![snap_cid_hex.clone()];
            room.pending_delta_cids_hex.clear();
            room.snapshots.push(PersistedSnapshotRecord {
                snapshot_id_hex: encode_hex(&sealed.snapshot_id),
                epoch: snap.epoch,
                prev_state_root_hex: encode_hex(&snap.prev_state_root),
                delta_merkle_root_hex: encode_hex(&snap.delta_merkle_root),
                next_state_root_hex: encode_hex(&snap.next_state_root),
                snapshot_cid_hex: snap_cid_hex.clone(),
                folded_event_count: sealed.folded_event_count,
                sealed_snapshot_b64: BASE64.encode(&snap.encrypted_snapshot),
                proof,
                plaintext_utf8,
                compacted_parent_hashes_hex,
                synced_to_station: true,
            });
            Ok(Some(json!({
                "epoch": snap.epoch,
                "nextStateRootHex": encode_hex(&snap.next_state_root),
                "snapshotCidHex": snap_cid_hex,
                "undisclosed": undisclosed,
                "plaintext": plaintext_json,
            })))
        }
        Err(e) => Err(anyhow!("blind_room_remote_snapshot_rejected: {e}")),
    }
}

fn reconstruct_compactor(
    room: &PersistedRoom,
    identity: &EndpointPqIdentity,
) -> Result<BlindRoomCompactor> {
    let epoch_state = reconstruct_epoch_state(room, identity)?;
    let historical_epochs = reconstruct_historical_epoch_states(room, identity);
    let initial_root = decode_hex_fixed::<32>(&room.initial_state_root_hex, "initialStateRootHex")?;
    let mut compactor = BlindRoomCompactor::new(epoch_state, initial_root);

    // Replay persisted snapshots first to anchor checkpoints, then events after last snapshot.
    if let Some(last_snap) = room.snapshots.last() {
        let snap_bytes = BASE64
            .decode(&last_snap.sealed_snapshot_b64)
            .context("blind_room_snapshot_b64_invalid")?;
        let sealed_snap = SealedRoomSnapshot::decode(&snap_bytes)
            .map_err(|e| anyhow!("blind_room_snapshot_decode_failed: {e}"))?;
        let epoch_state2 = reconstruct_epoch_state(room, identity)?;
        if sealed_snap.epoch == epoch_state2.epoch {
            compactor = BlindRoomCompactor::new(epoch_state2, sealed_snap.prev_state_root);
            let _ = compactor
                .verify_and_apply_remote_snapshot(&sealed_snap, &last_snap.proof, None, 0)
                .map_err(|e| anyhow!("blind_room_snapshot_replay_failed: {e}"))?;
        } else if let Some(hist_state) = historical_epochs.get(&sealed_snap.epoch) {
            let mut hist_compactor =
                BlindRoomCompactor::new(hist_state.clone(), sealed_snap.prev_state_root);
            let _ = hist_compactor
                .verify_and_apply_remote_snapshot(&sealed_snap, &last_snap.proof, None, 0)
                .map_err(|e| anyhow!("blind_room_snapshot_replay_failed: {e}"))?;
            hist_compactor.advance_epoch(epoch_state2);
            compactor = hist_compactor;
        } else {
            // Prior-epoch undisclosed snapshot: anchor directly to its verified
            // snapshot_cid + next_state_root (`R2-CARBON-P0-3`).
            compactor = BlindRoomCompactor::new(epoch_state2, sealed_snap.next_state_root);
            compactor.anchor_external_checkpoint(
                sealed_snap.snapshot_cid,
                sealed_snap.next_state_root,
                sealed_snap.epoch,
                0,
            );
        }
        // Restore persisted causal compaction anchors across CLI restarts (`P0-03`).
        let persisted_anchors: Vec<[u8; 32]> = last_snap
            .compacted_parent_hashes_hex
            .iter()
            .filter_map(|h| decode_hex_fixed::<32>(h, "compactedParentHash").ok())
            .collect();
        if !persisted_anchors.is_empty() {
            compactor.add_compacted_anchors(&persisted_anchors);
        }
    }

    let pending_set: std::collections::BTreeSet<&str> = room
        .pending_delta_cids_hex
        .iter()
        .map(String::as_str)
        .collect();
    for ev in &room.events {
        if !room.snapshots.is_empty() && !pending_set.contains(ev.payload_cid_hex.as_str()) {
            continue;
        }
        let sealed_bytes = BASE64
            .decode(&ev.sealed_event_b64)
            .context("blind_room_event_b64_invalid")?;
        let sealed = SealedRoomEvent::decode(&sealed_bytes)
            .map_err(|e| anyhow!("blind_room_event_decode_failed: {e}"))?;
        let event_hash = decode_hex_fixed::<32>(&ev.event_hash_hex, "eventHashHex")?;
        let state_root = decode_hex_fixed::<32>(&ev.state_root_hex, "stateRootHex")?;
        let _ = admit_event_for_compactor(
            &mut compactor,
            &historical_epochs,
            event_hash,
            ev.sequence,
            &sealed,
            state_root,
            false,
        )
        .map_err(|e| anyhow!("blind_room_event_replay_failed: {e}"))?;
    }
    Ok(compactor)
}

fn normalized_station_identity(station_url: &str) -> String {
    if let Ok(parsed) = url::Url::parse(station_url.trim()) {
        let scheme = match parsed.scheme() {
            "wss" | "https" => "https",
            "ws" | "http" => "http",
            other => other,
        };
        if let Some(host) = parsed.host_str() {
            let path = parsed.path().trim_end_matches('/');
            return match parsed.port() {
                Some(port) => format!("{scheme}://{host}:{port}{path}"),
                None => format!("{scheme}://{host}{path}"),
            };
        }
    }
    station_url.trim().to_ascii_lowercase()
}

fn station_http_origin(station_url: &str) -> Result<String> {
    let parsed = url::Url::parse(station_url.trim())
        .map_err(|_| anyhow!("blind_room_station_url_invalid"))?;
    let scheme = match parsed.scheme() {
        "wss" | "https" => "https",
        "ws" | "http" => "http",
        other => bail!("blind_room_station_scheme_unsupported: {other}"),
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("blind_room_station_host_missing"))?;
    let origin = match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };
    Ok(origin)
}

fn build_station_quorum_policy(
    members: &[MemberDescriptor],
    quorum_threshold: usize,
) -> Result<EpochTransitionQuorumPolicy> {
    let mut eligible_signers = Vec::new();
    for m in members {
        if m.role == "state_authority" || m.role == "owner" || m.role == "authority" {
            let pk = BASE64
                .decode(&m.ml_dsa_87_public_b64)
                .context("blind_room_member_ml_dsa_invalid")?;
            eligible_signers.push(EpochTransitionQuorumSigner {
                key_id: m
                    .key_id
                    .clone()
                    .unwrap_or_else(|| m.endpoint_id_hex.clone()),
                pubkey_hex: encode_hex(&pk),
                roles: vec![m.role.clone()],
            });
        }
    }
    ensure!(
        !eligible_signers.is_empty(),
        "blind_room_quorum_no_eligible_signers"
    );
    let min_signers = quorum_threshold.clamp(1, eligible_signers.len());
    Ok(EpochTransitionQuorumPolicy {
        min_signers,
        eligible_signers,
    })
}

fn self_member_key_id(room: &PersistedRoom, identity: &EndpointPqIdentity) -> String {
    let self_hex = identity.endpoint_id_hex();
    room.members
        .iter()
        .find(|m| m.endpoint_id_hex == self_hex)
        .and_then(|m| m.key_id.clone())
        .unwrap_or(self_hex)
}

fn station_http_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(15))
        .timeout_write(Duration::from_secs(15))
        .build()
}

/// Configure a blind room's write-token key and quorum policy on `BadTower.js`
/// (`POST /v1/rooms/<roomIdHex>/config`, `Carbon P0-1`) with a signed
/// `pactium.v1.room-config` envelope.
fn configure_room_on_station(
    cfg: &RoomTransportConfig,
    room: &PersistedRoom,
    epoch_state: &BlindRoomEpochState,
    identity: &EndpointPqIdentity,
) -> Result<()> {
    let origin = station_http_origin(&cfg.station_url)?;
    let url = format!("{origin}/v1/rooms/{}/config", room.room_id_hex);
    let quorum_policy = effective_quorum_policy(room)?;
    let write_token_key_hex = encode_hex(epoch_state.write_token_key());
    let config_payload = RoomConfigPayload {
        room_id: room.room_id_hex.clone(),
        prev_epoch: room.epoch,
        next_epoch: room.epoch,
        write_token_key_hex: write_token_key_hex.clone(),
        quorum_policy: quorum_policy.clone(),
        state_root_hex: Some(room.current_state_root_hex.clone()),
    };
    let key_id = self_member_key_id(room, identity);
    let signed_envelope = sign_room_config_envelope(
        &config_payload,
        &[(key_id.as_str(), identity.ml_dsa_87_seed())],
    )
    .map_err(|e| anyhow!("blind_room_config_sign_failed: {e}"))?;
    let eligible_signers_http: Vec<Value> = quorum_policy
        .eligible_signers
        .iter()
        .filter_map(|s| {
            let pk = cordinary::pactium::decode_hex(&s.pubkey_hex).ok()?;
            Some(json!({
                "keyId": s.key_id,
                "alg": "ml-dsa-87",
                "pubkey": BASE64.encode(&pk),
                "roles": s.roles,
            }))
        })
        .collect();
    let quorum_mode = if quorum_policy.min_signers > 1 {
        "threshold"
    } else {
        "single"
    };
    let body = json!({
        "epoch": room.epoch,
        "writeTokenKeyHex": write_token_key_hex,
        "stateRootHex": room.current_state_root_hex,
        "requireQuorumOnEpochAdvance": true,
        "quorumPolicy": {
            "mode": quorum_mode,
            "minSigners": quorum_policy.min_signers,
            "eligibleSigners": eligible_signers_http,
        },
        "configEnvelope": signed_envelope,
    });
    let mut req = station_http_agent()
        .post(&url)
        .set("Content-Type", "application/json")
        .set("Accept", "application/json");
    if !cfg.bearer_token.is_empty() {
        req = req.set("Authorization", &format!("Bearer {}", cfg.bearer_token));
    }
    match req.send_json(body) {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(409, _)) => {
            // Room already configured on the station (idempotent retry).
            Ok(())
        }
        Err(ureq::Error::Status(code, _)) => {
            bail!("blind_room_station_config_http_error: {code}")
        }
        Err(e) => bail!("blind_room_station_config_failed: {e}"),
    }
}

enum StationTransitionProbe {
    TransitionCommitted,
    BundlePresent {
        delivery_sequence: u64,
        event_hash_hex: String,
        state_root_hex: String,
    },
    NotConfirmed,
}

/// Read-only reconciliation against `GET /v1/rooms/:id/sync` when an in-band
/// `EpochKeyBundle` append fails ambiguously (`R4-P0-02`). Never mutates
/// station state (`POST /epochs` is only allowed once the bundle is confirmed
/// present).
fn probe_station_transition_and_bundle_readonly(
    cfg: &RoomTransportConfig,
    room_id_hex: &str,
    next_epoch: u64,
    bundle_payload_cid_hex: &str,
    expected_envelope_json: &Value,
) -> StationTransitionProbe {
    let Ok(origin) = station_http_origin(&cfg.station_url) else {
        return StationTransitionProbe::NotConfirmed;
    };
    let sync_url = format!("{origin}/v1/rooms/{room_id_hex}/sync");
    let mut req = station_http_agent()
        .get(&sync_url)
        .set("Accept", "application/json");
    if !cfg.bearer_token.is_empty() {
        req = req.set("Authorization", &format!("Bearer {}", cfg.bearer_token));
    }
    let Ok(resp) = req.call() else {
        return StationTransitionProbe::NotConfirmed;
    };
    let Ok(body) = resp.into_json::<Value>() else {
        return StationTransitionProbe::NotConfirmed;
    };
    let expected_key_bundle_cid = expected_envelope_json
        .get("core")
        .and_then(|c| c.get("keyBundleCid"))
        .and_then(Value::as_str);
    if let Some(transitions) = body.get("epochTransitions").and_then(Value::as_array) {
        for tx in transitions {
            if tx.get("nextEpoch").and_then(Value::as_u64) != Some(next_epoch) {
                continue;
            }
            let cid_matches = expected_key_bundle_cid
                .is_some_and(|exp| tx.get("keyBundleCid").and_then(Value::as_str) == Some(exp));
            let env_matches = tx.get("envelope") == Some(expected_envelope_json);
            if cid_matches || env_matches {
                return StationTransitionProbe::TransitionCommitted;
            }
        }
    }
    if !bundle_payload_cid_hex.is_empty()
        && let Some(events) = body.get("binaryEvents").and_then(Value::as_array)
    {
        for ev in events {
            let cid_hex = ev
                .get("payloadCidHex")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if cid_hex.eq_ignore_ascii_case(bundle_payload_cid_hex)
                && let (Some(seq), Some(hash_hex), Some(root_hex)) = (
                    ev.get("deliverySequence").and_then(Value::as_u64),
                    ev.get("eventHashHex").and_then(Value::as_str),
                    ev.get("stateRootHex").and_then(Value::as_str),
                )
            {
                return StationTransitionProbe::BundlePresent {
                    delivery_sequence: seq,
                    event_hash_hex: hash_hex.to_ascii_lowercase(),
                    state_root_hex: root_hex.to_ascii_lowercase(),
                };
            }
        }
    }
    StationTransitionProbe::NotConfirmed
}

fn resolve_pending_transition_states(
    room: &PersistedRoom,
    pending: &PendingEpochTransition,
    identity: &EndpointPqIdentity,
    historical_epochs: &BTreeMap<u64, BlindRoomEpochState>,
) -> Result<(BlindRoomEpochState, BlindRoomEpochState)> {
    let room_id = decode_hex_fixed::<32>(&room.room_id_hex, "roomId")?;
    let prev_state = historical_epochs
        .get(&pending.prev_epoch)
        .cloned()
        .ok_or_else(|| {
            anyhow!(
                "blind_room_pending_transition_missing_prev_epoch: epoch={}",
                pending.prev_epoch
            )
        })?;
    let next_state = if let Some(st) = historical_epochs.get(&pending.next_epoch) {
        st.clone()
    } else if let (Some(members), Some(wrapped)) = (
        pending.next_members.as_ref(),
        pending.next_self_wrapped_epoch_key.as_ref(),
    ) {
        let core_members = members
            .iter()
            .map(MemberDescriptor::to_room_member_key)
            .collect::<Result<Vec<_>>>()?;
        join_room_epoch(
            room_id,
            pending.next_epoch,
            core_members,
            identity,
            &wrapped.to_core()?,
        )?
    } else {
        bail!(
            "blind_room_pending_transition_missing_next_epoch: epoch={}",
            pending.next_epoch
        );
    };
    Ok((prev_state, next_state))
}

fn apply_completed_pending_transition(
    room: &mut PersistedRoom,
    pending: &PendingEpochTransition,
    next_state: &BlindRoomEpochState,
    historical_epochs: &mut BTreeMap<u64, BlindRoomEpochState>,
) -> Result<()> {
    if room.epoch == pending.prev_epoch
        && let (Some(next_members), Some(next_wrapped)) = (
            pending.next_members.clone(),
            pending.next_self_wrapped_epoch_key.clone(),
        )
    {
        let next_policy = if let Some(ref pol) = pending.next_quorum_policy {
            ensure!(
                validate_and_match_quorum_policy(pol, &next_members),
                "blind_room_pending_transition_quorum_policy_invalid"
            );
            pol.clone()
        } else {
            build_station_quorum_policy(&next_members, room.quorum_threshold)?
        };
        record_current_epoch_in_history(room);
        room.epoch = pending.next_epoch;
        room.members = next_members;
        room.self_wrapped_epoch_key = next_wrapped;
        room.quorum_threshold = next_policy.min_signers;
        room.quorum_policy = Some(next_policy);
        record_current_epoch_in_history(room);
    }
    historical_epochs.insert(pending.next_epoch, next_state.clone());
    room.pending_epoch_transition = None;
    Ok(())
}

/// Reconcile any persisted `PendingEpochTransition` before generating a fresh
/// rotation in `export_peer_invite_in` / `revoke_peer_in` (`P1-02`).
///
/// Whenever `room.pending_epoch_transition` is `Some(...)` — including
/// consecutive offline rotations where `room.epoch == pending.next_epoch` and
/// no station activity occurred yet — reconciliation MUST settle and clear
/// `room.pending_epoch_transition` (`None`) before another rotation may proceed.
/// Otherwise (offline, unconfigured, transport error, or conflict), this fails
/// closed with `blind_room_pending_epoch_transition_conflict` (or the station
/// error) without overwriting persisted recovery metadata.
fn reconcile_pending_epoch_transition_before_rotation(
    data_home: &Path,
    room: &mut PersistedRoom,
    identity: &EndpointPqIdentity,
    push_transition: bool,
    input: &Value,
) -> Result<bool> {
    let Some(mut pending) = room.pending_epoch_transition.clone() else {
        return Ok(false);
    };
    if push_transition && let Some(cfg) = transport_config_for(data_home, room, input)? {
        let mut hist = reconstruct_historical_epoch_states(room, identity);
        let (prev_state, next_state) =
            resolve_pending_transition_states(room, &pending, identity, &hist)?;
        publish_epoch_transition_on_station(
            data_home,
            &cfg,
            room,
            &prev_state,
            &next_state,
            &mut pending,
        )?;
        apply_completed_pending_transition(room, &pending, &next_state, &mut hist)?;
        save_room(data_home, room)?;
        ensure!(
            room.pending_epoch_transition.is_none(),
            "blind_room_pending_epoch_transition_conflict: prevEpoch={} nextEpoch={} roomEpoch={}",
            pending.prev_epoch,
            pending.next_epoch,
            room.epoch
        );
        return Ok(true);
    }
    bail!(
        "blind_room_pending_epoch_transition_conflict: prevEpoch={} nextEpoch={} roomEpoch={}",
        pending.prev_epoch,
        pending.next_epoch,
        room.epoch
    );
}

/// Push a pending `pactium.v1.epoch-transition` commit to `BadTower.js`:
/// 1. First append the in-band `lico.blind_room.epoch_transition.v1`
///    `EpochKeyBundle` event under `prev_epoch_state` so continuing peers at
///    `prev_epoch` decrypt their wrapped `next_epoch` keys (`R2B-P0-02`).
/// 2. Then advance the station via `POST /v1/rooms/<roomIdHex>/epochs` (with
///    WS fallback sealing & sending at `next_epoch_state` so `input.epoch > meta.epoch`
///    reaches `BadTower.js`'s `ENVELOPE_DOMAIN_EPOCH_TRANSITION` verifier,
///    `R2B-P0-01` / `Carbon P0-2`).
fn publish_epoch_transition_on_station(
    data_home: &Path,
    cfg: &RoomTransportConfig,
    room: &mut PersistedRoom,
    prev_epoch_state: &BlindRoomEpochState,
    next_epoch_state: &BlindRoomEpochState,
    transition: &mut PendingEpochTransition,
) -> Result<()> {
    // Never overwrite a different persisted `PendingEpochTransition` (`P1-02`).
    if let Some(ref existing) = room.pending_epoch_transition {
        ensure!(
            existing.prev_epoch == transition.prev_epoch
                && existing.next_epoch == transition.next_epoch
                && existing.envelope_json == transition.envelope_json,
            "blind_room_pending_epoch_transition_conflict: prevEpoch={} nextEpoch={}",
            existing.prev_epoch,
            existing.next_epoch
        );
    }
    let origin = station_http_origin(&cfg.station_url)?;
    let target_station = normalized_station_identity(&cfg.station_url);
    // Reject conflicting station selection BEFORE clearing or rewriting any
    // `bundle_appended` / recovery metadata on disk (`P1-02`).
    if let Some(prev_station) = transition.station_url.as_deref() {
        let prev_norm = normalized_station_identity(prev_station);
        ensure!(
            prev_norm == target_station,
            "blind_room_pending_epoch_transition_conflict: stationMismatch expected={} target={}",
            prev_norm,
            target_station
        );
    }
    if let Some(existing_station) = room
        .pending_epoch_transition
        .as_ref()
        .and_then(|p| p.station_url.as_deref())
    {
        let existing_norm = normalized_station_identity(existing_station);
        ensure!(
            existing_norm == target_station,
            "blind_room_pending_epoch_transition_conflict: stationMismatch expected={} target={}",
            existing_norm,
            target_station
        );
    }
    let station_bound = transition.station_url.is_some();
    if transition.bundle_appended && !station_bound {
        bail!(
            "blind_room_pending_epoch_transition_conflict: stationUnboundWithBundleAppended prevEpoch={} nextEpoch={}",
            transition.prev_epoch,
            transition.next_epoch
        );
    }
    if room
        .pending_epoch_transition
        .as_ref()
        .is_some_and(|p| p.bundle_appended && p.station_url.is_none())
    {
        bail!(
            "blind_room_pending_epoch_transition_conflict: stationUnboundWithBundleAppended prevEpoch={} nextEpoch={}",
            transition.prev_epoch,
            transition.next_epoch
        );
    }
    let epochs_url = format!("{origin}/v1/rooms/{}/epochs", room.room_id_hex);
    let http_body = json!({
        "prevEpoch": transition.prev_epoch,
        "nextEpoch": transition.next_epoch,
        "nextWriteTokenKeyHex": encode_hex(next_epoch_state.write_token_key()),
        "envelope": transition.envelope_json,
    });
    let try_http_epochs = || -> Result<bool> {
        // Returns `Ok(true)` if committed/confirmed, `Ok(false)` ONLY if
        // station explicitly lacks HTTP `/epochs` (404/405).
        let mut last_transport_err = None;
        for attempt in 0..3 {
            let mut req = station_http_agent()
                .post(&epochs_url)
                .set("Content-Type", "application/json")
                .set("Accept", "application/json");
            if !cfg.bearer_token.is_empty() {
                req = req.set("Authorization", &format!("Bearer {}", cfg.bearer_token));
            }
            match req.send_json(http_body.clone()) {
                Ok(_) => return Ok(true),
                Err(ureq::Error::Status(404 | 405, _)) => return Ok(false),
                Err(ureq::Error::Status(code, _)) => {
                    bail!("blind_room_epoch_transition_http_error: {code}")
                }
                Err(err) => {
                    last_transport_err = Some(err.to_string());
                    if attempt < 2 {
                        std::thread::sleep(Duration::from_millis(150 * (attempt + 1) as u64));
                    }
                }
            }
        }
        bail!(
            "blind_room_epoch_transition_http_transport_error: {}",
            last_transport_err.unwrap_or_else(|| "unknown".to_owned())
        )
    };

    // If a prior attempt already appended the in-band `EpochKeyBundle` to THIS
    // exact station (or suffered an ambiguous HTTP `/epochs` timeout after
    // server commit), reconcile via idempotent HTTP `/epochs` FIRST so we never
    // strand on read-only old-epoch WS append (`R4-P0-02`).
    if transition.bundle_appended_for_station(&target_station) && try_http_epochs()? {
        return Ok(());
    }

    let current_root = decode_hex_fixed::<32>(&room.current_state_root_hex, "currentStateRootHex")?;
    let mut parent_hashes: Vec<[u8; 32]> = room
        .head_hashes_hex
        .iter()
        .filter_map(|h| decode_hex_fixed::<32>(h, "headHash").ok())
        .collect();
    parent_hashes.sort();
    parent_hashes.dedup();
    let payload_bytes = serde_json::to_vec(&transition.transition_payload)?;
    let rt = build_tokio_runtime()?;

    let (bundle_hash, bundle_root) = if transition.bundle_appended_for_station(&target_station)
        && let (Some(h_hex), Some(r_hex)) = (
            transition.bundle_event_hash_hex.as_deref(),
            transition.bundle_state_root_hex.as_deref(),
        )
        && let (Ok(h), Ok(r)) = (
            decode_hex_fixed::<32>(h_hex, "bundleEventHashHex"),
            decode_hex_fixed::<32>(r_hex, "bundleStateRootHex"),
        ) {
        (h, r)
    } else {
        // Step 1: Reuse a previously persisted sealed `EpochKeyBundle` (or seal
        // a new one and persist it + `station_url` + CID to disk **BEFORE** WS
        // submission) so a crash mid-append recovers deterministically without
        // generating a second conflicting key bundle (`R4-P0-02`).
        let (sealed_bundle, sealed_bundle_bytes, bundle_parents, base_root, reused_for_station) =
            if let Some(b64) = transition.bundle_sealed_event_b64.as_deref()
                && let Ok(raw) = BASE64.decode(b64)
                && let Ok(decoded) = SealedRoomEvent::decode(&raw)
                && decoded.epoch == prev_epoch_state.epoch
                && transition
                    .bundle_payload_cid_hex
                    .as_deref()
                    .is_none_or(|cid| cid.eq_ignore_ascii_case(&encode_hex(&decoded.payload_cid)))
            {
                let parents = transition
                    .bundle_parent_hashes_hex
                    .as_ref()
                    .map(|list| {
                        list.iter()
                            .filter_map(|h| decode_hex_fixed::<32>(h, "bundleParentHashHex").ok())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_else(|| decoded.parent_hashes.clone());
                let saved_root = transition
                    .bundle_base_state_root_hex
                    .as_deref()
                    .and_then(|r| decode_hex_fixed::<32>(r, "bundleBaseStateRootHex").ok())
                    .unwrap_or(current_root);
                (decoded, raw, parents, saved_root, station_bound)
            } else {
                ensure!(
                    !transition.bundle_appended,
                    "blind_room_pending_epoch_transition_conflict: bundleAlreadyAppendedWithoutRecoveryEvent prevEpoch={} nextEpoch={}",
                    transition.prev_epoch,
                    transition.next_epoch
                );
                let sealed = seal_event(prev_epoch_state, &parent_hashes, &payload_bytes)?;
                let raw = sealed
                    .encode()
                    .map_err(|e| anyhow!("blind_room_encode_event_failed: {e}"))?;
                let cid_hex = encode_hex(&sealed.payload_cid);
                let parents_hex: Vec<String> =
                    parent_hashes.iter().map(|h| encode_hex(h)).collect();
                transition.bundle_appended = false;
                transition.bundle_payload_cid_hex = Some(cid_hex);
                transition.bundle_sealed_event_b64 = Some(BASE64.encode(&raw));
                transition.bundle_sealed_event_id_hex = Some(encode_hex(&sealed.event_id));
                transition.bundle_parent_hashes_hex = Some(parents_hex);
                transition.bundle_base_state_root_hex = Some(encode_hex(&current_root));
                transition.bundle_event_hash_hex = None;
                transition.bundle_state_root_hex = None;
                room.pending_epoch_transition = Some(transition.clone());
                save_room(data_home, room)?;
                (sealed, raw, parent_hashes.clone(), current_root, false)
            };
        let bundle_payload_cid_hex = encode_hex(&sealed_bundle.payload_cid);
        let pre_probe = if reused_for_station {
            Some(probe_station_transition_and_bundle_readonly(
                cfg,
                &room.room_id_hex,
                transition.next_epoch,
                &bundle_payload_cid_hex,
                &transition.envelope_json,
            ))
        } else {
            None
        };
        let bundle_receipt = match pre_probe {
            Some(StationTransitionProbe::TransitionCommitted) => return Ok(()),
            Some(StationTransitionProbe::BundlePresent {
                delivery_sequence,
                event_hash_hex,
                state_root_hex,
            }) => {
                let eh = decode_hex_fixed::<32>(&event_hash_hex, "bundleEventHashHex")?;
                let sr = decode_hex_fixed::<32>(&state_root_hex, "bundleStateRootHex")?;
                cordinary_client::room::AppendReceipt {
                    delivery_sequence: Some(delivery_sequence),
                    event_hash: Some(eh),
                    state_root: Some(sr),
                }
            }
            _ => {
                let client = rt.block_on(async {
                    BlindRoomClient::connect(cfg, prev_epoch_state, base_root)
                        .await
                        .map_err(|e| anyhow!("blind_room_epoch_bundle_ws_connect_failed: {e}"))
                })?;
                // Bind `station_url` only once the station is reachable and
                // strictly BEFORE transmitting the WS append frame, so a failed
                // connect never strands an unbound rotation while a crash after
                // send still recovers deterministically (`P1-02`).
                if !station_bound {
                    transition.station_url = Some(target_station.clone());
                    transition.bundle_payload_cid_hex = Some(bundle_payload_cid_hex.clone());
                    transition.bundle_sealed_event_b64 = Some(BASE64.encode(&sealed_bundle_bytes));
                    transition.bundle_sealed_event_id_hex =
                        Some(encode_hex(&sealed_bundle.event_id));
                    transition.bundle_parent_hashes_hex =
                        Some(bundle_parents.iter().map(|h| encode_hex(h)).collect());
                    transition.bundle_base_state_root_hex = Some(encode_hex(&base_root));
                    room.pending_epoch_transition = Some(transition.clone());
                    save_room(data_home, room)?;
                }
                let ws_res = rt.block_on(async {
                    client
                        .append_event(prev_epoch_state, &sealed_bundle, &base_root, None)
                        .await
                        .map_err(|e| anyhow!("blind_room_epoch_bundle_ws_append_failed: {e}"))
                });
                match ws_res {
                    Ok(r) => r,
                    Err(ws_err) => {
                        // On ambiguous WS append failure, reconcile strictly via
                        // read-only `GET /v1/rooms/:id/sync` (`R4-P0-02`). NEVER call
                        // mutating `POST /epochs` unless the bundle is confirmed
                        // durably present on the station!
                        match probe_station_transition_and_bundle_readonly(
                            cfg,
                            &room.room_id_hex,
                            transition.next_epoch,
                            &bundle_payload_cid_hex,
                            &transition.envelope_json,
                        ) {
                            StationTransitionProbe::TransitionCommitted => return Ok(()),
                            StationTransitionProbe::BundlePresent {
                                delivery_sequence,
                                event_hash_hex,
                                state_root_hex,
                            } => {
                                let eh =
                                    decode_hex_fixed::<32>(&event_hash_hex, "bundleEventHashHex")?;
                                let sr =
                                    decode_hex_fixed::<32>(&state_root_hex, "bundleStateRootHex")?;
                                cordinary_client::room::AppendReceipt {
                                    delivery_sequence: Some(delivery_sequence),
                                    event_hash: Some(eh),
                                    state_root: Some(sr),
                                }
                            }
                            StationTransitionProbe::NotConfirmed => return Err(ws_err),
                        }
                    }
                }
            }
        };
        let bundle_seq = bundle_receipt
            .delivery_sequence
            .unwrap_or_else(|| room.last_sequence.saturating_add(1));
        let bundle_hash = bundle_receipt.event_hash.unwrap_or_else(|| {
            compute_dag_event_hash(
                sealed_bundle.epoch,
                bundle_seq,
                &sealed_bundle.parent_hashes,
                &sealed_bundle.payload_cid,
            )
        });
        let bundle_root = bundle_receipt.state_root.unwrap_or(base_root);
        let bundle_hash_hex = encode_hex(&bundle_hash);
        let bundle_root_hex = encode_hex(&bundle_root);
        room.last_sequence = room.last_sequence.max(bundle_seq);
        room.current_state_root_hex = bundle_root_hex.clone();
        room.head_hashes_hex = vec![bundle_hash_hex.clone()];
        if !room
            .pending_delta_cids_hex
            .contains(&bundle_payload_cid_hex)
        {
            room.pending_delta_cids_hex
                .push(bundle_payload_cid_hex.clone());
        }
        if !room
            .events
            .iter()
            .any(|ev| ev.event_hash_hex == bundle_hash_hex)
        {
            room.events.push(PersistedEventRecord {
                event_id_hex: encode_hex(&sealed_bundle.event_id),
                event_hash_hex: bundle_hash_hex.clone(),
                epoch: sealed_bundle.epoch,
                sequence: bundle_seq,
                parent_hashes_hex: bundle_parents.iter().map(|h| encode_hex(h)).collect(),
                payload_cid_hex: bundle_payload_cid_hex.clone(),
                state_root_hex: bundle_root_hex.clone(),
                sealed_event_b64: BASE64.encode(&sealed_bundle_bytes),
                plaintext_utf8: String::from_utf8_lossy(&payload_bytes).into_owned(),
                undisclosed: false,
                synced_to_station: true,
            });
        }
        transition.station_url = Some(target_station);
        transition.bundle_appended = true;
        transition.bundle_payload_cid_hex = Some(bundle_payload_cid_hex);
        transition.bundle_event_hash_hex = Some(bundle_hash_hex);
        transition.bundle_state_root_hex = Some(bundle_root_hex);
        room.pending_epoch_transition = Some(transition.clone());
        save_room(data_home, room)?;
        (bundle_hash, bundle_root)
    };

    // Step 2: Advance the station epoch via idempotent HTTP `/epochs` (`R4-P0-02`).
    if try_http_epochs()? {
        return Ok(());
    }

    // Step 3 (WS fallback): Connect at `prev_epoch_state` (matching station
    // `meta.epoch`), then seal and send the transition commit under
    // `next_epoch_state` so `input.epoch == meta.epoch + 1` enters
    // `BadTower.js`'s `ENVELOPE_DOMAIN_EPOCH_TRANSITION` verifier (`R2B-P0-01`).
    let next_parents = vec![bundle_hash];
    let sealed_next = seal_event(next_epoch_state, &next_parents, &payload_bytes)?;
    let envelope_bytes = serde_json::to_vec(&transition.envelope_json)?;
    let ws_receipt = rt.block_on(async {
        let client = BlindRoomClient::connect(cfg, prev_epoch_state, bundle_root)
            .await
            .map_err(|e| anyhow!("blind_room_epoch_ws_connect_failed: {e}"))?;
        client
            .append_event(
                next_epoch_state,
                &sealed_next,
                &bundle_root,
                Some(envelope_bytes),
            )
            .await
            .map_err(|e| anyhow!("blind_room_epoch_ws_append_failed: {e}"))
    })?;
    let next_seq = ws_receipt
        .delivery_sequence
        .unwrap_or_else(|| room.last_sequence.saturating_add(1));
    let next_hash = ws_receipt.event_hash.unwrap_or_else(|| {
        compute_dag_event_hash(
            sealed_next.epoch,
            next_seq,
            &sealed_next.parent_hashes,
            &sealed_next.payload_cid,
        )
    });
    let next_root = ws_receipt.state_root.unwrap_or(bundle_root);
    let next_hash_hex = encode_hex(&next_hash);
    let next_root_hex = encode_hex(&next_root);
    let next_cid_hex = encode_hex(&sealed_next.payload_cid);
    let sealed_next_bytes = sealed_next
        .encode()
        .map_err(|e| anyhow!("blind_room_encode_event_failed: {e}"))?;
    room.last_sequence = room.last_sequence.max(next_seq);
    room.current_state_root_hex = next_root_hex.clone();
    room.head_hashes_hex = vec![next_hash_hex.clone()];
    room.pending_delta_cids_hex.push(next_cid_hex.clone());
    room.events.push(PersistedEventRecord {
        event_id_hex: encode_hex(&sealed_next.event_id),
        event_hash_hex: next_hash_hex,
        epoch: sealed_next.epoch,
        sequence: next_seq,
        parent_hashes_hex: next_parents.iter().map(|h| encode_hex(h)).collect(),
        payload_cid_hex: next_cid_hex,
        state_root_hex: next_root_hex,
        sealed_event_b64: BASE64.encode(&sealed_next_bytes),
        plaintext_utf8: String::from_utf8_lossy(&payload_bytes).into_owned(),
        undisclosed: false,
        synced_to_station: true,
    });
    Ok(())
}

fn parse_extra_roots(input: &Value) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(path) = input
        .get("caCertPath")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        roots.push(PathBuf::from(path));
    }
    if let Some(Value::Array(arr)) = input.get("extraRoots") {
        for entry in arr {
            if let Some(path) = entry.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                let pb = PathBuf::from(path);
                if !roots.contains(&pb) {
                    roots.push(pb);
                }
            }
        }
    }
    roots
}

fn transport_config_for(
    data_home: &Path,
    room: &PersistedRoom,
    input: &Value,
) -> Result<Option<RoomTransportConfig>> {
    let station_url = input
        .get("stationUrl")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| room.station_url.clone());
    let Some(station_url) = station_url else {
        return Ok(None);
    };
    let bearer_token = input
        .get("bearerToken")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| resolve_room_bearer_token(data_home, room).ok().flatten())
        .unwrap_or_default();
    let allow_insecure_loopback = input
        .get("allowInsecureLoopback")
        .and_then(Value::as_bool)
        .unwrap_or(room.allow_insecure_loopback);
    let mut extra_roots = room.extra_roots.clone();
    for root in parse_extra_roots(input) {
        if !extra_roots.contains(&root) {
            extra_roots.push(root);
        }
    }
    let mut cfg = RoomTransportConfig::new(station_url, bearer_token);
    cfg.extra_roots = extra_roots;
    cfg.allow_insecure_loopback = allow_insecure_loopback;
    cfg.keepalive = Duration::from_secs(15);
    Ok(Some(cfg))
}

fn room_summary(room: &PersistedRoom) -> Value {
    json!({
        "roomId": room.room_id_hex,
        "conversationId": room.conversation_id,
        "epoch": room.epoch,
        "stationUrl": room.station_url,
        "quorumThreshold": room.quorum_threshold,
        "memberCount": room.members.len(),
        "members": room.members.iter().map(|m| json!({
            "endpointIdHex": m.endpoint_id_hex,
            "role": m.role,
            "memberKind": m.member_kind,
            "keyId": m.key_id,
        })).collect::<Vec<_>>(),
        "stateRootHex": room.current_state_root_hex,
        "headHashes": room.head_hashes_hex,
        "lastSequence": room.last_sequence,
        "eventCount": room.events.len(),
        "pendingDeltaCount": room.pending_delta_cids_hex.len(),
        "snapshotCount": room.snapshots.len(),
    })
}

// ============================================================================
// Public Operations
// ============================================================================

/// Return (or initialize) this endpoint's post-quantum identity for blind rooms.
pub fn identity() -> Result<Value> {
    identity_in(&data_home()?)
}

pub fn identity_in(data_home: &Path) -> Result<Value> {
    let id = load_or_create_identity(data_home)?;
    Ok(json!({
        "ok": true,
        "endpointIdHex": id.endpoint_id_hex(),
        "x25519PublicHex": encode_hex(&id.x25519_public),
        "mlKem768PublicB64": BASE64.encode(&id.ml_kem_768_public),
        "mlDsa87PublicB64": BASE64.encode(&id.ml_dsa_87_public),
    }))
}

/// Inspect status of one blind room or all local blind rooms.
pub fn status(room_id: Option<&str>) -> Result<Value> {
    status_in(&data_home()?, room_id)
}

pub fn status_in(data_home: &Path, room_id: Option<&str>) -> Result<Value> {
    let id = load_or_create_identity(data_home)?;
    if let Some(rid) = room_id.filter(|s| !s.trim().is_empty()) {
        let room = load_room(data_home, rid)?;
        return Ok(json!({
            "ok": true,
            "endpointIdHex": id.endpoint_id_hex(),
            "room": room_summary(&room),
        }));
    }
    let dir = blind_rooms_dir(data_home).join(ROOMS_SUBDIR);
    let mut rooms = Vec::new();
    if dir.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&dir)?
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        entries.sort();
        for path in entries {
            if let Ok(raw) = fs::read(&path)
                && let Ok(room) = serde_json::from_slice::<PersistedRoom>(&raw)
            {
                rooms.push(room_summary(&room));
            }
        }
    }
    Ok(json!({
        "ok": true,
        "endpointIdHex": id.endpoint_id_hex(),
        "rooms": rooms,
    }))
}

/// Create epoch 0 of a multi-party post-quantum blind room.
pub fn create_room(input: &Value) -> Result<Value> {
    create_room_in(&data_home()?, input)
}

pub fn create_room_in(data_home: &Path, input: &Value) -> Result<Value> {
    let id = load_or_create_identity(data_home)?;
    let room_id = match input.get("roomId").and_then(Value::as_str) {
        Some(hex) if !hex.trim().is_empty() => decode_hex_fixed::<32>(hex, "roomId")?,
        _ => random_bytes::<32>(),
    };
    let room_id_hex = encode_hex(&room_id);
    let conversation_id = input
        .get("conversationId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let station_url = input
        .get("stationUrl")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let bearer_token = input
        .get("bearerToken")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let allow_insecure_loopback = input
        .get("allowInsecureLoopback")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let extra_roots = parse_extra_roots(input);
    let quorum_threshold = input
        .get("quorumThreshold")
        .and_then(Value::as_u64)
        .map(|v| v.max(1) as usize)
        .unwrap_or(1);

    let mut members: Vec<MemberDescriptor> = match input.get("members") {
        Some(Value::Array(arr)) => arr
            .iter()
            .map(|v| serde_json::from_value(v.clone()).context("blind_room_member_invalid"))
            .collect::<Result<Vec<_>>>()?,
        _ => Vec::new(),
    };
    let self_hex = id.endpoint_id_hex();
    if !members.iter().any(|m| m.endpoint_id_hex == self_hex) {
        let self_key_id = input
            .get("selfKeyId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        members.insert(
            0,
            MemberDescriptor::from_identity(
                &id,
                BlindRoomMemberRole::StateAuthority,
                "human",
                self_key_id,
            ),
        );
    }

    let core_members = members
        .iter()
        .map(MemberDescriptor::to_room_member_key)
        .collect::<Result<Vec<_>>>()?;
    let (epoch_state, wrapped_keys) = create_room_genesis(room_id, core_members)?;
    let wrapped_wire: Vec<WrappedEpochKeyWire> = wrapped_keys
        .iter()
        .map(WrappedEpochKeyWire::from_core)
        .collect();
    let self_wrapped = wrapped_wire
        .iter()
        .find(|w| w.recipient_endpoint_hex == self_hex)
        .cloned()
        .ok_or_else(|| anyhow!("blind_room_self_wrapped_missing"))?;
    let initial_state_root = [0_u8; 32];
    let initial_state_root_hex = encode_hex(&initial_state_root);
    let write_token_key_hex = encode_hex(epoch_state.write_token_key());
    let epoch_auth_key = epoch_state
        .pactium_epoch_auth_key()
        .map_err(|e| anyhow!("blind_room_epoch_auth_key_failed: {e}"))?;
    let epoch_auth_key_hex = encode_hex(&epoch_auth_key);

    let bearer_token_sealed = seal_bearer_token(data_home, &room_id_hex, bearer_token.clone())?;
    let quorum_policy = build_station_quorum_policy(&members, quorum_threshold)?;
    let mut historical_epoch_keys = BTreeMap::new();
    let mut historical_quorum_policies = BTreeMap::new();
    historical_quorum_policies.insert(epoch_state.epoch, quorum_policy.clone());
    historical_epoch_keys.insert(
        epoch_state.epoch,
        PersistedHistoricalEpoch {
            members: members.clone(),
            wrapped_epoch_key: self_wrapped.clone(),
            quorum_policy: Some(quorum_policy.clone()),
        },
    );

    let mut persisted = PersistedRoom {
        room_id_hex: room_id_hex.clone(),
        conversation_id: conversation_id.clone(),
        epoch: epoch_state.epoch,
        station_url,
        bearer_token: None,
        bearer_token_sealed,
        station_configured: false,
        allow_insecure_loopback,
        extra_roots,
        quorum_threshold,
        quorum_policy: Some(quorum_policy),
        members: members.clone(),
        self_wrapped_epoch_key: self_wrapped,
        seat_identity_sealed: None,
        historical_epoch_keys,
        historical_quorum_policies,
        pending_epoch_transition: None,
        initial_state_root_hex: initial_state_root_hex.clone(),
        current_state_root_hex: initial_state_root_hex.clone(),
        head_hashes_hex: Vec::new(),
        last_sequence: 0,
        pending_delta_cids_hex: Vec::new(),
        events: Vec::new(),
        snapshots: Vec::new(),
    };

    let configure_station = input
        .get("configureStation")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let offline = input
        .get("offline")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if configure_station
        && !offline
        && let Some(cfg) = transport_config_for(data_home, &persisted, input)?
    {
        configure_room_on_station(&cfg, &persisted, &epoch_state, &id)?;
        persisted.station_configured = true;
    }

    save_room(data_home, &persisted)?;

    Ok(json!({
        "ok": true,
        "roomId": room_id_hex,
        "conversationId": conversation_id,
        "epoch": epoch_state.epoch,
        "stationConfigured": persisted.station_configured,
        "stateRootHex": initial_state_root_hex,
        "treeRootDigestHex": encode_hex(&epoch_state.tree_root_digest),
        "writeTokenKeyHex": write_token_key_hex,
        "epochAuthKeyHex": epoch_auth_key_hex,
        "members": members,
        "wrappedKeys": wrapped_wire,
    }))
}

/// Explicitly configure an existing blind room's write-token key and quorum
/// policy on `BadTower.js` (`POST /v1/rooms/<roomIdHex>/config`, `Carbon P0-1`).
pub fn configure_room(input: &Value) -> Result<Value> {
    configure_room_in(&data_home()?, input)
}

pub fn configure_room_in(data_home: &Path, input: &Value) -> Result<Value> {
    let room_id_hex = input
        .get("roomId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let _room_lock = lock_room(data_home, &room_id_hex)?;
    let mut room = load_room(data_home, &room_id_hex)?;
    let id = load_room_identity(data_home, &room)?;
    let epoch_state = reconstruct_epoch_state(&room, &id)?;
    let cfg = transport_config_for(data_home, &room, input)?
        .ok_or_else(|| anyhow!("blind_room_station_url_required"))?;
    configure_room_on_station(&cfg, &room, &epoch_state, &id)?;
    room.station_configured = true;
    save_room(data_home, &room)?;
    Ok(json!({
        "ok": true,
        "roomId": room.room_id_hex,
        "epoch": room.epoch,
        "stationConfigured": true,
    }))
}

/// Join an existing multi-party blind room using this endpoint's wrapped epoch key.
pub fn join_room(input: &Value) -> Result<Value> {
    join_room_in(&data_home()?, input)
}

pub fn join_room_in(data_home: &Path, input: &Value) -> Result<Value> {
    let room_id_hex = input
        .get("roomId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let room_id = decode_hex_fixed::<32>(&room_id_hex, "roomId")?;

    let (id, seat_identity_sealed) = if let Some(seat_val) = input.get("seatIdentity")
        && !seat_val.is_null()
    {
        let persisted_seat: PersistedIdentity =
            serde_json::from_value(seat_val.clone()).context("blind_room_seat_identity_invalid")?;
        let seat_id = persisted_seat.to_identity()?;
        let sealed = seal_custody_json(
            data_home,
            &room_seat_custody_context(&room_id_hex),
            &persisted_seat,
        )?;
        (seat_id, Some(sealed))
    } else {
        (load_or_create_identity(data_home)?, None)
    };

    let epoch = input.get("epoch").and_then(Value::as_u64).unwrap_or(0);
    let members: Vec<MemberDescriptor> = serde_json::from_value(
        input
            .get("members")
            .cloned()
            .ok_or_else(|| anyhow!("blind_room_members_required"))?,
    )
    .context("blind_room_members_invalid")?;
    let wrapped_wire: WrappedEpochKeyWire = if let Some(w) = input.get("wrappedKey") {
        serde_json::from_value(w.clone()).context("blind_room_wrapped_key_invalid")?
    } else if let Some(Value::Array(list)) = input.get("wrappedKeys") {
        let self_hex = id.endpoint_id_hex();
        list.iter()
            .filter_map(|v| serde_json::from_value::<WrappedEpochKeyWire>(v.clone()).ok())
            .find(|w| w.recipient_endpoint_hex == self_hex)
            .ok_or_else(|| anyhow!("blind_room_wrapped_key_for_self_not_found"))?
    } else {
        bail!("blind_room_wrapped_key_required");
    };

    let core_members = members
        .iter()
        .map(MemberDescriptor::to_room_member_key)
        .collect::<Result<Vec<_>>>()?;
    let epoch_state = join_room_epoch(room_id, epoch, core_members, &id, &wrapped_wire.to_core()?)?;

    let quorum_threshold = input
        .get("quorumThreshold")
        .and_then(Value::as_u64)
        .map(|v| v.max(1) as usize)
        .unwrap_or(1);
    let quorum_policy = if let Some(val) = input.get("quorumPolicy")
        && !val.is_null()
    {
        let parsed: EpochTransitionQuorumPolicy =
            serde_json::from_value(val.clone()).context("blind_room_quorum_policy_invalid")?;
        ensure!(
            validate_and_match_quorum_policy(&parsed, &members),
            "blind_room_quorum_policy_invalid"
        );
        parsed
    } else {
        build_station_quorum_policy(&members, quorum_threshold)?
    };
    let mut historical_epoch_keys: BTreeMap<u64, PersistedHistoricalEpoch> = if let Some(hist_val) =
        input.get("historicalEpochKeys")
        && !hist_val.is_null()
    {
        let parsed: BTreeMap<u64, PersistedHistoricalEpoch> =
            serde_json::from_value(hist_val.clone())
                .context("blind_room_historical_epoch_keys_invalid")?;
        for (&hist_ep, entry) in &parsed {
            if let Some(ref pol) = entry.quorum_policy {
                ensure!(
                    validate_and_match_quorum_policy(pol, &entry.members),
                    "blind_room_historical_quorum_policy_invalid: epoch={hist_ep}"
                );
            }
        }
        parsed
    } else {
        BTreeMap::new()
    };
    let mut historical_quorum_policies: BTreeMap<u64, EpochTransitionQuorumPolicy> =
        if let Some(pol_val) = input.get("historicalQuorumPolicies")
            && !pol_val.is_null()
        {
            let parsed: BTreeMap<u64, EpochTransitionQuorumPolicy> =
                serde_json::from_value(pol_val.clone())
                    .context("blind_room_historical_quorum_policies_invalid")?;
            for (&hist_ep, pol) in &parsed {
                ensure!(
                    validate_quorum_policy_structure(pol),
                    "blind_room_historical_quorum_policy_invalid: epoch={hist_ep}"
                );
            }
            parsed
        } else {
            BTreeMap::new()
        };
    for (&hist_ep, entry) in &historical_epoch_keys {
        if let Some(ref pol) = entry.quorum_policy {
            historical_quorum_policies
                .entry(hist_ep)
                .or_insert_with(|| pol.clone());
        }
    }
    historical_quorum_policies
        .entry(epoch_state.epoch)
        .or_insert_with(|| quorum_policy.clone());
    historical_epoch_keys
        .entry(epoch_state.epoch)
        .or_insert_with(|| PersistedHistoricalEpoch {
            members: members.clone(),
            wrapped_epoch_key: wrapped_wire.clone(),
            quorum_policy: Some(quorum_policy.clone()),
        });

    let initial_state_root_hex = input
        .get("stateRootHex")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| encode_hex(&[0_u8; 32]));
    let _ = decode_hex_fixed::<32>(&initial_state_root_hex, "stateRootHex")?;
    let bearer_token = input
        .get("bearerToken")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let bearer_token_sealed = seal_bearer_token(data_home, &room_id_hex, bearer_token)?;

    let persisted = PersistedRoom {
        room_id_hex: room_id_hex.clone(),
        conversation_id: input
            .get("conversationId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        epoch: epoch_state.epoch,
        station_url: input
            .get("stationUrl")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        bearer_token: None,
        bearer_token_sealed,
        station_configured: true,
        allow_insecure_loopback: input
            .get("allowInsecureLoopback")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        extra_roots: parse_extra_roots(input),
        quorum_threshold: quorum_policy.min_signers,
        quorum_policy: Some(quorum_policy),
        members,
        self_wrapped_epoch_key: wrapped_wire,
        seat_identity_sealed,
        historical_epoch_keys,
        historical_quorum_policies,
        pending_epoch_transition: None,
        initial_state_root_hex: initial_state_root_hex.clone(),
        current_state_root_hex: initial_state_root_hex.clone(),
        head_hashes_hex: Vec::new(),
        last_sequence: 0,
        pending_delta_cids_hex: Vec::new(),
        events: Vec::new(),
        snapshots: Vec::new(),
    };
    save_room(data_home, &persisted)?;

    Ok(json!({
        "ok": true,
        "roomId": room_id_hex,
        "epoch": epoch_state.epoch,
        "stateRootHex": initial_state_root_hex,
        "memberCount": persisted.members.len(),
        "historicalEpochCount": persisted.historical_epoch_keys.len(),
    }))
}

/// Encrypt a room message or Prism workcard delta with an independent per-event
/// `DEK`, record it in the local Hash-DAG, and optionally push over `cordinary.room.v1`.
pub fn append_event(input: &Value) -> Result<Value> {
    append_event_in(&data_home()?, input)
}

pub fn append_event_in(data_home: &Path, input: &Value) -> Result<Value> {
    let room_id_hex = input
        .get("roomId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let _room_lock = lock_room(data_home, &room_id_hex)?;
    let mut room = load_room(data_home, &room_id_hex)?;
    let id = load_room_identity(data_home, &room)?;
    let mut epoch_state = reconstruct_epoch_state(&room, &id)?;
    let plaintext = match (input.get("plaintext"), input.get("payload")) {
        (Some(Value::String(s)), _) => s.as_bytes().to_vec(),
        (_, Some(v)) if !v.is_null() => serde_json::to_vec(v)?,
        _ => bail!("blind_room_plaintext_required"),
    };

    let offline = input
        .get("offline")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let transport_cfg = if offline {
        None
    } else {
        transport_config_for(data_home, &room, input)?
    };
    if let Some(ref cfg) = transport_cfg {
        if !room.station_configured && room.epoch == 0 {
            configure_room_on_station(cfg, &room, &epoch_state, &id)?;
            room.station_configured = true;
        }
        if let Some(mut pending) = room.pending_epoch_transition.clone() {
            let mut hist = reconstruct_historical_epoch_states(&room, &id);
            let (prev_state, next_state) =
                resolve_pending_transition_states(&room, &pending, &id, &hist)?;
            publish_epoch_transition_on_station(
                data_home,
                cfg,
                &mut room,
                &prev_state,
                &next_state,
                &mut pending,
            )?;
            apply_completed_pending_transition(&mut room, &pending, &next_state, &mut hist)?;
            epoch_state = reconstruct_epoch_state(&room, &id)?;
            save_room(data_home, &room)?;
        }
    }

    let mut parent_hashes: Vec<[u8; 32]> =
        if let Some(Value::Array(arr)) = input.get("parentHashes") {
            arr.iter()
                .map(|v| {
                    v.as_str()
                        .ok_or_else(|| anyhow!("blind_room_parent_hash_invalid"))
                        .and_then(|s| decode_hex_fixed::<32>(s, "parentHash"))
                })
                .collect::<Result<Vec<_>>>()?
        } else {
            room.head_hashes_hex
                .iter()
                .map(|h| decode_hex_fixed::<32>(h, "headHash"))
                .collect::<Result<Vec<_>>>()?
        };
    parent_hashes.sort();
    parent_hashes.dedup();

    let sealed = seal_event(&epoch_state, &parent_hashes, &plaintext)?;
    let sealed_bytes = sealed
        .encode()
        .map_err(|e| anyhow!("blind_room_encode_event_failed: {e}"))?;
    let mut actual_seq = room.last_sequence.saturating_add(1);
    let mut event_hash = compute_dag_event_hash(
        sealed.epoch,
        actual_seq,
        &sealed.parent_hashes,
        &sealed.payload_cid,
    );
    let current_state_root =
        decode_hex_fixed::<32>(&room.current_state_root_hex, "currentStateRootHex")?;
    let mut next_state_root = current_state_root;
    let mut synced_to_station = false;

    if let Some(cfg) = transport_cfg {
        let rt = build_tokio_runtime()?;
        let envelope_bytes = input
            .get("pactiumEnvelopeJson")
            .or_else(|| input.get("pactiumEnvelope"))
            .and_then(|v| match v {
                Value::String(s) => Some(s.as_bytes().to_vec()),
                Value::Object(_) | Value::Array(_) => serde_json::to_vec(v).ok(),
                _ => None,
            });
        let receipt = rt.block_on(async {
            let client = BlindRoomClient::connect(&cfg, &epoch_state, current_state_root)
                .await
                .map_err(|e| anyhow!("blind_room_connect_failed: {e}"))?;
            client
                .append_event(&epoch_state, &sealed, &current_state_root, envelope_bytes)
                .await
                .map_err(|e| anyhow!("blind_room_station_append_failed: {e}"))
        })?;
        if let Some(seq) = receipt.delivery_sequence {
            actual_seq = seq;
        }
        if let Some(h) = receipt.event_hash {
            event_hash = h;
        }
        if let Some(r) = receipt.state_root {
            next_state_root = r;
        }
        synced_to_station = true;
    }

    let event_hash_hex = encode_hex(&event_hash);
    let payload_cid_hex = encode_hex(&sealed.payload_cid);
    let state_root_hex = encode_hex(&next_state_root);
    let sealed_event_b64 = BASE64.encode(&sealed_bytes);

    room.last_sequence = room.last_sequence.max(actual_seq);
    room.current_state_root_hex = state_root_hex.clone();
    room.head_hashes_hex = vec![event_hash_hex.clone()];
    room.pending_delta_cids_hex.push(payload_cid_hex.clone());
    room.events.push(PersistedEventRecord {
        event_id_hex: encode_hex(&sealed.event_id),
        event_hash_hex: event_hash_hex.clone(),
        epoch: sealed.epoch,
        sequence: actual_seq,
        parent_hashes_hex: parent_hashes.iter().map(|h| encode_hex(h)).collect(),
        payload_cid_hex: payload_cid_hex.clone(),
        state_root_hex: state_root_hex.clone(),
        sealed_event_b64: sealed_event_b64.clone(),
        plaintext_utf8: String::from_utf8_lossy(&plaintext).into_owned(),
        undisclosed: false,
        synced_to_station,
    });
    save_room(data_home, &room)?;

    Ok(json!({
        "ok": true,
        "roomId": room.room_id_hex,
        "epoch": sealed.epoch,
        "sequence": actual_seq,
        "eventIdHex": encode_hex(&sealed.event_id),
        "eventHashHex": event_hash_hex,
        "payloadCidHex": payload_cid_hex,
        "stateRootHex": state_root_hex,
        "parentHashes": parent_hashes.iter().map(|h| encode_hex(h)).collect::<Vec<_>>(),
        "sealedEventB64": sealed_event_b64,
        "syncedToStation": synced_to_station,
    }))
}

/// Sync missing events and snapshots from a `BadTower.js` `cordinary.room.v1`
/// station, verifying EVERY event & snapshot fail-closed via `BlindRoomCompactor`
/// (`Pactium` light-client Hash-DAG fork detection & snapshot proof check).
pub fn sync_room(input: &Value) -> Result<Value> {
    sync_room_in(&data_home()?, input)
}

fn run_transition_prepass(
    room: &mut PersistedRoom,
    compactor: &mut BlindRoomCompactor,
    identity: &EndpointPqIdentity,
    historical_epochs: &mut BTreeMap<u64, BlindRoomEpochState>,
    events: &[RoomInboundEvent],
) -> bool {
    let mut ordered_ev_indices: Vec<usize> = (0..events.len()).collect();
    ordered_ev_indices.sort_by_key(|&i| (events[i].epoch, events[i].delivery_sequence));
    let mut transitioned = false;
    loop {
        let mut progressed_this_round = false;
        for &idx in &ordered_ev_indices {
            let ev = &events[idx];
            if let Ok(sealed) = SealedRoomEvent::decode(&ev.encrypted_event) {
                let pt_opt = if sealed.epoch == compactor.epoch_state().epoch {
                    open_room_event(compactor.epoch_state(), &sealed).ok()
                } else {
                    historical_epochs
                        .get(&sealed.epoch)
                        .and_then(|st| open_room_event(st, &sealed).ok())
                };
                if let Some(pt) = pt_opt
                    && let Ok(text) = std::str::from_utf8(&pt)
                    && try_apply_inband_epoch_transition(
                        room,
                        compactor,
                        identity,
                        historical_epochs,
                        text,
                    )
                {
                    transitioned = true;
                    progressed_this_round = true;
                }
            }
        }
        if !progressed_this_round {
            break;
        }
    }
    transitioned
}

struct SyncApplyOutput {
    ack_seqs: Vec<u64>,
    new_events: usize,
    new_snapshots: usize,
    deferred_snapshots: usize,
    event_jsons: Vec<Value>,
    snapshot_jsons: Vec<Value>,
}

/// Apply all downloaded sync pages with strict cross-page epoch ordering
/// (`R4-P0-02`): ALL in-band `E -> E+1` epoch transitions across every page are
/// verified & applied in ascending epoch order BEFORE verifying/applying any
/// `E+1` snapshot or event from earlier pages! When `defer_incomplete_snapshots`
/// is `true` (pagination stopped with `has_more == true`), snapshots are
/// deferred so we never apply an `E+1` snapshot before uncollected `E -> E+1`
/// transitions on later pages!
#[cfg(test)]
fn apply_collected_sync_batches(
    room: &mut PersistedRoom,
    compactor: &mut BlindRoomCompactor,
    identity: &EndpointPqIdentity,
    historical_epochs: &mut BTreeMap<u64, BlindRoomEpochState>,
    events: &[RoomInboundEvent],
    snapshots: &[RoomInboundSnapshot],
) -> Result<SyncApplyOutput> {
    apply_collected_sync_batches_with_options(
        room,
        compactor,
        identity,
        historical_epochs,
        events,
        snapshots,
        false,
    )
}

fn apply_collected_sync_batches_with_options(
    room: &mut PersistedRoom,
    compactor: &mut BlindRoomCompactor,
    identity: &EndpointPqIdentity,
    historical_epochs: &mut BTreeMap<u64, BlindRoomEpochState>,
    events: &[RoomInboundEvent],
    snapshots: &[RoomInboundSnapshot],
    defer_incomplete_snapshots: bool,
) -> Result<SyncApplyOutput> {
    let _ = run_transition_prepass(room, compactor, identity, historical_epochs, events);

    let mut out = SyncApplyOutput {
        ack_seqs: Vec::new(),
        new_events: 0,
        new_snapshots: 0,
        deferred_snapshots: 0,
        event_jsons: Vec::new(),
        snapshot_jsons: Vec::new(),
    };

    // 1. Admit genesis & pre-snapshot events BEFORE applying snapshots so
    //    `HashDagVerifier::admit` never sees `!nodes.is_empty() && parents.is_empty()`
    //    when a catch-up spans genesis + later compacted snapshots. Events whose
    //    parent is a not-yet-applied snapshot CID are deferred to step 3.
    let mut ordered_evs: Vec<&RoomInboundEvent> = events.iter().collect();
    ordered_evs.sort_by_key(|e| (e.epoch, e.delivery_sequence));
    let mut deferred_evs: Vec<&RoomInboundEvent> = Vec::new();
    for ev in ordered_evs {
        match apply_inbound_room_event(room, compactor, identity, historical_epochs, ev) {
            Ok((event_json, is_new)) => {
                if is_new {
                    out.new_events += 1;
                }
                out.ack_seqs.push(ev.delivery_sequence);
                out.event_jsons.push(event_json);
            }
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("missing ") && msg.contains(" parent hashes") {
                    deferred_evs.push(ev);
                } else {
                    return Err(err);
                }
            }
        }
    }

    // 2. Apply snapshots in ascending epoch order (using each epoch's
    //    authoritative quorum policy). Never apply `E+1` (or incomplete-page)
    //    snapshots while `last_has_more == true` (`R4-P0-02`).
    let mut ordered_snaps: Vec<&RoomInboundSnapshot> = snapshots.iter().collect();
    ordered_snaps.sort_by_key(|s| s.epoch);
    if defer_incomplete_snapshots {
        out.deferred_snapshots = ordered_snaps.len();
        return Ok(out);
    }
    for snap in ordered_snaps {
        if let Some(snap_json) =
            apply_inbound_room_snapshot(room, compactor, historical_epochs, snap)?
        {
            out.new_snapshots += 1;
            out.snapshot_jsons.push(snap_json);
        }
    }

    // 3. Admit deferred post-snapshot events; any remaining error fails closed.
    for ev in deferred_evs {
        let (event_json, is_new) =
            apply_inbound_room_event(room, compactor, identity, historical_epochs, ev)?;
        if is_new {
            out.new_events += 1;
        }
        out.ack_seqs.push(ev.delivery_sequence);
        out.event_jsons.push(event_json);
    }

    Ok(out)
}

fn sync_request_cursor(
    compactor: &BlindRoomCompactor,
    room: &PersistedRoom,
) -> (Vec<[u8; 32]>, u64) {
    // Known heads must come strictly from locally verified/persisted compactor
    // state (never falling back to unverified or invite-seeded
    // `room.head_hashes_hex` when `room.events` is empty).
    let known_heads = compactor.heads();
    // Request events starting from the latest verified snapshot epoch (or
    // genesis epoch 0 when no snapshot is held) so a newly joined peer receives
    // prior-epoch Hash-DAG ancestors as undisclosed commits instead of
    // rejecting current-epoch events with MissingParents.
    let from_epoch = room.snapshots.last().map(|s| s.epoch).unwrap_or(0);
    (known_heads, from_epoch)
}

pub fn sync_room_in(data_home: &Path, input: &Value) -> Result<Value> {
    let room_id_hex = input
        .get("roomId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let _room_lock = lock_room(data_home, &room_id_hex)?;
    let mut room = load_room(data_home, &room_id_hex)?;
    let id = load_room_identity(data_home, &room)?;
    let cfg = transport_config_for(data_home, &room, input)?
        .ok_or_else(|| anyhow!("blind_room_station_url_required"))?;
    let mut epoch_state = reconstruct_epoch_state(&room, &id)?;
    let mut historical_epochs = reconstruct_historical_epoch_states(&room, &id);
    let mut compactor = reconstruct_compactor(&room, &id)?;
    let current_root = decode_hex_fixed::<32>(&room.current_state_root_hex, "currentStateRootHex")?;
    let limit = input
        .get("limit")
        .and_then(Value::as_u64)
        .map(|v| v.clamp(1, 256) as u32)
        .unwrap_or(128);
    let max_pages = input
        .get("maxPages")
        .and_then(Value::as_u64)
        .map(|v| v.clamp(1, 256) as usize)
        .unwrap_or(64);
    let sync_page_timeout_ms = input
        .get("drainTimeoutMs")
        .or_else(|| input.get("syncTimeoutMs"))
        .and_then(Value::as_u64)
        .unwrap_or(15_000)
        .max(5_000);

    if let Some(mut pending) = room.pending_epoch_transition.clone() {
        let (prev_state, next_state) =
            resolve_pending_transition_states(&room, &pending, &id, &historical_epochs)?;
        publish_epoch_transition_on_station(
            data_home,
            &cfg,
            &mut room,
            &prev_state,
            &next_state,
            &mut pending,
        )?;
        apply_completed_pending_transition(
            &mut room,
            &pending,
            &next_state,
            &mut historical_epochs,
        )?;
        epoch_state = reconstruct_epoch_state(&room, &id)?;
        compactor.advance_epoch(epoch_state.clone());
        save_room(data_home, &room)?;
    }

    let mut synced_events = Vec::new();
    let mut synced_snapshots = Vec::new();
    let mut pages_fetched = 0_usize;
    let mut deferred_snapshots = 0_usize;
    let mut has_more_out = false;
    let mut converged = false;

    let rt = build_tokio_runtime()?;
    rt.block_on(async {
        let mut client = BlindRoomClient::connect(&cfg, &epoch_state, current_root)
            .await
            .map_err(|e| anyhow!("blind_room_connect_failed: {e}"))?;

        let (mut cursor_heads, from_epoch) = sync_request_cursor(&compactor, &room);
        let mut collected_events: Vec<RoomInboundEvent> = Vec::new();
        let mut collected_snapshots: Vec<RoomInboundSnapshot> = Vec::new();
        let mut seen_event_hashes = std::collections::BTreeSet::new();
        let mut seen_snap_cids = std::collections::BTreeSet::new();
        let mut last_remote_heads: Vec<String> = Vec::new();
        let mut last_page_state_root = [0_u8; 32];
        let mut last_has_more = false;

        // Fetch ALL paginated `sync_page` batches FIRST before verifying
        // snapshots so an `E+1` snapshot on page 1 never fails before page 2's
        // `E -> E+1` epoch transition arrives (`R4-P0-02`).
        for _ in 0..max_pages {
            let page = tokio::time::timeout(
                Duration::from_millis(sync_page_timeout_ms),
                client.sync_page(cursor_heads.clone(), from_epoch, limit),
            )
            .await
            .map_err(|_| anyhow!("blind_room_sync_page_timeout"))?
            .map_err(|e| anyhow!("blind_room_sync_req_failed: {e}"))?;
            pages_fetched += 1;
            last_has_more = page.has_more;
            last_page_state_root = page.state_root;
            last_remote_heads = page.head_hashes.iter().map(|h| encode_hex(h)).collect();
            last_remote_heads.sort();

            let mut new_on_page = 0_usize;
            for snap in page.snapshots {
                if seen_snap_cids.insert(snap.snapshot_cid) {
                    collected_snapshots.push(snap);
                    new_on_page += 1;
                }
            }
            for ev in page.events {
                if seen_event_hashes.insert(ev.event_hash) {
                    collected_events.push(ev);
                    new_on_page += 1;
                }
            }

            if !page.has_more {
                break;
            }
            if new_on_page == 0 {
                break;
            }
            let mut next_heads = page.head_hashes.clone();
            next_heads.sort();
            next_heads.dedup();
            if next_heads.is_empty() || next_heads == cursor_heads {
                break;
            }
            cursor_heads = next_heads;
        }

        let applied = apply_collected_sync_batches_with_options(
            &mut room,
            &mut compactor,
            &id,
            &mut historical_epochs,
            &collected_events,
            &collected_snapshots,
            last_has_more,
        )?;
        deferred_snapshots = applied.deferred_snapshots;
        has_more_out = last_has_more;
        synced_snapshots.extend(applied.snapshot_jsons);
        synced_events.extend(applied.event_jsons);

        // Compute verified local frontier from compactor rather than blindly
        // trusting station global heads when a page was truncated (`Astra B-P0-01`).
        let mut local_heads: Vec<String> =
            compactor.heads().iter().map(|h| encode_hex(h)).collect();
        local_heads.sort();
        let total_received = applied.ack_seqs.len() + applied.new_snapshots;
        let heads_match = !last_remote_heads.is_empty() && local_heads == last_remote_heads;

        if !local_heads.is_empty() {
            room.head_hashes_hex = local_heads;
        }
        if !last_has_more
            && (total_received == 0 || heads_match)
            && synced_snapshots.is_empty()
            && last_page_state_root != [0_u8; 32]
        {
            room.current_state_root_hex = encode_hex(&last_page_state_root);
        }

        // Persist verified room state BEFORE sending ROOM_ACK (`P1-5`).
        save_room(data_home, &room)?;
        for seq in applied.ack_seqs {
            let _ = client.ack(seq).await;
        }

        converged = !last_has_more && (heads_match || total_received == 0);
        Ok::<_, anyhow::Error>(())
    })?;

    Ok(json!({
        "ok": true,
        "roomId": room.room_id_hex,
        "epoch": room.epoch,
        "stateRootHex": room.current_state_root_hex,
        "headHashes": room.head_hashes_hex,
        "pagesFetched": pages_fetched,
        "hasMore": has_more_out,
        "deferredSnapshots": deferred_snapshots,
        "converged": converged,
        "syncedEvents": synced_events,
        "syncedSnapshots": synced_snapshots,
    }))
}

/// Compact pending room/visual-card deltas (Prism workcards / HITL states) into
/// an encrypted [`SealedRoomSnapshot`] + `Pactium` [`SnapshotConsistencyProof`],
/// optionally committing it to `BadTower.js`.
pub fn compact_snapshot(input: &Value) -> Result<Value> {
    compact_snapshot_in(&data_home()?, input)
}

pub fn compact_snapshot_in(data_home: &Path, input: &Value) -> Result<Value> {
    let room_id_hex = input
        .get("roomId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let _room_lock = lock_room(data_home, &room_id_hex)?;
    let mut room = load_room(data_home, &room_id_hex)?;
    let id = load_room_identity(data_home, &room)?;
    let epoch_state = reconstruct_epoch_state(&room, &id)?;
    let mut compactor = reconstruct_compactor(&room, &id)?;

    let folded_plaintext = match (input.get("foldedPlaintext"), input.get("visualState")) {
        (Some(Value::String(s)), _) => s.as_bytes().to_vec(),
        (_, Some(v)) if !v.is_null() => serde_json::to_vec(v)?,
        _ => {
            // Direct `blind_room.compact` MUST enforce per-epoch disclosure
            // boundaries (`R4-P0-04`): NEVER emit prior-epoch or undisclosed
            // events in plaintext inside `foldedEvents`.
            let mut folded_events = Vec::new();
            let mut prior_epoch_groups: BTreeMap<u64, Vec<Value>> = BTreeMap::new();
            for e in &room.events {
                if e.undisclosed {
                    continue;
                }
                let mut entry = json!({
                    "eventIdHex": e.event_id_hex,
                    "eventHashHex": e.event_hash_hex,
                    "sequence": e.sequence,
                    "sourceEpoch": e.epoch,
                });
                let mut skip_event = false;
                if let Some(entry_obj) = entry.as_object_mut() {
                    if let Ok(parsed) = serde_json::from_str::<Value>(&e.plaintext_utf8)
                        && let Some(p_obj) = parsed.as_object()
                    {
                        if matches!(
                            p_obj.get("kind").and_then(Value::as_str),
                            Some(EPOCH_TRANSITION_EVENT_KIND | PLAN_LINKS_EVENT_KIND)
                        ) {
                            continue;
                        }
                        if let Some(raw_src_ep) = p_obj.get("sourceEpoch")
                            && !raw_src_ep.is_null()
                            && raw_src_ep.as_u64() != Some(e.epoch)
                        {
                            bail!(
                                "blind_room_compact_event_epoch_conflict: eventEpoch={} sourceEpoch={raw_src_ep}",
                                e.epoch
                            );
                        }
                        if let Some(eid) = p_obj.get("eventId").and_then(Value::as_str) {
                            entry_obj.insert("eventId".to_owned(), json!(eid));
                        }
                        if let Some(txt) = p_obj.get("text").and_then(Value::as_str) {
                            entry_obj.insert("text".to_owned(), json!(txt));
                        }
                        if let Some(raw_parts) = p_obj.get("parts").and_then(Value::as_array) {
                            let mut filtered = Vec::with_capacity(raw_parts.len());
                            for part in raw_parts {
                                let is_meta =
                                    part.get("kind").and_then(Value::as_str) == Some("metadata");
                                if is_meta
                                    && let Some(meta_val) = part
                                        .get("content")
                                        .and_then(Value::as_str)
                                        .and_then(|c| serde_json::from_str::<Value>(c).ok())
                                    && matches!(
                                        meta_val.get("kind").and_then(Value::as_str),
                                        Some(
                                            "blind-room.synced-event" | "blind-room.snapshot-event"
                                        )
                                    )
                                {
                                    if let Some(raw_meta_ep) = meta_val.get("sourceEpoch")
                                        && !raw_meta_ep.is_null()
                                        && raw_meta_ep.as_u64() != Some(e.epoch)
                                    {
                                        bail!(
                                            "blind_room_compact_event_epoch_conflict: eventEpoch={} sourceEpoch={raw_meta_ep}",
                                            e.epoch
                                        );
                                    }
                                    continue;
                                }
                                filtered.push(part.clone());
                            }
                            if !filtered.is_empty() {
                                entry_obj.insert("parts".to_owned(), Value::Array(filtered));
                            }
                        }
                        if !entry_obj.contains_key("text") && !entry_obj.contains_key("parts") {
                            skip_event = true;
                        }
                        if let Some(am) = p_obj.get("authorMembershipId") {
                            entry_obj.insert("authorMembershipId".to_owned(), am.clone());
                        }
                        if let Some(ap) = p_obj.get("authorPrincipal") {
                            entry_obj.insert("authorPrincipal".to_owned(), ap.clone());
                        }
                        if let Some(wc) = p_obj.get("workspaceCoordinate") {
                            entry_obj.insert("workspaceCoordinate".to_owned(), wc.clone());
                        }
                    } else {
                        entry_obj.insert("text".to_owned(), json!(e.plaintext_utf8));
                    }
                }
                if skip_event {
                    continue;
                }
                if e.epoch < room.epoch {
                    prior_epoch_groups.entry(e.epoch).or_default().push(entry);
                } else {
                    folded_events.push(entry);
                }
            }
            let hist_states = reconstruct_historical_epoch_states(&room, &id);
            let mut folded_epoch_chunks = Vec::new();
            for (ep, events) in prior_epoch_groups {
                let state = hist_states.get(&ep).ok_or_else(|| {
                    anyhow!("blind_room_missing_historical_epoch_key: epoch={ep}")
                })?;
                let packed_chunks = pack_folded_epoch_chunks_json(
                    ep,
                    &events,
                    MAX_FOLDED_EPOCH_CHUNK_PLAINTEXT_BYTES,
                )?;
                for (part_index, chunk_bytes) in packed_chunks.into_iter().enumerate() {
                    let sealed = seal_event(state, &[], &chunk_bytes)?;
                    let encoded = sealed
                        .encode()
                        .map_err(|e| anyhow!("blind_room_encode_folded_chunk_failed: {e}"))?;
                    folded_epoch_chunks.push(json!({
                        "epoch": ep,
                        "partIndex": part_index,
                        "sealedB64": BASE64.encode(encoded),
                    }));
                }
            }
            let mut doc = json!({
                "roomId": room.room_id_hex,
                "epoch": room.epoch,
                "foldedEvents": folded_events,
            });
            if !folded_epoch_chunks.is_empty()
                && let Some(obj) = doc.as_object_mut()
            {
                obj.insert("foldedEpochChunks".to_owned(), json!(folded_epoch_chunks));
            }
            serde_json::to_vec(&doc)?
        }
    };

    let self_key_id = self_member_key_id(&room, &id);
    let sign_snapshot = input.get("sign").and_then(Value::as_bool).unwrap_or(true);
    let signer_seeds: Vec<(&str, &[u8; 32])> = if sign_snapshot {
        vec![(self_key_id.as_str(), id.ml_dsa_87_seed())]
    } else {
        Vec::new()
    };

    let snapshot_id = random_bytes::<16>();
    let dek_entropy = random_bytes::<32>();
    let dek_wrap_nonce = random_bytes::<12>();
    let content_nonce = random_bytes::<12>();

    // Two-phase compaction (`Astra A-P0-06`): prepare without mutating local state
    // until station accepts, then commit and advance `head_hashes_hex` to `[snapshotCidHex]`
    // (`Astra B-P0-04`)!
    let prepared = compactor
        .prepare_snapshot(
            snapshot_id,
            &folded_plaintext,
            &signer_seeds,
            &dek_entropy,
            dek_wrap_nonce,
            content_nonce,
        )
        .map_err(|e| anyhow!("blind_room_compact_failed: {e}"))?;

    let mut synced_to_station = false;
    let mut station_receipt = None;
    let offline = input
        .get("offline")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !offline && let Some(cfg) = transport_config_for(data_home, &room, input)? {
        let rt = build_tokio_runtime()?;
        let receipt = rt.block_on(async {
            let client =
                BlindRoomClient::connect(&cfg, &epoch_state, prepared.snapshot.prev_state_root)
                    .await
                    .map_err(|e| anyhow!("blind_room_connect_failed: {e}"))?;
            client
                .commit_snapshot(&epoch_state, &prepared.snapshot, &prepared.proof)
                .await
                .map_err(|e| anyhow!("blind_room_station_snapshot_failed: {e}"))
        })?;
        station_receipt = Some(receipt);
        synced_to_station = true;
    }

    // Capture non-empty causal compaction parent anchors BEFORE committing so
    // local restarts & concurrent uncompacted events remain anchored (`R4-P0-03`).
    let mut compacted_parent_hashes: Vec<[u8; 32]> = compactor.heads();
    for ev in &room.events {
        if let Ok(h) = decode_hex_fixed::<32>(&ev.event_hash_hex, "eventHashHex")
            && let Ok(cid) = decode_hex_fixed::<32>(&ev.payload_cid_hex, "payloadCidHex")
            && (prepared.covered_delta_cids.contains(&cid)
                || room
                    .head_hashes_hex
                    .iter()
                    .any(|hh| hh == &ev.event_hash_hex))
        {
            compacted_parent_hashes.push(h);
        }
    }
    for hh in &room.head_hashes_hex {
        if let Ok(h) = decode_hex_fixed::<32>(hh, "headHash") {
            compacted_parent_hashes.push(h);
        }
    }
    compacted_parent_hashes.sort();
    compacted_parent_hashes.dedup();
    let compacted_parent_hashes_hex: Vec<String> = compacted_parent_hashes
        .iter()
        .map(|h| encode_hex(h))
        .collect();

    let snapshot = prepared.snapshot.clone();
    let proof = prepared.proof.clone();
    if let Some(ref receipt) = station_receipt {
        compactor
            .commit_snapshot_receipt(&prepared.snapshot, &prepared.covered_delta_cids, receipt)
            .map_err(|e| anyhow!("blind_room_compact_receipt_commit_failed: {e}"))?;
    } else {
        compactor
            .commit_prepared_snapshot(&prepared)
            .map_err(|e| anyhow!("blind_room_compact_commit_failed: {e}"))?;
    }
    if !compacted_parent_hashes.is_empty() {
        compactor.add_compacted_anchors(&compacted_parent_hashes);
    }

    let sealed_snapshot_b64 = BASE64.encode(
        snapshot
            .encode()
            .map_err(|e| anyhow!("blind_room_snapshot_encode_failed: {e}"))?,
    );
    let next_state_root_hex = encode_hex(&snapshot.next_state_root);
    let snapshot_cid_hex = encode_hex(&snapshot.snapshot_cid);
    let record = PersistedSnapshotRecord {
        snapshot_id_hex: encode_hex(&snapshot.snapshot_id),
        epoch: snapshot.epoch,
        prev_state_root_hex: encode_hex(&snapshot.prev_state_root),
        delta_merkle_root_hex: encode_hex(&snapshot.delta_merkle_root),
        next_state_root_hex: next_state_root_hex.clone(),
        snapshot_cid_hex: snapshot_cid_hex.clone(),
        folded_event_count: snapshot.folded_event_count,
        sealed_snapshot_b64: sealed_snapshot_b64.clone(),
        proof: proof.clone(),
        plaintext_utf8: String::from_utf8_lossy(&folded_plaintext).into_owned(),
        compacted_parent_hashes_hex: compacted_parent_hashes_hex.clone(),
        synced_to_station,
    };

    room.current_state_root_hex = next_state_root_hex.clone();
    // Atomically advance `head_hashes_hex` to `[snapshotCidHex]` so subsequent
    // appends anchor on the compacted snapshot rather than pruned deltas (`Astra B-P0-04`).
    room.head_hashes_hex = vec![snapshot_cid_hex.clone()];
    room.pending_delta_cids_hex.clear();
    room.snapshots.push(record);
    save_room(data_home, &room)?;

    Ok(json!({
        "ok": true,
        "roomId": room.room_id_hex,
        "epoch": snapshot.epoch,
        "snapshotIdHex": encode_hex(&snapshot.snapshot_id),
        "prevStateRootHex": encode_hex(&snapshot.prev_state_root),
        "deltaMerkleRootHex": encode_hex(&snapshot.delta_merkle_root),
        "nextStateRootHex": next_state_root_hex,
        "snapshotCidHex": snapshot_cid_hex,
        "foldedEventCount": snapshot.folded_event_count,
        "compactedParentHashes": compacted_parent_hashes_hex,
        "sealedSnapshotB64": sealed_snapshot_b64,
        "proof": proof,
        "syncedToStation": synced_to_station,
    }))
}

/// Create or open a selective single-event disclosure grant for a summoned Prism agent.
pub fn disclose_event(input: &Value) -> Result<Value> {
    disclose_event_in(&data_home()?, input)
}

pub fn disclose_event_in(data_home: &Path, input: &Value) -> Result<Value> {
    let id = load_or_create_identity(data_home)?;
    if input.get("mode").and_then(Value::as_str) == Some("open") {
        let sealed_b64 = input
            .get("sealedEventB64")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("blind_room_sealed_event_required"))?;
        let sealed = SealedRoomEvent::decode(&BASE64.decode(sealed_b64)?)
            .map_err(|e| anyhow!("blind_room_event_decode_failed: {e}"))?;
        let grant_val = input
            .get("grant")
            .ok_or_else(|| anyhow!("blind_room_disclosure_grant_required"))?;
        let grant = EventDisclosureGrant {
            room_id: decode_hex_fixed::<32>(
                grant_val["roomIdHex"]
                    .as_str()
                    .ok_or_else(|| anyhow!("blind_room_grant_invalid"))?,
                "roomIdHex",
            )?,
            epoch: grant_val["epoch"]
                .as_u64()
                .ok_or_else(|| anyhow!("blind_room_grant_invalid"))?,
            event_id: decode_hex_fixed::<16>(
                grant_val["eventIdHex"]
                    .as_str()
                    .ok_or_else(|| anyhow!("blind_room_grant_invalid"))?,
                "eventIdHex",
            )?,
            payload_cid: decode_hex_fixed::<32>(
                grant_val["payloadCidHex"]
                    .as_str()
                    .ok_or_else(|| anyhow!("blind_room_grant_invalid"))?,
                "payloadCidHex",
            )?,
            sender_x25519_public: decode_hex_fixed::<32>(
                grant_val["senderX25519PublicHex"]
                    .as_str()
                    .ok_or_else(|| anyhow!("blind_room_grant_invalid"))?,
                "senderX25519PublicHex",
            )?,
            ml_kem_ciphertext: BASE64.decode(
                grant_val["mlKemCiphertextB64"]
                    .as_str()
                    .ok_or_else(|| anyhow!("blind_room_grant_invalid"))?,
            )?,
            nonce: decode_hex_fixed::<12>(
                grant_val["nonceHex"]
                    .as_str()
                    .ok_or_else(|| anyhow!("blind_room_grant_invalid"))?,
                "nonceHex",
            )?,
            wrapped_dek: BASE64.decode(
                grant_val["wrappedDekB64"]
                    .as_str()
                    .ok_or_else(|| anyhow!("blind_room_grant_invalid"))?,
            )?,
        };
        let plaintext = open_disclosed_event_as_agent(&sealed, &grant, &id)?;
        return Ok(json!({
            "ok": true,
            "eventIdHex": encode_hex(&sealed.event_id),
            "plaintext": String::from_utf8_lossy(&plaintext),
        }));
    }

    let room_id_hex = input
        .get("roomId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let event_id_hex = input
        .get("eventIdHex")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_event_id_required"))?;
    let recipient: MemberDescriptor = serde_json::from_value(
        input
            .get("recipient")
            .cloned()
            .ok_or_else(|| anyhow!("blind_room_recipient_required"))?,
    )?;
    let room = load_room(data_home, &room_id_hex)?;
    let id = load_room_identity(data_home, &room)?;
    let epoch_state = reconstruct_epoch_state(&room, &id)?;
    let event_rec = room
        .events
        .iter()
        .find(|e| e.event_id_hex == event_id_hex)
        .ok_or_else(|| anyhow!("blind_room_event_not_found"))?;
    let sealed = SealedRoomEvent::decode(&BASE64.decode(&event_rec.sealed_event_b64)?)
        .map_err(|e| anyhow!("blind_room_event_decode_failed: {e}"))?;
    let grant =
        disclose_event_to_summoned_agent(&epoch_state, &sealed, &recipient.to_room_member_key()?)?;

    Ok(json!({
        "ok": true,
        "sealedEventB64": event_rec.sealed_event_b64,
        "grant": {
            "roomIdHex": encode_hex(&grant.room_id),
            "epoch": grant.epoch,
            "eventIdHex": encode_hex(&grant.event_id),
            "payloadCidHex": encode_hex(&grant.payload_cid),
            "senderX25519PublicHex": encode_hex(&grant.sender_x25519_public),
            "mlKemCiphertextB64": BASE64.encode(&grant.ml_kem_ciphertext),
            "nonceHex": encode_hex(&grant.nonce),
            "wrappedDekB64": BASE64.encode(&grant.wrapped_dek),
        }
    }))
}

/// Sign a $t$-of-$n$ HITL quorum receipt with this endpoint's ML-DSA-87 key.
pub fn quorum_sign(input: &Value) -> Result<Value> {
    quorum_sign_in(&data_home()?, input)
}

pub fn quorum_sign_in(data_home: &Path, input: &Value) -> Result<Value> {
    let id = load_or_create_identity(data_home)?;
    let domain = input
        .get("domain")
        .and_then(Value::as_str)
        .unwrap_or("lico.hitl.approval.v1");
    let subject = input
        .get("subject")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_quorum_subject_required"))?;
    let action_digest = decode_hex_fixed::<32>(
        input
            .get("actionDigestHex")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("blind_room_quorum_digest_required"))?,
        "actionDigestHex",
    )?;
    let epoch = input.get("epoch").and_then(Value::as_u64).unwrap_or(0);
    let now = now_unix_ms();
    let issued_at_ms = input
        .get("issuedAtMs")
        .and_then(Value::as_u64)
        .unwrap_or(now);
    let expires_at_ms = input
        .get("expiresAtMs")
        .and_then(Value::as_u64)
        .unwrap_or(issued_at_ms.saturating_add(300_000));
    let key_id = input
        .get("keyId")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| id.endpoint_id_hex());

    let receipt = QuorumReceipt {
        domain: domain.to_owned(),
        subject: subject.to_owned(),
        action_digest,
        epoch,
        issued_at_ms,
        expires_at_ms,
        signatures: Vec::new(),
    };
    let sig = id.sign_quorum(&key_id, &receipt)?;
    Ok(json!({
        "ok": true,
        "keyId": sig.key_id,
        "alg": sig.alg,
        "signatureB64": BASE64.encode(&sig.signature),
        "domain": domain,
        "subject": subject,
        "actionDigestHex": encode_hex(&action_digest),
        "epoch": epoch,
        "issuedAtMs": issued_at_ms,
        "expiresAtMs": expires_at_ms,
    }))
}

/// Verify a $t$-of-$n$ ML-DSA-87 HITL quorum receipt against its policy.
pub fn quorum_verify(input: &Value) -> Result<Value> {
    let min_signers = input
        .get("minSigners")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("blind_room_quorum_min_signers_required"))?
        as usize;
    let required_roles: Vec<String> = input
        .get("requiredRoles")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let eligible_members: Vec<MemberDescriptor> = serde_json::from_value(
        input
            .get("eligibleSigners")
            .cloned()
            .ok_or_else(|| anyhow!("blind_room_quorum_eligible_required"))?,
    )?;
    let policy = QuorumPolicy {
        min_signers,
        required_roles,
        eligible_signers: eligible_members
            .iter()
            .map(MemberDescriptor::to_quorum_member)
            .collect::<Result<Vec<_>>>()?,
    };
    let receipt_obj = input
        .get("receipt")
        .ok_or_else(|| anyhow!("blind_room_quorum_receipt_required"))?;
    let sigs_arr = receipt_obj
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("blind_room_quorum_signatures_required"))?;
    let mut signatures = Vec::with_capacity(sigs_arr.len());
    for s in sigs_arr {
        signatures.push(QuorumSignature {
            key_id: s["keyId"]
                .as_str()
                .ok_or_else(|| anyhow!("blind_room_sig_key_id_required"))?
                .to_owned(),
            alg: s["alg"].as_str().unwrap_or("ml-dsa-87").to_owned(),
            signature: BASE64.decode(
                s["signatureB64"]
                    .as_str()
                    .ok_or_else(|| anyhow!("blind_room_sig_b64_required"))?,
            )?,
        });
    }
    let issued_at_ms = receipt_obj["issuedAtMs"]
        .as_u64()
        .ok_or_else(|| anyhow!("blind_room_issued_at_required"))?;
    let expires_at_ms = receipt_obj["expiresAtMs"]
        .as_u64()
        .ok_or_else(|| anyhow!("blind_room_expires_at_required"))?;
    let receipt = QuorumReceipt {
        domain: receipt_obj["domain"]
            .as_str()
            .unwrap_or("lico.hitl.approval.v1")
            .to_owned(),
        subject: receipt_obj["subject"]
            .as_str()
            .ok_or_else(|| anyhow!("blind_room_subject_required"))?
            .to_owned(),
        action_digest: decode_hex_fixed::<32>(
            receipt_obj["actionDigestHex"]
                .as_str()
                .ok_or_else(|| anyhow!("blind_room_action_digest_required"))?,
            "actionDigestHex",
        )?,
        epoch: receipt_obj["epoch"].as_u64().unwrap_or(0),
        issued_at_ms,
        expires_at_ms,
        signatures,
    };
    let now_ms = input
        .get("nowMs")
        .and_then(Value::as_u64)
        .unwrap_or(issued_at_ms);
    let verified = verify_hitl_quorum(&policy, &receipt, now_ms)?;
    Ok(json!({
        "ok": true,
        "verified": true,
        "verifiedSigners": verified.verified_signers,
        "satisfiedRoles": verified.satisfied_roles,
    }))
}

/// Verify a candidate remote event against the room's local `BlindRoomCompactor`
/// Hash-DAG fail-closed (deterministically rejecting split-view equivocation forks).
pub fn verify_remote_event(input: &Value) -> Result<Value> {
    verify_remote_event_in(&data_home()?, input)
}

pub fn verify_remote_event_in(data_home: &Path, input: &Value) -> Result<Value> {
    let room_id_hex = input
        .get("roomId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let room = load_room(data_home, &room_id_hex)?;
    let id = load_room_identity(data_home, &room)?;
    let historical_epochs = reconstruct_historical_epoch_states(&room, &id);
    let mut compactor = reconstruct_compactor(&room, &id)?;
    let sealed_b64 = input
        .get("sealedEventB64")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_sealed_event_required"))?;
    let sealed = SealedRoomEvent::decode(&BASE64.decode(sealed_b64)?)
        .map_err(|e| anyhow!("blind_room_event_decode_failed: {e}"))?;
    let event_hash = decode_hex_fixed::<32>(
        input
            .get("eventHashHex")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("blind_room_event_hash_required"))?,
        "eventHashHex",
    )?;
    let sequence = input
        .get("sequence")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("blind_room_sequence_required"))?;
    let state_root = decode_hex_fixed::<32>(
        input
            .get("stateRootHex")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("blind_room_state_root_required"))?,
        "stateRootHex",
    )?;
    let enforce_event_hash = input
        .get("enforceEventHash")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let admitted = admit_event_for_compactor(
        &mut compactor,
        &historical_epochs,
        event_hash,
        sequence,
        &sealed,
        state_root,
        enforce_event_hash,
    )
    .map_err(|e| anyhow!("blind_room_dag_verification_failed: {e}"))?;
    let (undisclosed, plaintext) = match admitted {
        AdmittedRoomEvent::Opened(bytes) => {
            (false, json!(String::from_utf8_lossy(&bytes).into_owned()))
        }
        AdmittedRoomEvent::PriorEpochSealed => (true, Value::Null),
    };
    Ok(json!({
        "ok": true,
        "verified": true,
        "undisclosed": undisclosed,
        "plaintext": plaintext,
    }))
}

/// Verify a candidate remote snapshot and its `Pactium` consistency proof
/// fail-closed against the room's current state root.
pub fn verify_remote_snapshot(input: &Value) -> Result<Value> {
    verify_remote_snapshot_in(&data_home()?, input)
}

pub fn verify_remote_snapshot_in(data_home: &Path, input: &Value) -> Result<Value> {
    let room_id_hex = input
        .get("roomId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let room = load_room(data_home, &room_id_hex)?;
    let id = load_room_identity(data_home, &room)?;
    let mut compactor = reconstruct_compactor(&room, &id)?;
    let sealed_b64 = input
        .get("sealedSnapshotB64")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_sealed_snapshot_required"))?;
    let sealed = SealedRoomSnapshot::decode(&BASE64.decode(sealed_b64)?)
        .map_err(|e| anyhow!("blind_room_snapshot_decode_failed: {e}"))?;
    let proof: SnapshotConsistencyProof = serde_json::from_value(
        input
            .get("proof")
            .cloned()
            .ok_or_else(|| anyhow!("blind_room_snapshot_proof_required"))?,
    )?;
    ensure!(proof.envelope.is_some(), "blind_room_snapshot_unsigned");
    let policy = effective_epoch_quorum_policy(&room, sealed.epoch)?;
    ensure!(
        policy.min_signers >= 1,
        "blind_room_snapshot_min_signers_invalid: epoch={}",
        sealed.epoch
    );
    let authoritative_min_signers = policy.min_signers;
    let min_signers = match input.get("minSigners").and_then(Value::as_u64) {
        Some(v) => {
            let requested = usize::try_from(v)
                .map_err(|_| anyhow!("blind_room_snapshot_min_signers_invalid"))?;
            ensure!(
                requested >= authoritative_min_signers,
                "blind_room_snapshot_min_signers_below_policy: requested={requested} required={authoritative_min_signers}"
            );
            requested
        }
        None => authoritative_min_signers,
    };
    let key_map = build_authority_key_map(&policy);
    let resolver = |key_id: &str| key_map.get(key_id).cloned();
    let plaintext = compactor
        .verify_and_apply_remote_snapshot(&sealed, &proof, Some(&resolver), min_signers)
        .map_err(|e| anyhow!("blind_room_snapshot_verification_failed: {e}"))?;
    Ok(json!({
        "ok": true,
        "verified": true,
        "nextStateRootHex": encode_hex(&sealed.next_state_root),
        "plaintext": String::from_utf8_lossy(&plaintext),
    }))
}

const PEER_INVITE_PREFIX: &str = "licoroom1.";

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PeerInviteBundle {
    schema_version: u32,
    conversation_id: String,
    blind_room_id: String,
    epoch: u64,
    #[serde(default)]
    station_url: Option<String>,
    #[serde(default)]
    station_invitation: Option<String>,
    #[serde(default = "default_quorum_threshold")]
    quorum_threshold: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quorum_policy: Option<EpochTransitionQuorumPolicy>,
    state_root_hex: String,
    members: Vec<MemberDescriptor>,
    wrapped_epoch_key: WrappedEpochKeyWire,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    historical_epoch_keys: BTreeMap<u64, PersistedHistoricalEpoch>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    historical_quorum_policies: BTreeMap<u64, EpochTransitionQuorumPolicy>,
    #[serde(default)]
    bootstrap_identity: Option<PersistedIdentity>,
}

/// Export a self-contained `licoroom1.<base64url>` peer invite token (`A2`)
/// binding `(stationUrl, stationInvitation, conversationId, blindRoomId, wrappedEpochKey)`.
///
/// - When `includeHistory: true` (default for same-owner multi-device handoff,
///   e.g. Mac <-> Windows), re-wraps Epoch `0..=current` keys to the new seat so
///   the target device decrypts 100% of prior history & compacted snapshots!
/// - Signs a canonical `pactium.v1.epoch-transition` envelope and builds an
///   `EpochKeyBundle` (`wrappedKeys`) for all active members (`Carbon P0-2`).
pub fn export_peer_invite(input: &Value) -> Result<Value> {
    export_peer_invite_in(&data_home()?, input)
}

pub fn export_peer_invite_in(data_home: &Path, input: &Value) -> Result<Value> {
    let room_id_hex = input
        .get("roomId")
        .or_else(|| input.get("blindRoomId"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let _room_lock = lock_room(data_home, &room_id_hex)?;
    let mut room = load_room(data_home, &room_id_hex)?;
    let id = load_room_identity(data_home, &room)?;
    let push_transition = input
        .get("pushTransition")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| {
            !input
                .get("offline")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        });
    // Reconcile any existing pending transition under the room lock BEFORE
    // generating fresh epoch keys or overwriting `pending_epoch_transition` (`P1-02`).
    let _ = reconcile_pending_epoch_transition_before_rotation(
        data_home,
        &mut room,
        &id,
        push_transition,
        input,
    )?;
    let conversation_id = input
        .get("conversationId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| room.conversation_id.clone())
        .ok_or_else(|| anyhow!("blind_room_conversation_id_required"))?;

    let station_url = input
        .get("stationUrl")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| room.station_url.clone());
    let station_invitation = input
        .get("stationInvitation")
        .or_else(|| input.get("bearerToken"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| resolve_room_bearer_token(data_home, &room).ok().flatten());

    let peer_key_id = input
        .get("principal")
        .or_else(|| input.get("peerPrincipal"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mode = input.get("mode").and_then(Value::as_str).unwrap_or("");
    let default_include_history = match mode {
        "same_owner_device" => true,
        "external_peer" => false,
        _ => !peer_key_id
            .as_deref()
            .is_some_and(|p| p.starts_with("agent:")),
    };
    let include_history = input
        .get("includeHistory")
        .and_then(Value::as_bool)
        .unwrap_or(default_include_history);

    let (recipient_desc, bootstrap_identity) = if let Some(recipient_val) = input.get("recipient") {
        let desc: MemberDescriptor = serde_json::from_value(recipient_val.clone())
            .context("blind_room_invite_recipient_invalid")?;
        (desc, None)
    } else {
        let peer_id = EndpointPqIdentity::generate();
        let member_kind = if peer_key_id
            .as_deref()
            .is_some_and(|p| p.starts_with("agent:"))
        {
            "agent"
        } else {
            "human"
        };
        let desc = MemberDescriptor::from_identity(
            &peer_id,
            BlindRoomMemberRole::Member,
            member_kind,
            peer_key_id.clone(),
        );
        let persisted_peer = PersistedIdentity::from_identity(&peer_id);
        (desc, Some(persisted_peer))
    };

    // Preserve pre-rotation epoch in history BEFORE rotating.
    record_current_epoch_in_history(&mut room);
    let prev_epoch = room.epoch;
    let current_epoch = reconstruct_epoch_state(&room, &id)?;
    let room_id = decode_hex_fixed::<32>(&room.room_id_hex, "roomId")?;

    // Re-wrap all historical epochs (0..=prev_epoch) for `includeHistory: true`.
    // Public historical quorum policies (ZERO decryption keys!) are always
    // shared so external peers can authenticate prior-epoch undisclosed
    // snapshot checkpoints without ever falling back to current-epoch policy (`R4-P0-03`).
    let mut bundle_historical_keys = BTreeMap::new();
    let mut bundle_historical_quorum_policies = BTreeMap::new();
    for (&hist_epoch, hist_entry) in &room.historical_epoch_keys {
        if let Some(ref pol) = hist_entry.quorum_policy {
            bundle_historical_quorum_policies.insert(hist_epoch, pol.clone());
        }
    }
    for (&hist_epoch, pol) in &room.historical_quorum_policies {
        bundle_historical_quorum_policies
            .entry(hist_epoch)
            .or_insert_with(|| pol.clone());
    }
    if include_history {
        let recipient_core = recipient_desc.to_room_member_key()?;
        for (&hist_epoch, hist_entry) in &room.historical_epoch_keys {
            let hist_members_core = hist_entry
                .members
                .iter()
                .map(MemberDescriptor::to_room_member_key)
                .collect::<Result<Vec<_>>>()?;
            let sender_wrapped = hist_entry.wrapped_epoch_key.to_core()?;
            let rewrapped = rewrap_epoch_key_for_recipient(
                room_id,
                hist_epoch,
                hist_members_core,
                &id,
                &sender_wrapped,
                &recipient_core,
            )
            .with_context(|| format!("blind_room_historical_rewrap_failed: epoch={hist_epoch}"))?;
            bundle_historical_keys.insert(
                hist_epoch,
                PersistedHistoricalEpoch {
                    members: hist_entry.members.clone(),
                    wrapped_epoch_key: WrappedEpochKeyWire::from_core(&rewrapped),
                    quorum_policy: hist_entry.quorum_policy.clone(),
                },
            );
        }
    }

    let mut next_members = room.members.clone();
    if !next_members
        .iter()
        .any(|m| m.endpoint_id_hex == recipient_desc.endpoint_id_hex)
    {
        next_members.push(recipient_desc.clone());
    }
    let core_members = next_members
        .iter()
        .map(MemberDescriptor::to_room_member_key)
        .collect::<Result<Vec<_>>>()?;
    let (next_epoch_state, wrapped_keys) = rotate_room_epoch(&current_epoch, core_members)?;
    let wrapped_wire: Vec<WrappedEpochKeyWire> = wrapped_keys
        .iter()
        .map(WrappedEpochKeyWire::from_core)
        .collect();
    let self_hex = id.endpoint_id_hex();
    let self_wrapped = wrapped_wire
        .iter()
        .find(|w| w.recipient_endpoint_hex == self_hex)
        .cloned()
        .ok_or_else(|| anyhow!("blind_room_self_wrapped_missing"))?;
    let peer_wrapped = wrapped_wire
        .iter()
        .find(|w| w.recipient_endpoint_hex == recipient_desc.endpoint_id_hex)
        .cloned()
        .ok_or_else(|| anyhow!("blind_room_peer_wrapped_missing"))?;

    // Sign canonical `pactium.v1.epoch-transition` envelope under `prev_epoch` key (`Carbon P0-2`).
    let next_quorum_policy = build_station_quorum_policy(&next_members, room.quorum_threshold)?;
    let key_bundle_cid = compute_key_bundle_cid(
        &room.room_id_hex,
        prev_epoch,
        next_epoch_state.epoch,
        &next_members,
        &wrapped_wire,
    )?;
    let transition_core = EpochTransitionPayload {
        room_id: room.room_id_hex.clone(),
        prev_epoch,
        next_epoch: next_epoch_state.epoch,
        next_write_token_key_hash: hash_write_token_key(next_epoch_state.write_token_key()),
        next_tree_root_hex: Some(encode_hex(&next_epoch_state.tree_root_digest)),
        next_quorum_policy: Some(next_quorum_policy.clone()),
        key_bundle_cid: Some(key_bundle_cid),
        payload_cid: None,
        parent_hashes: None,
    };
    let self_key_id = self_member_key_id(&room, &id);
    let transition_envelope = sign_epoch_transition_envelope(
        &transition_core,
        &[(self_key_id.as_str(), id.ml_dsa_87_seed())],
    )
    .map_err(|e| anyhow!("blind_room_epoch_transition_sign_failed: {e}"))?;
    let transition_envelope_json = serde_json::to_value(&transition_envelope)?;
    let transition_event_payload = json!({
        "kind": EPOCH_TRANSITION_EVENT_KIND,
        "roomId": room.room_id_hex,
        "prevEpoch": prev_epoch,
        "nextEpoch": next_epoch_state.epoch,
        "members": next_members,
        "wrappedKeys": wrapped_wire,
        "pactiumEnvelope": transition_envelope_json,
    });
    let mut pending_transition = PendingEpochTransition {
        prev_epoch,
        next_epoch: next_epoch_state.epoch,
        envelope_json: transition_envelope_json.clone(),
        transition_payload: transition_event_payload,
        station_url: None,
        bundle_appended: false,
        bundle_payload_cid_hex: None,
        bundle_sealed_event_b64: None,
        bundle_sealed_event_id_hex: None,
        bundle_parent_hashes_hex: None,
        bundle_base_state_root_hex: None,
        bundle_event_hash_hex: None,
        bundle_state_root_hex: None,
        next_members: Some(next_members.clone()),
        next_self_wrapped_epoch_key: Some(self_wrapped.clone()),
        next_quorum_policy: Some(next_quorum_policy.clone()),
    };

    let mut transition_pushed = false;
    if push_transition && let Some(cfg) = transport_config_for(data_home, &room, input)? {
        publish_epoch_transition_on_station(
            data_home,
            &cfg,
            &mut room,
            &current_epoch,
            &next_epoch_state,
            &mut pending_transition,
        )?;
        transition_pushed = true;
    }

    room.epoch = next_epoch_state.epoch;
    room.members = next_members.clone();
    room.self_wrapped_epoch_key = self_wrapped;
    room.quorum_threshold = next_quorum_policy.min_signers;
    room.quorum_policy = Some(next_quorum_policy.clone());
    record_current_epoch_in_history(&mut room);
    room.pending_epoch_transition = if transition_pushed {
        None
    } else {
        Some(pending_transition)
    };
    if room.conversation_id.is_none() {
        room.conversation_id = Some(conversation_id.clone());
    }
    save_room(data_home, &room)?;

    let bundle = PeerInviteBundle {
        schema_version: 1,
        conversation_id: conversation_id.clone(),
        blind_room_id: room.room_id_hex.clone(),
        epoch: next_epoch_state.epoch,
        station_url: station_url.clone(),
        station_invitation,
        quorum_threshold: room.quorum_threshold,
        quorum_policy: Some(next_quorum_policy),
        state_root_hex: room.current_state_root_hex.clone(),
        members: next_members,
        wrapped_epoch_key: peer_wrapped,
        historical_epoch_keys: bundle_historical_keys,
        historical_quorum_policies: bundle_historical_quorum_policies,
        bootstrap_identity,
    };
    let encoded_json = serde_json::to_vec(&bundle)?;
    let token = format!("{PEER_INVITE_PREFIX}{}", BASE64URL.encode(&encoded_json));

    Ok(json!({
        "ok": true,
        "conversationId": conversation_id,
        "roomId": room.room_id_hex,
        "epoch": next_epoch_state.epoch,
        "includeHistory": include_history,
        "historicalEpochCount": bundle.historical_epoch_keys.len(),
        "transitionPushed": transition_pushed,
        "stationUrl": station_url,
        "peerEndpointIdHex": recipient_desc.endpoint_id_hex,
        "wrappedKeys": wrapped_wire,
        "epochTransitionEnvelope": transition_envelope_json,
        "inviteToken": token,
    }))
}

/// Revoke a room member and rotate the room to `epoch + 1` with fresh
/// `WrappedEpochKey`s for all surviving members (excluding the revoked member)
/// plus a signed `pactium.v1.epoch-transition` envelope (`Carbon P0-2`).
pub fn revoke_peer(input: &Value) -> Result<Value> {
    revoke_peer_in(&data_home()?, input)
}

pub fn revoke_peer_in(data_home: &Path, input: &Value) -> Result<Value> {
    let room_id_hex = input
        .get("roomId")
        .or_else(|| input.get("blindRoomId"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let target_endpoint = input
        .get("revokedEndpointIdHex")
        .or_else(|| input.get("endpointIdHex"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let target_key_id = input
        .get("principal")
        .or_else(|| input.get("keyId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    ensure!(
        target_endpoint.is_some() || target_key_id.is_some(),
        "blind_room_revoke_target_required"
    );

    let _room_lock = lock_room(data_home, &room_id_hex)?;
    let mut room = load_room(data_home, &room_id_hex)?;
    let id = load_room_identity(data_home, &room)?;
    let self_hex = id.endpoint_id_hex();
    let offline = input
        .get("offline")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // Reconcile any existing pending transition under the room lock BEFORE
    // resolving revoke targets or generating fresh epoch keys (`P1-02`).
    let _ = reconcile_pending_epoch_transition_before_rotation(
        data_home, &mut room, &id, !offline, input,
    )?;

    let mut revoked_endpoints = Vec::new();
    let next_members: Vec<MemberDescriptor> = room
        .members
        .iter()
        .filter(|m| {
            let matches_ep = target_endpoint.is_some_and(|ep| m.endpoint_id_hex == ep);
            let matches_key = target_key_id.is_some_and(|kid| m.key_id.as_deref() == Some(kid));
            if matches_ep || matches_key {
                revoked_endpoints.push(m.endpoint_id_hex.clone());
                false
            } else {
                true
            }
        })
        .cloned()
        .collect();
    ensure!(
        !revoked_endpoints.is_empty(),
        "blind_room_revoke_member_not_found"
    );
    ensure!(
        next_members.iter().any(|m| m.endpoint_id_hex == self_hex),
        "blind_room_cannot_revoke_self"
    );

    record_current_epoch_in_history(&mut room);
    let prev_epoch = room.epoch;
    let current_epoch = reconstruct_epoch_state(&room, &id)?;
    let core_members = next_members
        .iter()
        .map(MemberDescriptor::to_room_member_key)
        .collect::<Result<Vec<_>>>()?;
    let (next_epoch_state, wrapped_keys) = rotate_room_epoch(&current_epoch, core_members)?;
    let wrapped_wire: Vec<WrappedEpochKeyWire> = wrapped_keys
        .iter()
        .map(WrappedEpochKeyWire::from_core)
        .collect();
    let self_wrapped = wrapped_wire
        .iter()
        .find(|w| w.recipient_endpoint_hex == self_hex)
        .cloned()
        .ok_or_else(|| anyhow!("blind_room_self_wrapped_missing"))?;

    let next_quorum_policy = build_station_quorum_policy(&next_members, room.quorum_threshold)?;
    let key_bundle_cid = compute_key_bundle_cid(
        &room.room_id_hex,
        prev_epoch,
        next_epoch_state.epoch,
        &next_members,
        &wrapped_wire,
    )?;
    let transition_core = EpochTransitionPayload {
        room_id: room.room_id_hex.clone(),
        prev_epoch,
        next_epoch: next_epoch_state.epoch,
        next_write_token_key_hash: hash_write_token_key(next_epoch_state.write_token_key()),
        next_tree_root_hex: Some(encode_hex(&next_epoch_state.tree_root_digest)),
        next_quorum_policy: Some(next_quorum_policy.clone()),
        key_bundle_cid: Some(key_bundle_cid),
        payload_cid: None,
        parent_hashes: None,
    };
    let self_key_id = self_member_key_id(&room, &id);
    let transition_envelope = sign_epoch_transition_envelope(
        &transition_core,
        &[(self_key_id.as_str(), id.ml_dsa_87_seed())],
    )
    .map_err(|e| anyhow!("blind_room_epoch_transition_sign_failed: {e}"))?;
    let transition_envelope_json = serde_json::to_value(&transition_envelope)?;
    let transition_event_payload = json!({
        "kind": EPOCH_TRANSITION_EVENT_KIND,
        "roomId": room.room_id_hex,
        "prevEpoch": prev_epoch,
        "nextEpoch": next_epoch_state.epoch,
        "revokedEndpoints": revoked_endpoints,
        "members": next_members,
        "wrappedKeys": wrapped_wire,
        "pactiumEnvelope": transition_envelope_json,
    });
    let mut pending_transition = PendingEpochTransition {
        prev_epoch,
        next_epoch: next_epoch_state.epoch,
        envelope_json: transition_envelope_json.clone(),
        transition_payload: transition_event_payload,
        station_url: None,
        bundle_appended: false,
        bundle_payload_cid_hex: None,
        bundle_sealed_event_b64: None,
        bundle_sealed_event_id_hex: None,
        bundle_parent_hashes_hex: None,
        bundle_base_state_root_hex: None,
        bundle_event_hash_hex: None,
        bundle_state_root_hex: None,
        next_members: Some(next_members.clone()),
        next_self_wrapped_epoch_key: Some(self_wrapped.clone()),
        next_quorum_policy: Some(next_quorum_policy.clone()),
    };

    let mut transition_pushed = false;
    if !offline && let Some(cfg) = transport_config_for(data_home, &room, input)? {
        publish_epoch_transition_on_station(
            data_home,
            &cfg,
            &mut room,
            &current_epoch,
            &next_epoch_state,
            &mut pending_transition,
        )?;
        transition_pushed = true;
    }

    room.epoch = next_epoch_state.epoch;
    room.members = next_members.clone();
    room.self_wrapped_epoch_key = self_wrapped;
    room.quorum_threshold = next_quorum_policy.min_signers;
    room.quorum_policy = Some(next_quorum_policy);
    record_current_epoch_in_history(&mut room);
    room.pending_epoch_transition = if transition_pushed {
        None
    } else {
        Some(pending_transition)
    };
    save_room(data_home, &room)?;

    Ok(json!({
        "ok": true,
        "roomId": room.room_id_hex,
        "prevEpoch": prev_epoch,
        "epoch": next_epoch_state.epoch,
        "revokedEndpoints": revoked_endpoints,
        "memberCount": room.members.len(),
        "transitionPushed": transition_pushed,
        "wrappedKeys": wrapped_wire,
        "epochTransitionEnvelope": transition_envelope_json,
    }))
}

/// Join a `Prism` blind room as a peer `Lico-CLI` endpoint (`A2`) using a
/// self-contained `licoroom1.<base64url>` invite token.
///
/// Never clobbers global `blind-rooms/identity.json`: any `bootstrapIdentity`
/// carried in the invite is stored exclusively as a per-room sealed
/// `seatIdentity` inside `<rooms>/<room_id>.json` (`WIN-P0-06`).
pub fn join_peer_invite(input: &Value) -> Result<Value> {
    join_peer_invite_in(&data_home()?, input)
}

pub fn join_peer_invite_in(data_home: &Path, input: &Value) -> Result<Value> {
    let raw_token = input
        .get("invite")
        .or_else(|| input.get("inviteToken"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("blind_room_invite_token_required"))?;
    let payload_b64 = raw_token
        .strip_prefix(PEER_INVITE_PREFIX)
        .ok_or_else(|| anyhow!("blind_room_invite_token_invalid"))?;
    let payload_bytes = BASE64URL
        .decode(payload_b64)
        .context("blind_room_invite_token_decode_failed")?;
    let bundle: PeerInviteBundle =
        serde_json::from_slice(&payload_bytes).context("blind_room_invite_bundle_invalid")?;
    ensure!(
        bundle.schema_version == 1,
        "blind_room_invite_schema_unsupported"
    );

    // Never overwrite global `identity.json` (`WIN-P0-06`): if the invite
    // carries a bootstrap seat identity for a different endpoint ID, persist it
    // exclusively inside this room's `seatIdentity` sealed custody!
    let existing_id = load_or_create_identity(data_home)?;
    let seat_identity =
        if existing_id.endpoint_id_hex() != bundle.wrapped_epoch_key.recipient_endpoint_hex {
            bundle.bootstrap_identity.clone()
        } else {
            None
        };

    let join_params = json!({
        "roomId": bundle.blind_room_id,
        "conversationId": bundle.conversation_id,
        "epoch": bundle.epoch,
        "stationUrl": bundle.station_url,
        "bearerToken": bundle.station_invitation,
        "quorumThreshold": bundle.quorum_threshold,
        "quorumPolicy": bundle.quorum_policy,
        "stateRootHex": bundle.state_root_hex,
        "members": bundle.members,
        "wrappedKey": bundle.wrapped_epoch_key,
        "historicalEpochKeys": bundle.historical_epoch_keys,
        "historicalQuorumPolicies": bundle.historical_quorum_policies,
        "seatIdentity": seat_identity,
        "allowInsecureLoopback": input.get("allowInsecureLoopback").and_then(Value::as_bool).unwrap_or(false),
    });
    let mut joined = join_room_in(data_home, &join_params)?;
    if let Some(obj) = joined.as_object_mut() {
        obj.insert("conversationId".to_owned(), json!(bundle.conversation_id));
        obj.insert("stationUrl".to_owned(), json!(bundle.station_url));
    }
    Ok(joined)
}

/// Return all conversation `eventId` values already persisted in a local blind
/// room's decrypted events or compacted snapshots so the conversation host can
/// track local-export progress independently of station delivery sequences
/// (`R2B-P1-09`). When `synced_only` is `true`, local offline-only events that
/// have not yet been acknowledged by the station are excluded.
pub fn known_conversation_event_ids_in(
    data_home: &Path,
    room_id_hex: &str,
    synced_only: bool,
) -> Result<std::collections::BTreeSet<String>> {
    let mut ids = std::collections::BTreeSet::new();
    let Ok(room) = load_room(data_home, room_id_hex) else {
        return Ok(ids);
    };
    for ev in &room.events {
        if synced_only && !ev.synced_to_station {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(&ev.plaintext_utf8)
            && let Some(eid) = parsed.get("eventId").and_then(Value::as_str)
            && !eid.trim().is_empty()
        {
            ids.insert(eid.trim().to_owned());
        }
    }
    for snap in &room.snapshots {
        if synced_only && !snap.synced_to_station {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(&snap.plaintext_utf8)
            && let Some(folded) = parsed.get("foldedEvents").and_then(Value::as_array)
        {
            for ev in folded {
                if let Some(eid) = ev.get("eventId").and_then(Value::as_str)
                    && !eid.trim().is_empty()
                {
                    ids.insert(eid.trim().to_owned());
                }
            }
        }
    }
    Ok(ids)
}

/// Return `(current_room_epoch, eventId -> original_epoch)` for a bound room so
/// snapshot compaction enforces strict per-epoch disclosure boundaries (`P0-04`).
pub fn conversation_event_epochs_in(
    data_home: &Path,
    room_id_hex: &str,
) -> Result<(u64, BTreeMap<String, u64>)> {
    let room = load_room(data_home, room_id_hex)?;
    let mut map = BTreeMap::new();
    for ev in &room.events {
        if let Ok(parsed) = serde_json::from_str::<Value>(&ev.plaintext_utf8)
            && let Some(eid) = parsed.get("eventId").and_then(Value::as_str)
            && !eid.trim().is_empty()
        {
            map.entry(eid.trim().to_owned()).or_insert(ev.epoch);
        }
    }
    for snap in &room.snapshots {
        if let Ok(parsed) = serde_json::from_str::<Value>(&snap.plaintext_utf8)
            && let Some(folded) = parsed.get("foldedEvents").and_then(Value::as_array)
        {
            for ev in folded {
                if let Some(eid) = ev.get("eventId").and_then(Value::as_str)
                    && !eid.trim().is_empty()
                {
                    map.entry(eid.trim().to_owned()).or_insert(snap.epoch);
                }
            }
        }
    }
    Ok((room.epoch, map))
}

/// Safe plaintext cap per `foldedEpochChunks` AEAD chunk so serialized +
/// sealed envelopes always remain comfortably beneath `cordinary::blind_room::MAX_ROOM_EVENT_BYTES`
/// (512 KiB).
pub const MAX_FOLDED_EPOCH_CHUNK_PLAINTEXT_BYTES: usize = 384 * 1024;

/// Pack a slice of epoch-scoped events into one or more JSON chunk payloads,
/// each strictly `<= max_chunk_bytes` (`R4-P0-04`). Returns an error if any
/// individual event exceeds `max_chunk_bytes` instead of silently dropping it.
pub fn pack_folded_epoch_chunks_json(
    epoch: u64,
    events: &[Value],
    max_chunk_bytes: usize,
) -> Result<Vec<Vec<u8>>> {
    let mut chunks = Vec::new();
    let mut current_batch: Vec<Value> = Vec::new();
    let mut part_index = 0_usize;

    for ev in events {
        let mut candidate = current_batch.clone();
        candidate.push(ev.clone());
        let candidate_bytes = serde_json::to_vec(&json!({
            "epoch": epoch,
            "partIndex": part_index,
            "events": candidate,
        }))?;
        if candidate_bytes.len() <= max_chunk_bytes {
            current_batch.push(ev.clone());
            continue;
        }
        if !current_batch.is_empty() {
            let flush_bytes = serde_json::to_vec(&json!({
                "epoch": epoch,
                "partIndex": part_index,
                "events": current_batch,
            }))?;
            chunks.push(flush_bytes);
            part_index += 1;
            current_batch.clear();
        }
        let single_bytes = serde_json::to_vec(&json!({
            "epoch": epoch,
            "partIndex": part_index,
            "events": [ev],
        }))?;
        ensure!(
            single_bytes.len() <= max_chunk_bytes,
            "blind_room_folded_epoch_event_too_large: epoch={epoch} bytes={} max={max_chunk_bytes}",
            single_bytes.len()
        );
        current_batch.push(ev.clone());
    }
    if !current_batch.is_empty() {
        let final_bytes = serde_json::to_vec(&json!({
            "epoch": epoch,
            "partIndex": part_index,
            "events": current_batch,
        }))?;
        chunks.push(final_bytes);
    }
    Ok(chunks)
}

/// Seal a prior-epoch folded conversation chunk under that epoch's own key so
/// `includeHistory: false` peers joining in a later epoch cannot decrypt it
/// (`P0-04`), while `includeHistory: true` same-owner devices open it cleanly.
pub fn seal_folded_epoch_chunk_in(
    data_home: &Path,
    room_id_hex: &str,
    epoch: u64,
    plaintext: &[u8],
) -> Result<Option<String>> {
    let room = load_room(data_home, room_id_hex)?;
    let id = load_room_identity(data_home, &room)?;
    let hist = reconstruct_historical_epoch_states(&room, &id);
    let Some(state) = hist.get(&epoch) else {
        return Ok(None);
    };
    let sealed = seal_event(state, &[], plaintext)?;
    let encoded = sealed
        .encode()
        .map_err(|e| anyhow!("blind_room_encode_folded_chunk_failed: {e}"))?;
    Ok(Some(BASE64.encode(encoded)))
}

/// Open a prior-epoch folded conversation chunk ONLY if this seat holds that
/// epoch's key (returns `Ok(None)` for `includeHistory: false` seats without
/// error, enforcing cryptographic epoch disclosure boundaries, `P0-04`).
pub fn open_folded_epoch_chunk_in(
    data_home: &Path,
    room_id_hex: &str,
    epoch: u64,
    sealed_b64: &str,
) -> Result<Option<Vec<u8>>> {
    let room = load_room(data_home, room_id_hex)?;
    let id = load_room_identity(data_home, &room)?;
    let hist = reconstruct_historical_epoch_states(&room, &id);
    let Some(state) = hist.get(&epoch) else {
        return Ok(None);
    };
    let raw = BASE64
        .decode(sealed_b64)
        .context("blind_room_folded_chunk_b64_invalid")?;
    let sealed = SealedRoomEvent::decode(&raw)
        .map_err(|e| anyhow!("blind_room_folded_chunk_decode_failed: {e}"))?;
    ensure!(
        sealed.epoch == epoch && sealed.room_id == state.room_id,
        "blind_room_folded_chunk_epoch_mismatch"
    );
    let pt = open_room_event(state, &sealed)
        .map_err(|e| anyhow!("blind_room_folded_chunk_open_failed: {e}"))?;
    Ok(Some(pt))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_party_blind_room_end_to_end_compaction_disclosure_quorum_and_tamper_rejection() {
        let alice_home = tempfile::tempdir().expect("alice home");
        let bob_home = tempfile::tempdir().expect("bob home");
        let carol_home = tempfile::tempdir().expect("carol home");
        let agent_home = tempfile::tempdir().expect("agent home");

        let alice_id = identity_in(alice_home.path()).expect("alice id");
        let bob_id = identity_in(bob_home.path()).expect("bob id");
        let carol_id = identity_in(carol_home.path()).expect("carol id");
        let agent_id = identity_in(agent_home.path()).expect("agent id");

        let members = json!([
            {
                "endpointIdHex": alice_id["endpointIdHex"],
                "role": "state_authority",
                "memberKind": "human",
                "keyId": "alice",
                "x25519PublicHex": alice_id["x25519PublicHex"],
                "mlKem768PublicB64": alice_id["mlKem768PublicB64"],
                "mlDsa87PublicB64": alice_id["mlDsa87PublicB64"],
            },
            {
                "endpointIdHex": bob_id["endpointIdHex"],
                "role": "member",
                "memberKind": "human",
                "keyId": "bob",
                "x25519PublicHex": bob_id["x25519PublicHex"],
                "mlKem768PublicB64": bob_id["mlKem768PublicB64"],
                "mlDsa87PublicB64": bob_id["mlDsa87PublicB64"],
            },
            {
                "endpointIdHex": carol_id["endpointIdHex"],
                "role": "member",
                "memberKind": "human",
                "keyId": "carol",
                "x25519PublicHex": carol_id["x25519PublicHex"],
                "mlKem768PublicB64": carol_id["mlKem768PublicB64"],
                "mlDsa87PublicB64": carol_id["mlDsa87PublicB64"],
            }
        ]);

        // 1. Alice creates room; Bob & Carol join with their hybrid PQ wrapped keys.
        let created = create_room_in(
            alice_home.path(),
            &json!({
                "conversationId": "conv-prism-blind-1",
                "quorumThreshold": 2,
                "members": members,
            }),
        )
        .expect("create room");
        let room_id = created["roomId"].as_str().unwrap();

        let bob_joined = join_room_in(
            bob_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "conv-prism-blind-1",
                "epoch": 0,
                "members": created["members"],
                "wrappedKeys": created["wrappedKeys"],
            }),
        )
        .expect("bob join");
        assert_eq!(bob_joined["ok"], true);

        let carol_joined = join_room_in(
            carol_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "conv-prism-blind-1",
                "epoch": 0,
                "members": created["members"],
                "wrappedKeys": created["wrappedKeys"],
            }),
        )
        .expect("carol join");
        assert_eq!(carol_joined["ok"], true);

        // 2. Alice appends an encrypted Prism workcard delta (independent per-event DEK).
        let ev1 = append_event_in(
            alice_home.path(),
            &json!({
                "roomId": room_id,
                "plaintext": "SECRET-PRISM-WORKCARD-ALPHA",
                "offline": true,
            }),
        )
        .expect("append ev1");
        assert_eq!(ev1["ok"], true);

        // Bob verifies & decrypts ev1 fail-closed.
        let bob_verified = verify_remote_event_in(
            bob_home.path(),
            &json!({
                "roomId": room_id,
                "sealedEventB64": ev1["sealedEventB64"],
                "eventHashHex": ev1["eventHashHex"],
                "sequence": ev1["sequence"],
                "stateRootHex": ev1["stateRootHex"],
            }),
        )
        .expect("bob verifies ev1");
        assert_eq!(bob_verified["plaintext"], "SECRET-PRISM-WORKCARD-ALPHA");

        // 3. Selective single-event disclosure to a summoned Prism agent.
        let disclosed = disclose_event_in(
            alice_home.path(),
            &json!({
                "roomId": room_id,
                "eventIdHex": ev1["eventIdHex"],
                "recipient": {
                    "endpointIdHex": agent_id["endpointIdHex"],
                    "role": "member",
                    "memberKind": "agent",
                    "x25519PublicHex": agent_id["x25519PublicHex"],
                    "mlKem768PublicB64": agent_id["mlKem768PublicB64"],
                    "mlDsa87PublicB64": agent_id["mlDsa87PublicB64"],
                }
            }),
        )
        .expect("disclose ev1");
        let agent_opened = disclose_event_in(
            agent_home.path(),
            &json!({
                "mode": "open",
                "sealedEventB64": disclosed["sealedEventB64"],
                "grant": disclosed["grant"],
            }),
        )
        .expect("agent opens disclosed ev1");
        assert_eq!(agent_opened["plaintext"], "SECRET-PRISM-WORKCARD-ALPHA");

        // 4. 2-of-3 ML-DSA-87 HITL quorum approval receipt.
        let sig_alice = quorum_sign_in(
            alice_home.path(),
            &json!({
                "keyId": "alice",
                "subject": "approve-prism-card-1",
                "actionDigestHex": ev1["payloadCidHex"],
                "issuedAtMs": 1_700_000_000_000_u64,
                "expiresAtMs": 1_700_000_060_000_u64,
            }),
        )
        .expect("alice signs quorum");
        let sig_bob = quorum_sign_in(
            bob_home.path(),
            &json!({
                "keyId": "bob",
                "subject": "approve-prism-card-1",
                "actionDigestHex": ev1["payloadCidHex"],
                "issuedAtMs": 1_700_000_000_000_u64,
                "expiresAtMs": 1_700_000_060_000_u64,
            }),
        )
        .expect("bob signs quorum");
        let verified_quorum = quorum_verify(&json!({
            "minSigners": 2,
            "requiredRoles": ["state_authority"],
            "eligibleSigners": created["members"],
            "nowMs": 1_700_000_010_000_u64,
            "receipt": {
                "domain": "lico.hitl.approval.v1",
                "subject": "approve-prism-card-1",
                "actionDigestHex": ev1["payloadCidHex"],
                "epoch": 0,
                "issuedAtMs": 1_700_000_000_000_u64,
                "expiresAtMs": 1_700_000_060_000_u64,
                "signatures": [sig_alice, sig_bob],
            }
        }))
        .expect("2-of-3 quorum passes");
        assert_eq!(verified_quorum["verified"], true);

        // 5. Alice compacts encrypted visual-card snapshot + Pactium proof; Bob verifies it!
        let compacted = compact_snapshot_in(
            alice_home.path(),
            &json!({
                "roomId": room_id,
                "visualState": { "workcards": [{ "id": "wc-1", "status": "approved" }] },
                "offline": true,
            }),
        )
        .expect("compact snapshot");
        let bob_snap_ok = verify_remote_snapshot_in(
            bob_home.path(),
            &json!({
                "roomId": room_id,
                "sealedSnapshotB64": compacted["sealedSnapshotB64"],
                "proof": compacted["proof"],
            }),
        )
        .expect("bob verifies compacted snapshot");
        assert_eq!(bob_snap_ok["verified"], true);

        // 6. Malicious server tampers with snapshot nextStateRoot -> Bob MUST reject!
        let mut bad_proof = compacted["proof"].clone();
        let arr = bad_proof["nextStateRoot"]
            .as_array_mut()
            .expect("nextStateRoot array present");
        let first = arr.first_mut().expect("nextStateRoot non-empty");
        *first = json!(first.as_u64().unwrap() ^ 0xFF);
        assert!(
            verify_remote_snapshot_in(
                bob_home.path(),
                &json!({
                    "roomId": room_id,
                    "sealedSnapshotB64": compacted["sealedSnapshotB64"],
                    "proof": bad_proof,
                }),
            )
            .is_err(),
            "tampered snapshot proof MUST be rejected fail-closed"
        );
    }

    #[test]
    fn transport_config_wires_private_ca_extra_roots_from_persisted_and_call_overrides() {
        let home = tempfile::tempdir().expect("home");
        let created = create_room_in(
            home.path(),
            &json!({
                "stationUrl": "https://127.0.0.1:8443",
                "bearerToken": "test-tok",
                "caCertPath": "/tmp/ca-primary.pem",
                "extraRoots": ["/tmp/ca-secondary.pem"],
            }),
        )
        .expect("create room with caCertPath");
        let room_id = created["roomId"].as_str().unwrap();
        let room = load_room(home.path(), room_id).expect("load room");
        let cfg = transport_config_for(
            home.path(),
            &room,
            &json!({
                "caCertPath": "/tmp/ca-override.pem",
                "extraRoots": ["/tmp/ca-primary.pem", "/tmp/ca-extra.pem"],
            }),
        )
        .expect("transport config")
        .expect("some config");
        assert!(!cfg.allow_insecure_loopback);
        assert_eq!(
            cfg.extra_roots,
            vec![
                PathBuf::from("/tmp/ca-primary.pem"),
                PathBuf::from("/tmp/ca-secondary.pem"),
                PathBuf::from("/tmp/ca-override.pem"),
                PathBuf::from("/tmp/ca-extra.pem"),
            ]
        );
    }

    #[test]
    fn concurrent_same_room_appends_never_clobber_or_lose_events() {
        let home = tempfile::tempdir().expect("home");
        let created = create_room_in(home.path(), &json!({ "conversationId": "room-lock" }))
            .expect("create room");
        let room_id = created["roomId"].as_str().unwrap().to_owned();

        let mut handles = Vec::new();
        for worker in 0..8 {
            let root = home.path().to_path_buf();
            let rid = room_id.clone();
            handles.push(std::thread::spawn(move || {
                append_event_in(
                    &root,
                    &json!({
                        "roomId": rid,
                        "plaintext": format!("worker-{worker}-msg"),
                        "offline": true,
                    }),
                )
                .expect("concurrent append must succeed")
            }));
        }
        for h in handles {
            h.join().expect("thread join");
        }
        let room = load_room(home.path(), &room_id).expect("room json stays intact");
        assert_eq!(room.events.len(), 8);
        assert_eq!(room.last_sequence, 8);
    }

    #[test]
    fn peer_invite_and_join_round_trip_enables_e2ee_verification_without_bridge() {
        let host_home = tempfile::tempdir().expect("host home");
        let peer_home = tempfile::tempdir().expect("peer home");
        let created = create_room_in(
            host_home.path(),
            &json!({
                "conversationId": "lico-group-default",
                "stationUrl": "wss://hel1-station.badtower.com/room",
                "bearerToken": "station-inv-1",
            }),
        )
        .expect("create room");
        let room_id = created["roomId"].as_str().unwrap();

        let invite = export_peer_invite_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "lico-group-default",
                "principal": "agent:chatgpt-bot",
                "offline": true,
            }),
        )
        .expect("export peer invite");
        let token = invite["inviteToken"].as_str().unwrap();
        assert!(token.starts_with(PEER_INVITE_PREFIX));

        let joined = join_peer_invite_in(peer_home.path(), &json!({ "invite": token }))
            .expect("join peer invite");
        assert_eq!(joined["roomId"], room_id);
        assert_eq!(joined["conversationId"], "lico-group-default");
        assert_eq!(joined["epoch"], invite["epoch"]);

        // Host seals an event under the rotated epoch; cloud peer verifies & decrypts it.
        let ev = append_event_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "plaintext": "hello cloud peer",
                "offline": true,
            }),
        )
        .expect("host append");
        let verified = verify_remote_event_in(
            peer_home.path(),
            &json!({
                "roomId": room_id,
                "sealedEventB64": ev["sealedEventB64"],
                "eventHashHex": ev["eventHashHex"],
                "sequence": ev["sequence"],
                "stateRootHex": ev["stateRootHex"],
            }),
        )
        .expect("peer verifies host sealed event");
        assert_eq!(verified["plaintext"], "hello cloud peer");
    }

    #[test]
    fn cross_epoch_sync_advances_dag_past_prior_epoch_and_exchanges_new_epoch_messages() {
        let host_home = tempfile::tempdir().expect("host home");
        let peer_home = tempfile::tempdir().expect("peer home");

        // 1. Home-A creates room at epoch 0 and appends an epoch-0 message before inviting Home-B.
        let created = create_room_in(
            host_home.path(),
            &json!({
                "conversationId": "lico-group-default",
                "stationUrl": "wss://hel1-station.badtower.com/room",
                "bearerToken": "station-inv-cross-epoch",
            }),
        )
        .expect("create room");
        let room_id = created["roomId"].as_str().unwrap();

        let ev0 = append_event_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "plaintext": "SECRET-EPOCH-0-BEFORE-INVITE",
                "offline": true,
            }),
        )
        .expect("append epoch-0 event");
        assert_eq!(ev0["epoch"], 0);

        // 2. Home-A rotates to epoch 1 via peer invite; Home-B joins at epoch 1.
        let invite = export_peer_invite_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "lico-group-default",
                "principal": "agent:chatgpt-bot",
                "offline": true,
            }),
        )
        .expect("export peer invite");
        assert_eq!(invite["epoch"], 1);
        let token = invite["inviteToken"].as_str().unwrap();

        let joined = join_peer_invite_in(peer_home.path(), &json!({ "invite": token }))
            .expect("peer joins at epoch 1");
        assert_eq!(joined["epoch"], 1);

        let to_inbound = |ev: &Value| -> RoomInboundEvent {
            RoomInboundEvent {
                delivery_sequence: ev["sequence"].as_u64().unwrap(),
                event_hash: decode_hex_fixed::<32>(ev["eventHashHex"].as_str().unwrap(), "hash")
                    .unwrap(),
                epoch: ev["epoch"].as_u64().unwrap(),
                parent_hashes: ev["parentHashes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| decode_hex_fixed::<32>(p.as_str().unwrap(), "parent").unwrap())
                    .collect(),
                payload_cid: decode_hex_fixed::<32>(ev["payloadCidHex"].as_str().unwrap(), "cid")
                    .unwrap(),
                encrypted_event: BASE64
                    .decode(ev["sealedEventB64"].as_str().unwrap())
                    .unwrap(),
                state_root: decode_hex_fixed::<32>(ev["stateRootHex"].as_str().unwrap(), "root")
                    .unwrap(),
                pactium_envelope_json: None,
            }
        };

        // 3. Home-B syncs epoch-0 event from station: MUST advance Hash-DAG as undisclosed commit.
        let mut peer_room = load_room(peer_home.path(), room_id).expect("peer room");
        let peer_id = load_room_identity(peer_home.path(), &peer_room).expect("peer identity");
        let mut peer_hist = reconstruct_historical_epoch_states(&peer_room, &peer_id);
        let mut peer_compactor =
            reconstruct_compactor(&peer_room, &peer_id).expect("peer compactor");
        let inbound_ev0 = to_inbound(&ev0);
        let (ev0_summary, ev0_is_new) = apply_inbound_room_event(
            &mut peer_room,
            &mut peer_compactor,
            &peer_id,
            &mut peer_hist,
            &inbound_ev0,
        )
        .expect("epoch-0 event must advance DAG as undisclosed commit");
        assert!(ev0_is_new);
        assert_eq!(ev0_summary["undisclosed"], true);
        assert!(ev0_summary["plaintext"].is_null());
        peer_room.head_hashes_hex = peer_compactor
            .heads()
            .iter()
            .map(|h| encode_hex(h))
            .collect();
        save_room(peer_home.path(), &peer_room).expect("save peer room after epoch-0 sync");
        assert_eq!(
            peer_room.head_hashes_hex,
            vec![ev0["eventHashHex"].as_str().unwrap().to_owned()]
        );

        // 4. Home-A appends epoch-1 message (parent = ev0); Home-B reloads compactor & decrypts it.
        let ev1 = append_event_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "plaintext": "HELLO-FROM-A-IN-EPOCH-1",
                "offline": true,
            }),
        )
        .expect("append epoch-1 event from A");
        assert_eq!(ev1["epoch"], 1);
        assert_eq!(ev1["parentHashes"], json!([ev0["eventHashHex"]]));

        let mut peer_room = load_room(peer_home.path(), room_id).expect("reload peer room");
        let mut peer_hist = reconstruct_historical_epoch_states(&peer_room, &peer_id);
        let mut peer_compactor = reconstruct_compactor(&peer_room, &peer_id)
            .expect("peer compactor replays undisclosed epoch-0 commit cleanly");
        let (ev1_summary, ev1_is_new) = apply_inbound_room_event(
            &mut peer_room,
            &mut peer_compactor,
            &peer_id,
            &mut peer_hist,
            &to_inbound(&ev1),
        )
        .expect("peer must open epoch-1 event chained to undisclosed epoch-0 parent");
        assert!(ev1_is_new);
        assert_eq!(ev1_summary["undisclosed"], false);
        assert_eq!(ev1_summary["plaintext"], "HELLO-FROM-A-IN-EPOCH-1");
        peer_room.head_hashes_hex = peer_compactor
            .heads()
            .iter()
            .map(|h| encode_hex(h))
            .collect();
        save_room(peer_home.path(), &peer_room).expect("save peer room after ev1");

        // 5. Home-B replies in epoch 1 (parent = ev1); Home-A reloads compactor (replaying epoch-0
        //    + epoch-1) and decrypts Home-B's message cleanly!
        let ev2 = append_event_in(
            peer_home.path(),
            &json!({
                "roomId": room_id,
                "plaintext": "REPLY-FROM-B-IN-EPOCH-1",
                "offline": true,
            }),
        )
        .expect("append epoch-1 reply from B");
        assert_eq!(ev2["epoch"], 1);
        assert_eq!(ev2["parentHashes"], json!([ev1["eventHashHex"]]));

        let mut host_room = load_room(host_home.path(), room_id).expect("reload host room");
        let host_id = load_room_identity(host_home.path(), &host_room).expect("host identity");
        let mut host_hist = reconstruct_historical_epoch_states(&host_room, &host_id);
        let mut host_compactor = reconstruct_compactor(&host_room, &host_id)
            .expect("host compactor replays own epoch-0 + epoch-1 events cleanly");
        let (ev2_summary, ev2_is_new) = apply_inbound_room_event(
            &mut host_room,
            &mut host_compactor,
            &host_id,
            &mut host_hist,
            &to_inbound(&ev2),
        )
        .expect("host must decrypt B's epoch-1 reply");
        assert!(ev2_is_new);
        assert_eq!(ev2_summary["undisclosed"], false);
        assert_eq!(ev2_summary["plaintext"], "REPLY-FROM-B-IN-EPOCH-1");
        // Verify host's own locally stored epoch-0 plaintext remained intact.
        assert_eq!(
            host_room.events[0].plaintext_utf8,
            "SECRET-EPOCH-0-BEFORE-INVITE"
        );
        assert!(!host_room.events[0].undisclosed);

        // 6. Fail-closed checks:
        // (a) Tampered current-epoch (epoch 1) ciphertext MUST still fail closed!
        let mut tampered_ev2 = to_inbound(&ev2);
        tampered_ev2.delivery_sequence = 99;
        tampered_ev2.event_hash = [0xAB; 32];
        tampered_ev2.parent_hashes =
            vec![decode_hex_fixed::<32>(ev2["eventHashHex"].as_str().unwrap(), "ev2").unwrap()];
        let mut sealed_ev2 = SealedRoomEvent::decode(&tampered_ev2.encrypted_event).unwrap();
        sealed_ev2.parent_hashes = tampered_ev2.parent_hashes.clone();
        if let Some(last) = sealed_ev2.ciphertext.last_mut() {
            *last ^= 0xFF;
        }
        tampered_ev2.encrypted_event = sealed_ev2.encode().unwrap();
        assert!(
            apply_inbound_room_event(
                &mut host_room,
                &mut host_compactor,
                &host_id,
                &mut host_hist,
                &tampered_ev2,
            )
            .is_err(),
            "tampered current-epoch ciphertext must fail closed"
        );

        // (b) Prior-epoch (epoch 0) event with missing parent MUST still fail closed!
        let mut orphan_ev0 = inbound_ev0.clone();
        orphan_ev0.delivery_sequence = 77;
        orphan_ev0.event_hash = [0xCD; 32];
        orphan_ev0.parent_hashes = vec![[0xEE; 32]];
        let mut sealed_orphan = SealedRoomEvent::decode(&orphan_ev0.encrypted_event).unwrap();
        sealed_orphan.parent_hashes = orphan_ev0.parent_hashes.clone();
        orphan_ev0.encrypted_event = sealed_orphan.encode().unwrap();
        assert!(
            apply_inbound_room_event(
                &mut host_room,
                &mut host_compactor,
                &host_id,
                &mut host_hist,
                &orphan_ev0,
            )
            .is_err(),
            "prior-epoch event with missing parent must fail closed"
        );
    }

    #[test]
    fn newly_joined_peer_with_seeded_head_hashes_and_empty_events_syncs_from_empty_heads_and_epoch_zero()
     {
        let host_home = tempfile::tempdir().expect("host home");
        let peer_home = tempfile::tempdir().expect("peer home");

        let created = create_room_in(
            host_home.path(),
            &json!({
                "conversationId": "lico-group-default",
                "stationUrl": "wss://hel1-station.badtower.com/room",
                "bearerToken": "station-inv-cursor-regression",
            }),
        )
        .expect("create room");
        let room_id = created["roomId"].as_str().unwrap();

        let ev0 = append_event_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "plaintext": "EPOCH-0-EVENT",
                "offline": true,
            }),
        )
        .expect("append epoch-0");
        let ev0_hash_hex = ev0["eventHashHex"].as_str().unwrap().to_owned();
        let ev0_hash = decode_hex_fixed::<32>(&ev0_hash_hex, "ev0").unwrap();

        let invite = export_peer_invite_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "lico-group-default",
                "principal": "agent:chatgpt-bot",
                "offline": true,
            }),
        )
        .expect("export invite");
        join_peer_invite_in(
            peer_home.path(),
            &json!({ "invite": invite["inviteToken"] }),
        )
        .expect("peer joins at epoch 1");

        let ev1 = append_event_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "plaintext": "EPOCH-1-AFTER-JOIN",
                "offline": true,
            }),
        )
        .expect("append epoch-1");
        let ev1_hash =
            decode_hex_fixed::<32>(ev1["eventHashHex"].as_str().unwrap(), "ev1").unwrap();

        // Simulate stale/seeded head_hashes_hex=[ev0_hash_hex] while room.events is still empty.
        let mut peer_room = load_room(peer_home.path(), room_id).expect("peer room");
        let peer_id = load_room_identity(peer_home.path(), &peer_room).expect("peer identity");
        let mut peer_hist = reconstruct_historical_epoch_states(&peer_room, &peer_id);
        peer_room.head_hashes_hex = vec![ev0_hash_hex.clone()];
        assert!(peer_room.events.is_empty());

        let mut peer_compactor =
            reconstruct_compactor(&peer_room, &peer_id).expect("peer compactor");
        let (known_heads, from_epoch) = sync_request_cursor(&peer_compactor, &peer_room);
        assert!(
            known_heads.is_empty(),
            "known_heads must be empty when compactor has no locally verified events"
        );
        assert_eq!(
            from_epoch, 0,
            "from_epoch must start at 0 when no verified snapshot is held"
        );

        // Simulate BadTower.js station filtering (`event.epoch >= from_epoch && !known_heads.contains(hash)`).
        let to_inbound = |ev: &Value| -> RoomInboundEvent {
            RoomInboundEvent {
                delivery_sequence: ev["sequence"].as_u64().unwrap(),
                event_hash: decode_hex_fixed::<32>(ev["eventHashHex"].as_str().unwrap(), "hash")
                    .unwrap(),
                epoch: ev["epoch"].as_u64().unwrap(),
                parent_hashes: ev["parentHashes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| decode_hex_fixed::<32>(p.as_str().unwrap(), "parent").unwrap())
                    .collect(),
                payload_cid: decode_hex_fixed::<32>(ev["payloadCidHex"].as_str().unwrap(), "cid")
                    .unwrap(),
                encrypted_event: BASE64
                    .decode(ev["sealedEventB64"].as_str().unwrap())
                    .unwrap(),
                state_root: decode_hex_fixed::<32>(ev["stateRootHex"].as_str().unwrap(), "root")
                    .unwrap(),
                pactium_envelope_json: None,
            }
        };
        let station_log = [to_inbound(&ev0), to_inbound(&ev1)];
        let delivered: Vec<&RoomInboundEvent> = station_log
            .iter()
            .filter(|e| e.epoch >= from_epoch && !known_heads.contains(&e.event_hash))
            .collect();
        assert_eq!(delivered.len(), 2);

        let (s0, new0) = apply_inbound_room_event(
            &mut peer_room,
            &mut peer_compactor,
            &peer_id,
            &mut peer_hist,
            delivered[0],
        )
        .expect("admit prior-epoch ancestor");
        assert!(new0);
        assert_eq!(s0["undisclosed"], true);
        let (s1, new1) = apply_inbound_room_event(
            &mut peer_room,
            &mut peer_compactor,
            &peer_id,
            &mut peer_hist,
            delivered[1],
        )
        .expect("open epoch-1 event chained to epoch-0 ancestor");
        assert!(new1);
        assert_eq!(s1["undisclosed"], false);
        assert_eq!(s1["plaintext"], "EPOCH-1-AFTER-JOIN");

        // Subsequent sync now advertises the verified local frontier [ev1_hash].
        let (next_heads, next_from_epoch) = sync_request_cursor(&peer_compactor, &peer_room);
        assert_eq!(next_heads, vec![ev1_hash]);
        assert_ne!(next_heads, vec![ev0_hash]);
        assert_eq!(next_from_epoch, 0);
    }

    #[test]
    fn multi_room_join_never_clobbers_global_identity_and_include_history_decrypts_epoch_zero() {
        let mac_home = tempfile::tempdir().expect("mac home");
        let win_home = tempfile::tempdir().expect("win home");

        // Verify global identity is sealed at rest (no plaintext private seeds!).
        let win_global_before = identity_in(win_home.path()).expect("win global id");
        let id_disk_text =
            fs::read_to_string(blind_rooms_dir(win_home.path()).join(IDENTITY_FILE)).unwrap();
        assert!(
            !id_disk_text.contains("mlDsa87SeedHex") && !id_disk_text.contains("x25519SecretHex"),
            "identity.json MUST NOT store plaintext PQ seeds"
        );

        // Mac creates Room 1 with Epoch-0 message + Epoch-0 snapshot, then exports same-owner invite.
        let r1 = create_room_in(
            mac_home.path(),
            &json!({
                "conversationId": "conv-multi-1",
                "stationUrl": "wss://hel1-station.badtower.com/room",
                "bearerToken": "secret-bearer-token-r1",
            }),
        )
        .expect("create room 1");
        let r1_id = r1["roomId"].as_str().unwrap();
        // Verify bearer token is sealed at rest (no plaintext bearer token in room JSON!).
        let r1_disk_text = fs::read_to_string(room_file_path(mac_home.path(), r1_id).unwrap())
            .expect("read r1 json");
        assert!(
            !r1_disk_text.contains("secret-bearer-token-r1"),
            "room JSON MUST NOT persist plaintext bearerToken"
        );

        let r1_ev0 = append_event_in(
            mac_home.path(),
            &json!({
                "roomId": r1_id,
                "plaintext": "MAC-EPOCH-0-HISTORY-MESSAGE",
                "offline": true,
            }),
        )
        .expect("append r1 ev0");
        let r1_snap0 = compact_snapshot_in(
            mac_home.path(),
            &json!({
                "roomId": r1_id,
                "visualState": { "kind": "lico.blackboard.snapshot.v1", "content": "Mac Blackboard" },
                "offline": true,
            }),
        )
        .expect("compact r1 snap0");

        // Verify Astra B-P0-04: compaction updates head_hashes_hex to [snapshotCidHex]!
        let mac_r1 = load_room(mac_home.path(), r1_id).unwrap();
        assert_eq!(
            mac_r1.head_hashes_hex,
            vec![r1_snap0["snapshotCidHex"].as_str().unwrap().to_owned()]
        );

        let inv1 = export_peer_invite_in(
            mac_home.path(),
            &json!({
                "roomId": r1_id,
                "conversationId": "conv-multi-1",
                "mode": "same_owner_device",
                "includeHistory": true,
                "offline": true,
            }),
        )
        .expect("export same-owner invite 1");
        assert_eq!(inv1["includeHistory"], true);
        assert_eq!(inv1["historicalEpochCount"], 1);

        // Mac creates Room 2 and exports invite 2.
        let r2 = create_room_in(
            mac_home.path(),
            &json!({ "conversationId": "conv-multi-2" }),
        )
        .expect("create room 2");
        let r2_id = r2["roomId"].as_str().unwrap();
        let inv2 = export_peer_invite_in(
            mac_home.path(),
            &json!({
                "roomId": r2_id,
                "conversationId": "conv-multi-2",
                "mode": "same_owner_device",
            }),
        )
        .expect("export invite 2");

        // Windows joins Room 1 AND Room 2. Global identity MUST NOT be overwritten!
        join_peer_invite_in(win_home.path(), &json!({ "invite": inv1["inviteToken"] }))
            .expect("win join r1");
        join_peer_invite_in(win_home.path(), &json!({ "invite": inv2["inviteToken"] }))
            .expect("win join r2");
        let win_global_after = identity_in(win_home.path()).expect("win global id after");
        assert_eq!(
            win_global_before["endpointIdHex"], win_global_after["endpointIdHex"],
            "joining multiple rooms MUST NOT clobber global identity.json"
        );

        // Windows can STILL decrypt BOTH Room 1's Epoch-0 history AND Room 1's Epoch-1 message!
        let r1_ev1 = append_event_in(
            mac_home.path(),
            &json!({
                "roomId": r1_id,
                "plaintext": "MAC-EPOCH-1-MESSAGE",
                "offline": true,
            }),
        )
        .expect("append r1 ev1");
        let win_ev0 = verify_remote_event_in(
            win_home.path(),
            &json!({
                "roomId": r1_id,
                "sealedEventB64": r1_ev0["sealedEventB64"],
                "eventHashHex": r1_ev0["eventHashHex"],
                "sequence": r1_ev0["sequence"],
                "stateRootHex": r1_ev0["stateRootHex"],
            }),
        )
        .expect("win decrypts Mac's Epoch-0 event cleanly!");
        assert_eq!(win_ev0["undisclosed"], false);
        assert_eq!(win_ev0["plaintext"], "MAC-EPOCH-0-HISTORY-MESSAGE");

        // Also test idempotent historical snapshot apply on Windows!
        let mut win_r1 = load_room(win_home.path(), r1_id).unwrap();
        let win_r1_id = load_room_identity(win_home.path(), &win_r1).unwrap();
        let win_r1_hist = reconstruct_historical_epoch_states(&win_r1, &win_r1_id);
        let mut win_r1_compactor = reconstruct_compactor(&win_r1, &win_r1_id).unwrap();
        let inbound_snap = RoomInboundSnapshot {
            epoch: 0,
            prev_state_root: decode_hex_fixed::<32>(
                r1_snap0["prevStateRootHex"].as_str().unwrap(),
                "prev",
            )
            .unwrap(),
            delta_merkle_root: decode_hex_fixed::<32>(
                r1_snap0["deltaMerkleRootHex"].as_str().unwrap(),
                "dmr",
            )
            .unwrap(),
            next_state_root: decode_hex_fixed::<32>(
                r1_snap0["nextStateRootHex"].as_str().unwrap(),
                "next",
            )
            .unwrap(),
            snapshot_cid: decode_hex_fixed::<32>(
                r1_snap0["snapshotCidHex"].as_str().unwrap(),
                "cid",
            )
            .unwrap(),
            encrypted_snapshot: BASE64
                .decode(r1_snap0["sealedSnapshotB64"].as_str().unwrap())
                .unwrap(),
            pactium_proof_json: serde_json::to_vec(&r1_snap0["proof"]).unwrap(),
        };
        let applied = apply_inbound_room_snapshot(
            &mut win_r1,
            &mut win_r1_compactor,
            &win_r1_hist,
            &inbound_snap,
        )
        .expect("win decrypts Mac's Epoch-0 snapshot")
        .expect("new snapshot applied");
        assert_eq!(applied["undisclosed"], false);
        assert!(
            applied["plaintext"]
                .as_str()
                .unwrap()
                .contains("Mac Blackboard")
        );
        // Re-applying the same snapshot is strictly idempotent (`Astra B-P0-02`)!
        let replay = apply_inbound_room_snapshot(
            &mut win_r1,
            &mut win_r1_compactor,
            &win_r1_hist,
            &inbound_snap,
        )
        .expect("idempotent replay succeeds");
        assert!(replay.is_none());

        // And Windows can decrypt Room 1 Epoch-1 message chained on snapshotCidHex!
        let mut win_r1_hist_mut = win_r1_hist;
        let inbound_ev1 = RoomInboundEvent {
            delivery_sequence: r1_ev1["sequence"].as_u64().unwrap(),
            event_hash: decode_hex_fixed::<32>(r1_ev1["eventHashHex"].as_str().unwrap(), "h")
                .unwrap(),
            epoch: r1_ev1["epoch"].as_u64().unwrap(),
            parent_hashes: r1_ev1["parentHashes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| decode_hex_fixed::<32>(p.as_str().unwrap(), "p").unwrap())
                .collect(),
            payload_cid: decode_hex_fixed::<32>(r1_ev1["payloadCidHex"].as_str().unwrap(), "c")
                .unwrap(),
            encrypted_event: BASE64
                .decode(r1_ev1["sealedEventB64"].as_str().unwrap())
                .unwrap(),
            state_root: decode_hex_fixed::<32>(r1_ev1["stateRootHex"].as_str().unwrap(), "r")
                .unwrap(),
            pactium_envelope_json: None,
        };
        let (ev1_res, is_new) = apply_inbound_room_event(
            &mut win_r1,
            &mut win_r1_compactor,
            &win_r1_id,
            &mut win_r1_hist_mut,
            &inbound_ev1,
        )
        .expect("win decrypts epoch-1 event after epoch-0 snapshot");
        assert!(is_new);
        assert_eq!(ev1_res["plaintext"], "MAC-EPOCH-1-MESSAGE");

        // Also test `revoke_peer_in` (`Carbon P0-2`): while offline 0->1 is
        // still pending, a consecutive offline revoke MUST fail closed (`P1-02`).
        let peer_ep = inv1["peerEndpointIdHex"].as_str().unwrap();
        let blocked = revoke_peer_in(
            mac_home.path(),
            &json!({
                "roomId": r1_id,
                "revokedEndpointIdHex": peer_ep,
                "offline": true,
            }),
        )
        .expect_err("offline revoke must wait until pending 0->1 is reconciled");
        assert!(
            blocked
                .to_string()
                .contains("blind_room_pending_epoch_transition_conflict"),
            "unexpected err: {blocked}"
        );
        // Simulate 0->1 settled before performing the standalone revoke rotation.
        let mut settled_r1 = load_room(mac_home.path(), r1_id).unwrap();
        settled_r1.pending_epoch_transition = None;
        save_room(mac_home.path(), &settled_r1).unwrap();
        let revoked = revoke_peer_in(
            mac_home.path(),
            &json!({
                "roomId": r1_id,
                "revokedEndpointIdHex": peer_ep,
                "offline": true,
            }),
        )
        .expect("revoke peer");
        assert_eq!(revoked["epoch"], 2);
        assert_eq!(revoked["memberCount"], 1);
        assert_eq!(
            revoked["epochTransitionEnvelope"]["domain"],
            "pactium.v1.epoch-transition"
        );
        let wrapped_recipients: Vec<&str> = revoked["wrappedKeys"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|w| w["recipientEndpointHex"].as_str())
            .collect();
        assert!(!wrapped_recipients.contains(&peer_ep));
    }

    #[test]
    fn undisclosed_prior_epoch_snapshot_anchors_checkpoint_for_epoch_next_events() {
        let host_home = tempfile::tempdir().expect("host home");
        let peer_home = tempfile::tempdir().expect("peer home");

        let r1 = create_room_in(
            host_home.path(),
            &json!({ "conversationId": "conv-undisclosed-snap" }),
        )
        .expect("create room");
        let room_id = r1["roomId"].as_str().unwrap();

        append_event_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "plaintext": "HOST-EPOCH-0-SECRET",
                "offline": true,
            }),
        )
        .expect("append epoch 0");
        let snap0 = compact_snapshot_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "visualState": { "kind": "lico.blackboard.snapshot.v1", "content": "Epoch-0 Secret" },
                "offline": true,
            }),
        )
        .expect("compact epoch 0");

        // Export invite WITHOUT history (`includeHistory: false`), so peer has NO Epoch-0 key!
        let invite = export_peer_invite_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "conv-undisclosed-snap",
                "principal": "agent:external-guest",
                "includeHistory": false,
                "offline": true,
            }),
        )
        .expect("export no-history invite");
        assert_eq!(invite["historicalEpochCount"], 0);
        join_peer_invite_in(
            peer_home.path(),
            &json!({ "invite": invite["inviteToken"] }),
        )
        .expect("peer join");

        // Host appends Epoch-1 event whose parent is `[snap0.snapshotCidHex]`.
        let ev1 = append_event_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "plaintext": "EPOCH-1-AFTER-UNDISCLOSED-SNAP",
                "offline": true,
            }),
        )
        .expect("append epoch 1");

        // Peer receives undisclosed Epoch-0 snapshot first, persists, reconstructs compactor,
        // and then admits Epoch-1 event chaining on `snap0.snapshotCidHex` (`R2-CARBON-P0-3`).
        let mut peer_room = load_room(peer_home.path(), room_id).unwrap();
        let peer_id = load_room_identity(peer_home.path(), &peer_room).unwrap();
        let mut peer_hist = reconstruct_historical_epoch_states(&peer_room, &peer_id);
        let mut peer_compactor = reconstruct_compactor(&peer_room, &peer_id).unwrap();
        let inbound_snap = RoomInboundSnapshot {
            epoch: 0,
            prev_state_root: decode_hex_fixed::<32>(
                snap0["prevStateRootHex"].as_str().unwrap(),
                "prev",
            )
            .unwrap(),
            delta_merkle_root: decode_hex_fixed::<32>(
                snap0["deltaMerkleRootHex"].as_str().unwrap(),
                "dmr",
            )
            .unwrap(),
            next_state_root: decode_hex_fixed::<32>(
                snap0["nextStateRootHex"].as_str().unwrap(),
                "next",
            )
            .unwrap(),
            snapshot_cid: decode_hex_fixed::<32>(snap0["snapshotCidHex"].as_str().unwrap(), "cid")
                .unwrap(),
            encrypted_snapshot: BASE64
                .decode(snap0["sealedSnapshotB64"].as_str().unwrap())
                .unwrap(),
            pactium_proof_json: serde_json::to_vec(&snap0["proof"]).unwrap(),
        };
        let applied = apply_inbound_room_snapshot(
            &mut peer_room,
            &mut peer_compactor,
            &peer_hist,
            &inbound_snap,
        )
        .expect("apply undisclosed epoch-0 snapshot")
        .expect("snapshot recorded");
        assert_eq!(applied["undisclosed"], true);
        assert!(applied["plaintext"].is_null());

        // Reconstruct compactor from persisted room to exercise BOTH `apply_inbound_room_snapshot`
        // and `reconstruct_compactor` anchor paths!
        save_room(peer_home.path(), &peer_room).unwrap();
        let mut peer_room = load_room(peer_home.path(), room_id).unwrap();
        let mut peer_compactor = reconstruct_compactor(&peer_room, &peer_id).unwrap();

        let inbound_ev1 = RoomInboundEvent {
            delivery_sequence: ev1["sequence"].as_u64().unwrap(),
            event_hash: decode_hex_fixed::<32>(ev1["eventHashHex"].as_str().unwrap(), "h").unwrap(),
            epoch: ev1["epoch"].as_u64().unwrap(),
            parent_hashes: ev1["parentHashes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| decode_hex_fixed::<32>(p.as_str().unwrap(), "p").unwrap())
                .collect(),
            payload_cid: decode_hex_fixed::<32>(ev1["payloadCidHex"].as_str().unwrap(), "c")
                .unwrap(),
            encrypted_event: BASE64
                .decode(ev1["sealedEventB64"].as_str().unwrap())
                .unwrap(),
            state_root: decode_hex_fixed::<32>(ev1["stateRootHex"].as_str().unwrap(), "r").unwrap(),
            pactium_envelope_json: None,
        };
        let (ev1_res, is_new) = apply_inbound_room_event(
            &mut peer_room,
            &mut peer_compactor,
            &peer_id,
            &mut peer_hist,
            &inbound_ev1,
        )
        .expect("peer admits epoch-1 event anchored on undisclosed epoch-0 snapshot");
        assert!(is_new);
        assert_eq!(ev1_res["undisclosed"], false);
        assert_eq!(ev1_res["plaintext"], "EPOCH-1-AFTER-UNDISCLOSED-SNAP");
    }

    #[test]
    fn round4_quorum_enforcement_multipage_transition_direct_compact_and_accounting() {
        let host_home = tempfile::tempdir().expect("host home");
        let peer_home = tempfile::tempdir().expect("peer home");

        let host_id = identity_in(host_home.path()).expect("host id");
        let peer_id = identity_in(peer_home.path()).expect("peer id");
        let host_pq = load_or_create_identity(host_home.path()).expect("host pq");
        let peer_pq = load_or_create_identity(peer_home.path()).expect("peer pq");

        // Host is `state_authority`; peer is unprivileged `member`.
        let members = json!([
            {
                "endpointIdHex": host_id["endpointIdHex"],
                "role": "state_authority",
                "memberKind": "human",
                "keyId": "host-auth",
                "x25519PublicHex": host_id["x25519PublicHex"],
                "mlKem768PublicB64": host_id["mlKem768PublicB64"],
                "mlDsa87PublicB64": host_id["mlDsa87PublicB64"],
            },
            {
                "endpointIdHex": peer_id["endpointIdHex"],
                "role": "member",
                "memberKind": "human",
                "keyId": "unpriv-member",
                "x25519PublicHex": peer_id["x25519PublicHex"],
                "mlKem768PublicB64": peer_id["mlKem768PublicB64"],
                "mlDsa87PublicB64": peer_id["mlDsa87PublicB64"],
            }
        ]);
        let created = create_room_in(
            host_home.path(),
            &json!({
                "conversationId": "conv-r4-all",
                "quorumThreshold": 1,
                "members": members,
            }),
        )
        .expect("create room");
        let room_id = created["roomId"].as_str().unwrap();
        let peer_wrapped = created["wrappedKeys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["recipientEndpointHex"] == peer_id["endpointIdHex"])
            .cloned()
            .expect("peer wrapped key");

        join_room_in(
            peer_home.path(),
            &json!({
                "roomId": room_id,
                "epoch": 0,
                "members": members,
                "wrappedKey": peer_wrapped,
                "quorumThreshold": 1,
            }),
        )
        .expect("peer joins epoch 0");

        // Append Epoch-0 secret event on host (offline).
        let ev0 = append_event_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "plaintext": "DIRECT_COMPACT_SECRET_EPOCH_0",
                "offline": true,
            }),
        )
        .expect("append ev0");

        // Rotate host -> Epoch 1 via peer invite (`includeHistory: false`).
        let invite = export_peer_invite_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "conv-r4-all",
                "principal": "agent:outsider",
                "includeHistory": false,
                "offline": true,
            }),
        )
        .expect("export invite");
        let host_room_e1 = load_room(host_home.path(), room_id).unwrap();
        let transition_payload = host_room_e1
            .pending_epoch_transition
            .as_ref()
            .expect("pending transition")
            .transition_payload
            .clone();

        // Append an Epoch-0 in-band transition bundle and an Epoch-1 snapshot + event on host.
        let host_e0_state =
            reconstruct_historical_epoch_states(&host_room_e1, &host_pq)[&0].clone();
        let e0_root = decode_hex_fixed::<32>(ev0["stateRootHex"].as_str().unwrap(), "r0").unwrap();
        let e0_hash = decode_hex_fixed::<32>(ev0["eventHashHex"].as_str().unwrap(), "h0").unwrap();
        let sealed_bundle = seal_event(
            &host_e0_state,
            &[e0_hash],
            &serde_json::to_vec(&transition_payload).unwrap(),
        )
        .unwrap();
        let bundle_hash = compute_dag_event_hash(
            sealed_bundle.epoch,
            2,
            &sealed_bundle.parent_hashes,
            &sealed_bundle.payload_cid,
        );
        let inbound_bundle = RoomInboundEvent {
            delivery_sequence: 2,
            event_hash: bundle_hash,
            epoch: 0,
            parent_hashes: vec![e0_hash],
            payload_cid: sealed_bundle.payload_cid,
            encrypted_event: sealed_bundle.encode().unwrap(),
            state_root: e0_root,
            pactium_envelope_json: None,
        };

        // Test 1 (R4-P0-02): Unauthorized `member` signing transition MUST be rejected!
        let mut peer_room = load_room(peer_home.path(), room_id).unwrap();
        let mut peer_hist = reconstruct_historical_epoch_states(&peer_room, &peer_pq);
        let mut peer_compactor = reconstruct_compactor(&peer_room, &peer_pq).unwrap();
        let mut unauth_payload = transition_payload.clone();
        let forged_core: EpochTransitionPayload =
            serde_json::from_value(transition_payload["pactiumEnvelope"]["core"].clone())
                .expect("parse transition core");
        let forged_env = sign_epoch_transition_envelope(
            &forged_core,
            &[("unpriv-member", peer_pq.ml_dsa_87_seed())],
        )
        .expect("member signs forged envelope");
        unauth_payload["pactiumEnvelope"] = serde_json::to_value(forged_env).unwrap();
        assert!(
            !try_apply_inband_epoch_transition(
                &mut peer_room,
                &mut peer_compactor,
                &peer_pq,
                &mut peer_hist,
                &unauth_payload.to_string(),
            ),
            "unprivileged member MUST NOT be able to authorize epoch transition"
        );

        // Test 2 (R4-P0-02): Missing `key_bundle_cid` / `next_tree_root_hex` / `next_quorum_policy` MUST fail closed!
        let mut missing_cid_core = forged_core.clone();
        missing_cid_core.key_bundle_cid = None;
        let missing_cid_env = sign_epoch_transition_envelope(
            &missing_cid_core,
            &[("host-auth", host_pq.ml_dsa_87_seed())],
        )
        .unwrap();
        let mut missing_cid_payload = transition_payload.clone();
        missing_cid_payload["pactiumEnvelope"] = serde_json::to_value(missing_cid_env).unwrap();
        assert!(!try_apply_inband_epoch_transition(
            &mut peer_room,
            &mut peer_compactor,
            &peer_pq,
            &mut peer_hist,
            &missing_cid_payload.to_string(),
        ));

        let mut missing_root_core = forged_core.clone();
        missing_root_core.next_tree_root_hex = None;
        let missing_root_env = sign_epoch_transition_envelope(
            &missing_root_core,
            &[("host-auth", host_pq.ml_dsa_87_seed())],
        )
        .unwrap();
        let mut missing_root_payload = transition_payload.clone();
        missing_root_payload["pactiumEnvelope"] = serde_json::to_value(missing_root_env).unwrap();
        assert!(!try_apply_inband_epoch_transition(
            &mut peer_room,
            &mut peer_compactor,
            &peer_pq,
            &mut peer_hist,
            &missing_root_payload.to_string(),
        ));

        let mut missing_pol_core = forged_core.clone();
        missing_pol_core.next_quorum_policy = None;
        let missing_pol_env = sign_epoch_transition_envelope(
            &missing_pol_core,
            &[("host-auth", host_pq.ml_dsa_87_seed())],
        )
        .unwrap();
        let mut missing_pol_payload = transition_payload.clone();
        missing_pol_payload["pactiumEnvelope"] = serde_json::to_value(missing_pol_env).unwrap();
        assert!(!try_apply_inband_epoch_transition(
            &mut peer_room,
            &mut peer_compactor,
            &peer_pq,
            &mut peer_hist,
            &missing_pol_payload.to_string(),
        ));

        // Test 3 (R4-P0-04 + R4-P0-03 + R4-P1-04): Direct `blind_room.compact` on host
        // seals Epoch-0 event in `foldedEpochChunks`, persists non-empty causal anchors,
        // and records `synced_to_station = false` when offline!
        let _ = append_event_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "payload": { "eventId": "conv-offline-e1", "text": "PUBLIC_E1_EVENT" },
                "offline": true,
            }),
        )
        .expect("append ev1");
        let snap1 = compact_snapshot_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "offline": true,
            }),
        )
        .expect("direct compact snapshot");
        assert_eq!(snap1["syncedToStation"], false);
        assert!(
            snap1["compactedParentHashes"]
                .as_array()
                .is_some_and(|a| !a.is_empty()),
            "local snapshot compaction must persist non-empty compacted_parent_hashes"
        );
        let host_after_snap = load_room(host_home.path(), room_id).unwrap();
        let last_snap = host_after_snap.snapshots.last().unwrap();
        assert!(!last_snap.synced_to_station);
        assert!(!last_snap.compacted_parent_hashes_hex.is_empty());
        assert!(
            !last_snap
                .plaintext_utf8
                .contains("DIRECT_COMPACT_SECRET_EPOCH_0"),
            "direct blind_room.compact MUST NOT emit prior-epoch events as plaintext"
        );
        let snap_doc: Value = serde_json::from_str(&last_snap.plaintext_utf8).unwrap();
        assert!(
            snap_doc["foldedEpochChunks"]
                .as_array()
                .is_some_and(|c| c.iter().any(|x| x["epoch"].as_u64() == Some(0))),
            "prior-epoch events must be AEAD-sealed in foldedEpochChunks"
        );

        // Offline folded snapshot events MUST NOT be counted as station-synced!
        let synced_ids = known_conversation_event_ids_in(host_home.path(), room_id, true).unwrap();
        assert!(!synced_ids.contains("conv-offline-e1"));

        // Legacy event record JSON missing `syncedToStation` MUST default to `false`!
        let legacy_ev: PersistedEventRecord = serde_json::from_value(json!({
            "eventIdHex": "00",
            "eventHashHex": "00",
            "epoch": 0,
            "sequence": 1,
            "parentHashesHex": [],
            "payloadCidHex": "00",
            "stateRootHex": "00",
            "sealedEventB64": "",
            "plaintextUtf8": "legacy",
        }))
        .unwrap();
        assert!(!legacy_ev.synced_to_station);

        // Test 4 (R4-P0-02): Cross-page catch-up! `snap(E+1)` arrives in `snapshots`
        // BEFORE `transition(E->E+1)` in `events` — `apply_collected_sync_batches`
        // applies the transition FIRST, installs `next_quorum_policy`, and opens `snap(E+1)`!
        let host_e1_snap_inbound = RoomInboundSnapshot {
            epoch: 1,
            prev_state_root: decode_hex_fixed::<32>(
                snap1["prevStateRootHex"].as_str().unwrap(),
                "prev",
            )
            .unwrap(),
            delta_merkle_root: decode_hex_fixed::<32>(
                snap1["deltaMerkleRootHex"].as_str().unwrap(),
                "dmr",
            )
            .unwrap(),
            next_state_root: decode_hex_fixed::<32>(
                snap1["nextStateRootHex"].as_str().unwrap(),
                "next",
            )
            .unwrap(),
            snapshot_cid: decode_hex_fixed::<32>(snap1["snapshotCidHex"].as_str().unwrap(), "cid")
                .unwrap(),
            encrypted_snapshot: BASE64
                .decode(snap1["sealedSnapshotB64"].as_str().unwrap())
                .unwrap(),
            pactium_proof_json: serde_json::to_vec(&snap1["proof"]).unwrap(),
        };
        let inbound_ev0 = RoomInboundEvent {
            delivery_sequence: 1,
            event_hash: e0_hash,
            epoch: 0,
            parent_hashes: Vec::new(),
            payload_cid: decode_hex_fixed::<32>(ev0["payloadCidHex"].as_str().unwrap(), "cid")
                .unwrap(),
            encrypted_event: BASE64
                .decode(ev0["sealedEventB64"].as_str().unwrap())
                .unwrap(),
            state_root: e0_root,
            pactium_envelope_json: None,
        };
        // Append a post-snapshot Epoch-1 event chaining directly on `snap1.snapshotCidHex`
        // so Test 4 proves BOTH pre-snapshot genesis+bundle AND post-snapshot deferral work!
        let ev2_post_snap = append_event_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "plaintext": "POST_SNAP_EPOCH_1_EVENT",
                "offline": true,
            }),
        )
        .expect("append post-snap ev2");
        let inbound_ev2 = RoomInboundEvent {
            delivery_sequence: 3,
            event_hash: decode_hex_fixed::<32>(
                ev2_post_snap["eventHashHex"].as_str().unwrap(),
                "ev2_h",
            )
            .unwrap(),
            epoch: 1,
            parent_hashes: ev2_post_snap["parentHashes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| decode_hex_fixed::<32>(p.as_str().unwrap(), "p").unwrap())
                .collect(),
            payload_cid: decode_hex_fixed::<32>(
                ev2_post_snap["payloadCidHex"].as_str().unwrap(),
                "ev2_cid",
            )
            .unwrap(),
            encrypted_event: BASE64
                .decode(ev2_post_snap["sealedEventB64"].as_str().unwrap())
                .unwrap(),
            state_root: decode_hex_fixed::<32>(
                ev2_post_snap["stateRootHex"].as_str().unwrap(),
                "ev2_root",
            )
            .unwrap(),
            pactium_envelope_json: None,
        };
        let applied = apply_collected_sync_batches(
            &mut peer_room,
            &mut peer_compactor,
            &peer_pq,
            &mut peer_hist,
            &[inbound_ev0, inbound_bundle, inbound_ev2],
            std::slice::from_ref(&host_e1_snap_inbound),
        )
        .expect("cross-page transition + snapshot + post-snap catch-up must succeed");
        assert_eq!(peer_room.epoch, 1);
        assert!(peer_room.quorum_policy.is_some());
        assert_eq!(applied.new_snapshots, 1);
        assert_eq!(applied.new_events, 3);
        assert_eq!(
            peer_room.members.len(),
            invite["wrappedKeys"].as_array().unwrap().len()
        );

        // Test 5 (R4-P0-03): Unsigned/forged anchor list MUST be rejected, while a
        // signed anchor list from a verified duplicate snapshot supplements missing
        // causal anchors!
        let forged_anchor = [0x42_u8; 32];
        let mut forged_proof = snap1["proof"].clone();
        forged_proof["compactedParentHashes"] = json!([encode_hex(&forged_anchor)]);
        let mut forged_dup = host_e1_snap_inbound.clone();
        forged_dup.pactium_proof_json = serde_json::to_vec(&forged_proof).unwrap();
        assert!(
            apply_inbound_room_snapshot(
                &mut peer_room,
                &mut peer_compactor,
                &peer_hist,
                &forged_dup
            )
            .is_err(),
            "unsigned forged compactedParentHashes MUST be rejected"
        );

        let signed_anchors_val =
            snap1["proof"]["envelope"]["core"]["compactedParentHashes"].clone();
        let signed_anchors_arr = signed_anchors_val
            .as_array()
            .expect("Cordinary prepare_snapshot must sign compactedParentHashes");
        assert!(!signed_anchors_arr.is_empty());
        let expected_anchor_hex = signed_anchors_arr[0].as_str().unwrap().to_owned();
        // Clear stored anchors on peer's snapshot record, then replay signed duplicate.
        peer_room
            .snapshots
            .last_mut()
            .unwrap()
            .compacted_parent_hashes_hex
            .clear();
        let mut signed_proof = snap1["proof"].clone();
        signed_proof["compactedParentHashes"] = signed_anchors_val;
        let mut signed_dup = host_e1_snap_inbound;
        signed_dup.pactium_proof_json = serde_json::to_vec(&signed_proof).unwrap();
        assert!(
            apply_inbound_room_snapshot(
                &mut peer_room,
                &mut peer_compactor,
                &peer_hist,
                &signed_dup
            )
            .expect("verified duplicate snapshot supplements signed anchors")
            .is_none()
        );
        assert!(
            peer_room
                .snapshots
                .last()
                .unwrap()
                .compacted_parent_hashes_hex
                .contains(&expected_anchor_hex)
        );

        // Test 6 (R4-P0-04): Single oversized event MUST fail closed instead of dropping!
        let giant = vec![json!({
            "eventId": "giant-1",
            "text": "Z".repeat(MAX_FOLDED_EPOCH_CHUNK_PLAINTEXT_BYTES + 1024),
        })];
        assert!(
            pack_folded_epoch_chunks_json(0, &giant, MAX_FOLDED_EPOCH_CHUNK_PLAINTEXT_BYTES)
                .is_err()
        );
    }

    #[test]
    fn round5_readonly_bundle_probe_recoverable_next_epoch_deferred_incomplete_snap_and_fail_closed_policy()
     {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        // 1. R4-P0-02(a): Mock HTTP station serving GET /v1/rooms/:id/sync and counting POST /epochs.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock station");
        let addr = listener.local_addr().expect("local addr");
        let epochs_posts = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let bundle_present = Arc::new(AtomicBool::new(false));
        let bundle_cid_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let stop_srv = Arc::clone(&stop);
        let posts_srv = Arc::clone(&epochs_posts);
        let present_srv = Arc::clone(&bundle_present);
        let cid_srv = Arc::clone(&bundle_cid_slot);

        let srv = std::thread::spawn(move || {
            listener.set_nonblocking(true).ok();
            while !stop_srv.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
                        let mut buf = [0_u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req.lines().next().unwrap_or("");
                        let (status, body) = if first_line.starts_with("GET ")
                            && first_line.contains("/sync")
                        {
                            let binary_events = if present_srv.load(Ordering::SeqCst) {
                                let cid = cid_srv.lock().unwrap().clone();
                                json!([{
                                    "deliverySequence": 7,
                                    "eventHashHex": encode_hex(&[0x11_u8; 32]),
                                    "stateRootHex": encode_hex(&[0x22_u8; 32]),
                                    "payloadCidHex": cid,
                                }])
                            } else {
                                json!([])
                            };
                            (
                                "200 OK",
                                json!({
                                    "epochTransitions": [],
                                    "binaryEvents": binary_events,
                                })
                                .to_string(),
                            )
                        } else if first_line.starts_with("POST ") && first_line.contains("/epochs")
                        {
                            posts_srv.fetch_add(1, Ordering::SeqCst);
                            ("200 OK", json!({ "ok": true }).to_string())
                        } else {
                            ("404 Not Found", "{}".to_owned())
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let host_home = tempfile::tempdir().expect("host home");
        let peer_home = tempfile::tempdir().expect("peer home");
        let _ = identity_in(host_home.path()).unwrap();
        let peer_id = identity_in(peer_home.path()).unwrap();
        let created = create_room_in(
            host_home.path(),
            &json!({
                "conversationId": "conv-r5",
                "quorumThreshold": 1,
                "stationUrl": format!("ws://127.0.0.1:{}", addr.port()),
                "allowInsecureLoopback": true,
            }),
        )
        .expect("create room");
        let room_id = created["roomId"].as_str().unwrap();

        let _ = export_peer_invite_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "conv-r5",
                "principal": "peer-1",
                "offline": true,
            }),
        )
        .expect("invite offline");

        // R4-P0-02(a): With bundle NOT present on station, WS connect fails (HTTP server speaks only HTTP),
        // read-only GET /sync returns empty -> mutating POST /epochs MUST NOT be called!
        let mut room = load_room(host_home.path(), room_id).unwrap();
        let host_pq = load_room_identity(host_home.path(), &room).unwrap();
        let mut hist = reconstruct_historical_epoch_states(&room, &host_pq);
        let mut pending = room.pending_epoch_transition.clone().expect("pending");
        pending.bundle_appended = false;
        let (prev_state, next_state) =
            resolve_pending_transition_states(&room, &pending, &host_pq, &hist).unwrap();
        let cfg = RoomTransportConfig {
            station_url: format!("ws://127.0.0.1:{}", addr.port()),
            bearer_token: String::new(),
            extra_roots: Vec::new(),
            max_inflight: 4,
            keepalive: Duration::from_secs(5),
            allow_insecure_loopback: true,
        };
        assert!(
            publish_epoch_transition_on_station(
                host_home.path(),
                &cfg,
                &mut room,
                &prev_state,
                &next_state,
                &mut pending,
            )
            .is_err(),
            "unconfirmed bundle must fail without calling POST /epochs"
        );
        assert_eq!(epochs_posts.load(Ordering::SeqCst), 0);

        // Now confirm read-only probe returns BundlePresent when payloadCidHex exists.
        let dummy_cid = encode_hex(&[0xaa_u8; 32]);
        *bundle_cid_slot.lock().unwrap() = dummy_cid.clone();
        bundle_present.store(true, Ordering::SeqCst);
        match probe_station_transition_and_bundle_readonly(
            &cfg,
            room_id,
            pending.next_epoch,
            &dummy_cid,
            &pending.envelope_json,
        ) {
            StationTransitionProbe::BundlePresent {
                delivery_sequence, ..
            } => assert_eq!(delivery_sequence, 7),
            _ => panic!("expected BundlePresent from read-only /sync probe"),
        }
        // Changing station URL MUST fail closed with conflict AND preserve the
        // prior station's `bundle_appended` / recovery metadata untouched (`P1-02`).
        pending.station_url = Some("http://other-station.invalid:9999".to_owned());
        pending.bundle_appended = true;
        let station_conflict = publish_epoch_transition_on_station(
            host_home.path(),
            &cfg,
            &mut room,
            &prev_state,
            &next_state,
            &mut pending,
        )
        .expect_err(
            "bundle_appended for a different station must NOT call POST /epochs on target station",
        );
        assert!(
            station_conflict
                .to_string()
                .contains("blind_room_pending_epoch_transition_conflict"),
            "unexpected err: {station_conflict}"
        );
        assert!(pending.bundle_appended);
        assert_eq!(
            pending.station_url.as_deref(),
            Some("http://other-station.invalid:9999")
        );
        assert_eq!(epochs_posts.load(Ordering::SeqCst), 0);

        // And once bundle_appended is true for THIS exact station, retry calls POST /epochs and succeeds.
        pending.station_url = Some(normalized_station_identity(&cfg.station_url));
        pending.bundle_appended = true;
        publish_epoch_transition_on_station(
            host_home.path(),
            &cfg,
            &mut room,
            &prev_state,
            &next_state,
            &mut pending,
        )
        .expect("confirmed bundle proceeds to POST /epochs");
        assert_eq!(epochs_posts.load(Ordering::SeqCst), 1);

        stop.store(true, Ordering::SeqCst);
        let _ = srv.join();

        // 2. R4-P0-02(b): Recoverable next_epoch_state when room.epoch is still prev_epoch
        //    and historical_epoch_keys lacks next_epoch.
        let mut crashed_room = load_room(host_home.path(), room_id).unwrap();
        let next_ep = pending.next_epoch;
        crashed_room.epoch = pending.prev_epoch;
        crashed_room.historical_epoch_keys.remove(&next_ep);
        assert!(pending.next_members.is_some());
        assert!(pending.next_self_wrapped_epoch_key.is_some());
        assert!(pending.next_quorum_policy.is_some());
        crashed_room.pending_epoch_transition = Some(pending.clone());
        let mut crashed_hist = reconstruct_historical_epoch_states(&crashed_room, &host_pq);
        assert!(!crashed_hist.contains_key(&next_ep));
        let (_, recovered_next) =
            resolve_pending_transition_states(&crashed_room, &pending, &host_pq, &crashed_hist)
                .expect("must recover next_epoch_state from pending_epoch_transition");
        assert_eq!(recovered_next.epoch, next_ep);
        apply_completed_pending_transition(
            &mut crashed_room,
            &pending,
            &recovered_next,
            &mut crashed_hist,
        )
        .expect("apply recovered pending transition");
        assert_eq!(crashed_room.epoch, next_ep);
        assert!(crashed_room.pending_epoch_transition.is_none());
        assert!(crashed_hist.contains_key(&next_ep));

        // 3. R4-P0-02(c): Defer snapshots when last_has_more == true.
        let mut compactor = reconstruct_compactor(&crashed_room, &host_pq).unwrap();
        let snap = compact_snapshot_in(
            host_home.path(),
            &json!({ "roomId": room_id, "offline": true }),
        )
        .expect("compact");
        let inbound_snap = RoomInboundSnapshot {
            epoch: next_ep,
            prev_state_root: decode_hex_fixed::<32>(
                snap["prevStateRootHex"].as_str().unwrap(),
                "p",
            )
            .unwrap(),
            delta_merkle_root: decode_hex_fixed::<32>(
                snap["deltaMerkleRootHex"].as_str().unwrap(),
                "d",
            )
            .unwrap(),
            next_state_root: decode_hex_fixed::<32>(
                snap["nextStateRootHex"].as_str().unwrap(),
                "n",
            )
            .unwrap(),
            snapshot_cid: decode_hex_fixed::<32>(snap["snapshotCidHex"].as_str().unwrap(), "c")
                .unwrap(),
            encrypted_snapshot: BASE64
                .decode(snap["sealedSnapshotB64"].as_str().unwrap())
                .unwrap(),
            pactium_proof_json: serde_json::to_vec(&snap["proof"]).unwrap(),
        };
        let mut fresh_room = crashed_room.clone();
        fresh_room.snapshots.clear();
        let applied_incomplete = apply_collected_sync_batches_with_options(
            &mut fresh_room,
            &mut compactor,
            &host_pq,
            &mut hist,
            &[],
            std::slice::from_ref(&inbound_snap),
            true,
        )
        .expect("incomplete sync page defers snapshot cleanly");
        assert_eq!(applied_incomplete.new_snapshots, 0);
        assert_eq!(applied_incomplete.deferred_snapshots, 1);
        assert!(fresh_room.snapshots.is_empty());

        // 4. R4-P0-02(d): Fail closed on invalid explicit/persisted quorum policy & zero eligible signers.
        let mut bad_pol_room = crashed_room.clone();
        bad_pol_room.quorum_policy = Some(EpochTransitionQuorumPolicy {
            min_signers: 0,
            eligible_signers: Vec::new(),
        });
        assert!(effective_quorum_policy(&bad_pol_room).is_err());
        assert!(effective_epoch_quorum_policy(&crashed_room, next_ep + 1).is_err());

        let member_only = vec![MemberDescriptor {
            endpoint_id_hex: peer_id["endpointIdHex"].as_str().unwrap().to_owned(),
            role: "member".to_owned(),
            member_kind: "human".to_owned(),
            key_id: Some("peer-only".to_owned()),
            x25519_public_hex: peer_id["x25519PublicHex"].as_str().unwrap().to_owned(),
            ml_kem_768_public_b64: peer_id["mlKem768PublicB64"].as_str().unwrap().to_owned(),
            ml_dsa_87_public_b64: peer_id["mlDsa87PublicB64"].as_str().unwrap().to_owned(),
        }];
        assert!(build_station_quorum_policy(&member_only, 1).is_err());

        assert!(
            join_room_in(
                peer_home.path(),
                &json!({
                    "roomId": created["roomId"],
                    "epoch": 0,
                    "members": created["members"],
                    "wrappedKeys": created["wrappedKeys"],
                    "quorumPolicy": { "minSigners": 0, "eligibleSigners": [] },
                }),
            )
            .is_err()
        );

        // 5. R4-P0-03: Unsigned snapshot & minSigners=0 MUST fail closed.
        assert!(effective_snapshot_min_signers(&crashed_room, next_ep).unwrap() >= 1);
        let mut unsigned_proof = snap["proof"].clone();
        unsigned_proof.as_object_mut().unwrap().remove("envelope");
        let mut unsigned_snap = inbound_snap;
        unsigned_snap.pactium_proof_json = serde_json::to_vec(&unsigned_proof).unwrap();
        assert!(
            apply_inbound_room_snapshot(&mut fresh_room, &mut compactor, &hist, &unsigned_snap)
                .is_err(),
            "unsigned snapshot MUST fail closed"
        );
        assert!(
            verify_remote_snapshot_in(
                host_home.path(),
                &json!({
                    "roomId": room_id,
                    "sealedSnapshotB64": snap["sealedSnapshotB64"],
                    "proof": snap["proof"],
                    "minSigners": 0,
                }),
            )
            .is_err(),
            "minSigners: 0 MUST fail closed"
        );
    }

    #[test]
    fn round6_surgical_policy_pending_persistence_and_compact_projection() {
        let host_home = tempfile::tempdir().expect("host home");
        let _ = identity_in(host_home.path()).unwrap();
        let created = create_room_in(
            host_home.path(),
            &json!({
                "conversationId": "conv-r6",
                "quorumThreshold": 1,
                "stationUrl": "ws://127.0.0.1:1",
                "allowInsecureLoopback": true,
            }),
        )
        .expect("create room");
        let room_id = created["roomId"].as_str().unwrap();

        // Item #2: Missing historical epoch policy & hist.quorum_policy == None MUST fail closed.
        let _ = export_peer_invite_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "conv-r6",
                "principal": "peer-r6",
                "offline": true,
            }),
        )
        .expect("invite offline");
        let mut room = load_room(host_home.path(), room_id).unwrap();
        assert_eq!(room.epoch, 1);
        let mut missing_hist = room.clone();
        missing_hist.historical_epoch_keys.remove(&0);
        missing_hist.historical_quorum_policies.remove(&0);
        assert!(
            effective_epoch_quorum_policy(&missing_hist, 0).is_err(),
            "missing historical epoch must fail closed (never fall back to current epoch)"
        );
        let mut null_hist_pol = room.clone();
        if let Some(entry) = null_hist_pol.historical_epoch_keys.get_mut(&0) {
            entry.quorum_policy = None;
        }
        assert!(
            effective_epoch_quorum_policy(&null_hist_pol, 0).is_err(),
            "historical epoch without explicit quorum_policy must fail closed"
        );

        // Item #2: verify_remote_snapshot_in rejects caller minSigners < authoritative policy.
        let auth2_home = tempfile::tempdir().expect("auth2 home");
        let auth2_id = identity_in(auth2_home.path()).unwrap();
        let two_signer_room = create_room_in(
            host_home.path(),
            &json!({
                "conversationId": "conv-r6-q2",
                "quorumThreshold": 2,
                "members": [
                    {
                        "endpointIdHex": auth2_id["endpointIdHex"],
                        "role": "state_authority",
                        "memberKind": "human",
                        "keyId": "auth-2",
                        "x25519PublicHex": auth2_id["x25519PublicHex"],
                        "mlKem768PublicB64": auth2_id["mlKem768PublicB64"],
                        "mlDsa87PublicB64": auth2_id["mlDsa87PublicB64"],
                    }
                ],
                "offline": true,
            }),
        )
        .expect("create 2-signer room");
        let q2_room_id = two_signer_room["roomId"].as_str().unwrap();
        let q2_snap = compact_snapshot_in(
            host_home.path(),
            &json!({ "roomId": q2_room_id, "offline": true }),
        )
        .expect("compact q2");
        let downgrade_err = verify_remote_snapshot_in(
            host_home.path(),
            &json!({
                "roomId": q2_room_id,
                "sealedSnapshotB64": q2_snap["sealedSnapshotB64"],
                "proof": q2_snap["proof"],
                "minSigners": 1,
            }),
        )
        .expect_err("minSigners: 1 must NOT downgrade 2-signer policy");
        assert!(
            downgrade_err
                .to_string()
                .contains("blind_room_snapshot_min_signers_below_policy"),
            "unexpected err: {downgrade_err}"
        );

        // Item #4: Pending transition + sealed bundle + CID persisted BEFORE WS append;
        // `station_url` stays unbound on a pre-send connect failure so retrying against
        // the real station is not stranded (`P1-02`).
        let host_pq = load_room_identity(host_home.path(), &room).unwrap();
        let hist = reconstruct_historical_epoch_states(&room, &host_pq);
        let mut pending = room.pending_epoch_transition.clone().expect("pending");
        let (prev_state, next_state) =
            resolve_pending_transition_states(&room, &pending, &host_pq, &hist).unwrap();
        let cfg1 = RoomTransportConfig {
            station_url: "ws://127.0.0.1:1".to_owned(),
            bearer_token: String::new(),
            extra_roots: Vec::new(),
            max_inflight: 4,
            keepalive: Duration::from_secs(5),
            allow_insecure_loopback: true,
        };
        assert!(
            publish_epoch_transition_on_station(
                host_home.path(),
                &cfg1,
                &mut room,
                &prev_state,
                &next_state,
                &mut pending,
            )
            .is_err()
        );
        let reloaded = load_room(host_home.path(), room_id).unwrap();
        let saved_pending = reloaded
            .pending_epoch_transition
            .expect("pending saved before WS append");
        assert!(
            saved_pending.station_url.is_none(),
            "failed WS connect before any byte sent must not bind station_url"
        );
        let first_cid = saved_pending
            .bundle_payload_cid_hex
            .clone()
            .expect("bundle cid persisted before WS");
        let first_b64 = saved_pending
            .bundle_sealed_event_b64
            .clone()
            .expect("sealed bundle persisted before WS");
        assert!(!saved_pending.bundle_appended);
        // Retry must reuse the exact same sealed bundle and CID!
        let mut retry_pending = saved_pending;
        let mut retry_room = load_room(host_home.path(), room_id).unwrap();
        assert!(
            publish_epoch_transition_on_station(
                host_home.path(),
                &cfg1,
                &mut retry_room,
                &prev_state,
                &next_state,
                &mut retry_pending,
            )
            .is_err()
        );
        assert_eq!(
            retry_pending.bundle_payload_cid_hex.as_deref(),
            Some(first_cid.as_str())
        );
        assert_eq!(
            retry_pending.bundle_sealed_event_b64.as_deref(),
            Some(first_b64.as_str())
        );

        // Item #5: configure_room_on_station fails closed on invalid persisted quorum_policy
        // instead of silently rebuilding from members + quorum_threshold.
        let mut bad_cfg_room = load_room(host_home.path(), room_id).unwrap();
        bad_cfg_room.quorum_policy = Some(EpochTransitionQuorumPolicy {
            min_signers: 0,
            eligible_signers: Vec::new(),
        });
        let cfg_err = configure_room_on_station(&cfg1, &bad_cfg_room, &next_state, &host_pq)
            .expect_err("invalid persisted quorum_policy must fail closed on /config");
        assert!(
            cfg_err
                .to_string()
                .contains("blind_room_quorum_policy_invalid"),
            "unexpected err: {cfg_err}"
        );

        // Item #6: compact_snapshot_in rejects conflicting inner sourceEpoch and emits normalized schema.
        let _ = append_event_in(
            host_home.path(),
            &json!({
                "roomId": q2_room_id,
                "offline": true,
                "plaintext": json!({
                    "eventId": "ev-norm-1",
                    "sourceEpoch": 0,
                    "text": "NORMALIZED_MSG",
                }).to_string(),
            }),
        )
        .expect("append valid event");
        let norm_snap = compact_snapshot_in(
            host_home.path(),
            &json!({ "roomId": q2_room_id, "offline": true }),
        )
        .expect("compact normalized");
        let _ = norm_snap;
        let q2_after = load_room(host_home.path(), q2_room_id).unwrap();
        let norm_doc: Value =
            serde_json::from_str(&q2_after.snapshots.last().unwrap().plaintext_utf8).unwrap();
        let folded = norm_doc["foldedEvents"].as_array().unwrap();
        assert_eq!(folded.len(), 1);
        assert_eq!(folded[0]["text"], json!("NORMALIZED_MSG"));
        assert!(
            folded[0].get("plaintext").is_none(),
            "normalized folded entry must not duplicate raw plaintext alongside hoisted text/parts"
        );

        let _ = append_event_in(
            host_home.path(),
            &json!({
                "roomId": q2_room_id,
                "offline": true,
                "plaintext": json!({
                    "eventId": "ev-bad-ep",
                    "sourceEpoch": 9,
                    "text": "SPOOF",
                }).to_string(),
            }),
        )
        .expect("append conflicting event");
        let compact_err = compact_snapshot_in(
            host_home.path(),
            &json!({ "roomId": q2_room_id, "offline": true }),
        )
        .expect_err("compact_snapshot_in must reject conflicting inner sourceEpoch");
        assert!(
            compact_err
                .to_string()
                .contains("blind_room_compact_event_epoch_conflict"),
            "unexpected err: {compact_err}"
        );
    }

    #[test]
    fn round7_pending_transition_retry_reconciles_and_config_requires_policy() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let host_home = tempfile::tempdir().expect("host home");
        let created = create_room_in(
            host_home.path(),
            &json!({
                "conversationId": "conv-r7",
                "quorumThreshold": 1,
                "stationUrl": "ws://127.0.0.1:1",
                "allowInsecureLoopback": true,
            }),
        )
        .expect("create room");
        let room_id = created["roomId"].as_str().unwrap();

        // P1-03: Absent/null `room.quorum_policy` MUST fail closed on both
        // `effective_quorum_policy` and `configure_room_on_station` instead of
        // reconstructing from `members + quorum_threshold`.
        let mut missing_pol_room = load_room(host_home.path(), room_id).unwrap();
        let host_pq = load_room_identity(host_home.path(), &missing_pol_room).unwrap();
        let e0_state = reconstruct_epoch_state(&missing_pol_room, &host_pq).unwrap();
        missing_pol_room.quorum_policy = None;
        assert!(
            effective_quorum_policy(&missing_pol_room)
                .expect_err("missing quorum_policy must fail closed")
                .to_string()
                .contains("blind_room_quorum_policy_missing")
        );
        let dead_cfg = RoomTransportConfig {
            station_url: "ws://127.0.0.1:1".to_owned(),
            bearer_token: String::new(),
            extra_roots: Vec::new(),
            max_inflight: 4,
            keepalive: Duration::from_secs(5),
            allow_insecure_loopback: true,
        };
        assert!(
            configure_room_on_station(&dead_cfg, &missing_pol_room, &e0_state, &host_pq)
                .expect_err("configure_room_on_station must reject missing quorum_policy")
                .to_string()
                .contains("blind_room_quorum_policy_missing")
        );

        // P1-02: Simulate mid-rotation crash where `pending_epoch_transition`
        // (0 -> 1) with sealed bundle/CID is persisted on disk while local
        // `room.epoch` is still 0.
        let mut pre_crash_room = load_room(host_home.path(), room_id).unwrap();
        let pre_crash_members = pre_crash_room.members.clone();
        let pre_crash_wrapped = pre_crash_room.self_wrapped_epoch_key.clone();
        let pre_crash_policy = pre_crash_room.quorum_policy.clone();
        let _ = export_peer_invite_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "conv-r7",
                "principal": "peer-r7-a",
                "offline": true,
            }),
        )
        .expect("build pending 0->1");
        let rotated_room = load_room(host_home.path(), room_id).unwrap();
        let mut saved_pending = rotated_room
            .pending_epoch_transition
            .clone()
            .expect("pending 0->1");
        let sealed_bundle = seal_event(&e0_state, &[], b"stub-bundle").unwrap();
        let saved_cid = encode_hex(&sealed_bundle.payload_cid);
        let saved_b64 = BASE64.encode(sealed_bundle.encode().unwrap());
        saved_pending.station_url = Some("http://127.0.0.1:1".to_owned());
        saved_pending.bundle_payload_cid_hex = Some(saved_cid.clone());
        saved_pending.bundle_sealed_event_b64 = Some(saved_b64.clone());
        saved_pending.bundle_sealed_event_id_hex = Some(encode_hex(&sealed_bundle.event_id));
        saved_pending.bundle_parent_hashes_hex = Some(Vec::new());
        saved_pending.bundle_base_state_root_hex = Some(encode_hex(&[0_u8; 32]));
        let saved_env = saved_pending.envelope_json.clone();

        // Roll local room state back to epoch 0 (station advanced, local didn't).
        pre_crash_room.epoch = 0;
        pre_crash_room.members = pre_crash_members;
        pre_crash_room.self_wrapped_epoch_key = pre_crash_wrapped;
        pre_crash_room.quorum_policy = pre_crash_policy;
        pre_crash_room.pending_epoch_transition = Some(saved_pending.clone());
        save_room(host_home.path(), &pre_crash_room).unwrap();

        // (a) Offline retry of invite/revoke MUST fail closed and preserve pending.
        assert!(
            export_peer_invite_in(
                host_home.path(),
                &json!({
                    "roomId": room_id,
                    "conversationId": "conv-r7",
                    "principal": "peer-r7-b",
                    "offline": true,
                }),
            )
            .expect_err("offline invite must not overwrite unapplied pending transition")
            .to_string()
            .contains("blind_room_pending_epoch_transition_conflict")
        );
        assert!(
            revoke_peer_in(
                host_home.path(),
                &json!({
                    "roomId": room_id,
                    "principal": "peer-r7-a",
                    "offline": true,
                }),
            )
            .expect_err("offline revoke must not overwrite unapplied pending transition")
            .to_string()
            .contains("blind_room_pending_epoch_transition_conflict")
        );
        let after_offline = load_room(host_home.path(), room_id).unwrap();
        let after_offline_pending = after_offline
            .pending_epoch_transition
            .expect("pending preserved");
        assert_eq!(after_offline.epoch, 0);
        assert_eq!(after_offline_pending.envelope_json, saved_env);
        assert_eq!(
            after_offline_pending.bundle_payload_cid_hex.as_deref(),
            Some(saved_cid.as_str())
        );

        // (b) Online retry against unreachable station MUST fail closed and
        // preserve the exact pending transition (never generate fresh epoch keys).
        assert!(
            export_peer_invite_in(
                host_home.path(),
                &json!({
                    "roomId": room_id,
                    "conversationId": "conv-r7",
                    "principal": "peer-r7-b",
                    "allowInsecureLoopback": true,
                }),
            )
            .is_err()
        );
        let after_dead = load_room(host_home.path(), room_id).unwrap();
        let after_dead_pending = after_dead
            .pending_epoch_transition
            .as_ref()
            .expect("pending preserved after unreachable retry");
        assert_eq!(after_dead.epoch, 0);
        assert_eq!(after_dead_pending.envelope_json, saved_env);
        assert_eq!(
            after_dead_pending.bundle_sealed_event_b64.as_deref(),
            Some(saved_b64.as_str())
        );

        // (c) Guard inside `publish_epoch_transition_on_station` rejects a
        // conflicting replacement transition.
        let hist0 = reconstruct_historical_epoch_states(&after_dead, &host_pq);
        let (_, e1_state) =
            resolve_pending_transition_states(&after_dead, &saved_pending, &host_pq, &hist0)
                .unwrap();
        let mut wrong_transition = saved_pending.clone();
        wrong_transition.envelope_json = json!({ "spoof": true });
        let mut guard_room = load_room(host_home.path(), room_id).unwrap();
        assert!(
            publish_epoch_transition_on_station(
                host_home.path(),
                &dead_cfg,
                &mut guard_room,
                &e0_state,
                &e1_state,
                &mut wrong_transition,
            )
            .expect_err("must refuse overwriting different pending transition")
            .to_string()
            .contains("blind_room_pending_epoch_transition_conflict")
        );

        // (d) Online retry when the station ALREADY committed 0->1 reconciles
        // 0->1 locally FIRST (preserving peer-r7-a and epoch 1 history) before
        // checking/running the follow-up revoke.
        let committed_env = Arc::new(Mutex::new(saved_env.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock station");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let env_srv = Arc::clone(&committed_env);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_srv.load(std::sync::atomic::Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0_u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req.lines().next().unwrap_or("");
                        let (status, body) =
                            if first_line.starts_with("GET ") && first_line.contains("/sync") {
                                let env = env_srv.lock().unwrap().clone();
                                (
                                    "200 OK",
                                    json!({
                                        "epochTransitions": [{
                                            "nextEpoch": 1,
                                            "envelope": env,
                                        }],
                                        "binaryEvents": [],
                                    })
                                    .to_string(),
                                )
                            } else {
                                ("404 Not Found", "{}".to_owned())
                            };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut live_room = load_room(host_home.path(), room_id).unwrap();
        let live_url = format!("ws://127.0.0.1:{}", addr.port());
        live_room.station_url = Some(live_url.clone());
        if let Some(ref mut p) = live_room.pending_epoch_transition {
            p.station_url = Some(station_http_origin(&live_url).unwrap());
        }
        save_room(host_home.path(), &live_room).unwrap();

        // Calling revoke for a non-existent member triggers reconciliation of
        // the committed 0->1 transition FIRST and saves epoch 1 cleanly before
        // rejecting the unknown revoke target.
        let rev_err = revoke_peer_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "principal": "peer-does-not-exist",
                "stationUrl": live_url,
                "allowInsecureLoopback": true,
            }),
        )
        .expect_err("non-existent target fails after reconciling 0->1");
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = srv.join();
        assert!(
            rev_err
                .to_string()
                .contains("blind_room_revoke_member_not_found"),
            "unexpected err: {rev_err}"
        );
        let reconciled = load_room(host_home.path(), room_id).unwrap();
        assert_eq!(reconciled.epoch, 1);
        assert!(reconciled.pending_epoch_transition.is_none());
        assert!(
            reconciled
                .members
                .iter()
                .any(|m| m.key_id.as_deref() == Some("peer-r7-a")),
            "reconciled 0->1 transition must preserve invited peer-r7-a"
        );
        assert!(reconciled.historical_epoch_keys.contains_key(&1));
    }

    #[test]
    fn p1_02_blocks_consecutive_offline_rotations_and_preserves_station_receipt() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::Arc;
        let host_home = tempfile::tempdir().expect("host home");
        let created = create_room_in(
            host_home.path(),
            &json!({ "conversationId": "conv-p1-02-final" }),
        )
        .expect("create room");
        let room_id = created["roomId"].as_str().unwrap();

        // 1. Offline invite advances local epoch 0 -> 1 with NO station activity yet.
        let _ = export_peer_invite_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "conv-p1-02-final",
                "principal": "peer-offline-1",
                "offline": true,
            }),
        )
        .expect("first offline invite 0->1");
        let after_first = load_room(host_home.path(), room_id).unwrap();
        assert_eq!(after_first.epoch, 1);
        let first_pending = after_first
            .pending_epoch_transition
            .clone()
            .expect("pending 0->1 must be persisted");
        assert_eq!(first_pending.prev_epoch, 0);
        assert_eq!(first_pending.next_epoch, 1);
        assert!(first_pending.station_url.is_none());
        assert!(!first_pending.bundle_appended);
        assert!(first_pending.bundle_sealed_event_b64.is_none());

        // Consecutive offline invite MUST fail closed and preserve 0->1.
        let invite2_err = export_peer_invite_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "conv-p1-02-final",
                "principal": "peer-offline-2",
                "offline": true,
            }),
        )
        .expect_err("consecutive offline invite 1->2 must fail while 0->1 is pending");
        assert!(
            invite2_err
                .to_string()
                .contains("blind_room_pending_epoch_transition_conflict"),
            "unexpected err: {invite2_err}"
        );

        // Consecutive offline revoke MUST also fail closed and preserve 0->1.
        let revoke_err = revoke_peer_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "principal": "peer-offline-1",
                "offline": true,
            }),
        )
        .expect_err("consecutive offline revoke 1->2 must fail while 0->1 is pending");
        assert!(
            revoke_err
                .to_string()
                .contains("blind_room_pending_epoch_transition_conflict"),
            "unexpected err: {revoke_err}"
        );

        // Unconfigured online retry (`pushTransition: true`, no stationUrl) MUST
        // also fail closed without overwriting 0->1.
        let unconfigured_err = export_peer_invite_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "conv-p1-02-final",
                "principal": "peer-offline-2",
                "pushTransition": true,
            }),
        )
        .expect_err("unconfigured rotation must fail while 0->1 is pending");
        assert!(
            unconfigured_err
                .to_string()
                .contains("blind_room_pending_epoch_transition_conflict"),
            "unexpected err: {unconfigured_err}"
        );

        let preserved = load_room(host_home.path(), room_id).unwrap();
        assert_eq!(preserved.epoch, 1);
        let preserved_pending = preserved.pending_epoch_transition.expect("pending intact");
        assert_eq!(preserved_pending.prev_epoch, 0);
        assert_eq!(preserved_pending.next_epoch, 1);
        assert_eq!(preserved_pending.envelope_json, first_pending.envelope_json);

        // 1b. A failed online retry against an unreachable station before any
        //     WS byte is sent MUST NOT poison `pending.station_url`, so a
        //     subsequent retry targeting a different station is not rejected as
        //     `stationMismatch`.
        let dead_err = export_peer_invite_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "conv-p1-02-final",
                "principal": "peer-offline-2",
                "stationUrl": "ws://127.0.0.1:1",
                "allowInsecureLoopback": true,
            }),
        )
        .expect_err("unreachable station must fail connect");
        assert!(
            dead_err
                .to_string()
                .contains("blind_room_epoch_bundle_ws_connect_failed"),
            "unexpected err: {dead_err}"
        );
        let after_dead_connect = load_room(host_home.path(), room_id).unwrap();
        let after_dead_p = after_dead_connect
            .pending_epoch_transition
            .expect("pending intact after connect failure");
        assert!(
            after_dead_p.station_url.is_none(),
            "failed pre-send connect must leave station_url unbound"
        );
        let second_url_err = export_peer_invite_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "conv-p1-02-final",
                "principal": "peer-offline-2",
                "stationUrl": "ws://127.0.0.1:2",
                "allowInsecureLoopback": true,
            }),
        )
        .expect_err("second unreachable station fails connect, not stationMismatch");
        assert!(
            second_url_err
                .to_string()
                .contains("blind_room_epoch_bundle_ws_connect_failed"),
            "expected connect error instead of stationMismatch, got: {second_url_err}"
        );

        // 2. Persist a prior station's `bundle_appended` receipt and recovery
        //    metadata, then retry targeting a conflicting `stationUrl`.
        let mut with_receipt = load_room(host_home.path(), room_id).unwrap();
        let orig_station = "http://station-a.invalid:9100";
        let orig_cid = encode_hex(&[0x11_u8; 32]);
        let orig_hash = encode_hex(&[0x22_u8; 32]);
        let orig_root = encode_hex(&[0x33_u8; 32]);
        let orig_b64 = BASE64.encode(b"stub-sealed-bundle");
        let p = with_receipt.pending_epoch_transition.as_mut().unwrap();
        p.station_url = Some(orig_station.to_owned());
        p.bundle_appended = true;
        p.bundle_payload_cid_hex = Some(orig_cid.clone());
        p.bundle_sealed_event_b64 = Some(orig_b64.clone());
        p.bundle_event_hash_hex = Some(orig_hash.clone());
        p.bundle_state_root_hex = Some(orig_root.clone());
        save_room(host_home.path(), &with_receipt).unwrap();

        let conflict_err = export_peer_invite_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "conv-p1-02-final",
                "principal": "peer-offline-2",
                "stationUrl": "ws://127.0.0.1:1",
                "allowInsecureLoopback": true,
            }),
        )
        .expect_err("conflicting stationUrl must be rejected before clearing receipt");
        assert!(
            conflict_err
                .to_string()
                .contains("blind_room_pending_epoch_transition_conflict"),
            "unexpected err: {conflict_err}"
        );

        let after_conflict = load_room(host_home.path(), room_id).unwrap();
        let after_p = after_conflict
            .pending_epoch_transition
            .expect("pending preserved after station conflict");
        assert_eq!(after_p.station_url.as_deref(), Some(orig_station));
        assert!(after_p.bundle_appended);
        assert_eq!(
            after_p.bundle_payload_cid_hex.as_deref(),
            Some(orig_cid.as_str())
        );
        assert_eq!(
            after_p.bundle_sealed_event_b64.as_deref(),
            Some(orig_b64.as_str())
        );
        assert_eq!(
            after_p.bundle_event_hash_hex.as_deref(),
            Some(orig_hash.as_str())
        );
        assert_eq!(
            after_p.bundle_state_root_hex.as_deref(),
            Some(orig_root.as_str())
        );

        // 3. Once the bound station settles 0->1 via idempotent POST /epochs,
        //    the subsequent 1->2 offline rotation is permitted cleanly.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock station");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let epochs_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_srv = Arc::clone(&epochs_hits);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_srv.load(std::sync::atomic::Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0_u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req.lines().next().unwrap_or("");
                        let (status, body) =
                            if first_line.starts_with("POST ") && first_line.contains("/epochs") {
                                hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                ("200 OK", json!({ "ok": true }).to_string())
                            } else {
                                ("404 Not Found", "{}".to_owned())
                            };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let bound_url = format!("ws://127.0.0.1:{}", addr.port());
        let mut bound_room = load_room(host_home.path(), room_id).unwrap();
        bound_room
            .pending_epoch_transition
            .as_mut()
            .unwrap()
            .station_url = Some(station_http_origin(&bound_url).unwrap());
        save_room(host_home.path(), &bound_room).unwrap();

        let rev_after = revoke_peer_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "principal": "peer-does-not-exist",
                "stationUrl": bound_url,
                "allowInsecureLoopback": true,
            }),
        )
        .expect_err("non-existent target fails after settling 0->1");
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = srv.join();
        assert_eq!(epochs_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            rev_after
                .to_string()
                .contains("blind_room_revoke_member_not_found"),
            "unexpected err: {rev_after}"
        );
        let settled = load_room(host_home.path(), room_id).unwrap();
        assert_eq!(settled.epoch, 1);
        assert!(settled.pending_epoch_transition.is_none());

        // Now that `pending_epoch_transition` is None, offline 1->2 succeeds.
        let inv2 = export_peer_invite_in(
            host_home.path(),
            &json!({
                "roomId": room_id,
                "conversationId": "conv-p1-02-final",
                "principal": "peer-offline-2",
                "offline": true,
            }),
        )
        .expect("1->2 offline invite succeeds once 0->1 is reconciled");
        assert_eq!(inv2["epoch"], 2);
    }
}
