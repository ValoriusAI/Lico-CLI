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
use cordinary::blind_room::{EventDisclosureGrant, SealedRoomEvent, SealedRoomSnapshot};
use cordinary::pactium::{SnapshotConsistencyProof, compute_dag_event_hash, encode_hex};
use cordinary_client::room::{
    BlindRoomClient, BlindRoomCompactor, RoomError, RoomInbound, RoomInboundEvent,
    RoomTransportConfig,
};
use fs2::FileExt as _;
use lico_custody::domain::blind_room_crypto::{
    BlindRoomEpochState, BlindRoomMemberKey, BlindRoomMemberRole, BlindRoomWrappedEpochKey,
    EndpointPqIdentity, QuorumMember, QuorumPolicy, QuorumReceipt, QuorumSignature,
    create_room_genesis, disclose_event_to_summoned_agent, join_room_epoch,
    open_disclosed_event_as_agent, rotate_room_epoch, seal_event, verify_hitl_quorum,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

const BLIND_ROOMS_DIR: &str = "client-state/blind-rooms";
const IDENTITY_FILE: &str = "identity.json";
const ROOMS_SUBDIR: &str = "rooms";

/// Directory holding all blind-room state for one Lico data home.
pub fn blind_rooms_dir(data_home: &Path) -> PathBuf {
    data_home.join(BLIND_ROOMS_DIR)
}

fn data_home() -> Result<PathBuf> {
    lico_foundation::platform::paths::portable_data_dir()
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_private_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(value)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("room.json");
    let tmp = path.with_file_name(format!(
        "{name}.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    fs::write(&tmp, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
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
    #[serde(default)]
    bearer_token: Option<String>,
    #[serde(default)]
    allow_insecure_loopback: bool,
    #[serde(default)]
    extra_roots: Vec<PathBuf>,
    #[serde(default = "default_quorum_threshold")]
    quorum_threshold: usize,
    members: Vec<MemberDescriptor>,
    self_wrapped_epoch_key: WrappedEpochKeyWire,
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

fn load_or_create_identity(data_home: &Path) -> Result<EndpointPqIdentity> {
    let root = blind_rooms_dir(data_home);
    ensure_private_dir(&root)?;
    let path = root.join(IDENTITY_FILE);
    if path.is_file() {
        let raw = fs::read(&path)?;
        let persisted: PersistedIdentity =
            serde_json::from_slice(&raw).context("blind_room_identity_corrupt")?;
        let x25519_secret =
            decode_hex_fixed::<32>(&persisted.x25519_secret_hex, "x25519SecretHex")?;
        let kem_vec = BASE64
            .decode(&persisted.ml_kem_768_seed_b64)
            .context("blind_room_kem_seed_corrupt")?;
        let ml_kem_768_seed: [u8; 64] = kem_vec
            .try_into()
            .map_err(|_| anyhow!("blind_room_kem_seed_len_invalid"))?;
        let ml_dsa_87_seed =
            decode_hex_fixed::<32>(&persisted.ml_dsa_87_seed_hex, "mlDsa87SeedHex")?;
        return Ok(EndpointPqIdentity::from_secrets(
            x25519_secret,
            ml_kem_768_seed,
            ml_dsa_87_seed,
        ));
    }
    let identity = EndpointPqIdentity::generate();
    let persisted = PersistedIdentity {
        x25519_secret_hex: encode_hex(identity.x25519_secret()),
        ml_kem_768_seed_b64: BASE64.encode(identity.ml_kem_768_seed()),
        ml_dsa_87_seed_hex: encode_hex(identity.ml_dsa_87_seed()),
    };
    write_private_json(&path, &persisted)?;
    Ok(identity)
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

enum AdmittedRoomEvent {
    Opened(Vec<u8>),
    PriorEpochSealed,
}

fn admit_event_for_compactor(
    compactor: &mut BlindRoomCompactor,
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
            // Forward/backward secrecy: `BlindRoomCompactor::admit_and_open_event`
            // already verified Hash-DAG parent linkage and fork-freedom before
            // attempting decryption. Without an explicit `EventDisclosureGrant`,
            // prior-epoch commits stay sealed while advancing the verified DAG frontier.
            Ok(AdmittedRoomEvent::PriorEpochSealed)
        }
        Err(err) => Err(anyhow!("{err}")),
    }
}

fn apply_inbound_room_event(
    room: &mut PersistedRoom,
    compactor: &mut BlindRoomCompactor,
    ev: &RoomInboundEvent,
) -> Result<(Value, bool)> {
    let sealed = SealedRoomEvent::decode(&ev.encrypted_event)
        .map_err(|e| anyhow!("blind_room_remote_event_decode_failed: {e}"))?;
    ensure!(
        sealed.room_id == compactor.epoch_state().room_id
            && sealed.epoch == ev.epoch
            && sealed.payload_cid == ev.payload_cid
            && sealed.parent_hashes == ev.parent_hashes,
        "blind_room_remote_event_header_mismatch"
    );
    let admitted = admit_event_for_compactor(
        compactor,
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
            parent_hashes_hex: ev.parent_hashes.iter().map(|h| encode_hex(h)).collect(),
            payload_cid_hex: payload_cid_hex.clone(),
            state_root_hex: encode_hex(&ev.state_root),
            sealed_event_b64: BASE64.encode(&ev.encrypted_event),
            plaintext_utf8,
            undisclosed,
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

fn reconstruct_compactor(
    room: &PersistedRoom,
    identity: &EndpointPqIdentity,
) -> Result<BlindRoomCompactor> {
    let epoch_state = reconstruct_epoch_state(room, identity)?;
    let initial_root = decode_hex_fixed::<32>(&room.initial_state_root_hex, "initialStateRootHex")?;
    let mut compactor = BlindRoomCompactor::new(epoch_state, initial_root);

    // Replay persisted snapshots first to anchor checkpoints, then events after last snapshot.
    if let Some(last_snap) = room.snapshots.last() {
        let snap_bytes = BASE64
            .decode(&last_snap.sealed_snapshot_b64)
            .context("blind_room_snapshot_b64_invalid")?;
        let sealed_snap = SealedRoomSnapshot::decode(&snap_bytes)
            .map_err(|e| anyhow!("blind_room_snapshot_decode_failed: {e}"))?;
        // Re-initialize compactor anchored to the last committed snapshot's prev_state_root
        // and verify/apply it so the compactor holds the exact verified state root.
        let epoch_state2 = reconstruct_epoch_state(room, identity)?;
        compactor = BlindRoomCompactor::new(epoch_state2, sealed_snap.prev_state_root);
        let _ = compactor
            .verify_and_apply_remote_snapshot(&sealed_snap, &last_snap.proof, None, 0)
            .map_err(|e| anyhow!("blind_room_snapshot_replay_failed: {e}"))?;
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
        .or_else(|| room.bearer_token.clone())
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

    let persisted = PersistedRoom {
        room_id_hex: room_id_hex.clone(),
        conversation_id: conversation_id.clone(),
        epoch: epoch_state.epoch,
        station_url,
        bearer_token,
        allow_insecure_loopback,
        extra_roots,
        quorum_threshold,
        members: members.clone(),
        self_wrapped_epoch_key: self_wrapped,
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
        "conversationId": conversation_id,
        "epoch": epoch_state.epoch,
        "stateRootHex": initial_state_root_hex,
        "treeRootDigestHex": encode_hex(&epoch_state.tree_root_digest),
        "writeTokenKeyHex": write_token_key_hex,
        "epochAuthKeyHex": epoch_auth_key_hex,
        "members": members,
        "wrappedKeys": wrapped_wire,
    }))
}

/// Join an existing multi-party blind room using this endpoint's wrapped epoch key.
pub fn join_room(input: &Value) -> Result<Value> {
    join_room_in(&data_home()?, input)
}

pub fn join_room_in(data_home: &Path, input: &Value) -> Result<Value> {
    let id = load_or_create_identity(data_home)?;
    let room_id_hex = input
        .get("roomId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let room_id = decode_hex_fixed::<32>(&room_id_hex, "roomId")?;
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

    let initial_state_root_hex = input
        .get("stateRootHex")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| encode_hex(&[0_u8; 32]));
    let _ = decode_hex_fixed::<32>(&initial_state_root_hex, "stateRootHex")?;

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
        bearer_token: input
            .get("bearerToken")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        allow_insecure_loopback: input
            .get("allowInsecureLoopback")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        extra_roots: parse_extra_roots(input),
        quorum_threshold: input
            .get("quorumThreshold")
            .and_then(Value::as_u64)
            .map(|v| v.max(1) as usize)
            .unwrap_or(1),
        members,
        self_wrapped_epoch_key: wrapped_wire,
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
    }))
}

/// Encrypt a room message or Prism workcard delta with an independent per-event
/// `DEK`, record it in the local Hash-DAG, and optionally push over `cordinary.room.v1`.
pub fn append_event(input: &Value) -> Result<Value> {
    append_event_in(&data_home()?, input)
}

pub fn append_event_in(data_home: &Path, input: &Value) -> Result<Value> {
    let id = load_or_create_identity(data_home)?;
    let room_id_hex = input
        .get("roomId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let _room_lock = lock_room(data_home, &room_id_hex)?;
    let mut room = load_room(data_home, &room_id_hex)?;
    let epoch_state = reconstruct_epoch_state(&room, &id)?;
    let plaintext = match (input.get("plaintext"), input.get("payload")) {
        (Some(Value::String(s)), _) => s.as_bytes().to_vec(),
        (_, Some(v)) if !v.is_null() => serde_json::to_vec(v)?,
        _ => bail!("blind_room_plaintext_required"),
    };

    let parent_hashes: Vec<[u8; 32]> = if let Some(Value::Array(arr)) = input.get("parentHashes") {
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

    let sealed = seal_event(&epoch_state, &parent_hashes, &plaintext)?;
    let sealed_bytes = sealed
        .encode()
        .map_err(|e| anyhow!("blind_room_encode_event_failed: {e}"))?;
    let next_seq = room.last_sequence.saturating_add(1);
    let mut event_hash = compute_dag_event_hash(
        sealed.epoch,
        next_seq,
        &sealed.parent_hashes,
        &sealed.payload_cid,
    );
    let current_state_root =
        decode_hex_fixed::<32>(&room.current_state_root_hex, "currentStateRootHex")?;
    let mut next_state_root = current_state_root;
    let mut synced_to_station = false;

    let offline = input
        .get("offline")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !offline && let Some(cfg) = transport_config_for(&room, input)? {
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

    room.last_sequence = next_seq;
    room.current_state_root_hex = state_root_hex.clone();
    room.head_hashes_hex = vec![event_hash_hex.clone()];
    room.pending_delta_cids_hex.push(payload_cid_hex.clone());
    room.events.push(PersistedEventRecord {
        event_id_hex: encode_hex(&sealed.event_id),
        event_hash_hex: event_hash_hex.clone(),
        epoch: sealed.epoch,
        sequence: next_seq,
        parent_hashes_hex: parent_hashes.iter().map(|h| encode_hex(h)).collect(),
        payload_cid_hex: payload_cid_hex.clone(),
        state_root_hex: state_root_hex.clone(),
        sealed_event_b64: sealed_event_b64.clone(),
        plaintext_utf8: String::from_utf8_lossy(&plaintext).into_owned(),
        undisclosed: false,
    });
    save_room(data_home, &room)?;

    Ok(json!({
        "ok": true,
        "roomId": room.room_id_hex,
        "epoch": sealed.epoch,
        "sequence": next_seq,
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
    let id = load_or_create_identity(data_home)?;
    let room_id_hex = input
        .get("roomId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let _room_lock = lock_room(data_home, &room_id_hex)?;
    let mut room = load_room(data_home, &room_id_hex)?;
    let cfg = transport_config_for(&room, input)?
        .ok_or_else(|| anyhow!("blind_room_station_url_required"))?;
    let epoch_state = reconstruct_epoch_state(&room, &id)?;
    let mut compactor = reconstruct_compactor(&room, &id)?;
    let current_root = decode_hex_fixed::<32>(&room.current_state_root_hex, "currentStateRootHex")?;
    let limit = input
        .get("limit")
        .and_then(Value::as_u64)
        .map(|v| v.clamp(1, 512) as u32)
        .unwrap_or(128);
    let max_pages = input
        .get("maxPages")
        .and_then(Value::as_u64)
        .map(|v| v.clamp(1, 256) as usize)
        .unwrap_or(64);
    let drain_timeout_ms = input
        .get("drainTimeoutMs")
        .and_then(Value::as_u64)
        .unwrap_or(250);

    let key_map: BTreeMap<String, Vec<u8>> = room
        .members
        .iter()
        .filter_map(|m| {
            let pk = BASE64.decode(&m.ml_dsa_87_public_b64).ok()?;
            Some((
                m.key_id
                    .clone()
                    .unwrap_or_else(|| m.endpoint_id_hex.clone()),
                pk,
            ))
        })
        .collect();
    let resolver = |key_id: &str| key_map.get(key_id).cloned();

    let mut synced_events = Vec::new();
    let mut synced_snapshots = Vec::new();
    let mut pages_fetched = 0_usize;
    let mut converged = false;

    let rt = build_tokio_runtime()?;
    rt.block_on(async {
        let mut client = BlindRoomClient::connect(&cfg, &epoch_state, current_root)
            .await
            .map_err(|e| anyhow!("blind_room_connect_failed: {e}"))?;

        for _ in 0..max_pages {
            let (known_heads, from_epoch) = sync_request_cursor(&compactor, &room);
            let sync_receipt = client
                .request_sync(known_heads, from_epoch, limit)
                .await
                .map_err(|e| anyhow!("blind_room_sync_req_failed: {e}"))?;
            pages_fetched += 1;

            // Receive inbound items WITHOUT sending ROOM_ACK yet (P1-5: verify & persist first!).
            let mut inbound_items = Vec::new();
            while let Ok(Ok(item)) =
                tokio::time::timeout(Duration::from_millis(drain_timeout_ms), client.next_event())
                    .await
            {
                inbound_items.push(item);
            }

            let mut page_ack_seqs = Vec::new();
            let mut page_new_events = 0_usize;
            let mut page_new_snapshots = 0_usize;

            for item in inbound_items {
                match item {
                    RoomInbound::Event(ev) => {
                        let (event_json, is_new) =
                            apply_inbound_room_event(&mut room, &mut compactor, &ev)?;
                        if is_new {
                            page_new_events += 1;
                        }
                        page_ack_seqs.push(ev.delivery_sequence);
                        synced_events.push(event_json);
                    }
                    RoomInbound::Snapshot(snap) => {
                        let sealed =
                            SealedRoomSnapshot::decode(&snap.encrypted_snapshot).map_err(|e| {
                                anyhow!("blind_room_remote_snapshot_decode_failed: {e}")
                            })?;
                        let proof: SnapshotConsistencyProof =
                            serde_json::from_slice(&snap.pactium_proof_json)
                                .context("blind_room_remote_snapshot_proof_json_invalid")?;
                        let min_signers = if proof.envelope.is_some() { 1 } else { 0 };
                        let plaintext = compactor
                            .verify_and_apply_remote_snapshot(
                                &sealed,
                                &proof,
                                Some(&resolver),
                                min_signers,
                            )
                            .map_err(|e| anyhow!("blind_room_remote_snapshot_rejected: {e}"))?;
                        let plaintext_utf8 = String::from_utf8_lossy(&plaintext).into_owned();
                        room.current_state_root_hex = encode_hex(&snap.next_state_root);
                        room.pending_delta_cids_hex.clear();
                        room.snapshots.push(PersistedSnapshotRecord {
                            snapshot_id_hex: encode_hex(&sealed.snapshot_id),
                            epoch: snap.epoch,
                            prev_state_root_hex: encode_hex(&snap.prev_state_root),
                            delta_merkle_root_hex: encode_hex(&snap.delta_merkle_root),
                            next_state_root_hex: encode_hex(&snap.next_state_root),
                            snapshot_cid_hex: encode_hex(&snap.snapshot_cid),
                            folded_event_count: sealed.folded_event_count,
                            sealed_snapshot_b64: BASE64.encode(&snap.encrypted_snapshot),
                            proof,
                            plaintext_utf8: plaintext_utf8.clone(),
                        });
                        page_new_snapshots += 1;
                        synced_snapshots.push(json!({
                            "epoch": snap.epoch,
                            "nextStateRootHex": encode_hex(&snap.next_state_root),
                            "snapshotCidHex": encode_hex(&snap.snapshot_cid),
                            "plaintext": plaintext_utf8,
                        }));
                    }
                }
            }

            // Compute verified local frontier from compactor rather than blindly
            // accepting station global heads when a page was truncated (P0-2).
            let mut local_heads: Vec<String> =
                compactor.heads().iter().map(|h| encode_hex(h)).collect();
            local_heads.sort();
            let mut remote_heads: Vec<String> = sync_receipt
                .head_hashes
                .iter()
                .map(|h| encode_hex(h))
                .collect();
            remote_heads.sort();

            let page_received = page_ack_seqs.len() + page_new_snapshots;
            let heads_match = !remote_heads.is_empty() && local_heads == remote_heads;
            let reached_end = page_received == 0 || heads_match;

            if !local_heads.is_empty() {
                room.head_hashes_hex = local_heads;
            }
            if reached_end && synced_snapshots.is_empty() && sync_receipt.state_root != [0_u8; 32] {
                room.current_state_root_hex = encode_hex(&sync_receipt.state_root);
            }

            // Persist verified room state BEFORE sending ROOM_ACK (P1-5).
            save_room(data_home, &room)?;
            for seq in page_ack_seqs {
                let _ = client.ack(seq).await;
            }

            if reached_end || (page_new_events == 0 && page_new_snapshots == 0) {
                converged = heads_match || page_received == 0;
                break;
            }
        }
        Ok::<_, anyhow::Error>(())
    })?;

    Ok(json!({
        "ok": true,
        "roomId": room.room_id_hex,
        "epoch": room.epoch,
        "stateRootHex": room.current_state_root_hex,
        "headHashes": room.head_hashes_hex,
        "pagesFetched": pages_fetched,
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
    let id = load_or_create_identity(data_home)?;
    let room_id_hex = input
        .get("roomId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let _room_lock = lock_room(data_home, &room_id_hex)?;
    let mut room = load_room(data_home, &room_id_hex)?;
    let epoch_state = reconstruct_epoch_state(&room, &id)?;
    let mut compactor = reconstruct_compactor(&room, &id)?;

    let folded_plaintext = match (input.get("foldedPlaintext"), input.get("visualState")) {
        (Some(Value::String(s)), _) => s.as_bytes().to_vec(),
        (_, Some(v)) if !v.is_null() => serde_json::to_vec(v)?,
        _ => serde_json::to_vec(&json!({
            "roomId": room.room_id_hex,
            "epoch": room.epoch,
            "foldedEvents": room.events.iter().map(|e| json!({
                "eventIdHex": e.event_id_hex,
                "sequence": e.sequence,
                "plaintext": e.plaintext_utf8,
            })).collect::<Vec<_>>(),
        }))?,
    };

    let self_key_id = room
        .members
        .iter()
        .find(|m| m.endpoint_id_hex == id.endpoint_id_hex())
        .and_then(|m| m.key_id.clone())
        .unwrap_or_else(|| id.endpoint_id_hex());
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

    let (snapshot, proof) = compactor
        .compact_snapshot(
            snapshot_id,
            &folded_plaintext,
            &signer_seeds,
            &dek_entropy,
            dek_wrap_nonce,
            content_nonce,
        )
        .map_err(|e| anyhow!("blind_room_compact_failed: {e}"))?;

    let mut synced_to_station = false;
    let offline = input
        .get("offline")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !offline && let Some(cfg) = transport_config_for(&room, input)? {
        let rt = build_tokio_runtime()?;
        let _receipt = rt.block_on(async {
            let client = BlindRoomClient::connect(&cfg, &epoch_state, snapshot.prev_state_root)
                .await
                .map_err(|e| anyhow!("blind_room_connect_failed: {e}"))?;
            client
                .commit_snapshot(&epoch_state, &snapshot, &proof)
                .await
                .map_err(|e| anyhow!("blind_room_station_snapshot_failed: {e}"))
        })?;
        synced_to_station = true;
    }

    let sealed_snapshot_b64 = BASE64.encode(
        snapshot
            .encode()
            .map_err(|e| anyhow!("blind_room_snapshot_encode_failed: {e}"))?,
    );
    let next_state_root_hex = encode_hex(&snapshot.next_state_root);
    let record = PersistedSnapshotRecord {
        snapshot_id_hex: encode_hex(&snapshot.snapshot_id),
        epoch: snapshot.epoch,
        prev_state_root_hex: encode_hex(&snapshot.prev_state_root),
        delta_merkle_root_hex: encode_hex(&snapshot.delta_merkle_root),
        next_state_root_hex: next_state_root_hex.clone(),
        snapshot_cid_hex: encode_hex(&snapshot.snapshot_cid),
        folded_event_count: snapshot.folded_event_count,
        sealed_snapshot_b64: sealed_snapshot_b64.clone(),
        proof: proof.clone(),
        plaintext_utf8: String::from_utf8_lossy(&folded_plaintext).into_owned(),
    };

    room.current_state_root_hex = next_state_root_hex.clone();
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
        "snapshotCidHex": encode_hex(&snapshot.snapshot_cid),
        "foldedEventCount": snapshot.folded_event_count,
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
    let id = load_or_create_identity(data_home)?;
    let room_id_hex = input
        .get("roomId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let room = load_room(data_home, &room_id_hex)?;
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
    let id = load_or_create_identity(data_home)?;
    let room_id_hex = input
        .get("roomId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let room = load_room(data_home, &room_id_hex)?;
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
    let min_signers = input
        .get("minSigners")
        .and_then(Value::as_u64)
        .unwrap_or(if proof.envelope.is_some() { 1 } else { 0 }) as usize;
    let key_map: BTreeMap<String, Vec<u8>> = room
        .members
        .iter()
        .filter_map(|m| {
            let pk = BASE64.decode(&m.ml_dsa_87_public_b64).ok()?;
            Some((
                m.key_id
                    .clone()
                    .unwrap_or_else(|| m.endpoint_id_hex.clone()),
                pk,
            ))
        })
        .collect();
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
    state_root_hex: String,
    members: Vec<MemberDescriptor>,
    wrapped_epoch_key: WrappedEpochKeyWire,
    #[serde(default)]
    bootstrap_identity: Option<PersistedIdentity>,
}

/// Export a self-contained `licoroom1.<base64url>` peer invite token (`A2`)
/// binding `(stationUrl, stationInvitation, conversationId, blindRoomId, wrappedEpochKey)`.
///
/// If `recipient` (`MemberDescriptor`) is supplied, rotates the epoch and wraps
/// the key directly to the remote peer's existing PQ public identity (zero
/// private key export). Otherwise generates a fresh peer PQ seat identity and
/// embeds it as `bootstrapIdentity` for zero-roundtrip cloud-computer onboarding.
pub fn export_peer_invite(input: &Value) -> Result<Value> {
    export_peer_invite_in(&data_home()?, input)
}

pub fn export_peer_invite_in(data_home: &Path, input: &Value) -> Result<Value> {
    let id = load_or_create_identity(data_home)?;
    let room_id_hex = input
        .get("roomId")
        .or_else(|| input.get("blindRoomId"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("blind_room_id_required"))?
        .trim()
        .to_ascii_lowercase();
    let _room_lock = lock_room(data_home, &room_id_hex)?;
    let mut room = load_room(data_home, &room_id_hex)?;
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
        .or_else(|| room.bearer_token.clone());

    let peer_key_id = input
        .get("principal")
        .or_else(|| input.get("peerPrincipal"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let (recipient_desc, bootstrap_identity) = if let Some(recipient_val) = input.get("recipient") {
        let desc: MemberDescriptor = serde_json::from_value(recipient_val.clone())
            .context("blind_room_invite_recipient_invalid")?;
        (desc, None)
    } else {
        let peer_id = EndpointPqIdentity::generate();
        let desc = MemberDescriptor::from_identity(
            &peer_id,
            BlindRoomMemberRole::Member,
            "agent",
            peer_key_id.clone(),
        );
        let persisted_peer = PersistedIdentity {
            x25519_secret_hex: encode_hex(peer_id.x25519_secret()),
            ml_kem_768_seed_b64: BASE64.encode(peer_id.ml_kem_768_seed()),
            ml_dsa_87_seed_hex: encode_hex(peer_id.ml_dsa_87_seed()),
        };
        (desc, Some(persisted_peer))
    };

    let current_epoch = reconstruct_epoch_state(&room, &id)?;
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

    room.epoch = next_epoch_state.epoch;
    room.members = next_members.clone();
    room.self_wrapped_epoch_key = self_wrapped;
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
        state_root_hex: room.current_state_root_hex.clone(),
        members: next_members,
        wrapped_epoch_key: peer_wrapped,
        bootstrap_identity,
    };
    let encoded_json = serde_json::to_vec(&bundle)?;
    let token = format!("{PEER_INVITE_PREFIX}{}", BASE64URL.encode(&encoded_json));

    Ok(json!({
        "ok": true,
        "conversationId": conversation_id,
        "roomId": room.room_id_hex,
        "epoch": next_epoch_state.epoch,
        "stationUrl": station_url,
        "peerEndpointIdHex": recipient_desc.endpoint_id_hex,
        "inviteToken": token,
    }))
}

/// Join a `Prism` blind room as a peer `Lico-CLI` endpoint (`A2`) using a
/// self-contained `licoroom1.<base64url>` invite token.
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

    // If the invite carries a bootstrap seat identity, install it when this
    // endpoint does not yet match the wrapped recipient endpoint.
    let existing_id = load_or_create_identity(data_home)?;
    if existing_id.endpoint_id_hex() != bundle.wrapped_epoch_key.recipient_endpoint_hex
        && let Some(ref boot) = bundle.bootstrap_identity
    {
        let root = blind_rooms_dir(data_home);
        ensure_private_dir(&root)?;
        write_private_json(&root.join(IDENTITY_FILE), boot)?;
    }

    let join_params = json!({
        "roomId": bundle.blind_room_id,
        "conversationId": bundle.conversation_id,
        "epoch": bundle.epoch,
        "stationUrl": bundle.station_url,
        "bearerToken": bundle.station_invitation,
        "stateRootHex": bundle.state_root_hex,
        "members": bundle.members,
        "wrappedKey": bundle.wrapped_epoch_key,
        "allowInsecureLoopback": input.get("allowInsecureLoopback").and_then(Value::as_bool).unwrap_or(false),
    });
    let mut joined = join_room_in(data_home, &join_params)?;
    if let Some(obj) = joined.as_object_mut() {
        obj.insert("conversationId".to_owned(), json!(bundle.conversation_id));
        obj.insert("stationUrl".to_owned(), json!(bundle.station_url));
    }
    Ok(joined)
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
        let peer_id = load_or_create_identity(peer_home.path()).expect("peer identity");
        let mut peer_room = load_room(peer_home.path(), room_id).expect("peer room");
        let mut peer_compactor =
            reconstruct_compactor(&peer_room, &peer_id).expect("peer compactor");
        let inbound_ev0 = to_inbound(&ev0);
        let (ev0_summary, ev0_is_new) =
            apply_inbound_room_event(&mut peer_room, &mut peer_compactor, &inbound_ev0)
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
        let mut peer_compactor = reconstruct_compactor(&peer_room, &peer_id)
            .expect("peer compactor replays undisclosed epoch-0 commit cleanly");
        let (ev1_summary, ev1_is_new) =
            apply_inbound_room_event(&mut peer_room, &mut peer_compactor, &to_inbound(&ev1))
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

        let host_id = load_or_create_identity(host_home.path()).expect("host identity");
        let mut host_room = load_room(host_home.path(), room_id).expect("reload host room");
        let mut host_compactor = reconstruct_compactor(&host_room, &host_id)
            .expect("host compactor replays own epoch-0 + epoch-1 events cleanly");
        let (ev2_summary, ev2_is_new) =
            apply_inbound_room_event(&mut host_room, &mut host_compactor, &to_inbound(&ev2))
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
            apply_inbound_room_event(&mut host_room, &mut host_compactor, &tampered_ev2).is_err(),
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
            apply_inbound_room_event(&mut host_room, &mut host_compactor, &orphan_ev0).is_err(),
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
        let peer_id = load_or_create_identity(peer_home.path()).expect("peer identity");
        let mut peer_room = load_room(peer_home.path(), room_id).expect("peer room");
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

        let (s0, new0) =
            apply_inbound_room_event(&mut peer_room, &mut peer_compactor, delivered[0])
                .expect("admit prior-epoch ancestor");
        assert!(new0);
        assert_eq!(s0["undisclosed"], true);
        let (s1, new1) =
            apply_inbound_room_event(&mut peer_room, &mut peer_compactor, delivered[1])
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
}
