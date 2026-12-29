//! Layer 1 pure protocol cryptography and `Pactium` light-client proof
//! verification for Lico blind rooms.
//!
//! Strictly depends ONLY on `cordinary` (Layer 1, zero I/O). Never imports
//! `cordinary-client`, `tokio`, or network transport crates.

use anyhow::{Result, anyhow};
use cordinary::blind_room::{
    EpochTreeState, EventDek, EventDisclosureGrant, RoomMemberKey, SealedRoomEvent,
    SealedRoomSnapshot, WrappedEpochKey, extract_event_dek, open_event_with_disclosure,
    open_room_event, open_room_event_with_dek, open_room_snapshot, seal_disclosure_grant,
    seal_room_event, seal_room_snapshot,
};
use cordinary::group::MemberRole;
use cordinary::pactium::{
    DagNode, DagVerdict, HashDagVerifier, KeyResolver, encode_hex, sign_envelope,
};
use cordinary::provider::{
    AeadProvider, AgreementProvider, DigestProvider, KdfProvider, PqSignatureProvider,
    RustCryptoProvider,
};
use cordinary::threshold::{
    combine_shares, derive_epoch_blind_token, sign_quorum_receipt, split_secret_seeded,
    verify_epoch_blind_token, verify_quorum_receipt, verify_share_commitment,
};
use rand_core::{OsRng, RngCore};
use serde_json::Value;
use zeroize::Zeroize;

pub use cordinary::blind_room::{
    EpochTreeState as BlindRoomEpochState, EventDek as BlindRoomEventDek,
    EventDisclosureGrant as BlindRoomDisclosureGrant, RoomMemberKey as BlindRoomMemberKey,
    SealedRoomEvent as BlindRoomSealedEvent, SealedRoomSnapshot as BlindRoomSealedSnapshot,
    WrappedEpochKey as BlindRoomWrappedEpochKey,
};
pub use cordinary::group::MemberRole as BlindRoomMemberRole;
pub use cordinary::pactium::{
    DagNode as BlindRoomDagNode, DagVerdict as BlindRoomDagVerdict,
    ForkReason as BlindRoomForkReason, HashDagVerifier as BlindRoomDagVerifier, PactiumBlindCommit,
    PactiumBlindWriteToken, PactiumTrustedSigner, SignedEnvelope, SnapshotConsistencyProof,
    compute_dag_event_hash, encode_hex as blind_room_encode_hex, verify_pactium_dag_consistency,
    verify_pactium_snapshot_proof, verify_snapshot_consistency,
};
pub use cordinary::threshold::{
    QuorumMember, QuorumPolicy, QuorumReceipt, QuorumSignature, QuorumVerification, SecretShare,
    SplitCommitment,
};

/// Post-quantum hybrid endpoint identity held in endpoint custody (`X25519` +
/// `ML-KEM-768` + `ML-DSA-87`). Secrets are zeroized on drop.
#[derive(Clone)]
pub struct EndpointPqIdentity {
    pub endpoint_id: [u8; 32],
    x25519_secret: [u8; 32],
    ml_kem_768_seed: [u8; 64],
    ml_dsa_87_seed: [u8; 32],
    pub x25519_public: [u8; 32],
    pub ml_kem_768_public: Vec<u8>,
    pub ml_dsa_87_public: Vec<u8>,
}

impl core::fmt::Debug for EndpointPqIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EndpointPqIdentity")
            .field("endpoint_id", &encode_hex(&self.endpoint_id))
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl Drop for EndpointPqIdentity {
    fn drop(&mut self) {
        self.x25519_secret.zeroize();
        self.ml_kem_768_seed.zeroize();
        self.ml_dsa_87_seed.zeroize();
    }
}

impl EndpointPqIdentity {
    /// Generate a fresh post-quantum endpoint identity from OS CSPRNG.
    pub fn generate() -> Self {
        let mut x25519_secret = [0_u8; 32];
        let mut ml_kem_768_seed = [0_u8; 64];
        let mut ml_dsa_87_seed = [0_u8; 32];
        OsRng.fill_bytes(&mut x25519_secret);
        OsRng.fill_bytes(&mut ml_kem_768_seed);
        OsRng.fill_bytes(&mut ml_dsa_87_seed);
        Self::from_secrets(x25519_secret, ml_kem_768_seed, ml_dsa_87_seed)
    }

    /// Construct a deterministic endpoint identity from caller-supplied seeds.
    pub fn from_secrets(
        x25519_secret: [u8; 32],
        ml_kem_768_seed: [u8; 64],
        ml_dsa_87_seed: [u8; 32],
    ) -> Self {
        let x25519_public = RustCryptoProvider.x25519_public(&x25519_secret);
        let ml_kem_768_public = RustCryptoProvider.ml_kem_768_public(&ml_kem_768_seed);
        let ml_dsa_87_public = RustCryptoProvider.ml_dsa_87_public(&ml_dsa_87_seed);
        let mut preimage = Vec::with_capacity(
            b"LICO-V1/ENDPOINT-PQ-ID\0".len()
                + 32
                + ml_kem_768_public.len()
                + ml_dsa_87_public.len(),
        );
        preimage.extend_from_slice(b"LICO-V1/ENDPOINT-PQ-ID\0");
        preimage.extend_from_slice(&x25519_public);
        preimage.extend_from_slice(&ml_kem_768_public);
        preimage.extend_from_slice(&ml_dsa_87_public);
        let endpoint_id = RustCryptoProvider.sha256(&preimage);
        Self {
            endpoint_id,
            x25519_secret,
            ml_kem_768_seed,
            ml_dsa_87_seed,
            x25519_public,
            ml_kem_768_public,
            ml_dsa_87_public,
        }
    }

    /// Export the public [`RoomMemberKey`] bundle for group epoch key agreement.
    pub fn to_room_member_key(&self, role: MemberRole) -> RoomMemberKey {
        RoomMemberKey {
            endpoint_id: self.endpoint_id,
            role,
            x25519_public: self.x25519_public,
            ml_kem_768_public: self.ml_kem_768_public.clone(),
            ml_dsa_87_public: self.ml_dsa_87_public.clone(),
        }
    }

    /// Export a [`QuorumMember`] entry for $t$-of-$n$ HITL quorum verification.
    pub fn to_quorum_member(
        &self,
        key_id: impl Into<String>,
        role: impl Into<String>,
    ) -> QuorumMember {
        QuorumMember {
            key_id: key_id.into(),
            role: role.into(),
            ml_dsa_87_public_key: self.ml_dsa_87_public.clone(),
        }
    }

    pub fn x25519_secret(&self) -> &[u8; 32] {
        &self.x25519_secret
    }

    pub fn ml_kem_768_seed(&self) -> &[u8; 64] {
        &self.ml_kem_768_seed
    }

    pub fn ml_dsa_87_seed(&self) -> &[u8; 32] {
        &self.ml_dsa_87_seed
    }

    pub fn endpoint_id_hex(&self) -> String {
        encode_hex(&self.endpoint_id)
    }

    /// Sign a $t$-of-$n$ HITL quorum receipt with this endpoint's ML-DSA-87 key.
    pub fn sign_quorum(&self, key_id: &str, receipt: &QuorumReceipt) -> Result<QuorumSignature> {
        sign_quorum_receipt(&self.ml_dsa_87_seed, key_id, receipt)
            .map_err(|e| anyhow!("blind_room_quorum_sign_failed: {e}"))
    }

    /// Sign a Pactium `SignedEnvelope` with this endpoint's ML-DSA-87 key.
    pub fn sign_pactium_envelope(
        &self,
        domain: &str,
        key_id: &str,
        core: Value,
    ) -> Result<SignedEnvelope> {
        sign_envelope(domain, core, &[(key_id, &self.ml_dsa_87_seed)])
            .map_err(|e| anyhow!("blind_room_envelope_sign_failed: {e}"))
    }
}

fn random_32() -> [u8; 32] {
    let mut buf = [0_u8; 32];
    OsRng.fill_bytes(&mut buf);
    buf
}

fn random_16() -> [u8; 16] {
    let mut buf = [0_u8; 16];
    OsRng.fill_bytes(&mut buf);
    buf
}

fn random_12() -> [u8; 12] {
    let mut buf = [0_u8; 12];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Create epoch `0` of a multi-party hybrid post-quantum blind room.
pub fn create_room_genesis(
    room_id: [u8; 32],
    members: Vec<RoomMemberKey>,
) -> Result<(EpochTreeState, Vec<WrappedEpochKey>)> {
    let mut entropy = random_32();
    let res = EpochTreeState::create_genesis(room_id, members, &entropy)
        .map_err(|e| anyhow!("blind_room_genesis_failed: {e}"));
    entropy.zeroize();
    res
}

/// Join an existing multi-party blind room epoch by unwrapping the member's
/// hybrid `X25519 + ML-KEM-768` [`WrappedEpochKey`].
pub fn join_room_epoch(
    room_id: [u8; 32],
    epoch: u64,
    members: Vec<RoomMemberKey>,
    identity: &EndpointPqIdentity,
    wrapped: &WrappedEpochKey,
) -> Result<EpochTreeState> {
    EpochTreeState::join_from_wrapped(
        room_id,
        epoch,
        members,
        identity.x25519_secret(),
        identity.ml_kem_768_seed(),
        wrapped,
    )
    .map_err(|e| anyhow!("blind_room_join_failed: {e}"))
}

/// Rotate the room to `epoch + 1` with fresh forward-secure / post-compromise
/// epoch material wrapped to every member in `next_members`.
pub fn rotate_room_epoch(
    current: &EpochTreeState,
    next_members: Vec<RoomMemberKey>,
) -> Result<(EpochTreeState, Vec<WrappedEpochKey>)> {
    let mut entropy = random_32();
    let res = current
        .rotate_epoch(next_members, &entropy)
        .map_err(|e| anyhow!("blind_room_rotate_failed: {e}"));
    entropy.zeroize();
    res
}

/// Re-wrap a historical epoch's secret (held by `sender_identity` via
/// `sender_wrapped`) to `recipient` using hybrid `X25519 + ML-KEM-768`,
/// preserving the historical epoch's exact `tree_root_digest` so the recipient
/// can call [`join_room_epoch`] for historical Epoch `0..=E` events and snapshots
/// (same-owner multi-device handoff with `includeHistory: true`).
pub fn rewrap_epoch_key_for_recipient(
    room_id: [u8; 32],
    epoch: u64,
    historical_members: Vec<RoomMemberKey>,
    sender_identity: &EndpointPqIdentity,
    sender_wrapped: &WrappedEpochKey,
    recipient: &RoomMemberKey,
) -> Result<WrappedEpochKey> {
    const D_EPOCH_WRAP_KEY: &[u8] = b"CORDINARY-V1/ROOM/EPOCH-WRAP-KEY\0";
    const D_EPOCH_WRAP_AAD: &[u8] = b"CORDINARY-V1/ROOM/EPOCH-WRAP-AAD\0";

    // Validate & recover canonical `tree_root_digest` via Cordinary's own verifier.
    let state = join_room_epoch(
        room_id,
        epoch,
        historical_members,
        sender_identity,
        sender_wrapped,
    )?;

    // Unwrap sender's historical epoch secret using identical hybrid KDF + AAD.
    let mut x25519_shared = RustCryptoProvider
        .x25519(
            sender_identity.x25519_secret(),
            &sender_wrapped.sender_x25519_public,
        )
        .map_err(|e| anyhow!("blind_room_rewrap_x25519_failed: {e}"))?;
    let mut ml_kem_shared = RustCryptoProvider
        .ml_kem_768_decapsulate(
            sender_identity.ml_kem_768_seed(),
            &sender_wrapped.ml_kem_ciphertext,
        )
        .map_err(|e| anyhow!("blind_room_rewrap_kem_decaps_failed: {e}"))?;
    let mut unwrap_ikm = [0_u8; 64];
    unwrap_ikm[..32].copy_from_slice(&x25519_shared);
    unwrap_ikm[32..].copy_from_slice(&ml_kem_shared);
    x25519_shared.zeroize();
    ml_kem_shared.zeroize();

    let mut unwrap_info = Vec::with_capacity(D_EPOCH_WRAP_KEY.len() + 32 + 8 + 32);
    unwrap_info.extend_from_slice(D_EPOCH_WRAP_KEY);
    unwrap_info.extend_from_slice(&room_id);
    unwrap_info.extend_from_slice(&epoch.to_be_bytes());
    unwrap_info.extend_from_slice(&sender_wrapped.recipient_endpoint);
    let mut unwrap_key = [0_u8; 32];
    RustCryptoProvider
        .hkdf_sha256(&room_id, &unwrap_ikm, &unwrap_info, &mut unwrap_key)
        .map_err(|e| anyhow!("blind_room_rewrap_hkdf_failed: {e}"))?;
    unwrap_ikm.zeroize();

    let mut unwrap_aad = Vec::with_capacity(D_EPOCH_WRAP_AAD.len() + 32 + 8 + 32 + 32);
    unwrap_aad.extend_from_slice(D_EPOCH_WRAP_AAD);
    unwrap_aad.extend_from_slice(&room_id);
    unwrap_aad.extend_from_slice(&epoch.to_be_bytes());
    unwrap_aad.extend_from_slice(&state.tree_root_digest);
    unwrap_aad.extend_from_slice(&sender_wrapped.recipient_endpoint);
    let mut epoch_secret_vec = RustCryptoProvider
        .open(
            &unwrap_key,
            &sender_wrapped.nonce,
            &unwrap_aad,
            &sender_wrapped.wrapped_epoch_secret,
        )
        .map_err(|e| anyhow!("blind_room_rewrap_open_failed: {e}"))?;
    unwrap_key.zeroize();
    if epoch_secret_vec.len() != 32 {
        epoch_secret_vec.zeroize();
        return Err(anyhow!("blind_room_rewrap_secret_len_invalid"));
    }

    // Wrap the exact historical epoch secret to `recipient`.
    let mut eph_x25519 = random_32();
    let mut kem_entropy = random_32();
    let nonce = random_12();
    let sender_x25519_public = RustCryptoProvider.x25519_public(&eph_x25519);
    let mut recip_x25519_shared = RustCryptoProvider
        .x25519(&eph_x25519, &recipient.x25519_public)
        .map_err(|e| anyhow!("blind_room_rewrap_recip_x25519_failed: {e}"))?;
    let (ml_kem_ciphertext, mut recip_kem_shared) = RustCryptoProvider
        .ml_kem_768_encapsulate(&recipient.ml_kem_768_public, &kem_entropy)
        .map_err(|e| anyhow!("blind_room_rewrap_kem_encaps_failed: {e}"))?;
    eph_x25519.zeroize();
    kem_entropy.zeroize();

    let mut wrap_ikm = [0_u8; 64];
    wrap_ikm[..32].copy_from_slice(&recip_x25519_shared);
    wrap_ikm[32..].copy_from_slice(&recip_kem_shared);
    recip_x25519_shared.zeroize();
    recip_kem_shared.zeroize();

    let mut wrap_info = Vec::with_capacity(D_EPOCH_WRAP_KEY.len() + 32 + 8 + 32);
    wrap_info.extend_from_slice(D_EPOCH_WRAP_KEY);
    wrap_info.extend_from_slice(&room_id);
    wrap_info.extend_from_slice(&epoch.to_be_bytes());
    wrap_info.extend_from_slice(&recipient.endpoint_id);
    let mut wrap_key = [0_u8; 32];
    RustCryptoProvider
        .hkdf_sha256(&room_id, &wrap_ikm, &wrap_info, &mut wrap_key)
        .map_err(|e| anyhow!("blind_room_rewrap_wrap_hkdf_failed: {e}"))?;
    wrap_ikm.zeroize();

    let mut wrap_aad = Vec::with_capacity(D_EPOCH_WRAP_AAD.len() + 32 + 8 + 32 + 32);
    wrap_aad.extend_from_slice(D_EPOCH_WRAP_AAD);
    wrap_aad.extend_from_slice(&room_id);
    wrap_aad.extend_from_slice(&epoch.to_be_bytes());
    wrap_aad.extend_from_slice(&state.tree_root_digest);
    wrap_aad.extend_from_slice(&recipient.endpoint_id);
    let wrapped_epoch_secret = RustCryptoProvider
        .seal(&wrap_key, &nonce, &wrap_aad, &epoch_secret_vec)
        .map_err(|e| anyhow!("blind_room_rewrap_seal_failed: {e}"))?;
    wrap_key.zeroize();
    epoch_secret_vec.zeroize();

    Ok(WrappedEpochKey {
        recipient_endpoint: recipient.endpoint_id,
        sender_x25519_public,
        ml_kem_ciphertext,
        nonce,
        wrapped_epoch_secret,
    })
}

/// Seal a local blind-room custody secret (PQ seeds or bearer token) under a
/// 32-byte data-home custody key using HKDF-SHA256 + ChaCha20-Poly1305 AEAD.
pub fn seal_local_custody_blob(
    master_key: &[u8; 32],
    context: &[u8],
    plaintext: &[u8],
) -> Result<([u8; 12], Vec<u8>)> {
    let mut subkey = [0_u8; 32];
    RustCryptoProvider
        .hkdf_sha256(
            b"LICO-V1/BLIND-ROOM-CUSTODY-SALT\0",
            master_key,
            context,
            &mut subkey,
        )
        .map_err(|e| anyhow!("blind_room_custody_kdf_failed: {e}"))?;
    let nonce = random_12();
    let sealed = RustCryptoProvider
        .seal(&subkey, &nonce, context, plaintext)
        .map_err(|e| anyhow!("blind_room_custody_seal_failed: {e}"))?;
    subkey.zeroize();
    Ok((nonce, sealed))
}

/// Open a local blind-room custody secret sealed by [`seal_local_custody_blob`].
pub fn open_local_custody_blob(
    master_key: &[u8; 32],
    context: &[u8],
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let mut subkey = [0_u8; 32];
    RustCryptoProvider
        .hkdf_sha256(
            b"LICO-V1/BLIND-ROOM-CUSTODY-SALT\0",
            master_key,
            context,
            &mut subkey,
        )
        .map_err(|e| anyhow!("blind_room_custody_kdf_failed: {e}"))?;
    let opened = RustCryptoProvider
        .open(&subkey, nonce, context, ciphertext)
        .map_err(|e| anyhow!("blind_room_custody_open_failed: {e}"))?;
    subkey.zeroize();
    Ok(opened)
}

/// Seal one room event with an independent per-event `DEK` (`D-03-92`).
pub fn seal_event(
    epoch_state: &EpochTreeState,
    parent_hashes: &[[u8; 32]],
    plaintext: &[u8],
) -> Result<SealedRoomEvent> {
    let event_id = random_16();
    let mut dek_entropy = random_32();
    let dek_wrap_nonce = random_12();
    let content_nonce = random_12();
    let res = seal_room_event(
        epoch_state,
        event_id,
        parent_hashes,
        plaintext,
        &dek_entropy,
        dek_wrap_nonce,
        content_nonce,
    )
    .map_err(|e| anyhow!("blind_room_seal_event_failed: {e}"));
    dek_entropy.zeroize();
    res
}

/// Open a [`SealedRoomEvent`] using the room's active [`EpochTreeState`].
pub fn open_event(epoch_state: &EpochTreeState, sealed: &SealedRoomEvent) -> Result<Vec<u8>> {
    open_room_event(epoch_state, sealed).map_err(|e| anyhow!("blind_room_open_event_failed: {e}"))
}

/// Extract a single event's independent `DEK` (`D-03-92`).
pub fn extract_single_event_dek(
    epoch_state: &EpochTreeState,
    sealed: &SealedRoomEvent,
) -> Result<EventDek> {
    extract_event_dek(epoch_state, sealed)
        .map_err(|e| anyhow!("blind_room_extract_dek_failed: {e}"))
}

/// Open a single [`SealedRoomEvent`] using ONLY its disclosed [`EventDek`].
pub fn open_event_with_single_dek(sealed: &SealedRoomEvent, dek: &EventDek) -> Result<Vec<u8>> {
    open_room_event_with_dek(sealed, dek)
        .map_err(|e| anyhow!("blind_room_open_with_dek_failed: {e}"))
}

/// Create a selective single-event disclosure grant for a summoned Prism agent
/// without leaking the room's epoch key or any sibling event.
pub fn disclose_event_to_summoned_agent(
    epoch_state: &EpochTreeState,
    sealed: &SealedRoomEvent,
    agent_member: &RoomMemberKey,
) -> Result<EventDisclosureGrant> {
    let mut entropy = random_32();
    let res = seal_disclosure_grant(
        epoch_state,
        sealed,
        &agent_member.x25519_public,
        &agent_member.ml_kem_768_public,
        &entropy,
    )
    .map_err(|e| anyhow!("blind_room_disclosure_grant_failed: {e}"));
    entropy.zeroize();
    res
}

/// Open a single disclosed [`SealedRoomEvent`] as the summoned agent.
pub fn open_disclosed_event_as_agent(
    sealed: &SealedRoomEvent,
    grant: &EventDisclosureGrant,
    agent_identity: &EndpointPqIdentity,
) -> Result<Vec<u8>> {
    open_event_with_disclosure(
        sealed,
        grant,
        agent_identity.x25519_secret(),
        agent_identity.ml_kem_768_seed(),
    )
    .map_err(|e| anyhow!("blind_room_open_disclosed_failed: {e}"))
}

/// Seal a compacted encrypted visual-card / room snapshot locally at the endpoint.
pub fn seal_snapshot(
    epoch_state: &EpochTreeState,
    prev_state_root: [u8; 32],
    delta_cids: &[[u8; 32]],
    folded_plaintext: &[u8],
) -> Result<SealedRoomSnapshot> {
    let snapshot_id = random_16();
    let mut dek_entropy = random_32();
    let dek_wrap_nonce = random_12();
    let content_nonce = random_12();
    let res = seal_room_snapshot(
        epoch_state,
        snapshot_id,
        prev_state_root,
        delta_cids,
        folded_plaintext,
        &dek_entropy,
        dek_wrap_nonce,
        content_nonce,
    )
    .map_err(|e| anyhow!("blind_room_seal_snapshot_failed: {e}"));
    dek_entropy.zeroize();
    res
}

/// Open a locally verified [`SealedRoomSnapshot`].
pub fn open_snapshot(
    epoch_state: &EpochTreeState,
    snapshot: &SealedRoomSnapshot,
) -> Result<Vec<u8>> {
    open_room_snapshot(epoch_state, snapshot)
        .map_err(|e| anyhow!("blind_room_open_snapshot_failed: {e}"))
}

/// Verify a $t$-of-$n$ HITL quorum receipt against its [`QuorumPolicy`].
pub fn verify_hitl_quorum(
    policy: &QuorumPolicy,
    receipt: &QuorumReceipt,
    now_ms: u64,
) -> Result<QuorumVerification> {
    verify_quorum_receipt(policy, receipt, now_ms)
        .map_err(|e| anyhow!("blind_room_quorum_verify_failed: {e}"))
}

/// Split a room or capability secret via Shamir GF(256) threshold sharing.
pub fn split_threshold_secret(
    secret: &[u8],
    threshold: u8,
    total_shares: u8,
) -> Result<(Vec<SecretShare>, SplitCommitment)> {
    let mut seed = random_32();
    let res = split_secret_seeded(secret, threshold, total_shares, &seed)
        .map_err(|e| anyhow!("blind_room_shamir_split_failed: {e}"));
    seed.zeroize();
    res
}

/// Verify one Shamir share commitment and combine threshold shares back into the secret.
pub fn combine_threshold_secret(
    shares: &[SecretShare],
    commitment: &SplitCommitment,
) -> Result<Vec<u8>> {
    for share in shares {
        verify_share_commitment(share, commitment)
            .map_err(|e| anyhow!("blind_room_shamir_share_invalid: {e}"))?;
    }
    combine_shares(shares, Some(commitment))
        .map_err(|e| anyhow!("blind_room_shamir_combine_failed: {e}"))
}

/// Derive the epoch blind write token bound to `(room_id_hex, epoch, state_root)`.
pub fn derive_room_write_token(epoch_state: &EpochTreeState, state_root: &[u8; 32]) -> [u8; 32] {
    epoch_state.derive_write_token(state_root)
}

/// Verify an epoch blind write token against `write_token_key`.
pub fn verify_room_write_token(
    write_token_key: &[u8; 32],
    room_id: &[u8; 32],
    epoch: u64,
    state_root: &[u8; 32],
    candidate: &[u8; 32],
) -> Result<()> {
    let ledger_id = encode_hex(room_id);
    verify_epoch_blind_token(write_token_key, &ledger_id, epoch, state_root, candidate)
        .map_err(|e| anyhow!("blind_room_write_token_invalid: {e}"))
}

/// Verify a Hash-DAG node via `Pactium` light-client verifier, rejecting
/// server split-view / equivocation forks and invalid commitments fail-closed.
pub fn verify_dag_node_fail_closed(
    verifier: &mut HashDagVerifier,
    node: DagNode,
    enforce_event_hash: bool,
) -> Result<()> {
    match verifier.admit(node, enforce_event_hash) {
        DagVerdict::Accepted | DagVerdict::AlreadyAccepted => Ok(()),
        DagVerdict::EquivocationFork {
            existing,
            conflicting,
            reason,
        } => Err(anyhow!(
            "pactium_dag_split_view_detected: {:?} existing={} conflicting={}",
            reason,
            encode_hex(&existing),
            encode_hex(&conflicting)
        )),
        DagVerdict::MissingParents(missing) => Err(anyhow!(
            "pactium_dag_missing_parents: {} parent(s)",
            missing.len()
        )),
        DagVerdict::InvalidCommitment => Err(anyhow!("pactium_dag_invalid_commitment")),
    }
}

/// Verify a room snapshot's `Pactium` `(prevStateRoot, deltaMerkleRoot, nextStateRoot)`
/// consistency proof fail-closed before decryption or checkpoint adoption.
pub fn verify_room_snapshot_fail_closed(
    snapshot: &SealedRoomSnapshot,
    proof: &SnapshotConsistencyProof,
    expected_prev_state_root: &[u8; 32],
    key_resolver: Option<&KeyResolver<'_>>,
    min_signers: usize,
) -> Result<()> {
    if snapshot.prev_state_root != proof.prev_state_root
        || snapshot.delta_merkle_root != proof.delta_merkle_root
        || snapshot.next_state_root != proof.next_state_root
        || snapshot.snapshot_cid != proof.snapshot_cid
    {
        return Err(anyhow!("pactium_snapshot_header_mismatch"));
    }
    verify_snapshot_consistency(proof, expected_prev_state_root, key_resolver, min_signers)
        .map_err(|e| anyhow!("pactium_snapshot_proof_rejected: {e}"))
}

/// Derive a blind-token digest directly with a caller-supplied epoch key.
pub fn derive_standalone_epoch_blind_token(
    epoch_key: &[u8; 32],
    ledger_id: &str,
    epoch: u64,
    state_root: &[u8; 32],
) -> [u8; 32] {
    derive_epoch_blind_token(epoch_key, ledger_id, epoch, state_root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordinary::pactium::compute_merkle_root;

    #[test]
    fn three_party_pq_blind_room_selective_disclosure_quorum_and_fork_rejection() {
        let alice = EndpointPqIdentity::generate();
        let bob = EndpointPqIdentity::generate();
        let carol = EndpointPqIdentity::generate();
        let summoned_agent = EndpointPqIdentity::generate();

        let room_id = [0x42_u8; 32];
        let members = vec![
            alice.to_room_member_key(MemberRole::StateAuthority),
            bob.to_room_member_key(MemberRole::Member),
            carol.to_room_member_key(MemberRole::Member),
        ];

        // 1. Multi-party hybrid PQ genesis & join.
        let (alice_epoch, wrapped) =
            create_room_genesis(room_id, members.clone()).expect("genesis");
        let bob_wrap = wrapped
            .iter()
            .find(|w| w.recipient_endpoint == bob.endpoint_id)
            .expect("bob wrapped key");
        let bob_epoch =
            join_room_epoch(room_id, 0, members.clone(), &bob, bob_wrap).expect("bob join");

        // 2. Per-event DEK encryption/decryption & selective single-event disclosure.
        let secret_a = b"TOP-SECRET-EVENT-A-PRISM-CONTEXT";
        let secret_b = b"PRIVATE-HUMAN-ONLY-EVENT-B";
        let ev_a = seal_event(&alice_epoch, &[], secret_a).expect("seal A");
        let ev_b = seal_event(&alice_epoch, &[], secret_b).expect("seal B");
        assert_eq!(
            open_event(&bob_epoch, &ev_a).expect("bob opens A"),
            secret_a
        );
        assert_eq!(
            open_event(&bob_epoch, &ev_b).expect("bob opens B"),
            secret_b
        );

        // Summoned Prism agent receives ONLY event A's disclosure grant — can open A, NEVER B!
        let agent_member = summoned_agent.to_room_member_key(MemberRole::Member);
        let grant_a =
            disclose_event_to_summoned_agent(&alice_epoch, &ev_a, &agent_member).expect("grant A");
        assert_eq!(
            open_disclosed_event_as_agent(&ev_a, &grant_a, &summoned_agent).expect("agent opens A"),
            secret_a
        );
        assert!(
            open_disclosed_event_as_agent(&ev_b, &grant_a, &summoned_agent).is_err(),
            "single-event disclosure grant MUST fail closed on sibling events"
        );

        // 3. 2-of-3 ML-DSA-87 HITL quorum signing & verification.
        let policy = QuorumPolicy {
            min_signers: 2,
            required_roles: vec!["owner".to_owned()],
            eligible_signers: vec![
                alice.to_quorum_member("alice", "owner"),
                bob.to_quorum_member("bob", "reviewer"),
                carol.to_quorum_member("carol", "reviewer"),
            ],
        };
        let mut receipt = QuorumReceipt {
            domain: "lico.hitl.approval.v1".to_owned(),
            subject: "prism-workcard-approve-42".to_owned(),
            action_digest: ev_a.payload_cid,
            epoch: 0,
            issued_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_000_060_000,
            signatures: Vec::new(),
        };
        let sig_alice = alice.sign_quorum("alice", &receipt).expect("alice sig");
        receipt.signatures.push(sig_alice);
        assert!(
            verify_hitl_quorum(&policy, &receipt, 1_700_000_010_000).is_err(),
            "1-of-3 signature MUST NOT satisfy 2-of-3 HITL quorum"
        );
        let sig_bob = bob.sign_quorum("bob", &receipt).expect("bob sig");
        receipt.signatures.push(sig_bob);
        let verified =
            verify_hitl_quorum(&policy, &receipt, 1_700_000_010_000).expect("2-of-3 quorum");
        assert_eq!(verified.verified_signers.len(), 2);

        // 4. Epoch blind write token derivation & verification.
        let state_root = [0x11_u8; 32];
        let token = derive_room_write_token(&bob_epoch, &state_root);
        verify_room_write_token(
            alice_epoch.write_token_key(),
            &room_id,
            0,
            &state_root,
            &token,
        )
        .expect("blind write token valid");

        // 5. Pactium light-client Hash-DAG fork detection (rejects split-view equivocation!).
        let mut dag = HashDagVerifier::new(room_id);
        let root_a = compute_dag_event_hash(0, 1, &[], &ev_a.payload_cid);
        let node_a = DagNode {
            event_hash: root_a,
            epoch: 0,
            sequence: 1,
            parent_hashes: vec![],
            payload_cid: ev_a.payload_cid,
            state_root: [0x22_u8; 32],
        };
        verify_dag_node_fail_closed(&mut dag, node_a, true).expect("admit node A");

        // Compromised server tries to serve a conflicting event at the exact same causal slot!
        let fork_hash = compute_dag_event_hash(0, 1, &[], &ev_b.payload_cid);
        let conflicting_node = DagNode {
            event_hash: fork_hash,
            epoch: 0,
            sequence: 1,
            parent_hashes: vec![],
            payload_cid: ev_b.payload_cid,
            state_root: [0x33_u8; 32],
        };
        let err = verify_dag_node_fail_closed(&mut dag, conflicting_node, true)
            .expect_err("split-view equivocation fork MUST be rejected");
        assert!(err.to_string().contains("pactium_dag_split_view_detected"));

        // 6. Pactium snapshot proof verification (rejects tampered nextStateRoot!).
        let prev_root = [0x00_u8; 32];
        let deltas = vec![ev_a.payload_cid, ev_b.payload_cid];
        let snap = seal_snapshot(&alice_epoch, prev_root, &deltas, b"{\"cards\":[]}")
            .expect("seal snapshot");
        let valid_proof = SnapshotConsistencyProof {
            prev_state_root: snap.prev_state_root,
            delta_merkle_root: compute_merkle_root(&deltas),
            next_state_root: snap.next_state_root,
            snapshot_cid: snap.snapshot_cid,
            delta_cids: deltas.clone(),
            envelope: None,
        };
        verify_room_snapshot_fail_closed(&snap, &valid_proof, &prev_root, None, 0)
            .expect("valid snapshot proof");

        let mut tampered_snap = snap.clone();
        tampered_snap.next_state_root[0] ^= 0xFF;
        let mut tampered_proof = valid_proof;
        tampered_proof.next_state_root[0] ^= 0xFF;
        assert!(
            verify_room_snapshot_fail_closed(&tampered_snap, &tampered_proof, &prev_root, None, 0)
                .is_err(),
            "tampered snapshot nextStateRoot MUST be rejected"
        );
    }

    #[test]
    fn shamir_threshold_capability_split_and_combine() {
        let secret = b"room-capability-master-seed-32b!";
        let (shares, commit) = split_threshold_secret(secret, 2, 3).expect("split");
        assert_eq!(shares.len(), 3);
        let recovered = combine_threshold_secret(&shares[..2], &commit).expect("combine 2-of-3");
        assert_eq!(recovered, secret);
        assert!(
            combine_threshold_secret(&shares[..1], &commit).is_err(),
            "1-of-3 share MUST NOT reconstruct 2-of-3 secret"
        );
    }

    #[test]
    fn rewrap_historical_epoch_lets_new_device_decrypt_epoch_zero_events_and_snapshots() {
        let mac = EndpointPqIdentity::generate();
        let win = EndpointPqIdentity::generate();
        let room_id = [0xAB_u8; 32];
        let epoch0_members = vec![mac.to_room_member_key(MemberRole::StateAuthority)];
        let (mac_e0, wrapped_e0) =
            create_room_genesis(room_id, epoch0_members.clone()).expect("genesis");
        let ev0 = seal_event(&mac_e0, &[], b"mac epoch 0 message").expect("seal ev0");
        let snap0 = seal_snapshot(&mac_e0, [0_u8; 32], &[ev0.payload_cid], b"mac blackboard")
            .expect("seal snap0");

        let win_member = win.to_room_member_key(MemberRole::Member);
        let rewrapped_e0 = rewrap_epoch_key_for_recipient(
            room_id,
            0,
            epoch0_members.clone(),
            &mac,
            &wrapped_e0[0],
            &win_member,
        )
        .expect("rewrap e0");

        let win_e0 =
            join_room_epoch(room_id, 0, epoch0_members, &win, &rewrapped_e0).expect("win join e0");
        assert_eq!(
            open_room_event(&win_e0, &ev0).expect("win open ev0"),
            b"mac epoch 0 message"
        );
        assert_eq!(
            open_room_snapshot(&win_e0, &snap0).expect("win open snap0"),
            b"mac blackboard"
        );

        let master_key = [0x55_u8; 32];
        let (nonce, ct) =
            seal_local_custody_blob(&master_key, b"ctx:identity", b"secret-seed-material")
                .expect("seal custody");
        assert_ne!(ct, b"secret-seed-material");
        let pt = open_local_custody_blob(&master_key, b"ctx:identity", &nonce, &ct).expect("open");
        assert_eq!(pt, b"secret-seed-material");
        assert!(open_local_custody_blob(&master_key, b"ctx:wrong", &nonce, &ct).is_err());
    }
}
