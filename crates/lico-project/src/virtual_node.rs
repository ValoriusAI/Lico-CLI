//! Organizational virtual-node projection and personal local sub-task
//! decomposition over [`ProjectIdentityStore`].
//!
//! An upstream organizational plan task arrives from a confined `.licopkg`
//! plugin (`C14 host-bridge`) with an upstream [`AuthorityReference`] and
//! [`SourceIdentity`] (`source_kind = "organizational-virtual-node"`). It is
//! projected idempotently into [`ProjectIdentityStore`] as a canonical
//! [`PlanDocument`] slice without adding any extra SQLite columns or runtime
//! progress fields. The user or local Agent can then decompose that virtual
//! node into personal local sub-tasks in a separate personal `SourceIdentity`
//! slice linked by declared [`WorkDependency`] edges.

use crate::authority::ProjectAuthorityDirectory;
use crate::dependency::{ArtifactReference, WorkDependency};
use crate::failure::ProjectFailure;
use crate::identity::{
    AuthorityReference, AuthorizedRoot, PlanId, ProjectId, WorkItemId, WorkspaceId,
};
use crate::import::{
    PLAN_DOCUMENT_SCHEMA, PlanDocument, PlanImportOutcome, PlanWorkItem, RoleId, RoleReference,
    RoleScope, SourceId, SourceIdentity, SourceKind, SourceLocator,
};
use crate::store::ProjectIdentityStore;
use serde::{Deserialize, Serialize};

/// Canonical `source_kind` for upstream organizational virtual-node slices.
pub const ORGANIZATIONAL_VIRTUAL_NODE_SOURCE_KIND: &str = "organizational-virtual-node";
/// Canonical `source_kind` for personal local sub-task decomposition slices.
pub const PERSONAL_LOCAL_PLAN_SOURCE_KIND: &str = "personal-local-plan";
/// Marker role attached to organizational virtual nodes when no explicit roles are supplied.
pub const ORGANIZATIONAL_VIRTUAL_NODE_ROLE_ID: &str = "role:organizational-virtual-node";

/// Returns `true` ONLY when `candidate` lies strictly beneath this store's
/// host-managed unbound staging root (`<state_root>/project-plan/unbound-workspaces`).
/// A real repository path that happens to contain `/unbound-workspaces/` elsewhere
/// on disk returns `false` and is never auto-rebound.
pub(crate) fn is_under_unbound_staging_root(state_root: &std::path::Path, candidate: &str) -> bool {
    let candidate_path = std::path::Path::new(candidate);
    if !candidate_path.is_absolute()
        || candidate_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    let canonical_staging_base =
        canonicalize_with_nonexistent_tail(&state_root.join("unbound-workspaces"));
    let canonical_candidate = canonicalize_with_nonexistent_tail(candidate_path);
    canonical_candidate != canonical_staging_base
        && canonical_candidate.starts_with(&canonical_staging_base)
}

fn canonicalize_with_nonexistent_tail(path: &std::path::Path) -> std::path::PathBuf {
    if let Ok(canon) = lico_foundation::platform::paths::canonicalize_normalized(path) {
        return canon;
    }
    let mut tail = Vec::new();
    let mut current = path;
    while let Some(parent) = current.parent() {
        if let Some(name) = current.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(canon_parent) = lico_foundation::platform::paths::canonicalize_normalized(parent)
        {
            let mut out = canon_parent;
            for segment in tail.into_iter().rev() {
                out.push(segment);
            }
            return out;
        }
        current = parent;
    }
    path.to_path_buf()
}

/// User-configurable wakeup policy governing how an incoming organizational
/// virtual node interacts with local plans and local Agent execution.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VirtualNodeWakeupPolicy {
    /// Post notification / inbox card only; do not write a local plan slice or start an Agent.
    #[serde(alias = "notify-only")]
    NotifyOnly,
    /// Project the organizational task into `lico-project` as a virtual node and await confirmation.
    #[default]
    #[serde(alias = "project-and-confirm")]
    ProjectAndConfirm,
    /// Project the virtual node and authorize waking the configured local Agent to decompose & run it.
    #[serde(alias = "auto-dispatch")]
    AutoDispatch,
}

impl VirtualNodeWakeupPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotifyOnly => "notify_only",
            Self::ProjectAndConfirm => "project_and_confirm",
            Self::AutoDispatch => "auto_dispatch",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "notify_only" | "notify-only" => Some(Self::NotifyOnly),
            "project_and_confirm" | "project-and-confirm" => Some(Self::ProjectAndConfirm),
            "auto_dispatch" | "auto-dispatch" => Some(Self::AutoDispatch),
            _ => None,
        }
    }
}

/// Request to project or update one organizational virtual node inside `lico-project`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VirtualNodeUpsertRequest {
    pub project_id: ProjectId,
    pub display_name: String,
    pub authorized_root: AuthorizedRoot,
    pub rebind_authorized_root: bool,
    pub workspace_id: WorkspaceId,
    pub plan_id: PlanId,
    pub authority: AuthorityReference,
    pub expected_revision: Option<u64>,
    pub source: SourceIdentity,
    pub work_item: PlanWorkItem,
    pub wakeup_policy: VirtualNodeWakeupPolicy,
}

/// Durable outcome of projecting an organizational virtual node.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualNodeUpsertOutcome {
    pub project_id: ProjectId,
    pub plan_id: PlanId,
    pub work_item_id: WorkItemId,
    pub source_id: SourceId,
    pub wakeup_policy: VirtualNodeWakeupPolicy,
    pub revision: u64,
    pub digest: String,
    pub applied: bool,
    pub replayed: bool,
    pub projected: bool,
}

/// One personal local sub-task produced when decomposing an organizational virtual node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersonalSubTaskSpec {
    pub work_item_id: WorkItemId,
    pub outcome: String,
    pub acceptance: Vec<String>,
    /// Optional earlier sub-task IDs in this decomposition that must complete first
    /// (`(producer_sub_task_id, relative_artifact_path)`).
    pub depends_on_subtasks: Vec<(WorkItemId, String)>,
}

impl ProjectIdentityStore {
    /// Idempotently project an incoming organizational task into `lico-project`
    /// as a virtual node under [`VirtualNodeWakeupPolicy`].
    ///
    /// - Under [`VirtualNodeWakeupPolicy::NotifyOnly`], validates the authority
    ///   and virtual-node document structure without writing any project or
    ///   slice rows (`projected = false`, `applied = false`).
    /// - Under [`VirtualNodeWakeupPolicy::ProjectAndConfirm`] or
    ///   [`VirtualNodeWakeupPolicy::AutoDispatch`], ensures `(project_id, plan_id)`
    ///   is registered under an admitted authority (isolating cross-plugin and
    ///   cross-org authorities), merges `work_item` into `(project_id, source.source_id)`,
    ///   enforces `expected_revision` when supplied, and commits via `apply_import`.
    pub fn upsert_virtual_node(
        &self,
        authorities: &dyn ProjectAuthorityDirectory,
        request: &VirtualNodeUpsertRequest,
    ) -> Result<VirtualNodeUpsertOutcome, ProjectFailure> {
        let mut normalized_item = request.work_item.clone();
        if normalized_item.roles.is_empty() {
            normalized_item.roles.push(RoleReference {
                role_id: RoleId::declare(ORGANIZATIONAL_VIRTUAL_NODE_ROLE_ID)?,
                scope: RoleScope::WorkItem,
                capability: None,
            });
        }
        self.upsert_virtual_node_atomic(authorities, request, normalized_item)
    }

    /// Decompose an admitted organizational virtual node into personal local
    /// sub-tasks stored in their own `personal-local-plan` slice on the same
    /// project, linked back to the organizational virtual node.
    pub fn decompose_virtual_node(
        &self,
        project_id: &ProjectId,
        virtual_work_item_id: &WorkItemId,
        personal_source_id: Option<SourceId>,
        sub_tasks: &[PersonalSubTaskSpec],
    ) -> Result<PlanImportOutcome, ProjectFailure> {
        let registered = self
            .read(project_id)?
            .ok_or_else(|| ProjectFailure::import("project_plan_import_project_unauthorized"))?;

        if sub_tasks.is_empty() {
            return Err(ProjectFailure::import("project_plan_work_items_required"));
        }

        let slices = self.import_slices(project_id)?;
        let has_virtual_node = slices.iter().any(|slice| {
            slice.source_kind.as_str() == ORGANIZATIONAL_VIRTUAL_NODE_SOURCE_KIND
                && slice.work_item_ids.contains(virtual_work_item_id)
        });
        if !has_virtual_node {
            return Err(ProjectFailure::import("project_virtual_node_not_found"));
        }

        let source_id = match personal_source_id {
            Some(id) => id,
            None => SourceId::declare(format!(
                "personal:{}",
                sanitize_identifier_tail(virtual_work_item_id.as_str(), 110)
            ))?,
        };
        let locator = SourceLocator::declare(format!(
            "local://virtual-node/{}/{}",
            project_id.as_str(),
            virtual_work_item_id.as_str()
        ))?;

        let mut work_items = Vec::with_capacity(sub_tasks.len());
        for spec in sub_tasks {
            let mut inputs = Vec::with_capacity(spec.depends_on_subtasks.len());
            for (producer_id, rel_path) in &spec.depends_on_subtasks {
                inputs.push(ArtifactReference::local(
                    producer_id.clone(),
                    rel_path.clone(),
                )?);
            }
            let acceptance = if spec.acceptance.is_empty() {
                vec![format!("Sub-task {} verified.", spec.work_item_id)]
            } else {
                spec.acceptance.clone()
            };
            work_items.push(PlanWorkItem {
                work_item_id: spec.work_item_id.clone(),
                outcome: spec.outcome.clone(),
                acceptance,
                inputs,
                roles: vec![RoleReference {
                    role_id: RoleId::declare("role:personal-executor")?,
                    scope: RoleScope::WorkItem,
                    capability: None,
                }],
                source_anchor: format!("virtual-node:{}", virtual_work_item_id.as_str()),
            });
        }

        let document = PlanDocument {
            schema: PLAN_DOCUMENT_SCHEMA.to_owned(),
            project_id: project_id.clone(),
            plan_id: registered.plan_id,
            source: SourceIdentity {
                source_id,
                source_kind: SourceKind::declare(PERSONAL_LOCAL_PLAN_SOURCE_KIND)?,
                locator,
            },
            work_items,
        };
        let admission = document.admit().map_err(first_import_failure)?;
        let preview = self.preview_import(&admission)?;
        let outcome = self.apply_import(&admission, preview.revision)?;

        // Also link the organizational virtual node as a downstream consumer of
        // the decomposed personal sub-tasks via cross-slice local artifact refs
        // when no cycle would be created, so scheduler readiness reflects sub-tasks.
        for spec in sub_tasks {
            let rel_marker = format!(
                ".lico-plan/{}/{}.done",
                sanitize_identifier_tail(virtual_work_item_id.as_str(), 48),
                sanitize_identifier_tail(spec.work_item_id.as_str(), 48)
            );
            let artifact = ArtifactReference::local(spec.work_item_id.clone(), rel_marker)?;
            self.admit_dependency(&WorkDependency {
                project_id: project_id.clone(),
                work_item_id: virtual_work_item_id.clone(),
                artifact,
            })?;
        }

        Ok(outcome)
    }
}

fn first_import_failure(diagnostics: Vec<crate::import::ImportDiagnostic>) -> ProjectFailure {
    let code = diagnostics
        .first()
        .map_or("project_plan_document_invalid", |d| d.code);
    let detail = diagnostics
        .first()
        .map(|d| d.to_string())
        .unwrap_or_default();
    ProjectFailure::import(code).with_detail(detail)
}

fn sanitize_identifier_tail(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || matches!(lower, '-' | '_' | '.' | ':') {
            out.push(lower);
        } else {
            out.push('-');
        }
    }
    if out.is_empty() || !out.as_bytes()[0].is_ascii_alphanumeric() {
        out.insert(0, 'n');
    }
    out.truncate(max_len);
    out
}
