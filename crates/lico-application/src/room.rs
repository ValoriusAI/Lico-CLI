//! Shared room schema, validation and effect authority.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub const MAX_BLACKBOARD_BYTES: usize = 32_768;
const KINDS: [&str; 4] = ["user", "assistant", "tool-call", "tool-result"];

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoomOperation {
    Roster,
    Summon,
    RunStatus,
    Prepare,
    Inspect,
    Verify,
    Promote,
    Discard,
    BlackboardRead,
    BlackboardWrite,
    BlackboardPatch,
    ContextSearch,
    ContextSlice,
    RunsList,
    Wait,
    RunCancel,
    RunApprove,
}

use RoomOperation::*;

#[derive(Clone, Copy)]
enum Field {
    Text,
    BoardText,
    TextList,
    Flag,
    Posture,
    Timeout,
    VerifyCommand,
    Mode,
    Kinds,
    Range(u64, u64),
    BoundedText(usize),
    Refs,
    SectionKey,
    Decision,
}

use Field::*;

impl Field {
    fn schema(self) -> Value {
        match self {
            Text => json!({"type":"string","minLength":1}),
            BoardText => {
                json!({"type":"string","maxLength":MAX_BLACKBOARD_BYTES,"description":format!("Up to {MAX_BLACKBOARD_BYTES} UTF-8 bytes.")})
            }
            TextList => json!({"type":"array","items":Text.schema()}),
            Flag => json!({"type":"boolean"}),
            Posture => json!({"type":"string","enum":["backstage","workcard","speech"]}),
            Timeout => json!({"type":"integer","minimum":0}),
            VerifyCommand => json!({"oneOf":[Text.schema(),TextList.schema()]}),
            Mode => json!({"type":"string","enum":["await","async"]}),
            Kinds => {
                json!({"type":"array","minItems":1,"uniqueItems":true,"items":{"type":"string","enum":KINDS}})
            }
            Range(min, max) => json!({"type":"integer","minimum":min,"maximum":max}),
            BoundedText(max) => {
                json!({"type":"string","minLength":1,"maxLength":max,"description":format!("At most {max} UTF-8 bytes.")})
            }
            Refs => json!({"type":"array","maxItems":16,"items":Text.schema()}),
            SectionKey => json!({"type":"string","pattern":"^[A-Za-z0-9_.:-]{1,128}$"}),
            Decision => json!({"type":"string","enum":["allow","deny"]}),
        }
    }

    fn accepts(self, value: &Value) -> bool {
        match self {
            Text => value
                .as_str()
                .is_some_and(|s| !s.trim().is_empty() && !s.contains('\0')),
            // The store checks UTF-8 bytes so every transport gets the same
            // blackboard_too_large error rather than a generic schema error.
            BoardText => value.as_str().is_some_and(|s| !s.contains('\0')),
            TextList => value
                .as_array()
                .is_some_and(|items| items.iter().all(|v| Text.accepts(v))),
            Flag => value.is_boolean(),
            Posture | Mode | Decision => self.schema()["enum"]
                .as_array()
                .is_some_and(|values| values.contains(value)),
            Timeout => value.is_u64(),
            VerifyCommand => Text.accepts(value) || TextList.accepts(value),
            Range(min, max) => value.as_u64().is_some_and(|n| (min..=max).contains(&n)),
            BoundedText(max) => {
                Text.accepts(value) && value.as_str().is_some_and(|s| s.len() <= max)
            }
            Refs => TextList.accepts(value) && value.as_array().is_some_and(|v| v.len() <= 16),
            SectionKey => value.as_str().is_some_and(|s| {
                (1..=128).contains(&s.len())
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
            }),
            Kinds => value.as_array().is_some_and(|v| {
                (1..=KINDS.len()).contains(&v.len())
                    && v.iter().enumerate().all(|(i, k)| {
                        k.as_str().is_some_and(|s| KINDS.contains(&s)) && !v[..i].contains(k)
                    })
            }),
        }
    }
}

pub struct RoomCapability {
    pub operation: RoomOperation,
    pub action: &'static str,
    pub name: &'static str,
    pub effect: bool,
    description: &'static str,
    fields: &'static [(&'static str, Field)],
    required: &'static [&'static str],
}

pub const CAPABILITIES: &[RoomCapability] = &[
    RoomCapability {
        operation: Roster,
        action: "conversation.room.roster",
        name: "lico_prism_roster",
        effect: false,
        description: "Inspect local specialists, model tiers, reasoning efforts, cached quota and worktrees. Set refreshModels to query installed model lists.",
        fields: &[
            ("room", Text),
            ("conversationId", Text),
            ("agentId", Text),
            ("refreshModels", Flag),
        ],
        required: &[],
    },
    RoomCapability {
        operation: Summon,
        action: "conversation.room.summon",
        name: "lico_prism_summon",
        effect: true,
        description: "Ask a specialist with agent and prompt. Room defaults to the current room. Optional scope claims paths and links a handoff. Choose backstage, workcard or speech, selected event IDs, native permission mode and an optional sandbox. Delegated callers default to mode='async' and readOnly=true and may not pass scope, sourceEventIds, verifyProfile, permissionMode, cwd, sandboxId or notifyAssistant.",
        fields: &[
            ("room", Text),
            ("conversationId", Text),
            ("agentId", Text),
            ("agent", Text),
            ("owner", Text),
            ("task", Text),
            ("message", Text),
            ("cwd", Text),
            ("scope", TextList),
            ("prompt", Text),
            ("model", Text),
            ("displayName", Text),
            ("reasoningEffort", Text),
            ("sourceId", Text),
            ("posture", Posture),
            ("sourceEventIds", TextList),
            ("sandboxId", Text),
            ("workingDirectory", Text),
            ("permissionMode", Text),
            ("readOnly", Flag),
            ("freshSession", Flag),
            ("timeoutMs", Timeout),
            ("dryRun", Flag),
            ("mode", Mode),
            ("requestId", BoundedText(128)),
            ("verifyProfile", Text),
            ("allowBlocker", Flag),
            ("notifyAssistant", Flag),
            ("contextRefs", Refs),
        ],
        required: &["agentId", "prompt"],
    },
    RoomCapability {
        operation: RunStatus,
        action: "conversation.room.run.status",
        name: "lico_prism_run_status",
        effect: false,
        description: "Read an admitted run by logical ID. Use includeTree for native activity coverage.",
        fields: &[
            ("room", Text),
            ("conversationId", Text),
            ("runId", Text),
            ("includeTree", Flag),
            ("cursor", Text),
        ],
        required: &["runId"],
    },
    RoomCapability {
        operation: Prepare,
        action: "conversation.room.sandbox.prepare",
        name: "lico_prism_sandbox_prepare",
        effect: true,
        description: "Snapshot a Git checkout including dirty files. Optionally fence promotion to source-relative allowedPaths.",
        fields: &[
            ("conversationId", Text),
            ("sourceDirectory", Text),
            ("specialist", Text),
            ("allowedPaths", TextList),
        ],
        required: &["sourceDirectory"],
    },
    RoomCapability {
        operation: Inspect,
        action: "conversation.room.sandbox.inspect",
        name: "lico_prism_sandbox_inspect",
        effect: false,
        description: "Read workspace changes and scope violations without running verification.",
        fields: &[("conversationId", Text), ("sandboxId", Text)],
        required: &["sandboxId"],
    },
    RoomCapability {
        operation: Verify,
        action: "conversation.room.sandbox.verify",
        name: "lico_prism_sandbox_verify",
        effect: true,
        description: "Run trusted verification argv without a shell and record the checked snapshot.",
        fields: &[
            ("conversationId", Text),
            ("sandboxId", Text),
            ("verifyArgs", TextList),
            ("verifyCommand", VerifyCommand),
        ],
        required: &["sandboxId"],
    },
    RoomCapability {
        operation: Promote,
        action: "conversation.room.sandbox.promote",
        name: "lico_prism_sandbox_promote",
        effect: true,
        description: "Apply the checked, in-scope patch from a worktree to its original checkout.",
        fields: &[
            ("conversationId", Text),
            ("sandboxId", Text),
            ("callerAgentId", Text),
            ("callerSessionId", Text),
            ("callerConversationId", Text),
        ],
        required: &["sandboxId"],
    },
    RoomCapability {
        operation: Discard,
        action: "conversation.room.sandbox.discard",
        name: "lico_prism_sandbox_discard",
        effect: true,
        description: "Remove a private worktree without modifying its original checkout.",
        fields: &[("conversationId", Text), ("sandboxId", Text)],
        required: &["sandboxId"],
    },
    RoomCapability {
        operation: BlackboardRead,
        action: "conversation.room.blackboard.read",
        name: "lico_prism_blackboard_read",
        effect: false,
        description: "Read shared notes and their revision in the current conversation.",
        fields: &[("room", Text), ("conversationId", Text)],
        required: &[],
    },
    RoomCapability {
        operation: BlackboardWrite,
        action: "conversation.room.blackboard.write",
        name: "lico_prism_blackboard_write",
        effect: true,
        description: "Replace the current room's notes, or use clear:true to erase them. Pass expectedRevision to avoid conflicting writes.",
        fields: &[
            ("room", Text),
            ("conversationId", Text),
            ("content", BoardText),
            ("clear", Flag),
            ("expectedRevision", Timeout),
            ("authorMembershipId", Text),
            ("callerAgentId", Text),
            ("callerSessionId", Text),
            ("callerConversationId", Text),
        ],
        required: &[],
    },
    RoomCapability {
        operation: BlackboardPatch,
        action: "conversation.room.blackboard.patch",
        name: "lico_prism_blackboard_patch",
        effect: true,
        description: "Set one section or remove it with remove:true. Use expectedSectionRevision for independent edits.",
        fields: &[
            ("room", Text),
            ("conversationId", Text),
            ("key", SectionKey),
            ("content", BoardText),
            ("remove", Flag),
            ("expectedSectionRevision", Timeout),
            ("expectedRevision", Timeout),
            ("callerAgentId", Text),
            ("callerSessionId", Text),
            ("callerConversationId", Text),
        ],
        required: &["key"],
    },
    RoomCapability {
        operation: ContextSearch,
        action: "conversation.room.context.search",
        name: "lico_prism_context_search",
        effect: false,
        description: "Search scrubbed text in an authorized run window using a case-sensitive literal query.",
        fields: &[
            ("conversationId", Text),
            ("runId", Text),
            ("query", BoundedText(256)),
            ("nodeId", Text),
            ("kinds", Kinds),
            ("limit", Range(1, 50)),
            ("maxBytes", Range(1024, 32768)),
            ("cursor", Text),
        ],
        required: &["conversationId", "runId", "query"],
    },
    RoomCapability {
        operation: ContextSlice,
        action: "conversation.room.context.slice",
        name: "lico_prism_context_slice",
        effect: false,
        description: "Read scrubbed records in an authorized run, using a half-open index range or a cursor.",
        fields: &[
            ("conversationId", Text),
            ("runId", Text),
            ("nodeId", Text),
            ("kinds", Kinds),
            ("startIndex", Timeout),
            ("endIndex", Timeout),
            ("maxBytes", Range(1024, 32768)),
            ("cursor", Text),
        ],
        required: &["conversationId", "runId"],
    },
    RoomCapability {
        operation: RunsList,
        action: "conversation.room.runs.list",
        name: "lico_prism_runs_list",
        effect: false,
        description: "List admitted room runs with live telemetry, idle durations, and stall detection.",
        fields: &[
            ("room", Text),
            ("conversationId", Text),
            ("state", Text),
            ("stallThresholdMs", Timeout),
        ],
        required: &[],
    },
    RoomCapability {
        operation: Wait,
        action: "conversation.room.wait",
        name: "lico_prism_wait",
        effect: false,
        description: "Wait reactively for room progress, settlement, pending approval, stall, or timeout.",
        fields: &[
            ("room", Text),
            ("conversationId", Text),
            ("runIds", TextList),
            ("sinceEventSeq", Timeout),
            ("sinceProgressSeq", Timeout),
            ("timeoutMs", Timeout),
            ("stallTimeoutMs", Timeout),
            ("waitAllSettled", Flag),
        ],
        required: &[],
    },
    RoomCapability {
        operation: RunCancel,
        action: "conversation.room.run.cancel",
        name: "lico_prism_run_cancel",
        effect: true,
        description: "Cancel an unsettled room run, notify its live native session if known, and release its seat.",
        fields: &[
            ("room", Text),
            ("conversationId", Text),
            ("runId", Text),
            ("reason", BoundedText(256)),
        ],
        required: &["runId"],
    },
    RoomCapability {
        operation: RunApprove,
        action: "conversation.room.run.approve",
        name: "lico_prism_run_approve",
        effect: true,
        description: "Settle one pendingApprovals entry of a run, once. The user sees your reason, and for an allow also how it can be done safely. An allow is taken only for a request whose risk is low; leave every other one to the user.",
        fields: &[
            ("room", Text),
            ("conversationId", Text),
            ("runId", Text),
            ("approvalId", Text),
            ("decision", Decision),
            ("reason", BoundedText(400)),
            ("feasibility", BoundedText(400)),
        ],
        required: &["runId", "approvalId", "decision", "reason"],
    },
];

impl RoomOperation {
    pub const fn capability(self) -> &'static RoomCapability {
        &CAPABILITIES[self as usize]
    }
}

pub const MCP_ROOM_COUNT: usize = CAPABILITIES.len() - 10;

pub fn mcp_capabilities() -> impl Iterator<Item = &'static RoomCapability> {
    CAPABILITIES
        .iter()
        .filter(|descriptor| descriptor.exposed())
}

const BOARD_FIELDS: &[(&str, Field)] = &[
    ("room", Text),
    ("set", BoardText),
    ("clear", Flag),
    ("section", SectionKey),
    ("content", BoardText),
    ("remove", Flag),
    ("expectedRevision", Timeout),
    ("expectedSectionRevision", Timeout),
];

const RECALL_FIELDS: &[(&str, Field)] = &[
    ("sourceConversationId", BoundedText(256)),
    ("eventId", BoundedText(256)),
    ("runId", BoundedText(256)),
    ("query", BoundedText(256)),
    ("limit", Range(1, 50)),
    ("startIndex", Timeout),
    ("endIndex", Timeout),
    ("cursor", BoundedText(4096)),
];
pub fn recall_tool() -> Value {
    let properties: Map<_, _> = RECALL_FIELDS
        .iter()
        .map(|(key, f)| (key.to_string(), f.schema()))
        .collect();
    json!({"name":"lico_peer_recall","description":"Read same-owner agreements and board decisions. Use eventId for public text, query for literal search, or runId for scrubbed search and slices.",
        "annotations":{"readOnlyHint":true,"openWorldHint":false},
        "inputSchema":{"type":"object","additionalProperties":false,"properties":properties,"required":["sourceConversationId"]}})
}
pub fn accepts_recall(args: &Map<String, Value>) -> bool {
    if !args.contains_key("sourceConversationId")
        || !args.iter().all(|(key, val)| {
            RECALL_FIELDS
                .iter()
                .any(|(k, f)| k == key && f.accepts(val))
        })
    {
        return false;
    }
    if args.contains_key("eventId") {
        return args.len() == 2;
    }
    let query = args.contains_key("query");
    let run = args.contains_key("runId");
    let cursor = args.contains_key("cursor");
    let indexed = args.contains_key("startIndex") || args.contains_key("endIndex");
    let start = args.get("startIndex").and_then(Value::as_u64).unwrap_or(0);
    let end = args
        .get("endIndex")
        .and_then(Value::as_u64)
        .or_else(|| start.checked_add(50));
    (!args.contains_key("limit") || query)
        && (!cursor || run)
        && (!indexed
            || run && !cursor && !query && end.is_some_and(|n| n > start && n - start <= 200))
}

pub fn board_tool() -> Value {
    let properties: Map<_, _> = BOARD_FIELDS
        .iter()
        .map(|(name, kind)| (name.to_string(), kind.schema()))
        .collect();
    json!({"name":"lico_board","description":"Read shared notes. Replace with set or clear:true. Patch a section with content or remove:true. Pass expectedRevision or expectedSectionRevision to guard edits.",
        "inputSchema":{"type":"object","additionalProperties":false,"properties":properties,"required":[]}})
}

/// Reuse the native scoped operations, including membership, lineage and CAS checks.
pub fn board_request(
    arguments: &Map<String, Value>,
) -> Option<(RoomOperation, Map<String, Value>)> {
    if !arguments.iter().all(|(key, value)| {
        BOARD_FIELDS
            .iter()
            .any(|(name, kind)| key == name && kind.accepts(value))
    }) {
        return None;
    }
    let mut args = arguments.clone();
    let operation = if let Some(section) = args.remove("section") {
        args.insert("key".into(), section);
        BlackboardPatch
    } else if args.contains_key("set") || args.contains_key("clear") {
        if args.contains_key("content") {
            return None;
        }
        if let Some(value) = args.remove("set") {
            args.insert("content".into(), value);
        }
        BlackboardWrite
    } else {
        BlackboardRead
    };
    operation
        .capability()
        .accepts(&args, false)
        .then_some((operation, args))
}

pub const fn with_room_names<const N: usize>(base: &[&'static str]) -> [&'static str; N] {
    let mut names = [""; N];
    let mut i = 0;
    while i < base.len() {
        names[i] = base[i];
        i += 1;
    }
    let mut j = 0;
    while j < CAPABILITIES.len() {
        if CAPABILITIES[j].exposed() {
            names[i] = CAPABILITIES[j].name;
            i += 1;
        }
        j += 1;
    }
    assert!(i == N);
    names
}

const CALLER_FIELDS: &[(&str, Field)] = &[
    ("callerAgentId", Text),
    ("callerSessionId", Text),
    ("callerConversationId", Text),
];

impl RoomCapability {
    pub fn by_action(action: &str) -> Option<&'static Self> {
        CAPABILITIES.iter().find(|op| op.action == action)
    }

    pub fn by_name(name: &str) -> Option<&'static Self> {
        CAPABILITIES.iter().find(|op| op.name == name)
    }

    pub fn defaults_room(&self) -> bool {
        self.fields.iter().any(|(name, _)| *name == "room")
    }

    fn aliases(&self) -> &'static [(&'static str, &'static [&'static str])] {
        if self.operation == Summon {
            &[
                ("conversationId", &["room"]),
                ("agentId", &["agent", "owner"]),
                ("prompt", &["message", "task"]),
                ("workingDirectory", &["cwd"]),
            ]
        } else if self.defaults_room() {
            &[("conversationId", &["room"])]
        } else {
            &[]
        }
    }

    /// Validate before moving any fields. Reject ambiguous requests so authorization
    /// and execution can never select different rooms or specialists.
    pub fn normalize(&self, args: &mut Map<String, Value>, with_action: bool) -> bool {
        if !self.accepts(args, with_action) {
            return false;
        }
        for &(key, aliases) in self.aliases() {
            if let Some(value) = aliases.iter().find_map(|alias| args.remove(*alias)) {
                args.insert(key.to_owned(), value);
            }
        }
        true
    }

    pub fn accepts(&self, args: &Map<String, Value>, with_action: bool) -> bool {
        self.aliases().iter().all(|&(key, aliases)| {
            let count = std::iter::once(key)
                .chain(aliases.iter().copied())
                .filter(|k| args.contains_key(*k))
                .count();
            count <= 1 && (count == 1 || !self.required.contains(&key))
        }) && self.required.iter().all(|key| {
            args.contains_key(*key) || self.aliases().iter().any(|(name, _)| name == key)
        }) && args.iter().all(|(key, value)| {
            if with_action && key == "action" {
                return value == self.action;
            }
            self.fields
                .iter()
                .chain(CALLER_FIELDS.iter())
                .any(|(field, kind)| key == field && kind.accepts(value))
        }) && match self.operation {
            Summon => !args.contains_key("allowBlocker") || args.contains_key("verifyProfile"),
            RunStatus => {
                !args.contains_key("cursor") || args.get("includeTree") == Some(&Value::Bool(true))
            }
            RunApprove => {
                args.get("decision").and_then(Value::as_str) == Some("deny")
                    || args.contains_key("feasibility")
            }
            BlackboardWrite | BlackboardPatch => {
                args.contains_key("content")
                    ^ (args.get(if self.operation == BlackboardWrite {
                        "clear"
                    } else {
                        "remove"
                    }) == Some(&Value::Bool(true)))
            }
            Verify => match args.get("verifyCommand") {
                Some(Value::Array(argv)) => !argv.is_empty() && !args.contains_key("verifyArgs"),
                Some(_) => true,
                None => args
                    .get("verifyArgs")
                    .and_then(Value::as_array)
                    .is_some_and(|v| !v.is_empty()),
            },
            ContextSlice => {
                let start = args.get("startIndex").and_then(Value::as_u64).unwrap_or(0);
                let end = args
                    .get("endIndex")
                    .and_then(Value::as_u64)
                    .or_else(|| start.checked_add(50));
                !(args.contains_key("cursor")
                    && (args.contains_key("startIndex") || args.contains_key("endIndex")))
                    && end.is_some_and(|end| end > start && end - start <= 200)
            }
            _ => true,
        }
    }

    pub const fn exposed(&self) -> bool {
        !matches!(
            self.operation,
            BlackboardRead
                | BlackboardWrite
                | BlackboardPatch
                | Prepare
                | Inspect
                | Verify
                | Promote
                | Discard
                | ContextSearch
                | ContextSlice
        )
    }

    fn summon_field(name: &str) -> bool {
        !matches!(
            name,
            "conversationId"
                | "agentId"
                | "owner"
                | "task"
                | "message"
                | "workingDirectory"
                | "callerAgentId"
                | "callerSessionId"
                | "callerConversationId"
        )
    }

    pub fn accepts_mcp(&self, args: &Map<String, Value>) -> bool {
        self.exposed()
            && (self.operation != Summon || args.keys().all(|key| Self::summon_field(key)))
            && self.accepts(args, false)
    }

    pub fn tool(&self) -> Value {
        let properties: Map<_, _> = self
            .fields
            .iter()
            .chain(CALLER_FIELDS.iter())
            .filter(|(name, _)| self.operation != Summon || Self::summon_field(name))
            .map(|(name, kind)| ((*name).to_owned(), kind.schema()))
            .collect();
        let mut schema = json!({"type":"object","additionalProperties":false,"properties":properties,"required":self.required});
        if self.operation == Summon {
            schema["required"] = json!(["agent", "prompt"]);
        } else if !self.aliases().is_empty() {
            let mut required = self.required.to_vec();
            let mut constraints = Vec::new();
            for &(key, aliases) in self.aliases() {
                let mut options: Vec<_> = std::iter::once(key)
                    .chain(aliases.iter().copied())
                    .map(|name| json!({"required":[name]}))
                    .collect();
                if !self.required.contains(&key) {
                    options.push(json!({"not":{"anyOf":options}}));
                }
                constraints.push(json!({"oneOf":options}));
                required.retain(|name| *name != key);
            }
            schema["required"] = json!(required);
            schema["allOf"] = json!(constraints);
        }
        json!({"name": self.name, "description": self.description, "inputSchema": schema})
    }
}

pub fn catalog() -> Value {
    let tools: Vec<_> = CAPABILITIES
        .iter()
        .map(|descriptor| {
            let mut tool = descriptor.tool();
            tool["effect"] = json!(descriptor.effect);
            tool["control"] = json!(false);
            tool
        })
        .collect();
    json!({"schema":"flr.catalog.v1","tools":tools})
}

/// The conversation host accepts only these stable room verdicts on either
/// side of its private transport, never raw Git, driver or filesystem errors.
pub fn error_code(code: &str) -> Option<&'static str> {
    const CODES: &[&str] = &[
        "persistent_conversation_transport_required",
        "prism_run_not_found",
        "prism_approval_not_found",
        "prism_approval_owner_required",
        "prism_run_cancelled",
        "prism_run_already_settled",
        "prism_scope_denied",
        "prism_lineage_cycle",
        "prism_budget_exhausted",
        "prism_request_conflict",
        "prism_session_busy",
        "prism_contract_unavailable",
        "prism_context_unavailable",
        "prism_context_budget",
        "prism_cursor_stale",
        "blackboard_section_conflict",
        "sandbox_verify_required",
        "blackboard_too_large",
        "blackboard_revision_conflict",
        "blackboard_write_forbidden",
        "invalid_verify_command",
        "sandbox_conversation_mismatch",
        "sandbox_unsafe_symlink",
        "conversation_event_not_found",
        "mention_event_mismatch",
        "subagent_caller_invalid",
        "sandbox_verification_failed",
        "sandbox_busy",
        "invalid_working_directory",
        "write_scope_collision",
        "message_or_handoff_required",
        "invalid_summon_posture",
        "invalid_allowed_paths",
        "invalid_sandbox_id",
        "sandbox_not_found",
        "sandbox_already_promoted",
        "sandbox_empty_diff",
        "sandbox_scope_violation",
        "sandbox_git_repository_required",
        "sandbox_source_directory_invalid",
        "sandbox_worktree_missing",
        "sandbox_manifest_corrupt",
        "sandbox_path_encoding_invalid",
        "sandbox_git_failed",
        "prism_aor_idle_spin_exceeded",
        "prism_aor_retry_circuit_open",
        "telostate_origin_immutable",
        "telostate_unsatisfied_conditions",
        "telostate_evidence_required",
        "telostate_baseline_regression",
        "telostate_not_found",
        "telostate_terminal_state",
        "telostate_invalid_argument",
        "aor_close_refused",
    ];
    let prefix = code.split(':').next().unwrap_or(code);
    CODES.iter().copied().find(|candidate| *candidate == prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_descriptors_round_trip_and_all_scope_checks_are_effectful() {
        for capability in CAPABILITIES {
            assert_eq!(capability.operation.capability().name, capability.name);
            assert_eq!(
                RoomCapability::by_action(capability.action)
                    .unwrap()
                    .operation,
                capability.operation
            );
            assert_eq!(
                RoomCapability::by_name(capability.name).unwrap().operation,
                capability.operation
            );
            assert_eq!(
                capability.effect,
                !matches!(
                    capability.operation,
                    Roster
                        | BlackboardRead
                        | Inspect
                        | RunStatus
                        | ContextSearch
                        | ContextSlice
                        | RunsList
                        | Wait
                )
            );
            let mut args = capability
                .required
                .iter()
                .map(|k| ((*k).to_owned(), json!("fixture")))
                .collect::<Map<_, _>>();
            match capability.operation {
                Verify => {
                    args.insert("verifyArgs".into(), json!(["check"]));
                }
                BlackboardWrite | BlackboardPatch => {
                    args.insert("content".into(), json!(""));
                }
                RunApprove => {
                    args.insert("decision".into(), json!("deny"));
                }
                _ => {}
            }
            assert!(capability.accepts(&args, false));
            let mut invalid = args;
            invalid.insert("extra".to_owned(), json!(true));
            assert!(!capability.accepts(&invalid, false));
        }
    }

    #[test]
    fn summon_accepts_each_minimal_pair_and_rejects_ambiguous_inputs() {
        let cap = Summon.capability();
        for target in ["agentId", "agent", "owner"] {
            for prompt in ["prompt", "message", "task"] {
                let mut args = Map::from_iter([
                    (target.into(), json!("pi")),
                    (prompt.into(), json!("review")),
                ]);
                assert!(cap.normalize(&mut args, false));
                assert_eq!(
                    Value::Object(args),
                    json!({"agentId":"pi","prompt":"review"})
                );
            }
        }
        for invalid in [
            json!({"agent":"pi"}),
            json!({"prompt":"review"}),
            json!({"agent":"pi","message":"review","owner":"codex"}),
            json!({"agent":"pi","message":"review","scope":[""]}),
            json!({"agent":"pi","message":"review","room":"one","conversationId":"two"}),
        ] {
            assert!(!cap.accepts(invalid.as_object().unwrap(), false));
        }
    }

    #[test]
    fn byte_ranges_and_cross_field_constraints_are_transport_independent() {
        let valid = |op: RoomOperation, extra: Value| {
            let c = op.capability();
            let mut args = c
                .required
                .iter()
                .map(|k| ((*k).to_owned(), json!("fixture")))
                .collect::<Map<_, _>>();
            args.extend(extra.as_object().unwrap().clone());
            let ok = c.accepts(&args, false);
            args.insert("action".into(), json!(c.action));
            assert_eq!(ok, c.accepts(&args, true));
            ok
        };
        assert_eq!(CAPABILITIES.len(), 17);
        assert_eq!(CAPABILITIES.iter().filter(|c| !c.effect).count(), 8);
        assert!(valid(
            Summon,
            json!({"requestId":"é".repeat(64),"contextRefs":vec!["ref";16]})
        ));
        assert!(valid(
            ContextSearch,
            json!({"query":"é".repeat(128),"kinds":["user","tool-call"],"limit":50,"maxBytes":32768})
        ));
        assert!(valid(ContextSlice, json!({"startIndex":5,"endIndex":205})));
        assert!(valid(RunApprove, json!({"decision":"deny"})));
        assert!(valid(
            RunApprove,
            json!({"decision":"allow","feasibility":"One read"})
        ));
        for (op, extra) in [
            (Summon, json!({"requestId":"é".repeat(65)})),
            (Summon, json!({"contextRefs":vec!["ref";17]})),
            (Summon, json!({"allowBlocker":false})),
            (RunStatus, json!({"cursor":"x"})),
            (Inspect, json!({"verifyArgs":["check"]})),
            (Verify, json!({"verifyCommand":["check"],"verifyArgs":[]})),
            (BlackboardPatch, json!({"remove":true,"content":""})),
            (BlackboardPatch, json!({"remove":true,"key":"é"})),
            (ContextSearch, json!({"query":"é".repeat(129)})),
            (ContextSearch, json!({"limit":1.5})),
            (ContextSearch, json!({"kinds":["user","user"]})),
            (ContextSlice, json!({"maxBytes":1023})),
            (ContextSlice, json!({"cursor":"c","startIndex":0})),
            (ContextSlice, json!({"endIndex":201})),
            (ContextSlice, json!({"startIndex":u64::MAX})),
            (RunApprove, json!({"decision":"allow"})),
            (RunApprove, json!({"decision":"always","feasibility":"x"})),
            (
                RunApprove,
                json!({"decision":"deny","reason":"é".repeat(201)}),
            ),
        ] {
            assert!(!valid(op, extra), "{op:?}");
        }
    }
}
