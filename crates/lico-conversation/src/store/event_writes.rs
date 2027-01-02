use super::*;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QueuedMessageEntry {
    pub queue_id: String,
    pub event_id: String,
    pub turn_ids: Vec<String>,
    pub membership_ids: Vec<String>,
    pub agent_ids: Vec<String>,
    pub preview: String,
    pub text: String,
    pub has_images: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_root_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to_event_id: Option<String>,
    pub created_at_unix_ms: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CancelQueuedOutcome {
    Cancelled {
        event_id: String,
        text: String,
        thread_root_event_id: Option<String>,
        reply_to_event_id: Option<String>,
    },
    AlreadyDispatched,
}

pub(super) struct ThreadEventMeta {
    pub(super) thread_root_event_id: Option<String>,
    pub(super) author_membership_id: Option<String>,
    pub(super) kind: String,
}

pub(super) fn lookup_thread_event(
    connection: &impl CountedSqlite,
    conversation_id: &str,
    event_id: &str,
) -> StoreResult<ThreadEventMeta> {
    validate_identifier(event_id, "event_id")?;
    let row: Option<(String, Option<String>, Option<String>, String)> = connection
        .query_row(
            "SELECT conversation_id, thread_root_event_id, author_membership_id, kind
             FROM events WHERE id=?1",
            params![event_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    let Some((owner_conversation_id, thread_root_event_id, author_membership_id, kind)) = row
    else {
        return Err(anyhow!("thread_event_not_found"));
    };
    if owner_conversation_id != conversation_id {
        return Err(anyhow!("thread_conversation_mismatch"));
    }
    Ok(ThreadEventMeta {
        thread_root_event_id,
        author_membership_id,
        kind,
    })
}

/// Resolve flat 2-level Thread coordinates inside an active transaction.
/// Every reply inside a Thread shares the top-level Thread root regardless of
/// whether the caller replied to the root or to another reply in that Thread.
pub(super) fn resolve_thread_link_in_tx(
    connection: &impl CountedSqlite,
    conversation_id: &str,
    thread: EventThreadLink<'_>,
) -> StoreResult<(Option<String>, Option<String>)> {
    let req_root = thread
        .thread_root_event_id
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let req_reply_to = thread
        .reply_to_event_id
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(root) = req_root {
        validate_identifier(root, "thread_root_event_id")?;
    }
    if let Some(reply_to) = req_reply_to {
        validate_identifier(reply_to, "reply_to_event_id")?;
    }
    match (req_root, req_reply_to) {
        (None, None) => Ok((None, None)),
        (None, Some(target_id)) => {
            let target = lookup_thread_event(connection, conversation_id, target_id)?;
            let effective_root = target
                .thread_root_event_id
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| target_id.to_owned());
            Ok((Some(effective_root), Some(target_id.to_owned())))
        }
        (Some(root_id), None) => {
            let root_row = lookup_thread_event(connection, conversation_id, root_id)?;
            let effective_root = root_row
                .thread_root_event_id
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| root_id.to_owned());
            Ok((Some(effective_root), None))
        }
        (Some(root_id), Some(target_id)) => {
            let root_row = lookup_thread_event(connection, conversation_id, root_id)?;
            let flattened_root = root_row
                .thread_root_event_id
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| root_id.to_owned());
            let target = lookup_thread_event(connection, conversation_id, target_id)?;
            let target_root = target
                .thread_root_event_id
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| target_id.to_owned());
            if flattened_root != target_root {
                return Err(anyhow!("thread_root_mismatch"));
            }
            Ok((Some(flattened_root), Some(target_id.to_owned())))
        }
    }
}

/// Group conversation speaking rule:
/// - Humans and the room's designated Assistant may post top-level bubbles or
///   Thread replies.
/// - Non-Assistant Agent members (Subagents / Specialists) posting an ordinary
///   Message in a group MUST supply a Thread root authored by the room's
///   designated Assistant.
pub(super) fn enforce_group_speaking_permission_in_tx(
    connection: &impl CountedSqlite,
    conversation_id: &str,
    author_membership_id: Option<&str>,
    effective_root: Option<&str>,
) -> StoreResult<()> {
    let Some(author_id) = author_membership_id else {
        return Ok(());
    };
    let (is_group, assistant_membership_id): (bool, Option<String>) = connection.query_row(
        "SELECT is_group<>0, assistant_membership_id FROM conversations WHERE id=?1",
        params![conversation_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if !is_group {
        return Ok(());
    }
    let author_info: Option<(String, String)> = connection
        .query_row(
            "SELECT p.kind, m.status
             FROM memberships m
             JOIN principals p ON p.id=m.principal_id
             WHERE m.id=?1 AND m.conversation_id=?2",
            params![author_id, conversation_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((principal_kind, status)) = author_info else {
        return Err(anyhow!("event_author_not_found"));
    };
    if status != "active" {
        return Err(anyhow!("event_author_not_active"));
    }
    if principal_kind != "agent" {
        return Ok(());
    }
    if assistant_membership_id.as_deref() == Some(author_id) {
        return Ok(());
    }
    let Some(root_id) = effective_root else {
        return Err(anyhow!("subagent_thread_root_required"));
    };
    let Some(assistant_id) = assistant_membership_id.as_deref().filter(|s| !s.is_empty()) else {
        return Err(anyhow!("subagent_requires_assistant_thread_root"));
    };
    let root_row = lookup_thread_event(connection, conversation_id, root_id)?;
    if root_row.kind != "message" || root_row.author_membership_id.as_deref() != Some(assistant_id)
    {
        return Err(anyhow!("subagent_requires_assistant_thread_root"));
    }
    Ok(())
}

fn extract_clean_notice_summary(parts: &[String]) -> String {
    const MAX_NOTICE_SUMMARY_CHARS: usize = 120;

    fn strip_markdown_links(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'['
                && let Some(close_bracket_rel) = input[i + 1..].find(']')
            {
                let close_bracket = i + 1 + close_bracket_rel;
                if bytes.get(close_bracket + 1) == Some(&b'(')
                    && let Some(close_paren_rel) = input[close_bracket + 2..].find(')')
                {
                    let label = &input[i + 1..close_bracket];
                    out.push_str(label);
                    i = close_bracket + 2 + close_paren_rel + 1;
                    continue;
                }
            }
            let ch = input[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn strip_leading_markdown(mut line: &str) -> &str {
        loop {
            let trimmed = line.trim_start();
            if let Some(rest) = trimmed.strip_prefix('#') {
                line = rest.trim_start_matches('#').trim_start();
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix('>') {
                line = rest.trim_start();
                continue;
            }
            if let Some(rest) = trimmed
                .strip_prefix("- [ ] ")
                .or_else(|| trimmed.strip_prefix("- [x] "))
                .or_else(|| trimmed.strip_prefix("- [X] "))
                .or_else(|| trimmed.strip_prefix("- "))
                .or_else(|| trimmed.strip_prefix("* "))
                .or_else(|| trimmed.strip_prefix("+ "))
            {
                line = rest.trim_start();
                continue;
            }
            let digit_len = trimmed.bytes().take_while(u8::is_ascii_digit).count();
            if digit_len > 0
                && digit_len <= 4
                && let Some(after_digits) = trimmed.get(digit_len..)
                && let Some(rest) = after_digits
                    .strip_prefix(". ")
                    .or_else(|| after_digits.strip_prefix(") "))
            {
                line = rest.trim_start();
                continue;
            }
            return trimmed;
        }
    }

    for raw in parts {
        let mut in_code_fence = false;
        let trimmed_whole = raw.trim();
        if (trimmed_whole.starts_with('{') || trimmed_whole.starts_with('['))
            && serde_json::from_str::<serde_json::Value>(trimmed_whole).is_ok()
        {
            continue;
        }
        for raw_line in raw.lines() {
            let trimmed = raw_line.trim();
            if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                in_code_fence = !in_code_fence;
                continue;
            }
            if in_code_fence || trimmed.is_empty() {
                continue;
            }
            if trimmed
                .chars()
                .all(|c| matches!(c, '-' | '*' | '_' | '=' | ' '))
            {
                continue;
            }
            if trimmed.starts_with('<')
                || trimmed.starts_with('{')
                || trimmed.starts_with('}')
                || trimmed.starts_with('[')
                || trimmed.starts_with(']')
            {
                continue;
            }
            let stripped = strip_leading_markdown(trimmed);
            let unlinked = strip_markdown_links(stripped);
            let cleaned: String = unlinked
                .replace("**", "")
                .replace("__", "")
                .replace("~~", "")
                .replace('`', "")
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
            if collapsed.is_empty() {
                continue;
            }
            if collapsed.chars().count() <= MAX_NOTICE_SUMMARY_CHARS {
                return collapsed;
            }
            let truncated: String = collapsed
                .chars()
                .take(MAX_NOTICE_SUMMARY_CHARS - 1)
                .collect();
            return format!("{truncated}…");
        }
    }
    String::new()
}

impl ConversationStore {
    pub fn add_member(
        &self,
        conversation_id: &str,
        principal: Principal,
        access: MembershipAccess,
    ) -> StoreResult<Membership> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_identifier(&principal.id, "principal_id")?;
        validate_required_text(&principal.display_name, "principal_display_name")?;
        let membership_id = self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let id = Self::insert_member(&transaction, conversation_id, &principal, access)?;
            transaction.commit()?;
            Ok(id)
        })?;
        let membership = self.membership(conversation_id, &membership_id)?;
        Ok(membership)
    }

    pub(super) fn insert_member(
        transaction: &Connection,
        conversation_id: &str,
        principal: &Principal,
        access: MembershipAccess,
    ) -> StoreResult<String> {
        let now = now_ms();
        ensure_conversation(transaction, conversation_id)?;
        upsert_principal(transaction, principal)?;
        let existing_active: Option<String> = transaction
            .query_row(
                "SELECT id FROM memberships WHERE conversation_id=?1 AND principal_id=?2 AND status='active'",
                params![conversation_id, principal.id],
                |row| row.get(0),
            )
            .optional()?;
        if existing_active.is_some() {
            return Err(anyhow!("membership_already_active"));
        }
        let existing_left: Option<String> = transaction
            .query_row(
                "SELECT id FROM memberships
                 WHERE conversation_id=?1 AND principal_id=?2 AND status='left'
                 ORDER BY joined_at DESC, id DESC LIMIT 1",
                params![conversation_id, principal.id],
                |row| row.get(0),
            )
            .optional()?;
        let membership_id = if let Some(membership_id) = existing_left {
            let active = lifecycle::reactivate_membership();
            transaction.execute(
                "UPDATE memberships
                 SET status=?2, left_at=NULL, access=?3
                 WHERE id=?1 AND status=?4",
                params![
                    membership_id,
                    active.as_str(),
                    enum_wire(access)?,
                    super::super::MembershipStatus::Left.as_str()
                ],
            )?;
            membership_id
        } else {
            let membership_id = new_id("membership");
            transaction.execute(
                "INSERT INTO memberships(id, conversation_id, principal_id, access, status, joined_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    membership_id,
                    conversation_id,
                    principal.id,
                    enum_wire(access)?,
                    lifecycle::initial_membership().as_str(),
                    now
                ],
            )?;
            membership_id
        };
        if principal.kind == PrincipalKind::Agent {
            ensure_membership_profile_default(transaction, &membership_id, now)?;
        }
        append_domain_event(
            transaction,
            conversation_id,
            EventKind::MembershipChanged,
            serde_json::json!({
                "membershipId": membership_id,
                "principalId": principal.id,
                "change": "joined",
            }),
            now,
        )?;
        bump_revision(transaction, conversation_id, now)?;
        Ok(membership_id)
    }

    pub fn leave_member(&self, conversation_id: &str, membership_id: &str) -> StoreResult<()> {
        self.with_connection(|connection| {
            let transaction = connection.unchecked_transaction()?;
            let principal_kind: Option<String> = transaction
                .query_row(
                    "SELECT p.kind FROM memberships m JOIN principals p ON p.id=m.principal_id
                     WHERE m.id=?1 AND m.conversation_id=?2 AND m.status='active'",
                    params![membership_id, conversation_id],
                    |row| row.get(0),
                )
                .optional()?;
            if principal_kind.is_none() {
                return Err(anyhow!("membership_not_found"));
            }
            let owners: i64 = transaction.query_row(
                "SELECT COUNT(*) FROM memberships WHERE conversation_id=?1 AND access='owner' AND status='active'",
                params![conversation_id], |row| row.get(0))?;
            let access: String = transaction.query_row(
                "SELECT access FROM memberships WHERE id=?1", params![membership_id], |row| row.get(0))?;
            if access == "owner" && owners <= 1 {
                return Err(anyhow!("conversation_requires_owner"));
            }
            let now = now_ms();
            let left = lifecycle::leave_membership();
            let was_assistant: bool = transaction.query_row(
                "SELECT assistant_membership_id IS ?2 FROM conversations WHERE id=?1",
                params![conversation_id, membership_id],
                |row| row.get(0),
            )?;
            if was_assistant {
                set_profile_responsibility(
                    &transaction,
                    membership_id,
                    ProfileResponsibility::Member,
                    now,
                )?;
                transaction.execute(
                    "UPDATE conversations SET assistant_membership_id=NULL WHERE id=?1",
                    params![conversation_id],
                )?;
            }
            transaction.execute(
                "UPDATE memberships SET status=?3, left_at=?4
                 WHERE id=?1 AND conversation_id=?2 AND status=?5",
                params![
                    membership_id,
                    conversation_id,
                    left.as_str(),
                    now,
                    super::super::MembershipStatus::Active.as_str()
                ],
            )?;
            append_domain_event(
                &transaction,
                conversation_id,
                EventKind::MembershipChanged,
                serde_json::json!({
                    "membershipId": membership_id,
                    "change": "left",
                }),
                now,
            )?;
            bump_revision(&transaction, conversation_id, now)?;
            transaction.commit()?;
            Ok(())
        })
    }

    pub fn set_member_access(
        &self,
        conversation_id: &str,
        membership_id: &str,
        access: MembershipAccess,
    ) -> StoreResult<Membership> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_identifier(membership_id, "membership_id")?;
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let current: Option<String> = transaction
                .query_row(
                    "SELECT access FROM memberships
                     WHERE id=?1 AND conversation_id=?2 AND status='active'",
                    params![membership_id, conversation_id],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(current) = current else {
                return Err(anyhow!("membership_not_found"));
            };
            let next = enum_wire(access)?;
            if current == next {
                transaction.commit()?;
                return self.membership(conversation_id, membership_id);
            }
            if current == "owner" && next == "member" {
                let owners: i64 = transaction.query_row(
                    "SELECT COUNT(*) FROM memberships
                     WHERE conversation_id=?1 AND access='owner' AND status='active'",
                    params![conversation_id],
                    |row| row.get(0),
                )?;
                if owners <= 1 {
                    return Err(anyhow!("conversation_requires_owner"));
                }
            }
            let now = now_ms();
            transaction.execute(
                "UPDATE memberships SET access=?3 WHERE id=?1 AND conversation_id=?2",
                params![membership_id, conversation_id, next],
            )?;
            append_domain_event(
                &transaction,
                conversation_id,
                EventKind::MembershipChanged,
                serde_json::json!({
                    "membershipId": membership_id,
                    "change": "access-set",
                    "access": next,
                }),
                now,
            )?;
            bump_revision(&transaction, conversation_id, now)?;
            transaction.commit()?;
            self.membership(conversation_id, membership_id)
        })
    }

    pub fn list(&self, include_archived: bool) -> StoreResult<Vec<ConversationSummary>> {
        self.with_connection(|connection| list_inner(connection, include_archived))
    }

    pub fn get(&self, id: &str) -> StoreResult<Conversation> {
        validate_identifier(id, "conversation_id")?;
        self.with_connection(|connection| get_inner(connection, id))
    }

    pub fn page_events(
        &self,
        conversation_id: &str,
        after_sequence: Option<i64>,
        requested_limit: usize,
    ) -> StoreResult<EventPage> {
        self.page_events_window(
            conversation_id,
            EventPagePosition::After(after_sequence.unwrap_or(0)),
            requested_limit,
        )
    }

    pub fn page_events_window(
        &self,
        conversation_id: &str,
        position: EventPagePosition,
        requested_limit: usize,
    ) -> StoreResult<EventPage> {
        validate_identifier(conversation_id, "conversation_id")?;
        let limit = requested_limit.clamp(1, MAX_EVENT_PAGE_SIZE);
        self.with_connection(|connection| {
            page_events_window_inner(connection, conversation_id, position, limit)
        })
    }

    pub fn search(&self, query: &str, limit: usize) -> StoreResult<Vec<ConversationEvent>> {
        validate_text(query, "search_query")?;
        if query.trim().is_empty() {
            return Ok(Vec::new());
        }
        let limit = limit.clamp(1, MAX_EVENT_PAGE_SIZE);
        let fts_query = format!("\"{}\"", query.trim().replace('"', "\"\""));
        self.with_connection(|connection| search_inner(connection, &fts_query, limit))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_event(
        &self,
        conversation_id: &str,
        author_membership_id: Option<&str>,
        kind: EventKind,
        parts: &[NewEventPart],
        causation_id: Option<&str>,
        correlation_id: Option<&str>,
        finalized: bool,
    ) -> StoreResult<ConversationEvent> {
        validate_identifier(conversation_id, "conversation_id")?;
        if let Some(author) = author_membership_id {
            validate_identifier(author, "membership_id")?;
        }
        if parts.len() > 4096 {
            return Err(anyhow!("event_parts_limit_exceeded"));
        }
        let event_id = new_id("event");
        let now = now_ms();
        let event = self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let event = insert_event(
                &transaction,
                &event_id,
                conversation_id,
                author_membership_id,
                kind,
                parts,
                causation_id,
                correlation_id,
                finalized,
                true,
                now,
            )?;
            transaction.commit()?;
            Ok(event)
        })?;
        Ok(event)
    }

    /// Persist one human Message and its exact structured mention work in one
    /// writer transaction. A committed Message can therefore never point at a
    /// partially created Direct Turn set.
    pub fn post_message_with_mentions(
        &self,
        conversation_id: &str,
        author_membership_id: Option<&str>,
        content: &str,
        correlation_id: Option<&str>,
        membership_ids: &[String],
    ) -> StoreResult<(ConversationEvent, Vec<DirectTurn>)> {
        self.post_message_with_attachments(
            conversation_id,
            author_membership_id,
            content,
            correlation_id,
            membership_ids,
            &[],
        )
    }

    /// Persist one human Message carrying admitted image attachments. Each
    /// attachment becomes one image Event Part after the text part, inside the
    /// same writer transaction as the Event and its Direct Turn set. An
    /// image-only post omits the text part; without attachments the text stays
    /// required.
    pub fn post_message_with_attachments(
        &self,
        conversation_id: &str,
        author_membership_id: Option<&str>,
        content: &str,
        correlation_id: Option<&str>,
        membership_ids: &[String],
        attachments: &[ImageAttachment],
    ) -> StoreResult<(ConversationEvent, Vec<DirectTurn>)> {
        self.post_room_message(
            conversation_id,
            author_membership_id,
            content,
            correlation_id,
            MessageTargets {
                membership_ids,
                specialists: &[],
            },
            attachments,
            EventThreadLink::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn post_room_message(
        &self,
        conversation_id: &str,
        author_membership_id: Option<&str>,
        content: &str,
        correlation_id: Option<&str>,
        targets: MessageTargets<'_>,
        attachments: &[ImageAttachment],
        thread: EventThreadLink<'_>,
    ) -> StoreResult<(ConversationEvent, Vec<DirectTurn>)> {
        let _arrival = self.admit_arrival()?;
        validate_identifier(conversation_id, "conversation_id")?;
        if attachments.is_empty() {
            validate_required_text(content, "message_content")?;
        } else {
            validate_text(content, "message_content")?;
        }
        if let Some(author) = author_membership_id {
            validate_identifier(author, "membership_id")?;
        }
        if targets.membership_ids.len() + targets.specialists.len() > 100 {
            return Err(anyhow!("mention_limit_exceeded"));
        }
        let event_id = new_id("event");
        let now = now_ms();
        let mut parts = Vec::with_capacity(attachments.len() + 1);
        if !content.trim().is_empty() {
            parts.push(NewEventPart {
                id: String::new(),
                kind: EventPartKind::Text,
                content: content.to_owned(),
            });
        }
        parts.extend(attachments.iter().map(NewEventPart::image));
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure_conversation(&transaction, conversation_id)?;
            let (effective_root, effective_reply_to) =
                resolve_thread_link_in_tx(&transaction, conversation_id, thread)?;
            enforce_group_speaking_permission_in_tx(
                &transaction,
                conversation_id,
                author_membership_id,
                effective_root.as_deref(),
            )?;
            if !targets.specialists.is_empty() {
                let mut mentions = Vec::new();
                let mut seen = BTreeSet::new();
                for (principal,preferences) in targets.specialists {
                    if !seen.insert(&principal.agent_id) {continue;}
                    preferences.validate().map_err(anyhow::Error::msg)?;
                    // Inline selections belong to the message, not the seat.
                    let id=Self::admit_specialist_in(&transaction,conversation_id,None,principal,&ProfileIntentUpdate::default(),None)?;
                    // The source key appears only when bound: a mention without
                    // a runtime-source choice keeps its exact record shape.
                    let mut mention=serde_json::json!({
                        "membershipId":id,"agentId":principal.agent_id,"displayName":principal.display_name,
                        "model":preferences.preferred_model,"reasoningEffort":preferences.preferred_reasoning_effort,
                        "posture":"speech"
                    });
                    if let Some(source_id)=&preferences.preferred_source_id {
                        mention["sourceId"]=serde_json::json!(source_id);
                    }
                    mentions.push(mention);
                }
                parts.push(NewEventPart {
                    id:String::new(),kind:EventPartKind::Metadata,
                    content:serde_json::json!({"kind":"dynamic-room.user-mentions","mentions":mentions}).to_string()
                });
            }
            let event = insert_event_with_thread(
                &transaction,
                &event_id,
                conversation_id,
                author_membership_id,
                EventKind::Message,
                &parts,
                None,
                correlation_id,
                EventThreadLink {
                    thread_root_event_id: effective_root.as_deref(),
                    reply_to_event_id: effective_reply_to.as_deref(),
                },
                true,
                true,
                now,
            )?;
            let turns = enqueue_mention_turns_in_transaction(
                &transaction,
                conversation_id,
                &event.id,
                targets.membership_ids,
            )?;
            transaction.commit()?;
            Ok((event, turns))
        })
    }

    /// Append a finalized room message (used by `room_say`) with flat 2-level
    /// Thread resolution and group speaking-permission enforcement.
    #[allow(clippy::too_many_arguments)]
    pub fn append_room_message_in_thread(
        &self,
        conversation_id: &str,
        author_membership_id: Option<&str>,
        parts: &[NewEventPart],
        causation_id: Option<&str>,
        correlation_id: Option<&str>,
        thread: EventThreadLink<'_>,
    ) -> StoreResult<ConversationEvent> {
        validate_identifier(conversation_id, "conversation_id")?;
        if let Some(author) = author_membership_id {
            validate_identifier(author, "membership_id")?;
        }
        if parts.len() > 4096 {
            return Err(anyhow!("event_parts_limit_exceeded"));
        }
        let event_id = new_id("event");
        let now = now_ms();
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure_conversation(&transaction, conversation_id)?;
            let (effective_root, effective_reply_to) =
                resolve_thread_link_in_tx(&transaction, conversation_id, thread)?;
            enforce_group_speaking_permission_in_tx(
                &transaction,
                conversation_id,
                author_membership_id,
                effective_root.as_deref(),
            )?;
            let event = insert_event_with_thread(
                &transaction,
                &event_id,
                conversation_id,
                author_membership_id,
                EventKind::Message,
                parts,
                causation_id,
                correlation_id,
                EventThreadLink {
                    thread_root_event_id: effective_root.as_deref(),
                    reply_to_event_id: effective_reply_to.as_deref(),
                },
                true,
                true,
                now,
            )?;
            transaction.commit()?;
            Ok(event)
        })
    }

    /// Post a lightweight top-level main-chat Thread jump reminder pointing to
    /// a specific event inside a Thread. Allowed for Humans, the designated
    /// Assistant, and Subagents alike; enqueues zero direct turns.
    pub fn post_thread_notice(
        &self,
        conversation_id: &str,
        author_membership_id: Option<&str>,
        target_event_id: &str,
        thread_root_event_id: Option<&str>,
        summary: Option<&str>,
    ) -> StoreResult<ConversationEvent> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_identifier(target_event_id, "target_event_id")?;
        if let Some(author) = author_membership_id {
            validate_identifier(author, "membership_id")?;
        }
        let req_root = thread_root_event_id
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(root) = req_root {
            validate_identifier(root, "thread_root_event_id")?;
        }
        if let Some(text) = summary {
            validate_text(text, "thread_notice_summary")?;
        }
        let event_id = new_id("event");
        let now = now_ms();
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure_conversation(&transaction, conversation_id)?;
            let target = lookup_thread_event(&transaction, conversation_id, target_event_id)?;
            let resolved_root = target
                .thread_root_event_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(target_event_id)
                .to_owned();
            if let Some(root_id) = req_root {
                let root_row = lookup_thread_event(&transaction, conversation_id, root_id)?;
                let flattened_req = root_row
                    .thread_root_event_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(root_id);
                if flattened_req != resolved_root {
                    return Err(anyhow!("thread_root_mismatch"));
                }
            }
            let effective_summary = match summary.map(str::trim).filter(|s| !s.is_empty()) {
                Some(explicit) => explicit.to_owned(),
                None => {
                    let mut stmt = transaction.prepare(
                        "SELECT content FROM event_parts
                         WHERE event_id=?1 AND kind='text' AND runtime_cursor IS NULL
                         ORDER BY ordinal ASC",
                    )?;
                    let text_parts = stmt
                        .query_map(params![target_event_id], |row| row.get::<_, String>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    extract_clean_notice_summary(&text_parts)
                }
            };
            let metadata = serde_json::json!({
                "kind": "dynamic-room.thread-notice",
                "threadRootEventId": resolved_root,
                "targetEventId": target_event_id,
                "summary": effective_summary,
            });
            let mut parts = vec![NewEventPart {
                id: String::new(),
                kind: EventPartKind::Metadata,
                content: metadata.to_string(),
            }];
            if !effective_summary.is_empty() {
                parts.push(NewEventPart {
                    id: String::new(),
                    kind: EventPartKind::Text,
                    content: effective_summary,
                });
            }
            let event = insert_event_with_thread(
                &transaction,
                &event_id,
                conversation_id,
                author_membership_id,
                EventKind::Message,
                &parts,
                None,
                None,
                EventThreadLink::default(),
                true,
                true,
                now,
            )?;
            transaction.commit()?;
            Ok(event)
        })
    }

    /// The stored text of one posted message Event, validated to belong to
    /// the Conversation. Dispatch addressing reads this instead of trusting
    /// caller-supplied content. An image-only post carries no text part and
    /// reads back as empty text so its attachments still dispatch.
    pub fn posted_event_text(&self, conversation_id: &str, event_id: &str) -> StoreResult<String> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_identifier(event_id, "event_id")?;
        self.with_connection(|connection| {
            let row: Option<(String, Option<String>)> = connection
                .query_row(
                    "SELECT e.conversation_id,
                            (SELECT ep.content FROM event_parts ep
                              WHERE ep.event_id=e.id AND ep.kind='text'
                                AND ep.runtime_cursor IS NULL
                              ORDER BY ep.ordinal ASC LIMIT 1)
                     FROM events e WHERE e.id=?1",
                    params![event_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let (owner, text) = row.ok_or_else(|| anyhow!("conversation_event_not_found"))?;
            if owner != conversation_id {
                return Err(anyhow!("mention_event_mismatch"));
            }
            if let Some(text) = text.filter(|content| !content.trim().is_empty()) {
                return Ok(text);
            }
            let has_image = connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM event_parts
                  WHERE event_id=?1 AND kind='image' AND runtime_cursor IS NULL)",
                params![event_id],
                |row| row.get::<_, bool>(0),
            )?;
            if has_image {
                Ok(String::new())
            } else {
                Err(anyhow!("conversation_event_not_found"))
            }
        })
    }

    pub fn posted_event_has_images(
        &self,
        conversation_id: &str,
        event_id: &str,
    ) -> StoreResult<bool> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_identifier(event_id, "event_id")?;
        self.with_connection(|connection| {
            let exists = connection.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM events e
                    JOIN event_parts ep ON ep.event_id = e.id
                    WHERE e.id = ?1 AND e.conversation_id = ?2
                      AND ep.kind = 'image' AND ep.runtime_cursor IS NULL
                 )",
                params![event_id, conversation_id],
                |row| row.get::<_, bool>(0),
            )?;
            Ok(exists)
        })
    }

    /// The stored text of one posted Event Part, validated to belong to the
    /// Conversation and that Event. Image parts read back as empty text so a
    /// Part-scoped SourceRef cannot widen to another Part's content.
    pub fn posted_event_part_text(
        &self,
        conversation_id: &str,
        event_id: &str,
        part_id: &str,
    ) -> StoreResult<String> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_identifier(event_id, "event_id")?;
        validate_identifier(part_id, "part_id")?;
        self.with_connection(|connection| {
            let row: Option<(String, String, String)> = connection
                .query_row(
                    "SELECT e.conversation_id, ep.kind, ep.content
                     FROM events e
                     JOIN event_parts ep ON ep.event_id=e.id
                     WHERE e.id=?1 AND ep.id=?2 AND ep.runtime_cursor IS NULL",
                    params![event_id, part_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            let (owner, kind, content) =
                row.ok_or_else(|| anyhow!("conversation_event_not_found"))?;
            if owner != conversation_id {
                return Err(anyhow!("mention_event_mismatch"));
            }
            match kind.as_str() {
                "text" | "reasoning" => Ok(content),
                "image" => Ok(String::new()),
                _ => Err(anyhow!("conversation_event_not_found")),
            }
        })
    }

    /// Load one Event by identity after proving it belongs to the Conversation.
    pub fn event(
        &self,
        conversation_id: &str,
        event_id: &str,
    ) -> StoreResult<Option<ConversationEvent>> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_identifier(event_id, "event_id")?;
        self.with_connection(|connection| {
            let owner: Option<String> = connection
                .query_row(
                    "SELECT conversation_id FROM events WHERE id=?1",
                    params![event_id],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(owner) = owner else {
                return Ok(None);
            };
            if owner != conversation_id {
                return Err(anyhow!("mention_event_mismatch"));
            }
            Ok(Some(event_by_id(connection, event_id)?))
        })
    }

    /// Exact image attachment refs for one Event owned by the Conversation.
    pub fn image_attachments_for_event(
        &self,
        conversation_id: &str,
        event_id: &str,
    ) -> StoreResult<Vec<ImageAttachmentReference>> {
        if self.event(conversation_id, event_id)?.is_none() {
            return Ok(Vec::new());
        }
        self.with_connection(|connection| image_attachments_for_event(connection, event_id))
    }

    /// Exact image attachment for one Part on an Event owned by the Conversation.
    pub fn image_attachment_for_part(
        &self,
        conversation_id: &str,
        event_id: &str,
        part_id: &str,
    ) -> StoreResult<Option<ImageAttachmentReference>> {
        if self.event(conversation_id, event_id)?.is_none() {
            return Ok(None);
        }
        self.with_connection(|connection| image_attachment_for_part(connection, event_id, part_id))
    }

    pub fn event_sequence(
        &self,
        conversation_id: &str,
        event_id: &str,
    ) -> StoreResult<Option<i64>> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_identifier(event_id, "event_id")?;
        self.with_connection(|connection| {
            let row: Option<(String, i64)> = connection
                .query_row(
                    "SELECT conversation_id, sequence FROM events WHERE id=?1",
                    params![event_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            match row {
                Some((owner, sequence)) if owner == conversation_id => Ok(Some(sequence)),
                Some(_) => Err(anyhow!("mention_event_mismatch")),
                None => Ok(None),
            }
        })
    }

    /// Delete one local owner's posted message and its complete derived turn
    /// subtree. Active work is never interrupted by deletion; the caller can
    /// retry or delete only after every addressed turn has settled.
    pub fn delete_posted_message(
        &self,
        conversation_id: &str,
        event_id: &str,
        owner_membership_id: &str,
    ) -> StoreResult<()> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_identifier(event_id, "event_id")?;
        validate_identifier(owner_membership_id, "membership_id")?;
        let now = now_ms();
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let eligible: bool = transaction.query_row(
                "SELECT EXISTS(
                   SELECT 1 FROM events e
                   JOIN memberships m ON m.id=e.author_membership_id
                   JOIN principals p ON p.id=m.principal_id
                   WHERE e.id=?1 AND e.conversation_id=?2
                     AND e.author_membership_id=?3 AND e.kind='message'
                     AND m.conversation_id=?2 AND m.access='owner'
                     AND m.status='active' AND p.kind='human'
                 )",
                params![event_id, conversation_id, owner_membership_id],
                |row| row.get(0),
            )?;
            if !eligible {
                return Err(anyhow!("message_delete_forbidden"));
            }
            let active: bool = transaction.query_row(
                "WITH RECURSIVE removed(id) AS (
                   SELECT ?1
                   UNION
                   SELECT e.id FROM events e JOIN removed r ON e.causation_id=r.id
                   WHERE e.conversation_id=?2
                 )
                 SELECT EXISTS(
                   SELECT 1 FROM direct_turns
                   WHERE source_event_id IN (SELECT id FROM removed)
                     AND state IN ('pending','claimed','running','waiting-for-human')
                 )",
                params![event_id, conversation_id],
                |row| row.get(0),
            )?;
            if active {
                return Err(anyhow!("message_turn_active"));
            }
            transaction.execute(
                "WITH RECURSIVE removed(id) AS (
                   SELECT ?1
                   UNION
                   SELECT e.id FROM events e JOIN removed r ON e.causation_id=r.id
                   WHERE e.conversation_id=?2
                 )
                 DELETE FROM conversation_dispatches
                 WHERE id IN (
                   SELECT id FROM direct_turns
                   WHERE source_event_id IN (SELECT id FROM removed)
                 )",
                params![event_id, conversation_id],
            )?;
            transaction.execute(
                "WITH RECURSIVE removed(id) AS (
                   SELECT ?1
                   UNION
                   SELECT e.id FROM events e JOIN removed r ON e.causation_id=r.id
                   WHERE e.conversation_id=?2
                 )
                 DELETE FROM event_search WHERE event_id IN (SELECT id FROM removed)",
                params![event_id, conversation_id],
            )?;
            transaction.execute(
                "WITH RECURSIVE removed(id) AS (
                   SELECT ?1
                   UNION
                   SELECT e.id FROM events e JOIN removed r ON e.causation_id=r.id
                   WHERE e.conversation_id=?2
                 )
                 DELETE FROM events WHERE id IN (SELECT id FROM removed)",
                params![event_id, conversation_id],
            )?;
            bump_revision(&transaction, conversation_id, now)?;
            transaction.commit()?;
            Ok(())
        })
    }

    pub fn append_event_part(&self, event_id: &str, part: NewEventPart) -> StoreResult<EventPart> {
        validate_identifier(event_id, "event_id")?;
        validate_text(&part.content, "event_part_content")?;
        self.with_connection(|connection| {
            let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (conversation_id, finalized): (String, bool) = transaction.query_row(
                "SELECT conversation_id, finalized FROM events WHERE id=?1",
                params![event_id],
                |row| Ok((row.get(0)?, row.get::<_, i64>(1)? != 0)),
            )?;
            if finalized {
                return Err(anyhow!("event_already_finalized"));
            }
            let ordinal: i64 = transaction.query_row(
                "SELECT COALESCE(MAX(ordinal), -1)+1 FROM event_parts WHERE event_id=?1", params![event_id], |row| row.get(0))?;
            let now = now_ms();
            let id = if part.id.trim().is_empty() { new_id("part") } else { part.id };
            transaction.execute(
                "INSERT INTO event_parts(id, event_id, ordinal, kind, content, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, event_id, ordinal, enum_wire(part.kind)?, part.content, now],
            )?;
            if matches!(part.kind, super::super::EventPartKind::Text | super::super::EventPartKind::Reasoning) {
                transaction.execute(
                    "INSERT INTO event_search(event_id, conversation_id, content) VALUES (?1, ?2, ?3)",
                    params![event_id, conversation_id, part.content],
                )?;
            }
            bump_revision(&transaction, &conversation_id, now)?;
            transaction.commit()?;
            Ok(EventPart { id, event_id: event_id.to_owned(), ordinal, kind: part.kind, content: part.content, created_at_unix_ms: now })
        })
    }

    pub fn enqueue_mention_turns(
        &self,
        conversation_id: &str,
        source_event_id: &str,
        membership_ids: &[String],
    ) -> StoreResult<Vec<DirectTurn>> {
        let _arrival = self.admit_arrival()?;
        if membership_ids.len() > 100 {
            return Err(anyhow!("mention_limit_exceeded"));
        }
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM prism_wakes WHERE source_event_id=?1)",
                [source_event_id],
                |row| row.get::<_, bool>(0),
            )? {
                return Err(anyhow!("prism_scope_denied"));
            }
            let turns = enqueue_mention_turns_in_transaction(
                &transaction,
                conversation_id,
                source_event_id,
                membership_ids,
            )?;
            transaction.commit()?;
            Ok(turns)
        })
    }

    pub fn direct_turn_for_source(
        &self,
        conversation_id: &str,
        source_event_id: &str,
        membership_id: &str,
    ) -> StoreResult<Option<DirectTurn>> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_identifier(source_event_id, "event_id")?;
        validate_identifier(membership_id, "membership_id")?;
        self.with_connection(|connection| {
            connection
                .query_row(
                    "SELECT id, conversation_id, source_event_id, membership_id, state, ordinal
                     FROM direct_turns
                     WHERE conversation_id=?1 AND source_event_id=?2 AND membership_id=?3",
                    params![conversation_id, source_event_id, membership_id],
                    direct_turn_from_row,
                )
                .optional()
                .map_err(Into::into)
        })
    }

    /// Claim exactly one pending Direct Turn and load all private execution
    /// context inside the same transaction. A second claimant receives None.
    #[doc(hidden)]
    pub fn claim_direct_turn(
        &self,
        turn_id: &str,
    ) -> StoreResult<Option<DirectTurnExecutionContext>> {
        validate_identifier(turn_id, "direct_turn_id")?;
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let target = transaction
                .query_row(
                    "SELECT conversation_id,membership_id FROM direct_turns
                 WHERE id=?1 AND state='pending'
                   AND NOT EXISTS (SELECT 1 FROM prism_wakes WHERE turn_id=?1)",
                    [turn_id],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                )
                .optional()?;
            let Some((room, member)) = target else {
                return Ok(None);
            };
            if !prism_wakes::member_idle(&transaction, &room, &member, None)? {
                return Ok(None);
            }
            let changed = transaction.execute(
                "UPDATE direct_turns SET state='claimed' WHERE id=?1 AND state='pending'",
                params![turn_id],
            )?;
            if changed == 0 {
                transaction.commit()?;
                return Ok(None);
            }
            let context = direct_turn_execution_context(&transaction, turn_id)?;
            transaction.commit()?;
            Ok(Some(context))
        })
    }

    /// Atomically claim the oldest safe-boundary continuation for one
    /// Conversation Membership and reload its current runtime/Profile facts.
    pub fn claim_next_pending_direct_turn(
        &self,
        conversation_id: &str,
        membership_id: &str,
    ) -> StoreResult<Option<DirectTurnExecutionContext>> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_identifier(membership_id, "membership_id")?;
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            prism_wakes::prepare_in(&transaction, conversation_id, membership_id)?;
            if !prism_wakes::member_idle(&transaction, conversation_id, membership_id, None)? {
                transaction.commit()?;
                return Ok(None);
            }
            let turn_id = transaction
                .query_row(
                    "SELECT t.id FROM direct_turns t
                     JOIN events e ON e.id=t.source_event_id
                     JOIN memberships m ON m.id=t.membership_id AND m.status='active'
                     LEFT JOIN prism_wakes w ON w.source_event_id=t.source_event_id
                     WHERE t.conversation_id=?1 AND t.membership_id=?2
                       AND t.state='pending'
                       AND (w.run_id IS NULL OR (w.turn_id=t.id AND w.status='assigned'
                            AND w.assistant_id=t.membership_id AND w.conversation_id=t.conversation_id))
                     ORDER BY e.sequence ASC, t.ordinal ASC, t.id ASC LIMIT 1",
                    params![conversation_id, membership_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            let Some(turn_id) = turn_id else {
                transaction.commit()?;
                return Ok(None);
            };
            let changed = transaction.execute(
                "UPDATE direct_turns SET state='running' WHERE id=?1 AND state='pending'",
                params![turn_id],
            )?;
            if changed != 1 {
                transaction.commit()?;
                return Ok(None);
            }
            let context = direct_turn_execution_context(&transaction, &turn_id)?;
            transaction.commit()?;
            Ok(Some(context))
        })
    }

    pub fn verify_conversation_owner(
        &self,
        conversation_id: &str,
        owner_membership_id: &str,
    ) -> StoreResult<()> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_identifier(owner_membership_id, "membership_id")?;
        self.with_connection(|connection| {
            ensure_conversation(connection, conversation_id)?;
            ensure_local_owner(connection, conversation_id, owner_membership_id)
        })
    }

    /// Authoritative ordered snapshot of pending queued messages for a
    /// conversation, grouped by `source_event_id` in ascending event sequence.
    pub fn queued_messages(&self, conversation_id: &str) -> StoreResult<Vec<QueuedMessageEntry>> {
        validate_identifier(conversation_id, "conversation_id")?;
        self.with_connection(|connection| {
            ensure_conversation(connection, conversation_id)?;
            let mut stmt = connection.prepare(
                "SELECT t.id, t.source_event_id, t.membership_id, p.agent_id,
                        e.thread_root_event_id, e.reply_to_event_id, e.created_at
                 FROM direct_turns t
                 JOIN events e ON e.id=t.source_event_id AND e.conversation_id=t.conversation_id
                 JOIN memberships m ON m.id=t.membership_id
                 JOIN principals p ON p.id=m.principal_id
                 WHERE t.conversation_id=?1
                   AND t.state='pending'
                   AND e.kind='message'
                   AND NOT EXISTS (SELECT 1 FROM prism_wakes w WHERE w.turn_id=t.id)
                 ORDER BY e.sequence ASC, t.ordinal ASC, t.id ASC",
            )?;
            let rows = stmt
                .query_map(params![conversation_id], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            drop(stmt);

            let mut entries: Vec<QueuedMessageEntry> = Vec::new();
            let mut index_by_event: HashMap<String, usize> = HashMap::new();
            for (turn_id, event_id, membership_id, agent_id, thread_root, reply_to, created_at) in
                rows
            {
                if let Some(&idx) = index_by_event.get(&event_id) {
                    let entry = &mut entries[idx];
                    if !entry.turn_ids.contains(&turn_id) {
                        entry.turn_ids.push(turn_id);
                    }
                    if !entry.membership_ids.contains(&membership_id) {
                        entry.membership_ids.push(membership_id);
                    }
                    if let Some(agent) =
                        agent_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
                        && !entry.agent_ids.iter().any(|existing| existing == agent)
                    {
                        entry.agent_ids.push(agent.to_owned());
                    }
                    continue;
                }

                let mut text_stmt = connection.prepare(
                    "SELECT content FROM event_parts
                     WHERE event_id=?1 AND kind='text' AND runtime_cursor IS NULL
                     ORDER BY ordinal ASC",
                )?;
                let text_parts = text_stmt
                    .query_map(params![&event_id], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                drop(text_stmt);
                let image_count: i64 = connection.query_row(
                    "SELECT COUNT(*) FROM event_parts
                     WHERE event_id=?1 AND kind='image' AND runtime_cursor IS NULL",
                    params![&event_id],
                    |r| r.get(0),
                )?;
                let raw_text = text_parts.join("\n");
                let clean_preview = extract_clean_notice_summary(&text_parts);
                let preview = if !clean_preview.is_empty() {
                    clean_preview
                } else if image_count > 0 {
                    format!("{image_count} 张图片")
                } else {
                    String::new()
                };
                let agent_ids = agent_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| vec![s.to_owned()])
                    .unwrap_or_default();
                index_by_event.insert(event_id.clone(), entries.len());
                entries.push(QueuedMessageEntry {
                    queue_id: event_id.clone(),
                    event_id,
                    turn_ids: vec![turn_id],
                    membership_ids: vec![membership_id],
                    agent_ids,
                    preview,
                    text: raw_text,
                    has_images: image_count > 0,
                    thread_root_event_id: thread_root.filter(|s| !s.trim().is_empty()),
                    reply_to_event_id: reply_to.filter(|s| !s.trim().is_empty()),
                    created_at_unix_ms: created_at,
                });
            }
            Ok(entries)
        })
    }

    /// Atomically cancel/recall all pending `direct_turns` for `(conversation_id, event_id)`.
    /// If no turn for `event_id` has already been claimed/dispatched, also removes
    /// the unexecuted user `events` row (without touching unrelated events or
    /// quote-replies) and returns its original text and thread coordinates for recall.
    pub fn cancel_queued_message(
        &self,
        conversation_id: &str,
        owner_membership_id: &str,
        event_id: &str,
    ) -> StoreResult<CancelQueuedOutcome> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_identifier(owner_membership_id, "membership_id")?;
        validate_identifier(event_id, "event_id")?;
        let now = now_ms();
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure_conversation(&transaction, conversation_id)?;
            ensure_local_owner(&transaction, conversation_id, owner_membership_id)?;
            let pending_count: i64 = transaction.query_row(
                "SELECT COUNT(*) FROM direct_turns
                 WHERE conversation_id=?1 AND source_event_id=?2 AND state='pending'",
                params![conversation_id, event_id],
                |row| row.get(0),
            )?;
            if pending_count == 0 {
                transaction.commit()?;
                return Ok(CancelQueuedOutcome::AlreadyDispatched);
            }
            let dispatched_count: i64 = transaction.query_row(
                "SELECT COUNT(*) FROM direct_turns
                 WHERE conversation_id=?1 AND source_event_id=?2 AND state<>'pending'",
                params![conversation_id, event_id],
                |row| row.get(0),
            )?;
            let event_meta: Option<(Option<String>, Option<String>)> = transaction
                .query_row(
                    "SELECT thread_root_event_id, reply_to_event_id
                     FROM events WHERE id=?1 AND conversation_id=?2",
                    params![event_id, conversation_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let mut text_stmt = transaction.prepare(
                "SELECT content FROM event_parts
                 WHERE event_id=?1 AND kind='text' AND runtime_cursor IS NULL
                 ORDER BY ordinal ASC",
            )?;
            let text_parts = text_stmt
                .query_map(params![event_id], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            drop(text_stmt);
            let original_text = text_parts.join("\n");

            transaction.execute(
                "DELETE FROM direct_turns
                 WHERE conversation_id=?1 AND source_event_id=?2 AND state='pending'",
                params![conversation_id, event_id],
            )?;

            if dispatched_count == 0 {
                let has_derived: bool = transaction.query_row(
                    "SELECT EXISTS(
                       SELECT 1 FROM events WHERE conversation_id=?1 AND causation_id=?2
                     )",
                    params![conversation_id, event_id],
                    |row| row.get(0),
                )?;
                let eligible_user_event: bool = transaction.query_row(
                    "SELECT EXISTS(
                       SELECT 1 FROM events e
                       LEFT JOIN memberships m ON m.id=e.author_membership_id
                       LEFT JOIN principals p ON p.id=m.principal_id
                       WHERE e.id=?1 AND e.conversation_id=?2 AND e.kind='message'
                         AND (e.author_membership_id IS NULL OR p.kind='human')
                     )",
                    params![event_id, conversation_id],
                    |row| row.get(0),
                )?;
                if !has_derived && eligible_user_event {
                    transaction.execute(
                        "DELETE FROM event_search WHERE event_id=?1",
                        params![event_id],
                    )?;
                    transaction.execute(
                        "DELETE FROM events WHERE id=?1 AND conversation_id=?2",
                        params![event_id, conversation_id],
                    )?;
                }
            }
            bump_revision(&transaction, conversation_id, now)?;
            transaction.commit()?;
            let (thread_root_event_id, reply_to_event_id) = event_meta.unwrap_or((None, None));
            Ok(CancelQueuedOutcome::Cancelled {
                event_id: event_id.to_owned(),
                text: original_text,
                thread_root_event_id: thread_root_event_id.filter(|s| !s.trim().is_empty()),
                reply_to_event_id: reply_to_event_id.filter(|s| !s.trim().is_empty()),
            })
        })
    }

    /// Consume a single `pending` `direct_turn` row after an immediate steer
    /// has been accepted by the active turn/run. Returns `true` if a pending
    /// row was removed.
    pub fn consume_pending_direct_turn(
        &self,
        conversation_id: &str,
        turn_id: &str,
    ) -> StoreResult<bool> {
        validate_identifier(conversation_id, "conversation_id")?;
        validate_identifier(turn_id, "direct_turn_id")?;
        let now = now_ms();
        self.with_connection(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let deleted = transaction.execute(
                "DELETE FROM direct_turns
                 WHERE conversation_id=?1 AND id=?2 AND state='pending'",
                params![conversation_id, turn_id],
            )?;
            if deleted > 0 {
                bump_revision(&transaction, conversation_id, now)?;
            }
            transaction.commit()?;
            Ok(deleted > 0)
        })
    }
}
