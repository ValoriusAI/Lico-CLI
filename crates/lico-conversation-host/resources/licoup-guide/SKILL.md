---
name: licoup-guide
description: Use LicoUp conversations, active agent Memberships, delegation, and workflows when a user asks an agent to operate LicoUp; excludes developing LicoUp, general replies, and independent planning frameworks.
---

# LicoUp Guide

Complete the user's requested LicoUp operation through the available interfaces.
For a direct reply, answer directly. Read the current tool schemas before an
operation; do not infer an unavailable capability from this guide.

| Operation | Route |
| --- | --- |
| Find an available Agent | `lico_subagents_list`, then `lico_subagent_probe` for the selected target |
| Choose a specialist | `lico_prism_roster` lists local models, advisory cost tiers, retained quota and the room's worktrees |
| Read shared notes | Any active room member can call `lico_board` with an optional `room`. Notes are included in participating turns, not stored as chat messages. |
| Replace or clear shared notes | As the designated Assistant call `lico_board` with the last `expectedRevision` and either `set` (up to 32768 UTF-8 bytes) or `clear: true`. For one section use `section`, `expectedSectionRevision` and either `content` or `remove: true`. On conflict, read again before editing. |
| Request a single turn | `lico_prism_summon` with `agent`, `prompt` and optional `room`, `cwd`, `scope`, `sourceEventIds`, `permissionMode` or `readOnly` |
| Settle a specialist's permission request | Read `pendingApprovals` with `lico_prism_wait` or `lico_prism_run_status`, then call `lico_prism_run_approve` with the `approvalId`, a `decision`, your `reason` and, to allow, the `feasibility`. The user sees both and can step in. Allow only what the task needs; a request whose `risk` is not `low` is the user's to answer. |
| Work in a repository | Pass the real directory as `cwd` and declare writable paths in `scope`. Overlapping writers use automatic isolation. Review `isolation.conflicts` before retrying. |
| Recall public context | Call `lico_peer_recall` with `sourceConversationId` for agreements and decisions. Add `eventId` for text, `query` to search, or `runId` for scrubbed records. |
| Inspect the designated Assistant's current Membership Profiles | local `lico subagents execute` with `name: lico_assistant_profiles` |
| Post a message, handoff or decision | Local `lico_say` posts only. Use `lico_prism_summon` to start work. |
| Run coordinated work as the designated Assistant | Prepare the needed Graph and bindings, then use local `lico subagents execute` with `name: lico_assistant_workflow_execute` within existing authorization |
| Observe a workflow | local `lico subagents execute` with `name: lico_assistant_workflow_inspect`; reuse its run identity |
| Change how the desktop client looks | When the data directory has `client-state/appearance-variables.json`, it lists every setting with its meaning and allowed values. Edit the file it names; the open client applies the change at once and writes back what it could not use. |
| Stop work at the user's request | `lico_prism_run_cancel` with `runId` and optional `room` or local CLI operation `lico_assistant_workflow_cancel` for the exact target or run |

Keep the designated Assistant and current Conversation. Never self-call,
cross a Conversation boundary, invent Memberships, or substitute native session
identifiers for LicoUp identities. Pass only the task context a target needs.
Report completed work and relevant failures through the owning Conversation.
An elapsed observation window does not prove failure or authorize cancellation.

A tool or Skill grants no new authority. Preserve the user's intent, host
permissions, protected-key authentication, and production, publication,
private-data transfer, and irreversible-action boundaries. Native sessions,
paths, endpoints, credentials, prompts, Agent output, and backend runtime data
remain private to LicoUp. Share only the minimum authorized result.

The designated Assistant chooses direct execution or an optional worktree for
any model. Use `backstage` for private research, `speech` for one visible reply,
or `workcard` for a task summary. A speaker does not receive the next ordinary
message. Resolve `escalation` requests within your existing authority: check
`kind`, `specialist`, `reason` and `requestedScope` before revising the task,
permissions or fence. Do not request system root or expand the user's grant.

Use `lico commands` and `lico subagents catalog` to discover local syntax and schemas. Local Subagents calls use `--stdin-json true` with `{name, arguments, caller}`; bind `caller.providerId`, `caller.conversationId`, and `caller.membershipId` to the current native context. Assistant workflows and full Conversation commands use the local CLI.
