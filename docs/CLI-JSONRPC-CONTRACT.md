# Desktop process contract

Launch the installed `lico` executable directly with `--owner-pid <pid> conversation serve --stdio`.
Use `--data-home <dir>` before the command for a dedicated store. Relative paths
resolve against the launch directory. The explicit root takes priority over the
compatibility inputs `LICO_HOME`, `LICOUP_HOME`, `LICOUP_PORTABLE_DIR`, the saved locator and
`~/.lico-up`, in that order. Managed roots cannot change the saved location.
Standalone launches may omit the owner. These are process arguments, not RPC
command options. The same arguments apply to one-shot commands. Automated tests
must use fresh temporary stores (`0700` on Unix), never the default directory. Do not interpolate a shell command. A
missing directory is created privately (0700 on Unix). The process owns host
discovery and startup. Desktop need not start a daemon, run an upgrade, or wait
for either a first response or a store check before rendering its first frame.

## Live client replacement

A client replacement holds the maintenance barrier against competing swaps
and package changes. Conversation turns, Prism jobs and approval replies
continue on the current host. Workflow maintenance restrictions still apply.
On macOS the launcher quits the GUI and exchanges the app bundles. The new
proxy or endpoint command claims the update even if the host has yet to change.

When the executable generation changes, discovery sends the private
`host.drain_when_idle` request to the authenticated owner. A busy owner
returns `{"drainOnIdle":true,"retiring":false}` and keeps that connection open.
Use `agent.conversation.active` and `agent.conversation.attach` with the last
observed `afterCursor` to resume a turn. A host without this method can still
serve requests but cannot promise automatic retirement.

Once turns, specialist work and human decisions have settled, the host
finishes pending replies, checkpoints the WAL and releases ownership.
Clean EOF tells the desktop to reconnect through the installed CLI. If the
owner was already idle, discovery waits for the handoff before forwarding
the first request. An explicit `shutdown` with `host:true` remains a stop
request and should not be sent during replacement.

## Framing and lifetime

Both pipes carry UTF-8 NDJSON: one JSON-RPC 2.0 object per line, flushed
individually. Stderr is diagnostic, not protocol. There are no batches in this
stream profile. Supply an object for `params` (omit it for `{}`). Use a unique
string or integer `id` per outstanding call. Responses preserve its JSON type.
Omit `id` to send a notification; it gets no response, including on method or
parameter failure. An invalid envelope is not a notification.

```jsonl
{"jsonrpc":"2.0","id":1,"method":"state.get","params":{"collection":"settings"}}
{"jsonrpc":"2.0","id":1,"result":{"ok":true,"collection":"settings","document":{"collection":"settings","schemaVersion":"v0.0.1:schema:definition-1","items":[]}}}
{"jsonrpc":"2.0","id":"q","method":"cli.execute","params":{"args":["catalog","list","--params","{\"partitionKey\":\"local\"}","--json"]}}
```

Dispatch on `id` for responses, not arrival order. Exactly one of `result` and
`error` is present. Errors have `{code:number,message:string,data:{code:string,...}}`.
Codes are −32700 (parse), −32600 (request), −32601 (method), −32602 (params),
−32603 (internal), and −32000 (application). When an ID cannot be recovered
the response ID is `null`. Typed domain errors may carry `stage`, `component`,
`retryable`, `recovery` and `presentationArgs` in `data`. Some application
operations return a decision such as `{ok:false,...}` inside **result**; a
successful RPC exchange alone is not evidence that an operation succeeded.

Stream output has no `id`, `result`, `error`, `kind`, or `workflowId`:

```jsonl
{"jsonrpc":"2.0","method":"licoup.stream.event","params":{"requestId":"watch","topic":"catalog","sequence":1,"event":{"observed":false,"uiObservedRevision":-1}}}
```

Route by `params.requestId`. `sequence` starts at 1 for that observer and orders
notifications, not responses. `topic` is `conversation` or `catalog`; `event`
is the owning domain's JSON. The final result/error uses the original request
ID, with no response sequence. Keep reading stdout while sending other calls.
An execution cursor in the event is a durable replay position; the transport
sequence is not. Disconnecting an observer does not cancel its Agent. Frames
are bounded individually (16 MiB); there is no total conversation-size limit.
An oversized event retains its notification, request ID, topic and sequence;
its payload becomes `{"event":"licoup.stream.omitted","code":"event_too_large"}`.
This is a gap, not completion. An oversized terminal result is an RPC error
with `data.code = "response_too_large"`.

## Methods

`?` marks optional fields below. Unless indicated, the result is the
operation's JSON document, not a stdout string or a second transport envelope.
`lico commands --json` returns the installed inventory in `rpc.methods` and
the command schemas in `commands`.

| Method | `params` | `result` or observation |
|---|---|---|
| `cli.execute` | `{args:string[]}` (CLI tokens, no executable or shell) | `{exitCode:0,json:<command result>}` on success; admission/execution failure is an RPC error. |
| `rpc.ping`, `system.ping` | `{}` | `{ok:true,protocol:"jsonrpc-2.0"}` |
| `rpc.cancel`, `$/cancelRequest` | `{id:<original ID>}` on the same connection | `{cancelled:boolean}`; stops a catalog subscription or requests cancellation of an in-flight send. A missing/completed ID is not a successful cancel. |
| `shutdown` | `{host?:boolean}` | `{status:"shutdown",host_stop_requested:boolean}`. Omit `host` for ordinary disconnect; `host:true` asks the shared host to drain. |
| `state.get` | `{collection}` | `{ok,collection,document}`. A missing collection reads as empty; extra document fields survive. |
| `state.set` | `{collection,document:object}` | `{ok,collection,document,activity}`. Replaces the named document; not a merge. |
| `catalog.status` | `{}` | Catalog engine state. |
| `catalog.list` | `{partitionKey}` | `{ok,reasonCode,tools,...}`; revision fields identify the snapshot. |
| `catalog.refresh` | `{partitionKey,sourceRevision,catalogRevision,audienceRevision,tools?:[{name,...}]}` | `{outcome,partitionKey,snapshot?,retained?}` |
| `catalog.invalidate` | `{sourceRevision,catalogRevision,audienceRevision,affectedPartitions?:string[],partitionKey?,reasonCode?}` | `{acceptedPartitionKeys,pendingCount}` |
| `catalog.reconnect` | `{}` | `{reconnectFence,lastKnownAudienceRevision,pendingInvalidationCount}` |
| `catalog.purge` | `{partitionKey?}` | `{removed,partitionKey}` or `{purged:true}` |
| `catalog.observe` | `{partitionKey,subscribe?:boolean}` | `{observed,uiObservedRevision}` once, or with `subscribe:true` the same document as the first notification, then `{changed:true}` when another request changes the catalog in the same host (including one-shot CLI requests). Changes can be coalesced. Re-read the partition. Cancellation completes the subscription with `{cancelled:true}`. |
| `catalog.receipt` | Strings `target,platform,runtime,sourceDigest,negotiatedCapability,opaquePartitionKey,catalogRevision,cacheDigest,cohortOutcome,restartReasonCode`; integers `sourceRevision,audienceRevision,appliedRevision,uiObservedRevision`; boolean `restartOk`; optional `observedAt` | Official client receipt. |
| `client.conversation.execute` | `{action,...actionFields}`; e.g. `{action:"conversation.list",includeArchived:false}` | Conversation application envelope (`ok` plus action `result` or `error`). |
| `strategy.execute` | `{action,...actionFields}`; e.g. `{action:"strategy.definition.list"}` | Strategy service decision for that action. |
| `agent.conversation.open`, `.history`, `.capabilities`, `.cleanup` | `{agent,...adapterFields}`; use the adapter's session identity for history/cleanup | Native open, history, capability or cleanup result respectively. |
| `agent.conversation.send`, `.dispatch` | `{agent,text,sessionId?,conversationId?,membershipId?,...adapterFields}` | Send: progress then final adapter result. Dispatch: `{ok:true,accepted:true,turnHandle,conversationId,membershipId}`; work continues independently. |
| `agent.conversation.stream` | Native stream params, including `agent` and adapter session selector | Conversation notifications then final operation result. |
| `agent.conversation.active` | `{agent?,sessionId?,conversationId?,waitForChangeMs?}` | `{turns:[{turnHandle,conversationId,membershipId,agent,sessionId,turnId,highWater}]}` |
| `agent.conversation.attach` | `{turnHandle,conversationId,afterCursor?}` | Replays public progress after cursor and observes the turn until terminal. |
| `agent.conversation.execution` | `{turnHandle,conversationId,membershipId,afterCursor?}` | Local execution records and readiness notifications, then status/cursor. Private diagnostic content: do not publish or log it. |
| `agent.conversation.execution.detach` | `{turnHandle,conversationId,membershipId,requestId}` | `{detached:boolean}`; identifies the execution observer on **this connection**, not the Agent. |
| `agent.conversation.cancel`, `.steer` | `{turnHandle,conversationId,...}`; steer also supplies the adapter's steering content | Native cancellation or steering decision. |
| `agent.conversation.stop` | Durable stop identity such as `{turnHandle,conversationId}` | Owner's manual stop decision. |
| `agent.conversation.force.preview`, `.force.confirm` | Preview `{scopeId?}`; confirm `{scopeId,confirmationToken,confirmed:boolean}` | Scope candidates or preview; confirmation revalidates scope and reports `status` and `signalled`. |
| `selection.matrix` | `{agent,params?:object}` | `{matrix}` |
| `selection.policy.get`, `.adopt`, `.supersede`, `.revoke` | Get `{}`; adopt/supersede `{revision:{revisionId,provenance,parentRevisionId?,preferences?}}`; revoke `{revisionId}` | `{policy}` with current `revisionName` and binding. |
| `targets.scan` | `{targetIds?:string[],modelCatalogTargetIds?:string[]}` | Native accessible-environment scan. |
| `targets.add` | `{target,label?,kind?,location?,runtimeConnection?}` | Added target result. |
| `gateway.credentials.create`, `.update` | Create `{provider,label,apiKey,leaseDays?}`; update `{credentialId,label?,extendDays?}` | Credential inventory, never the key. Use private pipes. |
| `system.uninstall` | `{preview?,apply?,confirmUninstall?,includePersonalData?,includeCredentials?}` (booleans) | `{ok,mode,scope,entries}` |
| `data.home.status` | `{}` | `{status:"available",previousRootAvailable:boolean,previousRootPath:string|null}`. |
| `data.home.relocate` | `{destinationParent,confirmed:true}` | `{status:"relocated",previousDataHome,dataHome}` |
| `data.home.recover` | `{dataHome,confirmed:true}` | `{status:"recovered"}` |
| `data.home.cleanup` | `{expectedPreviousRootPath,confirmed:true}` | `{status:"previous_root_trashed"}` |

Shortened method names in a row reuse the full prefix of its first name.
`catalogRevision` is a string; source and audience revisions are integers.
The adapter, conversation and strategy action documents remain owned by their
respective application ports. Do not pass a client-selected data root per call.

### Session continuity

Use `client.conversation.execute` with
`{"action":"conversation.continuity.receipt","conversationId":"…"}` or send
that object to `lico conversation execute --stdin-json true --json`.
The read-only result contains the most recent settlement for each membership.
It reports the rotation reason, thresholds, context tokens, state-card revision,
brief and delta byte counts, pre-compaction status and cumulative modified file
count. It excludes prompts, paths and native identifiers.

New sessions receive a frozen operator profile, same-directory or same-repository agreements, active blackboard decisions and
up to five recent sessions. The optional settings field `operatorProfile` is
plain text. Claude Code and Codex use native instruction channels. Other
adapters receive a first-turn `<lico-state-card>` block. Subsequent changes use at most 120
UTF-8 bytes at the end of the request. Both MCP transports expose one read-only
`lico_peer_recall` tool. Supply `sourceConversationId` for `Current` agreements
and blackboard decisions, add `eventId` for finalized public text, or use
a case-sensitive `query` with an optional `limit` (1–50). With `runId`, use
`query` to search a scrubbed run, or `startIndex` and `endIndex` to slice
up to 200 records. A cursor continues the current search or slice.
It requires an active caller and
the same human owner. A blind binding on either side yields `ScopeDenied`.
Revoked sources yield `SourceRevoked`.

| Live five-hour quota used | Cold threshold | Warm threshold | Handoff byte ceiling |
| --- | ---: | ---: | ---: |
| Below 50% or unavailable | 32,000 | 128,000 | 6,000 |
| 50% through 80% without available Luna Reserve | 24,000 | 96,000 | 3,000 |
| Above 80% | 16,000 | 64,000 | 1,500 |

Available Luna Reserve keeps the middle band at normal thresholds. Local cache
expiry estimates are ten minutes for Codex and five minutes for other agents.
A cold swap requires both expiry and the cold threshold. Reaching the warm
threshold also triggers a swap. The previous session is archived only after
successful replacement. The canonical conversation stays open.

At 32,000 tokens below the warm threshold the host stores a deterministic
brief. With a configured `continuityBypassModel` in settings or available
Luna Reserve (`gpt-reserve`), the host can summarize that brief asynchronously
through the authenticated local Lico gateway. Without gateway access the
local brief remains available. Byte ceilings conservatively bound the added
tokens for byte-fallback tokenizers.

### Dynamic Room

Use `client.conversation.execute` with an `action` below, or pass the same
object on stdin to `lico conversation execute --stdin-json true --json`.

- The reserved group `lico-group-default` is named `Prism`. An empty bootstrap
  can adopt the newest populated Prism group on open. Existing messages and
  room activity prevent replacement. Archive resets the reserved group and
  its shared board in place.
- `conversation.message.post` accepts `mentions`, an optional array of objects
  with `agentId` and optional `displayName`, `model` and `reasoningEffort`.
  The message keeps its original text and attachments. Its
  `dynamic-room.user-mentions` metadata records the admitted memberships
  and per-turn selections. `conversation.dispatch.after-post` merges those
  targets with typed mentions, dispatching each once for this message only.
  These choices never update the saved profile or designated Assistant.
  A blank effort leaves the native setting untouched. If a selected member
  is already running, an explicit model or effort waits for the next turn
  boundary rather than being dropped by a text-only steer.
- `conversation.room.capabilities` returns a closed `flr.catalog.v1` document
  at `/result` of the application envelope. The native catalog retains seventeen
  operations for CLI and RPC compatibility. MCP exposes seven Prism operations
  (`roster`, `summon`, `run_status`, `runs_list`, `wait`, `run_cancel` and
  `run_approve`), two target inventory tools, `lico_board` and `lico_peer_recall`.
  Local stdio also exposes `lico_say`. The Assistant authorizes room effects.
- For `summon`, `roster`, `runs.list`, `run.status`, `run.cancel`,
  `run.approve`, `wait` and all three blackboard
  actions, omit `conversationId` to use the caller's bound room or the local
  default group. `room` is an alias. A bound MCP caller cannot switch rooms.
  Only use one spelling of a field per request.
- `lico say '@codex Review the change' --scope src --json` posts a message,
  claims the path and starts an asynchronous workcard in one call. Local MCP
  `lico_say` posts speech, handoffs or decisions only, including messages
  with leading mentions. To dispatch through MCP, use `lico_prism_summon`
  with `{"agent":"codex","prompt":"Review the change","scope":["src"]}`.
  For CLI posts the host selects the explicit `agent`, a recognized handoff owner, or a
  leading mention, in that order. Use `--no-summon` (`summon: false`) to
  post only. Decision requests and resolutions never launch specialists.
  `--await` selects `mode: "await"`. Options `--cwd`, `--model`, `--effort`
  and `--posture` map to `cwd`, `model`, `reasoningEffort` and `posture`.
  A dispatched post includes `eventId`, `runId`, `seatId` and a logical
  `sessionId`. Local MCP callers include Factory (`--caller factory`).
  The CLI starts the host for dispatch. Ordinary `say`, `tail` and `board`
  operations use the running host when available.
- MCP `lico_board` reads the bound room by default. Pass `set` or `clear:true`
  to replace notes, or `section` with `content` or `remove:true` for a patch.
  Both revision checks use the same fields and authorization as the native operations.
- `conversation.room.blackboard.read` returns
  `conversationId`, `content`, `revision`, `updatedByMembershipId`,
  `updatedAtUnixMs` and `sections`. An unwritten board has empty text,
  revision zero, null author and timestamp, and no sections. `sections` is
  ordered by key; each entry has `key` (`[A-Za-z0-9_.:-]{1,128}`), `content`
  (`null` for a tombstone) and `revision`. `conversation.room.blackboard.write`
  accepts `content` (up to 32,768 UTF-8 bytes, no NUL) or `clear:true`, plus
  optional `authorMembershipId` and `expectedRevision`; a whole-board write
  replaces base text and tombstones the live sections.
  `conversation.room.blackboard.patch` takes `key` and
  either `content` or `remove:true` (not both), plus optional
  `expectedSectionRevision` and `expectedRevision` for independent section and
  global compare-and-swap. Success returns the updated board and `ok:true`.
  The rendered board (base text, active section headers and contents) is
  bounded to 32,768 UTF-8 bytes. Oversized writes return
  `blackboard_too_large`; stale global revisions return
  `blackboard_revision_conflict`; stale section revisions return
  `blackboard_section_conflict`. Active MCP members can read only their own
  room. Only its designated Assistant (or a live delegated run patching only
  its own `run:<runId>` section) can write through MCP. The local owner can
  edit directly. Nonblank notes accompany summons and direct turns as
  context, not stored message text.
- `conversation.room.roster` returns local `specialists` and `quotaSnapshots`
  in its `licoup.dynamic-room.roster.v1` result. Each model has `id` and `tier`,
  plus `reasoningEfforts` when available. The default
  reads local settings, vendor caches and retained quota. `refreshModels: true`
  also queries installed OpenCode and Devin model lists (eight seconds per
  target). Empty catalogs stay empty; built-in metadata enriches discovered
  models only. Configuration presence is not evidence of authentication.
- `conversation.subagent.admit` accepts `conversationId`, `callerMembershipId`,
  `agentId`, optional `preferredModel`, `preferredReasoningEffort`,
  `preferredPermissionMode` and absolute `workingDirectory`. It returns the
  existing or new `membershipId`. `conversation.subagent.binding.set` takes
  the conversation and membership IDs plus `runtimeSessionId` or `workingDirectory`.
  Changing directory invalidates the old native session.
- `conversation.room.summon` takes `agentId` (`agent` or `owner`) and `prompt`
  (`message` or `task`). A minimal `lico_prism_summon` call is
  `{"agent":"codex","prompt":"Review the change"}`.
  `cwd` is an alias for `workingDirectory`. A nonempty `scope` path array
  without `sourceEventIds` creates a handoff and uses its event as context.
  Its receipt includes the handoff's `eventId`, `taskId` and any `collisions`.
  An awaited scoped turn also reports its terminal event as `resultEventId`.
  Delegated read-only callers cannot claim paths.
  Optional inputs are `displayName`, `model`, `reasoningEffort`, `timeoutMs`,
  `permissionMode`, `workingDirectory`, `readOnly`, `freshSession`,
  `dryRun`, `sourceEventIds`, `posture` (`workcard` by default, `speech`, or
  `backstage`), `mode` (`await` by default, or `async`), `requestId` (up to
  128 UTF-8 bytes, actor-scoped idempotency), `allowBlocker` (with `verify`)
  and `contextRefs` (up to 16 server-issued context references). Only text
  from events in this conversation is included, in request order.
  For specialists, omitted or zero `timeoutMs`
  selects a 900,000 ms idle window. Incoming protocol frames and stream
  events restart that window. On macOS and Linux a busy compiler or test
  descendant also refreshes the window. Status, list and wait can report
  `activeSubprocess` with PID, name, CPU percentage and elapsed seconds. A silent run returns `prism_idle_timeout` and
  requests cancellation of its identified native turn.
  When `freshSession` is omitted, a busy seat or a change between two
  specified working directories starts an isolated session and preserves
  the original binding. Explicit `false` returns `prism_session_busy` on
  contention. Explicit `true` skips resume and lets a successful writable
  direct turn replace an unchanged idle binding. `readOnly`
  skips writable session reuse. Dry runs exercise admission and record events
  without starting an Agent. `dynamic-room.summon` and
  `dynamic-room.specialist-turn` metadata share a `summonId` and event
  correlation ID. Backstage events contain metadata only. A permission
  prompt or blocked turn produces
  `escalation: {kind, specialist, reason, requestedScope}` in both the result
  and specialist-turn metadata. Only explicitly addressed members and the
  designated Assistant can receive subsequent messages. `mode: "async"`
  returns `{runId, seatId, sessionId}` and records the run durably in
  `prism_runs`. It requires a running persistent host and an active designated
  Assistant, except that the local owner can start work in the default group
  before designating an Assistant. Repeating an identical `requestId` returns the
  stored receipt; a different request with the same `requestId` fails with
  `prism_request_conflict`. Delegated runs propagate `PRISM_RUN_LINEAGE`,
  reject cycles (`prism_lineage_cycle`) and share the root run's remaining
  call allowance (`prism_budget_exhausted`). Governed summons (async mode,
  `verify`, `review`, `dependsOn`, `groupId` or `conversation.room.mcp`) require an already-running
  persistent host and fail with `persistent_conversation_transport_required`
  rather than auto-starting one.
- To limit Prism calls, place `{"prism":{"callBudget":8}}` in
  `<data-home>/client-state/prism.json` (private directory, file mode `0600`
  on Unix). The file is optional and limited to 4096 bytes. Without it, a
  root run gets 32 calls. The value must be an integer from 1 to 4294967295,
  including the root call. An invalid or insecure file blocks new root runs
  with `prism_budget_exhausted`. Changes apply only to new root runs.
  Request fields cannot increase the allowance. The Unix hook shim uses
  only `prism-hook.token` and `prism-hook.sock` in the selected data home's
  private `client-state/conversation-runtime` directory. Pass the same
  `--data-home` to the host and shim when overriding the default.
- `conversation.room.run.status` takes `runId`, plus
  optional `includeTree` and `cursor` (only with `includeTree: true`). It is
  read-only and returns the run identity, state,
  posture, timestamps, optional `eventId`, `failureCode`, `escalation` and
  `capabilities` (`hooks`: `mounted | available | unavailable`,
  `descendants`: `observed | unverified | unsupported`,
  `context`: `bounded | unavailable`,
  `stop`: `native-veto | outer-only | unavailable`), a scrubbed bounded
  `output` only to the authorized run reader, and `nativeTree` when requested.
  While a native permission request is parked, that same Owner or current
  designated Assistant reader also receives `pendingApprovals` and the projected
  state `waiting-approval`. Each entry's `payload` carries an `approvalId`, the
  safe summary, `requestedTools` and `risk`. The host sets `risk` to `low` only
  when every requested tool is one it knows to read files or list and search a
  tree, and to `elevated` otherwise, including when no tool is named.
  The Owner's entries also carry the live `sessionId`, `turnId` and scoped
  callback needed for `agent.conversation.steer`. Resolve one by supplying
  `agent`, `sessionId`, `turnId`, `adapterCallbackTokenRef`, and
  `interactionResponse` (for example, `{"allow":true}`). The Assistant's entries
  leave those out; it answers with `conversation.room.run.approve`. Pending
  tokens are never persisted or exposed to other members.
  Unknown or unauthorized runs fail with `prism_run_not_found` or
  `prism_scope_denied`.
  The same readers receive `approvalDecisions`, the newest 16 settled requests
  of the run, oldest first. Each has `approvalId`, `summary`, `requestedTools`,
  `risk`, `requestedAtUnixMs`, `decidedAtUnixMs`, an `outcome` (`allowed`,
  `denied`, or `withdrawn` for an answer the run ended too soon to use) and
  `by`: `owner`, `assistant` with its `reason` and `feasibility`, or
  `permission-mode` with the `permissionMode` the Owner sent the run out with.
  `conversation.room.runs.list` and `conversation.room.wait` project both fields
  on their runs, and the wait's progress event that settled a request carries
  the same object as `decision`. Decisions live with the serving process and are
  not persisted.
- `conversation.room.run.approve` settles one parked request for the current
  designated Assistant. It takes `conversationId`, `runId`, `approvalId`,
  `decision` (`allow` or `deny`), a `reason` and, for an allow, the
  `feasibility`: how the request can be done safely (each at most 400 UTF-8
  bytes). An allow is accepted only for `risk: low`; anything else fails with
  `prism_approval_owner_required` and stays open for the Owner. A request that is
  gone or already answered fails with `prism_approval_not_found`. The Owner and
  delegated runs are refused with `prism_scope_denied`, so a decision marked
  `by: assistant` always came through this operation.
- Use a real repository directory as `cwd`. A read-only specialist runs in
  place with the provider’s read-only policy. Local interactive processes inherit the native environment and defense shims. Inbound cloud processes retain OS confinement. Writable workcards claim `scope` (default `["."]`)
  until settlement, cancellation or recovery. A single writer or disjoint writers
  run in place after a LayerFS baseline snapshot. Overlapping writers in the
  same room queue in async mode with `onScopeConflict` set to `auto` (default)
  or `queue`. Use `reject` for `write_scope_collision` or `overlay` to request
  parallel work in one of two reusable LayerFS slots. Publication merges the
  baseline, edited files and checkout. A conflict leaves the checkout unchanged
  and returns a receipt handle in `isolation.blob`.
- A recorded write returns `opId` in the turn result and `isolation.opId`.
  Send `{"action":"conversation.workspace.undo","conversationId":"…","opId":"…"}`
  through either interface. Optional `workingDirectory` defaults to the primary
  conversation directory. An inverse three-way merge preserves unrelated edits.
  Success returns `{opId,tree,undone:true}`. Unknown operations or operations from
  another conversation return `workspace_undo_not_found`. A divergent edit,
  repeated undo, busy or mismatched workspace returns `workspace_undo_conflict`.
- Workcard governance reloads `client-state/governance/runtime-rules.json`
  or `runtime-rules.toml` from the data home, preferring JSON. Scope is the
  LayerFS workspace key, or the conversation ID without a directory. Advice
  appears in the next repair or author prompt. Auxiliary reviews run separately
  in read-only mode. Escalations create a suspended decision card resolved by
  `decision.resolve`. Explicitly dismiss an adaptive rule with
  `{"action":"conversation.governance.override","ruleId":"…"}`. Supply
  `ruleScope` for a workspace-specific rule. Pinned rules remain active.
- `dependsOn` takes up to 16 run IDs in this room. Unfinished dependencies
  require async mode. A deferred run starts after all upstream runs complete,
  with their result events in context. Cycles fail with `prism_dependency_cycle`.
  A failed dependency cancels downstream runs with `prism_dependency_failed`.
  `groupId` (up to 128 UTF-8 bytes) coalesces assistant notifications and
  filters both `conversation.room.runs.list` and `conversation.room.wait`.
  Wait intersects `groupId` with `runIds`. Either filter defaults
  `waitAllSettled` to true. Set it to false for progress. The maximum
  `timeoutMs` is 1,800,000.
- Agents may be named directly or selected by `role:primary`,
  `role:auxiliary` or `role:reviewer`. `routeReceipt` reports the selected
  agent, model, five-hour usage and routing hops. `pinAgent` prevents failover.
- Writable workcards default to `verify: "auto"` for Cargo, npm or Dart.
  Use false or `"none"` to skip, or supply a trusted command string or argv
  array. The host runs the program directly with its environment. Failed checks
  allow up to two repairs in the existing session. Repeated diagnostics stop
  repairs. `review: true` or `"required"` asks a different agent for one
  read-only review. A dispute suspends the run and returns `decisionTaskId`.
- `conversation.room.context.search` and `conversation.room.context.slice`
  are read-only (`effect: false`) and take `conversationId`, `runId`, optional
  `nodeId`, `kinds` (nonempty unique subset of `user`, `assistant`,
  `tool-call`, `tool-result`), `maxBytes` (1,024–32,768; default 16,384) and a
  scoped `cursor`. Search requires a case-sensitive literal `query` (1–256
  bytes) and optional `limit` (1–50; default 10). Slice uses a zero-based
  half-open `[startIndex, endIndex)` range over the authorized canonical
  record vector before kind filtering (default start `0`, end `start + 50`,
  max span 200); `cursor` is mutually exclusive with explicit indices. Both
  operate only on the authorized run window, scrub credentials and private
  identifiers before matching or pagination, bound serialized UTF-8 output
  including escaping and continuation metadata to `maxBytes`, and fail with
  `prism_context_unavailable`, `prism_context_budget`,
  `prism_cursor_stale` or `prism_scope_denied` when the window cannot be
  authorized.

### Watching a turn without owning its lifetime

Use the `turnHandle`, `conversationId` and `membershipId` from an admitted
dispatch (or from `agent.conversation.active`). For public progress, call
`agent.conversation.attach` with the first two and `afterCursor`. For private
execution details, call `agent.conversation.execution` with all three and
`afterCursor`. A notification's `params.event.event` distinguishes
`agent.execution.record` from `agent.execution.ready`. A record includes
`cursor`, `partIndex`, `partCount` and `record:{id,kind,timestamp,cursor,rawText}`.
Advance the replay cursor only after consuming every part of the record.

To close just this observer, send `agent.conversation.execution.detach` with
the same three identities and `requestId` equal to the execution request ID
(as the original JSON value, not a quoted serialization). Expect two responses
in either order: `{detached:true}` for the detach request and the final
execution result for the original observer. That result contains `turnHandle`,
`conversationId`, `membershipId`, `cursor`, `status`, `terminalPayloadAvailable`,
`observationAvailable`, and on detach, `detached:true`. Detach does not stop the
turn. For an explicit stop, use `agent.conversation.cancel` with the turn scope,
or `rpc.cancel` with the in-flight `send` ID on its originating connection.

### Local session standby and launch policy

Use `agent.conversation.open` or `lico agent conversation open --stdin-json true --json`
with `{"agent":"claude-code","standby":true}` or `{"agent":"codex","standby":true}`.
The host opens pipes and completes the local initialization handshake. It sends
no user, thread, quota or turn request until a matching new-session send.
The standby belongs to this host process. Reuse the same stdio host and launch
settings for the first send. An unused pipe expires after 60 seconds or closes
on an open request with `standby:false`. A one-shot CLI process cannot share
its pipe with a later process. Claude Code and ACP each retain at most eight
transports and evict the least recently completed idle turn on demand.
Resume by supplying the saved native session identifier.

Local and Prism launches read `commandDefensePolicy` from `config.json` in the
selected data home. For example, `{"commandDefensePolicy":{"requireTrashForDeletes":false}}`
relaxes the low-risk delete preference. Runtime high-risk rules stay active.
The runner installs workspace hooks and prepends protected shims to child PATH.
Extension wakeups use strict inbound screening and reject full access.

## CLI and exclusive operations

```sh
lico state get --collection settings --json
lico state set --collection settings --document '{"items":[]}' --json
lico state set --collection settings --stdin --json < document.json
lico catalog list --params '{"partitionKey":"local"}' --json
lico conversation execute --params '{"action":"conversation.list"}' --json
lico rpc call agent.conversation.active --stdin-json true < params.json
```

`--params` and `--input-json` supply the existing structured JSON input;
`--stdin-json true` reads one object from stdin. Positional state commands
remain available. `rpc call` emits NDJSON (including progress); ordinary
one-shot result commands return the JSON document. `cli.execute` covers JSON
commands, including target, device, skill, gateway and backup operations. Do
not embed external stdin markers, raw secret output (`gateway client-token`),
or another stream server in it. Use the named method for streamed sends or
credential input. Never put secrets on a process command line.

For `data.home.relocate/recover/cleanup` or `cli.execute` with `backup export`
or `backup import`, use a **separate** child with `argv = ["serve","--stdio",
"--exclusive-data-home"]`. Close other bridge connections before requesting
exclusive access. Send one request and close stdin. Use the normal child for
`data.home.status`. An environment-managed root cannot be relocated by changing
the saved locator.

## Uninstall inventory and receipt

Run `lico system uninstall --preview --json` to inspect the installation.
Omitting both mode flags also previews. Each entry shows the existing path,
logical file bytes, category, `defaultSelected`, `selected` and status.
Symlinks count as links. A mixed legacy directory contributes zero additional
bytes and is removed only when empty. Treat paths in this local report as private.

| Category | Default | Scope |
| --- | --- | --- |
| `application` | selected | System and per-user macOS bundles and local CLI launchers |
| `legacy_residue` | selected | LicoUp bundles, old caches, runtime files and launch agents |
| `caches_and_runtime` | selected | Logs, host endpoints, pidfiles and build scratch |
| `personal_conversations` | preserved | History, Telostate, rooms, workspaces and saved location |
| `credentials_and_custody` | preserved | Vault files, MCP tokens and inventoried gateway credentials |

Use `lico system uninstall --apply --confirm-uninstall --json` for the default
selection. Add `--include-personal-data` or `--include-credentials` independently.
The default or saved data home selects machine scope. An explicit data-home
argument or environment override confines removal to that root. Only machine
scope requests OS credential removal through the gateway vault. Authorization
may be required. Uninventoried OS secrets and unrecognized files are left alone.

For a read-only RPC client, start `lico serve --stdio --exclusive-data-home`
and send one `system.uninstall` request with an ID and empty params. A running
host can also answer previews. Apply requires the separate exclusive process
with both `apply` and `confirmUninstall` set to true. Close other clients first.
The process stops the authenticated host, verifies ownership has been released,
and rescans before removal. It accepts no caller-supplied paths. Check `ok`
and each entry's status for partial failures or nonempty legacy directories.

## Retained usage reports

`agent-usage report` without `--agent` selects retained multi-agent scans
before applying `--limit`. If none are retained, it returns the available
single-agent or empty reports. `--agent` keeps the agent-specific view.
The portable ledger is under `client-state`; both scans and reports use its
own model registry when present, otherwise the sibling
`model-registry/catalog.json` in the same data home.

Both `agent-usage scan` and `agent-usage report` project each day's
`rawModelUsage` onto stable `modelTokenUsage` keys. Group by key, not
`displayName`. Historical identities and source-specific selector rules do
not populate live model pickers. Each model's `variants` keys join observed
effort, speed, context window and optional `fusion:<sidekick>` in that order
with `+`, omitting absent parts (for example `xhigh+fast` or `high+1m`).
Sum those buckets and `unattributedVariantUsage` to recover each counter.
Cached input is already included in prompt tokens. Unknown model names
retain their suffixes; floating routes stay in `Others`.

## Resource samples and update replacement

`resource-usage scan [--state-root <path>] [--client-pid <pid>]
[--targets-json <array>] --json` samples the host, client and Agents in one
pass. Over stdio use the same tokens with `cli.execute`:

```jsonl
{"jsonrpc":"2.0","id":"usage","method":"cli.execute","params":{"args":["resource-usage","scan","--client-pid","4242","--targets-json","[{\"target\":\"codex\",\"label\":\"Codex\"}]","--json"]}}
```

The command document (`result.json` over RPC) has `ok`, `schemaVersion:1`,
`generatedAt`, `host:{totalMemoryBytes:number|null}`, `client`, `agents`, and
`summary`. `client` is null for a missing or unspecified process; otherwise
it has `pid`, `name`, `rssBytes` and, when available, cumulative
`diskReadBytes` and `diskWriteBytes`. Agent summary totals exclude the separate
client sample. An explicit candidate list, even `[]`, skips rediscovery.
Without `clientPid` or `--client-pid`, only a live scan uses `--owner-pid` when set.

For `update apply`, pass `--gui-pid <pid>` to identify the client to wait for.
The same option is admitted through `cli.execute`; otherwise the updater uses
`--owner-pid`, then its parent. A candidate claims its receipt on normal
startup only after replacement; a rejected candidate leaves restoration to
the launcher.

## Signed updates

`update.status`, `update.check`, `update.download`, `update.verify`, and `update.apply`
mirror `lico update <action> --json`. Use camelCase CLI option names in RPC
params. Status and verify accept an optional absolute `dataRoot`; live apply
requires it. Without a track override the target is stable. `update.check`
accepts `force: true` (`--force`) to discard the GitHub release cache.

By default, the active receipt and release cache live under
`client-update/state` in the selected LicoUp data home. Downloads use
`client-update/staging` there. `stateRoot` (`--state-root`) replaces the
state directory and, unless `stagingRoot` (`--staging-root`) is also given,
places downloads in `client-update-staging` below that override. `dataRoot`
identifies the installation's live data for maintenance admission, not a
download location. On macOS the replacement bundle is expanded under that
live root and must be on the same volume as the installed application.

`cli.selfUpdate` mirrors `lico self-update [--check] [--force] [--repo owner/name]
[--manifest-path FILE] --json`.
Both operate on the running standalone `lico`, never a desktop-managed
bundle (`ok: false`, `error.code: desktop_managed`). `check` validates the signed
metadata and advances the local anti-replay checkpoint without downloading or
installing an executable. `force` requests fresh upstream metadata; it never
overrides signatures, expiry, sequence, version precedence, or release track.
An installed stable version cannot select a prerelease. A prerelease can move
to a newer prerelease or a newer stable version. Windows supports `--check`;
standalone live install returns `ok: false`, `error.code:
self_update_install_unsupported` before any fetch or install and must be done
manually. An omitted RPC id is a notification; an empty string is a request id
and receives one reply.

The default source is the latest `ValoriusAI/Lico-CLI` release's
`licoup-update-manifest.json`. This is a required release asset, generated
from the final archives using the [release signer](../README.md#release-archives).
The manifest contains `schemaVersion:
"licoup-cli-update-1"`, a positive integer `sequence`, RFC3339 `expiresAt`,
semver `version`, `artifacts`, and `signatures`. Each artifact has `targetId`
(Rust triple), `fileName` (`licoup-<version>-<targetId>.tar.gz`), byte `size`,
and hex `sha256`. Archives live in the `v<version>` release, or beside an
explicit local manifest. The supported tar members are the regular `lico`
(`lico.exe` on Windows) and optional packager `contract.json`.

Both trusted roles sign sorted-key compact UTF-8 JSON excluding the top-level
`signatures` field. Entries carry `keyId`, `algorithm: "Ed25519"` and base64
`signature`. Only the keys compiled into the CLI are trusted. Requests cannot override them or redirect the installation’s replay checkpoint. The trusted keys document names `offlineRootKeyId`
and `onlineSigningKeyId` and maps IDs to base64 public keys in `keys`. The two
roles must use different key material. Reusing a sequence is allowed only for
the same signed content, so install after check remains possible. The installation owns its lock and checkpoint in `.licoup-self-update` next to the executable; check therefore also needs write access there. The installed executable’s version is read under the installation lock.
