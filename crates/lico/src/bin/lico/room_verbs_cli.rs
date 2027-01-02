//! Top-level minimal 3-verb CLI (`lico tail`, `lico say`, `lico board`)
//! sharing the exact same `lico_conversation::room_verbs` authority as the
//! 3 MCP tools (`lico_tail`, `lico_say`, `lico_board`).

use anyhow::{Result, anyhow};
use lico_conversation::room_verbs::{
    BoardParams, SayParams, TailParams, parse_decision_options, room_board, room_say, room_tail,
};
use lico_conversation::store::{ConversationStore, DecisionRequest, HandoffCard};

use super::print_json;
use lico_conversation_host::{
    conversation_host,
    domain::client_conversation::say_target,
    platform::{conversation_host_client, conversation_host_transport},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;

pub(super) fn try_dispatch(args: &[String], json_output: bool) -> Option<Result<()>> {
    let verb = args.first()?.as_str();
    if !matches!(verb, "tail" | "say" | "board") {
        return None;
    }
    let rest = &args[1..];
    Some(match verb {
        "tail" => run_tail(rest, json_output),
        "say" => run_say(rest, json_output),
        "board" => run_board(rest, json_output),
        _ => unreachable!(),
    })
}

fn dispatch<P: Serialize, T: DeserializeOwned>(
    action: &str,
    params: &P,
    start_host: bool,
    local: impl FnOnce(&ConversationStore, &P) -> Result<T>,
) -> Result<T> {
    let mut request = serde_json::to_value(params)?;
    request["action"] = json!(action);
    let method = "client.conversation.execute";
    let mut reply = if start_host {
        drop(conversation_host::connect_for_cli(false)?);
        conversation_host_client::execute(method, &request)?
    } else {
        match conversation_host_client::execute_existing(method, &request) {
            Ok(reply) => reply,
            Err(error) if error.is::<conversation_host_client::HostConnectFailed>() => {
                let root = lico_foundation::platform::paths::portable_data_dir()?;
                let _owner = conversation_host_transport::try_acquire_host_owner_lock(&root)?
                    .ok_or(error)?;
                return local(&ConversationStore::open(&root)?, params);
            }
            Err(error) => return Err(error),
        }
    };
    Ok(serde_json::from_value(reply["result"].take())?)
}

fn next_flag_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| anyhow!("missing value for {flag}"))
}

fn run_tail(args: &[String], json_output: bool) -> Result<()> {
    if args
        .first()
        .is_some_and(|a| matches!(a.as_str(), "-h" | "--help" | "help"))
    {
        super::presentation::output(format_args!(
            "Usage: lico tail [--room <id>] [--after <seq>] [--limit <n>] [--blob <digest>] [--json]"
        ));
        return Ok(());
    }
    let mut params = TailParams::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--room" => params.room = Some(next_flag_value(args, &mut i, "--room")?),
            "--after" => {
                let raw = next_flag_value(args, &mut i, "--after")?;
                params.after = Some(raw.parse::<u64>().map_err(|_| anyhow!("invalid --after"))?);
            }
            "--limit" => {
                let raw = next_flag_value(args, &mut i, "--limit")?;
                params.limit = Some(
                    raw.parse::<usize>()
                        .map_err(|_| anyhow!("invalid --limit"))?,
                );
            }
            "--blob" => params.blob = Some(next_flag_value(args, &mut i, "--blob")?),
            "--json" => {}
            other => return Err(anyhow!("unknown tail argument: {other}")),
        }
        i += 1;
    }
    let result = dispatch("room.tail", &params, false, room_tail)?;
    if json_output {
        print_json(&serde_json::to_value(&result)?);
    } else {
        super::presentation::output(format_args!("{}", result.to_plain_text()));
    }
    Ok(())
}

fn run_say(args: &[String], json_output: bool) -> Result<()> {
    if args.is_empty()
        || args
            .first()
            .is_some_and(|a| matches!(a.as_str(), "-h" | "--help" | "help"))
    {
        super::presentation::output(format_args!(
            "Usage: lico say [--room <id>] [<message>] [--agent <id>] [--cwd <dir>] [--model <id>] [--effort <level>] [--posture <workcard|speech|backstage>] [--await] [--no-summon] [--scope <path>...] [--owner <id> --deliverable <text> [--parent <id>] [--block-on-collision]] [--artifact <text>] [--decision-question <q> --option <label[::rationale]>... [--task-id <id>] [--impact <scope>]] [--resolve-task <id> --choice <opt> [--note <text>]] [--json]"
        ));
        return Ok(());
    }
    let mut params = SayParams::default();
    let mut positional = Vec::new();
    let mut owner: Option<String> = None;
    let mut deliverable: Option<String> = None;
    let mut scope: Vec<String> = Vec::new();
    let mut parent_id: Option<String> = None;
    let mut decision_question: Option<String> = None;
    let mut decision_options: Vec<String> = Vec::new();
    let mut task_id: Option<String> = None;
    let mut impact_scope: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--room" => params.room = Some(next_flag_value(args, &mut i, "--room")?),
            "--author" => {
                params.author_membership_id = Some(next_flag_value(args, &mut i, "--author")?)
            }
            "--agent" => params.agent = Some(next_flag_value(args, &mut i, "--agent")?),
            "--cwd" => params.cwd = Some(next_flag_value(args, &mut i, "--cwd")?),
            "--model" => params.model = Some(next_flag_value(args, &mut i, "--model")?),
            "--effort" => {
                params.reasoning_effort = Some(next_flag_value(args, &mut i, "--effort")?)
            }
            "--posture" => params.posture = Some(next_flag_value(args, &mut i, "--posture")?),
            "--await" => params.mode = Some("await".into()),
            "--no-summon" => params.summon = Some(false),
            "--owner" => owner = Some(next_flag_value(args, &mut i, "--owner")?),
            "--scope" => scope.push(next_flag_value(args, &mut i, "--scope")?),
            "--deliverable" => deliverable = Some(next_flag_value(args, &mut i, "--deliverable")?),
            "--parent" => parent_id = Some(next_flag_value(args, &mut i, "--parent")?),
            "--block-on-collision" => params.block_on_collision = true,
            "--artifact" => {
                params.artifact_text = Some(next_flag_value(args, &mut i, "--artifact")?)
            }
            "--artifact-type" => {
                params.artifact_media_type = Some(next_flag_value(args, &mut i, "--artifact-type")?)
            }
            "--decision-question" => {
                decision_question = Some(next_flag_value(args, &mut i, "--decision-question")?)
            }
            "--option" => decision_options.push(next_flag_value(args, &mut i, "--option")?),
            "--task-id" => task_id = Some(next_flag_value(args, &mut i, "--task-id")?),
            "--impact" => impact_scope = Some(next_flag_value(args, &mut i, "--impact")?),
            "--resolve-task" => {
                params.resolve_task_id = Some(next_flag_value(args, &mut i, "--resolve-task")?)
            }
            "--choice" => params.resolve_choice = Some(next_flag_value(args, &mut i, "--choice")?),
            "--note" => params.resolve_note = Some(next_flag_value(args, &mut i, "--note")?),
            "--thread-root" => {
                params.thread_root_event_id = Some(next_flag_value(args, &mut i, "--thread-root")?)
            }
            "--reply-to" => {
                params.reply_to_event_id = Some(next_flag_value(args, &mut i, "--reply-to")?)
            }
            "--notify-main-chat" => params.notify_main_chat = true,
            "--notice-target" => {
                params.thread_notice_target_event_id =
                    Some(next_flag_value(args, &mut i, "--notice-target")?)
            }
            "--notice-summary" => {
                params.thread_notice_summary =
                    Some(next_flag_value(args, &mut i, "--notice-summary")?)
            }
            "--json" => {}
            other if other.starts_with("--") => {
                return Err(anyhow!("unknown say option: {other}"));
            }
            other => positional.push(other.to_owned()),
        }
        i += 1;
    }

    if !positional.is_empty() {
        params.message = Some(positional.join(" "));
    }
    if owner.is_some() || deliverable.is_some() || parent_id.is_some() {
        params.handoff = Some(HandoffCard {
            owner: owner
                .or_else(|| params.agent.clone())
                .unwrap_or_else(|| "unassigned".to_owned()),
            scope,
            deliverable: deliverable
                .or_else(|| params.message.clone())
                .unwrap_or_default(),
            parent_id,
        });
    } else {
        params.scope = scope;
    }
    if let Some(question) = decision_question {
        params.decision_request = Some(DecisionRequest {
            task_id: task_id.unwrap_or_else(|| format!("decision-{}", uuid::Uuid::new_v4())),
            question,
            options: parse_decision_options(&decision_options),
            impact_scope,
        });
    }

    let start_host = say_target(&params).is_some() || params.resolve_task_id.is_some();
    let result = dispatch("room.say", &params, start_host, room_say)?;
    if json_output {
        print_json(&serde_json::to_value(&result)?);
    } else {
        super::presentation::output(format_args!("{}", result.to_plain_text()));
    }
    Ok(())
}

fn run_board(args: &[String], json_output: bool) -> Result<()> {
    if args
        .first()
        .is_some_and(|a| matches!(a.as_str(), "-h" | "--help" | "help"))
    {
        super::presentation::output(format_args!(
            "Usage: lico board [--room <id>] [--set <content>] [--section <key> (--content <text> | --remove)] [--telos <id>] [--release-scope <task-id>] [--json]"
        ));
        return Ok(());
    }
    let mut params = BoardParams::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--room" => params.room = Some(next_flag_value(args, &mut i, "--room")?),
            "--set" => params.set = Some(next_flag_value(args, &mut i, "--set")?),
            "--section" => params.section = Some(next_flag_value(args, &mut i, "--section")?),
            "--content" => params.content = Some(next_flag_value(args, &mut i, "--content")?),
            "--remove" => params.remove = true,
            "--telos" => params.telos_id = Some(next_flag_value(args, &mut i, "--telos")?),
            "--release-scope" => {
                params.release_scope_task_id =
                    Some(next_flag_value(args, &mut i, "--release-scope")?)
            }
            "--expected-revision" => {
                let raw = next_flag_value(args, &mut i, "--expected-revision")?;
                params.expected_revision = Some(
                    raw.parse::<u64>()
                        .map_err(|_| anyhow!("invalid --expected-revision"))?,
                );
            }
            "--json" => {}
            other => return Err(anyhow!("unknown board argument: {other}")),
        }
        i += 1;
    }

    let result = dispatch("room.board", &params, false, room_board)?;
    if json_output {
        print_json(&serde_json::to_value(&result)?);
    } else {
        super::presentation::output(format_args!("{}", result.to_plain_text()));
    }
    Ok(())
}
