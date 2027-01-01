use super::*;
use std::io::Write;

pub(super) fn output(args: std::fmt::Arguments<'_>) {
    if let Err(error) = writeln!(io::stdout().lock(), "{args}") {
        if error.kind() == io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        let _ = writeln!(io::stderr().lock(), "lico output failed: {error}");
        std::process::exit(1);
    }
}

pub(super) fn print_json(value: &Value) {
    output(format_args!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string())
    ));
}

pub(super) fn print_usage() {
    eprintln!(
        "Usage:\n  lico [--data-home <dir>] [--owner-pid <pid>] <command>\n  lico conversation serve --stdio\n  lico [--cli-path <file>] [--approved-digest <hex>] mcp start\n\nCommands (generated from native admission):"
    );
    for line in lico::ffi::commands::cli_command_help() {
        eprintln!("{line}");
    }
    eprintln!(
        "\nUse `lico commands` for exact option kinds, requirements, constraints, and RPC methods.\nUse --stdin-json true to read one private JSON object from stdin instead of argv.\nCanonical conversation and strategy execution use the durable native host."
    );
}
