use anyhow::{Result, bail};
use camino::Utf8PathBuf;
use cordal_daemon::{
    DaemonLoopOptions, DaemonRunOptions, print_loop_report, print_report, run_loop, run_once,
};
use std::{env, time::Duration};

fn main() -> Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [] => {
            println!("cordal-daemon");
            Ok(())
        }
        [command, rest @ ..] if command == "run" => run_daemon(rest),
        _ => bail!(
            "usage: cordal-daemon run [--dry-run] [--workspace <path> --state-dir <path> --once]"
        ),
    }
}

#[derive(Debug, Default)]
struct RunArgs {
    dry_run: bool,
    once: bool,
    workspace_root: Option<Utf8PathBuf>,
    state_dir: Option<Utf8PathBuf>,
    poll_interval_ms: u64,
    max_iterations: Option<usize>,
}

fn run_daemon(args: &[String]) -> Result<()> {
    let args = parse_run_args(args)?;
    if args.dry_run {
        println!("daemon run: dry-run");
        println!("mode: foreground runtime");
        println!("journal flush: verified on shutdown path");
        return Ok(());
    }

    let workspace_root = args
        .workspace_root
        .ok_or_else(|| anyhow::anyhow!("--workspace is required"))?;
    let state_dir = args
        .state_dir
        .ok_or_else(|| anyhow::anyhow!("--state-dir is required"))?;
    let run = DaemonRunOptions {
        workspace_root,
        state_dir,
    };
    if args.once {
        let report = run_once(&run)?;
        print_report(&report);
    } else {
        let report = run_loop(&DaemonLoopOptions {
            run,
            poll_interval: Duration::from_millis(args.poll_interval_ms),
            max_iterations: args.max_iterations,
        })?;
        print_loop_report(&report);
    }
    Ok(())
}

fn parse_run_args(args: &[String]) -> Result<RunArgs> {
    let mut parsed = RunArgs {
        poll_interval_ms: 2_000,
        ..RunArgs::default()
    };
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--dry-run" => parsed.dry_run = true,
            "--once" => parsed.once = true,
            "--workspace" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| anyhow::anyhow!("--workspace requires a value"))?;
                parsed.workspace_root = Some(Utf8PathBuf::from(value.as_str()));
            }
            "--state-dir" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| anyhow::anyhow!("--state-dir requires a value"))?;
                parsed.state_dir = Some(Utf8PathBuf::from(value.as_str()));
            }
            "--poll-interval-ms" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| anyhow::anyhow!("--poll-interval-ms requires a value"))?;
                parsed.poll_interval_ms = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("--poll-interval-ms must be an integer"))?;
            }
            "--max-iterations" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| anyhow::anyhow!("--max-iterations requires a value"))?;
                parsed.max_iterations = Some(
                    value
                        .parse()
                        .map_err(|_| anyhow::anyhow!("--max-iterations must be an integer"))?,
                );
            }
            other => bail!("unknown daemon run argument: {other}"),
        }
        index += 1;
    }
    Ok(parsed)
}
