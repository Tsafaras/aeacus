//! The repository's own commands:
//! - `cargo xtask doctor`: checks the tools and setup the checks of
//!   docs/src/working-on-it.md need.
//! - `cargo xtask init`: makes `demo/.env` from `demo/.env.example`, keeping the values it has.
//! - `cargo xtask dev [--stop]`: the demo's services and its site, up or down.
//! - `cargo xtask docs`: builds the documentation site into `target/site`.
//! - `cargo xtask release`: bumps the version from the commits since the last tag (git-cliff),
//!   commits and tags. Pushing is left to you.

use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::Duration;
use std::{env, fs};

use anstream::{eprintln, println};
use anstyle::{AnsiColor, Style};
use clap::builder::Styles;
use clap::{Parser, Subcommand};

// One palette, cargo's, for clap's help and for what the commands print.
const OK: Style = AnsiColor::Green.on_default().bold();
const WARN: Style = AnsiColor::Yellow.on_default().bold();
const ERROR: Style = AnsiColor::Red.on_default().bold();
const LITERAL: Style = AnsiColor::Cyan.on_default().bold();
const STYLES: Styles = Styles::styled()
    .header(OK)
    .usage(OK)
    .literal(LITERAL)
    .placeholder(AnsiColor::Cyan.on_default())
    .error(ERROR)
    .valid(LITERAL)
    .invalid(WARN);

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
const DEMO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../demo");
const MANIFEST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.toml");

#[derive(Parser)]
#[command(bin_name = "cargo xtask", about = "The repository's own commands", styles = STYLES)]
struct Cli {
    #[command(subcommand)]
    command: Task,
}

#[derive(Subcommand)]
enum Task {
    /// Check the tools and git hooks the checks of docs/src/working-on-it.md need
    Doctor {
        /// Show every check, not only those with an issue
        #[arg(short, long)]
        verbose: bool,
    },
    /// Make demo/.env from demo/.env.example, keeping the values it already has
    Init,
    /// Bring up what the demo needs (its services, its .env, the site), or take the services down
    Dev {
        /// Take the services down and remove their data
        #[arg(long)]
        stop: bool,
    },
    /// Build the documentation site (the book, the crate's reference, openapi.json) into target/site
    Docs,
    /// Bump the version with git-cliff, commit and tag
    Release,
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Task::Doctor { verbose } => doctor(verbose),
        Task::Init => init(),
        Task::Dev { stop } => dev(stop),
        Task::Docs => docs(),
        Task::Release => release(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{ERROR}error:{ERROR:#} {e}");
            ExitCode::FAILURE
        }
    }
}

/// How a check came out, in the order of how bad it is.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Status {
    Ok,
    Warning,
    Missing,
}

impl Status {
    fn style(self) -> Style {
        match self {
            Status::Ok => OK,
            Status::Warning => WARN,
            Status::Missing => ERROR,
        }
    }

    fn mark(self) -> char {
        match self {
            Status::Ok => '✓',
            Status::Warning => '!',
            Status::Missing => '✗',
        }
    }
}

/// One line under a category, and what to do when it isn't ok.
struct Check {
    status: Status,
    text: String,
    fix: Option<String>,
}

fn doctor(verbose: bool) -> Result<(), String> {
    // (what, command that succeeds when it's there and prints its version, how to get it)
    let tools: [(&str, &[&str], &str); 5] = [
        (
            "prek",
            &["prek", "--version"],
            "brew install prek` or `cargo install --locked prek",
        ),
        (
            "git-cliff",
            &["git-cliff", "--version"],
            "brew install git-cliff` or `cargo install git-cliff",
        ),
        (
            "cargo-deny",
            &["cargo", "deny", "--version"],
            "cargo install cargo-deny",
        ),
        (
            "cargo-llvm-cov",
            &["cargo", "llvm-cov", "--version"],
            "cargo install cargo-llvm-cov",
        ),
        (
            "mdbook",
            &["mdbook", "--version"],
            "brew install mdbook` or `cargo install --locked mdbook",
        ),
    ];
    let tools = tools
        .into_iter()
        .map(|(name, command, fix)| match run(command[0], &command[1..]) {
            Ok(version) => Check {
                status: Status::Ok,
                text: version.lines().next().unwrap_or(name).to_string(),
                fix: None,
            },
            Err(_) => Check {
                status: Status::Missing,
                text: format!("{name} is not installed"),
                fix: Some(format!("Run `{fix}`")),
            },
        })
        .collect();
    let hooks = ["pre-commit", "commit-msg", "pre-push"]
        .into_iter()
        .map(|hook| {
            let installed = run("git", &["rev-parse", "--git-path", &format!("hooks/{hook}")])
                .is_ok_and(|path| Path::new(ROOT).join(path).is_file());
            match installed {
                true => Check {
                    status: Status::Ok,
                    text: format!("{hook} is installed"),
                    fix: None,
                },
                false => Check {
                    status: Status::Missing,
                    text: format!("{hook} is not installed"),
                    fix: Some("Run `prek install`".into()),
                },
            }
        })
        .collect();
    // A warning, not an error: the API's tests pass without running when no server answers
    // (docs/src/working-on-it.md). Under cargo the variable is set, to the repository's own server
    // (compose.yaml), unless the environment says otherwise (.cargo/config.toml).
    let url = env::var("AUTH_TEST_DATABASE_URL").unwrap_or_default();
    let database = vec![match address(&url) {
        Some(at) if answers(&at) => Check {
            status: Status::Ok,
            text: format!("a server answers at {at}"),
            fix: None,
        },
        at => Check {
            status: Status::Warning,
            text: format!(
                "no server answers at {}: the API's tests will not run on PostgreSQL",
                at.as_deref().unwrap_or("AUTH_TEST_DATABASE_URL, which names no host")
            ),
            fix: Some(
                "Run `docker compose up --detach --wait`, or name another server: docs/src/working-on-it.md".into(),
            ),
        },
    }];
    let categories: [(&str, Vec<Check>); 3] = [
        ("Tools", tools),
        ("Git hooks (prek)", hooks),
        ("Test database", database),
    ];

    println!("Doctor summary (to see all details, run cargo xtask doctor -v):");
    let mut issues = 0;
    let mut worst = Status::Ok;
    for (title, checks) in &categories {
        let status = checks.iter().map(|c| c.status).max().unwrap_or(Status::Ok);
        worst = worst.max(status);
        issues += usize::from(status != Status::Ok);
        let (style, mark) = (status.style(), status.mark());
        println!("{style}[{mark}]{style:#} {title}");
        for check in checks.iter().filter(|c| verbose || c.status != Status::Ok) {
            let (style, mark) = (check.status.style(), check.status.mark());
            println!("    {style}{mark}{style:#} {}", check.text);
            if let Some(fix) = &check.fix {
                println!("      {fix}");
            }
        }
    }
    println!();
    let plural = if issues == 1 { "category" } else { "categories" };
    match worst {
        Status::Ok => {
            println!("{OK}•{OK:#} No issues found!");
            Ok(())
        }
        Status::Warning => {
            println!("{WARN}!{WARN:#} Doctor found issues in {issues} {plural}.");
            Ok(())
        }
        Status::Missing => Err(format!("doctor found issues in {issues} {plural}")),
    }
}

/// The host and port a database's URL names, 5432 if it names no port: without the user and the password,
/// since it is shown.
fn address(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("://")?;
    let server = rest.split(['/', '?']).next()?;
    let host = server.rsplit_once('@').map_or(server, |(_, host)| host);
    // An IPv6 address has colons of its own, inside its brackets.
    let has_port = host.rsplit_once(':').is_some_and(|(_, port)| !port.ends_with(']'));
    match host {
        "" => None,
        _ if has_port => Some(host.to_owned()),
        _ => Some(format!("{host}:5432")),
    }
}

/// Whether something listens there. It is not asked who it is, nor signed in to.
fn answers(at: &str) -> bool {
    let within = Duration::from_secs(2);
    at.to_socket_addrs()
        .is_ok_and(|mut all| all.any(|at| TcpStream::connect_timeout(&at, within).is_ok()))
}

fn init() -> Result<(), String> {
    let read = |name: &str| fs::read_to_string(format!("{DEMO}/{name}"));
    let example = read(".env.example").map_err(|e| format!("demo/.env.example: {e}"))?;
    // No .env yet is no old values.
    let old = read(".env").unwrap_or_default();
    fs::write(format!("{DEMO}/.env"), merged(&example, &old)).map_err(|e| format!("demo/.env: {e}"))?;
    println!("{OK}wrote{OK:#} demo/.env");
    Ok(())
}

/// `.env.example` with the values `.env` already has for its names, never written over; what only
/// `.env` has goes after it. The old file's comments are not kept.
fn merged(example: &str, old: &str) -> String {
    let pair = |line: &str| {
        let (name, value) = line.split_once('=')?;
        let name = name.trim();
        (!name.is_empty() && !name.starts_with('#')).then(|| (name.to_owned(), value.to_owned()))
    };
    let mut kept: Vec<(String, String)> = old.lines().filter_map(pair).collect();
    let mut out = String::new();
    for line in example.lines() {
        let held = pair(line).and_then(|(name, _)| {
            let at = kept.iter().position(|(old, _)| *old == name)?;
            Some(kept.remove(at))
        });
        match held {
            Some((name, value)) => out.push_str(&format!("{name}={value}\n")),
            None => out.push_str(&format!("{line}\n")),
        }
    }
    if !kept.is_empty() {
        out.push_str("\n# Not in .env.example.\n");
        for (name, value) in kept {
            out.push_str(&format!("{name}={value}\n"));
        }
    }
    out
}

fn dev(stop: bool) -> Result<(), String> {
    if stop {
        return show("docker", &["compose", "down", "--volumes"]);
    }
    if !Path::new(&format!("{DEMO}/.env")).exists() {
        init()?;
    }
    show("docker", &["compose", "up", "--detach", "--wait"])?;
    println!("{OK}up{OK:#}: PostgreSQL, and Mailpit at http://localhost:58025; stop them with: cargo xtask dev --stop");
    // The site, rebuilt on change, until Ctrl-C. The services stay up for the next run.
    show("cargo", &["leptos", "watch"])
}

/// Runs a command in `demo/`, its output shown as it comes.
fn show(program: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new(program)
        .args(args)
        .current_dir(DEMO)
        .status()
        .map_err(|e| format!("{program}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{program} {}: {status}", args.join(" ")))
    }
}

/// One site of three parts: the book at its root, the crate's reference under `api/`, and
/// `openapi.json`. The book links to the other two by these paths (`docs/src/reference.md`).
fn docs() -> Result<(), String> {
    let site = format!("{ROOT}/target/site");
    // The book first: mdbook empties the folder it builds into.
    run("mdbook", &["build", "docs", "--dest-dir", &site])?;
    run("cargo", &["doc", "--package", "aeacus", "--all-features", "--no-deps"])?;
    run("cp", &["-R", "target/doc", &format!("{site}/api")])?;
    fs::copy(format!("{ROOT}/openapi.json"), format!("{site}/openapi.json")).map_err(|e| e.to_string())?;
    println!("{OK}built{OK:#} target/site");
    println!("open target/site/index.html, or serve it at http://localhost:8000 with:");
    println!("    python3 -m http.server --directory target/site");
    Ok(())
}

fn release() -> Result<(), String> {
    if !run("git", &["status", "--porcelain"])?.is_empty() {
        return Err("the working tree is not clean".into());
    }
    let version = run("git", &["cliff", "--bumped-version"])?;
    // git-cliff gives back the last tag when nothing since it bumps the version.
    if !run("git", &["tag", "--list", &version])?.is_empty() {
        return Err(format!("nothing to release since {version}"));
    }

    let manifest = fs::read_to_string(MANIFEST).map_err(|e| e.to_string())?;
    let old = manifest
        .lines()
        .find(|l| l.starts_with("version = "))
        .ok_or("no version in Cargo.toml")?;
    let manifest = manifest.replacen(old, &format!("version = \"{version}\""), 1);
    fs::write(MANIFEST, manifest).map_err(|e| e.to_string())?;

    run("cargo", &["update", "--offline", "--package", "aeacus"])?;
    run("git", &["add", "Cargo.toml", "Cargo.lock"])?;
    run("git", &["commit", "--message", &format!("chore(release): {version}")])?;
    run("git", &["tag", "--annotate", &version, "--message", &version])?;
    println!("{OK}released {version}{OK:#}; publish it with: git push --follow-tags");
    Ok(())
}

/// Runs a command from the repository's root, giving back its trimmed stdout.
fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .current_dir(ROOT)
        // `cargo run` sets it for xtask, and a commit's hooks would inherit it: cargo-machete then
        // takes itself for no cargo subcommand, and its argument `machete` for a path.
        .env_remove("CARGO_PKG_NAME")
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(test)]
#[path = "tests/main.rs"]
mod tests;
