//! The repository's own commands:
//! - `cargo xtask doctor`: checks the tools and setup the checks of
//!   docs/src/working-on-it.md need.
//! - `cargo xtask init`: makes `demo/.env` from `demo/.env.example`, keeping the values it has.
//! - `cargo xtask dev [--stop]`: the demo's services and its site, up or down.
//! - `cargo xtask docs`: builds the documentation site into `target/site`.
//! - `cargo xtask floors`: builds and tests the crate on the lowest versions it says it works with.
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
const FLOORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/floors");
/// The `oldest` server of compose.yaml.
const OLDEST: &str = "postgresql://aeacus:aeacus@127.0.0.1:26741/postgres";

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
    /// Build and test the crate on the lowest Rust, PostgreSQL and dependencies it says it works with
    Floors,
    /// Bump the version with git-cliff, commit and tag
    Release,
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Task::Doctor { verbose } => doctor(verbose),
        Task::Init => init(),
        Task::Dev { stop } => dev(stop),
        Task::Docs => docs(),
        Task::Floors => floors(),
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
    let hooks = ["pre-commit", "commit-msg"]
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
        return show(DEMO, "docker", &["compose", "down", "--volumes"]);
    }
    if !Path::new(&format!("{DEMO}/.env")).exists() {
        init()?;
    }
    show(DEMO, "docker", &["compose", "up", "--detach", "--wait"])?;
    println!("{OK}up{OK:#}: PostgreSQL, and Mailpit at http://localhost:58025; stop them with: cargo xtask dev --stop");
    // The site, rebuilt on change, until Ctrl-C. The services stay up for the next run.
    show(DEMO, "cargo", &["leptos", "watch"])
}

/// Runs a command in a folder, its output shown as it comes.
fn show(folder: &str, program: &str, args: &[&str]) -> Result<(), String> {
    shown(Command::new(program).args(args).current_dir(folder))
}

fn shown(command: &mut Command) -> Result<(), String> {
    let status = command.status();
    let args: Vec<_> = command.get_args().map(|arg| arg.to_string_lossy()).collect();
    let said = format!("{} {}", command.get_program().display(), args.join(" "));
    match status {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("{said}: {status}")),
        Err(e) => Err(format!("{said}: {e}")),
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

/// The lowest end of what the crate says it works with (docs/src/versions.md), all of it at once: the Rust of
/// `rust-version`, compose.yaml's oldest PostgreSQL, and each dependency at the lowest version `Cargo.toml`
/// allows. On a copy, so the lock stays at the newest, and on stable Rust: cargo's own way to it is nightly's.
fn floors() -> Result<(), String> {
    let mut manifest: toml::Table = fs::read_to_string(MANIFEST)
        .map_err(|e| e.to_string())?
        .parse()
        .map_err(|e| format!("Cargo.toml: {e}"))?;
    let rust = manifest["package"]["rust-version"]
        .as_str()
        .ok_or("no rust-version in Cargo.toml")?;
    // `1.94` is any 1.94, so its first.
    let rust = format!("{rust}.0");
    at_lowest(&mut manifest)?;
    // Alone in its workspace: the other members ask for newer versions of what the crate depends on.
    manifest.insert("workspace".into(), toml::Table::new().into());
    let copy = format!("{FLOORS}/source");
    copy_to(&copy)?;
    fs::write(format!("{copy}/Cargo.toml"), manifest.to_string()).map_err(|e| e.to_string())?;
    // A lock of its own: some crates only move together, which a lock at the newest does not let them.
    fs::remove_file(format!("{copy}/Cargo.lock")).map_err(|e| e.to_string())?;
    run_in(&copy, "cargo", &["generate-lockfile"])?;
    println!("{OK}set{OK:#} each dependency to its lowest version, on Rust {rust}");

    show(ROOT, "docker", &["compose", "up", "--detach", "--wait", "oldest"])?;
    let result = check(&copy, &rust, &manifest);
    show(
        ROOT,
        "docker",
        &["compose", "rm", "--stop", "--force", "--volumes", "oldest"],
    )?;
    result?;
    println!("{OK}passed{OK:#} on the lowest versions");
    Ok(())
}

/// Each feature built alone, every test, and no advisory against what they were built with.
fn check(copy: &str, rust: &str, manifest: &toml::Table) -> Result<(), String> {
    let cargo = |args: &[&str]| {
        shown(
            Command::new("rustup")
                .args(["run", "--install", rust, "cargo"])
                .args(args)
                .current_dir(copy)
                // Not `build`, by which GitHub's cache takes the folder above for a build of its own.
                .env("CARGO_TARGET_DIR", format!("{FLOORS}/target"))
                .env("AUTH_TEST_DATABASE_URL", OLDEST),
        )
    };
    let features = manifest["features"].as_table().ok_or("no features in Cargo.toml")?;
    for feature in features.keys() {
        cargo(&[
            "check",
            "--quiet",
            "--locked",
            "--no-default-features",
            "--features",
            feature,
        ])?;
        println!("{OK}built{OK:#} {feature}");
    }
    cargo(&["test", "--quiet", "--locked", "--all-features"])?;
    show(copy, "cargo", &["deny", "check"])
}

/// Asks for each dependency at exactly the lowest version its requirement allows: `=0.9.1` for `0.9.1`,
/// `=0.39.0` for `>=0.39.0, <1`.
fn at_lowest(manifest: &mut toml::Table) -> Result<(), String> {
    let dependencies = manifest["dependencies"]
        .as_table_mut()
        .ok_or("no dependencies in Cargo.toml")?;
    for (name, wanted) in dependencies.iter_mut() {
        let wanted = match wanted {
            toml::Value::Table(table) => table.get_mut("version").ok_or(format!("{name}: no version"))?,
            version => version,
        };
        let floor = wanted
            .as_str()
            .and_then(|w| w.split(',').next())
            .map(|w| w.trim_start_matches(['>', '=', '^', ' ']))
            .filter(|w| w.split('.').count() == 3)
            .ok_or(format!("{name}: its version must be in full, as in 1.2.3"))?;
        *wanted = format!("={floor}").into();
    }
    Ok(())
}

/// Copies the repository's files, those not committed yet too, over an earlier copy.
fn copy_to(copy: &str) -> Result<(), String> {
    if Path::new(copy).exists() {
        fs::remove_dir_all(copy).map_err(|e| format!("{copy}: {e}"))?;
    }
    let files = run("git", &["ls-files", "--cached", "--others", "--exclude-standard"])?;
    // One deleted and not committed yet is still listed.
    for file in files.lines().filter(|file| Path::new(ROOT).join(file).is_file()) {
        let to = Path::new(copy).join(file);
        let folder = to.parent().unwrap_or(Path::new(copy));
        fs::create_dir_all(folder)
            .and_then(|()| fs::copy(Path::new(ROOT).join(file), &to))
            .map_err(|e| format!("{file}: {e}"))?;
    }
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
    run_in(ROOT, program, args)
}

/// The same from another folder.
fn run_in(folder: &str, program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .current_dir(folder)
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
