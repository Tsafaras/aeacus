//! The repository's own commands:
//! - `cargo xtask doctor`: checks the tools and setup the checks of README.md need.
//! - `cargo xtask release`: bumps the version from the commits since the last tag (git-cliff),
//!   writes CHANGELOG.md, commits and tags. Pushing is left to you.

use std::path::Path;
use std::process::{Command, ExitCode};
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
const MANIFEST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.toml");

#[derive(Parser)]
#[command(bin_name = "cargo xtask", about = "The repository's own commands", styles = STYLES)]
struct Cli {
    #[command(subcommand)]
    command: Task,
}

#[derive(Subcommand)]
enum Task {
    /// Check the tools and git hooks the checks of README.md need
    Doctor {
        /// Show every check, not only those with an issue
        #[arg(short, long)]
        verbose: bool,
    },
    /// Bump the version with git-cliff, write CHANGELOG.md, commit and tag
    Release,
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Task::Doctor { verbose } => doctor(verbose),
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
    let tools: [(&str, &[&str], &str); 4] = [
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
    // A warning, not an error: the API's tests pass without running when it isn't set (README.md).
    let database = vec![match env::var_os("AUTH_TEST_DATABASE_URL") {
        Some(_) => Check {
            status: Status::Ok,
            text: "AUTH_TEST_DATABASE_URL is set".into(),
            fix: None,
        },
        None => Check {
            status: Status::Warning,
            text: "AUTH_TEST_DATABASE_URL is not set: the API's tests will not run".into(),
            fix: Some("Set it to a PostgreSQL superuser's URL, see README.md".into()),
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
    run("git", &["cliff", "--tag", &version, "--output", "CHANGELOG.md"])?;
    run("git", &["add", "Cargo.toml", "Cargo.lock", "CHANGELOG.md"])?;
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
