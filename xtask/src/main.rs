//! `cargo xtask release`: bumps the version from the commits since the last tag (git-cliff),
//! writes CHANGELOG.md, commits and tags. Pushing is left to you.

use std::process::{Command, exit};
use std::{env, fs};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
const MANIFEST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.toml");

fn main() {
    match env::args().nth(1).as_deref() {
        Some("release") => {
            if let Err(e) = release() {
                eprintln!("error: {e}");
                exit(1);
            }
        }
        _ => {
            eprintln!("usage: cargo xtask release");
            exit(2);
        }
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
    println!("released {version}; publish it with: git push --follow-tags");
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
