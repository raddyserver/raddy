use std::path::Path;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=GIT_COMMIT");
    if Path::new(".git/HEAD").exists() {
        println!("cargo:rerun-if-changed=.git/HEAD");
    }
    if Path::new(".git/index").exists() {
        println!("cargo:rerun-if-changed=.git/index");
    }

    let commit = std::env::var("GIT_COMMIT")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s != "unknown")
        .or_else(detect_git_commit)
        .unwrap_or_else(|| "unknown".to_owned());

    let pkg_version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_owned());
    let build_version = if commit == "unknown" {
        pkg_version
    } else {
        format!("{pkg_version} ({commit})")
    };

    println!("cargo:rustc-env=RADDY_GIT_COMMIT={commit}");
    println!("cargo:rustc-env=RADDY_BUILD_VERSION={build_version}");
}

fn detect_git_commit() -> Option<String> {
    let sha_out = Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
        .ok()?;
    if !sha_out.status.success() {
        return None;
    }
    let sha = String::from_utf8(sha_out.stdout).ok()?.trim().to_owned();
    if sha.is_empty() {
        return None;
    }

    let dirty = Command::new("git")
        .args(["status", "--porcelain", "--untracked-files=no"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| !o.stdout.is_empty());

    if dirty {
        Some(format!("{sha}-dirty"))
    } else {
        Some(sha)
    }
}
