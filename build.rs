//! Sets VSFW_VERSION for `env!("VSFW_VERSION")`: from the environment, or
//! packaging/version.sh (YYYY.MM.DD.N from git).

use std::path::Path;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=VSFW_VERSION");
    println!("cargo:rerun-if-changed=packaging/version.sh");
    // A new commit or staged change moves one of these. (Only paths that exist: a
    // missing one would rebuild every time.)
    for p in [".git/HEAD", ".git/index", ".git/packed-refs", ".git/refs/heads"] {
        if Path::new(p).exists() {
            println!("cargo:rerun-if-changed={p}");
        }
    }
    let v = Command::new("sh")
        .arg("packaging/version.sh")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "0.0.0~dev".into());
    println!("cargo:rustc-env=VSFW_VERSION={v}");
}
