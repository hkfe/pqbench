//! Build script: exposes the resolved versions of the TLS stack as compile-time
//! environment variables so every `TrialResult` records exactly which rustls /
//! aws-lc-rs / rcgen it was produced with.
//!
//! No build-dependencies: `Cargo.lock` is scanned with a minimal line parser
//! (`[[package]]` / `name = "…"` / `version = "…"`). If the lock file is missing
//! the versions are reported as `"unknown"`.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

const WANTED: &[(&str, &str)] = &[
    ("rustls", "PQBENCH_RUSTLS_VERSION"),
    ("aws-lc-rs", "PQBENCH_AWS_LC_RS_VERSION"),
    ("rcgen", "PQBENCH_RCGEN_VERSION"),
];

fn parse_lock(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut in_package = false;
    let mut name: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            in_package = true;
            name = None;
            continue;
        }
        if line.starts_with('[') {
            in_package = false;
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some(v) = line.strip_prefix("name = ") {
            name = Some(v.trim_matches('"').to_string());
        } else if let Some(v) = line.strip_prefix("version = ")
            && let Some(n) = name.take()
        {
            // First occurrence wins; the lock file normally has one entry per crate.
            out.entry(n)
                .or_insert_with(|| v.trim_matches('"').to_string());
        }
    }
    out
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let lock_path = manifest_dir.join("Cargo.lock");
    println!("cargo:rerun-if-changed={}", lock_path.display());
    println!("cargo:rerun-if-changed=build.rs");

    let versions = fs::read_to_string(&lock_path)
        .map(|t| parse_lock(&t))
        .unwrap_or_default();

    for (crate_name, env_name) in WANTED {
        let v = versions
            .get(*crate_name)
            .map(String::as_str)
            .unwrap_or("unknown");
        println!("cargo:rustc-env={env_name}={v}");
    }
}
