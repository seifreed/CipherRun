//! The container build and compose files carry a default `CIPHERRUN_VERSION`
//! that labels the image. It must follow the crate version, or a default
//! build ships a 0.5 binary tagged and labelled as an older release.

use std::fs;

const DEPLOYMENT_FILES: &[&str] = &[
    "Dockerfile",
    "Dockerfile.lab",
    "compose.production.yml",
    "compose.lab.yml",
];

/// Every default written as `CIPHERRUN_VERSION=<v>` (Dockerfile ARG) or
/// `${CIPHERRUN_VERSION:-<v>}` (compose interpolation).
fn default_versions(contents: &str) -> Vec<String> {
    ["CIPHERRUN_VERSION=", "CIPHERRUN_VERSION:-"]
        .iter()
        .flat_map(|marker| {
            contents
                .match_indices(marker)
                .map(move |(at, _)| at + marker.len())
        })
        .map(|start| {
            contents[start..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
                .collect()
        })
        .collect()
}

#[test]
fn deployment_files_default_to_the_crate_version() {
    let crate_version = env!("CARGO_PKG_VERSION");
    let mut problems = Vec::new();
    for file in DEPLOYMENT_FILES {
        let path = format!("{}/{}", env!("CARGO_MANIFEST_DIR"), file);
        let contents = fs::read_to_string(&path).unwrap();
        let versions = default_versions(&contents);
        if versions.is_empty() {
            problems.push(format!("{file} has no CIPHERRUN_VERSION default"));
        }
        for version in versions.into_iter().filter(|v| v != crate_version) {
            problems.push(format!(
                "{file} defaults CIPHERRUN_VERSION to {version}, crate is {crate_version}"
            ));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn default_versions_reads_both_forms() {
    assert_eq!(
        default_versions("ARG CIPHERRUN_VERSION=1.2.3\nimage: x:${CIPHERRUN_VERSION:-1.2.4}"),
        vec!["1.2.3".to_string(), "1.2.4".to_string()]
    );
}
