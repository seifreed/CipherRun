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

/// Lab files that tag or look up the lab image derive the tag from Cargo.toml
/// at run time; a literal version there falls behind the next release bump
/// (`make opossum-fixture` looked for `cipherrun-lab:0.4.0` after the 0.5.0
/// image was built).
const VERSION_DERIVING_FILES: &[&str] = &["Makefile", "scripts/validate-opossum-fixture.sh"];

/// Literal versions after `cipherrun-lab:` or `CIPHERRUN_VERSION ?=`.
fn pinned_lab_versions(contents: &str) -> Vec<String> {
    ["cipherrun-lab:", "CIPHERRUN_VERSION ?= "]
        .iter()
        .flat_map(|marker| {
            contents
                .match_indices(marker)
                .map(move |(at, _)| at + marker.len())
        })
        .filter(|&start| contents[start..].starts_with(|c: char| c.is_ascii_digit()))
        .map(|start| {
            contents[start..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
                .collect()
        })
        .collect()
}

#[test]
fn lab_scripts_derive_the_image_tag_from_the_crate_version() {
    let mut problems = Vec::new();
    for file in VERSION_DERIVING_FILES {
        let path = format!("{}/{}", env!("CARGO_MANIFEST_DIR"), file);
        let contents = fs::read_to_string(&path).unwrap();
        for version in pinned_lab_versions(&contents) {
            problems.push(format!("{file} pins the lab image version {version}"));
        }
    }
    let manifest = format!("{}/docs/opossum-fixture.json", env!("CARGO_MANIFEST_DIR"));
    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(manifest).unwrap()).unwrap();
    let expected = format!("cipherrun-lab:{}", env!("CARGO_PKG_VERSION"));
    if manifest["patched_image"] != expected.as_str() {
        problems.push(format!(
            "docs/opossum-fixture.json patched_image is {}, expected {expected}",
            manifest["patched_image"]
        ));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn pinned_lab_versions_reads_tags_and_make_defaults() {
    assert_eq!(
        pinned_lab_versions(
            "CIPHERRUN_VERSION ?= 0.4.0\nimage=cipherrun-lab:0.4.1\ncipherrun-lab:${v}\nCIPHERRUN_VERSION ?= $(shell x)"
        ),
        vec!["0.4.1".to_string(), "0.4.0".to_string()]
    );
}

fn read_repo_file(file: &str) -> String {
    fs::read_to_string(format!("{}/{}", env!("CARGO_MANIFEST_DIR"), file)).unwrap()
}

fn compose_service(file: &str, service: &str) -> serde_json::Value {
    let compose: serde_json::Value = serde_saphyr::from_str(&read_repo_file(file)).unwrap();
    compose["services"][service].clone()
}

/// Seconds of a Compose duration written as `<n>s` or `<n>m`.
fn compose_seconds(duration: &str) -> u64 {
    let (number, unit) = duration.split_at(duration.len() - 1);
    let number: u64 = number.parse().unwrap();
    match unit {
        "s" => number,
        "m" => number * 60,
        other => panic!("unsupported duration unit {other:?} in {duration:?}"),
    }
}

#[test]
fn compose_seconds_reads_seconds_and_minutes() {
    assert_eq!(compose_seconds("30s"), 30);
    assert_eq!(compose_seconds("2m"), 120);
}

#[test]
#[should_panic(expected = "unsupported duration unit")]
fn compose_seconds_rejects_other_units() {
    compose_seconds("1h");
}

/// Docker stops a container with SIGTERM and SIGKILLs it after 10 s unless
/// `stop_grace_period` says otherwise; the API server needs its whole
/// `shutdown_grace_seconds` plus time to release running scans.
#[cfg(feature = "api")]
#[test]
fn production_compose_outlasts_the_api_shutdown_grace() {
    let service = compose_service("compose.production.yml", "cipherrun");
    let period = service["stop_grace_period"]
        .as_str()
        .expect("compose.production.yml must set stop_grace_period");
    let grace = cipherrun::api::ApiConfig::default().shutdown_grace_seconds;
    assert!(
        compose_seconds(period) > grace,
        "stop_grace_period {period} does not outlast shutdown_grace_seconds {grace}"
    );
}

/// `--api-config-example` writes the config owner-only (0600) and the
/// credential API writes it back, so the production service runs as the
/// file's owner and mounts it writable.
#[test]
fn production_compose_can_read_and_update_the_api_config() {
    let service = compose_service("compose.production.yml", "cipherrun");
    assert_eq!(
        service["user"],
        "${CIPHERRUN_UID:-65532}:${CIPHERRUN_GID:-65532}"
    );
    let mount = &service["volumes"][0];
    assert_eq!(mount["target"], "/run/secrets/api.toml");
    assert_eq!(mount["read_only"], false);
}

/// The runtime user must not own the executable it runs, or a compromised
/// process can replace it for the next start.
#[test]
fn production_image_binary_is_not_owned_by_the_runtime_user() {
    let dockerfile = read_repo_file("Dockerfile");
    let copy = dockerfile
        .lines()
        .find(|line| line.contains("/usr/local/bin/cipherrun") && line.starts_with("COPY"))
        .expect("Dockerfile copies the binary");
    assert!(!copy.contains("--chown"), "{copy}");
}

/// The monitor keeps its state in memory: the example must not start a
/// database nobody uses, with a default password on a published port.
#[test]
fn monitor_example_runs_only_the_monitor() {
    let compose: serde_json::Value =
        serde_saphyr::from_str(&read_repo_file("examples/docker-compose.monitor.yml")).unwrap();
    let services: Vec<&String> = compose["services"].as_object().unwrap().keys().collect();
    assert_eq!(services, ["monitor"]);
    assert!(compose.get("volumes").is_none());
}

/// A Docker HEALTHCHECK that runs `cipherrun --version` passes whether or
/// not the API answers, so a hung server is reported healthy. Orchestrators
/// probe `GET /health` instead.
#[test]
fn deployment_files_have_no_version_healthcheck() {
    for file in ["Dockerfile", "examples/docker-compose.monitor.yml"] {
        let contents = read_repo_file(file);
        assert!(
            !contents.contains("HEALTHCHECK") && !contents.contains("healthcheck:"),
            "{file} declares a healthcheck"
        );
    }
}

/// The README quick start writes `api.toml` and its plaintext `api.token`
/// next to the compose file, which is the build context.
#[test]
fn docker_build_context_excludes_credentials_and_build_output() {
    let ignored: Vec<String> = read_repo_file(".dockerignore")
        .lines()
        .map(str::to_string)
        .collect();
    for pattern in [
        "target",
        "**/target",
        "api.toml",
        "*.token",
        "database.toml",
        ".env",
    ] {
        assert!(
            ignored.iter().any(|line| line == pattern),
            ".dockerignore does not exclude {pattern}"
        );
    }
}
