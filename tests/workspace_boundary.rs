//! The browser-facing crates must not link the engine or native I/O.
//!
//! `nzw-contracts` and `nzw-ui` exist so a browser build can show the engine's results without
//! linking the engine. The wasm32 compile check proves they build there; this proves they do not
//! depend on what cannot run there, on the host or on the wasm target, so a dependency added
//! "just for now" fails here instead of surfacing in a later web build.

use std::process::Command;

/// Crates a browser-facing crate must never depend on: the engine, the network and TLS stacks,
/// the evidence store, the terminal, and the async runtime that drives them.
const FORBIDDEN: &[&str] = &[
    "netzzwergenwacht",
    "reqwest",
    "hyper",
    "rustls",
    "openssl",
    "turso",
    "tokio",
    "mio",
    "socket2",
    "rig-core",
    "crossterm",
    "ratatui",
];

fn dependencies(package: &str, target: Option<&str>) -> Vec<String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let mut command = Command::new(cargo);
    command.args([
        "tree",
        "--package",
        package,
        "--edges",
        "normal",
        "--prefix",
        "none",
        "--locked",
    ]);
    if let Some(target) = target {
        command.args(["--target", target]);
    }
    let output = command.output().expect("run cargo tree");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("UTF-8 output")
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect()
}

#[test]
fn browser_facing_crates_do_not_link_the_engine_or_native_io() {
    for package in ["nzw-contracts", "nzw-ui"] {
        for target in [None, Some("wasm32-unknown-unknown")] {
            let tree = dependencies(package, target);
            assert!(
                tree.iter().any(|name| name == package),
                "the tree of {package} lists itself"
            );
            let found: Vec<_> = tree
                .iter()
                .filter(|name| FORBIDDEN.contains(&name.as_str()))
                .collect();
            assert!(
                found.is_empty(),
                "{package} ({}) depends on {found:?}",
                target.unwrap_or("host")
            );
        }
    }
}

#[test]
fn the_engine_depends_on_the_contracts_and_not_the_other_way_round() {
    assert!(
        dependencies("netzzwergenwacht", None)
            .iter()
            .any(|name| name == "nzw-contracts"),
        "the engine re-exports the contracts"
    );
    for package in ["nzw-contracts", "nzw-ui"] {
        assert!(
            !dependencies(package, None)
                .iter()
                .any(|name| name == "netzzwergenwacht"),
            "{package} must not depend on the engine"
        );
    }
}
