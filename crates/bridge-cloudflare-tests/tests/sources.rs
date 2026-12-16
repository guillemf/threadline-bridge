//! Code-level guards for the hosted bridge, like `bridge-selfhost`'s `no_peer_address`: they read
//! source and configuration, so they run on the host in `just check` with no worker.

use std::fs;
use std::path::{Path, PathBuf};

fn crate_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(name)
}

fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

fn worker_sources() -> Vec<PathBuf> {
    let mut files = Vec::new();
    for name in ["bridge-cloudflare", "bridge-tokens"] {
        sources(&crate_dir(name).join("src"), &mut files);
    }
    assert!(files.len() > 10, "the guard must scan the worker's source files");
    files
}

#[test]
fn the_hosted_bridge_never_touches_the_client_address_or_logs_request_content() {
    let forbidden = [
        "cf-connecting-ip",
        "x-forwarded-for",
        "x-real-ip",
        "true-client-ip",
        "forwarded",
        "remote_addr",
        "peer_addr",
        ".cf()",
        "console_log",
        "console_debug",
        "console_warn",
        "console_info",
        "tracing",
    ];
    for file in worker_sources() {
        let text = fs::read_to_string(&file).unwrap().to_lowercase();
        for token in forbidden {
            assert!(!text.contains(token), "{} mentions {token}", file.display());
        }
    }
}

#[test]
fn the_only_log_line_is_a_fixed_message_with_a_status() {
    for file in worker_sources() {
        for line in fs::read_to_string(&file)
            .unwrap()
            .lines()
            .filter(|line| line.contains("console_error!"))
        {
            assert!(
                line.contains(r#"console_error!("request failed with status {status}")"#),
                "{}: {line}",
                file.display()
            );
        }
    }
}

#[test]
fn production_configuration_turns_cloudflare_logging_off_and_builds_without_dev() {
    let config = fs::read_to_string(crate_dir("bridge-cloudflare").join("wrangler.toml")).unwrap();
    let section = |name: &str| {
        let start = config
            .find(&format!("[{name}]"))
            .unwrap_or_else(|| panic!("no [{name}]"));
        config[start..]
            .lines()
            .skip(1)
            .take_while(|line| !line.starts_with('['))
            .collect::<Vec<_>>()
            .join("\n")
    };
    for name in ["observability", "observability.logs"] {
        let lines = section(name);
        assert!(lines.contains("enabled = false"), "[{name}] must be off");
        assert!(lines.contains("head_sampling_rate = 0"), "[{name}] must not sample");
    }
    assert!(section("observability.logs").contains("invocation_logs = false"));
    assert!(section("build").contains(r#"command = "worker-build --release""#));
    for dev_only in ["DEV", "DevControl", "--features", "127.0.0.1"] {
        assert!(!config.contains(dev_only), "production config mentions {dev_only}");
    }
}

#[test]
fn the_dev_surface_exists_only_behind_the_dev_feature() {
    let manifest = fs::read_to_string(crate_dir("bridge-cloudflare").join("Cargo.toml")).unwrap();
    assert!(manifest.contains("dev = []"), "dev is a plain feature");
    assert!(!manifest.contains("default ="), "no feature is on by default");
    let wasm = crate_dir("bridge-cloudflare").join("src/wasm");
    let module = fs::read_to_string(wasm.join("mod.rs")).unwrap();
    assert!(
        module.contains("#[cfg(feature = \"dev\")]\nmod dev;"),
        "the dev module is gated"
    );
    for file in worker_sources().iter().filter(|file| !file.ends_with("wasm/dev.rs")) {
        let text = fs::read_to_string(file).unwrap();
        let shipped = text.split("#[cfg(test)]").next().unwrap_or_default();
        let lines: Vec<String> = shipped.lines().map(str::to_owned).collect();
        for (index, line) in lines.iter().enumerate().filter(|(_, line)| mentions_dev(line)) {
            let gated = lines[index.saturating_sub(4)..index]
                .iter()
                .any(|before| before.contains("feature = \"dev\""));
            assert!(
                gated || file.ends_with("wasm/mod.rs"),
                "{}:{}: ungated {line}",
                file.display(),
                index + 1
            );
        }
    }
}

fn mentions_dev(line: &str) -> bool {
    let code = line.split("//").next().unwrap_or_default();
    code.contains("__dev") || code.contains("dev::") || code.contains("DevControl")
}
