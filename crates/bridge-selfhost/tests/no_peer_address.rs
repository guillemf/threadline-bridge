//! The server must never read, store or log a client address. Like Threadline's
//! `network_boundary` test, this is a code-level guard: the source may not mention any API
//! or header that exposes one.

use std::fs;
use std::path::Path;

const FORBIDDEN: [&str; 10] = [
    "ConnectInfo",
    "connect_info",
    "peer_addr",
    "remote_addr",
    "SocketAddr::ip",
    "x-forwarded-for",
    "x-real-ip",
    "forwarded",
    "cf-connecting-ip",
    "TraceLayer",
];

fn sources(dir: &Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn the_self_host_server_never_touches_the_peer_address() {
    let mut files = Vec::new();
    sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
    assert_ne!(
        files,
        Vec::<std::path::PathBuf>::new(),
        "the guard must scan some source files"
    );
    for file in files {
        let text = fs::read_to_string(&file).unwrap().to_lowercase();
        for token in FORBIDDEN {
            assert!(
                !text.contains(&token.to_lowercase()),
                "{} mentions {token}",
                file.display()
            );
        }
    }
}
