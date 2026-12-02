//! Hosted Ortus: one Matrix federation listener for every workspace. A
//! request's host is the workspace's server name: each answers with its
//! own name and its own signing key, and a name that is no workspace is
//! not found.

use std::sync::Arc;

use ortus_core::config::Config;
use ortus_core::hosted::{Settings, Workspaces};

#[test]
fn one_federation_listener_answers_for_each_workspace() {
    let root = std::env::temp_dir().join(format!(
        "ortus-chat-hosted-{}",
        ortus_core::auth::random_hex(6)
    ));
    let dir = root.to_string_lossy().to_string();
    let base = Config::load(None, &|name| match name {
        "ORTUS_DATA_DIR" => Some(dir.clone()),
        "ORTUS_APPS_OFF" => Some("none".into()),
        _ => None,
    })
    .unwrap();
    let settings = Settings {
        root: root.clone(),
        domain: "ortus.test".into(),
        scheme: "http".into(),
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let workspaces = runtime
        .block_on(Workspaces::new(base, settings, ortus_chat::apps()))
        .unwrap();
    let (_, alpha) = runtime.block_on(workspaces.create("alpha", 0)).unwrap();
    let (_, beta) = runtime.block_on(workspaces.create("beta", 0)).unwrap();

    runtime.block_on(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (_tx, mut stop) = tokio::sync::watch::channel(false);
        let finder: Arc<dyn ortus_core::app::Finder> = Arc::clone(&workspaces) as _;
        tokio::spawn(async move {
            ortus_chat::federation::listener::serve_target(
                ortus_chat::federation::listener::Target::Many(finder),
                listener,
                &mut stop,
                None,
            )
            .await
        });
        let keys = |host: &'static str| async move {
            let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
            socket
                .write_all(
                    format!("GET /_matrix/key/v2/server HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            let mut answer = Vec::new();
            socket.read_to_end(&mut answer).await.unwrap();
            let text = String::from_utf8_lossy(&answer).into_owned();
            let status = text.split(' ').nth(1).unwrap_or_default().to_string();
            let body = text.split("\r\n\r\n").nth(1).unwrap_or_default().to_string();
            (status, serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default())
        };
        let (status, a) = keys("alpha.ortus.test:8448").await;
        assert_eq!("200", status);
        assert_eq!("alpha.ortus.test", a["server_name"], "{a}");
        let (status, b) = keys("beta.ortus.test").await;
        assert_eq!("200", status);
        assert_eq!("beta.ortus.test", b["server_name"], "{b}");
        assert_ne!(a["verify_keys"], b["verify_keys"], "each its own signing key");
        assert_eq!("404", keys("gamma.ortus.test").await.0);
        assert_eq!("404", keys("evil.example").await.0);
    });
    drop((alpha, beta));
    std::fs::remove_dir_all(&root).ok();
}
