//! The lock that keeps a second server off a key, in a test binary of its own: a child forked in
//! this process shares the lock until it execs, and the other tests fork (each session and hold).
use std::net::{Ipv4Addr, SocketAddr};
use std::{env::temp_dir, fs, io::ErrorKind::AlreadyExists, process, time::UNIX_EPOCH};

use koh::Exit;
use koh::server::{ServeOptions, start_server};

#[tokio::test]
async fn a_second_server_on_one_key_is_refused_until_the_first_stops() {
    let (pid, t) = (process::id(), UNIX_EPOCH.elapsed().unwrap().as_nanos());
    // Never another run's dir (pids repeat across namespaces): only one this run made is used.
    let dir = Dir((0..)
        .map(|n| temp_dir().join(format!("koh-serve-lock-{pid}-{t}-{n}")))
        .find_map(|d| match fs::create_dir(&d) {
            Err(e) if e.kind() == AlreadyExists => None,
            made => Some(made.map(|()| d)),
        })
        .unwrap()
        .unwrap());
    let on_the_key = || {
        start_server(ServeOptions {
            key_file: Some(dir.0.join("server.key")),
            direct: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            disable_relay: true,
            quiet: true,
            ..ServeOptions::default()
        })
    };
    let first = on_the_key().await.unwrap();
    let refused = on_the_key().await.err().unwrap();
    assert_eq!(refused.code, Exit::BUSY, "{refused:?}");
    assert!(refused.message.contains("server.key"), "{refused:?}");
    // The first stopped: the key is free (what marks it held is a lock, not a file's being
    // there: a server that was killed leaves the file, and nothing to clean up).
    first.shutdown().await;
    let again = on_the_key().await.expect("a server once the first stopped");
    again.shutdown().await;
}

struct Dir(std::path::PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
