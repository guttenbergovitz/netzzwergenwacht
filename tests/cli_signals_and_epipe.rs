//! Integration tests for CLI broken-pipe handling and `SIGTERM` child-group cleanup.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const NZW_BIN: &str = env!("CARGO_BIN_EXE_nzw");

struct CleanupDir(std::path::PathBuf);
impl Drop for CleanupDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn spawn_html_fixture() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener address");
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let mut req = [0u8; 4096];
            let _ = stream.read(&mut req);
            let body = "<!doctype html><html lang=\"en\"><head><title>Fixture</title></head><body><h1>Hello</h1></body></html>";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    format!("http://{addr}/")
}

#[test]
fn broken_pipe_on_stdout_exits_cleanly_without_panic_101() {
    let mut child = Command::new(NZW_BIN)
        .args(["config", "show", "--format", "json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nzw");

    // Close the reader immediately so the child receives EPIPE on write.
    drop(child.stdout.take());

    let output = child.wait_with_output().expect("wait for nzw");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(
        output.status.code(),
        Some(101),
        "broken pipe must not panic with exit 101; stderr: {stderr}"
    );
    assert!(
        !stderr.contains("panicked") && !stderr.contains("Broken pipe"),
        "unexpected broken-pipe error on stderr: {stderr}"
    );
}

#[expect(
    clippy::disallowed_methods,
    reason = "Synchronous integration test polling an external subprocess"
)]
#[test]
fn sigterm_kills_active_adapter_process_group_and_exits_143() {
    let target = spawn_html_fixture();
    let temp_dir = std::env::temp_dir().join(format!(
        "nzw-sigterm-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("unix epoch")
            .as_nanos()
    ));
    std::fs::create_dir_all(&temp_dir).expect("create temp dir");
    let _cleanup = CleanupDir(temp_dir.clone());
    let pid_file = temp_dir.join("grandchild.pid");
    let fake_axe = temp_dir.join("fake-axe.sh");

    let script = format!(
        "#!/bin/sh\n\
         /bin/sleep 30 &\n\
         echo $! > \"{}\"\n\
         /bin/sleep 30\n",
        pid_file.display()
    );
    std::fs::write(&fake_axe, script).expect("write fake axe");
    let mut perms = std::fs::metadata(&fake_axe)
        .expect("stat fake axe")
        .permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fake_axe, perms).expect("chmod fake axe");

    let child = Command::new(NZW_BIN)
        .args(["check", "--allow-private", "--no-store", "--axe", &target])
        .env("NZW_AXE_BIN", &fake_axe)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nzw check");

    let deadline = Instant::now() + Duration::from_secs(10);
    let grandchild_pid: String = loop {
        if let Ok(contents) = std::fs::read_to_string(&pid_file) {
            let trimmed = contents.trim();
            if !trimmed.is_empty() {
                break trimmed.to_owned();
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for fake axe grandchild PID"
        );
        std::thread::sleep(Duration::from_millis(50));
    };

    let kill_status = Command::new("/bin/kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("send SIGTERM to nzw");
    assert!(kill_status.success(), "failed to deliver SIGTERM");

    let output = child.wait_with_output().expect("wait for nzw");
    assert_eq!(
        output.status.code(),
        Some(143),
        "expected exit code 143 on SIGTERM, got {:?}; stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let reap_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let alive = Command::new("/bin/kill")
            .args(["-0", &grandchild_pid])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("probe grandchild pid")
            .success();
        if !alive {
            break;
        }
        assert!(
            Instant::now() < reap_deadline,
            "grandchild process {grandchild_pid} survived SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}
