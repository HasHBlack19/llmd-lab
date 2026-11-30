//! Actual Rust/Python binary TLS fixture, separate from the frozen transport ABI.
use llmd_protocol::v2::{self, ArtifactGrant, ArtifactReceipt};
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

struct Fixture {
    child: Child,
    dir: PathBuf,
}

fn start(dir: &Path) -> Child {
    let simulator = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../simulator");
    Command::new("python3")
        .arg(simulator.join("test_artifact_https.py"))
        .arg("--rust-fixture")
        .arg(dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

impl Fixture {
    fn info(&mut self) -> Value {
        let mut line = String::new();
        BufReader::new(self.child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        serde_json::from_str(&line).unwrap()
    }

    fn restart(&mut self) -> Value {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        self.child = start(&self.dir);
        self.info()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

async fn send(
    client: &reqwest::Client,
    info: &Value,
    grant: &ArtifactGrant,
    route: &str,
    request_id: &str,
) -> Result<reqwest::Response, reqwest::Error> {
    let mut meta = json!({
        "request_id": request_id, "deadline": now() + 15_000,
        "transfer_id": "rust-transfer", "grant": grant
    });
    let data: &[u8] = if route == "chunk" {
        meta["offset"] = json!(0);
        meta["length"] = info["grant"]["artifact"]["size"].clone();
        meta["sha256"] = info["grant"]["artifact"]["sha256"].clone();
        b"\x89PNG\x00fixture"
    } else {
        b""
    };
    let encoded = serde_json::to_vec(&meta).unwrap();
    let mut body = (encoded.len() as u32).to_be_bytes().to_vec();
    body.extend_from_slice(&encoded);
    body.extend_from_slice(data);
    let port = info["port"].as_u64().unwrap();
    let url = format!("https://127.0.0.1:{port}/fixture-artifact/1/{route}");
    client
        .post(url)
        .header("Authorization", "Bearer llmd-artifact-fixture-only")
        .header("Content-Type", "application/octet-stream")
        .body(body)
        .send()
        .await
}

async fn positive(mut response: reqwest::Response, id: &str) -> Value {
    assert_eq!(response.status(), 200);
    assert!(response.content_length().is_some_and(|n| n <= 4096));
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.unwrap() {
        assert!(bytes.len() + chunk.len() <= 4096);
        bytes.extend_from_slice(&chunk);
    }
    let result: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(result["request_id"], id);
    assert_eq!(result["transfer_id"], "rust-transfer");
    result["payload"].clone()
}

#[tokio::test]
async fn rust_binary_fixture_lost_commit_and_process_restart() {
    let dir = std::env::temp_dir().join(format!("llmd-artifact-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    let child = start(&dir);
    let mut fixture = Fixture { child, dir };
    let info = fixture.info();
    let grant: ArtifactGrant = v2::decode(&serde_json::to_vec(&info["grant"]).unwrap()).unwrap();
    let ca = fs::read(fixture.dir.join("rust-ca.pem")).unwrap();
    let cert = reqwest::Certificate::from_pem(&ca).unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .tls_built_in_root_certs(false)
        .add_root_certificate(cert)
        .https_only(true)
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let request = send(&client, &info, &grant, "begin", "rust-1");
    let response = request.await.unwrap();
    let begun = positive(response, "rust-1").await;
    assert_eq!(begun, json!({"state":"staged","offset":0}));
    let request = send(&client, &info, &grant, "chunk", "rust-2");
    let response = request.await.unwrap();
    let chunked = positive(response, "rust-2").await;
    assert_eq!(
        chunked,
        json!({"state":"staged","offset":info["grant"]["artifact"]["size"]})
    );
    let request = send(&client, &info, &grant, "commit", "rust-3");
    assert!(request.await.is_err());
    let reopened = fixture.restart();
    assert_eq!(reopened["grant"], info["grant"]);
    let request = send(&client, &reopened, &grant, "lookup", "rust-4");
    let response = request.await.unwrap();
    let lookup = positive(response, "rust-4").await;
    assert_eq!(lookup["state"], "published");
    let raw_receipt = serde_json::to_vec(&lookup["receipt"]).unwrap();
    let receipt: ArtifactReceipt = v2::decode(&raw_receipt).unwrap();
    receipt.validate_for(&grant).unwrap();
}
