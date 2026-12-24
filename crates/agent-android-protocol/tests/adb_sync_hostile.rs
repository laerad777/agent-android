//! The `sync:` peer is the device: malformed replies must end in an error, never in a
//! successful partial pull, an unbounded read or a write past the caller's byte cap.

use std::time::Duration;

use agent_android_protocol::adb_sync::{SYNC_MAX_CHUNK, encode_sync_request};
use agent_android_protocol::{ProtocolResult, sync_recv, sync_stat};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const PATH: &str = "/sdcard/synthetic.bin";

/// Answer one request with `reply`, then hang up (`close`) or stay silent.
fn device(reply: Vec<u8>, close: bool) -> DuplexStream {
    let (client, mut server) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let mut request = vec![0u8; 8 + PATH.len()];
        server.read_exact(&mut request).await.unwrap();
        server.write_all(&reply).await.unwrap();
        if !close {
            std::future::pending::<()>().await;
        }
    });
    client
}

async fn pull(reply: Vec<u8>, close: bool, max: u64) -> (ProtocolResult<u64>, Vec<u8>) {
    let mut stream = device(reply, close);
    let mut sink = Vec::new();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        sync_recv(&mut stream, PATH, &mut sink, max),
    )
    .await
    .expect("sync_recv kept waiting on a hostile reply");
    (result, sink)
}

fn header(id: &[u8; 4], len: u32) -> Vec<u8> {
    [&id[..], &len.to_le_bytes()].concat()
}

#[tokio::test]
async fn pull_cut_before_done_is_an_error() {
    let complete_chunk = encode_sync_request(*b"DATA", b"first half");
    let mut cut_chunk = header(b"DATA", 100);
    cut_chunk.extend_from_slice(b"only ten b");

    for reply in [complete_chunk, cut_chunk, b"DON".to_vec()] {
        let (result, _) = pull(reply.clone(), true, u64::MAX).await;
        assert!(result.is_err(), "accepted truncated reply {reply:?}");
    }
}

#[tokio::test]
async fn byte_cap_is_cumulative_and_inclusive() {
    let mut reply = Vec::new();
    for _ in 0..3 {
        reply.extend(encode_sync_request(*b"DATA", &[7u8; 8]));
    }
    reply.extend(encode_sync_request(*b"DONE", &[]));

    let (exact, sink) = pull(reply.clone(), true, 24).await;
    assert_eq!(exact.unwrap(), 24);
    assert_eq!(sink.len(), 24);

    let (over, sink) = pull(reply, true, 23).await;
    assert_eq!(over.unwrap_err().code(), "FILE_TOO_LARGE");
    assert!(sink.len() <= 23, "wrote {} bytes past the cap", sink.len());
}

#[tokio::test]
async fn oversized_chunk_is_refused_from_its_header_alone() {
    for len in [SYNC_MAX_CHUNK as u32 + 1, u32::MAX] {
        let (result, sink) = pull(header(b"DATA", len), false, u64::MAX).await;
        assert_eq!(result.unwrap_err().code(), "ADB_PROTOCOL_ERROR");
        assert!(sink.is_empty());
    }
}

#[tokio::test]
async fn fail_message_length_is_capped() {
    let mut reply = header(b"FAIL", u32::MAX);
    reply.resize(reply.len() + SYNC_MAX_CHUNK, b'x');
    let (result, _) = pull(reply, false, u64::MAX).await;
    assert_eq!(result.unwrap_err().code(), "ADB_SYNC_FAILED");
}

#[tokio::test]
async fn unknown_reply_ids_are_protocol_errors() {
    let (result, _) = pull(header(b"OKAY", 0), false, u64::MAX).await;
    assert_eq!(result.unwrap_err().code(), "ADB_PROTOCOL_ERROR");

    let mut stream = device([header(b"DATA", 0), vec![0u8; 8]].concat(), false);
    let err = sync_stat(&mut stream, PATH).await.unwrap_err();
    assert_eq!(err.code(), "ADB_PROTOCOL_ERROR");
}
