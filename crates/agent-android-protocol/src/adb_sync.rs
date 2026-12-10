//! Clean-room MIT implementation of the ADB `sync:` file-transfer sub-protocol
//! (`STAT` / `SEND` / `RECV` / `DATA` / `DONE` / `OKAY` / `FAIL` / `QUIT`).
//!
//! Every request is `[id: 4 ASCII bytes][len: u32 LE][payload]`. Responses reuse the same
//! 8-byte header. The functions below are generic over any `AsyncRead + AsyncWrite` stream so
//! they run against a live `sync:` device stream opened over TCP 5037 *and* against an
//! in-memory `tokio::io::duplex` pair in offline unit tests.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{ProtocolError, ProtocolResult};

pub const SYNC_ID_STAT: [u8; 4] = *b"STAT";
pub const SYNC_ID_SEND: [u8; 4] = *b"SEND";
pub const SYNC_ID_RECV: [u8; 4] = *b"RECV";
pub const SYNC_ID_DATA: [u8; 4] = *b"DATA";
pub const SYNC_ID_DONE: [u8; 4] = *b"DONE";
pub const SYNC_ID_OKAY: [u8; 4] = *b"OKAY";
pub const SYNC_ID_FAIL: [u8; 4] = *b"FAIL";
pub const SYNC_ID_QUIT: [u8; 4] = *b"QUIT";

/// Maximum `DATA` chunk size accepted by `adbd` (64 KiB).
pub const SYNC_MAX_CHUNK: usize = 64 * 1024;
/// Maximum remote path length accepted by `adbd` `sync:`.
pub const SYNC_MAX_PATH: usize = 1024;

/// `STAT` (v1) reply: POSIX mode word, size (u32, truncated for >4 GiB), and mtime seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SyncStat {
    pub mode: u32,
    pub size: u32,
    pub mtime: u32,
}

impl SyncStat {
    /// `adbd` reports an all-zero `STAT` for missing paths.
    pub fn exists(&self) -> bool {
        self.mode != 0
    }

    /// Returns `true` for regular files (`S_IFREG`).
    pub fn is_file(&self) -> bool {
        (self.mode & crate::adb::SYNC_S_IFMT) == 0o100_000
    }

    /// Returns `true` for directories (`S_IFDIR`).
    pub fn is_dir(&self) -> bool {
        crate::adb::sync_mode_is_dir(self.mode)
    }
}

fn validate_sync_path(path: &str) -> ProtocolResult<()> {
    if path.is_empty() || path.len() > SYNC_MAX_PATH || path.contains('\0') {
        return Err(ProtocolError::coded(
            "ADB_SYNC_BAD_PATH",
            format!("Invalid sync path ({} bytes).", path.len()),
        ));
    }
    Ok(())
}

/// Encode one sync request `[id][len u32 LE][payload]`.
pub fn encode_sync_request(id: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&id);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode an 8-byte sync header into `(id, u32 LE word)`.
pub fn decode_sync_header(hdr: &[u8; 8]) -> ([u8; 4], u32) {
    (
        [hdr[0], hdr[1], hdr[2], hdr[3]],
        u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]),
    )
}

async fn read_header<S: AsyncRead + Unpin>(stream: &mut S) -> ProtocolResult<([u8; 4], u32)> {
    let mut hdr = [0u8; 8];
    stream.read_exact(&mut hdr).await?;
    Ok(decode_sync_header(&hdr))
}

async fn read_fail_message<S: AsyncRead + Unpin>(
    stream: &mut S,
    len: u32,
) -> ProtocolResult<String> {
    let len = (len as usize).min(SYNC_MAX_CHUNK);
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(String::from_utf8_lossy(&buf).trim().to_string())
}

fn unexpected(id: [u8; 4], during: &str) -> ProtocolError {
    ProtocolError::coded(
        "ADB_PROTOCOL_ERROR",
        format!(
            "Unexpected sync reply {:?} during {during}.",
            String::from_utf8_lossy(&id)
        ),
    )
}

/// `STAT <path>` returning mode/size/mtime (all zero when the path is missing).
pub async fn sync_stat<S>(stream: &mut S, remote_path: &str) -> ProtocolResult<SyncStat>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    validate_sync_path(remote_path)?;
    stream
        .write_all(&encode_sync_request(SYNC_ID_STAT, remote_path.as_bytes()))
        .await?;
    stream.flush().await?;
    let mut reply = [0u8; 16];
    stream.read_exact(&mut reply).await?;
    let id = [reply[0], reply[1], reply[2], reply[3]];
    if id != SYNC_ID_STAT {
        return Err(unexpected(id, "STAT"));
    }
    let word = |o: usize| u32::from_le_bytes([reply[o], reply[o + 1], reply[o + 2], reply[o + 3]]);
    Ok(SyncStat {
        mode: word(4),
        size: word(8),
        mtime: word(12),
    })
}

/// `SEND <path>,<mode>` + `DATA` chunks + `DONE <mtime>`, awaiting the final `OKAY`/`FAIL`.
pub async fn sync_send<S>(
    stream: &mut S,
    remote_path: &str,
    mode: u32,
    data: &[u8],
    mtime: u32,
) -> ProtocolResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    validate_sync_path(remote_path)?;
    let spec = format!("{remote_path},{}", (mode & 0o7777) | 0o100_000);
    stream
        .write_all(&encode_sync_request(SYNC_ID_SEND, spec.as_bytes()))
        .await?;
    for chunk in data.chunks(SYNC_MAX_CHUNK) {
        stream
            .write_all(&encode_sync_request(SYNC_ID_DATA, chunk))
            .await?;
    }
    let mut done = Vec::with_capacity(8);
    done.extend_from_slice(&SYNC_ID_DONE);
    done.extend_from_slice(&mtime.to_le_bytes());
    stream.write_all(&done).await?;
    stream.flush().await?;

    let (id, len) = read_header(stream).await?;
    match id {
        SYNC_ID_OKAY => Ok(()),
        SYNC_ID_FAIL => {
            let msg = read_fail_message(stream, len).await?;
            Err(ProtocolError::coded(
                "ADB_SYNC_FAILED",
                format!("sync SEND {remote_path} failed: {msg}"),
            ))
        }
        other => Err(unexpected(other, "SEND")),
    }
}

/// `RECV <path>` streaming `DATA` chunks into `sink` until `DONE`, capped at `max_bytes`.
pub async fn sync_recv<S, W>(
    stream: &mut S,
    remote_path: &str,
    sink: &mut W,
    max_bytes: u64,
) -> ProtocolResult<u64>
where
    S: AsyncRead + AsyncWrite + Unpin,
    W: AsyncWrite + Unpin,
{
    validate_sync_path(remote_path)?;
    stream
        .write_all(&encode_sync_request(SYNC_ID_RECV, remote_path.as_bytes()))
        .await?;
    stream.flush().await?;
    let mut total = 0u64;
    let mut buf = vec![0u8; SYNC_MAX_CHUNK];
    loop {
        let (id, len) = read_header(stream).await?;
        match id {
            SYNC_ID_DATA => {
                let n = len as usize;
                if n > SYNC_MAX_CHUNK {
                    return Err(ProtocolError::coded(
                        "ADB_PROTOCOL_ERROR",
                        format!("sync DATA chunk too large ({n} bytes)."),
                    ));
                }
                stream.read_exact(&mut buf[..n]).await?;
                total += n as u64;
                if total > max_bytes {
                    return Err(ProtocolError::coded(
                        "FILE_TOO_LARGE",
                        format!("sync RECV exceeded {max_bytes} byte limit."),
                    ));
                }
                sink.write_all(&buf[..n]).await?;
            }
            SYNC_ID_DONE => {
                sink.flush().await?;
                return Ok(total);
            }
            SYNC_ID_FAIL => {
                let msg = read_fail_message(stream, len).await?;
                return Err(ProtocolError::coded(
                    "ADB_SYNC_FAILED",
                    format!("sync RECV {remote_path} failed: {msg}"),
                ));
            }
            other => return Err(unexpected(other, "RECV")),
        }
    }
}

/// Politely end a `sync:` session.
pub async fn sync_quit<S>(stream: &mut S) -> ProtocolResult<()>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(&encode_sync_request(SYNC_ID_QUIT, &[]))
        .await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Minimal in-memory `adbd` sync responder backed by a `HashMap` filesystem.
    pub(crate) async fn fake_sync_server(
        mut s: tokio::io::DuplexStream,
        mut files: std::collections::HashMap<String, (u32, Vec<u8>)>,
    ) -> std::collections::HashMap<String, (u32, Vec<u8>)> {
        loop {
            let mut hdr = [0u8; 8];
            if s.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let (id, len) = decode_sync_header(&hdr);
            let mut payload = vec![0u8; len as usize];
            if id != SYNC_ID_QUIT {
                s.read_exact(&mut payload).await.unwrap();
            }
            match id {
                SYNC_ID_STAT => {
                    let path = String::from_utf8(payload).unwrap();
                    let mut reply = SYNC_ID_STAT.to_vec();
                    match files.get(&path) {
                        Some((mode, data)) => {
                            reply.extend_from_slice(&mode.to_le_bytes());
                            reply.extend_from_slice(&(data.len() as u32).to_le_bytes());
                            reply.extend_from_slice(&1_700_000_000u32.to_le_bytes());
                        }
                        None => reply.extend_from_slice(&[0u8; 12]),
                    }
                    s.write_all(&reply).await.unwrap();
                }
                SYNC_ID_SEND => {
                    let spec = String::from_utf8(payload).unwrap();
                    let (path, mode) = spec.rsplit_once(',').unwrap();
                    let mode: u32 = mode.parse().unwrap();
                    let mut data = Vec::new();
                    loop {
                        let mut h = [0u8; 8];
                        s.read_exact(&mut h).await.unwrap();
                        let (cid, clen) = decode_sync_header(&h);
                        if cid == SYNC_ID_DONE {
                            break;
                        }
                        assert_eq!(cid, SYNC_ID_DATA);
                        assert!(clen as usize <= SYNC_MAX_CHUNK);
                        let mut chunk = vec![0u8; clen as usize];
                        s.read_exact(&mut chunk).await.unwrap();
                        data.extend_from_slice(&chunk);
                    }
                    if path.starts_with("/system/") {
                        let msg = b"Read-only file system";
                        let mut reply = SYNC_ID_FAIL.to_vec();
                        reply.extend_from_slice(&(msg.len() as u32).to_le_bytes());
                        reply.extend_from_slice(msg);
                        s.write_all(&reply).await.unwrap();
                    } else {
                        files.insert(path.to_string(), (mode, data));
                        s.write_all(&encode_sync_request(SYNC_ID_OKAY, &[]))
                            .await
                            .unwrap();
                    }
                }
                SYNC_ID_RECV => {
                    let path = String::from_utf8(payload).unwrap();
                    match files.get(&path) {
                        Some((_, data)) => {
                            for chunk in data.chunks(SYNC_MAX_CHUNK) {
                                s.write_all(&encode_sync_request(SYNC_ID_DATA, chunk))
                                    .await
                                    .unwrap();
                            }
                            s.write_all(&encode_sync_request(SYNC_ID_DONE, &[]))
                                .await
                                .unwrap();
                        }
                        None => {
                            let msg = b"No such file or directory";
                            let mut reply = SYNC_ID_FAIL.to_vec();
                            reply.extend_from_slice(&(msg.len() as u32).to_le_bytes());
                            reply.extend_from_slice(msg);
                            s.write_all(&reply).await.unwrap();
                        }
                    }
                }
                SYNC_ID_QUIT => break,
                _ => panic!("unexpected sync id"),
            }
            s.flush().await.unwrap();
        }
        files
    }

    #[tokio::test]
    async fn sync_send_stat_recv_roundtrip_over_duplex() {
        let (mut client, server) = tokio::io::duplex(8 * 1024);
        let srv = tokio::spawn(fake_sync_server(server, Default::default()));

        // 150 KiB payload spans 3 DATA chunks.
        let data: Vec<u8> = (0..150 * 1024).map(|i| (i & 0xFF) as u8).collect();
        sync_send(&mut client, "/data/local/tmp/a.bin", 0o644, &data, 1)
            .await
            .unwrap();
        let st = sync_stat(&mut client, "/data/local/tmp/a.bin")
            .await
            .unwrap();
        assert!(st.exists());
        assert!(st.is_file());
        assert!(!st.is_dir());
        assert_eq!(st.size as usize, data.len());
        assert_eq!(st.mode & 0o7777, 0o644);

        let missing = sync_stat(&mut client, "/data/local/tmp/nope")
            .await
            .unwrap();
        assert!(!missing.exists());

        let mut sink = Vec::new();
        let n = sync_recv(&mut client, "/data/local/tmp/a.bin", &mut sink, u64::MAX)
            .await
            .unwrap();
        assert_eq!(n as usize, data.len());
        assert_eq!(sink, data);

        // Size cap enforced.
        let mut small = Vec::new();
        let err = sync_recv(&mut client, "/data/local/tmp/a.bin", &mut small, 1024)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "FILE_TOO_LARGE");
        sync_quit(&mut client).await.unwrap_or(());
        drop(client);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn sync_reports_fail_messages_and_rejects_bad_paths() {
        let (mut client, server) = tokio::io::duplex(8 * 1024);
        let srv = tokio::spawn(fake_sync_server(server, Default::default()));
        let err = sync_send(&mut client, "/system/bin/x", 0o755, b"x", 0)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "ADB_SYNC_FAILED");
        assert!(err.to_string().contains("Read-only"));

        let mut sink = Vec::new();
        let err = sync_recv(&mut client, "/sdcard/missing", &mut sink, u64::MAX)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "ADB_SYNC_FAILED");
        assert!(err.to_string().contains("No such file"));

        let long = "/".repeat(SYNC_MAX_PATH + 1);
        assert_eq!(
            sync_stat(&mut client, &long).await.unwrap_err().code(),
            "ADB_SYNC_BAD_PATH"
        );
        sync_quit(&mut client).await.unwrap();
        srv.await.unwrap();
    }

    #[test]
    fn encodes_sync_headers_little_endian() {
        let req = encode_sync_request(SYNC_ID_STAT, b"/sdcard");
        assert_eq!(&req[..4], b"STAT");
        assert_eq!(&req[4..8], &7u32.to_le_bytes());
        let mut hdr = [0u8; 8];
        hdr.copy_from_slice(&req[..8]);
        assert_eq!(decode_sync_header(&hdr), (SYNC_ID_STAT, 7));
    }
}
