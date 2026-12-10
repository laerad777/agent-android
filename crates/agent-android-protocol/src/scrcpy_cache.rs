//! Official `scrcpy-server` JAR cache with SHA-256 verification and pure-Rust HTTPS download.
//!
//! Never performs network access when `allow_download == false` (all offline tests run with
//! `allow_download = false`). Uses `rustls` + `rustls-rustcrypto` + `webpki-roots` when
//! downloading from GitHub Releases so zero C/C++ TLS libraries or `curl` binaries are required.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::error::{ProtocolError, ProtocolResult};
use crate::scrcpy::find_scrcpy_server_jar;

/// Pinned official Genymobile `scrcpy-server` release version.
pub const SCRCPY_SERVER_VERSION: &str = "3.3.4";
/// Official GitHub Release download URL for the pinned `scrcpy-server` JAR.
pub const SCRCPY_SERVER_URL: &str =
    "https://github.com/Genymobile/scrcpy/releases/download/v3.3.4/scrcpy-server-v3.3.4";
/// Official SHA-256 checksum (from Genymobile `SHA256SUMS.txt` for `v3.3.4`).
pub const SCRCPY_SERVER_SHA256: &str =
    "8588238c9a5a00aa542906b6ec7e6d5541d9ffb9b5d0f6e1bc0e365e2303079e";

const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_JAR_BYTES: usize = 16 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

/// Compute lowercase hex SHA-256 of an arbitrary byte slice.
pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Verify that `jar_path` exists, is a regular file, and matches `expected_sha256` (case-insensitive).
pub fn verify_scrcpy_jar_sha256(jar_path: &Path, expected_sha256: &str) -> ProtocolResult<bool> {
    let expected = expected_sha256.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ProtocolError::coded(
            "INVALID_PARAMS",
            format!("Invalid expected SHA-256 hex digest `{expected_sha256}`."),
        ));
    }
    let bytes = std::fs::read(jar_path)?;
    Ok(sha256_bytes_hex(&bytes) == expected)
}

/// Expected filename inside `cache_dir` for the pinned `scrcpy-server` release.
pub fn cached_scrcpy_jar_path(cache_dir: &Path) -> PathBuf {
    cache_dir.join(format!("scrcpy-server-v{SCRCPY_SERVER_VERSION}"))
}

/// Resolution result returned by [`resolve_or_cache_scrcpy_server_jar`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrcpyServerCacheStatus {
    pub path: PathBuf,
    pub source: String,
    pub sha256_verified: bool,
}

/// Resolve `scrcpy-server` strictly inside `cache_dir` (verified against `expected_sha256`),
/// without checking host `/usr/share/scrcpy` paths. Never downloads when `allow_download == false`.
pub async fn resolve_cached_scrcpy_jar_in_dir(
    cache_dir: &Path,
    expected_sha256: &str,
    allow_download: bool,
) -> ProtocolResult<ScrcpyServerCacheStatus> {
    let cached = cached_scrcpy_jar_path(cache_dir);
    if cached.is_file() && verify_scrcpy_jar_sha256(&cached, expected_sha256)? {
        return Ok(ScrcpyServerCacheStatus {
            path: cached,
            source: "cache".to_string(),
            sha256_verified: true,
        });
    }

    if !allow_download {
        return Err(ProtocolError::with_hint(
            "SCRCPY_SERVER_NOT_FOUND",
            format!(
                "scrcpy-server v{SCRCPY_SERVER_VERSION} not found in {}",
                cached.display()
            ),
            "Set AGENT_ANDROID_SCRCPY_SERVER or pass allow_download=true to cache the verified JAR.",
        ));
    }

    let bytes = download_https_pure_rust(SCRCPY_SERVER_URL, DOWNLOAD_TIMEOUT).await?;
    let actual_sha = sha256_bytes_hex(&bytes);
    if actual_sha != expected_sha256.trim().to_ascii_lowercase() {
        return Err(ProtocolError::coded(
            "SCRCPY_SHA256_MISMATCH",
            format!(
                "Downloaded scrcpy-server SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}."
            ),
        ));
    }

    std::fs::create_dir_all(cache_dir)?;
    write_cached_jar(&cached, &bytes)?;
    Ok(ScrcpyServerCacheStatus {
        path: cached,
        source: "downloaded".to_string(),
        sha256_verified: true,
    })
}

/// Resolve `scrcpy-server` from `AGENT_ANDROID_SCRCPY_SERVER`/host install paths, then `cache_dir`
/// (verified against [`SCRCPY_SERVER_SHA256`]), optionally downloading over pure-Rust TLS 1.3
/// when `allow_download == true`.
///
/// Offline callers and unit tests pass `allow_download = false`, guaranteeing zero network I/O.
pub async fn resolve_or_cache_scrcpy_server_jar(
    cache_dir: &Path,
    allow_download: bool,
) -> ProtocolResult<ScrcpyServerCacheStatus> {
    if let Some(host_jar) = find_scrcpy_server_jar() {
        let verified = verify_scrcpy_jar_sha256(&host_jar, SCRCPY_SERVER_SHA256).unwrap_or(false);
        return Ok(ScrcpyServerCacheStatus {
            path: host_jar,
            source: "host".to_string(),
            sha256_verified: verified,
        });
    }
    resolve_cached_scrcpy_jar_in_dir(cache_dir, SCRCPY_SERVER_SHA256, allow_download).await
}

fn write_cached_jar(path: &Path, bytes: &[u8]) -> ProtocolResult<()> {
    let tmp = path.with_extension("tmp");
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, bytes)?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

async fn download_https_pure_rust(start_url: &str, timeout: Duration) -> ProtocolResult<Vec<u8>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls_rustcrypto::provider());
    let cfg = Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| {
                ProtocolError::coded("SCRCPY_DOWNLOAD_ERROR", format!("TLS init failed: {e}"))
            })?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = TlsConnector::from(cfg);

    let mut current_url = start_url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let (host, port, path) = parse_https_url(&current_url)?;
        let tcp = tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
            .await
            .map_err(|_| {
                ProtocolError::coded("SCRCPY_DOWNLOAD_TIMEOUT", "HTTPS connect timed out.")
            })??;
        let server_name = ServerName::try_from(host.clone()).map_err(|_| {
            ProtocolError::coded("SCRCPY_DOWNLOAD_ERROR", format!("Invalid host `{host}`."))
        })?;
        let mut tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| ProtocolError::coded("SCRCPY_DOWNLOAD_TIMEOUT", "TLS timed out."))?
            .map_err(|e| {
                ProtocolError::coded("SCRCPY_DOWNLOAD_ERROR", format!("TLS connect failed: {e}"))
            })?;

        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: agent-android/0.2\r\nAccept: application/octet-stream\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let n = tokio::time::timeout(timeout, tls.read(&mut chunk))
                .await
                .map_err(|_| {
                    ProtocolError::coded("SCRCPY_DOWNLOAD_TIMEOUT", "Read timed out.")
                })??;
            if n == 0 {
                break;
            }
            if raw.len() + n > MAX_JAR_BYTES + 64 * 1024 {
                return Err(ProtocolError::coded(
                    "SCRCPY_DOWNLOAD_ERROR",
                    "Downloaded payload exceeded size cap.",
                ));
            }
            raw.extend_from_slice(&chunk[..n]);
        }

        let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err(ProtocolError::coded(
                "SCRCPY_DOWNLOAD_ERROR",
                "Malformed HTTP response.",
            ));
        };
        let head = String::from_utf8_lossy(&raw[..hdr_end]);
        let body = &raw[hdr_end + 4..];
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = head.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("location") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            }) {
                current_url = loc;
                continue;
            }
        }
        if status != 200 {
            return Err(ProtocolError::coded(
                "SCRCPY_DOWNLOAD_ERROR",
                format!("HTTP {status} downloading {current_url}"),
            ));
        }

        let is_chunked = head.lines().any(|l| {
            l.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
            })
        });
        return if is_chunked {
            decode_http_chunked(body)
        } else {
            Ok(body.to_vec())
        };
    }

    Err(ProtocolError::coded(
        "SCRCPY_DOWNLOAD_ERROR",
        "Too many HTTPS redirects.",
    ))
}

fn parse_https_url(url: &str) -> ProtocolResult<(String, u16, String)> {
    let rest = url.strip_prefix("https://").ok_or_else(|| {
        ProtocolError::coded(
            "SCRCPY_DOWNLOAD_ERROR",
            format!("Only https:// URLs are allowed (got `{url}`)."),
        )
    })?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>().map_err(|_| {
                ProtocolError::coded("SCRCPY_DOWNLOAD_ERROR", "Invalid HTTPS port.")
            })?,
        ),
        None => (host_port.to_string(), 443),
    };
    Ok((host, port, path.to_string()))
}

fn decode_http_chunked(mut data: &[u8]) -> ProtocolResult<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err(ProtocolError::coded(
                "SCRCPY_DOWNLOAD_ERROR",
                "Truncated chunked HTTP response.",
            ));
        };
        let len_str = std::str::from_utf8(&data[..pos])
            .map_err(|_| ProtocolError::coded("SCRCPY_DOWNLOAD_ERROR", "Bad chunk size."))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(len_str, 16)
            .map_err(|_| ProtocolError::coded("SCRCPY_DOWNLOAD_ERROR", "Invalid hex chunk len."))?;
        data = &data[pos + 2..];
        if chunk_len == 0 {
            break;
        }
        if data.len() < chunk_len + 2 {
            return Err(ProtocolError::coded(
                "SCRCPY_DOWNLOAD_ERROR",
                "Truncated HTTP chunk body.",
            ));
        }
        out.extend_from_slice(&data[..chunk_len]);
        data = &data[chunk_len + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_scrcpy_jar_sha256_works_offline() {
        let dir = tempfile::tempdir().unwrap();
        let jar = dir.path().join("scrcpy-server.jar");
        let payload = b"mock-scrcpy-jar-bytes-v3.3.4";
        std::fs::write(&jar, payload).unwrap();
        let digest = sha256_bytes_hex(payload);

        assert!(verify_scrcpy_jar_sha256(&jar, &digest).unwrap());
        assert!(verify_scrcpy_jar_sha256(&jar, &digest.to_ascii_uppercase()).unwrap());
        assert!(!verify_scrcpy_jar_sha256(&jar, SCRCPY_SERVER_SHA256).unwrap());
    }

    #[tokio::test]
    async fn resolve_or_cache_never_downloads_when_disallowed_and_uses_valid_cache() {
        let dir = tempfile::tempdir().unwrap();
        let err = resolve_cached_scrcpy_jar_in_dir(dir.path(), SCRCPY_SERVER_SHA256, false)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "SCRCPY_SERVER_NOT_FOUND");

        // Write a corrupt cached jar (wrong sha256) -> still rejected without downloading.
        let cached = cached_scrcpy_jar_path(dir.path());
        std::fs::write(&cached, b"corrupt").unwrap();
        let err2 = resolve_cached_scrcpy_jar_in_dir(dir.path(), SCRCPY_SERVER_SHA256, false)
            .await
            .unwrap_err();
        assert_eq!(err2.code(), "SCRCPY_SERVER_NOT_FOUND");

        // Write a valid cached jar matching expected sha256 -> resolved offline from cache!
        let valid_bytes = b"valid-cached-scrcpy-jar";
        let valid_sha = sha256_bytes_hex(valid_bytes);
        std::fs::write(&cached, valid_bytes).unwrap();
        let ok = resolve_cached_scrcpy_jar_in_dir(dir.path(), &valid_sha, false)
            .await
            .unwrap();
        assert_eq!(ok.source, "cache");
        assert!(ok.sha256_verified);
        assert_eq!(ok.path, cached);

        // Check chunked HTTP decoder and URL parser cleanly offline.
        let (host, port, path) = parse_https_url(SCRCPY_SERVER_URL).unwrap();
        assert_eq!(host, "github.com");
        assert_eq!(port, 443);
        assert!(path.ends_with("scrcpy-server-v3.3.4"));
        let decoded = decode_http_chunked(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n").unwrap();
        assert_eq!(decoded, b"hello world");
    }
}
