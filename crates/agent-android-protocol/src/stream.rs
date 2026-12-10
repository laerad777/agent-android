//! Transport-agnostic duplex byte stream used by the helper DEX, helper video/audio channels
//! and scrcpy sockets, so the same client code runs over the ADB smart socket (TCP 5037),
//! a loopback `TcpStream` (tests / `adb forward`) or a serverless [`crate::DirectAdbStream`]
//! (`--direct-adb`, zero `adb` binary spawn).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Any `AsyncRead + AsyncWrite + Unpin + Send` byte stream.
pub trait AdbStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}

impl<T> AdbStream for T where T: AsyncRead + AsyncWrite + Unpin + Send + Sync + ?Sized {}

/// Type-erased [`AdbStream`] (`Box<dyn AdbStream>`), itself `AsyncRead + AsyncWrite + Unpin + Send`.
pub struct BoxedAdbStream {
    inner: Box<dyn AdbStream + 'static>,
}

impl BoxedAdbStream {
    /// Erase the concrete stream type.
    pub fn new<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    {
        Self {
            inner: Box::new(stream),
        }
    }
}

impl std::fmt::Debug for BoxedAdbStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoxedAdbStream").finish_non_exhaustive()
    }
}

impl AsyncRead for BoxedAdbStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoxedAdbStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn boxed_stream_roundtrips_over_duplex() {
        let (a, b) = tokio::io::duplex(64);
        let mut a = BoxedAdbStream::new(a);
        let mut b = BoxedAdbStream::new(b);
        a.write_all(b"hello").await.unwrap();
        a.flush().await.unwrap();
        let mut buf = [0u8; 5];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
    }
}
