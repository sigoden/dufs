use bytes::{Bytes, BytesMut};
use futures_util::Stream;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::{
    body::{Body, Incoming},
    header::{HeaderValue, CONNECTION},
    Response, Version,
};
use std::{
    future::Future,
    io::{self, IoSlice},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;
use tokio_util::io::poll_read_buf;

#[derive(Debug)]
pub struct IncomingStream {
    inner: Incoming,
}

impl IncomingStream {
    pub fn new(inner: Incoming) -> Self {
        Self { inner }
    }
}

impl Stream for IncomingStream {
    type Item = Result<Bytes, anyhow::Error>;

    #[inline]
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match futures_util::ready!(Pin::new(&mut self.inner).poll_frame(cx)?) {
                Some(frame) => match frame.into_data() {
                    Ok(data) => return Poll::Ready(Some(Ok(data))),
                    Err(_frame) => {}
                },
                None => return Poll::Ready(None),
            }
        }
    }
}

pin_project_lite::pin_project! {
    pub struct LengthLimitedStream<R> {
        #[pin]
        reader: Option<R>,
        remaining: usize,
        buf: BytesMut,
        capacity: usize,
    }
}

impl<R> LengthLimitedStream<R> {
    pub fn new(reader: R, limit: usize) -> Self {
        Self {
            reader: Some(reader),
            remaining: limit,
            buf: BytesMut::new(),
            capacity: 4096,
        }
    }
}

impl<R: AsyncRead> Stream for LengthLimitedStream<R> {
    type Item = std::io::Result<Bytes>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut this = self.as_mut().project();

        if *this.remaining == 0 {
            self.project().reader.set(None);
            return Poll::Ready(None);
        }

        let reader = match this.reader.as_pin_mut() {
            Some(r) => r,
            None => return Poll::Ready(None),
        };

        if this.buf.capacity() == 0 {
            this.buf.reserve(*this.capacity);
        }

        match poll_read_buf(reader, cx, &mut this.buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => {
                self.project().reader.set(None);
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(Ok(0)) => {
                self.project().reader.set(None);
                Poll::Ready(None)
            }
            Poll::Ready(Ok(_)) => {
                let mut chunk = this.buf.split();
                let chunk_size = (*this.remaining).min(chunk.len());
                chunk.truncate(chunk_size);
                *this.remaining -= chunk_size;
                Poll::Ready(Some(Ok(chunk.freeze())))
            }
        }
    }
}

pub fn body_full(content: impl Into<hyper::body::Bytes>) -> BoxBody<Bytes, anyhow::Error> {
    Full::new(content.into())
        .map_err(anyhow::Error::new)
        .boxed()
}

/// Applies a single deadline until hyper-util's auto builder has determined
/// whether the connection is HTTP/1 or HTTP/2. This only covers protocol
/// detection (including a complete HTTP/2 preface); after HTTP/1 is selected,
/// hyper's header read timeout covers the request headers. Without this, a
/// client that sends nothing (or stalls partway through the HTTP/2 preface)
/// can hold a connection open before the HTTP/1 header timeout starts.
pub struct StartupTimeoutIo<T> {
    inner: T,
    deadline: Option<Pin<Box<Sleep>>>,
    matched: usize,
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

impl<T> StartupTimeoutIo<T> {
    pub fn new(inner: T, timeout: Duration) -> Self {
        Self {
            inner,
            deadline: (!timeout.is_zero()).then(|| Box::pin(tokio::time::sleep(timeout))),
            matched: 0,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for StartupTimeoutIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(deadline) = this.deadline.as_mut() {
            if deadline.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for request header",
                )));
            }
        }
        let prev = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let read = &buf.filled()[prev..];
                if read.is_empty() {
                    this.deadline = None;
                    return Poll::Ready(Ok(()));
                }
                if this.deadline.is_some() {
                    for &byte in read {
                        if byte != H2_PREFACE[this.matched] {
                            this.deadline = None;
                            break;
                        }
                        this.matched += 1;
                        if this.matched == H2_PREFACE.len() {
                            // The protocol has been detected as HTTP/2.
                            this.deadline = None;
                            break;
                        }
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for StartupTimeoutIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

const LINGER_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Half-closes the write side of a connection and drains any bytes the client
/// still sends before dropping the socket. Without this, closing a socket while
/// a rejected request body is still in flight can make the kernel send a TCP
/// reset and discard the response, which breaks clients such as the Windows
/// WebDAV redirector.
///
/// Lingering is only performed when the service marks the connection as closing
/// early with an unread body. There is deliberately no byte cap on the drain:
/// clients that do not read an early response until they finish sending their
/// body need the entire residual body drained to avoid a reset. The timeout
/// bounds how long a connection can be held after the response is flushed, and
/// normal connections never enter this path.
pub struct LingerCloseIo<T> {
    inner: T,
    linger_needed: Arc<AtomicBool>,
    linger_timeout: Duration,
    shutdown_complete: bool,
    deadline: Option<Pin<Box<Sleep>>>,
    done: bool,
}

impl<T> LingerCloseIo<T> {
    pub fn new(inner: T, linger_needed: Arc<AtomicBool>) -> Self {
        Self::with_timeout(inner, linger_needed, LINGER_CLOSE_TIMEOUT)
    }

    fn with_timeout(inner: T, linger_needed: Arc<AtomicBool>, linger_timeout: Duration) -> Self {
        Self {
            inner,
            linger_needed,
            linger_timeout,
            shutdown_complete: false,
            deadline: None,
            done: false,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for LingerCloseIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for LingerCloseIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(Ok(()));
        }
        if !this.shutdown_complete {
            match Pin::new(&mut this.inner).poll_shutdown(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    this.shutdown_complete = true;
                    if this.linger_needed.load(Ordering::Acquire) && !this.linger_timeout.is_zero()
                    {
                        this.deadline = Some(Box::pin(tokio::time::sleep(this.linger_timeout)));
                    }
                }
            }
        }
        let Some(deadline) = this.deadline.as_mut() else {
            this.done = true;
            return Poll::Ready(Ok(()));
        };
        loop {
            if deadline.as_mut().poll(cx).is_ready() {
                this.done = true;
                return Poll::Ready(Ok(()));
            }
            let mut buf = [0u8; 4096];
            let mut read_buf = ReadBuf::new(&mut buf);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(_)) => {
                    this.done = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(())) if read_buf.filled().is_empty() => {
                    this.done = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(())) => {}
            }
        }
    }
}

const MAX_DRAIN_BYTES: usize = 64 * 1024;
const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

fn has_connection_close<B>(res: &Response<B>) -> bool {
    res.headers().get_all(CONNECTION).iter().any(|v| {
        v.to_str().ok().is_some_and(|v| {
            v.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
        })
    })
}

/// Drain small unread HTTP/1.1 request bodies (such as WebDAV `PROPFIND` XML or
/// rejected `401` requests) before returning a response so `hyper` keeps the
/// keep-alive connection open. If the unread body exceeds the cap or times out,
/// explicitly send `Connection: close` so clients do not pool a closing socket.
pub async fn drain_or_close_body<B>(
    mut body: Incoming,
    req_version: Version,
    expect_continue: bool,
    res: &mut Response<B>,
) -> bool {
    if req_version != Version::HTTP_11 || body.is_end_stream() {
        return false;
    }
    if has_connection_close(res) {
        // Write the response immediately. `LingerCloseIo` drains remaining
        // request bytes before dropping the socket so the response is not lost
        // to a TCP reset.
        return true;
    }

    // Polling the body would make hyper send `100 Continue` before the final
    // response. For a rejected request, that invites the client to upload the
    // body first. Skip draining and tell the client the connection will close.
    if expect_continue {
        res.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
        return true;
    }

    let mut drained: usize = 0;
    let ok = tokio::time::timeout(DRAIN_TIMEOUT, async {
        while let Some(frame) = body.frame().await {
            match frame {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref() {
                        drained = drained.saturating_add(data.len());
                        if drained > MAX_DRAIN_BYTES {
                            return false;
                        }
                    }
                }
                Err(_) => return false,
            }
        }
        true
    })
    .await
    .unwrap_or(false);

    if !ok {
        res.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn linger_close_drains_remaining_peer_bytes() {
        let (mut client, server) = tokio::io::duplex(64);
        let mut io = LingerCloseIo::with_timeout(
            server,
            Arc::new(AtomicBool::new(true)),
            Duration::from_secs(1),
        );

        let writer = tokio::spawn(async move {
            for _ in 0..64 {
                client.write_all(&[b'x'; 1024]).await.unwrap();
            }
        });

        io.shutdown().await.unwrap();
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn linger_close_is_skipped_when_not_needed() {
        let (_client, server) = tokio::io::duplex(64);
        let mut io = LingerCloseIo::with_timeout(
            server,
            Arc::new(AtomicBool::new(false)),
            Duration::from_secs(2),
        );

        tokio::time::timeout(Duration::from_millis(500), io.shutdown())
            .await
            .expect("shutdown should not linger without unread body")
            .unwrap();
    }

    #[tokio::test]
    async fn linger_close_times_out_when_peer_stays_open() {
        let (_client, server) = tokio::io::duplex(64);
        let mut io = LingerCloseIo::with_timeout(
            server,
            Arc::new(AtomicBool::new(true)),
            Duration::from_millis(50),
        );
        let start = std::time::Instant::now();

        tokio::time::timeout(Duration::from_secs(1), io.shutdown())
            .await
            .unwrap()
            .unwrap();
        assert!(start.elapsed() >= Duration::from_millis(40));
    }

    #[tokio::test]
    async fn startup_timeout_clears_after_complete_h2_preface() {
        let (mut client, server) = tokio::io::duplex(64);
        let mut io = StartupTimeoutIo::new(server, Duration::from_millis(50));

        client.write_all(H2_PREFACE).await.unwrap();
        let mut preface = [0u8; H2_PREFACE.len()];
        io.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, H2_PREFACE);
        assert!(
            io.deadline.is_none(),
            "deadline should clear after the complete HTTP/2 preface"
        );

        tokio::time::sleep(Duration::from_millis(100)).await;
        client.write_all(b"x").await.unwrap();
        let mut byte = [0u8; 1];
        io.read_exact(&mut byte).await.unwrap();
        assert_eq!(byte, [b'x']);
    }
}
