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

mod io;

pub(crate) use self::io::*;

pub fn body_full(content: impl Into<hyper::body::Bytes>) -> BoxBody<Bytes, anyhow::Error> {
    Full::new(content.into())
        .map_err(anyhow::Error::new)
        .boxed()
}

pub(crate) const MAX_DRAIN_BYTES: usize = 64 * 1024;

pub(crate) const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

pub(crate) fn has_connection_close<B>(res: &Response<B>) -> bool {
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
