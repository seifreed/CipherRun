// `Connection: close` for answers given before the request body was read.
//
// hyper closes an HTTP/1.1 connection whose request body was left unread
// once the response is written (it drains only what is already buffered).
// RFC 9112 §9.6 asks a server that closes to say so with `Connection: close`;
// without it a keep-alive client (urllib3, the SDKs) sends its next request
// on the closing connection and gets a reset. Any early answer can leave the
// body unread: 401/403 from authentication, 429 from the throttles, 413/415
// and query or path rejections from the extractors, timeouts.

use axum::{
    body::{Body, Bytes},
    extract::Request,
    http::{HeaderValue, header},
    middleware::Next,
    response::Response,
};
use http_body::{Frame, SizeHint};
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll};

/// Request body that records when it has been read to its end.
struct TrackedBody {
    inner: Body,
    finished: Arc<AtomicBool>,
}

impl http_body::Body for TrackedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if matches!(polled, Poll::Ready(None)) || self.inner.is_end_stream() {
            self.finished.store(true, Ordering::Release);
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[rustfmt::skip]
fn log_unread_body(status: u16) { tracing::debug!(event_name = "api.request.body_unread", http_status = status, outcome = "connection_close", "Response sent before the request body was read; closing the connection"); }

/// Add `Connection: close` to a response sent before its request body was
/// read to the end.
pub async fn close_on_unread_body(req: Request, next: Next) -> Response {
    if http_body::Body::is_end_stream(req.body()) {
        return next.run(req).await;
    }
    let finished = Arc::new(AtomicBool::new(false));
    let tracked = finished.clone();
    let req = req.map(|inner| {
        Body::new(TrackedBody {
            inner,
            finished: tracked,
        })
    });
    let mut response = next.run(req).await;
    if !finished.load(Ordering::Acquire) {
        log_unread_body(response.status().as_u16());
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, http::StatusCode, routing::post};
    use tower::ServiceExt;

    fn app() -> Router {
        Router::new()
            .route(
                "/read",
                post(|body: Bytes| async move { body.len().to_string() }),
            )
            .route("/ignore", post(|| async { StatusCode::UNAUTHORIZED }))
            .layer(axum::middleware::from_fn(close_on_unread_body))
    }

    async fn send(path: &str, body: Body) -> Response {
        app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn unread_body_closes_the_connection() {
        let response = send("/ignore", Body::from("x".repeat(64))).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[header::CONNECTION], "close");
    }

    #[tokio::test]
    async fn read_body_keeps_the_connection() {
        let response = send("/read", Body::from("x".repeat(64))).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key(header::CONNECTION));
    }

    #[tokio::test]
    async fn empty_body_keeps_the_connection() {
        let response = send("/ignore", Body::empty()).await;

        assert!(!response.headers().contains_key(header::CONNECTION));
    }

    #[tokio::test]
    async fn streamed_body_read_to_the_end_keeps_the_connection() {
        let chunks = futures::stream::iter([Ok::<_, std::io::Error>(Bytes::from("ab"))]);
        let response = send("/read", Body::from_stream(chunks)).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key(header::CONNECTION));
    }

    #[test]
    fn tracked_body_forwards_size_hint() {
        let body = TrackedBody {
            inner: Body::from("abc"),
            finished: Arc::new(AtomicBool::new(false)),
        };

        assert_eq!(http_body::Body::size_hint(&body).exact(), Some(3));
        assert!(!http_body::Body::is_end_stream(&body));
    }
}
