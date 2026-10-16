use std::{
    any::Any,
    pin::Pin,
    task::{Context, Poll},
};

use axum::body::Bytes;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Frame, SizeHint};
use pin_project_lite::pin_project;
use tower::BoxError;

use crate::utils::{internal_error, response};

use http::Request;
use http_body_util::combinators::UnsyncBoxBody;
use hyper::body::Incoming;
use tower::util::BoxCloneService;

/// convenience type suitable for Futures returned by by Service impls
pub type SvcBoxFut<R, E> =
    Pin<Box<dyn Future<Output = std::result::Result<R, E>> + Send + 'static>>;
// OPTIMIZE: replace body with the wrapper body type
pub type Body = UnsyncBoxBody<Bytes, BoxError>;
pub type HyperService = BoxCloneService<Request<Incoming>, Response<Body>, anyhow::Error>;

/*
* Services are permitted to panic if call is invoked without obtaining Poll::Ready(Ok(())) from poll_ready.
* You should therefore be careful when cloning services for example to move them into boxed futures.
* Even though the original service is ready, the clone might not be.
*/
/// helper function to safely clone a service, see comment
pub fn svc_clone<S: Clone + Sized>(inner: &mut S) -> S {
    let clone = inner.clone();
    // take the service that was ready
    std::mem::replace(inner, clone)
}

/// creates a new boxed future error, suitable for early returns in service impls
pub fn boxfut_err<R>(e: impl std::fmt::Display) -> SvcBoxFut<R, BoxError> {
    let err: BoxError = e.to_string().into();
    Box::pin(async { Err(err) })
}

/// creates a new boxed future HTTP response, suitable for early returns in service impls
pub fn boxfut_res<E>(status: StatusCode) -> SvcBoxFut<Response<Body>, E> {
    let resp = response(status);
    Box::pin(async { Ok(resp) })
}

/// handle for tower_http panic middleware
pub fn panic_handler(err: Box<dyn Any + Send + 'static>) -> Response<Body> {
    let details = if let Some(s) = err.downcast_ref::<String>() {
        s.clone()
    } else if let Some(s) = err.downcast_ref::<&str>() {
        s.to_string()
    } else {
        "Unknown panic message".to_string()
    };
    tracing::error!(details, "request caused a panic");

    internal_error()
}

// creats an empty body, suitable for leaf services
pub fn empty() -> Body {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

// creats an empty body, suitable for leaf services
pub fn full<T: Into<Bytes>>(chunk: T) -> Body {
    Full::new(chunk.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

pin_project! {
    /// helper struct and function for service futures allowing to pass the nested
    /// response body or return a HTTP message without a boxed future
    pub struct ResponseBody<B> {
        #[pin]
        inner: ResponseBodyInner<B>
    }
}

impl<B> ResponseBody<B> {
    /// create a new body with a message
    pub(crate) fn with_msg(str: &str) -> Self {
        Self {
            inner: ResponseBodyInner::Custom {
                body: Full::from(str.to_string()),
            },
        }
    }

    /// create a empty body
    pub(crate) fn empty() -> Self {
        Self {
            inner: ResponseBodyInner::Empty,
        }
    }

    /// create a empty body
    pub(crate) fn new(data: impl Into<Bytes>) -> Self {
        Self {
            inner: ResponseBodyInner::Custom {
                body: Full::new(data.into()),
            },
        }
    }

    /// wraps the body, use this if you want to pass the body unaltered
    pub(crate) fn wrap(body: B) -> Self {
        Self {
            inner: ResponseBodyInner::Wrapped { body },
        }
    }
}

pin_project! {
    #[project = BodyProj]
    pub enum ResponseBodyInner<B> {
        Custom {
            // OPTIMIZE: change this to a Full<Bytes> type
            #[pin]
            body: Full<Bytes>,
        },
        Wrapped {
            #[pin]
            body: B
        },
        Empty,
    }
}

impl<B> hyper::body::Body for ResponseBody<B>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.project().inner.project() {
            BodyProj::Custom { body } => body.poll_frame(cx).map_err(Into::into),
            BodyProj::Wrapped { body } => body.poll_frame(cx).map_err(Into::into),
            BodyProj::Empty => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.inner {
            ResponseBodyInner::Custom { body } => body.is_end_stream(),
            ResponseBodyInner::Wrapped { body } => body.is_end_stream(),
            ResponseBodyInner::Empty => true,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.inner {
            ResponseBodyInner::Custom { body } => body.size_hint(),
            ResponseBodyInner::Wrapped { body } => body.size_hint(),
            ResponseBodyInner::Empty => SizeHint::with_exact(0),
        }
    }
}
