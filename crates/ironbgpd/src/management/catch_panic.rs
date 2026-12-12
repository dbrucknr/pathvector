//! The server layer that turns a panic in a management handler into the loss
//! of a required task (issue #528, ADR-087).
//!
//! A handler changes `DaemonState` under its tokio `RwLock`, which a panic
//! does not poison: the guard is released with the change half made (a batch
//! run in the Loc-RIB but not marked to peers, say). A panic unwinds only the
//! connection's task, so without this layer the server, and the daemon, ran
//! on with the RIB and the Adj-RIB-Out in disagreement until a restart.
//!
//! [`CatchPanic`] catches a panic of a request's future, answers the request
//! with `INTERNAL`, and reports the panic to [`HandlerPanics`]. The supervisor
//! watches that as [`Task::ManagementHandler`](crate::supervision::Task), a
//! required task: the panic is logged at ERROR with the method and its
//! message, counted in `ironbgpd_task_failures_total{task="management_handler"}`,
//! and the process exits, as for any required task. A policy change, which
//! runs in a task of its own so that an abandoned call still finishes,
//! reports to the same [`HandlerPanics`] (`daemon/policy_store.rs`).
//!
//! Not covered: a panic while a streamed response (`WatchRoutes`,
//! `WatchPeers`) is polled for its next message, which happens outside the
//! request's future. Those streams read state; they do not change it.

use std::{
    future::Future,
    panic::AssertUnwindSafe,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use futures::FutureExt as _;
use tokio::sync::watch;
use tonic::{Status, body::Body};
use tower_layer::Layer;
use tower_service::Service;

use crate::supervision::panic_message;

/// Where a panic in a management handler is reported. The first report is
/// kept; the process is exiting by then.
#[derive(Clone, Debug)]
pub(crate) struct HandlerPanics(Arc<watch::Sender<Option<String>>>);

impl Default for HandlerPanics {
    fn default() -> Self {
        Self(Arc::new(watch::channel(None).0))
    }
}

impl HandlerPanics {
    /// Logs the panic of `handler` at ERROR and reports it to the supervisor.
    pub(crate) fn report(&self, handler: &str, message: &str) {
        tracing::error!(
            handler,
            panic = message,
            "management handler panicked: the daemon's state may be half-changed, so the \
             daemon exits"
        );
        let detail = format!("{handler} panicked: {message}");
        self.0.send_if_modified(|first| {
            let unset = first.is_none();
            if unset {
                *first = Some(detail);
            }
            unset
        });
    }

    /// Ends, with the first report, when a handler has panicked; until then it
    /// waits. The supervisor watches it as a required task.
    pub(crate) async fn first(self) -> Result<(), String> {
        let mut reports = self.0.subscribe();
        // `self` holds the sender, so the channel cannot close while this waits.
        let first = match reports.wait_for(Option::is_some).await {
            Ok(first) => first.clone(),
            Err(_) => None,
        };
        match first {
            Some(detail) => Err(detail),
            None => std::future::pending().await,
        }
    }

    /// The first report, if any.
    #[cfg(test)]
    pub(crate) fn reported(&self) -> Option<String> {
        self.0.borrow().clone()
    }
}

/// Catches a panic in any management request and reports it to
/// [`HandlerPanics`].
#[derive(Clone)]
pub(crate) struct CatchPanic {
    panics: HandlerPanics,
    /// Off only for the negative control `Mutant::PanicsUncaught`.
    catching: bool,
}

impl CatchPanic {
    pub(crate) fn new(panics: HandlerPanics) -> Self {
        #[cfg(test)]
        let catching =
            !crate::daemon::mutants::active(crate::daemon::mutants::Mutant::PanicsUncaught);
        #[cfg(not(test))]
        let catching = true;
        Self { panics, catching }
    }
}

impl<S> Layer<S> for CatchPanic {
    type Service = Caught<S>;

    fn layer(&self, inner: S) -> Caught<S> {
        Caught {
            inner,
            panics: self.panics.clone(),
            catching: self.catching,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Caught<S> {
    inner: S,
    panics: HandlerPanics,
    catching: bool,
}

/// The answer to a request whose handler panicked.
fn panicked(method: &str) -> http::Response<Body> {
    Status::internal(format!(
        "{method} panicked inside the daemon, which is exiting: what it changed is unknown"
    ))
    .into_http()
}

impl<S, B> Service<http::Request<B>> for Caught<S>
where
    S: Service<http::Request<B>, Response = http::Response<Body>>,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        if !self.catching {
            return Box::pin(self.inner.call(request));
        }
        let method = request.uri().path().to_owned();
        let panics = self.panics.clone();
        let inner = &mut self.inner;
        let response = match std::panic::catch_unwind(AssertUnwindSafe(|| inner.call(request))) {
            Ok(response) => response,
            Err(payload) => {
                panics.report(&method, &panic_message(payload));
                return Box::pin(async move { Ok(panicked(&method)) });
            }
        };
        Box::pin(async move {
            match AssertUnwindSafe(response).catch_unwind().await {
                Ok(response) => response,
                Err(payload) => {
                    panics.report(&method, &panic_message(payload));
                    Ok(panicked(&method))
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use futures::future::BoxFuture;
    use tonic::Code;

    use super::*;

    const METHOD: &str = "/ironbgp.v1.OriginationService/OriginateRoutes";

    /// Answers `OK`, or panics in the request's future or in `call` itself.
    #[derive(Clone, Copy)]
    enum Handler {
        Answers,
        PanicsInFuture,
        PanicsInCall,
    }

    impl Service<http::Request<()>> for Handler {
        type Response = http::Response<Body>;
        type Error = Infallible;
        type Future = BoxFuture<'static, Result<Self::Response, Infallible>>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _: http::Request<()>) -> Self::Future {
            match *self {
                Self::Answers => async { Ok(Status::new(Code::Ok, "").into_http()) }.boxed(),
                Self::PanicsInFuture => async {
                    // A yield first, so the panic comes from a later poll.
                    tokio::task::yield_now().await;
                    panic!("injected handler panic")
                }
                .boxed(),
                Self::PanicsInCall => panic!("injected panic in call"),
            }
        }
    }

    fn grpc_status(response: &http::Response<Body>) -> Option<Code> {
        response
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<i32>().ok())
            .map(Code::from_i32)
    }

    async fn answer(handler: Handler, panics: &HandlerPanics) -> http::Response<Body> {
        let mut service = CatchPanic::new(panics.clone()).layer(handler);
        let request = http::Request::builder().uri(METHOD).body(()).unwrap();
        service.call(request).await.unwrap()
    }

    #[tokio::test]
    async fn a_panic_in_the_handler_is_answered_internal_and_reported_with_the_method() {
        for handler in [Handler::PanicsInFuture, Handler::PanicsInCall] {
            let panics = HandlerPanics::default();
            let response = answer(handler, &panics).await;
            assert_eq!(grpc_status(&response), Some(Code::Internal));
            let reported = panics.reported().expect("the panic is reported");
            assert!(reported.starts_with(METHOD), "{reported}");
            assert!(reported.contains("injected"), "{reported}");
            // The supervisor's watch ends with it.
            let first = tokio::time::timeout(std::time::Duration::from_secs(1), panics.first());
            assert_eq!(first.await.expect("the watch ends"), Err(reported));
        }
    }

    #[tokio::test]
    async fn a_handler_that_answers_is_untouched_and_nothing_is_reported() {
        let panics = HandlerPanics::default();
        let response = answer(Handler::Answers, &panics).await;
        assert_eq!(grpc_status(&response), Some(Code::Ok));
        assert_eq!(panics.reported(), None);
        let first =
            tokio::time::timeout(std::time::Duration::from_millis(20), panics.clone().first());
        assert!(first.await.is_err(), "the watch ended with no panic");
    }

    #[test]
    fn the_first_report_is_kept() {
        let panics = HandlerPanics::default();
        panics.report("/a", "first");
        panics.report("/b", "second");
        assert_eq!(panics.reported().as_deref(), Some("/a panicked: first"));
    }
}
