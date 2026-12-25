use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use http::{Request, Response};
use tower_layer::Layer;
use tower_service::Service;

use crate::verifier::Verifier;

/// Made by [`Verifier::require`].
#[derive(Debug, Clone)]
pub struct RequireLayer {
    verifier: Verifier,
    scopes: Arc<[String]>,
}

impl Verifier {
    /// Lets a request through when it carries a good token with every one of
    /// `scopes`, and answers 401, 403 or 503 otherwise. The caller is then in the
    /// request's extensions, as [`Claims`](crate::Claims).
    pub fn require<S: Into<String>>(&self, scopes: impl IntoIterator<Item = S>) -> RequireLayer {
        RequireLayer {
            verifier: self.clone(),
            scopes: scopes.into_iter().map(Into::into).collect(),
        }
    }
}

impl<S> Layer<S> for RequireLayer {
    type Service = Require<S>;
    fn layer(&self, inner: S) -> Require<S> {
        Require {
            inner,
            layer: self.clone(),
        }
    }
}

/// A service behind a [`RequireLayer`].
#[derive(Debug, Clone)]
pub struct Require<S> {
    inner: S,
    layer: RequireLayer,
}

impl<S, B, R> Service<Request<B>> for Require<S>
where
    S: Service<Request<B>, Response = Response<R>> + Clone + Send + 'static,
    S::Future: Send,
    B: Send + 'static,
    R: Default,
{
    type Response = Response<R>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response<R>, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<B>) -> Self::Future {
        // The one that is ready goes with this request.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let RequireLayer { verifier, scopes } = self.layer.clone();
        let headers = request.headers().clone();
        Box::pin(async move {
            let scopes: Vec<&str> = scopes.iter().map(String::as_str).collect();
            match verifier.guard(&headers, &scopes).await {
                Err(refusal) => Ok(refusal.response()),
                Ok(claims) => {
                    request.extensions_mut().insert(claims);
                    inner.call(request).await
                }
            }
        })
    }
}
