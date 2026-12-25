use std::fmt;

use http::{HeaderValue, Response, StatusCode, header};

/// What every call here answers with.
pub type Result<T> = std::result::Result<T, Error>;

/// Something refused. The text is for your log; do not show it to a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A token, a sign-in or a webhook that is not to be believed: answer 401,
    /// or 400 for a webhook.
    Invalid(String),
    /// Mandra did not answer, so nothing can be said about the caller. Answer
    /// 503, not 401.
    Unavailable(String),
    /// Mandra's refusal of a sign-in or a token.
    OAuth {
        /// The HTTP status.
        status: u16,
        /// A word to act on, such as `invalid_grant` or `consent_required`.
        code: String,
        /// Why, for the log.
        description: String,
    },
    /// A call to the API that Mandra refused.
    Api {
        /// The HTTP status.
        status: u16,
        /// Why.
        detail: String,
        /// Mandra's own id for the call, to quote to whoever runs it.
        trace: String,
    },
    /// This library was given something that cannot work.
    Config(String),
}

impl Error {
    /// The word of an [`Error::OAuth`], and empty for the others.
    pub fn code(&self) -> &str {
        match self {
            Error::OAuth { code, .. } => code,
            _ => "",
        }
    }

    /// Whether Mandra could not answer, so that it may pass by itself.
    pub fn is_unavailable(&self) -> bool {
        match self {
            Error::Unavailable(_) => true,
            Error::OAuth { status, code, .. } => {
                *status >= 500 || *status == 429 || code == "temporarily_unavailable"
            }
            Error::Api { status, .. } => *status >= 500 || *status == 429,
            _ => false,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Invalid(why) => write!(f, "refused: {why}"),
            Error::Unavailable(why) => write!(f, "Mandra is unavailable: {why}"),
            Error::OAuth {
                code, description, ..
            } => write!(f, "Mandra refused: {code}: {description}"),
            Error::Api {
                status,
                detail,
                trace,
            } => write!(f, "Mandra answered {status}: {detail} ({trace})"),
            Error::Config(why) => write!(f, "mandra: {why}"),
        }
    }
}

impl std::error::Error for Error {}

pub(crate) fn invalid(why: impl Into<String>) -> Error {
    Error::Invalid(why.into())
}

pub(crate) fn config(why: impl Into<String>) -> Error {
    Error::Config(why.into())
}

/// Why a request to your API was not let through, and what to answer (RFC
/// 6750).
#[derive(Debug, Clone)]
pub struct Refusal {
    /// 401, 403 or 503.
    pub status: StatusCode,
    /// The `WWW-Authenticate` header to send; empty with a 503.
    pub challenge: String,
    /// Why, for the log.
    pub error: Error,
}

impl Refusal {
    /// The answer to send, with an empty body.
    pub fn response<B: Default>(&self) -> Response<B> {
        let mut out = Response::new(B::default());
        *out.status_mut() = self.status;
        let headers = out.headers_mut();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if self.status == StatusCode::SERVICE_UNAVAILABLE {
            headers.insert(header::RETRY_AFTER, HeaderValue::from_static("10"));
        }
        if let Ok(value) = HeaderValue::from_str(&self.challenge)
            && !value.is_empty()
        {
            headers.insert(header::WWW_AUTHENTICATE, value);
        }
        out
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for Refusal {}
