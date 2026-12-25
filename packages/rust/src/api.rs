use std::{collections::VecDeque, fmt, marker::PhantomData};

use reqwest::{ClientBuilder, Method};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use url::form_urlencoded;

use crate::{
    error::{Error, Result, config},
    remote::{Remote, text},
    verifier::Claims,
};

/// Calls Mandra's API for one organization. Make one and clone it.
#[derive(Clone)]
pub struct Api {
    remote: Remote,
    org: String,
    key: String,
}

/// The key stays out of logs.
impl fmt::Debug for Api {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Api({})", self.org)
    }
}

/// Where a permission is needed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Place<'a> {
    /// In the whole organization.
    #[default]
    Org,
    /// In a project, `prj_...`.
    Project(&'a str),
    /// In an app, `app_...`.
    App(&'a str),
}

/// What Mandra knows about an API key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Key {
    /// Whether it counts. The rest is empty when it does not.
    pub valid: bool,
    /// `key_...`
    pub key_id: Option<String>,
    /// `sa_...`
    pub service_account_id: Option<String>,
    /// `service` or `agent`.
    pub kind: Option<String>,
    /// `prj_...`
    pub project_id: Option<String>,
    /// What it may be used for.
    pub scopes: Vec<String>,
    /// When it ends, as RFC 3339 writes it.
    pub expires_at: Option<String>,
}

/// Refuses a path that could leave the organization, as an id from somebody else
/// could make it.
pub(crate) fn check_path(path: &str) -> Result<()> {
    let route = path.split('?').next().unwrap_or_default();
    let dots = |part: &str| {
        matches!(
            part.to_ascii_lowercase().replace("%2e", ".").as_str(),
            "." | ".."
        )
    };
    if !(route.is_empty() || route.starts_with('/'))
        || route.starts_with("//")
        || route.contains('\\')
        || path.contains(|c: char| c <= ' ' || c == '#' || c == '\x7f')
        || route.split('/').any(dots)
    {
        return Err(config("that is not a path of the API"));
    }
    Ok(())
}

impl Api {
    /// Uses a service account's key, `mnd_...`.
    pub fn new(issuer: &str, org: &str, key: &str) -> Result<Self> {
        if org.is_empty() || key.is_empty() {
            return Err(config("the organization's id or the key is missing"));
        }
        if org.contains(['/', '?']) || check_path(&format!("/{org}")).is_err() {
            return Err(config("that is not an organization's id"));
        }
        Ok(Self {
            remote: Remote::new(issuer)?,
            org: org.to_owned(),
            key: key.to_owned(),
        })
    }

    /// Changes how calls are made, for a proxy or a private certificate
    /// authority. Call it before anything else.
    pub fn configure(mut self, with: impl FnOnce(ClientBuilder) -> ClientBuilder) -> Result<Self> {
        self.remote.configure(with)?;
        Ok(self)
    }

    /// Whether a caller may do all of these, right now. It is what to ask about a
    /// token: an agent or a service account may do only what its scopes say too,
    /// whatever the person or account behind it may do.
    pub async fn allows(
        &self,
        caller: &Claims,
        place: Place<'_>,
        permissions: &[&str],
    ) -> Result<bool> {
        let bound = caller.agent || caller.actor.is_some() || caller.subject.starts_with("sa_");
        if bound && !permissions.iter().all(|p| caller.has(p)) {
            return Ok(false);
        }
        self.can(&caller.subject, place, permissions).await
    }

    /// Whether a person or a service account may do all of these, right now. For
    /// whoever sent a token use [`allows`](Self::allows).
    pub async fn can(&self, who: &str, place: Place<'_>, permissions: &[&str]) -> Result<bool> {
        if who.is_empty() || permissions.is_empty() {
            return Err(config("say who, and which permissions"));
        }
        let mut ask = json!({ "permissions": permissions });
        let kind = match who.starts_with("sa_") {
            true => "service_account_id",
            false => "user_id",
        };
        ask[kind] = who.into();
        match place {
            Place::Org => {}
            Place::Project(id) => ask["project_id"] = id.into(),
            Place::App(id) => ask["app_id"] = id.into(),
        }
        let got: Value = self
            .call(Method::POST, "/permissions/check", Some(&ask))
            .await?;
        Ok(got["allowed"] == true)
    }

    /// Looks up an API key that a customer sent you. Check [`Key::valid`].
    pub async fn verify_key(&self, key: &str) -> Result<Key> {
        let ask = json!({ "key": key });
        self.call(Method::POST, "/keys/verify", Some(&ask)).await
    }

    /// Goes through every page of a list, such as `/members`. `query` may filter
    /// it.
    pub fn list<T: DeserializeOwned>(&self, path: &str, query: &[(&str, &str)]) -> Pages<T> {
        Pages {
            api: self.clone(),
            path: path.to_owned(),
            query: form_urlencoded::Serializer::new(String::new())
                .extend_pairs(query)
                .append_pair("limit", "100")
                .finish(),
            page: 1,
            seen: 0,
            rows: VecDeque::new(),
            done: false,
            of: PhantomData,
        }
    }

    /// Any other call. `path` is what comes after `/v1/orgs/:org`; percent-encode
    /// ids in it. Use [`serde_json::Value`] as `T` for an answer that you do not
    /// need. The error is [`Error::Api`], or [`Error::Unavailable`] when Mandra
    /// did not answer.
    pub async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&(impl Serialize + ?Sized)>,
    ) -> Result<T> {
        check_path(path)?;
        let path = format!("/v1/orgs/{}{path}", self.org);
        let mut request = self.remote.request(method, &path).bearer_auth(&self.key);
        if let Some(body) = body {
            let sent = serde_json::to_vec(body).map_err(|e| config(e.to_string()))?;
            request = request
                .header("content-type", "application/json")
                .body(sent);
        }
        let answer = self.remote.send(request).await?;
        if !answer.ok() {
            let body = answer.json();
            return Err(Error::Api {
                status: answer.status,
                detail: text(&body, "detail"),
                trace: text(&body, "trace_id"),
            });
        }
        let body: &[u8] = match answer.body.is_empty() {
            true => b"null",
            false => &answer.body,
        };
        serde_json::from_slice(body)
            .map_err(|e| Error::Unavailable(format!("not what was expected: {e}")))
    }
}

/// The rows of a list, asked for page by page.
pub struct Pages<T> {
    api: Api,
    path: String,
    query: String,
    page: u32,
    seen: u64,
    rows: VecDeque<Value>,
    done: bool,
    of: PhantomData<fn() -> T>,
}

#[derive(Deserialize)]
struct Page {
    #[serde(default)]
    data: VecDeque<Value>,
    #[serde(default)]
    total: u64,
}

impl<T: DeserializeOwned> Pages<T> {
    /// The next row, or `None` after the last. An error ends the list.
    pub async fn next(&mut self) -> Result<Option<T>> {
        if self.rows.is_empty() && !self.done {
            self.done = true; // unless this goes well
            if self.path.contains('?') {
                return Err(config("give the query by itself"));
            }
            let path = format!("{}?{}&page={}", self.path, self.query, self.page);
            let got: Page = self.api.call(Method::GET, &path, None::<&()>).await?;
            self.seen += got.data.len() as u64;
            self.done = got.data.is_empty() || self.seen >= got.total;
            self.page += 1;
            self.rows = got.data;
        }
        let Some(row) = self.rows.pop_front() else {
            return Ok(None);
        };
        let row = serde_json::from_value(row);
        row.map(Some)
            .map_err(|e| Error::Unavailable(format!("not what was expected: {e}")))
    }
}

impl<T> fmt::Debug for Pages<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pages({})", self.path)
    }
}
