use std::{fmt, time::Duration, time::SystemTime};

use aws_lc_rs::{constant_time, digest, rand};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{ClientBuilder, Method};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::form_urlencoded;

use crate::{
    error::{Error, Result, config, invalid},
    remote::{Login, Remote, Waiting, granted, interval, later, now, read, since, text},
    verifier::{ACCESS, Claims, Verifier, at},
};

const LEEWAY: Duration = Duration::from_secs(30);

/// Signs people in to one app. Make one and clone it.
#[derive(Clone)]
pub struct App {
    remote: Remote,
    id: String,
    secret: Option<String>,
    verifier: Verifier,
}

/// The secret stays out of logs.
impl fmt::Debug for App {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "App({})", self.id)
    }
}

/// What to ask for. Only `redirect_uri` is needed.
#[derive(Debug, Clone, Default)]
pub struct SignIn {
    /// One of the app's redirect addresses, letter by letter.
    pub redirect_uri: String,
    /// `openid`, `profile` and `email` when empty. Add `offline_access` for a
    /// refresh token.
    pub scopes: Vec<String>,
    /// `none` for a silent check, `login` for a fresh sign-in.
    pub prompt: Option<String>,
    /// Refuse a sign-in that is older.
    pub max_age: Option<Duration>,
    /// The email address to fill in.
    pub login_hint: Option<String>,
    /// A tool's address, for a token that works only there. No ID token comes
    /// with it.
    pub resource: Option<String>,
}

/// A sign-in that has begun. Keep it where only that browser's next request
/// finds it: in its session on your server, or in an encrypted cookie that is
/// `HttpOnly`, `Secure` and `SameSite=Lax`. It is good once: remove it before
/// [`App::finish`].
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Flow {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    pub redirect_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<Duration>,
}

impl fmt::Debug for Flow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Flow({})", self.redirect_uri)
    }
}

/// What a sign-in gives.
#[derive(Clone)]
#[non_exhaustive]
pub struct Tokens {
    /// For your own API, for ten minutes.
    pub access_token: String,
    /// Gets the next one. Store it as a secret, and replace it each time. `None`
    /// without `offline_access`.
    pub refresh_token: Option<String>,
    /// For [`App::sign_out_url`]. Who signed in is in `person`.
    pub id_token: Option<String>,
    /// What the person allowed, which may be less than you asked.
    pub scopes: Vec<String>,
    /// When the access token ends.
    pub expires: SystemTime,
    /// `None` when no ID token came: with a resource, or without `openid`.
    pub person: Option<Person>,
}

/// The tokens stay out of logs.
impl fmt::Debug for Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tokens")
            .field("scopes", &self.scopes)
            .field("expires", &self.expires)
            .field("person", &self.person)
            .finish_non_exhaustive()
    }
}

/// Who signed in. Their name and address are in [`App::user_info`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Person {
    /// `usr_...`, which never changes. Use it, not the address, as your key.
    pub id: String,
    /// What a sign-out will name: keep it with your own session.
    pub session: String,
    /// When they signed in to Mandra.
    pub signed_in: SystemTime,
    /// How they proved who they are: `mfa`, `sso` and others (`amr`).
    pub methods: Vec<String>,
}

/// What a person let the app know.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct UserInfo {
    /// `usr_...`
    #[serde(rename = "sub")]
    pub id: String,
    /// With the scope `profile`.
    pub name: Option<String>,
    /// With the scope `email`.
    pub email: Option<String>,
    /// Whether they have proved that the address is theirs.
    #[serde(default)]
    pub email_verified: bool,
    /// With the scope `groups`.
    #[serde(default)]
    pub groups: Vec<String>,
}

/// A sign-in on a device without a browser. Show the person `verification_uri`
/// and `user_code`; `verification_uri_complete` is for a QR code.
#[derive(Clone)]
#[non_exhaustive]
pub struct DeviceSignIn {
    /// Such as `BCDF-GHJK`.
    pub user_code: String,
    /// The page to open.
    pub verification_uri: String,
    /// The same page with the code filled in.
    pub verification_uri_complete: String,
    /// When the code ends.
    pub expires: SystemTime,
    code: String,
    interval: u64,
    resource: String,
}

/// The device's secret stays out of logs.
impl fmt::Debug for DeviceSignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceSignIn({})", self.verification_uri)
    }
}

pub(crate) fn random() -> Result<String> {
    let mut bytes = [0; 32];
    rand::fill(&mut bytes).map_err(|_| config("this computer gives no random numbers"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub(crate) fn challenge_of(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, verifier.as_bytes()))
}

fn same(a: &str, b: &str) -> bool {
    constant_time::verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

fn scope_of<S: AsRef<str>>(scopes: &[S], resource: Option<&str>) -> String {
    if scopes.is_empty() && resource.is_none() {
        return "openid profile email".into();
    }
    let all: Vec<_> = scopes.iter().map(AsRef::as_ref).collect();
    all.join(" ")
}

impl App {
    /// Takes the app's id and, for a web app, its secret. A native app or a
    /// command line tool has none.
    pub fn new(issuer: &str, id: &str, secret: Option<&str>) -> Result<Self> {
        if id.is_empty() {
            return Err(config("the app's id is missing"));
        }
        Ok(Self {
            remote: Remote::new(issuer)?,
            id: id.to_owned(),
            secret: secret.filter(|s| !s.is_empty()).map(str::to_owned),
            verifier: Verifier::new(issuer, [id])?,
        })
    }

    /// Changes how calls are made, for a proxy or a private certificate
    /// authority. Call it before anything else.
    pub fn configure(mut self, with: impl Fn(ClientBuilder) -> ClientBuilder) -> Result<Self> {
        self.remote.configure(&with)?;
        self.verifier = self.verifier.configure(&with)?;
        Ok(self)
    }

    fn login(&self) -> Login {
        match &self.secret {
            Some(secret) => Login::Basic(self.id.clone(), secret.clone()),
            None => Login::Form(vec![("client_id", self.id.clone())]),
        }
    }

    /// Begins a sign-in: send the browser to the address, and keep the flow.
    pub fn sign_in(&self, ask: SignIn) -> Result<(String, Flow)> {
        if ask.redirect_uri.is_empty() {
            return Err(config("the redirect address is missing"));
        }
        let flow = Flow {
            state: random()?,
            nonce: random()?,
            verifier: random()?,
            redirect_uri: ask.redirect_uri,
            resource: ask.resource,
            max_age: ask.max_age,
        };
        let mut query = form_urlencoded::Serializer::new(String::new());
        query.extend_pairs([
            ("response_type", "code"),
            ("client_id", &self.id),
            ("redirect_uri", &flow.redirect_uri),
            ("state", &flow.state),
            ("nonce", &flow.nonce),
            ("code_challenge", &challenge_of(&flow.verifier)),
            ("code_challenge_method", "S256"),
        ]);
        let scope = scope_of(&ask.scopes, flow.resource.as_deref());
        let max_age = flow.max_age.map(|age| age.as_secs().to_string());
        let more = [
            ("scope", Some(scope)),
            ("prompt", ask.prompt),
            ("login_hint", ask.login_hint),
            ("resource", flow.resource.clone()),
            ("max_age", max_age),
        ];
        for (name, value) in more {
            if let Some(value) = value.filter(|v| !v.is_empty()) {
                query.append_pair(name, &value);
            }
        }
        let url = format!("{}/oauth2/authorize?{}", self.remote.issuer, query.finish());
        Ok((url, flow))
    }

    /// Ends a sign-in, when the browser is back at the redirect address. `query`
    /// is that request's, as it came. The error is [`Error::OAuth`] when Mandra
    /// or the person said no, and [`Error::Invalid`] when the answer is not for
    /// this flow.
    pub async fn finish(&self, flow: &Flow, query: &str) -> Result<Tokens> {
        let find = |name: &str| {
            let mut all = form_urlencoded::parse(query.trim_start_matches('?').as_bytes())
                .filter(|(n, _)| n == name)
                .map(|(_, value)| value.into_owned());
            let first = all.next();
            match all.next() {
                Some(_) => Err(invalid(format!("{name} came twice"))),
                None => Ok(first),
            }
        };
        let (state, iss, code) = (find("state")?, find("iss")?, find("code")?);
        let error = find("error")?;
        if flow.state.is_empty() || !same(&state.unwrap_or_default(), &flow.state) {
            return Err(invalid("the state is of another sign-in"));
        }
        // RFC 9207: an answer of another server is not mixed up with ours.
        match iss {
            Some(iss) if iss == self.remote.issuer => {}
            None if error.is_some() => {}
            _ => return Err(invalid("the answer is of another issuer")),
        }
        if let Some(code) = error {
            return Err(Error::OAuth {
                status: 400,
                code,
                description: find("error_description")?.unwrap_or_default(),
            });
        }
        let code = code
            .filter(|c| !c.is_empty())
            .ok_or_else(|| invalid("no code"))?;
        let fields = [
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &flow.redirect_uri),
            ("code_verifier", &flow.verifier),
            ("resource", flow.resource.as_deref().unwrap_or_default()),
        ];
        let tokens = self.tokens(&fields, Some(&flow.nonce)).await?;
        match (&tokens.person, flow.max_age) {
            (None, _) if flow.resource.is_none() => Err(invalid("no ID token came")),
            (Some(person), Some(age)) if since(person.signed_in) > age + LEEWAY => {
                Err(invalid("the sign-in is too old"))
            }
            _ => Ok(tokens),
        }
    }

    /// Gets the next tokens. Keep the new `refresh_token`: the old one ends. The
    /// code `invalid_grant` means that the person has to sign in again. Give the
    /// resource again if the sign-in had one.
    pub async fn refresh(&self, refresh_token: &str, resource: Option<&str>) -> Result<Tokens> {
        let fields = [
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("resource", resource.unwrap_or_default()),
        ];
        let mut tokens = self.tokens(&fields, None).await?;
        tokens
            .refresh_token
            .get_or_insert_with(|| refresh_token.to_owned());
        Ok(tokens)
    }

    async fn tokens(&self, fields: &[(&str, &str)], nonce: Option<&str>) -> Result<Tokens> {
        let asked = now();
        let body = self
            .remote
            .post("/oauth2/token", fields, self.login())
            .await?;
        let got = granted(&body, asked)?;
        let some = |name| Some(text(&body, name)).filter(|t| !t.is_empty());
        let id_token = some("id_token");
        let person = match &id_token {
            Some(token) => Some(self.person(token, nonce).await?),
            None => None,
        };
        Ok(Tokens {
            access_token: got.access_token,
            refresh_token: some("refresh_token"),
            id_token,
            scopes: got.scopes,
            expires: got.expires,
            person,
        })
    }

    /// Checks an ID token. `nonce` is `None` when the request could not have one.
    pub(crate) async fn person(&self, id_token: &str, nonce: Option<&str>) -> Result<Person> {
        let (typ, c) = self.verifier.open(id_token).await?;
        let id = text(&c, "sub");
        if id.is_empty()
            || typ == ACCESS
            || c.get("token_use").is_some()
            || c.get("events").is_some()
        {
            return Err(invalid("not an ID token"));
        }
        if c.get("azp").is_some_and(|azp| *azp != self.id) {
            return Err(invalid("an ID token of another app"));
        }
        if nonce.is_some_and(|nonce| !same(&text(&c, "nonce"), nonce)) {
            return Err(invalid("the nonce is of another sign-in"));
        }
        let methods = c["amr"].as_array().into_iter().flatten();
        Ok(Person {
            id,
            session: text(&c, "sid"),
            signed_in: at(&c["auth_time"]),
            methods: methods
                .filter_map(|m| m.as_str().map(str::to_owned))
                .collect(),
        })
    }

    /// Asks who an access token is for. It refuses at once after a sign-out.
    /// `person` is their [`Person::id`], so that nobody else's answer is taken
    /// for theirs.
    pub async fn user_info(&self, access_token: &str, person: &str) -> Result<UserInfo> {
        let request = self.remote.request(Method::GET, "/userinfo");
        let answer = self.remote.send(request.bearer_auth(access_token)).await?;
        let body = answer.json();
        if !answer.ok() {
            let code = Some(text(&body, "error")).filter(|c| !c.is_empty());
            return Err(Error::OAuth {
                status: answer.status,
                code: code.unwrap_or_else(|| "invalid_token".into()),
                description: String::new(),
            });
        }
        let info: UserInfo = read(body)?;
        if info.id.is_empty() || info.id != person {
            return Err(invalid("the answer is about somebody else"));
        }
        Ok(info)
    }

    /// Ends this sign-in to the app. Either of its tokens will do.
    pub async fn revoke(&self, token: &str) -> Result<()> {
        let fields = [("token", token)];
        let sent = self.remote.post("/oauth2/revoke", &fields, self.login());
        sent.await.map(drop)
    }

    /// Where to send the browser to sign out of Mandra too. `next` is one of the
    /// app's sign-out redirect addresses.
    pub fn sign_out_url(&self, id_token: Option<&str>, next: Option<&str>) -> String {
        let mut query = form_urlencoded::Serializer::new(String::new());
        query.append_pair("client_id", &self.id);
        if let Some(token) = id_token {
            query.append_pair("id_token_hint", token);
        }
        if let Some(next) = next {
            query.append_pair("post_logout_redirect_uri", next);
        }
        format!("{}/oauth2/logout?{}", self.remote.issuer, query.finish())
    }

    /// Asks Mandra whether an access token still counts, where a sign-out must
    /// be noticed at once. It is a call for each question. `None` is a token
    /// that does not count. The app needs a secret.
    pub async fn introspect(&self, token: &str) -> Result<Option<Claims>> {
        if self.secret.is_none() {
            return Err(config("only an app with a secret can introspect"));
        }
        introspect(&self.remote, token, self.login()).await
    }

    /// Begins a sign-in on a device, for a command line tool or a television
    /// (RFC 8628). Then call [`wait_device`](Self::wait_device). `scopes` are
    /// `openid`, `profile` and `email` when empty.
    pub async fn start_device(
        &self,
        scopes: &[&str],
        resource: Option<&str>,
    ) -> Result<DeviceSignIn> {
        let asked = now();
        let scope = scope_of(scopes, resource);
        let resource = resource.unwrap_or_default();
        let fields = [("scope", scope.as_str()), ("resource", resource)];
        let path = "/oauth2/device_authorization";
        let body = self.remote.post(path, &fields, self.login()).await?;
        let life = body["expires_in"].as_u64().unwrap_or_default();
        let device = DeviceSignIn {
            user_code: text(&body, "user_code"),
            verification_uri: text(&body, "verification_uri"),
            verification_uri_complete: text(&body, "verification_uri_complete"),
            expires: later(asked, life),
            code: text(&body, "device_code"),
            interval: interval(&body),
            resource: resource.to_owned(),
        };
        let empty = [&device.user_code, &device.verification_uri, &device.code]
            .iter()
            .any(|v| v.is_empty());
        if empty || life == 0 {
            return Err(invalid("the answer has no device code"));
        }
        Ok(device)
    }

    /// Waits for the person's answer. The code `access_denied` means no, and
    /// `expired_token` that they took too long. Drop the future to give up.
    pub async fn wait_device(&self, device: &DeviceSignIn) -> Result<Tokens> {
        let fields = [
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", &device.code),
            ("resource", &device.resource),
        ];
        let mut waiting = Waiting {
            end: device.expires,
            every: device.interval,
        };
        loop {
            waiting.pause().await?;
            let got = self.tokens(&fields, None).await;
            if !waiting.goes_on(&got) {
                return got;
            }
        }
    }
}

pub(crate) async fn introspect(
    remote: &Remote,
    token: &str,
    login: Login,
) -> Result<Option<Claims>> {
    let body: Value = remote
        .post("/oauth2/introspect", &[("token", token)], login)
        .await?;
    if body["active"] != true
        || body["iss"] != remote.issuer.as_str()
        || text(&body, "sub").is_empty()
    {
        return Ok(None);
    }
    Ok(Some(Claims::of(&body)))
}

#[cfg(test)]
impl App {
    pub(crate) fn verifier(&self) -> &Verifier {
        &self.verifier
    }
}
