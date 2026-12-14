use std::time::Duration;

use serde_json::Value;

use crate::env;

const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ATTEMPTS: u32 = 5;
const BACKOFF_BASE_MS: u64 = 500;
const BACKOFF_CAP_MS: u64 = 30_000;
const UPLOAD_BYTES_PER_SECOND: usize = 1 << 20;
const MAX_RESPONSE_BYTES: u64 = 64 << 20;

#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    pub code: String,
    pub detail: String,
    pub rule: Option<String>,
}

impl ApiError {
    fn new(status: u16, detail: String) -> Self {
        Self {
            status,
            code: String::new(),
            detail,
            rule: None,
        }
    }
}

pub struct Reply {
    pub body: Vec<u8>,
    status: u16,
    headers: ureq::http::HeaderMap,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn retry_after(&self) -> Option<Duration> {
        self.header("retry-after")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|seconds| *seconds > 0)
            .map(Duration::from_secs)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status {
            0 => write!(f, "c2pa.design is unreachable: {}", self.detail),
            status => write!(
                f,
                "c2pa.design answered HTTP {status} {}: {}",
                self.code, self.detail
            ),
        }
    }
}

impl std::error::Error for ApiError {}

pub struct Api {
    base: String,
    key: String,
    agent: ureq::Agent,
    sleep: fn(Duration),
    project_env: Option<String>,
    project_name: Option<String>,
    project: std::sync::OnceLock<Option<String>>,
}

impl Api {
    pub fn from_env() -> anyhow::Result<Self> {
        let key = env::api_key().ok_or_else(|| match env::organization() {
            Some(org) => anyhow::anyhow!(
                "C2PA_API_KEY is not set and no key for {org} is saved; run `c2pa-check login` and approve it in {org}"
            ),
            None => anyhow::anyhow!(
                "C2PA_API_KEY is not set (create one at https://app.c2pa.design, API keys)"
            ),
        })?;

        Ok(Self::new(env::api_base(), key))
    }

    pub fn new(base: String, key: String) -> Self {
        Self {
            base: base.trim_end_matches('/').to_string(),
            key,
            agent: ureq::Agent::config_builder()
                .timeout_global(Some(TIMEOUT))
                .http_status_as_error(false)
                .build()
                .into(),
            sleep: std::thread::sleep,
            project_env: env::value("C2PA_PROJECT_ID"),
            project_name: None,
            project: std::sync::OnceLock::new(),
        }
    }

    pub fn with_project(mut self, name: Option<String>) -> Self {
        self.project_name = name;
        self
    }

    #[cfg(test)]
    pub fn with_project_id(mut self, id: Option<&str>) -> Self {
        self.project_env = id.map(str::to_string);
        self
    }

    pub fn project_id(&self) -> Result<Option<&str>, ApiError> {
        if let Some(resolved) = self.project.get() {
            return Ok(resolved.as_deref());
        }
        let resolved = match (&self.project_env, &self.project_name) {
            (Some(id), _) => Some(id.clone()),
            (None, Some(name)) => {
                let project = self.call(
                    "PUT",
                    "/projects",
                    Some(&serde_json::json!({ "name": name })),
                )?;
                let id = project["id"].as_str().ok_or_else(|| {
                    ApiError::new(200, format!("PUT /projects returned no id for {name}"))
                })?;

                Some(id.to_string())
            }
            (None, None) => None,
        };

        Ok(self.project.get_or_init(|| resolved).as_deref())
    }

    pub fn scoped(&self, mut body: Value) -> Result<Value, ApiError> {
        if body.get("project_id").is_none() {
            if let Some(project) = self.project_id()? {
                body["project_id"] = Value::String(project.to_string());
            }
        }

        Ok(body)
    }

    #[cfg(test)]
    pub fn without_waiting(mut self) -> Self {
        self.sleep = |_| {};
        self
    }

    pub fn pause(&self, duration: Duration) {
        (self.sleep)(duration);
    }

    pub fn get(&self, path: &str) -> Result<Value, ApiError> {
        self.call("GET", path, None)
    }

    pub fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, ApiError> {
        let payload = body.map(|b| b.to_string());

        self.request(
            method,
            path,
            &[("Content-Type", "application/json")],
            payload.as_deref().unwrap_or_default().as_bytes(),
        )
        .map(|reply| reply.json())
    }

    pub fn upload(
        &self,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<Reply, ApiError> {
        self.request("POST", path, headers, body)
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<Reply, ApiError> {
        let mut attempt = 1;

        loop {
            let (failure, wait) = match self.send(method, path, headers, body) {
                Ok(reply) if (200..300).contains(&reply.status) => return Ok(reply),
                Ok(reply) => {
                    let (failure, retryable) = refusal(reply.status, &reply.json());
                    if !retryable {
                        return Err(failure);
                    }
                    (failure, reply.retry_after())
                }
                Err(reason) => (ApiError::new(0, reason), None),
            };
            if attempt >= MAX_ATTEMPTS {
                return Err(failure);
            }
            eprintln!(
                "c2pa-check: {method} {path}: {failure}; retrying ({attempt}/{MAX_ATTEMPTS})"
            );
            (self.sleep)(pause(wait, attempt));
            attempt += 1;
        }
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<Reply, String> {
        let timeout = TIMEOUT + Duration::from_secs((body.len() / UPLOAD_BYTES_PER_SECOND) as u64);
        let mut request = ureq::http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base))
            .header(
                "User-Agent",
                concat!("c2pa-check/", env!("CARGO_PKG_VERSION")),
            );
        if !self.key.is_empty() {
            request = request.header("Authorization", format!("Bearer {}", self.key));
        }
        let sent = if method == "GET" {
            request
                .body(())
                .map_err(|err| err.to_string())
                .and_then(|request| self.agent.run(request).map_err(|err| err.to_string()))
        } else {
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            request
                .body(body)
                .map_err(|err| err.to_string())
                .and_then(|request| {
                    let request = self
                        .agent
                        .configure_request(request)
                        .timeout_global(Some(timeout))
                        .build();
                    self.agent.run(request).map_err(|err| err.to_string())
                })
        };
        let mut response = sent?;
        let body = response
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE_BYTES)
            .read_to_vec()
            .map_err(|err| err.to_string())?;

        Ok(Reply {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            body,
        })
    }
}

fn refusal(status: u16, body: &Value) -> (ApiError, bool) {
    let error = body.get("error");
    let field = |name: &str| {
        error
            .and_then(|e| e.get(name))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let retryable = error
        .and_then(|e| e.get("retryable"))
        .and_then(Value::as_bool)
        .unwrap_or(status >= 500);

    (
        ApiError {
            status,
            code: field("code"),
            detail: field("message"),
            rule: body
                .pointer("/error/details/rule")
                .and_then(Value::as_str)
                .map(str::to_string),
        },
        retryable,
    )
}

fn pause(retry_after: Option<Duration>, attempt: u32) -> Duration {
    match retry_after {
        Some(asked) => asked.min(Duration::from_millis(BACKOFF_CAP_MS)),
        None => backoff(attempt),
    }
}

fn backoff(attempt: u32) -> Duration {
    let cap = BACKOFF_CAP_MS.min(BACKOFF_BASE_MS << attempt.min(16));
    let mut random = [0u8; 8];
    let _ = getrandom::fill(&mut random);

    Duration::from_millis(u64::from_le_bytes(random) % (cap + 1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_server::serve;

    #[test]
    fn a_retryable_error_is_retried_and_a_final_one_is_not() {
        let answers = std::sync::Mutex::new(vec![
            (200, r#"{"ok":true}"#),
            (
                503,
                r#"{"error":{"code":"engine_unavailable","retryable":true}}"#,
            ),
        ]);
        let (base, server) = serve(2, move |_| {
            let (status, body) = answers.lock().unwrap().pop().unwrap();
            (status, body.to_string())
        });
        let got = Api::new(base, "k".into()).without_waiting().call(
            "POST",
            "/assets",
            Some(&serde_json::json!({})),
        );
        server.join().unwrap();

        assert_eq!(got.unwrap()["ok"], true);

        let (base, server) = serve(1, |_| {
            (
                402,
                r#"{"error":{"code":"usage_limit_exceeded","message":"spent","retryable":false}}"#
                    .to_string(),
            )
        });
        let err = Api::new(base, "k".into())
            .without_waiting()
            .get("/whoami")
            .unwrap_err();

        assert_eq!(server.join().unwrap().len(), 1);
        assert_eq!(
            (err.status, err.code.as_str()),
            (402, "usage_limit_exceeded")
        );
    }

    #[test]
    fn a_post_without_a_body_is_sent_with_its_length_and_never_chunked() {
        let (seen, sent) = std::sync::mpsc::channel();
        let (base, server) = serve(2, move |request| {
            seen.send(request.framing.clone()).unwrap();
            (200, "{}".to_string())
        });
        let api = Api::new(base, "k".into()).without_waiting();

        api.call("POST", "/webhooks/w1/test", None).unwrap();
        api.call("GET", "/webhooks", None).unwrap();
        server.join().unwrap();

        assert_eq!(sent.try_iter().collect::<Vec<_>>(), ["0 ", " "]);
    }

    #[test]
    fn a_rate_limited_upload_is_sent_again_with_the_same_body_and_headers() {
        let answers = std::sync::Mutex::new(vec![(200, ""), (429, "Retry-After: 2\r\n")]);
        let (seen, sent) = std::sync::mpsc::channel();
        let (base, server) = crate::test_server::serve_raw(2, move |request| {
            seen.send((
                request.authorization.clone(),
                request.content_type.clone(),
                request.body.clone(),
            ))
            .unwrap();
            let (status, headers) = answers.lock().unwrap().pop().unwrap();
            let body = match status {
                200 => b"\x00\xff".to_vec(),
                _ => br#"{"error":{"code":"rate_limited","retryable":true}}"#.to_vec(),
            };
            (status, headers.to_string(), body)
        });

        let reply = Api::new(base, "k".into())
            .without_waiting()
            .upload("/sign", &[("Content-Type", "image/webp")], b"RIFF")
            .unwrap();
        server.join().unwrap();

        assert_eq!(reply.body, b"\x00\xff");
        let expected = (
            "Bearer k".to_string(),
            "image/webp".to_string(),
            b"RIFF".to_vec(),
        );
        assert_eq!(
            sent.try_iter().collect::<Vec<_>>(),
            [expected.clone(), expected]
        );
    }

    #[test]
    fn the_project_is_the_environment_id_else_the_named_one_resolved_once_else_nothing() {
        let (base, server) = serve(1, |request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body, serde_json::json!({"name": "Storefront"}));
            (201, r#"{"id":"p-named","name":"Storefront"}"#.to_string())
        });
        let named = Api::new(base, "k".into())
            .without_waiting()
            .with_project_id(None)
            .with_project(Some("Storefront".into()));
        let from_env = Api::new("http://127.0.0.1:9/v1".into(), "k".into())
            .without_waiting()
            .with_project_id(Some("p-env"))
            .with_project(Some("Storefront".into()));
        let unset = Api::new("http://127.0.0.1:9/v1".into(), "k".into())
            .without_waiting()
            .with_project_id(None);

        let first = named.scoped(serde_json::json!({"hashes": []})).unwrap();
        let second = named.scoped(serde_json::json!({})).unwrap();
        let explicit = named
            .scoped(serde_json::json!({"project_id": "p-own"}))
            .unwrap();

        assert_eq!(server.join().unwrap(), ["/v1/projects"]);
        assert_eq!(first["project_id"], "p-named");
        assert_eq!(second["project_id"], "p-named");
        assert_eq!(explicit["project_id"], "p-own");
        assert_eq!(from_env.project_id().unwrap(), Some("p-env"));
        assert_eq!(unset.project_id().unwrap(), None);
        assert!(unset
            .scoped(serde_json::json!({}))
            .unwrap()
            .get("project_id")
            .is_none());
    }

    #[test]
    fn a_refused_project_is_an_error_not_a_silent_default() {
        let (base, server) = serve(1, |_| {
            (
                409,
                r#"{"error":{"code":"project_archived","message":"archived","retryable":false}}"#
                    .to_string(),
            )
        });
        let api = Api::new(base, "k".into())
            .without_waiting()
            .with_project_id(None)
            .with_project(Some("Old".into()));

        let err = api.scoped(serde_json::json!({})).unwrap_err();

        assert_eq!(server.join().unwrap(), ["/v1/projects"]);
        assert_eq!((err.status, err.code.as_str()), (409, "project_archived"));
    }

    #[test]
    fn an_unreachable_api_gives_up_after_five_attempts() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/v1", listener.local_addr().unwrap());
        drop(listener);

        let err = Api::new(base, "k".into())
            .without_waiting()
            .get("/whoami")
            .unwrap_err();

        assert_eq!(err.status, 0);
        assert_eq!(
            pause(Some(Duration::from_secs(86_400)), 1),
            Duration::from_millis(BACKOFF_CAP_MS)
        );
        assert_eq!(
            pause(Some(Duration::from_secs(2)), 1),
            Duration::from_secs(2)
        );
        assert!(refusal(503, &Value::Null).1);
        assert!(!refusal(400, &Value::Null).1);
        assert!(!refusal(503, &serde_json::json!({"error": {"retryable": false}})).1);
        assert!(backoff(1) <= Duration::from_millis(1000));
        assert!(backoff(60) <= Duration::from_millis(BACKOFF_CAP_MS));
    }
}
