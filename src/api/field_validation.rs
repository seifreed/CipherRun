// Server-side field validation for JSON request bodies.
//
// Follows Kubernetes server-side field validation: unknown fields are
// accepted and reported by default (`fieldValidation=Warn`), rejected with
// 400 on `fieldValidation=Strict`, and silently dropped on
// `fieldValidation=Ignore`. Warnings travel as RFC 7234 `Warning: 299 -`
// headers and as a `warnings` array in JSON object response bodies.

use crate::api::models::error::ApiError;
use axum::{
    Json,
    body::Body,
    extract::{FromRequest, Request},
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::de::DeserializeOwned;
use std::sync::{Arc, Mutex};
use tracing::debug;

/// Query parameter that selects the field validation mode.
pub const FIELD_VALIDATION_PARAM: &str = "fieldValidation";

/// Most unknown fields reported per request; the rest are summarised.
const MAX_REPORTED_FIELDS: usize = 32;

/// Longest field path reported, in characters.
const MAX_FIELD_PATH_CHARS: usize = 256;

/// OpenAPI description of the `fieldValidation` query parameter.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FieldValidationQuery {
    /// How unknown request-body fields are handled: `Warn` (default) accepts
    /// the request and reports each one in a `Warning: 299` header and a
    /// `warnings` array; `Strict` rejects the request with 400; `Ignore`
    /// drops them silently. Any other value is rejected with 400.
    #[serde(rename = "fieldValidation")]
    #[param(rename = "fieldValidation", example = "Strict")]
    pub field_validation: Option<String>,
}

/// How unknown request-body fields are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldValidation {
    Ignore,
    Warn,
    Strict,
}

impl FieldValidation {
    /// Read the mode from a raw query string. Absent means `Warn`.
    pub fn from_query(query: Option<&str>) -> Result<Self, ApiError> {
        let value = query
            .into_iter()
            .flat_map(|query| url::form_urlencoded::parse(query.as_bytes()))
            .find(|(key, _)| key == FIELD_VALIDATION_PARAM)
            .map(|(_, value)| value.into_owned());
        match value.as_deref() {
            None | Some("Warn") => Ok(Self::Warn),
            Some("Strict") => Ok(Self::Strict),
            Some("Ignore") => Ok(Self::Ignore),
            Some(other) => Err(ApiError::BadRequest(format!(
                "invalid {FIELD_VALIDATION_PARAM} {:?}: expected Ignore, Warn or Strict",
                sanitize(other)
            ))),
        }
    }
}

/// Per-request collector of warnings, installed by [`field_warnings`].
#[derive(Debug, Clone, Default)]
pub struct WarningSink(Arc<Mutex<Vec<String>>>);

impl WarningSink {
    fn extend(&self, warnings: Vec<String>) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(warnings);
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(
            &mut *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

/// JSON body extractor that applies server-side field validation.
#[derive(Debug, Clone)]
pub struct ValidatedJson<T>(pub T);

impl<T, S> FromRequest<S> for ValidatedJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let mode =
            FieldValidation::from_query(req.uri().query()).map_err(IntoResponse::into_response)?;
        let sink = req.extensions().get::<WarningSink>().cloned();
        // Content-type, syntax and body-size errors keep axum's status codes
        // but answer with the API's JSON error body.
        let Json(value) = Json::<serde_json::Value>::from_request(req, state)
            .await
            .map_err(|rejection| ApiError::from(rejection).into_response())?;
        let mut unknown = Vec::new();
        let parsed: T = serde_ignored::deserialize(value, |path| unknown.push(field_path(&path)))
            .map_err(data_error)?;
        apply_field_validation(mode, &unknown, sink).map_err(IntoResponse::into_response)?;
        Ok(Self(parsed))
    }
}

/// Act on the unknown fields of a parsed body: drop them (`Ignore`), reject
/// the request (`Strict`) or record warnings in `sink` (`Warn`).
fn apply_field_validation(
    mode: FieldValidation,
    unknown: &[String],
    sink: Option<WarningSink>,
) -> Result<(), ApiError> {
    let warnings = unknown_field_warnings(unknown);
    if warnings.is_empty() || mode == FieldValidation::Ignore {
        return Ok(());
    }
    #[rustfmt::skip]
    debug!(event_name = "api.request.unknown_fields", mode = ?mode, unknown_field_count = unknown.len(), outcome = if mode == FieldValidation::Strict { "rejected" } else { "warned" }, "Request body has unknown fields");
    if mode == FieldValidation::Strict {
        return Err(ApiError::BadRequest(format!(
            "strict decoding error: {}",
            warnings.join(", ")
        )));
    }
    if let Some(sink) = sink {
        sink.extend(warnings);
    }
    Ok(())
}

/// Render a field path the way Kubernetes does: `options.full_scan`, `items[0].name`.
fn field_path(path: &serde_ignored::Path<'_>) -> String {
    use serde_ignored::Path;
    match path {
        Path::Root => String::new(),
        Path::Seq { parent, index } => format!("{}[{index}]", field_path(parent)),
        Path::Map { parent, key } => match field_path(parent) {
            prefix if prefix.is_empty() => key.clone(),
            prefix => format!("{prefix}.{key}"),
        },
        Path::Some { parent }
        | Path::NewtypeStruct { parent }
        | Path::NewtypeVariant { parent } => field_path(parent),
    }
}

/// Same status and wording as axum's `Json` data errors, as an API error.
fn data_error(error: serde_json::Error) -> Response {
    ApiError::rejected(
        StatusCode::UNPROCESSABLE_ENTITY,
        crate::api::extract::INVALID_BODY,
        format!("Failed to deserialize the JSON body into the target type: {error}"),
    )
    .into_response()
}

/// Build `unknown field "path"` texts, deduplicated and bounded.
fn unknown_field_warnings(paths: &[String]) -> Vec<String> {
    let mut unique: Vec<&String> = Vec::new();
    for path in paths {
        if !unique.contains(&path) {
            unique.push(path);
        }
    }
    let mut warnings: Vec<String> = unique
        .iter()
        .take(MAX_REPORTED_FIELDS)
        .map(|path| format!("unknown field \"{}\"", sanitize(path)))
        .collect();
    if unique.len() > MAX_REPORTED_FIELDS {
        warnings.push(format!(
            "{} more unknown fields not listed",
            unique.len() - MAX_REPORTED_FIELDS
        ));
    }
    warnings
}

/// Keep printable ASCII, cap the length, and replace anything else.
fn sanitize(text: &str) -> String {
    text.chars()
        .take(MAX_FIELD_PATH_CHARS)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// RFC 7234 §5.5 `299` warning value, as Kubernetes sends it.
fn warning_header(text: &str) -> HeaderValue {
    let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
    HeaderValue::from_str(&format!("299 - \"{escaped}\""))
        .expect("sanitized warnings are visible ASCII")
}

/// Middleware that installs a [`WarningSink`] and copies its warnings into
/// `Warning` headers and the `warnings` array of a JSON object body.
pub async fn field_warnings(mut req: Request, next: Next) -> Response {
    let sink = WarningSink::default();
    req.extensions_mut().insert(sink.clone());
    let response = next.run(req).await;
    let warnings = sink.take();
    if warnings.is_empty() {
        return response;
    }
    attach_warnings(response, warnings).await
}

async fn attach_warnings(response: Response, warnings: Vec<String>) -> Response {
    let (mut parts, body) = response.into_parts();
    for warning in &warnings {
        parts
            .headers
            .append(header::WARNING, warning_header(warning));
    }
    let is_json = parts
        .headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value.as_bytes().starts_with(b"application/json"));
    if !is_json {
        return Response::from_parts(parts, body);
    }
    let bytes = match axum::body::to_bytes(body, usize::MAX).await {
        Ok(bytes) => bytes,
        Err(error) => return body_read_failed(&error),
    };
    let body = match serde_json::from_slice::<serde_json::Value>(&bytes) {
        Ok(serde_json::Value::Object(mut object)) => {
            object.insert("warnings".to_string(), serde_json::Value::from(warnings));
            Body::from(serde_json::Value::Object(object).to_string())
        }
        _ => Body::from(bytes),
    };
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, body)
}

fn body_read_failed(error: &axum::Error) -> Response {
    #[rustfmt::skip]
    tracing::error!(event_name = "api.response.warnings_failed", error = %error, "Failed to read response body to attach warnings");
    ApiError::internal_with_diagnostic("attach_field_warnings", "response_body_read_failed")
        .into_response()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    struct Item {
        name: String,
    }

    #[derive(Debug, Deserialize)]
    struct Outer {
        items: Vec<Item>,
    }

    #[derive(Debug, Deserialize)]
    struct Wrapped(Item);

    #[derive(Debug, Deserialize)]
    struct Optional {
        item: Option<Item>,
        wrapped: Wrapped,
    }

    fn json_request(uri: &str, body: &str) -> Request {
        Request::builder()
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    async fn body_text(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[test]
    fn mode_is_parsed_from_the_query() {
        assert_eq!(
            FieldValidation::from_query(None).unwrap(),
            FieldValidation::Warn
        );
        assert_eq!(
            FieldValidation::from_query(Some("a=1")).unwrap(),
            FieldValidation::Warn
        );
        assert_eq!(
            FieldValidation::from_query(Some("fieldValidation=Ignore")).unwrap(),
            FieldValidation::Ignore
        );
        assert_eq!(
            FieldValidation::from_query(Some("x=1&fieldValidation=Strict")).unwrap(),
            FieldValidation::Strict
        );
        let error = FieldValidation::from_query(Some("fieldValidation=%E2%9C%93%0A")).unwrap_err();
        assert!(error.to_string().contains("\"??\""), "{error}");
    }

    #[test]
    fn sequence_paths_use_brackets() {
        let mut paths = Vec::new();
        let value = serde_json::json!({ "items": [{ "name": "a", "nmae": "b" }], "x": 1 });
        let outer: Outer =
            serde_ignored::deserialize(value, |path| paths.push(field_path(&path))).unwrap();
        assert_eq!(outer.items[0].name, "a");
        assert_eq!(paths, vec!["items[0].nmae", "x"]);

        // `Some` and newtype wrappers add no path segment.
        let mut paths = Vec::new();
        let value = serde_json::json!({
            "item": { "name": "a", "extra": 1 },
            "wrapped": { "name": "b", "other": 2 }
        });
        let optional: Optional =
            serde_ignored::deserialize(value, |path| paths.push(field_path(&path))).unwrap();
        assert_eq!(optional.item.unwrap().name, "a");
        assert_eq!(optional.wrapped.0.name, "b");
        assert_eq!(paths, vec!["item.extra", "wrapped.other"]);
    }

    #[test]
    fn warnings_are_deduplicated_sanitized_and_bounded() {
        let mut paths: Vec<String> = (0..40).map(|i| format!("f{i}")).collect();
        paths.push("f0".to_string());
        paths.push("bad\u{7f}\"\\".to_string());
        let warnings = unknown_field_warnings(&paths);
        assert_eq!(warnings.len(), MAX_REPORTED_FIELDS + 1);
        assert_eq!(warnings.last().unwrap(), "9 more unknown fields not listed");
        let header = warning_header(&unknown_field_warnings(&["a\"b\\".to_string()])[0]);
        assert_eq!(header, r#"299 - "unknown field \"a\"b\\\"""#);
        assert_eq!(sanitize(&"x".repeat(300)).len(), MAX_FIELD_PATH_CHARS);
    }

    #[tokio::test]
    async fn type_errors_are_a_json_422() {
        let rejection =
            ValidatedJson::<Outer>::from_request(json_request("/", r#"{"items":1}"#), &())
                .await
                .unwrap_err();
        assert_eq!(rejection.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body: serde_json::Value = serde_json::from_str(&body_text(rejection).await).unwrap();
        assert_eq!(body["error"], crate::api::extract::INVALID_BODY);
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .starts_with("Failed to deserialize the JSON body")
        );
    }

    #[tokio::test]
    async fn syntax_errors_are_a_json_400() {
        let rejection = ValidatedJson::<Outer>::from_request(json_request("/", "{"), &())
            .await
            .unwrap_err();
        assert_eq!(rejection.status(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value = serde_json::from_str(&body_text(rejection).await).unwrap();
        assert_eq!(body["error"], crate::api::extract::MALFORMED_JSON);
    }

    #[tokio::test]
    async fn warn_mode_without_the_middleware_still_parses() {
        let ValidatedJson(outer) =
            ValidatedJson::<Outer>::from_request(json_request("/", r#"{"items":[],"y":1}"#), &())
                .await
                .unwrap();
        assert!(outer.items.is_empty());
    }

    #[tokio::test]
    async fn invalid_mode_and_strict_unknown_fields_are_rejected() {
        let rejection = ValidatedJson::<Outer>::from_request(
            json_request("/?fieldValidation=Loose", r#"{"items":[]}"#),
            &(),
        )
        .await
        .unwrap_err();
        assert_eq!(rejection.status(), StatusCode::BAD_REQUEST);
        assert!(
            body_text(rejection)
                .await
                .contains("invalid fieldValidation")
        );

        let rejection = ValidatedJson::<Outer>::from_request(
            json_request("/?fieldValidation=Strict", r#"{"items":[],"y":1}"#),
            &(),
        )
        .await
        .unwrap_err();
        assert_eq!(rejection.status(), StatusCode::BAD_REQUEST);
        assert!(
            body_text(rejection)
                .await
                .contains(r#"strict decoding error: unknown field \"y\""#)
        );

        let ValidatedJson(outer) = ValidatedJson::<Outer>::from_request(
            json_request("/?fieldValidation=Ignore", r#"{"items":[],"y":1}"#),
            &(),
        )
        .await
        .unwrap();
        assert!(outer.items.is_empty());
    }

    #[test]
    fn warn_mode_records_warnings_in_the_installed_sink() {
        let sink = WarningSink::default();
        let unknown = vec!["a".to_string(), "b.c".to_string()];
        apply_field_validation(FieldValidation::Warn, &unknown, Some(sink.clone())).unwrap();
        assert_eq!(
            sink.take(),
            vec!["unknown field \"a\"", "unknown field \"b.c\""]
        );
        apply_field_validation(FieldValidation::Warn, &unknown, None).unwrap();
        apply_field_validation(FieldValidation::Strict, &[], None).unwrap();
    }

    #[tokio::test]
    async fn json_object_bodies_get_a_warnings_array() {
        let object = Response::builder()
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_LENGTH, "8")
            .body(Body::from(r#"{"id":1}"#))
            .unwrap();
        let response = attach_warnings(object, vec!["w1".to_string(), "w2".to_string()]).await;
        assert_eq!(
            response.headers().get_all(header::WARNING).iter().count(),
            2
        );
        assert!(response.headers().get(header::CONTENT_LENGTH).is_none());
        let body: serde_json::Value = serde_json::from_str(&body_text(response).await).unwrap();
        assert_eq!(
            body,
            serde_json::json!({ "id": 1, "warnings": ["w1", "w2"] })
        );
    }

    #[tokio::test]
    async fn non_object_and_non_json_bodies_only_get_headers() {
        let array = Response::builder()
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("[1]"))
            .unwrap();
        let response = attach_warnings(array, vec!["w".to_string()]).await;
        assert_eq!(
            response.headers().get_all(header::WARNING).iter().count(),
            1
        );
        assert_eq!(body_text(response).await, "[1]");

        let text = Response::builder().body(Body::from("plain")).unwrap();
        let response = attach_warnings(text, vec!["w".to_string()]).await;
        assert_eq!(response.headers()[header::WARNING], r#"299 - "w""#);
        assert_eq!(body_text(response).await, "plain");
    }

    #[tokio::test]
    async fn unreadable_body_is_an_internal_error() {
        let stream = futures::stream::once(async {
            Err::<axum::body::Bytes, std::io::Error>(std::io::Error::other("boom"))
        });
        let broken = Response::builder()
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from_stream(stream))
            .unwrap();
        let response = attach_warnings(broken, vec!["w".to_string()]).await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
