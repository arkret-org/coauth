use http::StatusCode;
use salvo::prelude::*;

use super::sentry::SentryEventId;

pub(crate) fn format_error_chain(mut err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    while let Some(source) = err.source() {
        err = source;
        parts.push(err.to_string());
    }
    parts.join(": ")
}

fn default_public_message(code: StatusCode) -> &'static str {
    match code {
        StatusCode::BAD_REQUEST => "Bad request",
        StatusCode::FORBIDDEN => "Forbidden",
        StatusCode::NOT_FOUND => "Not found",
        StatusCode::INTERNAL_SERVER_ERROR => "Internal server error",
        _ => code.canonical_reason().unwrap_or("Request error"),
    }
}

pub struct GenericError {
    error: Box<dyn std::error::Error + Send + Sync + 'static>,
    code: StatusCode,
    public_message: &'static str,
}

impl Scribe for GenericError {
    fn render(self, res: &mut Response) {
        let request_id = crate::server::request_id_from_response(res)
            .unwrap_or("unavailable")
            .to_owned();
        let error_chain = format_error_chain(&*self.error);
        tracing::error!(
            request_id = %request_id,
            status = self.code.as_u16(),
            error = %error_chain,
            "Request failed"
        );

        res.status_code(self.code);
        res.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        res.render(Text::Plain(self.public_message));
    }
}

impl GenericError {
    pub fn new(code: StatusCode, err: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self {
            error: Box::new(err),
            code,
            public_message: default_public_message(code),
        }
    }

    pub fn with_public_message(
        code: StatusCode,
        err: impl std::error::Error + Send + Sync + 'static,
        public_message: &'static str,
    ) -> Self {
        Self {
            error: Box::new(err),
            code,
            public_message,
        }
    }
}

pub struct InternalError {
    error: Box<dyn std::error::Error + Send + Sync + 'static>,
}

impl Scribe for InternalError {
    fn render(self, res: &mut Response) {
        let request_id = crate::server::request_id_from_response(res)
            .unwrap_or("unavailable")
            .to_owned();
        let error_chain = format_error_chain(&*self.error);
        tracing::error!(
            request_id = %request_id,
            error = %error_chain,
            "Internal server error"
        );
        let event_id = SentryEventId::for_last_event();

        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/plain; charset=utf-8"),
        );

        // Add Sentry event ID header if available
        if let Some(event_id) = event_id {
            event_id.write_to_response(res);
        }

        res.render(Text::Plain("Internal server error"));
    }
}

impl<E: std::error::Error + Send + Sync + 'static> From<E> for InternalError {
    fn from(err: E) -> Self {
        Self {
            error: Box::new(err),
        }
    }
}

impl InternalError {
    /// Create a new error from a boxed error
    #[must_use]
    pub fn new(error: Box<dyn std::error::Error + Send + Sync + 'static>) -> Self {
        Self { error }
    }

    /// Create a new error from an [`anyhow::Error`]
    #[must_use]
    pub fn from_anyhow(err: anyhow::Error) -> Self {
        Self {
            error: err.into_boxed_dyn_error(),
        }
    }
}

#[cfg(feature = "openapi")]
impl salvo::oapi::EndpointOutRegister for InternalError {
    fn register(
        _components: &mut salvo::oapi::Components,
        _operation: &mut salvo::oapi::Operation,
    ) {
        use salvo::oapi::{BasicType, Content, Object, RefOr, Response};
        let error_schema = Object::new()
            .property("error", Object::new().schema_type(BasicType::String))
            .required("error");
        let response = Response::new("Internal server error")
            .add_content("text/plain", Content::new(error_schema));
        _operation.responses.insert("500", RefOr::Type(response));
    }
}

#[cfg(test)]
mod tests {
    use std::fmt;

    use salvo::test::ResponseExt as _;

    use super::*;

    #[derive(Debug)]
    struct SecretInnerError;

    impl fmt::Display for SecretInnerError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("postgres://user:secret-password@db.internal/coauth")
        }
    }

    impl std::error::Error for SecretInnerError {}

    #[derive(Debug)]
    struct OuterWrapperError(SecretInnerError);

    impl fmt::Display for OuterWrapperError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("internal query failed for table users")
        }
    }

    impl std::error::Error for OuterWrapperError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[tokio::test]
    async fn internal_error_render_sanitizes_response_body() {
        let mut res = Response::new();
        res.headers_mut().insert(
            crate::server::ARKRET_REQUEST_ID_HEADER,
            http::HeaderValue::from_static("ak:request:test-123"),
        );

        InternalError::new(Box::new(OuterWrapperError(SecretInnerError))).render(&mut res);

        assert_eq!(res.status_code, Some(StatusCode::INTERNAL_SERVER_ERROR));
        let body = res.take_string().await.unwrap();
        assert_eq!(body, "Internal server error");
        assert!(!body.contains("secret-password"));
        assert!(!body.contains("internal query failed"));
        assert!(!body.contains("details:"));
    }

    #[tokio::test]
    async fn generic_error_render_sanitizes_response_body_and_source_chain() {
        let mut res = Response::new();
        res.headers_mut().insert(
            crate::server::ARKRET_REQUEST_ID_HEADER,
            http::HeaderValue::from_static("ak:request:test-456"),
        );

        GenericError::with_public_message(
            StatusCode::BAD_REQUEST,
            OuterWrapperError(SecretInnerError),
            "Invalid callback request",
        )
        .render(&mut res);

        assert_eq!(res.status_code, Some(StatusCode::BAD_REQUEST));
        let body = res.take_string().await.unwrap();
        assert_eq!(body, "Invalid callback request");
        assert!(!body.contains("secret-password"));
        assert!(!body.contains("internal query failed"));
        assert!(!body.contains("details:"));
    }
}
