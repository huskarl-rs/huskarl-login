use super::*;

struct CustomErrorPage;

impl crate::ErrorPage for CustomErrorPage {
    fn render(&self, status: StatusCode, message: &str) -> crate::ErrorPageResponse {
        crate::ErrorPageResponse {
            content_type: "text/plain; charset=utf-8",
            body: Bytes::from(format!("custom {}: {message}", status.as_u16())),
        }
    }
}

#[tokio::test]
async fn session_error_response_classifies_without_exposing_error_details() {
    let e = LoginEngine::builder()
        .config(default_config())
        .grant(test_grant(FailingHttp::new(false).0).await)
        .session_store(MockSessionStore::empty())
        .error_page(Box::new(CustomErrorPage))
        .build()
        .unwrap();
    for (kind, expected) in [
        (
            SessionErrorKind::Unavailable,
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (SessionErrorKind::Conflict, StatusCode::CONFLICT),
        (SessionErrorKind::Gone, StatusCode::UNAUTHORIZED),
        (SessionErrorKind::Crypto, StatusCode::INTERNAL_SERVER_ERROR),
        (
            SessionErrorKind::Encoding,
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (SessionErrorKind::Store, StatusCode::INTERNAL_SERVER_ERROR),
    ] {
        let error = SessionError::new(kind, "private backend credentials")
            .with_context("private session context");
        let (status, headers, body) = e.session_error_response(&error).into_parts();
        let headers: HeaderMap = headers.into_iter().collect();
        assert_eq!(status, expected, "{kind:?}");
        assert_eq!(
            body,
            format!("custom {}: session unavailable", expected.as_u16())
        );
        assert_eq!(
            headers[http::header::CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        assert_eq!(headers[http::header::CACHE_CONTROL], "no-store");
        assert_eq!(
            headers.get(http::header::WWW_AUTHENTICATE),
            (kind == SessionErrorKind::Gone).then_some(&HeaderValue::from_static("Cookie"))
        );
        assert!(!headers.contains_key(http::header::RETRY_AFTER));
        assert!(!headers.contains_key(http::header::LOCATION));
        assert!(!headers.contains_key(http::header::SET_COOKIE));
    }
    assert!(!e.session_store.save_called());
    assert!(!e.session_store.revoke_called());
}

#[tokio::test]
async fn refresh_unavailable_response_includes_retry_guidance_and_preserves_session() {
    let (http, calls) = FailingHttp::new(false);
    let mut session = valid_session();
    session.state.sub = Some("user-1".to_owned());
    let e = LoginEngine::builder()
        .config(default_config())
        .grant(test_grant(http).await)
        .session_store(MockSessionStore::with_session(session))
        .error_page(Box::new(CustomErrorPage))
        .build()
        .unwrap();
    let (status, headers, body) = e.refresh_unavailable_response().into_parts();
    let headers: HeaderMap = headers.into_iter().collect();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, "custom 503: session refresh unavailable");
    assert_eq!(
        headers[http::header::CONTENT_TYPE],
        "text/plain; charset=utf-8"
    );
    assert_eq!(headers[http::header::CACHE_CONTROL], "no-store");
    assert_eq!(headers[http::header::RETRY_AFTER], "5");
    assert!(!headers.contains_key(http::header::WWW_AUTHENTICATE));
    assert!(!headers.contains_key(http::header::LOCATION));
    assert!(!headers.contains_key(http::header::SET_COOKIE));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(!e.session_store.save_called());
    assert!(!e.session_store.revoke_called());
    let (session, cookies) = expect_active(e.load_session(&HeaderMap::new()).await.unwrap());
    assert_eq!(session.sub(), Some("user-1"));
    assert_eq!(cookies, [] as [HeaderValue; 0]);
}
