use super::*;

#[tokio::test]
async fn effective_auth_requirements_validates_route_configuration() {
    use crate::{AuthRequirements, AuthRequirementsError};

    let mut config = login_only_config();
    let baseline = AuthRequirements::builder()
        .acr_values(vec!["aal2".to_owned(), "phr".to_owned()])
        .max_age(Duration::from_hours(1))
        .build();
    config.auth_requirements = Some(baseline.clone());
    let e = engine_with_config(MockSessionStore::empty(), config).await;
    assert_eq!(
        e.effective_auth_requirements(None).unwrap(),
        Some(baseline.clone())
    );
    let route = AuthRequirements::builder()
        .acr_values(vec!["phr".to_owned()])
        .max_age(Duration::from_mins(5))
        .build();
    assert_eq!(
        e.effective_auth_requirements(Some(&route)).unwrap(),
        Some(baseline.checked_tighten(&route).unwrap())
    );
    let disjoint = AuthRequirements::builder()
        .acr_values(vec!["other".to_owned()])
        .build();
    assert_eq!(
        e.effective_auth_requirements(Some(&disjoint)),
        Err(AuthRequirementsError::EmptyAcrValues)
    );

    let e = engine_with_config(MockSessionStore::empty(), login_only_config()).await;
    assert_eq!(e.effective_auth_requirements(None), Ok(None));
    assert_eq!(
        e.effective_auth_requirements(Some(&AuthRequirements::default())),
        Ok(None)
    );
    assert_eq!(
        e.effective_auth_requirements(Some(&route)).unwrap(),
        Some(route)
    );
}

#[tokio::test]
async fn impossible_auth_requirements_fail_before_provider_io_or_login_cookies() {
    use crate::{AuthRequirements, AuthRequirementsError};

    for baseline in [
        None,
        Some(
            AuthRequirements::builder()
                .acr_values(vec!["aal2".to_owned()])
                .build(),
        ),
    ] {
        let route = AuthRequirements::builder()
            .acr_values(if baseline.is_some() {
                vec!["phr".to_owned()]
            } else {
                vec![]
            })
            .build();
        let mut config = login_only_config();
        config.auth_requirements = baseline;
        let (http, calls) = FailingHttp::new(false);
        // With required PAR, a login attempt would make a provider request.
        let grant = AuthorizationCodeGrant::builder()
            .client_id("client")
            .http_client(http)
            .client_auth(NoAuth)
            .token_endpoint("https://auth.example.com/token".parse().unwrap())
            .authorization_endpoint("https://auth.example.com/authorize".parse().unwrap())
            .pushed_authorization_request_endpoint("https://auth.example.com/par".parse().unwrap())
            .require_pushed_authorization_requests(true)
            .redirect_uri("https://app.example.com/callback")
            .build()
            .await
            .unwrap();
        let diagnostics = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&diagnostics);
        let e = LoginEngine::builder()
            .config(config)
            .grant(grant)
            .session_store(MockSessionStore::empty())
            .sealer(test_sealer().await)
            .diagnostics(move |diagnostic| {
                captured.lock().unwrap().push((
                    diagnostic.operation,
                    diagnostic
                        .error
                        .downcast_ref::<AuthRequirementsError>()
                        .copied(),
                ));
            })
            .build()
            .unwrap();
        for headers in [nav_headers(), api_headers()] {
            let response = e
                .redirect_to_login_with(&headers, &"/admin".parse().unwrap(), &route)
                .await;
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let headers = response.headers();
            assert!(headers.iter().all(|(name, _)| {
                ![
                    http::header::LOCATION,
                    http::header::SET_COOKIE,
                    http::header::WWW_AUTHENTICATE,
                ]
                .contains(name)
            }));
            assert!(
                headers.iter().any(
                    |(name, value)| *name == http::header::CACHE_CONTROL && value == "no-store"
                )
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            *diagnostics.lock().unwrap(),
            vec![
                (
                    crate::engine::DiagnosticOperation::Start,
                    Some(AuthRequirementsError::EmptyAcrValues)
                );
                2
            ]
        );
    }
}

// ── Session management ────────────────────────────────────────────────────

#[tokio::test]
async fn redirect_to_login_navigation_returns_302() {
    let e = engine(MockSessionStore::empty()).await;
    let uri = "/protected".parse().unwrap();
    let r = e.redirect_to_login(&nav_headers(), &uri).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    let hdrs = r.headers();
    let loc = hdrs
        .iter()
        .find(|(n, _)| *n == http::header::LOCATION)
        .map(|(_, v)| v.to_str().unwrap())
        .expect("Location header");
    assert!(
        loc.starts_with("https://auth.example.com/authorize?"),
        "{loc}"
    );
    assert!(loc.contains("client_id=client"), "{loc}");
}

#[tokio::test]
async fn redirect_to_login_navigation_sets_login_state_cookie() {
    let e = engine(MockSessionStore::empty()).await;
    let uri = "/protected".parse().unwrap();
    let r = e.redirect_to_login(&nav_headers(), &uri).await;
    let has_login_cookie = r.headers().iter().any(|(n, v)| {
        *n == http::header::SET_COOKIE && v.to_str().unwrap().contains("huskarl_login_")
    });
    assert!(has_login_cookie);
}

#[tokio::test]
async fn redirect_to_login_navigation_is_no_store() {
    // The redirect carries a session-bearing login-state cookie, so the
    // boundary materializes `Cache-Control: no-store` for every redirect.
    let e = engine(MockSessionStore::empty()).await;
    let uri = "/protected".parse().unwrap();
    let r = e.redirect_to_login(&nav_headers(), &uri).await;
    let hdrs = r.headers();
    let cache = hdrs
        .iter()
        .find(|(n, _)| *n == http::header::CACHE_CONTROL)
        .map(|(_, v)| v.to_str().unwrap());
    assert_eq!(cache, Some("no-store"));
}

#[tokio::test]
async fn redirect_to_login_api_returns_401() {
    let e = engine(MockSessionStore::empty()).await;
    let uri = "/api/data".parse().unwrap();
    let r = e.redirect_to_login(&api_headers(), &uri).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    // RFC 9110: every 401 carries a WWW-Authenticate challenge.
    let challenge = r
        .headers()
        .iter()
        .find(|(n, _)| *n == http::header::WWW_AUTHENTICATE)
        .map(|(_, v)| v.to_str().unwrap().to_owned());
    assert_eq!(challenge.as_deref(), Some("Cookie"));
}

#[tokio::test]
async fn login_state_cookie_uses_configured_ttl() {
    let config = LoginConfig::builder()
        .callback_path("/callback")
        .scope(vec![])
        .max_lifetime(Duration::from_hours(24))
        .login_state_ttl(Duration::from_mins(30))
        .build()
        .unwrap();
    let e = engine_with_config(MockSessionStore::empty(), config).await;
    let uri = "/protected".parse().unwrap();
    let r = e.redirect_to_login(&nav_headers(), &uri).await;
    let hdrs = r.headers();
    let cookie = hdrs
        .iter()
        .find(|(n, v)| {
            *n == http::header::SET_COOKIE && v.to_str().unwrap().contains("huskarl_login_")
        })
        .expect("login-state cookie");
    assert!(cookie.1.to_str().unwrap().contains("Max-Age=1800"));
}

#[tokio::test]
async fn redirect_to_login_with_sends_acr_values_and_max_age() {
    let e = engine_with_config(MockSessionStore::empty(), login_only_config()).await;
    let uri = "/admin".parse().unwrap();
    let reqs = crate::AuthRequirements::builder()
        .acr_values(vec!["phr".to_owned(), "aal2".to_owned()])
        .max_age(Duration::from_mins(5))
        .build();

    let nav = e.redirect_to_login_with(&nav_headers(), &uri, &reqs).await;
    let location = nav
        .headers()
        .into_iter()
        .find(|(n, _)| *n == http::header::LOCATION)
        .expect("location")
        .1;
    let loc = location.to_str().unwrap();
    assert!(loc.contains("acr_values=phr+aal2") || loc.contains("acr_values=phr%20aal2"));
    assert!(loc.contains("max_age=300"));

    // Non-navigation request gets 401 with RFC 9470 insufficient_user_authentication.
    let api = e
        .redirect_to_login_with(&HeaderMap::new(), &uri, &reqs)
        .await;
    assert_eq!(api.status(), http::StatusCode::UNAUTHORIZED);
    let www_auth = api
        .headers()
        .into_iter()
        .find(|(n, _)| *n == http::header::WWW_AUTHENTICATE)
        .expect("www-authenticate")
        .1;
    let www_auth = www_auth.to_str().unwrap();
    assert!(www_auth.contains("insufficient_user_authentication"));
    assert!(www_auth.contains("acr_values=\"phr aal2\""));
    assert!(www_auth.contains("max_age=300"));
}

#[tokio::test]
async fn redirect_to_login_with_tightens_baseline_requirements() {
    let config = LoginConfig::builder()
        .callback_path("/callback")
        .scope(vec![])
        .max_lifetime(Duration::from_hours(8))
        .auth_requirements(
            crate::AuthRequirements::builder()
                .acr_values(vec!["aal2".to_owned()])
                .max_age(Duration::from_hours(1))
                .build(),
        )
        .build()
        .unwrap();
    let e = engine_with_config(MockSessionStore::empty(), config).await;
    let uri = "/admin".parse().unwrap();
    let route_reqs = crate::AuthRequirements::builder()
        .max_age(Duration::from_mins(5))
        .build();

    let nav = e
        .redirect_to_login_with(&nav_headers(), &uri, &route_reqs)
        .await;
    let location = nav
        .headers()
        .into_iter()
        .find(|(n, _)| *n == http::header::LOCATION)
        .expect("location")
        .1;
    let loc = location.to_str().unwrap();
    assert!(loc.contains("acr_values=aal2"));
    assert!(loc.contains("max_age=300"));
}
