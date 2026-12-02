use super::*;

#[tokio::test]
async fn step_up_response_preserves_captured_route_policy_through_callback() {
    use crate::AuthRequirements;

    let mut session = valid_session();
    session.state.acr = Some("aal2".to_owned());
    session.state.auth_time = Some(Timestamp::now());
    let baseline = AuthRequirements::builder()
        .acr_values(vec!["aal2".to_owned(), "phr".to_owned()])
        .max_age(Duration::from_hours(1))
        .build();
    assert!(session.satisfies(&baseline, Timestamp::now()));
    let mut config = login_only_config();
    config.auth_requirements = Some(baseline);
    let e = LoginEngine::builder()
        .config(config)
        .grant(test_grant(TokenHttp).await)
        .session_store(MockSessionStore::with_session(session))
        .sealer(test_sealer().await)
        .build()
        .unwrap();
    let mut route = AuthRequirements::builder()
        .acr_values(vec!["phr".to_owned(), "other".to_owned()])
        .max_age(Duration::from_mins(5))
        .build();
    let loaded = e.load_session_with(&nav_headers(), &route).await.unwrap();
    assert!(loaded.session().is_none());
    let LoadedSession::StepUpRequired { challenge } = loaded else {
        panic!("the route requires stronger authentication than the baseline");
    };
    let expected = AuthRequirements::builder()
        .acr_values(vec!["phr".to_owned()])
        .max_age(Duration::from_mins(5))
        .build();
    // The challenge owns a snapshot; the adapter cannot accidentally replace
    // it by dropping or changing its original route configuration.
    route.acr_values = None;
    route.max_age = None;
    assert_eq!(challenge.requirements(), &expected);
    assert_eq!(challenge.session().acr(), Some("aal2"));
    assert!(!format!("{challenge:?}").contains("test_access"));

    let uri = "/admin".parse().unwrap();
    let api = e.respond_to_step_up(&api_headers(), &uri, &challenge).await;
    assert_eq!(api.status(), StatusCode::UNAUTHORIZED);
    let headers: HeaderMap = api.headers().into_iter().collect();
    let challenge_header = headers[http::header::WWW_AUTHENTICATE].to_str().unwrap();
    assert!(challenge_header.contains("acr_values=\"phr\""));
    assert!(challenge_header.contains("max_age=300"));
    assert!(!headers.contains_key(http::header::SET_COOKIE));

    let navigation = e.respond_to_step_up(&nav_headers(), &uri, &challenge).await;
    assert_eq!(navigation.status(), StatusCode::FOUND);
    let headers: HeaderMap = navigation.headers().into_iter().collect();
    let location = headers[http::header::LOCATION].to_str().unwrap();
    assert!(location.contains("acr_values=phr"));
    assert!(!location.contains("aal2"));
    assert!(location.contains("max_age=300"));
    let state = location
        .split_once("state=")
        .unwrap()
        .1
        .split('&')
        .next()
        .unwrap();
    let cookie_name = login_cookie_name(state);
    let value = headers[http::header::SET_COOKIE]
        .to_str()
        .unwrap()
        .strip_prefix(&format!("{cookie_name}="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let bundle = URL_SAFE_NO_PAD.decode(value).unwrap();
    let sealer = AeadV1Sealer::new(test_cipher().await);
    let plaintext = sealer
        .unseal(&bundle, &super::super::login_state_aad(state), None)
        .await
        .unwrap();
    let login_state =
        crate::cookie::decode_payload::<super::super::LoginStateCookie>(&plaintext).unwrap();
    assert_eq!(login_state.auth_requirements, Some(expected));

    // A provider response without assurance claims must fail callback validation
    // using the requirements that travelled with the challenge.
    let callback = e
        .try_handle_login_route(
            &Method::GET,
            &headers_with_login_cookie(state, value),
            &format!("/callback?code=authcode&state={state}")
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(callback.status(), StatusCode::FORBIDDEN);
    assert!(callback.headers().iter().any(|(name, value)| {
        *name == http::header::SET_COOKIE
            && value
                .to_str()
                .unwrap()
                .starts_with(&format!("{cookie_name}=;"))
    }));
    assert!(!e.session_store.save_called());
    assert!(!e.session_store.revoke_called());
}

#[tokio::test]
async fn step_up_challenge_carries_baseline_before_refreshing_expired_tokens() {
    let requirements = crate::AuthRequirements::builder()
        .acr_values(vec!["phr".to_owned()])
        .build();
    let mut config = default_config();
    config.auth_requirements = Some(requirements.clone());
    let (http, calls) = FailingHttp::new(false);
    let e = LoginEngine::builder()
        .config(config)
        .grant(test_grant(http).await)
        .session_store(MockSessionStore::with_session(refreshable_session(
            Timestamp::now() - Duration::from_secs(1),
        )))
        .sealer(test_sealer().await)
        .build()
        .unwrap();
    let loaded = e.load_session(&nav_headers()).await.unwrap();
    let LoadedSession::StepUpRequired { challenge } = loaded else {
        panic!("expected a step-up challenge before token refresh");
    };
    assert_eq!(challenge.requirements(), &requirements);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(!e.session_store.save_called());
    assert!(!e.session_store.revoke_called());
}

#[tokio::test]
async fn step_up_response_rejects_impossible_captured_requirements() {
    let mut config = login_only_config();
    config.auth_requirements = Some(
        crate::AuthRequirements::builder()
            .acr_values(vec!["aal2".to_owned()])
            .build(),
    );
    let e = LoginEngine::builder()
        .config(config)
        .grant(par_failing_grant().await)
        .session_store(MockSessionStore::with_session(valid_session()))
        .sealer(test_sealer().await)
        .build()
        .unwrap();
    let route = crate::AuthRequirements::builder()
        .acr_values(vec!["phr".to_owned()])
        .build();
    let LoadedSession::StepUpRequired { challenge } =
        e.load_session_with(&nav_headers(), &route).await.unwrap()
    else {
        panic!("no session can satisfy disjoint ACR sets");
    };
    assert_eq!(
        challenge.requirements().validate(),
        Err(crate::AuthRequirementsError::EmptyAcrValues)
    );
    for headers in [nav_headers(), api_headers()] {
        let response = e
            .respond_to_step_up(&headers, &"/admin".parse().unwrap(), &challenge)
            .await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let (_, headers, body) = response.into_parts();
        assert!(headers.iter().all(|(name, _)| {
            ![
                http::header::LOCATION,
                http::header::SET_COOKIE,
                http::header::WWW_AUTHENTICATE,
            ]
            .contains(name)
        }));
        assert!(
            std::str::from_utf8(&body)
                .unwrap()
                .contains("authentication requirements cannot be satisfied")
        );
    }
    assert!(!e.session_store.revoke_called());
}
