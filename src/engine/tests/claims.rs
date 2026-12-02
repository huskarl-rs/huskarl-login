use super::*;
use crate::{ClaimRequirements, ClaimRequirementsError};

async fn assert_claim_authorization_round_trip<SD: SessionDriver>(store: SD) {
    let mut config = login_only_config();
    config.retain_claims = vec![
        "/groups".to_owned(),
        "/email_verified".to_owned(),
        "/realm_access/roles".to_owned(),
    ];
    let e = LoginEngine::builder()
        .config(config)
        .grant(test_grant(FailingHttp::new(false).0).await)
        .session_store(store)
        .build()
        .unwrap();
    let completed = crate::test_support::completed_with_authorization_claims();
    let (created, cookies) = e
        .session_store
        .create(completed, &HeaderMap::new())
        .await
        .unwrap();
    assert!(created.id_token().is_none());
    assert!(created.upstream_tokens().is_none());
    let request = request_cookies(&cookies);
    let loaded = e.load_session(&request).await.unwrap();
    let LoadedSession::Active {
        session,
        set_cookies,
    } = loaded
    else {
        panic!("expected a valid login-only session");
    };
    assert!(set_cookies.is_empty());
    let baseline = ClaimRequirements::any([
        ClaimRequirements::member("/groups", "staff"),
        ClaimRequirements::member("/groups", "admin"),
    ]);
    let route = ClaimRequirements::any([
        ClaimRequirements::member("/groups", "billing"),
        ClaimRequirements::member("/groups", "admin"),
    ]);
    assert!(e.check_claims(&session, &baseline.tighten(&route)).unwrap());
    // Rules change after this session was saved. The same snapshot must be
    // evaluated under the new rule, without a new login or persisted decision.
    let new_rule = baseline.tighten(&ClaimRequirements::member("/groups", "admin"));
    assert!(!e.check_claims(&session, &new_rule).unwrap());
    let relaxed = ClaimRequirements::any([
        new_rule,
        ClaimRequirements::member("/realm_access/roles", "reader"),
    ]);
    assert!(e.check_claims(&session, &relaxed).unwrap());
    assert!(
        e.check_claims(
            &session,
            &ClaimRequirements::member("/email_verified", true)
        )
        .unwrap()
    );
    let (status, headers, _) = e.claim_denied_response().into_parts();
    let headers: HeaderMap = headers.into_iter().collect();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(headers[http::header::CACHE_CONTROL], "no-store");
    assert!(!headers.contains_key(http::header::LOCATION));
    assert!(!headers.contains_key(http::header::WWW_AUTHENTICATE));
    assert!(!headers.contains_key(http::header::SET_COOKIE));
    let still_loaded = e.load_session(&request).await.unwrap();
    assert!(still_loaded.session().is_some());
}

#[tokio::test]
async fn cookie_sessions_support_live_claim_policy_changes() {
    let store = crate::CookieSessionStore::<crate::CookieSession>::builder()
        .sealer(test_sealer().await)
        .cookie_name("session".parse().unwrap())
        .cookie_path("/".parse().unwrap())
        .build();
    assert_claim_authorization_round_trip(store).await;
}

#[tokio::test]
async fn store_backed_sessions_support_live_claim_policy_changes() {
    let store = crate::StoreBackedSessionStore::builder()
        .external(crate::test_support::RevocableExternalStore::<
            crate::PersistedSessionState,
        >::default())
        .sealer(test_sealer().await)
        .cookie_name("session".parse().unwrap())
        .cookie_path("/".parse().unwrap())
        .build();
    assert_claim_authorization_round_trip(store).await;
}

#[tokio::test]
async fn claim_validation_distinguishes_configuration_errors_from_legacy_session_denial() {
    let mut config = login_only_config();
    config.retain_claims = vec!["/groups".to_owned()];
    let e = engine_with_config(MockSessionStore::with_session(valid_session()), config).await;
    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    let session = loaded.session().unwrap();
    assert!(
        !e.check_claims(session, &ClaimRequirements::member("/groups", "admin"))
            .unwrap()
    );
    assert!(matches!(
        e.validate_claim_requirements(&ClaimRequirements::member("/email_verified", true)),
        Err(ClaimRequirementsError::UnretainedClaim { .. })
    ));
    assert!(!e.session_store.revoke_called());
}

#[rstest]
#[case::missing_slash("not a JSON Pointer")]
#[case::root("")]
#[case::unfinished_escape("/bad~")]
#[case::invalid_escape("/bad~2")]
#[tokio::test]
async fn engine_revalidates_mutated_claim_retention_configuration(#[case] path: &str) {
    let mut config = login_only_config();
    config.retain_claims = vec![path.to_owned()];
    assert!(matches!(
        LoginEngine::builder()
            .config(config)
            .grant(test_grant(FailingHttp::new(false).0).await)
            .session_store(MockSessionStore::empty())
            .build(),
        Err(crate::ConfigError::InvalidClaimRetention {
            source: ClaimRequirementsError::InvalidClaimPath { claim },
        }) if claim == path
    ));
}

async fn cookie_engine(
    retained: Vec<String>,
) -> LoginEngine<crate::CookieSessionStore<crate::CookieSession>> {
    let mut config = login_only_config();
    config.retain_claims = retained;
    LoginEngine::builder()
        .config(config)
        .grant(test_grant(FailingHttp::new(false).0).await)
        .session_store(
            crate::CookieSessionStore::<crate::CookieSession>::builder()
                .sealer(test_sealer().await)
                .cookie_name("session".parse().unwrap())
                .cookie_path("/".parse().unwrap())
                .build(),
        )
        .build()
        .unwrap()
}

#[tokio::test]
async fn retention_rollout_precedes_rules_referencing_new_claims() {
    let original = cookie_engine(vec!["/groups".to_owned()]).await;
    let new_rule = ClaimRequirements::member("/email_verified", true);
    assert!(matches!(
        original.validate_claim_requirements(&new_rule),
        Err(ClaimRequirementsError::UnretainedClaim { .. })
    ));
    let (_, cookies) = original
        .session_store
        .create(
            crate::test_support::completed_with_authorization_claims(),
            &HeaderMap::new(),
        )
        .await
        .unwrap();

    let updated = cookie_engine(vec!["/groups".to_owned(), "/email_verified".to_owned()]).await;
    updated.validate_claim_requirements(&new_rule).unwrap();
    let existing = updated
        .load_session(&request_cookies(&cookies))
        .await
        .unwrap();
    let session = existing.session().unwrap();
    assert!(
        updated
            .check_claims(session, &ClaimRequirements::member("/groups", "staff"))
            .unwrap()
    );
    assert!(!updated.check_claims(session, &new_rule).unwrap());
    assert!(session.claim_snapshot().get("/email_verified").is_none());

    let (_, cookies) = updated
        .session_store
        .create(
            crate::test_support::completed_with_authorization_claims(),
            &HeaderMap::new(),
        )
        .await
        .unwrap();
    let new_login = updated
        .load_session(&request_cookies(&cookies))
        .await
        .unwrap();
    assert!(
        updated
            .check_claims(new_login.session().unwrap(), &new_rule)
            .unwrap()
    );
}
