use super::*;

#[tokio::test]
async fn load_session_empty_store_returns_missing() {
    let e = engine(MockSessionStore::empty()).await;
    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    assert!(matches!(loaded, LoadedSession::Missing));
}

#[tokio::test]
async fn invalid_browser_session_is_classified_and_cleared() {
    let e = engine(MockSessionStore::with_invalid_load(
        crate::InvalidSessionReason::BadEncoding,
    ))
    .await;
    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    let (reason, clears) = expect_cleared(loaded);

    assert_eq!(reason, TeardownReason::InvalidSession);
    assert_eq!(
        clears,
        vec![HeaderValue::from_static("mock-session=; Max-Age=0")]
    );
}

#[tokio::test]
async fn restored_store_pointer_after_logout_is_unauthenticated_and_cleared() {
    let mut store = StoreBackedSessionStore::builder()
        .external(RevocableExternalStore::<PersistedSessionState>::default())
        .sealer(test_sealer().await)
        .cookie_name("session".parse().unwrap())
        .cookie_path("/".parse().unwrap())
        .build();
    // Match the policy the HTTPS engine will stamp so the captured cookie has
    // the same name and attributes as the subsequent clear.
    store
        .apply_session_policy(&test_session_policy(Duration::from_hours(8)))
        .unwrap();

    let completed = CompletedLogin::builder()
        .token_response(token_response_fixture())
        .build();
    let (session, set_cookies) = store.create(completed, &HeaderMap::new()).await.unwrap();
    let request_headers = request_cookies(&set_cookies);
    assert!(
        request_headers.contains_key(http::header::COOKIE),
        "pointer cookie was created"
    );

    // Logout revokes the server record. The browser then restores its old
    // pointer, as can happen through history/session restoration.
    store.revoke(&session).await.unwrap();

    let engine = LoginEngine::builder()
        .config(default_config())
        .grant(test_grant(FailingHttp::new(false).0).await)
        .session_store(store)
        .sealer(test_sealer().await)
        .build()
        .unwrap();
    let loaded = engine.load_session(&request_headers).await.unwrap();
    let (reason, clears) = match loaded {
        LoadedSession::Cleared { reason, clears } => (reason, clears.into_headers()),
        _ => panic!("a dangling restored pointer must be cleared"),
    };

    assert_eq!(reason, TeardownReason::InvalidSession);
    assert!(clears.iter().any(|header| {
        header.to_str().is_ok_and(|value| {
            value.starts_with("__Host-session=; ") && value.contains("Max-Age=0")
        })
    }));
    assert!(clears.iter().any(|header| {
        header.to_str().is_ok_and(|value| {
            value.starts_with("__Host-session.kid=; ") && value.contains("Max-Age=0")
        })
    }));
}

#[tokio::test]
async fn untracked_verdict_yields_active() {
    // The default driver verdict is `Untracked` (no liveness tracking), so the
    // engine returns `Active` with nothing owed post-response.
    let e = engine(MockSessionStore::with_session(valid_session())).await;
    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    let (_session, set_cookies) = expect_active(loaded);
    assert_eq!(set_cookies, [] as [HeaderValue; 0]);
}

#[tokio::test]
async fn active_verdict_yields_active() {
    // The driver reports the session is active (a throttled touch), so the
    // engine returns `Active` and the store sees no write during load.
    let store =
        MockSessionStore::with_session_and_verdict(valid_session(), LivenessVerdict::Active);
    let e = engine(store).await;
    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    let (_session, set_cookies) = expect_active(loaded);
    assert_eq!(set_cookies, [] as [HeaderValue; 0]);
    assert!(!e.session_store.save_called());
}

#[tokio::test]
async fn max_lifetime_expired_clears_session() {
    let session = session_with(
        Timestamp::now() + Duration::from_hours(1),
        None,
        Timestamp::now() - Duration::from_secs(7201),
    );
    let config = LoginConfig::builder()
        .callback_path("/callback")
        .scope(vec![])
        .max_lifetime(Duration::from_hours(1))
        .build()
        .unwrap();
    let e = engine_with_config(MockSessionStore::with_session(session), config).await;
    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    let (reason, _) = expect_cleared(loaded);
    assert_eq!(reason, TeardownReason::MaxLifetime);
    assert!(e.session_store.revoke_called());
}

#[tokio::test]
async fn frozen_expire_at_is_enforced_over_a_raised_lifetime() {
    // The session was created under a 1h cap (expire_at frozen at login) and
    // that hour has passed. The config has since been raised to 24h — but the
    // session's cookies and store records were stamped with the old deadline,
    // so the engine honors the frozen (tighter) one and tears down.
    let created_at = Timestamp::now() - Duration::from_secs(7200);
    let mut session = session_with(Timestamp::now() + Duration::from_hours(1), None, created_at);
    session.state.expire_at = created_at + Duration::from_hours(1);
    let config = LoginConfig::builder()
        .callback_path("/callback")
        .scope(vec![])
        .max_lifetime(Duration::from_hours(24))
        .build()
        .unwrap();
    let e = engine_with_config(MockSessionStore::with_session(session), config).await;
    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    let (reason, _) = expect_cleared(loaded);
    assert_eq!(reason, TeardownReason::MaxLifetime);
}

#[tokio::test]
async fn lowered_lifetime_applies_to_sessions_with_a_longer_frozen_deadline() {
    // Tightening is the security direction: the live config wins over a
    // frozen deadline that would keep the session alive for another day.
    let created_at = Timestamp::now() - Duration::from_secs(7200);
    let mut session = session_with(Timestamp::now() + Duration::from_hours(1), None, created_at);
    session.state.expire_at = created_at + Duration::from_hours(48);
    let config = LoginConfig::builder()
        .callback_path("/callback")
        .scope(vec![])
        .max_lifetime(Duration::from_hours(1))
        .build()
        .unwrap();
    let e = engine_with_config(MockSessionStore::with_session(session), config).await;
    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    let (reason, _) = expect_cleared(loaded);
    assert_eq!(reason, TeardownReason::MaxLifetime);
}

#[tokio::test]
async fn login_only_session_stays_active_without_upstream_tokens_or_refresh() {
    let now = Timestamp::now();
    let session = MockSession {
        state: crate::SessionState::builder()
            .sub("user-1")
            .acr("aal1")
            .auth_time(now)
            .created_at(now)
            .expire_at(now + Duration::from_hours(8))
            .build(),
    };
    let e = engine_with_config(MockSessionStore::with_session(session), login_only_config()).await;
    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    let (active, cookies) = expect_active(loaded);
    assert!(active.upstream_tokens().is_none());
    assert_eq!(cookies, [] as [HeaderValue; 0]);
    assert!(!e.session_store.save_called());
    assert!(!e.session_store.revoke_called());
}

#[rstest]
#[case::without_refresh_token(false)]
#[case::with_refresh_token(true)]
#[tokio::test]
async fn disabling_token_management_retains_existing_expired_tokens(
    #[case] has_refresh_token: bool,
) {
    use crate::core::{secrets::SecretString, time::ManualTime};

    let now = Timestamp::from_second(1_700_000_000).unwrap();
    let time = ManualTime::new(now);
    let expiry = now - Duration::from_mins(1);
    let refresh_token =
        has_refresh_token.then(|| RefreshToken::new(SecretString::new("test_refresh"), None));
    let session = session_with(expiry, refresh_token.clone(), now - Duration::from_hours(1));
    // Load a session retained from a deployment that managed upstream tokens.
    let mut config = default_config();
    config.upstream_tokens = None;
    let (http, calls) = RejectingHttp::new();
    let e = LoginEngine::builder()
        .config(config)
        .grant(test_grant_with_time(http, time.clone(), time).await)
        .session_store(MockSessionStore::with_session(session))
        .sealer(test_sealer().await)
        .build()
        .unwrap();

    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    let (active, cookies) = expect_active(loaded);
    let tokens = active.upstream_tokens().unwrap();
    assert_eq!(tokens.token_expiry, expiry);
    assert_eq!(tokens.access_token.expose_secret(), "test_access");
    assert_eq!(tokens.refresh_token, refresh_token);
    assert_eq!(
        active.access_token().unwrap().expose_secret(),
        "test_access"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(cookies, [] as [HeaderValue; 0]);
    assert!(!e.session_store.save_called());
    assert!(!e.session_store.revoke_called());
}

#[tokio::test]
async fn step_up_required_leaves_existing_session_intact() {
    let now = Timestamp::now();
    let session = MockSession {
        state: crate::SessionState::builder()
            .sub("user-1")
            .acr("aal1")
            .auth_time(now - Duration::from_mins(30))
            .created_at(now - Duration::from_mins(30))
            .expire_at(now + Duration::from_hours(8))
            .build(),
    };
    let e = engine_with_config(MockSessionStore::with_session(session), login_only_config()).await;
    let strict = crate::AuthRequirements::builder()
        .acr_values(vec!["phr".to_owned()])
        .max_age(Duration::from_mins(10))
        .build();

    let loaded = e
        .load_session_with(&HeaderMap::new(), &strict)
        .await
        .unwrap();
    assert!(loaded.session().is_none());
    let LoadedSession::StepUpRequired { challenge } = loaded else {
        panic!("expected a step-up challenge");
    };
    assert_eq!(challenge.requirements(), &strict);
    assert_eq!(challenge.session().acr(), Some("aal1"));
    assert_eq!(challenge.into_session().sub(), Some("user-1"));
    assert!(!e.session_store.save_called());
    assert!(!e.session_store.revoke_called());
}

#[tokio::test]
async fn load_session_with_preserves_baseline_acr_when_route_only_adds_max_age() {
    let now = Timestamp::now();
    // Fresh auth_time (satisfies route max_age), but wrong acr (violates baseline).
    let session = MockSession {
        state: crate::SessionState::builder()
            .sub("user-1")
            .acr("aal1")
            .auth_time(now)
            .created_at(now)
            .expire_at(now + Duration::from_hours(8))
            .build(),
    };
    let config = LoginConfig::builder()
        .callback_path("/callback")
        .scope(vec![])
        .max_lifetime(Duration::from_hours(8))
        .auth_requirements(
            crate::AuthRequirements::builder()
                .acr_values(vec!["aal2".to_owned()])
                .build(),
        )
        .build()
        .unwrap();
    let e = engine_with_config(MockSessionStore::with_session(session), config).await;
    let route_reqs = crate::AuthRequirements::builder()
        .max_age(Duration::from_mins(5))
        .build();

    let loaded = e
        .load_session_with(&HeaderMap::new(), &route_reqs)
        .await
        .unwrap();
    let LoadedSession::StepUpRequired { challenge } = loaded else {
        panic!("expected a step-up challenge");
    };
    assert_eq!(
        challenge.requirements(),
        &crate::AuthRequirements::builder()
            .acr_values(vec!["aal2".to_owned()])
            .max_age(Duration::from_mins(5))
            .build()
    );
}

#[tokio::test]
async fn load_session_tolerates_idp_auth_time_slightly_in_the_future() {
    // Regression test: an IdP clock 3s ahead passes callback verification and
    // must also pass the immediate post-callback load_session instead of
    // looping into StepUpRequired.
    let now = Timestamp::now();
    let session = MockSession {
        state: crate::SessionState::builder()
            .sub("user-1")
            .acr("phr")
            .auth_time(now + Duration::from_secs(3))
            .created_at(now)
            .expire_at(now + Duration::from_hours(8))
            .build(),
    };
    let reqs = crate::AuthRequirements::builder()
        .acr_values(vec!["phr".to_owned()])
        .max_age(Duration::from_mins(15))
        .build();
    let config = LoginConfig::builder()
        .callback_path("/callback")
        .scope(vec![])
        .max_lifetime(Duration::from_hours(8))
        .auth_requirements(reqs)
        .build()
        .unwrap();
    let e = engine_with_config(MockSessionStore::with_session(session), config).await;

    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    let (active, cookies) = expect_active(loaded);
    assert_eq!(active.acr(), Some("phr"));
    assert_eq!(cookies, [] as [HeaderValue; 0]);
}

#[tokio::test]
async fn missing_upstream_tokens_tears_down_with_missing_upstream_tokens_reason() {
    let now = Timestamp::now();
    // Session minted in login-only mode (no upstream_tokens), then loaded by
    // an engine configured with upstream_tokens enabled.
    let session = MockSession {
        state: crate::SessionState::builder()
            .sub("user-1")
            .created_at(now)
            .expire_at(now + Duration::from_hours(8))
            .build(),
    };
    let e = engine(MockSessionStore::with_session(session)).await;
    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    let (reason, _) = expect_cleared(loaded);
    assert_eq!(reason, TeardownReason::MissingUpstreamTokens);
    assert!(e.session_store.revoke_called());
}

#[tokio::test]
async fn idle_timeout_expired_clears_session() {
    // The driver's liveness check returns `Expired`; the engine tears the
    // session down with an `IdleTimeout` reason.
    let store =
        MockSessionStore::with_session_and_verdict(valid_session(), LivenessVerdict::Expired);
    let e = engine(store).await;
    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    let (reason, _) = expect_cleared(loaded);
    assert_eq!(reason, TeardownReason::IdleTimeout);
    assert!(e.session_store.revoke_called());
}

#[tokio::test]
async fn activity_policy_first_party_excludes_cross_site_fetch() {
    // Default config is `ActivityPolicy::FirstParty`. A cross-site, non-navigation
    // request must reach the store as a non-activity check.
    let store =
        MockSessionStore::with_session_and_verdict(valid_session(), LivenessVerdict::Active);
    let e = engine(store).await;
    let h = headers(&[("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "cors")]);
    let _ = e.load_session(&h).await.unwrap();
    assert_eq!(e.session_store.last_record_activity(), Some(false));
}

#[tokio::test]
async fn activity_policy_first_party_counts_cross_site_navigation() {
    // A genuine inbound link click is cross-site *and* a navigation — it counts.
    let store =
        MockSessionStore::with_session_and_verdict(valid_session(), LivenessVerdict::Active);
    let e = engine(store).await;
    let h = headers(&[
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-mode", "navigate"),
    ]);
    let _ = e.load_session(&h).await.unwrap();
    assert_eq!(e.session_store.last_record_activity(), Some(true));
}

#[tokio::test]
async fn activity_policy_first_party_counts_same_origin_fetch() {
    let store =
        MockSessionStore::with_session_and_verdict(valid_session(), LivenessVerdict::Active);
    let e = engine(store).await;
    let h = headers(&[
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-mode", "cors"),
    ]);
    let _ = e.load_session(&h).await.unwrap();
    assert_eq!(e.session_store.last_record_activity(), Some(true));
}

#[tokio::test]
async fn activity_policy_navigations_only_excludes_same_origin_fetch() {
    let config = LoginConfig::builder()
        .callback_path("/callback")
        .scope(vec![])
        .max_lifetime(Duration::from_hours(24))
        .activity_policy(ActivityPolicy::NavigationsOnly)
        .build()
        .unwrap();
    let store =
        MockSessionStore::with_session_and_verdict(valid_session(), LivenessVerdict::Active);
    let e = engine_with_config(store, config).await;
    let h = headers(&[
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-mode", "cors"),
    ]);
    let _ = e.load_session(&h).await.unwrap();
    assert_eq!(e.session_store.last_record_activity(), Some(false));
}

#[tokio::test]
async fn load_session_store_error_bubbles_up() {
    let e = LoginEngine::builder()
        .config(default_config())
        .grant(test_grant(FailingHttp::new(false).0).await)
        .session_store(ErrorSessionStore)
        .sealer(test_sealer().await)
        .build()
        .unwrap();
    let err = e
        .load_session(&HeaderMap::new())
        .await
        .expect_err("opaque store load failure must surface as an error");
    // The driver's explicit classification reaches the caller unchanged.
    assert_eq!(err.kind(), SessionErrorKind::Unavailable);
    assert!(err.is_retryable());
}

// ── Clock-skew handling ───────────────────────────────────────────────────

#[tokio::test]
async fn small_future_skew_is_tolerated() {
    // created_at 10s in the future — within MAX_CLOCK_SKEW.
    let session = session_with(
        Timestamp::now() + Duration::from_hours(1),
        None,
        Timestamp::now() + Duration::from_secs(10),
    );
    let e = engine(MockSessionStore::with_session(session)).await;
    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    assert!(loaded.session().is_some());
    assert!(!e.session_store.revoke_called());
}

#[tokio::test]
async fn future_created_at_clears_session() {
    // created_at 1 hour in the future — well past MAX_CLOCK_SKEW.
    let session = session_with(
        Timestamp::now() + Duration::from_hours(1),
        None,
        Timestamp::now() + Duration::from_hours(1),
    );
    let store = MockSessionStore::with_session(session);
    let e = engine(store).await;
    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    let (reason, _) = expect_cleared(loaded);
    assert_eq!(reason, TeardownReason::ClockSkew);
    assert!(e.session_store.revoke_called());
}

#[tokio::test]
async fn skew_just_under_limit_is_tolerated() {
    // created_at 4m55s in the future — just inside MAX_CLOCK_SKEW (5min), so
    // the session is served, not torn down. Together with
    // `skew_just_over_limit_clears_session` this brackets the threshold to a
    // few seconds, where `small_future_skew_is_tolerated` (10s) only proves
    // it is somewhere above 10s.
    let session = session_with(
        Timestamp::now() + Duration::from_hours(1),
        None,
        Timestamp::now() + Duration::from_secs(4 * 60 + 55),
    );
    let e = engine(MockSessionStore::with_session(session)).await;
    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    expect_active(loaded);
    assert!(!e.session_store.revoke_called());
}

#[tokio::test]
async fn skew_just_over_limit_clears_session() {
    // created_at 5m10s in the future — just past MAX_CLOCK_SKEW (5min), so
    // the session is treated as clock-skew corrupted and cleared.
    let session = session_with(
        Timestamp::now() + Duration::from_hours(1),
        None,
        Timestamp::now() + Duration::from_secs(5 * 60 + 10),
    );
    let e = engine(MockSessionStore::with_session(session)).await;
    let loaded = e.load_session(&HeaderMap::new()).await.unwrap();
    let (reason, _) = expect_cleared(loaded);
    assert_eq!(reason, TeardownReason::ClockSkew);
    assert!(e.session_store.revoke_called());
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BackendOperation {
    Insert,
    Load,
    Save,
    Delete,
}

struct ClassifiedFailureStore {
    inner: RevocableExternalStore<PersistedSessionState>,
    failure: Arc<Mutex<Option<BackendOperation>>>,
    kind: SessionErrorKind,
}

impl ClassifiedFailureStore {
    fn check(&self, operation: BackendOperation) -> Result<(), SessionError> {
        if *self.failure.lock().unwrap() == Some(operation) {
            Err(SessionError::new(self.kind, StoreLoadError).with_context("backend operation"))
        } else {
            Ok(())
        }
    }
}

impl crate::ExternalSessionStore for ClassifiedFailureStore {
    type SessionType = PersistedSessionState;
    type Version = u64;

    async fn insert(
        &self,
        session: &PersistedSessionState,
        deadline: Timestamp,
    ) -> Result<(), SessionError> {
        self.check(BackendOperation::Insert)?;
        self.inner.insert(session, deadline).await
    }

    async fn load(&self, key: uuid::Uuid) -> Result<crate::LoadOutcome<Self>, SessionError> {
        self.check(BackendOperation::Load)?;
        self.inner.load(key).await
    }

    async fn compare_and_swap(
        &self,
        session: &PersistedSessionState,
        expected: u64,
        deadline: Timestamp,
    ) -> Result<crate::SaveOutcome, SessionError> {
        self.check(BackendOperation::Save)?;
        self.inner
            .compare_and_swap(session, expected, deadline)
            .await
    }

    async fn delete(&self, session: &PersistedSessionState) -> Result<(), SessionError> {
        self.check(BackendOperation::Delete)?;
        self.inner.delete(session).await
    }
}

#[rstest]
#[case::permanent(SessionErrorKind::Store, false)]
#[case::transient(SessionErrorKind::Unavailable, true)]
#[tokio::test]
async fn backend_errors_preserve_classification_and_source(
    #[case] kind: SessionErrorKind,
    #[case] retryable: bool,
    #[values(
        BackendOperation::Insert,
        BackendOperation::Load,
        BackendOperation::Save,
        BackendOperation::Delete
    )]
    operation: BackendOperation,
) {
    let failure = Arc::new(Mutex::new(None));
    let store = StoreBackedSessionStore::builder()
        .external(ClassifiedFailureStore {
            inner: RevocableExternalStore::default(),
            failure: failure.clone(),
            kind,
        })
        .sealer(test_sealer().await)
        .cookie_name("session".parse().unwrap())
        .build();
    let engine = LoginEngine::builder()
        .config(default_config())
        .grant(test_grant(FailingHttp::new(false).0).await)
        .session_store(store)
        .build()
        .unwrap();
    let completed = || {
        CompletedLogin::builder()
            .token_response(token_response_fixture())
            .build()
    };
    let (session, cookies) = engine
        .session_store()
        .create(completed(), &HeaderMap::new())
        .await
        .unwrap();
    let headers = request_cookies(&cookies);
    *failure.lock().unwrap() = Some(operation);
    let error = match operation {
        BackendOperation::Insert => engine
            .session_store()
            .create(completed(), &headers)
            .await
            .err()
            .unwrap(),
        BackendOperation::Load => engine.load_session(&headers).await.unwrap_err(),
        BackendOperation::Save => engine.save_session(&session, &headers).await.unwrap_err(),
        BackendOperation::Delete => {
            let (clears, result) = engine
                .terminate_session(&session, &headers)
                .await
                .into_parts();
            clears.discard();
            result.unwrap_err()
        }
    };
    assert_eq!(error.kind(), kind);
    assert_eq!(error.is_retryable(), retryable);
    assert!(error.to_string().starts_with("backend operation: "));
    assert!(
        std::error::Error::source(&error)
            .unwrap()
            .is::<StoreLoadError>()
    );
}
