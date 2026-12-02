use std::{
    future::Future as _,
    task::{Context, Poll, Waker},
};

use super::*;
use crate::{
    CookieSessionStore,
    core::{
        secrets::SecretString,
        time::{Clock, ManualTime},
    },
    engine::LoginResponse,
};

fn manual_time() -> ManualTime {
    ManualTime::new(Timestamp::from_second(1_700_000_000).unwrap())
}

#[tokio::test]
async fn cookie_sessions_inherit_the_grant_clock_for_creation_save_and_expiry() {
    let time = manual_time();
    let store: CookieSessionStore = CookieSessionStore::builder()
        .sealer(test_sealer().await)
        .cookie_name("session".parse().unwrap())
        .build();
    let engine = LoginEngine::builder()
        .config(
            LoginConfig::builder()
                .callback_path("/callback")
                .scope(vec![])
                .max_lifetime(Duration::from_hours(1))
                .build()
                .unwrap(),
        )
        .grant(test_grant_with_time(TokenHttp, time.clone(), time.clone()).await)
        .session_store(store)
        .build()
        .unwrap();
    let completed = CompletedLogin::builder()
        .token_response(token_response_fixture())
        .build();
    let (session, cookies) = engine
        .session_store()
        .create(completed, &HeaderMap::new())
        .await
        .unwrap();
    assert_eq!(session.created_at(), time.now());
    assert_eq!(session.expire_at(), time.now() + Duration::from_hours(1));
    assert!(cookies[0].to_str().unwrap().contains("Max-Age=3600"));

    let request = request_cookies(&cookies);
    time.advance(Duration::from_mins(20)).unwrap();
    assert!(matches!(
        engine.load_session(&request).await.unwrap(),
        LoadedSession::Active { .. }
    ));
    let saved = engine
        .save_session(&session, &request)
        .await
        .unwrap()
        .into_headers();
    assert!(saved[0].to_str().unwrap().contains("Max-Age=2400"));

    time.advance(Duration::from_mins(40) + Duration::from_secs(1))
        .unwrap();
    assert!(matches!(
        engine.load_session(&request).await.unwrap(),
        LoadedSession::Cleared {
            reason: TeardownReason::MaxLifetime,
            ..
        }
    ));
}

#[tokio::test]
async fn login_state_expiry_uses_the_grant_clock() {
    let time = manual_time();
    let store: CookieSessionStore = CookieSessionStore::builder()
        .sealer(test_sealer().await)
        .cookie_name("session".parse().unwrap())
        .build();
    let engine = LoginEngine::builder()
        .config(login_only_config())
        .grant(test_grant_with_time(TokenHttp, time.clone(), time.clone()).await)
        .session_store(store)
        .build()
        .unwrap();
    let response = engine
        .redirect_to_login(&nav_headers(), &"/private".parse().unwrap())
        .await;
    let LoginResponse::Redirect {
        location,
        set_cookies,
        ..
    } = response
    else {
        panic!("login should redirect");
    };
    let location: http::Uri = location.to_str().unwrap().parse().unwrap();
    let query: std::collections::HashMap<String, String> =
        serde_html_form::from_str(location.query().unwrap()).unwrap();
    let state = &query["state"];
    let cookie_request = request_cookies(&set_cookies);
    time.advance(Duration::from_mins(11)).unwrap();
    let callback = format!("/callback?code=code&state={state}")
        .parse()
        .unwrap();
    let response = engine
        .try_handle_login_route(&Method::GET, &cookie_request, &callback)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let (_, _, body) = response.into_parts();
    assert!(
        std::str::from_utf8(&body)
            .unwrap()
            .contains("login state expired")
    );
}

#[tokio::test]
async fn refresh_retries_follow_the_grant_timer_without_advancing_wall_time() {
    let time = manual_time();
    let now = time.now();
    let session = session_with(
        now - Duration::from_secs(1),
        Some(RefreshToken::new(SecretString::new("rt"), None)),
        now,
    );
    let (http, calls) = FailingHttp::new(true);
    let engine = LoginEngine::builder()
        .config(default_config())
        .grant(test_grant_with_time(http, time.clone(), time.clone()).await)
        .session_store(MockSessionStore::with_session(session))
        .sealer(test_sealer().await)
        .build()
        .unwrap();
    let request = HeaderMap::new();
    let mut load = std::pin::pin!(engine.load_session(&request));
    let mut context = Context::from_waker(Waker::noop());
    for attempt in 1..=2 {
        assert!(load.as_mut().poll(&mut context).is_pending());
        assert_eq!(calls.load(Ordering::SeqCst), attempt);
        time.advance_monotonic(Duration::from_secs(1)).unwrap();
    }
    assert!(matches!(
        load.as_mut().poll(&mut context),
        Poll::Ready(Ok(LoadedSession::RefreshUnavailable))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(time.now(), now);
}
