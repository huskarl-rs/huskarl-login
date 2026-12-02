use serde_json::json;

use super::*;

fn snapshot(value: Value) -> ClaimSnapshot {
    serde_json::from_value(value).unwrap()
}

fn member(role: &str) -> ClaimRequirements {
    ClaimRequirements::member("/groups", role)
}

#[test]
fn conjunction_preserves_independent_or_alternatives() {
    let baseline = ClaimRequirements::any([member("staff"), member("admin")]);
    let route = ClaimRequirements::any([member("billing"), member("admin")]);
    let policy = baseline.tighten(&route);
    for (groups, allowed) in [
        (json!(["staff", "billing"]), true),
        (json!(["admin"]), true),
        (json!(["staff"]), false),
        (json!(["billing"]), false),
        (json!([]), false),
    ] {
        assert_eq!(
            policy.satisfied_by(&snapshot(json!({"/groups": groups}))),
            allowed
        );
    }
}

#[test]
fn policy_lattice_laws_hold_for_every_membership_assignment() {
    let a = member("staff");
    let b = ClaimRequirements::any([member("admin"), member("billing")]);
    let c = ClaimRequirements::all([member("billing"), member("staff")]);
    let allow = ClaimRequirements::default();
    let deny = ClaimRequirements::any([]);
    for assignment in 0..8 {
        let groups: Vec<_> = ["staff", "admin", "billing"]
            .into_iter()
            .enumerate()
            .filter_map(|(bit, role)| (assignment & (1 << bit) != 0).then_some(role))
            .collect();
        let claims = snapshot(json!({"/groups": groups}));
        let permits = |policy: &ClaimRequirements| policy.satisfied_by(&claims);
        assert_eq!(permits(&a.tighten(&b)), permits(&a) && permits(&b));
        assert_eq!(permits(&a.tighten(&b)), permits(&b.tighten(&a)));
        assert_eq!(permits(&a.tighten(&a)), permits(&a));
        assert_eq!(
            permits(&a.tighten(&b).tighten(&c)),
            permits(&a.tighten(&b.tighten(&c)))
        );
        assert_eq!(permits(&a.tighten(&allow)), permits(&a));
        assert!(!permits(&a.tighten(&deny)));
        let distributed = ClaimRequirements::any([a.tighten(&b), a.tighten(&c)]);
        assert_eq!(
            permits(&a.tighten(&ClaimRequirements::any([b.clone(), c.clone()]))),
            permits(&distributed)
        );
    }
}

#[test]
fn membership_is_typed_and_malformed_claims_fail_closed() {
    let role = member("admin");
    for actual in [
        json!(null),
        json!(false),
        json!(1),
        json!({"role": "admin"}),
        json!(["admin", 1]),
        json!(["admin", null]),
        json!([["admin"]]),
        json!([]),
    ] {
        assert!(!role.satisfied_by(&snapshot(json!({"/groups": actual}))));
    }
    assert!(!role.satisfied_by(&ClaimSnapshot::default()));
    for actual in [json!("admin"), json!(["staff", "admin"])] {
        assert!(role.satisfied_by(&snapshot(json!({"/groups": actual}))));
    }
    let boolean = ClaimRequirements::member("/email_verified", true);
    assert!(boolean.satisfied_by(&snapshot(json!({"/email_verified": true}))));
    assert!(!boolean.satisfied_by(&snapshot(json!({"/email_verified": "true"}))));
    let numeric = ClaimRequirements::member("/level", 2);
    assert!(numeric.satisfied_by(&snapshot(json!({"/level": [1, 2]}))));
    assert!(!numeric.satisfied_by(&snapshot(json!({"/level": "2"}))));
    assert!(!numeric.satisfied_by(&snapshot(json!({"/level": 2.0}))));
}

#[test]
fn policy_validation_rejects_bad_selectors_and_non_scalar_members() {
    for path in ["", "groups", "/bad~", "/bad~2", "/bad~01~"] {
        assert!(matches!(
            ClaimRequirements::member(path, "admin").validate(),
            Err(ClaimRequirementsError::InvalidClaimPath { .. })
        ));
    }
    assert!(
        ClaimRequirements::member("/a~1b/~0key", "value")
            .validate()
            .is_ok()
    );
    for value in [json!(null), json!(["admin"]), json!({"role": "admin"})] {
        let invalid = ClaimRequirements::member("/groups", value);
        assert!(matches!(
            invalid.validate(),
            Err(ClaimRequirementsError::InvalidMembershipValue { .. })
        ));
        let policy = ClaimRequirements::any([ClaimRequirements::default(), invalid]);
        assert!(!policy.satisfied_by(&ClaimSnapshot::default()));
    }
}

#[test]
fn policy_changes_apply_to_an_existing_snapshot() {
    let claims = snapshot(json!({"/groups": ["staff", "billing"], "/email_verified": true}));
    let original = member("staff");
    assert!(original.satisfied_by(&claims));
    let changed = original.tighten(&member("admin"));
    assert!(!changed.satisfied_by(&claims));
    let updated = ClaimRequirements::any([changed, member("billing")]);
    assert!(updated.satisfied_by(&claims));
}

#[test]
fn claim_snapshot_and_policy_round_trip_without_exposing_values_in_debug() {
    let claims =
        snapshot(json!({"/groups": ["secret-role"], "/email_verified": true, "/level": 2}));
    let encoded = crate::cookie::encode_payload(&claims).unwrap();
    let restored: ClaimSnapshot = crate::cookie::decode_payload(&encoded).unwrap();
    assert_eq!(claims, restored);
    assert!(!format!("{restored:?}").contains("secret-role"));
    let policy = ClaimRequirements::any([
        member("secret-role"),
        ClaimRequirements::member("/email_verified", true),
    ]);
    let encoded = serde_json::to_string(&policy).unwrap();
    let decoded: ClaimRequirements = serde_json::from_str(&encoded).unwrap();
    assert!(decoded.satisfied_by(&restored));
}

#[test]
fn retention_selects_nested_and_profile_claims_without_retaining_the_raw_token() {
    let completed = crate::test_support::completed_with_authorization_claims();
    let selected = vec![
        "/groups".to_owned(),
        "/realm_access/roles".to_owned(),
        "/email_verified".to_owned(),
        "/sub".to_owned(),
        "/missing".to_owned(),
    ];
    let claims = ClaimSnapshot::capture(&completed, &selected).unwrap();
    assert_eq!(claims.get("/groups"), Some(&json!(["staff", "billing"])));
    assert_eq!(claims.get("/realm_access/roles"), Some(&json!(["reader"])));
    assert_eq!(claims.get("/email_verified"), Some(&json!(true)));
    assert_eq!(claims.get("/sub"), Some(&json!("user-1")));
    assert!(claims.get("/missing").is_none());
    assert!(claims.get("/realm_access").is_none());
    assert!(claims.get("/unselected").is_none());
    let serialized = serde_json::to_string(&claims).unwrap();
    assert!(!serialized.contains("unselected-"));
    assert!(!serialized.contains("raw.id.token"));
    assert!(ClaimSnapshot::capture(&completed, &[]).unwrap().is_empty());
    let oauth = crate::CompletedLogin::builder()
        .token_response(crate::test_support::rotating_token_response(
            "rt",
            crate::Timestamp::now(),
        ))
        .build();
    assert!(
        ClaimSnapshot::capture(&oauth, &selected)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn every_or_alternative_must_be_selected_for_retention() {
    let policy = ClaimRequirements::any([
        member("staff"),
        ClaimRequirements::member("/email_verified", true),
    ]);
    assert!(matches!(
        policy.validate_retention(&["/groups".to_owned()]),
        Err(ClaimRequirementsError::UnretainedClaim { .. })
    ));
    assert!(
        policy
            .validate_retention(&["/groups".to_owned(), "/email_verified".to_owned()])
            .is_ok()
    );
    let nested = ClaimRequirements::member("/realm_access/roles", "admin");
    assert!(matches!(
        nested.validate_retention(&["/realm_access".to_owned()]),
        Err(ClaimRequirementsError::UnretainedClaim { .. })
    ));
}

#[test]
fn capture_includes_registered_validated_claims_and_escaped_nested_names() {
    let completed = crate::test_support::completed_with_authorization_claims();
    let (response, _, claims) = completed.into_parts();
    let mut claims = claims.unwrap();
    claims
        .extra
        .insert("a/b".to_owned(), json!({"~role": "admin"}));
    let jwt = crate::core::jwt::validator::ValidatedJwt::builder()
        .iss("https://issuer.example".to_owned())
        .sub("subject-1".to_owned())
        .aud(vec!["client".to_owned(), "other".to_owned()])
        .claims(claims)
        .build();
    let completed = CompletedLogin::from_validated(response, Some(jwt), true).unwrap();
    let selected = vec![
        "/iss".to_owned(),
        "/sub".to_owned(),
        "/aud".to_owned(),
        "/a~1b/~0role".to_owned(),
    ];
    let snapshot = ClaimSnapshot::capture(&completed, &selected).unwrap();
    assert_eq!(snapshot.get("/iss"), Some(&json!("https://issuer.example")));
    assert_eq!(snapshot.get("/sub"), Some(&json!("subject-1")));
    assert!(ClaimRequirements::member("/aud", "client").satisfied_by(&snapshot));
    assert!(ClaimRequirements::member("/a~1b/~0role", "admin").satisfied_by(&snapshot));
}

#[test]
fn legacy_sessions_have_no_snapshot_and_refresh_preserves_saved_claims() {
    let legacy: crate::SessionState =
        serde_json::from_value(json!({"created_at": 1000, "expire_at": 2000})).unwrap();
    assert!(legacy.claim_snapshot.is_empty());
    assert!(
        serde_json::to_value(legacy)
            .unwrap()
            .get("claim_snapshot")
            .is_none()
    );
    let completed = crate::test_support::completed_with_authorization_claims();
    let mut state = crate::SessionState::from_completed(
        &completed,
        std::time::Duration::from_hours(8),
        Some(std::time::Duration::from_hours(1)),
        false,
        &["/groups".to_owned()],
        crate::Timestamp::now(),
    )
    .unwrap();
    let before = state.claim_snapshot.clone();
    let response = crate::test_support::rotating_token_response("rt", crate::Timestamp::now());
    state.apply_refresh(&response, std::time::Duration::from_hours(1));
    assert_eq!(state.claim_snapshot, before);
    assert!(member("staff").satisfied_by(&state.claim_snapshot));
}
