//! `handle_callback` — exchange the authorization code for tokens and create
//! the session.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use serde::Deserialize;

use super::{DiagnosticOperation, LoginEngine, LoginResponse, LoginStateCookie};
use crate::{
    CompletedLogin, DriverLoad, Session, SessionDriver, Timestamp,
    client::grant::authorization_code::{CompleteInput, CompleteOutput},
    cookie::{
        cookie_attrs, decode_payload, get_cookie, is_valid_oauth_state, login_state_cookie_name,
        login_state_cookie_name_prefix, login_state_cookie_names,
    },
    core::{platform::Duration, prelude::*},
    metrics::{LoginCompleteResult, normalize_as_error},
    url::base_url_as_string,
};

fn satisfies_callback_requirements(
    completed: &CompletedLogin,
    requirements: &crate::AuthRequirements,
    now: Timestamp,
) -> bool {
    if requirements.is_empty() {
        return true;
    }
    let claims = completed.id_token_claims();
    let acr = claims.and_then(|c| c.acr.as_deref());
    let auth_time = claims.and_then(|c| c.auth_time).map(|secs| {
        Timestamp::UNIX_EPOCH
            .checked_add(Duration::from_secs(secs))
            .unwrap_or(Timestamp::MAX)
    });
    requirements.satisfied_by(acr, auth_time, now)
}

impl<SD> LoginEngine<SD>
where
    SD: SessionDriver,
{
    pub(super) async fn handle_callback(&self, uri: &Uri, headers: &HeaderMap) -> LoginResponse {
        let (code, state, iss) = match parse_callback_params(uri.query().unwrap_or("")) {
            CallbackParse::Valid { code, state, iss } => (code, state, iss),
            CallbackParse::AuthServerError {
                error,
                description,
                state,
            } => {
                return self.handle_as_error(
                    headers,
                    &error,
                    description.as_deref(),
                    state.as_deref(),
                );
            }
            CallbackParse::Missing => {
                self.record_login_complete(&LoginCompleteResult::InvalidRequest, None);
                return self.build_error_response(StatusCode::BAD_REQUEST, "missing code or state");
            }
        };

        // Locate and validate the login-state cookie.
        let cookie_name = login_state_cookie_name(
            &state,
            self.secure,
            self.config.browser_callback_path.as_str(),
            self.config.login_cookie_prefix.as_str(),
        );
        let Some(cookie_encoded) = get_cookie(headers, &cookie_name).map(str::to_owned) else {
            // No cookie under this state's name. The common benign cause is a
            // flow that already completed: the success sweep cleared it
            // (another tab finished first, or the user re-navigated a stale
            // callback URL). If the browser already holds a usable session,
            // send it home instead of failing the navigation.
            if self.has_usable_session(headers).await {
                self.record_login_complete(&LoginCompleteResult::AlreadyAuthenticated, None);
                return self.redirect_to_base_url(headers);
            }
            self.record_login_complete(&LoginCompleteResult::InvalidRequest, None);
            return self.build_error_response(StatusCode::BAD_REQUEST, "invalid or missing state");
        };

        // From here on, the login-state cookie is present and known by name —
        // every failure path clears it so a stale flow doesn't replay.
        let login_state = match self.decode_login_state(&cookie_encoded, &state).await {
            Ok(s) => s,
            Err((status, msg)) => {
                self.record_login_complete(&LoginCompleteResult::StateInvalid, None);
                return self.callback_error(status, msg, &cookie_name);
            }
        };

        let complete_input = CompleteInput::builder()
            .code(code)
            .state(state)
            .maybe_iss(iss)
            .build();
        let completed_login = match self
            .grant
            .complete(&login_state.pending_state, complete_input)
            .await
        {
            Ok(completed) => match self.prepare_completed_login(completed, &cookie_name) {
                Ok(completed) => completed,
                Err(response) => return response,
            },
            Err(e) => {
                self.diagnose(DiagnosticOperation::Exchange, &e);
                self.record_login_complete(&LoginCompleteResult::TokenExchangeFailed, None);
                return self.callback_error(
                    StatusCode::BAD_GATEWAY,
                    "token exchange failed",
                    &cookie_name,
                );
            }
        };

        if let Some(ref requirements) = login_state.auth_requirements
            && !satisfies_callback_requirements(&completed_login, requirements, self.clock.now())
        {
            self.record_login_complete(&LoginCompleteResult::RequirementsNotMet, None);
            return self.callback_error(
                StatusCode::FORBIDDEN,
                "authentication requirements not met",
                &cookie_name,
            );
        }

        let (_new_session, session_cookies) =
            match self.session_store.create(completed_login, headers).await {
                Ok(c) => c,
                Err(e) => {
                    self.diagnose(DiagnosticOperation::Create, &e);
                    self.record_login_complete(&LoginCompleteResult::SessionCreateFailed, None);
                    return self.callback_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "failed to create session",
                        &cookie_name,
                    );
                }
            };

        self.record_login_complete(&LoginCompleteResult::Ok, None);
        self.build_callback_redirect(&login_state.original_url, headers, session_cookies)
    }

    /// Preserves validated JWT metadata for selective claim capture at creation.
    fn prepare_completed_login(
        &self,
        completed: CompleteOutput,
        cookie_name: &str,
    ) -> Result<CompletedLogin, LoginResponse> {
        CompletedLogin::from_validated(
            completed.token_response,
            completed.id_token,
            !self.config.retain_claims.is_empty(),
        )
        .map_err(|error| {
            self.diagnose(DiagnosticOperation::Create, &error);
            self.record_login_complete(&LoginCompleteResult::SessionCreateFailed, None);
            self.callback_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to prepare session claims",
                cookie_name,
            )
        })
    }

    /// Best-effort: whether the request already carries a session that passes
    /// the absolute checks, baseline auth requirements, and (when upstream
    /// tokens are enabled) holds an unexpired access token. Deliberately skips
    /// refresh and liveness — this only picks between a friendly redirect and a
    /// 400 on the callback's no-login-state path; the next request runs the
    /// full [`load_session`](LoginEngine::load_session).
    async fn has_usable_session(&self, headers: &HeaderMap) -> bool {
        match self.session_store.load(headers).await {
            Ok(DriverLoad::Valid(session)) => {
                let now = self.clock.now();
                if self.session_teardown_reason(&session, now).is_some() {
                    return false;
                }
                if let Some(ref reqs) = self.config.auth_requirements
                    && !reqs.is_empty()
                    && !session.satisfies(reqs, now)
                {
                    return false;
                }
                self.config.upstream_tokens.is_none()
                    || session
                        .upstream_tokens()
                        .is_some_and(|tokens| now < tokens.token_expiry)
            }
            Ok(DriverLoad::Absent | DriverLoad::Invalid(_)) => false,
            Err(e) => {
                self.diagnose(DiagnosticOperation::CallbackLoad, &e);
                false
            }
        }
    }

    /// A `302 Found` to the configured `base_url`, sweeping the request's
    /// login-state cookies because a usable session already exists.
    fn redirect_to_base_url(&self, headers: &HeaderMap) -> LoginResponse {
        LoginResponse::Redirect {
            status: StatusCode::FOUND,
            location: HeaderValue::from_str(&base_url_as_string(&self.base_url))
                .unwrap_or_else(|_| HeaderValue::from_static("/")),
            set_cookies: self.login_state_sweep(headers),
        }
    }

    /// `Set-Cookie` clears for every login-state cookie on the request. Only
    /// names whose suffix is a valid OAuth state are included.
    fn login_state_sweep(&self, headers: &HeaderMap) -> Vec<HeaderValue> {
        let prefix = login_state_cookie_name_prefix(
            self.secure,
            self.config.browser_callback_path.as_str(),
            self.config.login_cookie_prefix.as_str(),
        );
        login_state_cookie_names(headers, &prefix)
            .iter()
            .filter_map(|name| self.clear_login_state_cookie(name))
            .collect()
    }

    /// Handles an RFC 6749 §4.1.2.1 error response from the authorization server:
    /// records the metric (error code normalized to a closed set), renders a
    /// 403, and clears the failed flow's login-state cookie when the AS echoed
    /// a valid `state` that names a cookie on the request. The raw `description`
    /// reaches the error page, which must escape it.
    fn handle_as_error(
        &self,
        headers: &HeaderMap,
        error: &str,
        description: Option<&str>,
        state: Option<&str>,
    ) -> LoginResponse {
        let message = match description {
            Some(desc) => format!("authorization denied: {desc}"),
            None => format!("authorization denied ({error})"),
        };
        self.record_login_complete(
            &LoginCompleteResult::AsDenied,
            Some(normalize_as_error(error)),
        );
        let mut response = self.build_error_response(StatusCode::FORBIDDEN, &message);
        if let Some(state) = state {
            let cookie_name = login_state_cookie_name(
                state,
                self.secure,
                self.config.browser_callback_path.as_str(),
                self.config.login_cookie_prefix.as_str(),
            );
            if get_cookie(headers, &cookie_name).is_some()
                && let Some(clear) = self.clear_login_state_cookie(&cookie_name)
            {
                response.push_rendered_header(header::SET_COOKIE, clear);
            }
        }
        response
    }

    /// Assembles the 302 back to `original_url`, with clears for every pending
    /// login-state cookie and the session cookies minted on `create`. Falls
    /// back to `base_url` if `original_url` is not a valid header value.
    fn build_callback_redirect(
        &self,
        original_url: &str,
        headers: &HeaderMap,
        session_cookies: Vec<HeaderValue>,
    ) -> LoginResponse {
        let location = HeaderValue::from_str(original_url)
            .or_else(|_| HeaderValue::from_str(&base_url_as_string(&self.base_url)))
            .unwrap_or_else(|_| HeaderValue::from_static("/"));
        // Sweep every login-state cookie on the request, not just the flow
        // that completed: the session now exists, so pending flows in other
        // tabs are moot, and clearing them keeps abandoned flows from piling
        // toward the browser's per-domain cookie cap (where eviction could
        // hit the session cookie itself).
        let mut set_cookies = self.login_state_sweep(headers);
        set_cookies.extend(session_cookies);
        LoginResponse::Redirect {
            status: StatusCode::FOUND,
            location,
            set_cookies,
        }
    }

    /// Decodes the base64-encoded, AEAD-sealed login-state cookie. On failure
    /// returns the status and message to respond with (the caller clears the
    /// cookie). Enforces
    /// [`login_state_ttl`](crate::LoginConfig::login_state_ttl) server-side.
    async fn decode_login_state(
        &self,
        cookie_encoded: &str,
        state: &str,
    ) -> Result<LoginStateCookie, (StatusCode, &'static str)> {
        let bundle = URL_SAFE_NO_PAD
            .decode(cookie_encoded)
            .map_err(|_| (StatusCode::BAD_REQUEST, "malformed state cookie"))?;
        let plaintext = self
            .cipher
            .unseal(&bundle, &super::login_state_aad(state), None)
            .await
            .map_err(|_| (StatusCode::BAD_REQUEST, "state cookie decryption failed"))?;
        let login_state = decode_payload::<LoginStateCookie>(&plaintext)
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "corrupt login state"))?;
        let now = self.clock.now();
        // Symmetric with the session path (`session_teardown_reason`): a
        // `created_at` implausibly far ahead of the clock means a backwards
        // clock jump (the payload is sealed, so it cannot be forged), which
        // `elapsed_since` would otherwise clamp to zero and treat as never
        // expiring. Reject it rather than let a stale flow linger.
        if super::is_too_far_future(login_state.created_at, now) {
            return Err((
                StatusCode::BAD_REQUEST,
                "login state timestamp too far in the future",
            ));
        }
        if super::elapsed_since(login_state.created_at, now) > self.config.login_state_ttl {
            return Err((StatusCode::BAD_REQUEST, "login state expired"));
        }
        Ok(login_state)
    }

    /// Builds the `Set-Cookie` value that clears a login-state cookie by name.
    /// `None` if the name produces an invalid header value.
    pub(super) fn clear_login_state_cookie(&self, cookie_name: &str) -> Option<HeaderValue> {
        let attrs = cookie_attrs(self.secure, self.config.browser_callback_path.as_str());
        HeaderValue::from_str(&format!("{cookie_name}=; {attrs}; Max-Age=0")).ok()
    }

    /// Builds a callback error response and appends a `Set-Cookie` clearing the
    /// login-state cookie.
    fn callback_error(
        &self,
        status: StatusCode,
        message: &str,
        cookie_name: &str,
    ) -> LoginResponse {
        let mut resp = self.build_error_response(status, message);
        if let Some(v) = self.clear_login_state_cookie(cookie_name) {
            resp.push_rendered_header(header::SET_COOKIE, v);
        }
        resp
    }
}

/// Outcome of parsing the callback query string.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum CallbackParse {
    /// Valid OAuth response: code + state present (and optional `iss`).
    Valid {
        code: String,
        state: String,
        iss: Option<String>,
    },
    /// Authorization server returned an error response per RFC 6749 §4.1.2.1.
    /// `state` retains the echoed request state only when it is syntactically
    /// valid, so it can safely identify the failed flow's cookie namespace.
    AuthServerError {
        error: String,
        description: Option<String>,
        state: Option<String>,
    },
    /// Neither error nor a usable code/state pair was provided.
    Missing,
}

/// Parses the callback query string into a [`CallbackParse`] outcome. Treats
/// a malformed query string the same as missing parameters.
fn parse_callback_params(query: &str) -> CallbackParse {
    #[derive(Deserialize, Default)]
    struct Raw {
        code: Option<String>,
        state: Option<String>,
        iss: Option<String>,
        error: Option<String>,
        error_description: Option<String>,
    }
    let params: Raw = serde_html_form::from_str(query).unwrap_or_default();

    if let Some(error) = params.error {
        return CallbackParse::AuthServerError {
            error,
            description: params.error_description,
            state: params.state.filter(|state| is_valid_oauth_state(state)),
        };
    }
    match (params.code, params.state) {
        (Some(code), Some(state)) if is_valid_oauth_state(&state) => CallbackParse::Valid {
            code,
            state,
            iss: params.iss,
        },
        _ => CallbackParse::Missing,
    }
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    #[test]
    fn valid_code_and_state() {
        assert_eq!(
            parse_callback_params("code=abc&state=xyz"),
            CallbackParse::Valid {
                code: "abc".to_owned(),
                state: "xyz".to_owned(),
                iss: None,
            }
        );
    }

    #[test]
    fn valid_with_iss() {
        assert_eq!(
            parse_callback_params("code=abc&state=xyz&iss=https%3A%2F%2Fas.example.com"),
            CallbackParse::Valid {
                code: "abc".to_owned(),
                state: "xyz".to_owned(),
                iss: Some("https://as.example.com".to_owned()),
            }
        );
    }

    #[test]
    fn auth_server_error_with_description() {
        assert_eq!(
            parse_callback_params("error=access_denied&error_description=user+rejected"),
            CallbackParse::AuthServerError {
                error: "access_denied".to_owned(),
                description: Some("user rejected".to_owned()),
                state: None,
            }
        );
    }

    #[test]
    fn auth_server_error_without_description() {
        assert_eq!(
            parse_callback_params("error=server_error"),
            CallbackParse::AuthServerError {
                error: "server_error".to_owned(),
                description: None,
                state: None,
            }
        );
    }

    #[test]
    fn auth_server_error_keeps_valid_echoed_state() {
        assert_eq!(
            parse_callback_params("error=access_denied&state=xyz"),
            CallbackParse::AuthServerError {
                error: "access_denied".to_owned(),
                description: None,
                state: Some("xyz".to_owned()),
            }
        );
    }

    #[test]
    fn auth_server_error_drops_invalid_echoed_state() {
        assert_eq!(
            parse_callback_params("error=access_denied&state=xyz%3Bfoo"),
            CallbackParse::AuthServerError {
                error: "access_denied".to_owned(),
                description: None,
                state: None,
            }
        );
    }

    #[test]
    fn missing_state_returns_missing() {
        assert!(matches!(
            parse_callback_params("code=abc"),
            CallbackParse::Missing
        ));
    }

    #[test]
    fn missing_code_returns_missing() {
        assert!(matches!(
            parse_callback_params("state=xyz"),
            CallbackParse::Missing
        ));
    }

    #[test]
    fn empty_query_returns_missing() {
        assert!(matches!(parse_callback_params(""), CallbackParse::Missing));
    }

    #[test]
    fn error_takes_priority_over_code_and_state() {
        // Even if code/state are present, an `error` parameter means the AS
        // rejected the flow.
        assert!(matches!(
            parse_callback_params("error=denied&code=abc&state=xyz"),
            CallbackParse::AuthServerError { .. }
        ));
    }

    #[test]
    fn state_with_unsafe_chars_treated_as_missing() {
        assert!(matches!(
            parse_callback_params("code=abc&state=xyz%3Bfoo"),
            CallbackParse::Missing
        ));
    }

    #[test]
    fn empty_state_treated_as_missing() {
        assert!(matches!(
            parse_callback_params("code=abc&state="),
            CallbackParse::Missing
        ));
    }

    #[test]
    fn overlong_state_treated_as_missing() {
        let long = "a".repeat(257);
        let q = format!("code=abc&state={long}");
        assert!(matches!(parse_callback_params(&q), CallbackParse::Missing));
    }
}
