//! Login initiation, step-up authentication responses, and authorization redirects.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderValue, StatusCode, Uri, header};

use super::{
    DiagnosticOperation, LoginEngine, LoginResponse, LoginStateCookie, StepUpChallenge,
    is_navigation_request,
};
use crate::{
    AuthRequirements, AuthRequirementsError, SessionDriver, SessionError, SessionErrorKind,
    client::grant::authorization_code::StartInput,
    cookie::{cookie_attrs, cookie_max_age_seconds, encode_payload, login_state_cookie_name},
    core::prelude::*,
    metrics::LoginStartResult,
    url::{base_url_as_string, original_url},
};

impl<SD> LoginEngine<SD>
where
    SD: SessionDriver,
{
    /// Produces a response that asks the client to authenticate: `302 Found`
    /// to the authorization server for browser navigation (current URL sealed
    /// in a cookie for return), `401 Unauthorized` for API/XHR.
    ///
    /// Applies [`LoginConfig::auth_requirements`](crate::LoginConfig::auth_requirements)
    /// when configured. For per-route step-up requirements, use
    /// [`redirect_to_login_with`](Self::redirect_to_login_with).
    pub async fn redirect_to_login(&self, headers: &HeaderMap, uri: &Uri) -> LoginResponse {
        self.redirect_to_login_inner(headers, uri, None).await
    }

    /// Like [`redirect_to_login`](Self::redirect_to_login), tightening the
    /// baseline [`LoginConfig::auth_requirements`](crate::LoginConfig::auth_requirements)
    /// with per-route `requirements` (`acr_values`, `max_age`).
    ///
    /// Both the baseline and route requirements are sealed into the
    /// login-state cookie and verified on callback. For non-navigation
    /// requests with active requirements, emits a `401` with RFC 9470
    /// `insufficient_user_authentication` parameters in `WWW-Authenticate`.
    ///
    /// Unsatisfiable requirements produce `500 Internal Server Error` before
    /// starting a login flow, for both navigation and API requests. Use
    /// [`effective_auth_requirements`](Self::effective_auth_requirements) to
    /// reject incompatible route configuration during adapter construction.
    pub async fn redirect_to_login_with(
        &self,
        headers: &HeaderMap,
        uri: &Uri,
        requirements: &AuthRequirements,
    ) -> LoginResponse {
        self.redirect_to_login_inner(headers, uri, Some(requirements))
            .await
    }

    /// Produces a step-up response using the effective requirements captured
    /// in `challenge` by [`load_session`](Self::load_session) or
    /// [`load_session_with`](Self::load_session_with).
    ///
    /// For browser navigations this starts a login flow and seals the
    /// requirements into its login-state cookie for callback verification.
    /// For API/XHR requests it returns `401` with the requirements in
    /// `WWW-Authenticate`. The existing session is retained in both cases.
    ///
    /// The requirements also tighten this engine's baseline. An impossible
    /// composition returns `500` before provider I/O or login-state creation,
    /// just like [`redirect_to_login_with`](Self::redirect_to_login_with).
    pub async fn respond_to_step_up(
        &self,
        headers: &HeaderMap,
        uri: &Uri,
        challenge: &StepUpChallenge<SD::SessionType>,
    ) -> LoginResponse {
        self.redirect_to_login_inner(headers, uri, Some(challenge.requirements()))
            .await
    }

    /// Combines the configured baseline with optional route requirements and
    /// checks that the result is satisfiable. Returns `None` when unconstrained.
    ///
    /// Adapters can call this during construction to reject incompatible route
    /// configuration before serving requests. This performs no I/O and checks
    /// the same composition used by session loading and login redirects.
    ///
    /// # Errors
    ///
    /// Returns [`AuthRequirementsError::EmptyAcrValues`] when the effective ACR
    /// set is empty. Validation does not check provider support for ACR values.
    pub fn effective_auth_requirements(
        &self,
        extra: Option<&AuthRequirements>,
    ) -> Result<Option<AuthRequirements>, AuthRequirementsError> {
        let combined = self.compose_auth_requirements(extra);
        if let Some(requirements) = &combined {
            requirements.validate()?;
        }
        Ok(combined)
    }

    pub(super) fn compose_auth_requirements(
        &self,
        extra: Option<&AuthRequirements>,
    ) -> Option<AuthRequirements> {
        let combined = match (self.config.auth_requirements.as_ref(), extra) {
            (Some(base), Some(route)) => base.tighten(route),
            (Some(only), None) | (None, Some(only)) => only.clone(),
            (None, None) => return None,
        };
        (!combined.is_empty()).then_some(combined)
    }

    async fn redirect_to_login_inner(
        &self,
        headers: &HeaderMap,
        uri: &Uri,
        extra_requirements: Option<&AuthRequirements>,
    ) -> LoginResponse {
        let effective = match self.effective_auth_requirements(extra_requirements) {
            Ok(effective) => effective,
            Err(error) => {
                self.diagnose(DiagnosticOperation::Start, &error);
                self.record_login_start(&LoginStartResult::Error);
                return self.build_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "authentication requirements cannot be satisfied",
                );
            }
        };
        if !is_navigation_request(headers) {
            // RFC 9110 §15.5.2: a 401 MUST carry `WWW-Authenticate`.
            let www_auth = effective.as_ref().map_or_else(
                || HeaderValue::from_static("Cookie"),
                AuthRequirements::www_authenticate_header,
            );
            let mut resp =
                self.build_error_response(StatusCode::UNAUTHORIZED, "authentication required");
            resp.push_rendered_header(header::WWW_AUTHENTICATE, www_auth);
            return resp;
        }
        match self.redirect_to_as(uri, effective.as_ref()).await {
            Ok(resp) => {
                self.record_login_start(&LoginStartResult::Ok);
                resp
            }
            Err(e) => {
                self.diagnose(DiagnosticOperation::Start, &e);
                self.record_login_start(&LoginStartResult::Error);
                self.build_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to start login",
                )
            }
        }
    }

    pub(super) async fn redirect_to_as(
        &self,
        request_uri: &Uri,
        requirements: Option<&AuthRequirements>,
    ) -> Result<LoginResponse, SessionError> {
        let orig_url = original_url(
            &self.base_url,
            self.config.strip_prefix.as_ref(),
            request_uri,
        )
        .unwrap_or_else(|| base_url_as_string(&self.base_url));

        let active_requirements = requirements.filter(|reqs| !reqs.is_empty());
        let acr_values = active_requirements
            .and_then(|reqs| reqs.acr_values.as_ref())
            .cloned();
        let max_age = active_requirements.and_then(|reqs| reqs.max_age);

        let start = self
            .grant
            .start(
                StartInput::builder()
                    .scope(self.config.scope.clone())
                    .maybe_acr_values(acr_values)
                    .maybe_max_age(max_age)
                    .build(),
            )
            .await?;
        let state = start.pending_state.state.clone();

        let cookie_header = self
            .build_login_state_cookie(
                &state,
                orig_url,
                start.pending_state,
                active_requirements.cloned(),
            )
            .await?;

        let location = HeaderValue::from_str(&start.authorization_url.to_string())
            .map_err(|e| SessionError::new(SessionErrorKind::Encoding, e))?;
        Ok(LoginResponse::Redirect {
            status: StatusCode::FOUND,
            location,
            set_cookies: vec![cookie_header],
        })
    }

    /// Seals the login-state payload under AEAD
    /// ([`login_state_aad`](super::login_state_aad) as associated data) and
    /// returns the `Set-Cookie` value.
    async fn build_login_state_cookie(
        &self,
        state: &str,
        original_url: String,
        pending_state: crate::client::grant::authorization_code::PendingState,
        auth_requirements: Option<AuthRequirements>,
    ) -> Result<HeaderValue, SessionError> {
        let payload = encode_payload(&LoginStateCookie {
            original_url,
            pending_state,
            created_at: self.clock.now(),
            auth_requirements,
        })
        .map_err(|e| SessionError::new(SessionErrorKind::Encoding, e))?;
        let sealed = self
            .cipher
            .seal(&payload, &super::login_state_aad(state))
            .await
            .map_err(|e| SessionError::new(SessionErrorKind::Crypto, e))?;
        let cookie_name = login_state_cookie_name(
            state,
            self.secure,
            self.config.browser_callback_path.as_str(),
            self.config.login_cookie_prefix.as_str(),
        );
        let cookie_value = URL_SAFE_NO_PAD.encode(&sealed.bundle);
        let attrs = cookie_attrs(self.secure, self.config.browser_callback_path.as_str());
        let max_age = cookie_max_age_seconds(self.config.login_state_ttl);
        HeaderValue::from_str(&format!(
            "{cookie_name}={cookie_value}; {attrs}; Max-Age={max_age}"
        ))
        .map_err(|e| SessionError::new(SessionErrorKind::Encoding, e))
    }
}
