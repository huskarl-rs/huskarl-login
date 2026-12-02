//! Tokens and identity data produced by a successful login callback.

use std::borrow::Cow;

use crate::{
    SessionError, SessionErrorKind,
    client::{grant::core::TokenResponse, token::id_token::IdTokenClaims},
    core::jwt::{JwtClaims, validator::ValidatedJwt},
};

/// Input available when building an application session after login.
///
/// It contains the OAuth token response and, for `OpenID` Connect flows, the
/// validated subject and ID-token claims. A [`SessionEnricher`](crate::SessionEnricher)
/// combines this value with framework-managed state; this value is not itself
/// the persisted session.
#[derive(bon::Builder)]
pub struct CompletedLogin {
    token_response: TokenResponse,
    /// The subject (`sub`) registered claim from the validated ID token —
    /// present only for OIDC flows. It lives on the JWT wrapper rather than in
    /// [`IdTokenClaims`], so it is carried separately here.
    subject: Option<String>,
    id_token_claims: Option<IdTokenClaims>,
    /// Full available validated claims, including registered JWT claims, for
    /// selective authorization capture. Derived data, not persisted wholesale.
    #[builder(skip)]
    claim_document: Option<serde_json::Value>,
}

impl CompletedLogin {
    pub(crate) fn from_validated(
        token_response: TokenResponse,
        id_token: Option<ValidatedJwt<IdTokenClaims>>,
        retain_claim_document: bool,
    ) -> Result<Self, SessionError> {
        let Some(jwt) = id_token else {
            return Ok(Self::builder().token_response(token_response).build());
        };
        let document = if retain_claim_document {
            Some(
                serde_json::to_value(JwtClaims {
                    iss: jwt.iss.as_deref().map(Cow::Borrowed),
                    sub: jwt.sub.as_deref().map(Cow::Borrowed),
                    aud: jwt.aud.clone(),
                    iat: jwt.iat,
                    exp: jwt.exp,
                    nbf: None,
                    jti: jwt.jti.as_deref().map(Cow::Borrowed),
                    cnf: jwt.cnf.clone(),
                    claims: Cow::Borrowed(&jwt.claims),
                })
                .map_err(|error| SessionError::new(SessionErrorKind::Encoding, error))?,
            )
        } else {
            None
        };
        Ok(Self {
            token_response,
            subject: jwt.sub,
            id_token_claims: Some(jwt.claims),
            claim_document: document,
        })
    }

    pub(crate) fn claim_document(&self) -> Option<&serde_json::Value> {
        self.claim_document.as_ref()
    }

    /// Returns the token response.
    #[must_use]
    pub fn token_response(&self) -> &TokenResponse {
        &self.token_response
    }

    /// Returns the subject (`sub`) from the validated ID token — present only
    /// for OIDC flows.
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    /// Returns the validated ID token claims — present only for OIDC flows.
    #[must_use]
    pub fn id_token_claims(&self) -> Option<&IdTokenClaims> {
        self.id_token_claims.as_ref()
    }

    /// Consumes the `CompletedLogin`, returning its parts.
    #[must_use]
    pub fn into_parts(self) -> (TokenResponse, Option<String>, Option<IdTokenClaims>) {
        (self.token_response, self.subject, self.id_token_claims)
    }
}
