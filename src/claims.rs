//! Composable authorization policy over selected, validated ID-token claims.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use snafu::Snafu;

use crate::{CompletedLogin, SessionError, SessionErrorKind};

/// Selected ID-token claim values captured at login.
///
/// Keys are exact JSON Pointers configured in [`LoginConfig::retain_claims`](crate::LoginConfig::retain_claims).
/// Only those selected values are persisted; nested selections do not retain
/// their parent objects. Missing claims have no entry. Refreshing an access
/// token does not update this snapshot; reauthentication creates a new one.
/// The snapshot's `Debug` implementation omits claim names and values.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClaimSnapshot(BTreeMap<String, Value>);

impl ClaimSnapshot {
    /// Returns the value retained under this exact JSON Pointer, if present.
    #[must_use]
    pub fn get(&self, claim: &str) -> Option<&Value> {
        self.0.get(claim)
    }

    /// Whether no claim values were retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn capture(
        completed: &CompletedLogin,
        selected: &[String],
    ) -> Result<Self, SessionError> {
        // LoginConfig validates retention paths before the engine copies them
        // into the driver's private session policy. Invalid paths here would
        // be an internal invariant violation, not a session-store failure.
        debug_assert!(
            validate_claim_paths(selected).is_ok(),
            "claim retention paths must be validated before capture"
        );
        let Some(claims) = completed.id_token_claims().filter(|_| !selected.is_empty()) else {
            return Ok(Self::default());
        };
        let document = if let Some(document) = completed.claim_document() {
            Cow::Borrowed(document)
        } else {
            let mut document = serde_json::to_value(claims)
                .map_err(|error| SessionError::new(SessionErrorKind::Encoding, error))?;
            if let (Some(subject), Some(object)) = (completed.subject(), document.as_object_mut()) {
                object.insert("sub".to_owned(), Value::from(subject));
            }
            Cow::Owned(document)
        };
        Ok(Self(
            selected
                .iter()
                .filter_map(|path| {
                    document
                        .pointer(path)
                        .map(|value| (path.clone(), value.clone()))
                })
                .collect(),
        ))
    }
}

impl std::fmt::Debug for ClaimSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimSnapshot")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// A positive Boolean policy over typed claim membership predicates.
///
/// A member matches a scalar value or an element of a homogeneous scalar
/// array. Strings, booleans, and numbers compare without coercion. Missing,
/// null, object, nested-array, or incorrectly typed values fail the predicate.
/// Number equality follows `serde_json::Number` (e.g. `1` differs from `1.0`).
///
/// [`tighten`](Self::tighten) ANDs policies, so baseline and route restrictions
/// can only reduce access. OR preserves alternatives within the policy;
/// expressions are never expanded into a normal form. The lattice laws hold
/// for policy meaning, not necessarily serialized ordering.
///
/// An empty [`All`](Self::All) allows everyone; an empty [`Any`](Self::Any)
/// denies everyone. Denial means `403`, retaining the existing session; it
/// does not request step-up authentication. Adapters own path matching and
/// combine all applicable policies before evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ClaimRequirements {
    /// Requires a scalar or array claim to contain the given typed value.
    Member {
        /// A non-root JSON Pointer, such as `/groups` or `/realm_access/roles`.
        claim: String,
        /// A string, boolean, or number. Other JSON values are invalid policy.
        value: Value,
    },
    /// Every nested policy must hold. An empty list allows access.
    All {
        /// Policies combined with logical AND.
        requirements: Vec<Self>,
    },
    /// At least one nested policy must hold. An empty list denies access.
    Any {
        /// Policies combined with logical OR.
        requirements: Vec<Self>,
    },
}

impl Default for ClaimRequirements {
    fn default() -> Self {
        Self::all([])
    }
}

impl ClaimRequirements {
    /// Requires membership at `claim`, a JSON Pointer. Scalar claims are
    /// treated as singleton sets. Validate policy during adapter construction.
    #[must_use]
    pub fn member(claim: impl Into<String>, value: impl Into<Value>) -> Self {
        Self::Member {
            claim: claim.into(),
            value: value.into(),
        }
    }

    /// ANDs policies, flattening nested ANDs and removing exact duplicates.
    /// An empty input is the identity policy that allows access.
    #[must_use]
    pub fn all(requirements: impl IntoIterator<Item = Self>) -> Self {
        let mut combined = Vec::new();
        for requirement in requirements {
            let children = match requirement {
                Self::All { requirements } => requirements,
                other => vec![other],
            };
            for child in children {
                if !combined.contains(&child) {
                    combined.push(child);
                }
            }
        }
        Self::All {
            requirements: combined,
        }
    }

    /// ORs policies. An empty input is the policy that denies access.
    #[must_use]
    pub fn any(requirements: impl IntoIterator<Item = Self>) -> Self {
        Self::Any {
            requirements: requirements.into_iter().collect(),
        }
    }

    /// Tightens access by requiring both policies, without intersecting the
    /// member values of array claims or distributing AND over OR.
    #[must_use]
    pub fn tighten(&self, other: &Self) -> Self {
        Self::all([self.clone(), other.clone()])
    }

    /// Validates claim paths and membership values throughout the expression.
    /// Deny-all policies are valid. No claim cardinality or provider schema is assumed.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed or root JSON Pointer or a membership
    /// value other than a string, boolean, or number.
    pub fn validate(&self) -> Result<(), ClaimRequirementsError> {
        match self {
            Self::Member { claim, value } => {
                validate_claim_path(claim)?;
                if !is_scalar(value) {
                    return Err(ClaimRequirementsError::InvalidMembershipValue {
                        claim: claim.clone(),
                    });
                }
                Ok(())
            }
            Self::All { requirements } | Self::Any { requirements } => {
                requirements.iter().try_for_each(Self::validate)
            }
        }
    }

    /// Returns all exact claim paths referenced anywhere in the expression,
    /// including OR alternatives. Adapters can union these across their routes
    /// when configuring claim retention before constructing the engine.
    #[must_use]
    pub fn referenced_claims(&self) -> BTreeSet<&str> {
        let mut claims = BTreeSet::new();
        self.collect_claims(&mut claims);
        claims
    }

    fn collect_claims<'a>(&'a self, claims: &mut BTreeSet<&'a str>) {
        match self {
            Self::Member { claim, .. } => {
                claims.insert(claim);
            }
            Self::All { requirements } | Self::Any { requirements } => {
                for requirement in requirements {
                    requirement.collect_claims(claims);
                }
            }
        }
    }

    /// Validates the expression and checks that every referenced path is
    /// explicitly selected for retention, including paths in OR alternatives.
    /// Selecting a parent object does not select a nested path.
    ///
    /// # Errors
    ///
    /// Returns a policy-validation error or [`ClaimRequirementsError::UnretainedClaim`].
    pub fn validate_retention(&self, retained: &[String]) -> Result<(), ClaimRequirementsError> {
        self.validate()?;
        validate_claim_paths(retained)?;
        for claim in self.referenced_claims() {
            if !retained.iter().any(|path| path == claim) {
                return Err(ClaimRequirementsError::UnretainedClaim {
                    claim: claim.to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Evaluates this policy against a login-time claim snapshot.
    /// Invalid policy fails closed, even inside an otherwise matching OR.
    /// This does not load a session, perform I/O, or start authentication.
    #[must_use]
    pub fn satisfied_by(&self, claims: &ClaimSnapshot) -> bool {
        self.validate().is_ok() && self.evaluate(claims)
    }

    fn evaluate(&self, claims: &ClaimSnapshot) -> bool {
        match self {
            Self::Member { claim, value } => claims.get(claim).is_some_and(|actual| match actual {
                Value::Array(values) => {
                    values.iter().all(|item| same_scalar_type(item, value))
                        && values.contains(value)
                }
                scalar => same_scalar_type(scalar, value) && scalar == value,
            }),
            Self::All { requirements } => requirements.iter().all(|req| req.evaluate(claims)),
            Self::Any { requirements } => requirements.iter().any(|req| req.evaluate(claims)),
        }
    }
}

/// A malformed claim policy or a policy referring to an unretained claim.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[non_exhaustive]
pub enum ClaimRequirementsError {
    /// A selector is not a valid, non-root JSON Pointer.
    #[snafu(display("invalid non-root claim JSON Pointer {claim:?}"))]
    InvalidClaimPath {
        /// The invalid selector.
        claim: String,
    },
    /// Membership tests require string, boolean, or number values.
    #[snafu(display("membership value for {claim:?} must be a string, boolean, or number"))]
    InvalidMembershipValue {
        /// The affected selector.
        claim: String,
    },
    /// A policy references a selector not captured by the engine's retention configuration.
    #[snafu(display("claim {claim:?} is not selected in retain_claims"))]
    UnretainedClaim {
        /// The unselected selector.
        claim: String,
    },
}

pub(crate) fn validate_claim_paths(paths: &[String]) -> Result<(), ClaimRequirementsError> {
    paths.iter().try_for_each(|path| validate_claim_path(path))
}

fn validate_claim_path(claim: &str) -> Result<(), ClaimRequirementsError> {
    let mut bytes = claim.bytes();
    let mut valid = bytes.next() == Some(b'/');
    while let Some(byte) = bytes.next() {
        if byte == b'~' && !matches!(bytes.next(), Some(b'0' | b'1')) {
            valid = false;
        }
    }
    if valid {
        Ok(())
    } else {
        Err(ClaimRequirementsError::InvalidClaimPath {
            claim: claim.to_owned(),
        })
    }
}

fn is_scalar(value: &Value) -> bool {
    value.is_string() || value.is_boolean() || value.is_number()
}

fn same_scalar_type(a: &Value, b: &Value) -> bool {
    matches!(
        (a, b),
        (Value::String(_), Value::String(_))
            | (Value::Bool(_), Value::Bool(_))
            | (Value::Number(_), Value::Number(_))
    )
}

#[cfg(test)]
mod tests;
