//! Numeric timestamp encoding compatible with existing session cookies and records.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::{Timestamp, core::time::Duration};

/// A wall-clock difference, clamped to zero after a backward clock adjustment.
pub(crate) fn elapsed_since(earlier: Timestamp, now: Timestamp) -> Duration {
    now.duration_since(earlier)
        .try_into()
        .unwrap_or(Duration::ZERO)
}

fn to_unix<E: serde::ser::Error>(time: Timestamp) -> Result<u64, E> {
    if time < Timestamp::UNIX_EPOCH {
        return Err(E::custom("timestamp is before the Unix epoch"));
    }
    u64::try_from(time.as_second()).map_err(E::custom)
}

fn from_unix<E: de::Error>(seconds: u64) -> Result<Timestamp, E> {
    let seconds = i64::try_from(seconds).map_err(E::custom)?;
    Timestamp::from_second(seconds).map_err(E::custom)
}

struct NumericTimestamp(Timestamp);

impl<'de> Deserialize<'de> for NumericTimestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = Timestamp;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a non-negative numeric Unix timestamp in seconds")
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Timestamp, E> {
                from_unix(value)
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Timestamp, E> {
                from_unix(u64::try_from(value).map_err(E::custom)?)
            }

            // Preserve the old numeric adapters' fractional-second truncation.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            #[allow(clippy::cast_precision_loss)]
            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Timestamp, E> {
                if !value.is_finite() || value < 0.0 || value >= u64::MAX as f64 {
                    return Err(E::custom("invalid non-negative Unix timestamp"));
                }
                from_unix(value as u64)
            }
        }

        deserializer.deserialize_any(Visitor).map(Self)
    }
}

pub(crate) mod unix_secs {
    use super::{
        Deserialize, Deserializer, NumericTimestamp, Serialize, Serializer, Timestamp, to_unix,
    };

    pub(crate) fn serialize<S: Serializer>(time: &Timestamp, ser: S) -> Result<S::Ok, S::Error> {
        to_unix(*time)?.serialize(ser)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Timestamp, D::Error> {
        NumericTimestamp::deserialize(de).map(|value| value.0)
    }
}

pub(crate) mod option_unix_secs {
    use super::{
        Deserialize, Deserializer, NumericTimestamp, Serialize, Serializer, Timestamp, to_unix,
    };

    // Serde's field adapter receives a reference to the complete optional field.
    #[allow(clippy::ref_option)]
    pub(crate) fn serialize<S: Serializer>(
        time: &Option<Timestamp>,
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        time.map(to_unix).transpose()?.serialize(ser)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<Option<Timestamp>, D::Error> {
        Option::<NumericTimestamp>::deserialize(de).map(|value| value.map(|value| value.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        SessionState,
        cookie::{decode_payload, encode_payload},
    };

    #[test]
    fn existing_cbor_sessions_keep_their_numeric_encoding() {
        #[derive(Serialize)]
        struct LegacySession {
            sub: &'static str,
            auth_time: u64,
            created_at: u64,
            expire_at: Option<u64>,
        }
        let legacy = LegacySession {
            sub: "user-1",
            auth_time: 1_700_000_000,
            created_at: 1_700_000_001,
            expire_at: Some(1_700_003_601),
        };
        let bytes = encode_payload(&legacy).unwrap();
        let session: SessionState = decode_payload(&bytes).unwrap();
        assert_eq!(
            session.created_at.as_second(),
            i64::try_from(legacy.created_at).unwrap()
        );
        assert_eq!(
            session.auth_time.unwrap().as_second(),
            i64::try_from(legacy.auth_time).unwrap()
        );
        assert_eq!(encode_payload(&session).unwrap(), bytes);

        let unbounded = encode_payload(&LegacySession {
            expire_at: None,
            ..legacy
        })
        .unwrap();
        let session: SessionState = decode_payload(&unbounded).unwrap();
        assert!(session.expire_at > session.created_at);
    }

    #[test]
    fn numeric_fractional_input_still_truncates_to_whole_seconds() {
        let session: SessionState = serde_json::from_value(serde_json::json!({
            "created_at": 1_700_000_000.75, "expire_at": 1_700_003_600.5,
            "auth_time": 1_699_999_999.25,
        }))
        .unwrap();
        let wire = serde_json::to_value(&session).unwrap();
        assert_eq!(wire["created_at"], 1_700_000_000_u64);
        assert_eq!(wire["expire_at"], 1_700_003_600_u64);
        assert_eq!(wire["auth_time"], 1_699_999_999_u64);
    }

    #[test]
    fn invalid_numeric_timestamps_fail_closed() {
        for value in [
            serde_json::json!(-1),
            serde_json::json!(-0.5),
            serde_json::json!(u64::MAX),
            serde_json::json!("2024-01-01T00:00:00Z"),
            serde_json::json!(Timestamp::MAX.as_second() + 1),
        ] {
            assert!(
                serde_json::from_value::<SessionState>(serde_json::json!({
                    "created_at": value,
                }))
                .is_err()
            );
        }
        let state = SessionState::builder()
            .created_at(Timestamp::UNIX_EPOCH - Duration::from_nanos(1))
            .expire_at(Timestamp::UNIX_EPOCH)
            .build();
        assert!(encode_payload(&state).is_err());
    }
}
