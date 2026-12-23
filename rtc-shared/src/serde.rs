/// Serializes a `SystemInstant` as a W3C `DOMHighResTimeStamp`: an `f64` with the number of
/// milliseconds since the Unix epoch.
///
/// The fraction carries microseconds.
pub mod instant_to_epoch {
    use crate::time::SystemInstant;
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::time::Duration;

    fn to_millis(instant: &SystemInstant) -> f64 {
        // Rounded, so that a timestamp that was read is written as the same number again. An `f64` of
        // seconds is only good for about a quarter of a microsecond.
        let micros = instant.duration_since_unix_epoch().as_nanos() as f64 / 1000.0;
        micros.round() / 1000.0
    }

    fn from_millis<E: Error>(millis: f64) -> Result<SystemInstant, E> {
        let epoch = Duration::try_from_secs_f64(millis / 1000.0).map_err(E::custom)?;
        SystemInstant::checked_from_epoch(epoch)
            .ok_or_else(|| E::custom("the timestamp is out of range"))
    }

    /// Serializes a [`SystemInstant`] as milliseconds since the Unix epoch.
    ///
    /// Use with `#[serde(with = "...")]`.
    ///
    /// # Errors
    ///
    /// Propagates any failure from the underlying serializer.
    pub fn serialize<S>(instant: &SystemInstant, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        to_millis(instant).serialize(serializer)
    }

    /// Deserializes a [`SystemInstant`] from milliseconds since the Unix epoch.
    ///
    /// # Errors
    ///
    /// Fails if the number is negative, not finite or out of range, and propagates any failure
    /// from the underlying deserializer.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<SystemInstant, D::Error>
    where
        D: Deserializer<'de>,
    {
        from_millis(f64::deserialize(deserializer)?)
    }

    /// The same representation for an `Option<SystemInstant>`.
    ///
    /// Use with `#[serde(default, skip_serializing_if = "Option::is_none", with = "...")]`, so that
    /// a member without a value is left out.
    pub mod option {
        use super::{SystemInstant, from_millis, to_millis};
        use serde::{Deserialize, Deserializer, Serialize, Serializer};

        /// Serializes the timestamp as milliseconds since the Unix epoch, and `None` as null.
        ///
        /// # Errors
        ///
        /// Propagates any failure from the underlying serializer.
        pub fn serialize<S>(
            instant: &Option<SystemInstant>,
            serializer: S,
        ) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            instant.as_ref().map(to_millis).serialize(serializer)
        }

        /// Deserializes a timestamp in milliseconds since the Unix epoch, or null as `None`.
        ///
        /// # Errors
        ///
        /// Fails if the number is negative, not finite or out of range, and propagates any
        /// failure from the underlying deserializer.
        pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<SystemInstant>, D::Error>
        where
            D: Deserializer<'de>,
        {
            Option::<f64>::deserialize(deserializer)?
                .map(from_millis)
                .transpose()
        }
    }
}
