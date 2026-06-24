use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::{fmt, str::FromStr};

const CROCKFORD_LEN: usize = 26;
const CROCKFORD_ALPHABET: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpaqueIdError {
    #[error("expected id prefix {expected}_")]
    WrongPrefix { expected: &'static str },
    #[error("expected {expected} opaque id characters after prefix")]
    WrongLength { expected: usize },
    #[error("id contains a non-Crockford base32 character")]
    InvalidCharacter,
}

fn validate_opaque_id(prefix: &'static str, value: &str) -> Result<(), OpaqueIdError> {
    let prefix_with_separator = format!("{prefix}_");
    let Some(rest) = value.strip_prefix(&prefix_with_separator) else {
        return Err(OpaqueIdError::WrongPrefix { expected: prefix });
    };

    if rest.len() != CROCKFORD_LEN {
        return Err(OpaqueIdError::WrongLength {
            expected: CROCKFORD_LEN,
        });
    }

    if !rest.chars().all(|ch| CROCKFORD_ALPHABET.contains(ch)) {
        return Err(OpaqueIdError::InvalidCharacter);
    }

    Ok(())
}

macro_rules! opaque_id {
    ($name:ident, $prefix:literal) => {
        #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(String);

        impl $name {
            pub const PREFIX: &'static str = $prefix;

            pub fn parse(value: impl Into<String>) -> Result<Self, OpaqueIdError> {
                let value = value.into();
                validate_opaque_id(Self::PREFIX, &value)?;
                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = OpaqueIdError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::parse(value)
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let value = String::deserialize(deserializer)?;
                Self::parse(value).map_err(de::Error::custom)
            }
        }
    };
}

opaque_id!(AccountId, "acc");
opaque_id!(WorkspaceId, "wsp");
opaque_id!(DeviceId, "dev");
opaque_id!(ObjectId, "obj");
opaque_id!(ManifestId, "man");
opaque_id!(PackId, "pak");
opaque_id!(ScopeId, "scp");
opaque_id!(InviteId, "inv");
opaque_id!(SecurityEventId, "sev");
