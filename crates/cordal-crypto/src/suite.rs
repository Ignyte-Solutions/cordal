use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::{fmt, str::FromStr};

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CryptoSuiteError {
    #[error("unsupported crypto suite id: {0}")]
    UnsupportedSuite(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoSuite {
    XChaCha20Poly1305V1,
    Aes256GcmV1,
    HybridX25519MlKemV1,
}

impl CryptoSuite {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305V1 => "xchacha20poly1305_v1",
            Self::Aes256GcmV1 => "aes256gcm_v1",
            Self::HybridX25519MlKemV1 => "hybrid_x25519_mlkem_v1",
        }
    }

    pub fn can_advertise(self) -> bool {
        match self {
            Self::XChaCha20Poly1305V1 => true,
            Self::Aes256GcmV1 => false,
            Self::HybridX25519MlKemV1 => cfg!(feature = "hybrid-pq"),
        }
    }

    pub fn advertised_suites() -> Vec<Self> {
        [
            Self::XChaCha20Poly1305V1,
            Self::Aes256GcmV1,
            Self::HybridX25519MlKemV1,
        ]
        .into_iter()
        .filter(|suite| suite.can_advertise())
        .collect()
    }
}

impl fmt::Display for CryptoSuite {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for CryptoSuite {
    type Err = CryptoSuiteError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "xchacha20poly1305_v1" => Ok(Self::XChaCha20Poly1305V1),
            "aes256gcm_v1" => Ok(Self::Aes256GcmV1),
            "hybrid_x25519_mlkem_v1" => Ok(Self::HybridX25519MlKemV1),
            other => Err(CryptoSuiteError::UnsupportedSuite(other.to_owned())),
        }
    }
}

impl Serialize for CryptoSuite {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CryptoSuite {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(de::Error::custom)
    }
}
