use crate::EncryptionInfo;
use std::fmt;

/// Machine-readable failures from opening an evidence container.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BodyOpenErrorKind {
    CredentialRequired,
    CredentialVerificationFailed,
    UnsupportedEncryption,
    InvalidImage,
    Io,
    InvalidFormat,
}

/// An opening failure with a safe diagnostic and optional encryption metadata.
/// Verification failure can mean an incorrect credential or damaged key metadata.
#[derive(Debug)]
pub struct BodyOpenError {
    kind: BodyOpenErrorKind,
    message: String,
    encryption: Option<EncryptionInfo>,
}

impl BodyOpenError {
    pub fn kind(&self) -> BodyOpenErrorKind {
        self.kind
    }

    pub fn encryption_info(&self) -> Option<&EncryptionInfo> {
        self.encryption.as_ref()
    }

    pub(crate) fn new(kind: BodyOpenErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            encryption: None,
        }
    }

    pub(crate) fn credential_required(encryption: EncryptionInfo) -> Self {
        Self {
            kind: BodyOpenErrorKind::CredentialRequired,
            message: format!(
                "{} encrypted {} requires a {}",
                encryption.scheme, encryption.format, encryption.credential_kind
            ),
            encryption: Some(encryption),
        }
    }

    pub(crate) fn verification_failed(encryption: EncryptionInfo) -> Self {
        Self {
            kind: BodyOpenErrorKind::CredentialVerificationFailed,
            message: format!(
                "{} {} verification failed (wrong credential or damaged key header)",
                encryption.scheme, encryption.credential_kind
            ),
            encryption: Some(encryption),
        }
    }

    pub(crate) fn unsupported(encryption: EncryptionInfo, reason: impl Into<String>) -> Self {
        Self {
            kind: BodyOpenErrorKind::UnsupportedEncryption,
            message: reason.into(),
            encryption: Some(encryption),
        }
    }

    pub(crate) fn context(mut self, context: impl fmt::Display) -> Self {
        self.message = format!("{context}: {}", self.message);
        self
    }
}

impl From<String> for BodyOpenError {
    fn from(message: String) -> Self {
        Self::new(BodyOpenErrorKind::InvalidImage, message)
    }
}

impl From<&str> for BodyOpenError {
    fn from(message: &str) -> Self {
        Self::from(message.to_owned())
    }
}

impl From<crate::utils::DecodeError> for BodyOpenError {
    fn from(error: crate::utils::DecodeError) -> Self {
        Self::from(error.to_string())
    }
}

impl fmt::Display for BodyOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BodyOpenError {}
