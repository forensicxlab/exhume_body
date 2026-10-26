use crate::adcrypt::AdcryptInfo;

/// The kind of credential requested by an image container.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CredentialKind {
    Password,
    PrivateKey,
}

impl std::fmt::Display for CredentialKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Password => "password",
            Self::PrivateKey => "private key",
        })
    }
}

/// Public container encryption metadata, containing no credentials or keys.
/// Detection does not authenticate the image or verify its acquired disk data.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct EncryptionInfo {
    pub format: &'static str,
    pub scheme: &'static str,
    pub version: Option<u32>,
    pub cipher: Option<&'static str>,
    pub credential_kind: CredentialKind,
    pub supported: bool,
}

impl EncryptionInfo {
    pub(crate) fn adcrypt(version: u32) -> Self {
        Self {
            format: "EWF",
            scheme: "ADCRYPT",
            version: Some(version),
            cipher: None,
            credential_kind: CredentialKind::Password,
            supported: false,
        }
    }
}

impl From<&AdcryptInfo> for EncryptionInfo {
    fn from(info: &AdcryptInfo) -> Self {
        Self {
            cipher: Some(info.cipher),
            supported: true,
            ..Self::adcrypt(info.version)
        }
    }
}
