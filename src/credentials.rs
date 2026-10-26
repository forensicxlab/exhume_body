//! Explicit credentials and opt-in credential input shared by command-line frontends.

use crate::{Body, CredentialKind};
use std::io::{self, IsTerminal, Read};
use zeroize::Zeroizing;

/// Credentials for one evidence container. Library callers supply these
/// explicitly; [`Body::open`] never reads credentials from a terminal.
#[derive(Default)]
pub struct BodyOpenOptions {
    password: Option<Zeroizing<Vec<u8>>>,
}

impl BodyOpenOptions {
    /// Set the container password. String passwords use their UTF-8 bytes.
    /// This does not unlock encrypted volumes inside the acquired disk.
    pub fn with_password(mut self, password: impl AsRef<[u8]>) -> Self {
        self.password = Some(Zeroizing::new(password.as_ref().to_vec()));
        self
    }

    /// Compatibility alias for the original ADCRYPT-specific setter.
    pub fn with_ewf_password(self, password: impl AsRef<[u8]>) -> Self {
        self.with_password(password)
    }

    pub(crate) fn password(&self) -> Option<&[u8]> {
        self.password.as_deref().map(Vec::as_slice)
    }
}

impl std::fmt::Debug for BodyOpenOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BodyOpenOptions")
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

const MAX_PASSWORD_BYTES: u64 = 65536;

fn password_bytes(reader: impl Read) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut password = Zeroizing::new(Vec::new());
    reader
        .take(MAX_PASSWORD_BYTES + 1)
        .read_to_end(&mut password)
        .map_err(|error| format!("cannot read image password: {error}"))?;
    if password.len() as u64 > MAX_PASSWORD_BYTES {
        return Err("image password input exceeds 64 KiB".into());
    }
    // Remove one line ending, preserving spaces and all other password bytes.
    if password.last() == Some(&b'\n') {
        password.pop();
        if password.last() == Some(&b'\r') {
            password.pop();
        }
    }
    Ok(password)
}

/// Read container credentials once for frontends that reopen evidence in
/// background workers. The caller selects a password file, stdin, or neither
/// for automatic hidden terminal prompting. This function has no argument parser.
/// Keep returned options outside serialized jobs and databases. Directory sources
/// do not need credentials. Body constructors never prompt themselves.
pub fn read_open_options(
    input: &str,
    format: &str,
    password_file: Option<&str>,
    password_stdin: bool,
) -> Result<BodyOpenOptions, String> {
    if password_file.is_some() && password_stdin {
        return Err("choose either a password file or stdin, not both".into());
    }
    if std::path::Path::new(input).is_dir() {
        if password_file.is_some() || password_stdin {
            return Err("image password options require a disk-image file".into());
        }
        return Ok(BodyOpenOptions::default());
    }
    let mut password = if let Some(path) = password_file {
        Some(password_bytes(std::fs::File::open(path).map_err(
            |error| format!("cannot open password file: {error}"),
        )?)?)
    } else if password_stdin {
        Some(password_bytes(io::stdin().lock())?)
    } else {
        None
    };
    if password.is_none()
        && io::stdin().is_terminal()
        && Body::probe_encryption(input, format)
            .map_err(|error| error.to_string())?
            .is_some_and(|info| info.supported && info.credential_kind == CredentialKind::Password)
    {
        let typed = Zeroizing::new(
            rpassword::prompt_password("Image Password Required: ")
                .map_err(|error| format!("cannot read password: {error}"))?,
        );
        if typed.len() as u64 > MAX_PASSWORD_BYTES {
            return Err("image password input exceeds 64 KiB".into());
        }
        password = Some(Zeroizing::new(typed.as_bytes().to_vec()));
    }
    Ok(password
        .as_ref()
        .map_or_else(BodyOpenOptions::default, |password| {
            BodyOpenOptions::default().with_password(password.as_slice())
        }))
}

/// Read credentials from the selected source and open an image. An explicit
/// wrong or empty password is never retried; terminal input is hidden.
pub fn open_body(
    input: &str,
    format: &str,
    password_file: Option<&str>,
    password_stdin: bool,
) -> Result<Body, String> {
    let options = read_open_options(input, format, password_file, password_stdin)?;
    Body::open(input.to_owned(), format, &options).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_line_endings_preserve_spaces() {
        assert_eq!(&*password_bytes(&b" secret \r\n"[..]).unwrap(), b" secret ");
        assert_eq!(&*password_bytes(&b"\n"[..]).unwrap(), b"");
        assert_eq!(&*password_bytes(&b"\r"[..]).unwrap(), b"\r");
        assert_eq!(&*password_bytes(&b"secret\n\n"[..]).unwrap(), b"secret\n");
        assert!(password_bytes(&vec![0; MAX_PASSWORD_BYTES as usize + 1][..]).is_err());
    }
}
