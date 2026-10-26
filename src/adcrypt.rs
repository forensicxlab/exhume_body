//! AccessData ADCRYPT v1, applied to EWF segments before EWF decoding.
//!
//! The key HMAC authenticates the wrapped file key, not the image ciphertext.
//! EWF checksums and acquisition hashes remain necessary for data integrity.

use crate::utils::{checked_offset, le_u16, le_u32, read_exact_at};
use crate::{BodyOpenError, CredentialKind, EncryptionInfo};
use aes::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use aes::{Aes128, Aes192, Aes256};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

pub(crate) const MAGIC: &[u8; 8] = b"ADCRYPT\0";
const MAX_HEADER_SIZE: u32 = 1024 * 1024;
const MAX_ITERATIONS: u32 = 1_000_000;

/// Public encryption parameters. This contains no password or key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdcryptInfo {
    pub version: u32,
    pub cipher: &'static str,
    pub hash: &'static str,
    pub pbkdf2_iterations: u32,
}

pub(crate) struct Header {
    pub(crate) size: u64,
    pub(crate) info: AdcryptInfo,
    hash_id: u32,
    salt: Vec<u8>,
    encrypted_key: Vec<u8>,
    key_hmac: Vec<u8>,
}

impl Header {
    pub(crate) fn read(file: &mut File) -> Result<Self, BodyOpenError> {
        let mut fixed = [0; 48];
        read_exact_at(file, 0, &mut fixed).map_err(|e| format!("truncated ADCRYPT header: {e}"))?;
        if &fixed[..8] != MAGIC {
            return Err("invalid ADCRYPT signature".into());
        }
        let version = le_u32(&fixed, 8)?;
        let mut encryption = EncryptionInfo::adcrypt(version);
        if version != 1 {
            return Err(BodyOpenError::unsupported(
                encryption,
                format!("unsupported ADCRYPT version {version}"),
            ));
        }
        if le_u16(&fixed, 22)? != 0 {
            return Err("invalid ADCRYPT reserved field".into());
        }
        let size = le_u32(&fixed, 12)?;
        if !(512..=MAX_HEADER_SIZE).contains(&size) || size % 512 != 0 {
            return Err(format!("invalid or unsupported ADCRYPT header size {size}").into());
        }
        let (cipher, key_size) = match le_u32(&fixed, 24)? {
            1 => ("AES-128-CTR", 16),
            2 => ("AES-192-CTR", 24),
            3 => ("AES-256-CTR", 32),
            id => {
                return Err(BodyOpenError::unsupported(
                    encryption,
                    format!("unsupported ADCRYPT encryption algorithm {id}"),
                ))
            }
        };
        encryption.cipher = Some(cipher);
        let hash_id = le_u32(&fixed, 28)?;
        let (hash, hmac_size) = match hash_id {
            1 => ("SHA-256", 32),
            2 => ("SHA-512", 64),
            id => {
                return Err(BodyOpenError::unsupported(
                    encryption,
                    format!("unsupported ADCRYPT hash algorithm {id}"),
                ))
            }
        };
        let iterations = le_u32(&fixed, 32)?;
        if iterations == 0 || iterations > MAX_ITERATIONS {
            return Err(BodyOpenError::unsupported(
                encryption,
                format!("unsupported ADCRYPT PBKDF2 iteration count {iterations} (maximum {MAX_ITERATIONS})"),
            ));
        }
        let salt_size = le_u32(&fixed, 36)?;
        if salt_size != 16 {
            encryption.credential_kind = CredentialKind::PrivateKey;
            return Err(BodyOpenError::unsupported(
                encryption,
                format!("unsupported ADCRYPT salt length {salt_size}; certificate unlocking is not supported"),
            ));
        }
        if le_u32(&fixed, 40)? != key_size || le_u32(&fixed, 44)? != hmac_size {
            return Err("ADCRYPT key or HMAC length does not match its algorithm".into());
        }
        let variable_size = (salt_size + key_size + hmac_size) as usize;
        if 48 + variable_size as u64 > u64::from(size)
            || file.metadata().map_err(|e| e.to_string())?.len() < u64::from(size)
        {
            return Err("truncated ADCRYPT header or invalid payload offset".into());
        }
        let mut variable = vec![0; variable_size];
        read_exact_at(file, 48, &mut variable)
            .map_err(|e| format!("truncated ADCRYPT key header: {e}"))?;
        let key_end = (salt_size + key_size) as usize;
        Ok(Self {
            size: u64::from(size),
            info: AdcryptInfo {
                version,
                cipher,
                hash,
                pbkdf2_iterations: iterations,
            },
            hash_id,
            salt: variable[..salt_size as usize].to_vec(),
            encrypted_key: variable[salt_size as usize..key_end].to_vec(),
            key_hmac: variable[key_end..].to_vec(),
        })
    }

    pub(crate) fn unlock(&self, password: &[u8]) -> Result<Arc<FileKey>, BodyOpenError> {
        let password_hash = Zeroizing::new(match self.hash_id {
            1 => Sha256::digest(password).to_vec(),
            _ => Sha512::digest(password).to_vec(),
        });
        let mut wrapping_key = Zeroizing::new(vec![0; self.encrypted_key.len()]);
        // ADCRYPT uses the legacy HMAC-SHA1 PBKDF2 PRF independently of hash_id.
        pbkdf2_hmac::<Sha1>(
            &password_hash,
            &self.salt,
            self.info.pbkdf2_iterations,
            &mut wrapping_key,
        );
        macro_rules! verify {
            ($hash:ty) => {{
                let mut mac = <Hmac<$hash> as Mac>::new_from_slice(&wrapping_key)
                    .map_err(|_| "invalid ADCRYPT HMAC key")?;
                mac.update(&self.encrypted_key);
                mac.verify_slice(&self.key_hmac)
            }};
        }
        let verified = match self.hash_id {
            1 => verify!(Sha256),
            _ => verify!(Sha512),
        };
        verified.map_err(|_| BodyOpenError::verification_failed((&self.info).into()))?;
        let mut key = Zeroizing::new(self.encrypted_key.clone());
        apply_ctr(&wrapping_key, 0, 0, &mut key).map_err(|e| e.to_string())?;
        Ok(Arc::new(FileKey(key)))
    }
}

/// Shared only after authentication; erased when the last reader is dropped.
pub(crate) struct FileKey(Zeroizing<Vec<u8>>);

fn apply_ctr(key: &[u8], segment: u64, offset: u64, data: &mut [u8]) -> io::Result<()> {
    let iv = (u128::from(segment) << 64).to_le_bytes();
    macro_rules! apply {
        ($aes:ty) => {{
            let mut cipher = ctr::Ctr128LE::<$aes>::new_from_slices(key, &iv)
                .map_err(|_| io::Error::other("invalid ADCRYPT AES key"))?;
            cipher.try_seek(offset).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "ADCRYPT counter overflow")
            })?;
            cipher.try_apply_keystream(data).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "ADCRYPT counter overflow")
            })
        }};
    }
    match key.len() {
        16 => apply!(Aes128),
        24 => apply!(Aes192),
        32 => apply!(Aes256),
        _ => Err(io::Error::other("invalid ADCRYPT AES key length")),
    }
}

/// A bounded plaintext view with a cursor owned by each clone. The mutex makes
/// seek+read atomic even when cloned readers run on different threads.
#[derive(Clone)]
pub(crate) struct SegmentReader {
    file: Arc<Mutex<File>>,
    base: u64,
    len: u64,
    key: Option<Arc<FileKey>>,
    segment: u64,
    position: u64,
}

impl SegmentReader {
    pub(crate) fn new(
        file: File,
        base: u64,
        key: Option<Arc<FileKey>>,
        segment: u64,
    ) -> io::Result<Self> {
        let len = file.metadata()?.len().checked_sub(base).ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "truncated ADCRYPT segment")
        })?;
        Ok(Self {
            file: Arc::new(Mutex::new(file)),
            base,
            len,
            key,
            segment,
            position: 0,
        })
    }

    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    pub(crate) fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > self.len)
        {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "truncated EWF segment: read at {offset} exceeds {} bytes",
                    self.len
                ),
            ));
        }
        {
            let mut file = self
                .file
                .lock()
                .map_err(|_| io::Error::other("EWF file lock poisoned"))?;
            read_exact_at(&mut *file, self.base + offset, buf)?;
        }
        if let Some(key) = &self.key {
            apply_ctr(&key.0, self.segment, offset, buf)?;
        }
        Ok(())
    }
}

impl Read for SegmentReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = buf
            .len()
            .min(usize::try_from(self.len.saturating_sub(self.position)).unwrap_or(usize::MAX));
        self.read_exact_at(self.position.min(self.len), &mut buf[..count])?;
        self.position += count as u64;
        Ok(count)
    }
}

impl Seek for SegmentReader {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.position = match position {
            SeekFrom::Start(offset) => offset,
            SeekFrom::Current(offset) => checked_offset(self.position, offset)?,
            SeekFrom::End(offset) => checked_offset(self.len, offset)?,
        };
        Ok(self.position)
    }
}
