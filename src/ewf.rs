//! Seekable EWF images with optional AccessData ADCRYPT v1 decryption.
use crate::adcrypt::{self, AdcryptInfo, Header, SegmentReader};
use crate::utils::{checked_offset, le_u16, le_u32, le_u64};
use crate::{BodyOpenError, BodyOpenErrorKind, EncryptionInfo};
use flate2::read::ZlibDecoder;
use log::{debug, info};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const DESCRIPTOR_SIZE: u64 = 76;
const MAX_METADATA_SIZE: usize = 16 * 1024 * 1024;
const MAX_CHUNK_SIZE: usize = 64 * 1024 * 1024;
const MAX_TABLE_ENTRIES: u32 = 1024 * 1024;
const E01_MAGIC: &[u8; 8] = b"EVF\x09\x0d\x0a\xff\0";
const L01_MAGIC: &[u8; 8] = b"MVF\x09\x0d\x0a\xff\0";
const LVF_MAGIC: &[u8; 8] = b"LVF\x09\x0d\x0a\xff\0";

#[derive(Clone, Default, PartialEq, Eq)]
struct Volume {
    chunk_count: u32,
    sectors_per_chunk: u32,
    bytes_per_sector: u32,
    total_sectors: u64,
}
impl Volume {
    fn read(source: &SegmentReader, offset: u64, len: u64) -> Result<Self, String> {
        if len < 28 {
            return Err("truncated EWF volume section".into());
        }
        if len > MAX_METADATA_SIZE as u64 {
            return Err("EWF volume section exceeds metadata limit".into());
        }
        let mut data = vec![0; len as usize];
        source
            .read_exact_at(offset, &mut data)
            .map_err(|e| e.to_string())?;
        let checksum_offset = data.len() - 4;
        if adler2::adler32_slice(&data[..checksum_offset]) != le_u32(&data, checksum_offset)? {
            return Err("EWF volume checksum mismatch".into());
        }
        let volume = Self {
            chunk_count: le_u32(&data, 4)?,
            sectors_per_chunk: le_u32(&data, 8)?,
            bytes_per_sector: le_u32(&data, 12)?,
            total_sectors: le_u64(&data, 16)?,
        };
        let size = u64::from(volume.sectors_per_chunk) * u64::from(volume.bytes_per_sector);
        if volume.chunk_count == 0
            || volume.sectors_per_chunk == 0
            || !volume.bytes_per_sector.is_power_of_two()
            || volume.bytes_per_sector > u16::MAX as u32
            || size > MAX_CHUNK_SIZE as u64
            || volume.total_sectors == 0
        {
            return Err("invalid or unsupported EWF volume geometry".into());
        }
        volume
            .total_sectors
            .checked_mul(u64::from(volume.bytes_per_sector))
            .ok_or("EWF image size overflow")?;
        if volume
            .total_sectors
            .div_ceil(u64::from(volume.sectors_per_chunk))
            != u64::from(volume.chunk_count)
        {
            return Err("EWF chunk count does not cover the declared disk size".into());
        }
        Ok(volume)
    }
    fn chunk_size(&self) -> usize {
        self.sectors_per_chunk as usize * self.bytes_per_sector as usize
    }
    fn image_size(&self) -> u64 {
        self.total_sectors * u64::from(self.bytes_per_sector)
    }
}
#[derive(Clone)]
struct Chunk {
    segment: usize,
    offset: u64,
    stored_size: usize,
    compressed: bool,
}

/// A bounded logical disk stream. Clones share immutable indexes and keys,
/// while keeping independent cursors. Backing files are always read-only.
#[derive(Clone, Default)]
pub struct EWF {
    segments: Vec<SegmentReader>,
    segment_paths: Vec<PathBuf>,
    metadata: HashMap<String, String>,
    volume: Volume,
    chunks: Arc<Vec<Chunk>>,
    cached_chunk: Option<(usize, Arc<Vec<u8>>)>,
    position: u64,
    encryption: Option<AdcryptInfo>,
}

impl EWF {
    /// Open unencrypted EWF, or report that an ADCRYPT password is required.
    pub fn new(file_path: &str) -> Result<Self, String> {
        Self::open(file_path, None)
    }

    /// Open ADCRYPT v1 using password bytes (UTF-8 for string passwords).
    /// Certificate/private-key unlocking is not supported.
    pub fn new_with_password(file_path: &str, password: &[u8]) -> Result<Self, String> {
        Self::open(file_path, Some(password))
    }

    pub(crate) fn open(file_path: &str, password: Option<&[u8]>) -> Result<Self, String> {
        Self::open_typed(file_path, password).map_err(|error| error.to_string())
    }

    pub(crate) fn open_typed(
        file_path: &str,
        password: Option<&[u8]>,
    ) -> Result<Self, BodyOpenError> {
        let files = find_files(Path::new(file_path))?;
        let mut image = Self::default();
        let mut chunks = Vec::new();
        let mut key = None;
        let mut seen = HashSet::new();
        for (index, path) in files.iter().enumerate() {
            let canonical = path
                .canonicalize()
                .map_err(|e| format!("cannot resolve EWF segment {}: {e}", path.display()))?;
            if !seen.insert(canonical.clone()) {
                return Err(format!(
                    "EWF segment set resolves the same backing file more than once: {}",
                    canonical.display()
                )
                .into());
            }
            let mut file = File::open(&canonical)
                .map_err(|e| format!("cannot open EWF segment {}: {e}", canonical.display()))?;
            let mut base = 0;
            if index == 0 && read_magic(&mut file).as_ref() == Some(adcrypt::MAGIC) {
                let header = Header::read(&mut file)?;
                key =
                    Some(header.unlock(password.ok_or_else(|| {
                        BodyOpenError::credential_required((&header.info).into())
                    })?)?);
                base = header.size;
                image.encryption = Some(header.info);
            }
            let source = SegmentReader::new(file, base, key.clone(), index as u64)
                .map_err(|e| e.to_string())?;
            let (segment_chunks, terminal) = image
                .parse_segment(&source, index, chunks.len())
                .map_err(|e| format!("EWF segment {}: {e}", canonical.display()))?;
            if terminal == "next" && index + 1 == files.len() {
                return Err("incomplete EWF image: next segment is missing".into());
            }
            if terminal == "done" && index + 1 != files.len() {
                return Err("unexpected EWF segment after the done section".into());
            }
            chunks.extend(segment_chunks);
            image.segments.push(source);
            image.segment_paths.push(canonical);
        }
        if image.volume.chunk_count == 0 || chunks.len() != image.volume.chunk_count as usize {
            return Err(format!(
                "incomplete EWF image: found {} chunks, expected {}",
                chunks.len(),
                image.volume.chunk_count
            )
            .into());
        }
        image.chunks = Arc::new(chunks);
        Ok(image)
    }

    pub(crate) fn probe(file_path: &str) -> bool {
        // Later encrypted segments have no signature of their own. Their
        // segment filename must still lead to an EWF error if E01 is missing.
        let later_segment = Path::new(file_path)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| {
                let bytes = e.as_bytes();
                bytes.len() == 3
                    && matches!(bytes[0].to_ascii_uppercase(), b'E' | b'L' | b'S')
                    && bytes[1..].iter().all(u8::is_ascii_digit)
                    && &bytes[1..] != b"01"
            });
        later_segment
            || first_magic(file_path).is_some_and(|m| {
                m == *E01_MAGIC || m == *L01_MAGIC || m == *LVF_MAGIC || m == *adcrypt::MAGIC
            })
    }
    /// Signature detection only; does not authenticate or validate the image.
    pub fn is_encrypted(file_path: &str) -> bool {
        first_magic(file_path).as_ref() == Some(adcrypt::MAGIC)
    }

    pub(crate) fn probe_encryption(
        file_path: &str,
    ) -> Result<Option<EncryptionInfo>, BodyOpenError> {
        let files = find_files(Path::new(file_path))?;
        let first = files.first().ok_or("no EWF segments found")?;
        let mut file = File::open(first).map_err(|error| {
            BodyOpenError::new(
                BodyOpenErrorKind::Io,
                format!("cannot open EWF segment {}: {error}", first.display()),
            )
        })?;
        if read_magic(&mut file).as_ref() == Some(adcrypt::MAGIC) {
            let header = Header::read(&mut file)?;
            Ok(Some((&header.info).into()))
        } else {
            Ok(None)
        }
    }
    pub fn encryption_info(&self) -> Option<&AdcryptInfo> {
        self.encryption.as_ref()
    }
    pub fn get_sector_size(&self) -> u16 {
        self.volume.bytes_per_sector as u16
    }
    pub fn get_image_size(&self) -> u64 {
        self.volume.image_size()
    }
    pub fn backing_paths(&self) -> &[PathBuf] {
        &self.segment_paths
    }
    pub fn print_info(&self) {
        info!("EWF File Information:");
        info!("Number of Segments: {}", self.segments.len());
        if let Some(enc) = &self.encryption {
            info!(
                "Encryption: ADCRYPT v{} / {} / {} / PBKDF2 iterations {}",
                enc.version, enc.cipher, enc.hash, enc.pbkdf2_iterations
            );
        }
        let mut fields: Vec<_> = self
            .metadata
            .iter()
            .filter(|(key, _)| key.as_str() != "p")
            .collect();
        fields.sort_by_key(|(key, _)| *key);
        if !fields.is_empty() {
            info!("Acquisition Metadata:");
        }
        for (key, value) in fields {
            let label = match key.as_str() {
                "c" | "cn" => "Case Number",
                "n" | "en" => "Evidence Number",
                "a" => "Description",
                "e" | "ex" => "Examiner",
                "t" | "nt" => "Notes",
                "av" => "Application Version",
                "ov" => "OS Version",
                "m" => "Acquisition Date",
                "u" => "System Date",
                "r" => "Reserved",
                _ => key,
            };
            info!("  {}: {}", label, value);
        }
        info!("Volume Information:");
        info!("Chunk Count: {}", self.volume.chunk_count);
        info!(
            "Sectors Per Chunk: {} ({} bytes)",
            self.volume.sectors_per_chunk,
            self.volume.chunk_size()
        );
        info!("Bytes Per Sector: {}", self.volume.bytes_per_sector);
        info!("Total Sector Count: {}", self.volume.total_sectors);
    }

    fn parse_segment(
        &mut self,
        source: &SegmentReader,
        index: usize,
        previous_chunks: usize,
    ) -> Result<(Vec<Chunk>, String), String> {
        let mut header = [0; 13];
        source
            .read_exact_at(0, &mut header)
            .map_err(|e| e.to_string())?;
        if header[..8] != *E01_MAGIC && header[..8] != *L01_MAGIC && header[..8] != *LVF_MAGIC {
            return Err("invalid EWF signature after opening/decrypting the segment".into());
        }
        if header[8] != 1 || le_u16(&header, 11)? != 0 {
            return Err("invalid EWF header fields".into());
        }
        if usize::from(le_u16(&header, 9)?) != index + 1 {
            return Err("missing or out-of-order EWF segment (expected sequential segment numbers starting at 1)".into());
        }
        let mut offset: u64 = 13;
        let mut chunks = Vec::<Chunk>::new();
        let mut storage = Vec::<Range<u64>>::new();
        let terminal;
        loop {
            let mut desc = [0; DESCRIPTOR_SIZE as usize];
            source
                .read_exact_at(offset, &mut desc)
                .map_err(|e| format!("incomplete EWF section descriptor at {offset}: {e}"))?;
            if adler2::adler32_slice(&desc[..72]) != le_u32(&desc, 72)? {
                return Err(format!(
                    "EWF section descriptor checksum mismatch at {offset}"
                ));
            }
            let type_end = desc[..16].iter().position(|b| *b == 0).unwrap_or(16);
            let kind =
                std::str::from_utf8(&desc[..type_end]).map_err(|_| "invalid EWF section type")?;
            let next = le_u64(&desc, 16)?;
            let size = le_u64(&desc, 24)?;
            if kind == "done" || kind == "next" {
                if size != 0 && size != DESCRIPTOR_SIZE {
                    return Err("invalid EWF terminal section size".into());
                }
                terminal = kind.to_owned();
                break;
            }
            let end = offset
                .checked_add(size)
                .ok_or("EWF section offset overflow")?;
            if size < DESCRIPTOR_SIZE {
                return Err(format!("invalid EWF section size for '{kind}' at {offset}"));
            }
            if end > source.len() {
                return Err(format!("truncated EWF section '{kind}' at {offset}: declared end {end} exceeds segment length {}", source.len()));
            }
            if next != end || next <= offset {
                return Err(format!(
                    "inconsistent EWF next-section offset for '{kind}' at {offset}"
                ));
            }
            let body = offset + DESCRIPTOR_SIZE;
            let len = size - DESCRIPTOR_SIZE;
            match kind {
                "header" | "header2" => {
                    if len > MAX_METADATA_SIZE as u64 {
                        return Err("EWF acquisition header exceeds metadata limit".into());
                    }
                    let mut compressed = vec![0; len as usize];
                    source
                        .read_exact_at(body, &mut compressed)
                        .map_err(|e| e.to_string())?;
                    let mut decoded = Vec::new();
                    ZlibDecoder::new(&compressed[..])
                        .take(MAX_METADATA_SIZE as u64 + 1)
                        .read_to_end(&mut decoded)
                        .map_err(|e| format!("invalid EWF acquisition header: {e}"))?;
                    if decoded.len() > MAX_METADATA_SIZE {
                        return Err("inflated EWF acquisition header exceeds metadata limit".into());
                    }
                    self.metadata
                        .extend(EwfHeaderSection::parse_metadata(&decoded));
                }
                "disk" | "volume" | "data" => {
                    let volume = Volume::read(source, body, len)?;
                    if self.volume.chunk_count != 0 && self.volume != volume {
                        return Err("inconsistent EWF volume sections".into());
                    }
                    self.volume = volume;
                }
                "sectors" => storage.push(body..end),
                "table" => self.parse_table(
                    source,
                    body,
                    len,
                    index,
                    previous_chunks,
                    &mut chunks,
                    &mut storage,
                )?,
                _ => {}
            }
            offset = next;
        }
        storage.sort_by_key(|r| r.start);
        for number in 0..chunks.len() {
            let start = chunks[number].offset;
            let range_index = storage.partition_point(|r| r.start <= start);
            let range = range_index
                .checked_sub(1)
                .and_then(|i| storage.get(i))
                .filter(|r| start < r.end)
                .ok_or("EWF chunk points outside sector/table data")?;
            let end = if let Some(next) = chunks.get(number + 1) {
                if next.offset <= start {
                    return Err("invalid EWF chunk offset order".into());
                }
                next.offset.min(range.end)
            } else {
                range.end
            };
            let size = end - start;
            if size == 0 || size > self.volume.chunk_size() as u64 + 65536 {
                return Err("invalid or oversized EWF stored chunk".into());
            }
            chunks[number].stored_size = size as usize;
        }
        Ok((chunks, terminal))
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_table(
        &self,
        source: &SegmentReader,
        body: u64,
        len: u64,
        segment: usize,
        previous_chunks: usize,
        chunks: &mut Vec<Chunk>,
        storage: &mut Vec<Range<u64>>,
    ) -> Result<(), String> {
        if self.volume.chunk_count == 0 || len < 28 {
            return Err("missing EWF volume or truncated chunk table".into());
        }
        let mut header = [0; 24];
        source
            .read_exact_at(body, &mut header)
            .map_err(|e| e.to_string())?;
        let count = le_u32(&header, 0)?;
        if count > MAX_TABLE_ENTRIES
            || previous_chunks as u64 + chunks.len() as u64 + u64::from(count)
                > u64::from(self.volume.chunk_count)
        {
            return Err("EWF chunk table exceeds declared chunk count or table limit".into());
        }
        let bytes = u64::from(count) * 4;
        if 28 + bytes > len {
            return Err("truncated EWF chunk table entries".into());
        }
        if adler2::adler32_slice(&header[..20]) != le_u32(&header, 20)? {
            return Err("EWF table header checksum mismatch".into());
        }
        let base = le_u64(&header, 8)?;
        let mut entries = vec![0; bytes as usize];
        source
            .read_exact_at(body + 24, &mut entries)
            .map_err(|e| e.to_string())?;
        let mut checksum = [0; 4];
        source
            .read_exact_at(body + 24 + bytes, &mut checksum)
            .map_err(|e| e.to_string())?;
        if adler2::adler32_slice(&entries) != u32::from_le_bytes(checksum) {
            return Err("EWF table entries checksum mismatch".into());
        }
        chunks
            .try_reserve(count as usize)
            .map_err(|e| format!("cannot allocate EWF chunk index: {e}"))?;
        for entry in entries.as_chunks::<4>().0 {
            let value = le_u32(entry, 0)?;
            chunks.push(Chunk {
                segment,
                offset: base
                    .checked_add(u64::from(value & 0x7fff_ffff))
                    .ok_or("EWF chunk offset overflow")?,
                stored_size: 0,
                compressed: value & 0x8000_0000 != 0,
            });
        }
        let inline_start = body + 28 + bytes;
        if inline_start < body + len {
            storage.push(inline_start..body + len);
        }
        Ok(())
    }

    fn read_chunk(&self, index: usize) -> io::Result<Arc<Vec<u8>>> {
        let chunk = self
            .chunks
            .get(index)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "missing EWF chunk"))?;
        debug!(
            "Reading EWF chunk {index} from segment {}",
            chunk.segment + 1
        );
        let mut stored = vec![0; chunk.stored_size];
        self.segments[chunk.segment].read_exact_at(chunk.offset, &mut stored)?;
        let mut data = if chunk.compressed {
            let mut decoded = Vec::new();
            ZlibDecoder::new(&stored[..])
                .take(self.volume.chunk_size() as u64 + 1)
                .read_to_end(&mut decoded)?;
            decoded
        } else {
            if stored.len() < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated raw EWF chunk",
                ));
            }
            let len = stored.len() - 4;
            if adler2::adler32_slice(&stored[..len]) != le_u32(&stored, len)? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "EWF chunk checksum mismatch",
                ));
            }
            stored.truncate(len);
            stored
        };
        let logical_len = (self.get_image_size() - index as u64 * self.volume.chunk_size() as u64)
            .min(self.volume.chunk_size() as u64) as usize;
        if data.len() < logical_len || data.len() > self.volume.chunk_size() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "EWF decoded chunk length does not match disk geometry",
            ));
        }
        data.truncate(logical_len);
        Ok(Arc::new(data))
    }
}
impl Read for EWF {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut copied = 0;
        while copied < buf.len() && self.position < self.get_image_size() {
            let index = (self.position / self.volume.chunk_size() as u64) as usize;
            let data = match self
                .cached_chunk
                .as_ref()
                .filter(|(number, _)| *number == index)
            {
                Some((_, data)) => Arc::clone(data),
                None => match self.read_chunk(index) {
                    Ok(data) => {
                        self.cached_chunk = Some((index, Arc::clone(&data)));
                        data
                    }
                    Err(_) if copied != 0 => return Ok(copied),
                    Err(error) => return Err(error),
                },
            };
            let within = (self.position % self.volume.chunk_size() as u64) as usize;
            let count = (buf.len() - copied).min(data.len() - within);
            buf[copied..copied + count].copy_from_slice(&data[within..within + count]);
            self.position += count as u64;
            copied += count;
        }
        Ok(copied)
    }
}
impl Seek for EWF {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        let offset = match position {
            SeekFrom::Start(offset) => offset,
            SeekFrom::Current(offset) => checked_offset(self.position, offset)?,
            SeekFrom::End(offset) => checked_offset(self.get_image_size(), offset)?,
        };
        if offset > self.get_image_size() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek beyond EWF image size",
            ));
        }
        self.position = offset;
        Ok(offset)
    }
}
fn read_magic(file: &mut File) -> Option<[u8; 8]> {
    let mut magic = [0; 8];
    file.seek(SeekFrom::Start(0)).ok()?;
    file.read_exact(&mut magic).ok()?;
    Some(magic)
}
fn first_magic(path: &str) -> Option<[u8; 8]> {
    let first = find_files(Path::new(path)).ok()?.into_iter().next()?;
    read_magic(&mut File::open(first).ok()?)
}
fn find_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    let path = path
        .canonicalize()
        .map_err(|e| format!("cannot resolve EWF path: {e}"))?;
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    if extension.len() != 3
        || !matches!(
            extension.as_bytes()[0].to_ascii_uppercase(),
            b'E' | b'L' | b'S'
        )
    {
        return Ok(vec![path]);
    }
    let parent = path.parent().ok_or("EWF path has no parent")?;
    let stem = path.file_stem().ok_or("EWF path has no stem")?;
    let family = extension.as_bytes()[0].to_ascii_uppercase();
    let mut files = Vec::new();
    for entry in std::fs::read_dir(parent).map_err(|e| e.to_string())? {
        let candidate = entry.map_err(|e| e.to_string())?.path();
        let ext = candidate
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .as_bytes();
        if candidate.file_stem() == Some(stem)
            && ext.len() == 3
            && ext[0].to_ascii_uppercase() == family
            && ext[1..].iter().all(u8::is_ascii_alphanumeric)
        {
            files.push(candidate);
        }
    }
    files.sort_by_cached_key(|p| {
        p.extension()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_uppercase()
    });
    if files.is_empty() {
        return Err("no EWF segments found".into());
    }
    Ok(files)
}

struct EwfHeaderSection;
impl EwfHeaderSection {
    /* ---------------------------------------------------------------- helpers */

    /// Decode raw bytes (`ASCII` first, then `UTF-16LE`) into a `String`.
    fn decode(raw: &[u8]) -> String {
        if raw.len().is_multiple_of(2) && (raw.starts_with(&[0xff, 0xfe]) || raw.get(1) == Some(&0))
        {
            let words: Vec<_> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
                .collect();
            return String::from_utf16_lossy(&words);
        }
        if let Ok(txt) = String::from_utf8(raw.to_vec()) {
            return txt;
        }
        if raw.len().is_multiple_of(2) {
            let utf16: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            if let Ok(txt) = String::from_utf16(&utf16) {
                return txt;
            }
        }
        String::new()
    }

    /// Build a map from a *key-row + value-row* pair (tab-separated).
    fn table_to_map(keys: &str, vals: &str) -> HashMap<String, String> {
        let mut map = HashMap::new();
        for (k, v) in keys.split('\t').zip(vals.split('\t')) {
            map.insert(
                k.trim_matches('\0').to_string(),
                v.trim_matches('\0').to_string(),
            );
        }
        map
    }

    /// Robust parser that copes with:
    /// * optional BOM
    /// * optional blank line before the table
    /// * classic *“one entry per line”* fallback used in old images
    fn parse_metadata(raw: &[u8]) -> HashMap<String, String> {
        let txt = Self::decode(raw);
        let mut lines: Vec<&str> = txt
            .split(['\n', '\r'])
            .filter(|l| !l.trim().is_empty())
            .collect();

        /* strip UTF-8 BOM if present */
        if let Some(first) = lines.first_mut() {
            *first = first.trim_start_matches('\u{FEFF}');
        }

        /* find the first two consecutive tabbed lines – those are the table */
        for i in 0..lines.len().saturating_sub(1) {
            if lines[i].contains('\t') && lines[i + 1].contains('\t') {
                return Self::table_to_map(lines[i], lines[i + 1]);
            }
        }

        /* fallback: id<TAB>value per line */
        let mut map = HashMap::new();
        for l in lines {
            if let Some((k, v)) = l.split_once('\t') {
                map.insert(
                    k.trim_matches('\0').to_string(),
                    v.trim_matches('\0').to_string(),
                );
            }
        }
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn segment_discovery_and_cloning_preserve_all_backing_paths() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("evidence[1].E01");
        let second = dir.path().join("evidence[1].E02");
        std::fs::write(&first, b"first").unwrap();
        std::fs::write(&second, b"second").unwrap();
        let discovered = find_files(&second).unwrap();
        assert_eq!(
            discovered,
            vec![
                first.canonicalize().unwrap(),
                second.canonicalize().unwrap()
            ]
        );
        let ewf = EWF {
            segment_paths: discovered,
            ..EWF::default()
        };
        assert_eq!(ewf.clone().backing_paths(), ewf.backing_paths());
    }
}
