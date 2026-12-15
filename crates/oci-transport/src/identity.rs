//! Generic SHA-256 content identity, OCI descriptors and file spools.
use anyhow::{Context, Result, ensure};
use base64::Engine;
use oci_client::{client::ExpectedDigest, manifest::OciDescriptor};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
};

pub fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

pub fn validate_descriptor(d: &OciDescriptor, unknown_size: bool) -> Result<()> {
    descriptor_digest(d, unknown_size).map(|_| ())
}

pub(super) fn descriptor_digest(
    d: &OciDescriptor,
    unknown_size: bool,
) -> Result<ExpectedDigest<'_>> {
    ensure!(
        d.size >= 0 || (unknown_size && d.size == -1),
        "unsupported OCI blob descriptor"
    );
    ExpectedDigest::sha256(&d.digest).context("unsupported OCI blob descriptor")
}

/// Validate the received manifest identity before interpreting its artifact payload.
pub fn verify_manifest_digest(bytes: &[u8], claimed: &str, pin: Option<&str>) -> Result<String> {
    let actual = digest(bytes);
    ensure!(
        actual == claimed,
        "manifest digest does not match received bytes"
    );
    if let Some(pin) = pin {
        ensure!(pin == actual, "manifest does not match pinned digest");
    }
    Ok(actual)
}

pub fn config_descriptor(config_type: &str, config: &[u8]) -> Result<OciDescriptor> {
    Ok(OciDescriptor {
        media_type: config_type.into(),
        digest: digest(config),
        size: config.len().try_into()?,
        ..Default::default()
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileIdentity {
    pub hash: [u8; 32],
    pub size: u64,
}
impl FileIdentity {
    pub fn digest(&self) -> String {
        Self::format_digest(&self.hash)
    }
    pub fn format_digest(hash: &[u8; 32]) -> String {
        use std::fmt::Write;
        let mut digest = String::with_capacity(71);
        digest.push_str("sha256:");
        for byte in hash {
            write!(digest, "{byte:02x}").unwrap();
        }
        digest
    }
    pub fn sri(&self) -> String {
        format!(
            "sha256-{}",
            base64::engine::general_purpose::STANDARD.encode(self.hash)
        )
    }
    pub fn descriptor(&self, media_type: &str) -> Result<OciDescriptor> {
        Ok(OciDescriptor {
            media_type: media_type.into(),
            digest: self.digest(),
            size: self.size.try_into()?,
            ..Default::default()
        })
    }
}
pub struct IdentityWriter<W> {
    output: W,
    hash: Sha256,
    size: u64,
}

impl<W> IdentityWriter<W> {
    pub fn new(output: W) -> Self {
        Self {
            output,
            hash: Sha256::new(),
            size: 0,
        }
    }

    pub fn finish(self) -> (W, FileIdentity) {
        (
            self.output,
            FileIdentity {
                hash: self.hash.finalize().into(),
                size: self.size,
            },
        )
    }
}

impl<W: Write> Write for IdentityWriter<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let written = self.output.write(b)?;
        self.hash.update(&b[..written]);
        self.size += written as u64;
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.output.flush()
    }
}

/// Copy into the destination and compute the SHA-256 identity of the bytes written.
pub fn copy_identity(reader: &mut dyn Read, out: &mut impl Write) -> Result<FileIdentity> {
    let mut writer = IdentityWriter::new(out);
    std::io::copy(reader, &mut writer)?;
    Ok(writer.finish().1)
}
/// Hash exactly the bytes consumed by a streaming format check, including
/// buffered reads. The check must consume a complete stream through EOF.
pub fn inspect_identity(
    reader: &mut dyn Read,
    inspect: impl FnOnce(&mut dyn Read) -> Result<()>,
) -> Result<FileIdentity> {
    struct Inspect<'a> {
        reader: &'a mut dyn Read,
        hash: Sha256,
        size: u64,
    }
    impl Read for Inspect<'_> {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            let count = self.reader.read(bytes)?;
            self.hash.update(&bytes[..count]);
            self.size += count as u64;
            Ok(count)
        }
    }
    let mut input = Inspect {
        reader,
        hash: Sha256::new(),
        size: 0,
    };
    inspect(&mut input)?;
    ensure!(input.read(&mut [0])? == 0, "incomplete identity inspection");
    Ok(FileIdentity {
        hash: input.hash.finalize().into(),
        size: input.size,
    })
}

pub fn reader_identity(reader: &mut dyn Read) -> Result<FileIdentity> {
    copy_identity(reader, &mut std::io::sink())
}
pub fn file_identity(file: &mut File) -> Result<FileIdentity> {
    file.seek(SeekFrom::Start(0))?;
    let identity = reader_identity(file)?;
    file.seek(SeekFrom::Start(0))?;
    Ok(identity)
}
pub fn spool(reader: &mut dyn Read) -> Result<File> {
    let mut file = tempfile::tempfile()?;
    std::io::copy(reader, &mut file)?;
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}
