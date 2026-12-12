//! Native NAR compression and decoded/encoded identity proof.
use crate::artifact::Compression;
use anyhow::{Result, ensure};
use oci_client::manifest::OciDescriptor;
use oci_transport::{FileIdentity, file_identity, reader_identity};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};

pub(crate) fn decoded_reader(
    file: &mut File,
    compression: Compression,
) -> Result<Box<dyn Read + '_>> {
    file.seek(SeekFrom::Start(0))?;
    Ok(match compression {
        Compression::None => Box::new(file),
        Compression::Zstd => Box::new(zstd::stream::read::Decoder::new(file)?),
        Compression::Xz => Box::new(xz2::read::XzDecoder::new_multi_decoder(file)),
    })
}
fn decoded_identity(file: &mut File, compression: Compression) -> Result<FileIdentity> {
    reader_identity(&mut decoded_reader(file, compression)?)
}
pub(crate) fn encode(mut raw: File, compression: Compression) -> Result<File> {
    raw.seek(SeekFrom::Start(0))?;
    if compression == Compression::None {
        return Ok(raw);
    }
    let file = tempfile::tempfile()?;
    let mut file = match compression {
        Compression::None => unreachable!(),
        Compression::Zstd => {
            let mut encoder = zstd::stream::write::Encoder::new(file, 3)?;
            std::io::copy(&mut raw, &mut encoder)?;
            encoder.finish()?
        }
        Compression::Xz => {
            let mut encoder = xz2::write::XzEncoder::new(file, 6);
            std::io::copy(&mut raw, &mut encoder)?;
            encoder.finish()?
        }
    };
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}
pub(crate) fn package_zstd(mut file: File, proof: NarProof) -> Result<(File, NarProof)> {
    if proof.compression == Compression::Zstd {
        return Ok((file, proof));
    }
    let mut encoder = zstd::stream::write::Encoder::new(tempfile::tempfile()?, 3)?;
    std::io::copy(
        &mut decoded_reader(&mut file, proof.compression)?,
        &mut encoder,
    )?;
    let mut encoded = encoder.finish()?;
    let normalized = NarProof::inspect(&mut encoded, Compression::Zstd)?;
    ensure!(
        normalized.raw == proof.raw,
        "transcoded package NAR identity mismatch"
    );
    Ok((encoded, normalized))
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NarProof {
    pub(crate) encoded: FileIdentity,
    pub(crate) raw: FileIdentity,
    pub(crate) compression: Compression,
}
impl NarProof {
    pub(crate) fn inspect(file: &mut File, compression: Compression) -> Result<Self> {
        let encoded = file_identity(file)?;
        let raw = if compression == Compression::None {
            encoded.clone()
        } else {
            decoded_identity(file, compression)?
        };
        file.seek(SeekFrom::Start(0))?;
        Ok(Self {
            encoded,
            raw,
            compression,
        })
    }
    pub(crate) fn descriptor(&self) -> Result<OciDescriptor> {
        self.encoded.descriptor(self.compression.media_type())
    }
}
