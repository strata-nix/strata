//! Native NAR compression and decoded/encoded identity proof.
use crate::{
    artifact::Compression,
    interrupt::{Reader, identity},
};
use anyhow::{Result, ensure};
use oci_client::manifest::OciDescriptor;
use oci_transport::{FileIdentity, copy_identity, reader_identity};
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
/// Materialize a compressed, verified source blob while hashing the decoded bytes.
pub(crate) fn decode_source(
    encoded: &mut File,
    compression: Compression,
    expected_size: u64,
) -> Result<(File, FileIdentity)> {
    let mut raw = tempfile::tempfile()?;
    let mut decoder = decoded_reader(encoded, compression)?;
    // Allow a single extra byte to detect a long decoded NAR.
    // Reaching a real decoder EOF still matters.
    let limit = expected_size
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("source narSize is too large"))?;
    let identity = copy_identity(&mut Reader(decoder.by_ref().take(limit)), &mut raw)?;
    ensure!(
        identity.size == expected_size,
        "decoded source NAR size mismatch"
    );
    let mut trailing = [0u8; 1];
    ensure!(
        decoder.read(&mut trailing)? == 0,
        "decoded source exceeds narSize"
    );
    raw.seek(SeekFrom::Start(0))?;
    Ok((raw, identity))
}

fn decoded_identity(file: &mut File, compression: Compression) -> Result<FileIdentity> {
    reader_identity(&mut Reader(decoded_reader(file, compression)?))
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
        let encoded = identity(file)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn compressed_source_spool_keeps_identity_and_starts_at_zero() {
        let content = b"one source tree, one decoded identity";
        for compression in [Compression::Zstd, Compression::Xz] {
            let mut raw = tempfile::tempfile().unwrap();
            raw.write_all(content).unwrap();
            let expected = crate::file_identity(&mut raw).unwrap();
            let mut encoded = encode(raw, compression).unwrap();

            for size in [expected.size - 1, expected.size + 1, u64::MAX] {
                assert!(decode_source(&mut encoded, compression, size).is_err());
            }
            let (mut received, identity) =
                decode_source(&mut encoded, compression, expected.size).unwrap();
            assert_eq!(identity, expected);
            assert_eq!(received.stream_position().unwrap(), 0);
            let mut bytes = Vec::new();
            received.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, content);
        }
    }
}
