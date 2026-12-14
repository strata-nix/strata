//! Native NAR compression and decoded/encoded identity proof.
use crate::{
    artifact::Compression,
    interrupt::{Reader, identity},
};
use anyhow::{Result, ensure};
use oci_client::manifest::OciDescriptor;
use oci_transport::{FileIdentity, IdentityWriter, copy_identity, reader_identity};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};

pub(crate) fn decoded_reader(
    file: &mut File,
    compression: Compression,
) -> Result<Box<dyn Read + '_>> {
    file.seek(SeekFrom::Start(0))?;
    decoder(file, compression)
}
pub(crate) fn decoder(
    input: &mut dyn Read,
    compression: Compression,
) -> Result<Box<dyn Read + '_>> {
    Ok(match compression {
        Compression::None => Box::new(input),
        Compression::Zstd => Box::new(zstd::stream::read::Decoder::new(input)?),
        Compression::Xz => Box::new(xz2::read::XzDecoder::new_multi_decoder(input)),
    })
}

/// A decoded length with one byte of lookahead, checked before transfer.
pub(crate) struct SourceSize {
    exact: u64,
    limit: u64,
}

impl SourceSize {
    pub(crate) fn new(exact: u64) -> Result<Self> {
        let limit = exact
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("source narSize is too large"))?;
        Ok(Self { exact, limit })
    }
}

#[cfg(test)]
pub(crate) fn decode_source(
    encoded: &mut File,
    compression: Compression,
    expected_size: u64,
) -> Result<(File, FileIdentity)> {
    encoded.rewind()?;
    decode_source_reader(encoded, compression, SourceSize::new(expected_size)?, false)
}

/// Materialize a compressed, verified source blob while hashing the decoded bytes.
pub(crate) fn decode_source_reader(
    encoded: &mut dyn Read,
    compression: Compression,
    size: SourceSize,
    standalone: bool,
) -> Result<(File, FileIdentity)> {
    let mut raw = tempfile::tempfile()?;
    let mut decoder = decoder(encoded, compression)?;
    let mut input = Reader(decoder.by_ref().take(size.limit));
    let identity = if standalone {
        let mut writer = IdentityWriter::new(&mut raw);
        crate::nar::validate(&mut crate::nar::Tee(input, &mut writer))?;
        writer.finish().1
    } else {
        copy_identity(&mut input, &mut raw)?
    };
    ensure!(
        identity.size == size.exact,
        "decoded source NAR size mismatch"
    );
    // Both consumers reached EOF with a byte of allowance remaining,
    // so this was decoder EOF, never the Take limit.
    drop(decoder);
    // Finish the encoded producer even for codecs that stop before encoded EOF.
    // The transport must authenticate every encoded byte before admission.
    std::io::copy(encoded, &mut std::io::sink())?;
    raw.seek(SeekFrom::Start(0))?;
    Ok((raw, identity))
}

fn decoded_identity(file: &mut File, compression: Compression) -> Result<FileIdentity> {
    reader_identity(&mut Reader(decoded_reader(file, compression)?))
}
#[cfg(test)]
pub(crate) fn encode(raw: File, compression: Compression) -> Result<File> {
    Ok(encode_with_identity(raw, compression)?.0)
}

#[cfg(test)]
pub(crate) fn encode_with_identity(
    mut raw: File,
    compression: Compression,
) -> Result<(File, FileIdentity)> {
    raw.seek(SeekFrom::Start(0))?;
    if compression == Compression::None {
        let identity = oci_transport::file_identity(&mut raw)?;
        return Ok((raw, identity));
    }
    let writer = IdentityWriter::new(tempfile::tempfile()?);
    let writer = match compression {
        Compression::None => unreachable!(),
        Compression::Zstd => {
            let mut encoder = zstd::stream::write::Encoder::new(writer, 3)?;
            std::io::copy(&mut raw, &mut encoder)?;
            encoder.finish()?
        }
        Compression::Xz => {
            let mut encoder = xz2::write::XzEncoder::new(writer, 6);
            std::io::copy(&mut raw, &mut encoder)?;
            encoder.finish()?
        }
    };
    let (mut file, identity) = writer.finish();
    file.seek(SeekFrom::Start(0))?;
    Ok((file, identity))
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NarProof {
    pub(crate) encoded: FileIdentity,
    pub(crate) raw: FileIdentity,
    pub(crate) compression: Compression,
}
impl NarProof {
    pub(crate) fn inspect(file: &mut File, compression: Compression) -> Result<Self> {
        if compression == Compression::None {
            let encoded = identity(file)?;
            return Self::inspect_with_encoded(file, compression, encoded);
        }
        file.rewind()?;
        Self::inspect_compressed(file, compression)
    }

    // The caller supplies a newly opened or rewound compressed file.
    pub(crate) fn inspect_compressed(file: &mut File, compression: Compression) -> Result<Self> {
        let mut writer = IdentityWriter::new(std::io::sink());
        let mut encoded = crate::nar::Tee(Reader(file), &mut writer);
        let raw = reader_identity(&mut decoder(&mut encoded, compression)?)?;
        std::io::copy(&mut encoded, &mut std::io::sink())?;
        Ok(Self {
            encoded: writer.finish().1,
            raw,
            compression,
        })
    }

    pub(crate) fn inspect_with_encoded(
        file: &mut File,
        compression: Compression,
        encoded: FileIdentity,
    ) -> Result<Self> {
        let raw = if compression == Compression::None {
            encoded.clone()
        } else {
            decoded_identity(file, compression)?
        };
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
    fn standalone_export_requires_one_complete_nar() {
        let nar = crate::nar::regular_file();
        for compression in [Compression::Zstd, Compression::Xz] {
            for bytes in [nar.clone(), nar[..nar.len() - 1].to_vec(), nar.repeat(2)] {
                let mut raw = tempfile::tempfile().unwrap();
                raw.write_all(&bytes).unwrap();
                let mut encoded = encode(raw, compression).unwrap();
                let len = bytes.len() as u64;
                for size in [len - 1, len, len + 1] {
                    encoded.rewind().unwrap();
                    let result = decode_source_reader(
                        &mut encoded,
                        compression,
                        SourceSize::new(size).unwrap(),
                        true,
                    );
                    assert_eq!(result.is_ok(), bytes == nar && size == len);
                }
            }
        }
    }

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
