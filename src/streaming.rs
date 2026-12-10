//! File-backed NAR streaming, native identity and compression.
use crate::artifact::Compression;
use anyhow::Result;
use base64::Engine;
use oci_client::manifest::OciDescriptor;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileIdentity {
    pub(crate) hash: [u8; 32],
    pub size: u64,
}
impl FileIdentity {
    pub(crate) fn digest(&self) -> String {
        format!(
            "sha256:{}",
            self.hash
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    }
    pub fn sri(&self) -> String {
        format!(
            "sha256-{}",
            base64::engine::general_purpose::STANDARD.encode(self.hash)
        )
    }
    pub(crate) fn descriptor(&self, compression: Compression) -> Result<OciDescriptor> {
        Ok(OciDescriptor {
            media_type: compression.media_type().into(),
            digest: self.digest(),
            size: self.size.try_into()?,
            ..Default::default()
        })
    }
}
struct HashWriter<'a>(&'a mut Sha256);
impl Write for HashWriter<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.update(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
pub(crate) fn reader_identity(reader: &mut dyn Read) -> Result<FileIdentity> {
    let mut hash = Sha256::new();
    let size = std::io::copy(reader, &mut HashWriter(&mut hash))?;
    Ok(FileIdentity {
        hash: hash.finalize().into(),
        size,
    })
}
pub fn file_identity(file: &mut File) -> Result<FileIdentity> {
    file.seek(SeekFrom::Start(0))?;
    let identity = reader_identity(file)?;
    file.seek(SeekFrom::Start(0))?;
    Ok(identity)
}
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
pub(crate) fn spool(reader: &mut dyn Read) -> Result<File> {
    let mut file = tempfile::tempfile()?;
    std::io::copy(reader, &mut file)?;
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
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
        self.encoded.descriptor(self.compression)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_size_writer_bounds_forwarded_bytes() {
        use tokio::io::AsyncWriteExt;
        crate::runtime().unwrap().block_on(async {
            let mut writer = ExpectedSizeWriter::new(Vec::new(), Some(3));
            writer.write_all(b"abc").await.unwrap();
            assert!(writer.write_all(b"d").await.is_err());
            assert_eq!(writer.into_inner(), b"abc");
            let mut writer = ExpectedSizeWriter::new(Vec::new(), None);
            writer.write_all(b"unknown native size").await.unwrap();
            assert_eq!(writer.into_inner(), b"unknown native size");
        });
    }
    #[test]
    fn file_spools_are_rewound_for_streaming() {
        let bytes = vec![13u8; 131_073];
        let mut file = spool(&mut bytes.as_slice()).unwrap();
        assert_eq!(file.stream_position().unwrap(), 0);
        let identity = file_identity(&mut file).unwrap();
        assert_eq!(identity.size, bytes.len() as u64);
        assert_eq!(file.stream_position().unwrap(), 0);
        let mut received = Vec::new();
        file.read_to_end(&mut received).unwrap();
        assert_eq!(received, bytes);
    }
}

/// Refuse excess encoded bytes before forwarding any of them to the spool.
/// Unknown native NAR sizes use no arbitrary payload cap.
pub(crate) struct ExpectedSizeWriter<W> {
    inner: W,
    remaining: Option<u64>,
}
impl<W> ExpectedSizeWriter<W> {
    pub(crate) fn new(inner: W, size: Option<u64>) -> Self {
        Self {
            inner,
            remaining: size,
        }
    }
    pub(crate) fn into_inner(self) -> W {
        self.inner
    }
}
impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for ExpectedSizeWriter<W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self
            .remaining
            .is_some_and(|remaining| bytes.len() as u64 > remaining)
        {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "blob exceeds declared descriptor size",
            )));
        }
        match std::pin::Pin::new(&mut self.inner).poll_write(cx, bytes) {
            std::task::Poll::Ready(Ok(count)) => {
                if let Some(remaining) = &mut self.remaining {
                    *remaining -= count as u64;
                }
                std::task::Poll::Ready(Ok(count))
            }
            other => other,
        }
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
