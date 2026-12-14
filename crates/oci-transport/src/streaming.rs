/// Refuse excess encoded bytes before forwarding any of them to the sink.
/// Unknown descriptor sizes use no arbitrary payload cap.
pub(crate) struct ExpectedSizeWriter<W> {
    inner: W,
    remaining: Option<u64>,
    pub(crate) written: u64,
}
impl<W> ExpectedSizeWriter<W> {
    pub(crate) fn new(inner: W, size: Option<u64>) -> Self {
        Self {
            inner,
            remaining: size,
            written: 0,
        }
    }
    /// Check only after the client has verified the digest at transfer EOF.
    pub(crate) fn matches_declared_size(&self) -> bool {
        matches!(self.remaining, None | Some(0))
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
                self.written += count as u64;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{file_identity, spool};
    use std::io::{Read, Seek};

    #[test]
    fn expected_size_writer_bounds_forwarded_bytes() {
        use tokio::io::AsyncWriteExt;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let mut writer = ExpectedSizeWriter::new(Vec::new(), Some(3));
                writer.write_all(b"ab").await.unwrap();
                assert!(!writer.matches_declared_size());
                writer.write_all(b"c").await.unwrap();
                assert!(writer.matches_declared_size());
                assert!(writer.write_all(b"d").await.is_err());
                assert_eq!(writer.into_inner(), b"abc");
                let mut writer = ExpectedSizeWriter::new(Vec::new(), Some(0));
                assert!(writer.matches_declared_size());
                assert!(writer.write_all(b"x").await.is_err());
                let mut writer = ExpectedSizeWriter::new(Vec::new(), None);
                writer.write_all(b"unknown native size").await.unwrap();
                assert!(writer.matches_declared_size());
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
