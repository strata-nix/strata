//! Checked directory imports have no Store or SDK linked into the CLI.
//! Match both pinned libutil/archive.cc grammars without extracting the tree.
use anyhow::{Result, ensure};
use std::io::{self, BufReader, Read};

// An empty directory takes 96 bytes. The next possible archive is an
// empty regular file at 112 bytes. Every field is padded to eight bytes.
pub(crate) fn possible_size(size: u64) -> bool {
    size == 96 || (size >= 112 && size.is_multiple_of(8))
}

struct Archive<'a>(BufReader<&'a mut dyn Read>);

impl Archive<'_> {
    fn length(&mut self) -> Result<u64> {
        let mut bytes = [0; 8];
        self.0.read_exact(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn padding(&mut self, length: u64) -> Result<()> {
        let mut bytes = [0; 8];
        self.0
            .read_exact(&mut bytes[..(8 - length as usize % 8) % 8])?;
        ensure!(bytes == [0; 8], "nonzero NAR padding");
        Ok(())
    }

    fn string(&mut self, limit: u64) -> Result<Vec<u8>> {
        let length = self.length()?;
        ensure!(length <= limit, "oversized NAR field");
        let mut value = vec![0; length as usize];
        self.0.read_exact(&mut value)?;
        self.padding(length)?;
        Ok(value)
    }

    fn expect(&mut self, tag: &[u8]) -> Result<()> {
        ensure!(self.string(32)? == tag, "unexpected NAR tag");
        Ok(())
    }

    fn node(&mut self, depth: usize) -> Result<()> {
        ensure!(depth < 64, "NAR exceeds native depth limit");
        self.expect(b"(")?;
        self.expect(b"type")?;
        match self.string(32)?.as_slice() {
            b"regular" => {
                let tag = self.string(32)?;
                if tag == b"executable" {
                    self.expect(b"")?;
                    self.expect(b"contents")?;
                } else {
                    ensure!(tag == b"contents", "expected NAR contents");
                }
                let length = self.length()?;
                let copied = io::copy(&mut self.0.by_ref().take(length), &mut io::sink())?;
                ensure!(copied == length, "incomplete NAR contents");
                self.padding(length)?;
            }
            b"symlink" => {
                self.expect(b"target")?;
                let target = self.string(4095)?;
                ensure!(
                    !target.is_empty() && !target.contains(&0),
                    "invalid NAR target"
                );
            }
            b"directory" => {
                let mut previous = Vec::new();
                // Both pins enable the case hack by default on Darwin.
                let mut names = std::collections::BTreeMap::<Vec<u8>, usize>::new();
                loop {
                    let tag = self.string(32)?;
                    if tag == b")" {
                        return Ok(());
                    }
                    ensure!(tag == b"entry", "expected NAR directory entry");
                    self.expect(b"(")?;
                    self.expect(b"name")?;
                    let name = self.string(255)?;
                    ensure!(
                        name > previous
                            && name != b"."
                            && name != b".."
                            && !name.contains(&0)
                            && !name.contains(&b'/'),
                        "invalid or unordered NAR entry"
                    );
                    if cfg!(target_os = "macos") {
                        let mut folded = name.to_ascii_lowercase();
                        if let Some(count) = names.get_mut(&folded) {
                            *count += 1;
                            folded.extend_from_slice(format!("~nix~case~hack~{count}").as_bytes());
                            ensure!(!names.contains_key(&folded), "NAR case-hack name collision");
                        } else {
                            names.insert(folded, 0);
                        }
                    }
                    previous = name;
                    self.expect(b"node")?;
                    self.node(depth + 1)?;
                    self.expect(b")")?;
                }
            }
            _ => anyhow::bail!("unknown NAR node type"),
        }
        self.expect(b")")
    }
}

/// Copy exactly the bytes consumed by a streaming reader, including read-ahead.
pub(crate) struct Tee<R, W>(pub R, pub W);

impl<R: Read, W: io::Write> Read for Tee<R, W> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(bytes)?;
        self.1.write_all(&bytes[..n])?;
        Ok(n)
    }
}

pub(crate) fn validate(reader: &mut dyn Read) -> Result<()> {
    let mut archive = Archive(BufReader::new(reader));
    archive.expect(b"nix-archive-1")?;
    archive.node(0)?;
    ensure!(
        archive.0.read(&mut [0])? == 0,
        "trailing decoded bytes after NAR"
    );
    Ok(())
}

#[cfg(test)]
pub(crate) fn regular_file() -> Vec<u8> {
    regular_file_with_contents("hello")
}

#[cfg(test)]
pub(crate) fn regular_file_with_contents(contents: &str) -> Vec<u8> {
    let mut nar = Vec::new();
    for value in [
        "nix-archive-1",
        "(",
        "type",
        "regular",
        "contents",
        contents,
        ")",
    ] {
        nar.extend_from_slice(&(value.len() as u64).to_le_bytes());
        nar.extend_from_slice(value.as_bytes());
        nar.resize(nar.len().next_multiple_of(8), 0);
    }
    nar
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smallest_archive_sizes() {
        assert!(possible_size(96));
        assert!(!possible_size(104));
        assert!(possible_size(112));
    }

    #[test]
    fn requires_exactly_one_complete_archive() {
        let nar = regular_file();
        validate(&mut nar.as_slice()).unwrap();
        assert!(validate(&mut &nar[..nar.len() - 1]).is_err());
        let pair = [nar.as_slice(), nar.as_slice()].concat();
        assert!(validate(&mut pair.as_slice()).is_err());
    }
}
