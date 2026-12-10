//! File-cache authority is an open directory, including across preflight and publication.
use anyhow::{Context, Result, ensure};
use std::{fs::File, path::Path};

pub(crate) struct CacheFiles {
    root: File,
    canonical_root: std::path::PathBuf,
}
impl CacheFiles {
    pub(crate) fn new(root: &Path) -> Result<Self> {
        let canonical_root = root.canonicalize()?;
        use rustix::fs::{Mode, OFlags, open};
        let root = File::from(open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        ensure!(root.metadata()?.is_dir(), "cache root is not a directory");
        Ok(Self {
            root,
            canonical_root,
        })
    }
    pub(crate) fn entries(&self) -> Result<rustix::fs::Dir> {
        Ok(rustix::fs::Dir::read_from(&self.root)?)
    }
    pub(crate) fn open(&self, path: &Path) -> Result<File> {
        ensure!(
            !path.as_os_str().is_empty()
                && path
                    .components()
                    .all(|c| matches!(c, std::path::Component::Normal(_))),
            "cache path must be relative without traversal"
        );
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
            match openat2(
                &self.root,
                path,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
            ) {
                Ok(fd) => return regular(File::from(fd)),
                Err(rustix::io::Errno::XDEV) => {
                    // Absolute links can be legitimate when their resolved file
                    // is in this cache. Propose its in-root name, then prove it
                    // using an atomic rooted open that follows no symlinks.
                    let target = self.canonical_root.join(path).canonicalize()?;
                    let relative = target
                        .strip_prefix(&self.canonical_root)
                        .context("cache symlink escapes root")?;
                    let fd = openat2(
                        &self.root,
                        relative,
                        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                        Mode::empty(),
                        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
                    )?;
                    return regular(File::from(fd));
                }
                Err(error) => return Err(error).context("opening confined cache file"),
            }
        }
        #[cfg(target_os = "macos")]
        {
            use rustix::fs::{Mode, OFlags, openat};
            // Canonicalization proposes a name; the atomic no-symlink open below
            // proves containment relative to the original directory capability.
            let target = self.canonical_root.join(path).canonicalize()?;
            let relative = target
                .strip_prefix(&self.canonical_root)
                .context("cache symlink escapes root")?;
            let fd = openat(
                &self.root,
                relative,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW_ANY,
                Mode::empty(),
            )?;
            return regular(File::from(fd));
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        anyhow::bail!("confined file-cache import is unsupported on this platform")
    }
}
fn regular(file: File) -> Result<File> {
    ensure!(
        file.metadata()?.is_file(),
        "cache entry is not a regular file"
    );
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, os::unix::fs::symlink};
    #[test]
    fn ordinary_files_and_relative_in_root_links_are_supported() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("nar")).unwrap();
        std::fs::write(root.path().join("nar/data"), b"cache data").unwrap();
        symlink("data", root.path().join("nar/link")).unwrap();
        symlink("../nar/data", root.path().join("nar/parent-link")).unwrap();
        symlink(
            root.path().join("nar/data"),
            root.path().join("nar/absolute-link"),
        )
        .unwrap();
        let files = CacheFiles::new(root.path()).unwrap();
        for path in [
            "nar/data",
            "nar/link",
            "nar/parent-link",
            "nar/absolute-link",
        ] {
            let mut file = files.open(Path::new(path)).unwrap();
            let mut bytes = String::new();
            file.read_to_string(&mut bytes).unwrap();
            assert_eq!(bytes, "cache data");
        }
        assert!(files.open(Path::new("nar")).is_err());
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn rooted_handle_survives_root_path_rename() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("cache");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("info"), b"original").unwrap();
        let files = CacheFiles::new(&root).unwrap();
        std::fs::rename(&root, parent.path().join("moved")).unwrap();
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("info"), b"replacement").unwrap();
        let mut text = String::new();
        files
            .open(Path::new("info"))
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "original");
    }
}
