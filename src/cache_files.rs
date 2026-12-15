//! File-cache authority is an open directory, including across preflight and publication.
use anyhow::{Context, Result, ensure};
use std::{fs::File, path::Path};

pub(crate) fn payload_path(url: &str) -> Result<&Path> {
    ensure!(!url.is_empty(), "missing NAR URL");
    // Linux copies the entire relative name, including the NUL, for openat2.
    #[cfg(target_os = "linux")]
    ensure!(url.len() < libc::PATH_MAX as usize, "cache path too long");
    let path = Path::new(url);
    ensure!(
        !url.ends_with('/')
            && !url.ends_with("/.")
            && path
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_))),
        "cache path must be relative without traversal"
    );
    Ok(path)
}

#[cfg(target_os = "linux")]
fn retry_confined<T>(mut open: impl FnMut() -> rustix::io::Result<T>) -> rustix::io::Result<T> {
    // openat2 can return EAGAIN when it cannot prove rooted resolution.
    // Repeat the same confined open a bounded number of times, never weaken it.
    for _ in 0..3 {
        match open() {
            Err(rustix::io::Errno::AGAIN) => continue,
            result => return result,
        }
    }
    open()
}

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
    // Callers supply a narinfo basename or a relative path admitted with its metadata.
    pub(crate) fn open(&self, path: &Path) -> Result<(File, std::fs::Metadata)> {
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
            match retry_confined(|| {
                openat2(
                    &self.root,
                    path,
                    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                    Mode::empty(),
                    ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
                )
            }) {
                Ok(fd) => regular(File::from(fd)),
                Err(rustix::io::Errno::XDEV) => {
                    // Absolute links can be legitimate when their resolved file
                    // is in this cache. Propose its in-root name, then prove it
                    // using an atomic rooted open that follows no symlinks.
                    let target = self.canonical_root.join(path).canonicalize()?;
                    let relative = target
                        .strip_prefix(&self.canonical_root)
                        .context("cache symlink escapes root")?;
                    let fd = retry_confined(|| {
                        openat2(
                            &self.root,
                            relative,
                            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                            Mode::empty(),
                            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
                        )
                    })?;
                    regular(File::from(fd))
                }
                Err(error) => Err(error).context("opening confined cache file"),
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
fn regular(file: File) -> Result<(File, std::fs::Metadata)> {
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "cache entry is not a regular file");
    Ok((file, metadata))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, os::unix::fs::symlink};
    #[cfg(target_os = "linux")]
    #[test]
    fn payload_path_reserves_the_terminator_for_openat2() {
        let mut url = "a/".repeat(libc::PATH_MAX as usize / 2 - 1);
        url.push('a');
        assert_eq!(payload_path(&url).unwrap(), Path::new(&url));
        url.push('b');
        assert_eq!(
            payload_path(&url).unwrap_err().to_string(),
            "cache path too long"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn confined_open_retries_only_temporary_resolution_failures() {
        use rustix::io::Errno;

        let mut results = [Err(Errno::AGAIN), Err(Errno::AGAIN), Ok(42)].into_iter();
        assert_eq!(retry_confined(|| results.next().unwrap()), Ok(42));
        let mut attempts = 0;
        assert_eq!(
            retry_confined::<()>(|| {
                attempts += 1;
                Err(Errno::AGAIN)
            }),
            Err(Errno::AGAIN),
        );
        assert_eq!(attempts, 4);

        let mut results = [Err(Errno::XDEV), Ok(42)].into_iter();
        assert_eq!(retry_confined(|| results.next().unwrap()), Err(Errno::XDEV));
        assert_eq!(results.next(), Some(Ok(42)));
    }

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
            let (mut file, _) = files.open(Path::new(path)).unwrap();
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
            .0
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "original");
    }
}
