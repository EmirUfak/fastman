use crate::{HttpError, UploadFile};
use reqwest::{Body, Url};
use std::{
    fs::Metadata,
    io,
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};
use tokio::{fs::OpenOptions, io::AsyncReadExt};

const CHUNK_BYTES: usize = 64 * 1024;

pub(crate) fn approved_root(url: &Url) -> Result<PathBuf, HttpError> {
    let denied = || HttpError::Upload("file uploads require an approved directory and origin");
    let root = std::env::var_os("FASTMAN_UPLOAD_DIR").map(PathBuf::from);
    let origin = std::env::var("FASTMAN_UPLOAD_ORIGIN").map_err(|_| denied())?;
    if origin != url.origin().ascii_serialization()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(denied());
    }
    root.filter(|root| root.is_absolute()).ok_or_else(denied)
}

pub(crate) fn valid_part_label(label: &str) -> bool {
    !label.trim().is_empty() && label.len() <= 255 && !label.chars().any(char::is_control)
}

pub(crate) fn valid_file_name(name: &str) -> bool {
    valid_part_label(name)
        && !name.contains(['/', '\\', ':'])
        && !name.ends_with(['.', ' '])
        && name.trim() == name
}

fn regular_file(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT includes symlinks and junctions.
        if metadata.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    metadata.is_file()
}

pub(crate) async fn file_body(root: &Path, spec: &UploadFile) -> Result<Body, HttpError> {
    if spec.length > (1 << 40) {
        return Err(HttpError::Upload("upload file exceeds 1 TiB"));
    }
    if !valid_file_name(&spec.name) {
        return Err(HttpError::Upload("upload file must be a single filename"));
    }
    let path = root.join(&spec.name);
    let unavailable = |_| HttpError::Upload("upload file could not be opened");
    let listed = tokio::fs::symlink_metadata(&path)
        .await
        .map_err(unavailable)?;
    if !regular_file(&listed) {
        return Err(HttpError::Upload(
            "upload source must be a regular file, not a symlink",
        ));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    let file = options.open(path).await.map_err(unavailable)?;
    let meta = file.metadata().await.map_err(unavailable)?;
    let modified = meta.modified().map_err(unavailable)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if listed.dev() != meta.dev() || listed.ino() != meta.ino() {
            return Err(HttpError::Upload(
                "upload source was replaced before it could be opened",
            ));
        }
    }
    if !regular_file(&meta)
        || meta.len() != spec.length
        || listed.len() != meta.len()
        || listed.modified().ok() != Some(modified)
        || spec.modified_ms.is_some_and(|expected| {
            modified
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|time| time.as_millis())
                != Some(u128::from(expected))
        })
    {
        return Err(HttpError::Upload(
            "upload source changed or does not match the saved length",
        ));
    }
    let length = spec.length;
    let stream =
        futures_util::stream::try_unfold((file, length), move |(mut file, remaining)| async move {
            if remaining == 0 {
                return Ok::<_, io::Error>(None);
            }
            let mut chunk = vec![0; remaining.min(CHUNK_BYTES as u64) as usize];
            file.read_exact(&mut chunk)
                .await
                .map_err(|_| io::Error::other("upload file could not be read"))?;
            let remaining = remaining - chunk.len() as u64;
            if remaining == 0 {
                let meta = file
                    .metadata()
                    .await
                    .map_err(|_| io::Error::other("upload file could not be checked"))?;
                if meta.len() != length || meta.modified().ok() != Some(modified) {
                    return Err(io::Error::other("upload file changed during streaming"));
                }
            }
            Ok(Some((chunk, (file, remaining))))
        });
    Ok(Body::wrap_stream(stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_file_name_rejects_paths_control_chars_and_trailing_dots() {
        assert!(valid_file_name("sample.bin"));
        assert!(valid_file_name("report_2026-01.tar.gz"));
        for bad in [
            "",
            " ",
            " leading.bin",
            "trailing.bin ",
            "dot.",
            "..",
            "dir/file.bin",
            "dir\\file.bin",
            "C:file.bin",
            "bad\nname.bin",
        ] {
            assert!(!valid_file_name(bad), "expected reject for {bad:?}");
        }
    }

    #[tokio::test]
    async fn file_body_checks_length_modified_ms_and_oversize_limits() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sample.bin");
        std::fs::write(&file, b"abc").unwrap();
        let modified_ms = std::fs::metadata(&file)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        assert!(
            file_body(
                dir.path(),
                &UploadFile {
                    name: "sample.bin".into(),
                    length: 3,
                    modified_ms: Some(modified_ms),
                },
            )
            .await
            .is_ok()
        );
        assert!(
            file_body(
                dir.path(),
                &UploadFile {
                    name: "sample.bin".into(),
                    length: 4,
                    modified_ms: None,
                },
            )
            .await
            .is_err()
        );
        assert!(
            file_body(
                dir.path(),
                &UploadFile {
                    name: "sample.bin".into(),
                    length: 3,
                    modified_ms: Some(modified_ms.saturating_add(1)),
                },
            )
            .await
            .is_err()
        );
        assert!(
            file_body(
                dir.path(),
                &UploadFile {
                    name: "../sample.bin".into(),
                    length: 3,
                    modified_ms: None,
                },
            )
            .await
            .is_err()
        );
        assert!(
            file_body(
                dir.path(),
                &UploadFile {
                    name: "sample.bin".into(),
                    length: (1 << 40) + 1,
                    modified_ms: None,
                },
            )
            .await
            .is_err()
        );
    }
}
