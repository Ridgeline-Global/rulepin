//! A policy file only an administrator could have written.
//!
//! Error messages here describe the file without naming it; the caller adds
//! the path.

use std::io::{ErrorKind, Read};
use std::path::Path;

use crate::policy::{ErrorCode, PolicyError};

/// The largest policy file accepted.
pub(crate) const MAX_BYTES: u64 = 1024 * 1024;

fn error(code: ErrorCode, message: impl Into<String>) -> PolicyError {
    PolicyError::new(code, message)
}

fn unreadable(action: &str, cause: std::io::Error) -> PolicyError {
    error(ErrorCode::Unreadable, format!("cannot {action}: {cause}"))
}

fn too_large() -> PolicyError {
    error(ErrorCode::Invalid, format!("larger than {MAX_BYTES} bytes"))
}

fn read_capped(mut file: std::fs::File) -> Result<Vec<u8>, PolicyError> {
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|cause| unreadable("read", cause))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(too_large());
    }
    Ok(bytes)
}

/// Reads a policy file, or returns `None` when it does not exist. A file that
/// exists and fails any check is an error, never `None`.
///
/// The file must be a regular file owned by root, not writable by group or
/// others, and reached through no symbolic link. Every directory above it must
/// pass the same test, except that a sticky directory may be world-writable.
/// POSIX ACLs are not examined.
///
/// `dev_trust_current_user` also accepts the current user as an owner. It is
/// for tests and demos.
#[cfg(unix)]
pub(crate) fn read_trusted(
    path: &Path,
    dev_trust_current_user: bool,
) -> Result<Option<Vec<u8>>, PolicyError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    if !path.is_absolute() {
        return Err(error(
            ErrorCode::Invalid,
            "the policy file path must be absolute",
        ));
    }
    let link = match std::fs::symlink_metadata(path) {
        Ok(link) => link,
        Err(cause) if cause.kind() == ErrorKind::NotFound => return Ok(None),
        Err(cause) => return Err(unreadable("inspect", cause)),
    };
    if link.file_type().is_symlink() {
        return Err(error(ErrorCode::Untrusted, "it is a symbolic link"));
    }
    if !link.is_file() {
        return Err(error(ErrorCode::Untrusted, "it is not a regular file"));
    }

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|cause| unreadable("open", cause))?;
    let info = file
        .metadata()
        .map_err(|cause| unreadable("inspect", cause))?;
    if !info.is_file() || info.ino() != link.ino() || info.dev() != link.dev() {
        return Err(error(
            ErrorCode::Untrusted,
            "it changed while it was being read",
        ));
    }
    if info.len() > MAX_BYTES {
        return Err(too_large());
    }

    // SAFETY: getuid has no preconditions and cannot fail.
    let current_user = dev_trust_current_user.then(|| unsafe { libc::getuid() });
    let check = |directory: Option<&Path>, info: &std::fs::Metadata| {
        let subject = match directory {
            Some(directory) => format!("the directory {}", directory.display()),
            None => "it".to_owned(),
        };
        if info.uid() != 0 && Some(info.uid()) != current_user {
            return Err(error(
                ErrorCode::Untrusted,
                format!("{subject} is owned by uid {}, not by root", info.uid()),
            ));
        }
        // In a sticky directory only an entry's owner can replace it, and
        // every entry on the path is itself checked for a trusted owner.
        let sticky_directory = info.is_dir() && info.mode() & 0o1000 != 0;
        if info.mode() & 0o022 != 0 && !sticky_directory {
            return Err(error(
                ErrorCode::Untrusted,
                format!(
                    "{subject} is writable by group or others (mode {:o})",
                    info.mode() & 0o7777
                ),
            ));
        }
        Ok(())
    };
    check(None, &info)?;

    let parent = path.parent().unwrap_or(Path::new("/"));
    let real = parent
        .canonicalize()
        .map_err(|cause| unreadable("resolve its directory", cause))?;
    if real != parent {
        // A link anywhere on the path could be retargeted from a directory
        // this walk never visits, so only the canonical path is accepted.
        return Err(error(
            ErrorCode::Untrusted,
            format!(
                "its directory is not given as a canonical path (it passes through a symbolic link, \".\" or \"..\"); use {}",
                real.display()
            ),
        ));
    }
    for directory in parent.ancestors() {
        let info = std::fs::metadata(directory)
            .map_err(|cause| unreadable(&format!("inspect {}", directory.display()), cause))?;
        check(Some(directory), &info)?;
    }

    read_capped(file).map(Some)
}

/// Windows access control lists are not examined, so an existing file is
/// refused unless the caller opted in to trusting it.
#[cfg(not(unix))]
pub(crate) fn read_trusted(
    path: &Path,
    dev_trust_current_user: bool,
) -> Result<Option<Vec<u8>>, PolicyError> {
    if !path.is_absolute() {
        return Err(error(
            ErrorCode::Invalid,
            "the policy file path must be absolute",
        ));
    }
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(cause) if cause.kind() == ErrorKind::NotFound => return Ok(None),
        Err(cause) => return Err(unreadable("open", cause)),
    };
    if !dev_trust_current_user {
        return Err(error(
            ErrorCode::Unsupported,
            "it exists, but a policy file is not a trusted source on this platform",
        ));
    }
    read_capped(file).map(Some)
}
