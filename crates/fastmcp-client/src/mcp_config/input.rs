//! Bounded file intake shared by explicit and discovered configuration paths.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use super::{ConfigError, McpConfig, PROJECT_CONFIG_PATHS, parse};

pub(super) fn load(path: &Path, max_bytes: usize) -> Result<McpConfig, ConfigError> {
    // One extra byte is necessary to distinguish a file exactly at the bound
    // from a truncated prefix of a larger file. Validate before opening it.
    let read_limit = checked_read_limit(max_bytes)?;
    let file = open_regular(path)?;
    let metadata = file.metadata().map_err(ConfigError::ReadError)?;
    if !metadata.is_file() {
        return Err(invalid_file());
    }
    if metadata.len() >= read_limit {
        return Err(ConfigError::FileTooLarge {
            limit_bytes: max_bytes,
        });
    }
    let bytes = read_bounded(file, max_bytes, read_limit)?;
    let content = std::str::from_utf8(&bytes).map_err(|_| {
        ConfigError::ReadError(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Configuration file is not valid UTF-8",
        ))
    })?;
    parse::from_path_content(path, content)
}

fn invalid_file() -> ConfigError {
    ConfigError::ReadError(io::Error::new(
        io::ErrorKind::InvalidInput,
        "Invalid configuration file path, type or identity",
    ))
}

// Only absence at the initial lookup allows discovery to try a lower-priority
// file. Once observed, a disappeared or replaced file is a read failure.
fn lookup_error(path: &Path, error: io::Error) -> ConfigError {
    if error.kind() == io::ErrorKind::NotFound {
        ConfigError::NotFound(path.display().to_string())
    } else {
        ConfigError::ReadError(error)
    }
}

fn project_file_parts(path: &Path) -> Result<Option<(&Path, &Path)>, ConfigError> {
    if !PROJECT_CONFIG_PATHS
        .iter()
        .any(|suffix| path.ends_with(suffix))
    {
        return Ok(None);
    }
    let name = path.file_name().ok_or_else(invalid_file)?;
    // Path components normalize away a trailing slash or "/.". Splitting
    // such a path must not turn a directory lookup into a valid file read.
    if !path
        .as_os_str()
        .as_encoded_bytes()
        .ends_with(name.as_encoded_bytes())
    {
        return Err(invalid_file());
    }
    let parent = path.parent().ok_or_else(invalid_file)?;
    Ok(Some((parent, Path::new(name))))
}

#[cfg(unix)]
fn open_regular(path: &Path) -> Result<File, ConfigError> {
    use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, fstat, open, openat, statat};
    use std::os::fd::AsFd as _;

    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    // Pin the directory before looking up either automatically discovered
    // project file. A linked .vscode or .mcp must not redirect the lookup.
    let directory;
    let (base, name) = if let Some((parent, name)) = project_file_parts(path)? {
        directory = open(parent, flags | OFlags::DIRECTORY, Mode::empty())
            .map_err(|error| lookup_error(path, error.into()))?;
        (directory.as_fd(), name)
    } else {
        (CWD, path)
    };
    let before = statat(base, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|error| lookup_error(path, error.into()))?;
    if !FileType::from_raw_mode(before.st_mode).is_file() {
        return Err(invalid_file());
    }
    // NONBLOCK also covers a FIFO swapped in after the type check.
    let file = openat(base, name, flags, Mode::empty())
        .map_err(|error| ConfigError::ReadError(error.into()))?;
    let opened = fstat(&file).map_err(|error| ConfigError::ReadError(error.into()))?;
    if before.st_dev != opened.st_dev || before.st_ino != opened.st_ino {
        return Err(invalid_file());
    }
    Ok(File::from(file))
}

#[cfg(not(unix))]
fn open_regular(path: &Path) -> Result<File, ConfigError> {
    let inspect = |candidate: &Path| {
        std::fs::symlink_metadata(candidate).map_err(|error| lookup_error(path, error))
    };
    if let Some((parent, _)) = project_file_parts(path)?
        && !inspect(parent)?.is_dir()
    {
        return Err(invalid_file());
    }
    if !inspect(path)?.is_file() {
        return Err(invalid_file());
    }
    File::open(path).map_err(ConfigError::ReadError)
}

fn checked_read_limit(max_bytes: usize) -> Result<u64, ConfigError> {
    if max_bytes == 0 {
        return Err(ConfigError::InvalidFileByteLimit);
    }
    u64::try_from(max_bytes)
        .ok()
        .and_then(|limit| limit.checked_add(1))
        .ok_or(ConfigError::InvalidFileByteLimit)
}

fn read_bounded(
    reader: impl Read,
    max_bytes: usize,
    read_limit: u64,
) -> Result<Vec<u8>, ConfigError> {
    let mut bytes = Vec::new();
    reader
        .take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(ConfigError::ReadError)?;
    if bytes.len() > max_bytes {
        return Err(ConfigError::FileTooLarge {
            limit_bytes: max_bytes,
        });
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor};

    #[test]
    fn exact_byte_bound_is_accepted_and_one_more_byte_is_refused() {
        let limit = checked_read_limit(3).unwrap();
        assert_eq!(read_bounded(Cursor::new(b"abc"), 3, limit).unwrap(), b"abc");
        assert!(matches!(
            read_bounded(Cursor::new(b"abcd"), 3, limit),
            Err(ConfigError::FileTooLarge { limit_bytes: 3 })
        ));
    }

    #[test]
    fn growing_input_cannot_bypass_the_bound_with_stale_metadata() {
        let limit = checked_read_limit(64).unwrap();
        // repeat() has no EOF, just like a file concurrently extended by a
        // writer. The reader still terminates after the single-byte probe.
        assert!(matches!(
            read_bounded(io::repeat(b' '), 64, limit),
            Err(ConfigError::FileTooLarge { limit_bytes: 64 })
        ));
    }

    #[test]
    fn invalid_byte_limits_are_not_silently_saturated() {
        assert!(matches!(
            checked_read_limit(0),
            Err(ConfigError::InvalidFileByteLimit)
        ));
        assert_eq!(checked_read_limit(1).unwrap(), 2);
        #[cfg(target_pointer_width = "64")]
        assert!(matches!(
            checked_read_limit(usize::MAX),
            Err(ConfigError::InvalidFileByteLimit)
        ));
    }
}
