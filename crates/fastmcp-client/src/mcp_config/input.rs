//! Bounded file intake shared by explicit and discovered configuration paths.

use std::fs::{File, Metadata};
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
    let bytes = read_bounded(&file, max_bytes, read_limit)?;
    decode_read(path, &file, &metadata, &bytes)
}

fn decode_read(
    path: &Path,
    file: &File,
    before: &Metadata,
    bytes: &[u8],
) -> Result<McpConfig, ConfigError> {
    // Keep the original descriptor alive through the name check. Once a
    // candidate was opened, even a missing name must stop discovery.
    let after = file.metadata().map_err(ConfigError::ReadError)?;
    if usize::try_from(before.len()) != Ok(bytes.len()) || !same_file_state(before, &after) {
        return Err(invalid_file());
    }
    if let Some((parent, _)) = project_file_parts(path)?
        && !std::fs::symlink_metadata(parent)
            .map_err(ConfigError::ReadError)?
            .is_dir()
    {
        return Err(invalid_file());
    }
    let named = std::fs::symlink_metadata(path).map_err(ConfigError::ReadError)?;
    if !same_file_state(before, &named) {
        return Err(invalid_file());
    }
    let content = std::str::from_utf8(bytes).map_err(|_| {
        ConfigError::ReadError(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Configuration file is not valid UTF-8",
        ))
    })?;
    parse::from_path_content(path, content)
}

fn same_file_state(before: &Metadata, current: &Metadata) -> bool {
    // Reading may advance atime. Only compare content and identity signals.
    if !current.is_file()
        || current.len() != before.len()
        || current.modified().ok() != before.modified().ok()
    {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        before.dev() == current.dev()
            && before.ino() == current.ino()
            && before.ctime() == current.ctime()
            && before.ctime_nsec() == current.ctime_nsec()
    }
    #[cfg(not(unix))]
    {
        before.created().ok() == current.created().ok()
    }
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

    #[cfg(unix)]
    fn read_project_fixture() -> (std::path::PathBuf, File, Metadata, Vec<u8>) {
        use std::io::Write as _;

        let root = crate::mcp_config::tests::config_test_directory();
        let project = root.join(".mcp");
        std::fs::create_dir(&project).unwrap();
        let path = project.join("config.json");
        let mut writer = File::create_new(&path).unwrap();
        writer
            .write_all(br#"{"mcpServers":{"local":{"command":"old"}}} "#)
            .unwrap();
        // Use whole seconds so the replacement can reproduce this time
        // even when the filesystem and timestamp setter differ in precision.
        let modified = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        writer.set_modified(modified).unwrap();
        drop(writer);
        let file = open_regular(&path).unwrap();
        let before = file.metadata().unwrap();
        let bytes = read_bounded(&file, 1024, checked_read_limit(1024).unwrap()).unwrap();
        let config = decode_read(&path, &file, &before, &bytes).unwrap();
        assert_eq!(config.get_server("local").unwrap().command, "old");
        (path, file, before, bytes)
    }

    #[cfg(unix)]
    #[test]
    fn configuration_read_refuses_missing_or_replaced_file_before_decode() {
        use std::io::Write as _;
        use std::os::unix::fs::MetadataExt as _;

        let (path, file, before, bytes) = read_project_fixture();
        let parent = path.parent().unwrap();
        // Moving the whole directory leaves the opened file untouched.
        std::fs::rename(parent, parent.with_file_name("original")).unwrap();
        assert!(matches!(
            decode_read(&path, &file, &before, &bytes),
            Err(ConfigError::ReadError(_))
        ));
        std::fs::create_dir(parent).unwrap();
        let mut replacement = File::create_new(&path).unwrap();
        replacement
            .write_all(br#"{"mcpServers":{"local":{"command":"new"}}} "#)
            .unwrap();
        replacement
            .set_modified(before.modified().unwrap())
            .unwrap();
        let current = replacement.metadata().unwrap();
        assert_ne!(before.ino(), current.ino());
        assert_eq!(before.len(), current.len());
        assert_eq!(before.modified().unwrap(), current.modified().unwrap());
        assert!(same_file_state(&before, &file.metadata().unwrap()));
        assert!(matches!(
            decode_read(&path, &file, &before, &bytes),
            Err(ConfigError::ReadError(_))
        ));
        let fresh = McpConfig::from_file(&path).unwrap();
        assert_eq!(fresh.get_server("local").unwrap().command, "new");
    }

    #[cfg(unix)]
    #[test]
    fn configuration_read_refuses_a_rebound_project_symlink_to_the_same_file() {
        let (path, file, before, bytes) = read_project_fixture();
        let parent = path.parent().unwrap();
        let moved = parent.with_file_name("moved");
        std::fs::rename(parent, &moved).unwrap();
        std::os::unix::fs::symlink("moved", parent).unwrap();
        assert!(same_file_state(&before, &std::fs::metadata(&path).unwrap()));
        assert!(matches!(
            decode_read(&path, &file, &before, &bytes),
            Err(ConfigError::ReadError(_))
        ));
        assert!(matches!(
            McpConfig::from_file(&path),
            Err(ConfigError::ReadError(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn configuration_read_refuses_short_and_in_place_changed_input() {
        use std::os::unix::fs::FileExt as _;

        let (path, file, before, bytes) = read_project_fixture();
        let short = bytes.strip_suffix(b" ").unwrap();
        assert!(serde_json::from_slice::<McpConfig>(short).is_ok());
        assert!(matches!(
            decode_read(&path, &file, &before, short),
            Err(ConfigError::ReadError(_))
        ));
        let writer = File::options().write(true).open(&path).unwrap();
        writer
            .write_all_at(br#"{"mcpServers":{"local":{"command":"new"}}} "#, 0)
            .unwrap();
        // Force a distinct timestamp even on a coarse clock, without sleeping.
        let changed = before.modified().unwrap() + std::time::Duration::from_secs(60);
        writer.set_modified(changed).unwrap();
        assert_eq!(before.len(), file.metadata().unwrap().len());
        assert!(matches!(
            decode_read(&path, &file, &before, &bytes),
            Err(ConfigError::ReadError(_))
        ));
        let fresh = McpConfig::from_file(&path).unwrap();
        assert_eq!(fresh.get_server("local").unwrap().command, "new");
    }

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
