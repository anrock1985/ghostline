use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

fn reserve(directory: &Path, prefix: &str) -> io::Result<(File, String)> {
    fs::create_dir_all(directory)?;
    for attempt in 0..100 {
        let id = format!("{prefix}-{attempt}");
        let path = directory.join(format!("run-{id}.log"));
        let file = match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        return Ok((file, id));
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "не удалось выделить новый журнал запуска",
    ))
}

fn create(directory: &Path, prefix: &str) -> io::Result<(File, String)> {
    let (mut file, id) = reserve(directory, prefix)?;
    writeln!(
        file,
        "event=launcher_started run={id} version={}",
        env!("CARGO_PKG_VERSION")
    )?;
    Ok((file, id))
}

pub(crate) fn relocate(current: &mut File, directory: &Path, launch_id: &str) -> io::Result<()> {
    let (mut next, part) = reserve(directory, launch_id)?;
    writeln!(
        next,
        "event=continued launch_id={launch_id} part={part} version={}",
        env!("CARGO_PKG_VERSION")
    )?;
    // Переключаем журнал только после записи ссылок в обе части.
    writeln!(current, "event=journal_continued part={part}")?;
    *current = next;
    Ok(())
}

pub(crate) fn open_startup(
    directory: &Path,
    fallback: Option<&Path>,
    prefix: &str,
) -> io::Result<(File, String)> {
    match create(directory, prefix) {
        Ok(result) => Ok(result),
        Err(error) => {
            let Some(root) = fallback else {
                return Err(error);
            };
            let (mut file, id) = create(root, prefix)?;
            writeln!(
                file,
                "event=log_fallback code=ERR-GL-025 kind={:?}",
                error.kind()
            )?;
            eprintln!(
                "ERR-GL-025 — резервный журнал: {}/run-{id}.log",
                root.display()
            );
            Ok((file, id))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relocation_preserves_one_launch_and_keeps_original_on_failure() {
        let root = std::env::temp_dir().join(format!("gl-move-test-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let (mut file, id) = create(&root, "first").unwrap();
        let original = root.join(format!("run-{id}.log"));
        assert!(relocate(&mut file, &original, &id).is_err());
        writeln!(file, "event=still_here").unwrap();

        let destination = root.join("custom");
        relocate(&mut file, &destination, &id).unwrap();
        writeln!(file, "event=after_move").unwrap();
        drop(file);
        let before = fs::read_to_string(original).unwrap();
        assert!(before.contains("event=still_here"));
        assert!(!before.contains("event=after_move"));
        let part = before
            .split_once("event=journal_continued part=")
            .unwrap()
            .1
            .trim();
        let after = fs::read_to_string(destination.join(format!("run-{part}.log"))).unwrap();
        assert!(after.contains(&format!("event=continued launch_id={id} part={part}")));
        assert!(!after.contains("event=launcher_started"));
        assert!(after.contains("event=after_move"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn identical_start_times_preserve_earlier_logs() {
        let directory = std::env::temp_dir().join(format!("gl-log-test-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let (mut first, id) = create(&directory, "same").unwrap();
        writeln!(first, "event=first").unwrap();
        drop(first);
        let (second, next_id) = create(&directory, "same").unwrap();
        drop(second);
        assert_ne!(id, next_id);
        let original = fs::read_to_string(directory.join(format!("run-{id}.log"))).unwrap();
        assert!(original.ends_with("event=first\n"));
        let next = directory.join(format!("run-{next_id}.log"));
        assert!(fs::read_to_string(&next).unwrap().contains(&next_id));
        assert!(open_startup(&next, Some(&next), "blocked").is_err());
        let backup = directory.join("backup");
        let (file, id) = open_startup(&next, Some(&backup), "same").unwrap();
        drop(file);
        let text = fs::read_to_string(backup.join(format!("run-{id}.log"))).unwrap();
        assert!(text.contains(&format!("run={id}")));
        assert!(text.contains("event=log_fallback"));
        fs::remove_dir_all(directory).unwrap();
    }
}
