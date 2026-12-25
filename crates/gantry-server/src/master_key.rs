//! `gantry --change-master-key`: another key for the encryption at rest.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{bail, ensure, Context, Result};
use gantry_store::{
    change_master_key, master_key_custody_source, sync_directory, write_private, AtRestCipher,
    Rekeyed,
};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;

const KEY_FILE: &str = "gantry.master.key";

/// Encrypt everything in `data_dir` with the key in `file`, and make it the key that Gantry uses.
/// Returns what was done, and what is left to do for the administrator.
pub fn change(data_dir: &Path, file: &Path) -> Result<(Rekeyed, String)> {
    let used = data_dir.join(KEY_FILE);
    let is_kept_here = master_key_custody_source() == "data_dir";
    let old = if is_kept_here && !used.exists() {
        // Asking for it would make one if GANTRY_ENCRYPT_AT_REST is set.
        None
    } else {
        AtRestCipher::from_env_or_file(data_dir, false).context("the present master key")?
    };
    let is_made = !file.exists();
    if is_made {
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        UnwrapErr(SysRng).fill_bytes(&mut *key);
        let text = zeroize::Zeroizing::new(format!("{}\n", hex::encode(*key)));
        write_private(file, text.as_bytes())
            .with_context(|| format!("could not write {}", file.display()))?;
        eprintln!("Made a new master key in {}", file.display());
    }
    let new = read_key(file)?;

    let shown = AtomicUsize::new(0);
    let done = change_master_key(data_dir, old.as_ref(), &new, |done, total| {
        let percent = done * 100 / total.max(1);
        let next = percent - percent % 10;
        if shown.fetch_max(next, Ordering::Relaxed) < next {
            eprintln!("{done} of {total} files");
        }
    })?;

    let next = if !is_kept_here {
        format!(
            "Give Gantry the new key before you start it: put the key from {} where GANTRY_MASTER_KEY or GANTRY_MASTER_KEY_FILE gets it from.",
            file.display()
        )
    } else if old.as_ref().is_some_and(|old| old.key_id() == new.key_id()) {
        "The key is the same as before.".to_string()
    } else {
        let previous = install(data_dir, &used, file, old.as_ref())?;
        let mut next = format!("Gantry uses the new key from {} now.", used.display());
        if let Some(previous) = previous {
            next += &format!(
                " The previous one is in {}. Older backups need it: keep it where you keep your keys, and delete it here.",
                previous.display()
            );
        }
        next
    };
    let copy = "Keep a copy of the new key outside of this machine. Without it, nothing that is encrypted can be read.";
    Ok((done, format!("{next}\n{copy}")))
}

fn read_key(file: &Path) -> Result<AtRestCipher> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(file)?.permissions().mode();
        ensure!(
            mode & 0o077 == 0,
            "{} can be read by others. Protect it with `chmod 600`",
            file.display()
        );
    }
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(file)?);
    AtRestCipher::parse_key_material(&text)
        .with_context(|| format!("{} has no master key", file.display()))
}

/// Put the key from `file` where Gantry looks for it, and return where the old one is now.
fn install(
    data_dir: &Path,
    used: &Path,
    file: &Path,
    old: Option<&AtRestCipher>,
) -> Result<Option<PathBuf>> {
    let text = zeroize::Zeroizing::new(std::fs::read(file)?);
    let temporary = data_dir.join(format!(".{KEY_FILE}.new"));
    let _ = std::fs::remove_file(&temporary);
    write_private(&temporary, &text)?;
    let previous = old.map(|old| data_dir.join(format!("{KEY_FILE}.{}", old.key_id())));
    if let Some(previous) = &previous {
        match std::fs::hard_link(used, previous) {
            Err(err) if err.kind() != std::io::ErrorKind::AlreadyExists => {
                bail!("could not keep the previous key: {err}");
            }
            _ => {}
        }
    }
    std::fs::rename(&temporary, used)?;
    sync_directory(data_dir)?;
    Ok(previous)
}
