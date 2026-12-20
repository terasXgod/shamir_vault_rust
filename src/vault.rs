use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use zeroize::Zeroize;

use crate::crypto::cipher;
use crate::crypto::shamir::{Share, recover_secret, split_secret};
use crate::secure::{SecretBytes, SecretString};

const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
const VAULT_MAGIC: &[u8; 8] = b"SHVAULT1";
const SHARE_MAGIC: &[u8; 8] = b"SVSHR001";
const MAX_VAULT_FILE_LEN: u64 = 64 * 1024 * 1024;
const MAX_SHARE_FILE_LEN: u64 = 1024 * 1024;
const ARGON_MEMORY_KIB: u32 = 19 * 1024;
const ARGON_ITERATIONS: u32 = 2;
const ARGON_LANES: u32 = 1;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultData {
    entries: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    name: String,
    username: String,
    password: SecretString,
    url: String,
}

impl Entry {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> &str {
        self.password.expose()
    }

    pub fn url(&self) -> &str {
        &self.url
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.name.zeroize();
        self.username.zeroize();
        self.url.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareFile {
    version: u8,
    threshold: usize,
    total_shares: usize,
    index: u8,
    values: Vec<u8>,
}

impl ShareFile {
    fn into_share(mut self) -> Share {
        Share {
            index: self.index,
            values: zeroize::Zeroizing::new(std::mem::take(&mut self.values)),
        }
    }
}

impl Drop for ShareFile {
    fn drop(&mut self) {
        self.values.zeroize();
    }
}

#[derive(Serialize)]
struct ShareFileRef<'a> {
    version: u8,
    threshold: usize,
    total_shares: usize,
    index: u8,
    values: &'a [u8],
}

pub struct VaultSession {
    path: PathBuf,
    key: SecretBytes,
    data: VaultData,
    dirty: bool,
}

impl VaultSession {
    pub fn open(
        vault_path: &Path,
        share_paths: &[PathBuf],
        passphrase: Option<&str>,
    ) -> Result<Self> {
        if share_paths.is_empty() {
            bail!("укажите доли с помощью повторяющегося параметра --share");
        }

        let mut shares = Vec::with_capacity(share_paths.len());
        let mut expected_parameters = None;
        for path in share_paths {
            let share = read_share(path, passphrase)?;
            let parameters = (share.threshold, share.total_shares);
            if let Some(expected) = expected_parameters {
                if parameters != expected {
                    bail!("доли принадлежат разным наборам или имеют несовпадающий порог");
                }
            } else {
                expected_parameters = Some(parameters);
            }
            shares.push(share.into_share());
        }
        let Some((threshold, _)) = expected_parameters else {
            bail!("не удалось определить параметры набора долей");
        };
        if shares.len() != threshold {
            bail!(
                "для восстановления требуется ровно {} доли; передано {}",
                threshold,
                shares.len()
            );
        }

        let mut seen = [false; 256];
        for share in &shares {
            if seen[usize::from(share.index)] {
                bail!("набор содержит повторяющийся индекс доли");
            }
            seen[usize::from(share.index)] = true;
        }

        let recovered = recover_secret(&shares, threshold)
            .map_err(|error| anyhow::anyhow!("не удалось восстановить ключ: {error:?}"))?;
        if recovered.len() != KEY_LEN {
            bail!("восстановленный ключ имеет недопустимую длину");
        }
        let key = SecretBytes::from_zeroizing(recovered);

        let encrypted_vault = read_limited(vault_path, MAX_VAULT_FILE_LEN)
            .with_context(|| format!("не удалось прочитать хранилище: {}", vault_path.display()))?;
        if encrypted_vault.len() <= VAULT_MAGIC.len()
            || &encrypted_vault[..VAULT_MAGIC.len()] != VAULT_MAGIC
        {
            bail!("неверный формат файла хранилища");
        }

        let plaintext = cipher::decrypt(&key, &encrypted_vault[VAULT_MAGIC.len()..])
            .map_err(|_| anyhow::anyhow!("не удалось расшифровать хранилище"))?;
        let data = serde_json::from_slice(&plaintext)
            .context("расшифрованные данные хранилища имеют неверный формат")?;

        Ok(Self {
            path: vault_path.to_path_buf(),
            key,
            data,
            dirty: false,
        })
    }

    pub fn entries(&self) -> impl Iterator<Item = (&str, &Entry)> {
        self.data
            .entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry))
    }

    pub fn get(&self, name: &str) -> Option<&Entry> {
        self.data.entries.iter().find(|entry| entry.name == name)
    }

    pub fn add(
        &mut self,
        name: String,
        username: String,
        url: String,
        password: SecretString,
    ) -> Result<()> {
        if name.trim().is_empty() {
            bail!("название записи не может быть пустым");
        }
        if self.get(&name).is_some() {
            bail!("запись с таким названием уже существует");
        }
        self.data.entries.push(Entry {
            name,
            username,
            password,
            url,
        });
        self.dirty = true;
        Ok(())
    }

    pub fn update(
        &mut self,
        name: &str,
        username: Option<String>,
        url: Option<String>,
        password: Option<SecretString>,
    ) -> Result<()> {
        let entry = self
            .data
            .entries
            .iter_mut()
            .find(|entry| entry.name == name)
            .with_context(|| format!("запись «{name}» не найдена"))?;
        if let Some(username) = username {
            entry.username.zeroize();
            entry.username = username;
        }
        if let Some(url) = url {
            entry.url.zeroize();
            entry.url = url;
        }
        if let Some(password) = password {
            entry.password = password;
        }
        self.dirty = true;
        Ok(())
    }

    pub fn remove(&mut self, name: &str) -> Result<()> {
        let Some(index) = self
            .data
            .entries
            .iter()
            .position(|entry| entry.name == name)
        else {
            bail!("запись не найдена");
        };
        self.data.entries.remove(index);
        self.dirty = true;
        Ok(())
    }

    pub fn save(&mut self) -> Result<()> {
        if !self.dirty {
            return Ok(());
        }
        let encrypted = encode_vault(&self.key, &self.data)?;
        write_atomic(&self.path, &encrypted, true)
            .with_context(|| format!("не удалось сохранить хранилище: {}", self.path.display()))?;
        self.dirty = false;
        Ok(())
    }
}

pub fn requires_passphrase(share_paths: &[PathBuf]) -> Result<bool> {
    for path in share_paths {
        let mut file = fs::File::open(path)
            .with_context(|| format!("не удалось открыть долю: {}", path.display()))?;
        let mut prefix = [0u8; SHARE_MAGIC.len()];
        file.read_exact(&mut prefix)
            .with_context(|| format!("не удалось прочитать заголовок доли: {}", path.display()))?;
        if &prefix == SHARE_MAGIC {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn default_share_dir(vault_path: &Path) -> PathBuf {
    let mut name = vault_path.as_os_str().to_os_string();
    name.push(".shares");
    PathBuf::from(name)
}

pub fn initialize(
    vault_path: &Path,
    share_dir: &Path,
    threshold: usize,
    total_shares: usize,
    passphrase: &str,
) -> Result<Vec<PathBuf>> {
    if threshold < 2 || threshold > total_shares || total_shares > 255 {
        bail!("нужно указать порог K >= 2 и число долей N, где K <= N <= 255");
    }
    if passphrase.chars().count() < 12 {
        bail!("парольная фраза должна содержать не менее 12 символов");
    }

    let mut key_bytes = vec![0u8; KEY_LEN];
    OsRng
        .try_fill_bytes(&mut key_bytes)
        .context("системный генератор случайных чисел недоступен")?;
    let key = SecretBytes::new(key_bytes);
    let shares = split_secret(&key, threshold, total_shares)
        .map_err(|error| anyhow::anyhow!("не удалось создать доли: {error:?}"))?;

    let mut output_shares = Vec::with_capacity(total_shares);
    for share in &shares {
        let path = if share.index == 1 {
            share_dir.join("share-1.pass")
        } else {
            share_dir.join(format!("share-{}.json", share.index))
        };
        output_shares.push((path, serialize_share(share, threshold, total_shares)?));
    }

    let encrypted_vault = encode_vault(&key, &VaultData::default())?;
    let mut created_paths = Vec::with_capacity(output_shares.len() + 1);
    let result = (|| {
        for (path, contents) in &output_shares {
            if path.extension().and_then(|ext| ext.to_str()) == Some("pass") {
                let protected = protect_share(contents, passphrase)?;
                write_atomic(path, &protected, false)
                    .with_context(|| format!("не удалось записать долю: {}", path.display()))?;
            } else {
                write_atomic(path, contents, false)
                    .with_context(|| format!("не удалось записать долю: {}", path.display()))?;
            }
            created_paths.push(path.clone());
        }
        write_atomic(vault_path, &encrypted_vault, false)
            .with_context(|| format!("не удалось создать хранилище: {}", vault_path.display()))?;
        created_paths.push(vault_path.to_path_buf());
        Ok::<(), anyhow::Error>(())
    })();

    if let Err(error) = result {
        for path in created_paths {
            let _ = fs::remove_file(path);
        }
        return Err(error);
    }

    Ok(output_shares.into_iter().map(|(path, _)| path).collect())
}

fn validate_share_file(file: &ShareFile) -> Result<()> {
    if file.version != 1 {
        bail!("неподдерживаемая версия файла доли");
    }
    if file.threshold < 2 || file.threshold > file.total_shares || file.total_shares > 255 {
        bail!("доля содержит некорректные параметры порога");
    }
    if file.index == 0 || usize::from(file.index) > file.total_shares {
        bail!("доля содержит недопустимый индекс");
    }
    if file.values.len() != KEY_LEN {
        bail!("доля имеет недопустимую длину");
    }
    Ok(())
}

fn read_share(path: &Path, passphrase: Option<&str>) -> Result<ShareFile> {
    let contents = read_limited(path, MAX_SHARE_FILE_LEN)
        .with_context(|| format!("не удалось прочитать долю: {}", path.display()))?;
    let share_json = if contents.starts_with(SHARE_MAGIC) {
        if contents.len() < SHARE_MAGIC.len() + SALT_LEN + 12 + 16 {
            bail!("доля с парольной защитой повреждена");
        }
        let passphrase =
            passphrase.context("для выбранной парольной доли требуется парольная фраза")?;
        let salt_start = SHARE_MAGIC.len();
        let salt_end = salt_start + SALT_LEN;
        let key = derive_share_key(passphrase, &contents[salt_start..salt_end])?;
        cipher::decrypt(&key, &contents[salt_end..])
            .map_err(|_| anyhow::anyhow!("неверная парольная фраза или повреждённая доля"))?
    } else {
        SecretBytes::new(contents)
    };
    let share: ShareFile =
        serde_json::from_slice(&share_json).context("неверный формат файла доли")?;
    validate_share_file(&share)?;
    Ok(share)
}

fn serialize_share(share: &Share, threshold: usize, total_shares: usize) -> Result<SecretBytes> {
    let record = ShareFileRef {
        version: 1,
        threshold,
        total_shares,
        index: share.index,
        values: &share.values,
    };
    Ok(SecretBytes::new(serde_json::to_vec(&record)?))
}

fn derive_share_key(passphrase: &str, salt: &[u8]) -> Result<SecretBytes> {
    let params = Params::new(
        ARGON_MEMORY_KIB,
        ARGON_ITERATIONS,
        ARGON_LANES,
        Some(KEY_LEN),
    )
    .context("некорректная конфигурация Argon2id")?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = vec![0u8; KEY_LEN];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .context("не удалось получить ключ доли")?;
    Ok(SecretBytes::new(key))
}

fn protect_share(share_json: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    OsRng
        .try_fill_bytes(&mut salt)
        .context("системный генератор случайных чисел недоступен")?;
    let key = derive_share_key(passphrase, &salt)?;
    let ciphertext = cipher::encrypt(&key, share_json)
        .map_err(|error| anyhow::anyhow!("не удалось защитить долю: {error:?}"))?;

    let mut output = Vec::with_capacity(SHARE_MAGIC.len() + salt.len() + ciphertext.len());
    output.extend_from_slice(SHARE_MAGIC);
    output.extend_from_slice(&salt);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

fn encode_vault(key: &[u8], data: &VaultData) -> Result<Vec<u8>> {
    let plaintext = SecretBytes::new(serde_json::to_vec(data)?);
    let ciphertext = cipher::encrypt(key, &plaintext)
        .map_err(|error| anyhow::anyhow!("не удалось зашифровать хранилище: {error:?}"))?;
    let mut output = Vec::with_capacity(VAULT_MAGIC.len() + ciphertext.len());
    output.extend_from_slice(VAULT_MAGIC);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

fn read_limited(path: &Path, max_len: u64) -> Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("путь не является обычным файлом");
    }
    if metadata.len() > max_len {
        bail!("файл превышает допустимый размер");
    }
    let mut contents = Vec::with_capacity(metadata.len() as usize);
    file.take(max_len.saturating_add(1))
        .read_to_end(&mut contents)?;
    if contents.len() as u64 > max_len {
        bail!("файл превышает допустимый размер");
    }
    Ok(contents)
}

fn write_atomic(path: &Path, contents: &[u8], overwrite: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let mut temporary = NamedTempFile::new_in(parent)?;
    set_private_permissions(temporary.as_file())?;
    temporary.write_all(contents)?;
    temporary.as_file().sync_all()?;

    if overwrite {
        temporary.persist(path).map_err(|error| error.error)?;
    } else {
        temporary
            .persist_noclobber(path)
            .map_err(|error| error.error)?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_private_permissions(file: &fs::File) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_private_permissions(_file: &fs::File) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_and_reopens_a_vault_with_threshold_shares() {
        let directory = tempfile::tempdir().unwrap();
        let vault_path = directory.path().join("vault.sv");
        let share_dir = directory.path().join("shares");
        let share_paths = initialize(
            &vault_path,
            &share_dir,
            2,
            3,
            "correct horse battery staple",
        )
        .unwrap();
        assert!(requires_passphrase(&[share_paths[0].clone(), share_paths[1].clone(),]).unwrap());

        let mut session = VaultSession::open(
            &vault_path,
            &[share_paths[0].clone(), share_paths[1].clone()],
            Some("correct horse battery staple"),
        )
        .unwrap();
        session
            .add(
                "mail".to_owned(),
                "alice".to_owned(),
                "https://example.test".to_owned(),
                SecretString::new("not-in-argv".to_owned()),
            )
            .unwrap();
        session.save().unwrap();
        let ciphertext = fs::read(&vault_path).unwrap();
        assert!(
            !ciphertext
                .windows(b"not-in-argv".len())
                .any(|window| window == b"not-in-argv")
        );

        let mut reopened = VaultSession::open(
            &vault_path,
            &[share_paths[0].clone(), share_paths[2].clone()],
            Some("correct horse battery staple"),
        )
        .unwrap();
        let entry = reopened.get("mail").unwrap();
        assert_eq!(entry.username(), "alice");
        assert_eq!(entry.password(), "not-in-argv");
        assert_eq!(entry.url(), "https://example.test");

        reopened
            .update(
                "mail",
                Some("alice-updated".to_owned()),
                None,
                Some(SecretString::new("updated-password".to_owned())),
            )
            .unwrap();
        reopened.save().unwrap();

        let mut reopened = VaultSession::open(
            &vault_path,
            &[share_paths[1].clone(), share_paths[2].clone()],
            None,
        )
        .unwrap();
        assert_eq!(reopened.get("mail").unwrap().username(), "alice-updated");
        assert_eq!(reopened.get("mail").unwrap().password(), "updated-password");
        reopened.remove("mail").unwrap();
        reopened.save().unwrap();

        let reopened = VaultSession::open(
            &vault_path,
            &[share_paths[1].clone(), share_paths[2].clone()],
            None,
        )
        .unwrap();
        assert_eq!(reopened.entries().count(), 0);
    }

    #[test]
    fn allows_recovery_without_the_protected_share() {
        let directory = tempfile::tempdir().unwrap();
        let vault_path = directory.path().join("vault.sv");
        let share_dir = directory.path().join("shares");
        let share_paths = initialize(
            &vault_path,
            &share_dir,
            2,
            3,
            "correct horse battery staple",
        )
        .unwrap();

        let session = VaultSession::open(
            &vault_path,
            &[share_paths[1].clone(), share_paths[2].clone()],
            None,
        )
        .unwrap();
        assert_eq!(session.entries().count(), 0);
        assert!(!requires_passphrase(&[share_paths[1].clone(), share_paths[2].clone(),]).unwrap());
    }

    #[test]
    fn rejects_wrong_passphrase_and_insufficient_quorum() {
        let directory = tempfile::tempdir().unwrap();
        let vault_path = directory.path().join("vault.sv");
        let share_dir = directory.path().join("shares");
        let share_paths = initialize(
            &vault_path,
            &share_dir,
            2,
            3,
            "correct horse battery staple",
        )
        .unwrap();

        let wrong_password = VaultSession::open(
            &vault_path,
            &[share_paths[0].clone(), share_paths[1].clone()],
            Some("incorrect horse battery staple"),
        );
        assert!(wrong_password.is_err());

        let insufficient = VaultSession::open(
            &vault_path,
            &[share_paths[0].clone()],
            Some("correct horse battery staple"),
        );
        assert!(insufficient.is_err());
    }

    #[test]
    fn refuses_to_overwrite_an_existing_vault_or_share() {
        let directory = tempfile::tempdir().unwrap();
        let vault_path = directory.path().join("vault.sv");
        let share_dir = directory.path().join("shares");
        initialize(
            &vault_path,
            &share_dir,
            2,
            3,
            "correct horse battery staple",
        )
        .unwrap();
        assert!(
            initialize(
                &vault_path,
                &share_dir,
                2,
                3,
                "correct horse battery staple",
            )
            .is_err()
        );
    }
}
