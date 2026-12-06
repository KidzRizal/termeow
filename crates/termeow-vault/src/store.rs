//! Penyimpanan SQLCipher + envelope per entity.

use crate::keyslots::{KeySlots, SecurityMode, SlotType};
use crate::secret_store::SecretStore;
use crate::{Entity, KnownHost, Result, Settings, VaultError, MIN_PASSWORD_LEN};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};
use termeow_crypto::{
    derive_subkey, labels, open_entity, seal_entity, unwrap_key, wrap_key, Argon2Params, EntityAad, Key256, RecoveryKey,
};

const SCHEMA_VERSION: i64 = 1;

#[derive(Debug, Clone)]
pub struct VaultPaths {
    pub dir: PathBuf,
}

impl VaultPaths {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }
    pub fn db(&self) -> PathBuf {
        self.dir.join("vault.db")
    }
    pub fn keyslots(&self) -> PathBuf {
        self.dir.join("vault.keyslots")
    }
    pub fn exists(&self) -> bool {
        self.keyslots().exists() && self.db().exists()
    }
}

/// Vault yang sedang terbuka. Drop = lock (koneksi ditutup, kunci di-zeroize).
pub struct Vault {
    paths: VaultPaths,
    conn: Connection,
    slots: KeySlots,
    lmk: Key256,
    vk: Key256,
    key_version: u32,
    vault_id: String,
    unlocked_at: std::time::Instant,
    opened_by_recovery: bool,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault").field("dir", &self.paths.dir).field("vault_id", &self.vault_id).finish_non_exhaustive()
    }
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn vk_aad(vault_id: &str, kv: u32) -> Vec<u8> {
    format!("termeow/vk/v1|{vault_id}|{kv}").into_bytes()
}

fn open_db(path: &Path, lmk: &Key256) -> Result<Connection> {
    let conn = Connection::open(path)?;
    let db_key = derive_subkey(lmk, labels::SQLCIPHER);
    let hex = db_key.to_hex();
    // Raw key: KDF internal SQLCipher dilewati (DB_KEY sudah acak 256-bit).
    conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", hex.as_str()))?;
    conn.execute_batch(
        "PRAGMA cipher_memory_security = ON;
         PRAGMA secure_delete = ON;
         PRAGMA temp_store = MEMORY;
         PRAGMA foreign_keys = ON;",
    )?;
    // Verifikasi kunci: query pertama gagal ("file is not a database") jika salah.
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
        .map_err(|e| VaultError::Corrupt(format!("database tidak bisa dibuka: {e}")))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    Ok(conn)
}

impl Vault {
    /// Buat vault baru mode Protected (master password + recovery key wajib).
    pub fn create(paths: &VaultPaths, password: &str, params: Argon2Params) -> Result<(Self, RecoveryKey)> {
        Self::create_with(paths, password, params, SecurityMode::Protected, None)
    }

    /// Buat vault baru. Mode Standard menambah slot `os` (unlock otomatis lewat
    /// OS secret store). Master password tetap dibuat di semua mode: dipakai untuk
    /// re-auth aksi sensitif dan sebagai jalur unlock jika secret store hilang.
    /// Mengembalikan recovery key yang HARUS ditampilkan ke pengguna sekali.
    pub fn create_with(
        paths: &VaultPaths,
        password: &str,
        params: Argon2Params,
        mode: SecurityMode,
        store: Option<&dyn SecretStore>,
    ) -> Result<(Self, RecoveryKey)> {
        if mode == SecurityMode::Strict {
            return Err(VaultError::Invalid("mode Strict belum didukung".into()));
        }
        let store = match (mode, store) {
            (SecurityMode::Standard, Some(st)) => Some(st),
            (SecurityMode::Standard, None) => return Err(VaultError::SecretStore("tidak ada secret store".into())),
            _ => None,
        };
        if password.chars().count() < MIN_PASSWORD_LEN {
            return Err(VaultError::WeakPassword(MIN_PASSWORD_LEN));
        }
        if paths.keyslots().exists() {
            return Err(VaultError::AlreadyExists);
        }
        std::fs::create_dir_all(&paths.dir)?;
        // DB sisa (tanpa keyslots) tidak bisa dibuka lagi: singkirkan.
        for ext in ["", "-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{}", paths.db().display(), ext));
            if p.exists() {
                std::fs::rename(&p, p.with_extension(format!("orphan-{}", now())))?;
            }
        }
        let lmk = Key256::random();
        let rk = RecoveryKey::generate();
        let mut slots = KeySlots::new(mode);
        slots.add_password_slot(&lmk, password, params)?;
        slots.add_recovery_slot(&lmk, &rk);
        if let Some(st) = store {
            slots.add_os_slot(&lmk, st)?;
        }
        slots.seal(&lmk);

        let conn = open_db(&paths.db(), &lmk)?;
        conn.execute_batch(
            "CREATE TABLE meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
             CREATE TABLE entities (
                id TEXT PRIMARY KEY,
                type TEXT NOT NULL,
                vault_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                key_version INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                deleted_at INTEGER,
                sync_state TEXT NOT NULL DEFAULT 'dirty',
                enc_blob BLOB
             );
             CREATE INDEX entities_type ON entities(type, deleted_at);",
        )?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        let vault_id = uuid::Uuid::now_v7().to_string();
        let vk = Key256::random();
        let wrap = derive_subkey(&lmk, labels::LOCAL_WRAP);
        let wrapped = wrap_key(&wrap, &vk, &vk_aad(&vault_id, 1));
        conn.execute("INSERT INTO meta(k, v) VALUES ('vault_id', ?1)", params![vault_id.as_bytes()])?;
        conn.execute("INSERT INTO meta(k, v) VALUES ('vk_wrapped', ?1)", params![wrapped])?;
        conn.execute("INSERT INTO meta(k, v) VALUES ('key_version', ?1)", params![1u32.to_le_bytes().to_vec()])?;
        // keyslots ditulis TERAKHIR: jika crash sebelum ini, vault dianggap belum ada.
        slots.save(&paths.keyslots())?;
        let v = Self {
            paths: paths.clone(),
            conn,
            slots,
            lmk,
            vk,
            key_version: 1,
            vault_id,
            unlocked_at: std::time::Instant::now(),
            opened_by_recovery: false,
        };
        Ok((v, rk))
    }

    pub fn unlock_password(paths: &VaultPaths, password: &str) -> Result<Self> {
        let slots = KeySlots::load(&paths.keyslots())?;
        let lmk = slots.unlock_password(password)?;
        Self::open_with(paths, slots, lmk)
    }

    /// Unlock otomatis lewat slot `os` (mode Standard).
    pub fn unlock_os(paths: &VaultPaths, store: &dyn SecretStore) -> Result<Self> {
        let slots = KeySlots::load(&paths.keyslots())?;
        let lmk = slots.unlock_os(store)?;
        Self::open_with(paths, slots, lmk)
    }

    /// Mode tersimpan tanpa membuka vault (untuk memutuskan alur unlock).
    pub fn stored_mode(paths: &VaultPaths) -> Result<SecurityMode> {
        Ok(KeySlots::load(&paths.keyslots())?.mode)
    }

    pub fn unlock_recovery(paths: &VaultPaths, words: &str) -> Result<Self> {
        let rk = RecoveryKey::parse(words).map_err(|_| VaultError::WrongRecoveryKey)?;
        let slots = KeySlots::load(&paths.keyslots())?;
        let lmk = slots.unlock_recovery(&rk)?;
        let mut v = Self::open_with(paths, slots, lmk)?;
        v.opened_by_recovery = true;
        Ok(v)
    }

    fn open_with(paths: &VaultPaths, slots: KeySlots, lmk: Key256) -> Result<Self> {
        if !paths.db().exists() {
            return Err(VaultError::NotFound);
        }
        let conn = open_db(&paths.db(), &lmk)?;
        let ver: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if ver != SCHEMA_VERSION {
            return Err(VaultError::Corrupt(format!("versi skema {ver} tidak didukung")));
        }
        let get = |k: &str| -> Result<Vec<u8>> {
            conn.query_row("SELECT v FROM meta WHERE k = ?1", [k], |r| r.get(0))
                .optional()?
                .ok_or_else(|| VaultError::Corrupt(format!("meta {k} hilang")))
        };
        let vault_id = String::from_utf8(get("vault_id")?).map_err(|_| VaultError::Corrupt("vault_id".into()))?;
        let kv_bytes = get("key_version")?;
        let key_version =
            u32::from_le_bytes(kv_bytes.as_slice().try_into().map_err(|_| VaultError::Corrupt("key_version".into()))?);
        let wrap = derive_subkey(&lmk, labels::LOCAL_WRAP);
        let vk = unwrap_key(&wrap, &get("vk_wrapped")?, &vk_aad(&vault_id, key_version))?;
        Ok(Self {
            paths: paths.clone(),
            conn,
            slots,
            lmk,
            vk,
            key_version,
            vault_id,
            unlocked_at: std::time::Instant::now(),
            opened_by_recovery: false,
        })
    }

    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }
    pub fn mode(&self) -> SecurityMode {
        self.slots.mode
    }
    pub fn has_recovery_slot(&self) -> bool {
        self.slots.has_slot(SlotType::Recovery)
    }
    pub fn unlocked_for(&self) -> std::time::Duration {
        self.unlocked_at.elapsed()
    }

    /// Re-auth untuk aksi sensitif (reveal/copy rahasia).
    pub fn verify_password(&mut self, password: &str) -> Result<()> {
        let lmk = self.slots.unlock_password(password)?;
        if lmk != self.lmk {
            return Err(VaultError::WrongPassword);
        }
        self.unlocked_at = std::time::Instant::now();
        Ok(())
    }

    /// Ganti master password: slot baru, slot lama dihapus. Tanpa enkripsi ulang data.
    pub fn change_password(&mut self, old: &str, new: &str, params: Argon2Params) -> Result<()> {
        self.verify_password(old)?;
        if new.chars().count() < MIN_PASSWORD_LEN {
            return Err(VaultError::WeakPassword(MIN_PASSWORD_LEN));
        }
        let mut s = self.slots.clone();
        s.add_password_slot(&self.lmk, new, params)?;
        s.seal(&self.lmk);
        s.save(&self.paths.keyslots())?;
        self.slots = s;
        Ok(())
    }

    /// Setelah unlock dengan recovery key: set master password baru tanpa password lama.
    /// Hanya sah bila vault dibuka lewat slot recovery di sesi ini.
    pub fn reset_password_after_recovery(&mut self, new: &str, params: Argon2Params) -> Result<()> {
        if !self.opened_by_recovery {
            return Err(VaultError::Invalid("hanya setelah unlock dengan recovery key".into()));
        }
        if new.chars().count() < MIN_PASSWORD_LEN {
            return Err(VaultError::WeakPassword(MIN_PASSWORD_LEN));
        }
        let mut s = self.slots.clone();
        s.add_password_slot(&self.lmk, new, params)?;
        s.seal(&self.lmk);
        s.save(&self.paths.keyslots())?;
        self.slots = s;
        self.opened_by_recovery = false;
        Ok(())
    }

    /// Ganti mode keamanan (09 §3): Standard = tambah slot `os`; Protected = hapus
    /// slot `os` dari file dan dari secret store. Butuh re-auth master password.
    pub fn set_mode(&mut self, password: &str, mode: SecurityMode, store: &dyn SecretStore) -> Result<()> {
        self.verify_password(password)?;
        let mut s = self.slots.clone();
        match mode {
            SecurityMode::Standard => s.add_os_slot(&self.lmk, store)?,
            SecurityMode::Protected => s.remove_os_slot(store),
            SecurityMode::Strict => return Err(VaultError::Invalid("mode Strict belum didukung".into())),
        }
        s.mode = mode;
        s.seal(&self.lmk);
        s.save(&self.paths.keyslots())?;
        self.slots = s;
        Ok(())
    }

    /// Regenerasi recovery key (yang lama dicabut).
    pub fn regenerate_recovery(&mut self, password: &str) -> Result<RecoveryKey> {
        self.verify_password(password)?;
        let rk = RecoveryKey::generate();
        let mut s = self.slots.clone();
        s.add_recovery_slot(&self.lmk, &rk);
        s.seal(&self.lmk);
        s.save(&self.paths.keyslots())?;
        self.slots = s;
        Ok(rk)
    }

    // ---------- CRUD entity ----------

    fn aad<'a>(&'a self, id: &'a str, ty: &'a str, rev: u64) -> EntityAad<'a> {
        EntityAad { vault_id: &self.vault_id, entity_id: id, entity_type: ty, revision: rev }
    }

    /// Simpan (insert/update). Id kosong = buat baru. Mengembalikan id.
    pub fn put<E: Entity>(&mut self, mut e: E) -> Result<String> {
        if e.id().is_empty() {
            e.set_id(uuid::Uuid::now_v7().to_string());
        }
        let id = e.id().to_owned();
        let existing: Option<(String, u64)> = self
            .conn
            .query_row("SELECT type, revision FROM entities WHERE id = ?1", [&id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        if let Some((ty, _)) = &existing {
            if ty != E::TYPE {
                return Err(VaultError::Invalid(format!("id {id} sudah dipakai tipe {ty}")));
            }
        }
        let rev = existing.as_ref().map(|(_, r)| r + 1).unwrap_or(1);
        let mut pt = zeroize::Zeroizing::new(Vec::new());
        ciborium::into_writer(&e, &mut *pt).map_err(|err| VaultError::Invalid(err.to_string()))?;
        let blob = seal_entity(&self.vk, self.key_version, &self.aad(&id, E::TYPE, rev), &pt);
        let t = now();
        self.conn.execute(
            "INSERT INTO entities(id, type, vault_id, revision, key_version, created_at, updated_at, deleted_at, sync_state, enc_blob)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, NULL, 'dirty', ?7)
             ON CONFLICT(id) DO UPDATE SET revision = ?4, key_version = ?5, updated_at = ?6,
               deleted_at = NULL, sync_state = 'dirty', enc_blob = ?7",
            params![id, E::TYPE, self.vault_id, rev, self.key_version, t, blob],
        )?;
        Ok(id)
    }

    fn decode<E: Entity>(&self, id: &str, rev: u64, blob: &[u8]) -> Result<E> {
        let (_, pt) =
            open_entity(|kv| (kv == self.key_version).then(|| self.vk.clone()), &self.aad(id, E::TYPE, rev), blob)?;
        let mut e: E = ciborium::from_reader(pt.as_slice()).map_err(|err| VaultError::Corrupt(err.to_string()))?;
        e.set_id(id.to_owned());
        Ok(e)
    }

    pub fn get<E: Entity>(&self, id: &str) -> Result<E> {
        let row: Option<(u64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT revision, enc_blob FROM entities WHERE id = ?1 AND type = ?2 AND deleted_at IS NULL",
                params![id, E::TYPE],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (rev, blob) = row.ok_or_else(|| VaultError::EntityNotFound(id.to_owned()))?;
        self.decode(id, rev, &blob)
    }

    pub fn list<E: Entity>(&self) -> Result<Vec<E>> {
        let mut st = self.conn.prepare(
            "SELECT id, revision, enc_blob FROM entities WHERE type = ?1 AND deleted_at IS NULL ORDER BY id",
        )?;
        let rows =
            st.query_map([E::TYPE], |r| Ok((r.get::<_, String>(0)?, r.get::<_, u64>(1)?, r.get::<_, Vec<u8>>(2)?)))?;
        let mut out = vec![];
        for row in rows {
            let (id, rev, blob) = row?;
            out.push(self.decode(&id, rev, &blob)?);
        }
        Ok(out)
    }

    /// Soft delete (tombstone untuk sync nanti). Isi terenkripsi dihapus.
    pub fn delete<E: Entity>(&mut self, id: &str) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE entities SET deleted_at = ?1, enc_blob = NULL, revision = revision + 1, sync_state = 'dirty'
             WHERE id = ?2 AND type = ?3 AND deleted_at IS NULL",
            params![now(), id, E::TYPE],
        )?;
        if n == 0 {
            return Err(VaultError::EntityNotFound(id.to_owned()));
        }
        Ok(())
    }

    // ---------- backup / restore (VLT-09) ----------

    /// Semua entity aktif sebagai CBOR polos (didekripsi dari envelope).
    pub fn export_payload(&self, app_version: &str) -> Result<crate::backup::Payload> {
        let mut st = self.conn.prepare(
            "SELECT id, type, revision, enc_blob FROM entities WHERE deleted_at IS NULL AND enc_blob IS NOT NULL ORDER BY type, id",
        )?;
        let rows = st.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, u64>(2)?, r.get::<_, Vec<u8>>(3)?))
        })?;
        let mut entities = vec![];
        for row in rows {
            let (id, ty, rev, blob) = row?;
            let (_, pt) =
                open_entity(|kv| (kv == self.key_version).then(|| self.vk.clone()), &self.aad(&id, &ty, rev), &blob)?;
            entities.push(crate::backup::BackupEntity { id, entity_type: ty, revision: rev, data: pt.to_vec() });
        }
        Ok(crate::backup::Payload {
            format: crate::backup::FORMAT.into(),
            version: crate::backup::VERSION,
            created_at: now(),
            app_version: app_version.into(),
            source_vault_id: self.vault_id.clone(),
            entities,
        })
    }

    pub fn export_backup(
        &self,
        app_version: &str,
        recipients: &[crate::backup::Recipient],
        scrypt_log_n: u8,
    ) -> Result<Vec<u8>> {
        crate::backup::encrypt(&self.export_payload(app_version)?, recipients, scrypt_log_n)
    }

    /// Backup otomatis lokal terenkripsi BACKUP_KEY (identitas age diturunkan dari LMK),
    /// maksimal 3 file (rotasi). Dipanggil sebelum restore.
    pub fn auto_backup(&self, app_version: &str) -> Result<PathBuf> {
        let dir = self.paths.dir.join("backups");
        std::fs::create_dir_all(&dir)?;
        let p = self.export_payload(app_version)?;
        let id = self.auto_backup_identity();
        let mut pt = zeroize::Zeroizing::new(Vec::new());
        ciborium::into_writer(&p, &mut *pt).map_err(|e| VaultError::Invalid(e.to_string()))?;
        let file = crate::backup::encrypt_to(&id.to_public(), &pt)?;
        // UUIDv7 penuh: unik dan urut waktu (rotasi menghapus yang tertua).
        let path = dir.join(format!("auto-{}.tmeow-backup", uuid::Uuid::now_v7().simple()));
        std::fs::write(&path, file)?;
        let mut all: Vec<_> = std::fs::read_dir(&dir)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("auto-")))
            .collect();
        all.sort();
        while all.len() > 3 {
            let _ = std::fs::remove_file(all.remove(0));
        }
        Ok(path)
    }

    fn auto_backup_identity(&self) -> age::x25519::Identity {
        crate::backup::identity_from_key(&derive_subkey(&self.lmk, b"termeow/v1/auto-backup"))
    }

    /// Baca backup otomatis milik vault ini.
    pub fn read_auto_backup(&self, path: &Path) -> Result<crate::backup::Payload> {
        crate::backup::decrypt_with(&std::fs::read(path)?, &self.auto_backup_identity())
    }

    /// Hapus paket snippet. `with_snippets`: snippet di dalamnya ikut dihapus;
    /// jika tidak, snippet dipindah ke "tanpa paket". Mengembalikan jumlah snippet terdampak.
    pub fn delete_snippet_package(&mut self, id: &str, with_snippets: bool) -> Result<usize> {
        self.get::<crate::SnippetPackage>(id)?;
        let inside: Vec<crate::Snippet> =
            self.list::<crate::Snippet>()?.into_iter().filter(|s| s.package.as_deref() == Some(id)).collect();
        let n = inside.len();
        for mut s in inside {
            if with_snippets {
                self.delete::<crate::Snippet>(&s.id)?;
            } else {
                s.package = None;
                self.put(s)?;
            }
        }
        self.delete::<crate::SnippetPackage>(id)?;
        Ok(n)
    }

    /// Restore isi backup. Merge: entity dari backup menimpa hanya jika id baru atau
    /// revision backup lebih tinggi. Replace: semua entity lokal dihapus dulu.
    /// Settings tidak pernah ditimpa (preferensi per perangkat). Backup otomatis
    /// kondisi sekarang dibuat lebih dulu. Mengembalikan jumlah entity yang ditulis.
    pub fn restore(&mut self, p: &crate::backup::Payload, replace: bool, app_version: &str) -> Result<usize> {
        const KNOWN: &[&str] =
            &["host", "group", "tag", "identity", "ssh_key", "known_host", "pf_rule", "snippet", "snippet_package"];
        self.auto_backup(app_version)?;
        let tx = self.conn.unchecked_transaction()?;
        if replace {
            tx.execute(
                "UPDATE entities SET deleted_at = ?1, enc_blob = NULL, revision = revision + 1, sync_state = 'dirty'
                 WHERE deleted_at IS NULL AND type <> 'settings'",
                params![now()],
            )?;
        }
        let mut n = 0;
        for e in &p.entities {
            if !KNOWN.contains(&e.entity_type.as_str()) {
                continue;
            }
            let existing: Option<(String, u64, Option<i64>)> = tx
                .query_row("SELECT type, revision, deleted_at FROM entities WHERE id = ?1", [&e.id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .optional()?;
            if let Some((ty, rev, deleted)) = &existing {
                if ty != &e.entity_type {
                    continue; // id bentrok dengan tipe lain: lewati
                }
                if !replace && deleted.is_none() && *rev >= e.revision {
                    continue;
                }
            }
            let rev = existing.as_ref().map(|(_, r, _)| (*r).max(e.revision) + 1).unwrap_or(e.revision.max(1));
            let blob = seal_entity(&self.vk, self.key_version, &self.aad(&e.id, &e.entity_type, rev), &e.data);
            let t = now();
            tx.execute(
                "INSERT INTO entities(id, type, vault_id, revision, key_version, created_at, updated_at, deleted_at, sync_state, enc_blob)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, NULL, 'dirty', ?7)
                 ON CONFLICT(id) DO UPDATE SET revision = ?4, key_version = ?5, updated_at = ?6,
                   deleted_at = NULL, sync_state = 'dirty', enc_blob = ?7",
                params![e.id, e.entity_type, self.vault_id, rev, self.key_version, t, blob],
            )?;
            n += 1;
        }
        tx.commit()?;
        Ok(n)
    }

    // ---------- helper khusus ----------

    pub fn settings(&self) -> Settings {
        self.get::<Settings>(Settings::ID).unwrap_or_default()
    }

    pub fn save_settings(&mut self, mut s: Settings) -> Result<()> {
        s.id = Settings::ID.into();
        self.put(s).map(|_| ())
    }

    pub fn known_hosts_for(&self, host: &str, port: u16) -> Result<Vec<KnownHost>> {
        let pat = KnownHost::pattern(host, port);
        Ok(self.list::<KnownHost>()?.into_iter().filter(|k| k.host_pattern == pat).collect())
    }

    /// Simpan host key yang diterima. Untuk key berubah: entri lama dengan tipe sama diganti.
    pub fn trust_host_key(&mut self, host: &str, port: u16, key_type: &str, public_key: &str, fp: &str) -> Result<()> {
        let pat = KnownHost::pattern(host, port);
        for k in self.known_hosts_for(host, port)? {
            if k.key_type == key_type {
                if k.fingerprint_sha256 == fp {
                    return Ok(());
                }
                self.delete::<KnownHost>(&k.id)?;
            }
        }
        self.put(KnownHost {
            id: String::new(),
            host_pattern: pat,
            key_type: key_type.into(),
            public_key: public_key.into(),
            fingerprint_sha256: fp.into(),
            added_at: now(),
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Group, Host, HostDefaults, Identity, Protocol};

    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(tag: &str) -> (TempDir, VaultPaths) {
        let d = std::env::temp_dir().join(format!("termeow-test-{tag}-{}", uuid::Uuid::now_v7()));
        (TempDir(d.clone()), VaultPaths::new(d))
    }
    const PW: &str = "correct horse battery";
    const P: Argon2Params = Argon2Params::TEST_ONLY;

    #[test]
    fn create_unlock_crud_roundtrip() {
        let (_t, paths) = tmp("crud");
        let (mut v, rk) = Vault::create(&paths, PW, P).unwrap();
        let gid = v
            .put(Group {
                name: "prod".into(),
                defaults: HostDefaults { username: Some("ubuntu".into()), ..Default::default() },
                ..Default::default()
            })
            .unwrap();
        let hid = v
            .put(Host {
                alias: "web-1".into(),
                address: "10.1.2.3".into(),
                group_id: Some(gid.clone()),
                password: Some("s3cret-pass".into()),
                protocol: Protocol::Ssh,
                ..Default::default()
            })
            .unwrap();
        drop(v); // lock

        let v = Vault::unlock_password(&paths, PW).unwrap();
        let h: Host = v.get(&hid).unwrap();
        assert_eq!(h.alias, "web-1");
        assert_eq!(h.password.as_ref().unwrap().expose(), "s3cret-pass");
        assert_eq!(v.list::<Host>().unwrap().len(), 1);
        assert_eq!(v.list::<Group>().unwrap()[0].id, gid);
        drop(v);

        // recovery key juga membuka
        let words = rk.words().join(" ");
        let mut v = Vault::unlock_recovery(&paths, &words).unwrap();
        v.delete::<Host>(&hid).unwrap();
        assert!(v.get::<Host>(&hid).is_err());
        assert!(v.list::<Host>().unwrap().is_empty());
    }

    #[test]
    fn wrong_credentials_and_weak_password() {
        let (_t, paths) = tmp("wrong");
        assert!(matches!(Vault::create(&paths, "short", P), Err(VaultError::WeakPassword(12))));
        let (v, _rk) = Vault::create(&paths, PW, P).unwrap();
        drop(v);
        assert!(matches!(Vault::unlock_password(&paths, "nope nope nope"), Err(VaultError::WrongPassword)));
        assert!(matches!(Vault::unlock_recovery(&paths, "abandon"), Err(VaultError::WrongRecoveryKey)));
        let other = RecoveryKey::generate().words().join(" ");
        assert!(matches!(Vault::unlock_recovery(&paths, &other), Err(VaultError::WrongRecoveryKey)));
        assert!(matches!(Vault::create(&paths, PW, P), Err(VaultError::AlreadyExists)));
    }

    #[test]
    fn no_plaintext_on_disk() {
        let (_t, paths) = tmp("plain");
        let (mut v, _rk) = Vault::create(&paths, PW, P).unwrap();
        v.put(Host {
            alias: "MEOW-MARKER-ALIAS".into(),
            address: "marker.example.internal".into(),
            password: Some("MEOW-MARKER-PW".into()),
            ..Default::default()
        })
        .unwrap();
        v.put(Identity { label: "id".into(), username: "MEOW-MARKER-USER".into(), ..Default::default() }).unwrap();
        // checkpoint WAL supaya isi ada di file utama juga
        v.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        drop(v);
        for entry in std::fs::read_dir(&paths.dir).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            for marker in ["MEOW-MARKER", "marker.example", "SQLite format 3", PW] {
                assert!(!bytes.windows(marker.len()).any(|w| w == marker.as_bytes()), "plaintext {marker} bocor");
            }
        }
    }

    #[test]
    fn change_password_and_regenerate_recovery() {
        let (_t, paths) = tmp("chpw");
        let (mut v, rk) = Vault::create(&paths, PW, P).unwrap();
        v.put(Host { alias: "a".into(), address: "a".into(), ..Default::default() }).unwrap();
        assert!(v.change_password("bad bad bad bad", "new password 123", P).is_err());
        v.change_password(PW, "new password 123", P).unwrap();
        let rk2 = v.regenerate_recovery("new password 123").unwrap();
        drop(v);
        assert!(Vault::unlock_password(&paths, PW).is_err());
        assert_eq!(Vault::unlock_password(&paths, "new password 123").unwrap().list::<Host>().unwrap().len(), 1);
        assert!(Vault::unlock_recovery(&paths, &rk.words().join(" ")).is_err());
        assert!(Vault::unlock_recovery(&paths, &rk2.words().join(" ")).is_ok());
    }

    #[test]
    fn recovery_then_reset_password() {
        let (_t, paths) = tmp("rst");
        let (mut v, rk) = Vault::create(&paths, PW, P).unwrap();
        assert!(v.reset_password_after_recovery("brand new password", P).is_err());
        drop(v);
        let mut v = Vault::unlock_recovery(&paths, &rk.words().join(" ")).unwrap();
        assert!(matches!(v.reset_password_after_recovery("short", P), Err(VaultError::WeakPassword(_))));
        v.reset_password_after_recovery("brand new password", P).unwrap();
        assert!(v.reset_password_after_recovery("again again again", P).is_err());
        drop(v);
        assert!(Vault::unlock_password(&paths, PW).is_err());
        assert!(Vault::unlock_password(&paths, "brand new password").is_ok());
    }

    #[test]
    fn standard_mode_auto_unlock_and_switch() {
        use crate::secret_store::{MemoryStore, NoStore};
        let (_t, paths) = tmp("std");
        let store = MemoryStore::default();
        assert!(Vault::create_with(&paths, PW, P, SecurityMode::Standard, None).is_err());
        assert!(Vault::create_with(&paths, PW, P, SecurityMode::Standard, Some(&NoStore)).is_err());
        // gagal di atas tidak boleh meninggalkan keyslots
        assert!(!paths.keyslots().exists());
        let (mut v, _rk) = Vault::create_with(&paths, PW, P, SecurityMode::Standard, Some(&store)).unwrap();
        v.put(Host { alias: "a".into(), address: "a".into(), ..Default::default() }).unwrap();
        drop(v);
        assert_eq!(Vault::stored_mode(&paths).unwrap(), SecurityMode::Standard);
        let mut v = Vault::unlock_os(&paths, &store).unwrap();
        assert_eq!(v.list::<Host>().unwrap().len(), 1);
        // password tetap jalur cadangan
        assert!(Vault::unlock_password(&paths, PW).is_ok());
        // ke Protected: butuh password, entri store dihapus, unlock_os gagal
        assert!(v.set_mode("salah salah salah", SecurityMode::Protected, &store).is_err());
        v.set_mode(PW, SecurityMode::Protected, &store).unwrap();
        drop(v);
        assert_eq!(Vault::stored_mode(&paths).unwrap(), SecurityMode::Protected);
        assert!(matches!(Vault::unlock_os(&paths, &store), Err(VaultError::NoOsSlot)));
        // kembali ke Standard
        let mut v = Vault::unlock_password(&paths, PW).unwrap();
        v.set_mode(PW, SecurityMode::Standard, &store).unwrap();
        drop(v);
        assert!(Vault::unlock_os(&paths, &store).is_ok());
        // entri store hilang (reinstall OS) -> error jelas, password masih bisa
        let empty = MemoryStore::default();
        assert!(matches!(Vault::unlock_os(&paths, &empty), Err(VaultError::SecretStore(_))));
        assert!(Vault::unlock_password(&paths, PW).is_ok());
    }

    #[test]
    fn backup_roundtrip_merge_replace_and_auto_backup() {
        use crate::backup::{decrypt, Recipient, Secret};
        let (_t, paths) = tmp("bk");
        let (mut v, rk) = Vault::create(&paths, PW, P).unwrap();
        let a = v.put(Host { alias: "a".into(), address: "a".into(), ..Default::default() }).unwrap();
        v.put(Host {
            alias: "b".into(),
            address: "b".into(),
            password: Some(termeow_crypto::SecretString::new("rahasia-b")),
            ..Default::default()
        })
        .unwrap();
        let pkg = v.put(crate::SnippetPackage { name: "ops".into(), ..Default::default() }).unwrap();
        v.put(crate::Snippet { name: "up".into(), script: "uptime".into(), package: Some(pkg), ..Default::default() })
            .unwrap();
        let mut s = v.settings();
        s.font_size = 20;
        v.save_settings(s).unwrap();

        let by_pw = v.export_backup("t", &[Recipient::Password("password backup kuat")], 10).unwrap();
        let by_rk = v.export_backup("t", &[Recipient::RecoveryKey(&rk)], 10).unwrap();
        assert!(!String::from_utf8_lossy(&by_pw).contains("rahasia-b"));
        let p = decrypt(&by_pw, Secret::Password("password backup kuat")).unwrap();
        assert_eq!(decrypt(&by_rk, Secret::RecoveryKey(&rk)).unwrap().entities.len(), p.entities.len());
        let pv = p.preview();
        assert!(pv.counts.contains(&("host".into(), 2)) && pv.counts.contains(&("snippet".into(), 1)));
        assert!(pv.counts.contains(&("snippet_package".into(), 1)));

        // restore ke vault LAIN (LMK berbeda): password host ikut kembali
        let (_t2, paths2) = tmp("bk2");
        let (mut v2, _) = Vault::create(&paths2, PW, P).unwrap();
        v2.put(Host { alias: "lokal".into(), address: "l".into(), ..Default::default() }).unwrap();
        let mut s2 = v2.settings();
        s2.font_size = 11;
        v2.save_settings(s2).unwrap();
        assert_eq!(v2.restore(&p, false, "t").unwrap(), 4, "settings tidak direstore");
        let hosts = v2.list::<Host>().unwrap();
        assert_eq!(hosts.len(), 3, "merge mempertahankan host lokal");
        let b = hosts.iter().find(|h| h.alias == "b").unwrap();
        assert_eq!(b.password.as_ref().unwrap().expose(), "rahasia-b");
        assert_eq!(v2.settings().font_size, 11);

        // merge lagi: tidak ada yang berubah karena revisi lokal sudah >= backup
        assert_eq!(v2.restore(&p, false, "t").unwrap(), 0);
        // ubah lokal lalu replace -> host lokal hilang, data kembali ke isi backup
        let mut ha = v2.get::<Host>(&a).unwrap();
        ha.alias = "a-diubah".into();
        v2.put(ha).unwrap();
        assert_eq!(v2.restore(&p, true, "t").unwrap(), 4);
        let mut names: Vec<_> = v2.list::<Host>().unwrap().into_iter().map(|h| h.alias).collect();
        names.sort();
        assert_eq!(names, ["a", "b"]);

        // backup otomatis dibuat sebelum setiap restore, dirotasi maks 3, bisa dibaca
        for _ in 0..3 {
            v2.restore(&p, false, "t").unwrap();
        }
        let dir = paths2.dir.join("backups");
        let autos: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
        assert_eq!(autos.len(), 3);
        let latest = autos.iter().max().unwrap();
        let ap = v2.read_auto_backup(latest).unwrap();
        assert!(ap.entities.iter().any(|e| e.entity_type == "host"));
        // vault lain tidak bisa membaca backup otomatis vault ini
        assert!(v.read_auto_backup(latest).is_err());
    }

    #[test]
    fn snippet_package_delete_moves_or_removes() {
        let (_t, paths) = tmp("sp");
        let (mut v, _) = Vault::create(&paths, PW, P).unwrap();
        let ops = v.put(crate::SnippetPackage { name: "ops".into(), ..Default::default() }).unwrap();
        let db = v.put(crate::SnippetPackage { name: "db".into(), ..Default::default() }).unwrap();
        let sn = |v: &mut Vault, name: &str, pkg: &str| {
            v.put(crate::Snippet {
                name: name.into(),
                script: "true".into(),
                package: Some(pkg.into()),
                ..Default::default()
            })
            .unwrap()
        };
        sn(&mut v, "a", &ops);
        sn(&mut v, "b", &ops);
        sn(&mut v, "c", &db);
        v.put(crate::Snippet { name: "lepas".into(), script: "true".into(), ..Default::default() }).unwrap();

        assert_eq!(v.delete_snippet_package(&ops, false).unwrap(), 2);
        let all = v.list::<crate::Snippet>().unwrap();
        assert_eq!(all.len(), 4, "snippet tidak ikut terhapus");
        assert_eq!(all.iter().filter(|s| s.package.is_none()).count(), 3);
        assert!(v.get::<crate::SnippetPackage>(&ops).is_err());

        assert_eq!(v.delete_snippet_package(&db, true).unwrap(), 1);
        let names: Vec<_> = v.list::<crate::Snippet>().unwrap().into_iter().map(|s| s.name).collect();
        assert!(!names.contains(&"c".to_string()) && names.len() == 3);
        assert!(v.list::<crate::SnippetPackage>().unwrap().is_empty());
        assert!(v.delete_snippet_package(&db, false).is_err(), "paket yang sudah dihapus");
    }

    #[test]
    fn known_hosts_trust_and_replace() {
        let (_t, paths) = tmp("kh");
        let (mut v, _) = Vault::create(&paths, PW, P).unwrap();
        v.trust_host_key("Example.org", 22, "ssh-ed25519", "AAAA1", "SHA256:one").unwrap();
        v.trust_host_key("example.org", 22, "ssh-ed25519", "AAAA1", "SHA256:one").unwrap();
        assert_eq!(v.known_hosts_for("example.org", 22).unwrap().len(), 1);
        assert!(v.known_hosts_for("example.org", 2222).unwrap().is_empty());
        v.trust_host_key("example.org", 22, "ssh-ed25519", "AAAA2", "SHA256:two").unwrap();
        let k = v.known_hosts_for("example.org", 22).unwrap();
        assert_eq!(k.len(), 1);
        assert_eq!(k[0].fingerprint_sha256, "SHA256:two");
    }

    #[test]
    fn entity_type_confusion_rejected() {
        let (_t, paths) = tmp("conf");
        let (mut v, _) = Vault::create(&paths, PW, P).unwrap();
        let id = v.put(Host { alias: "a".into(), address: "a".into(), ..Default::default() }).unwrap();
        assert!(v.put(Group { id: id.clone(), name: "g".into(), ..Default::default() }).is_err());
        assert!(v.get::<Group>(&id).is_err());
        // swap blob antar entity terdeteksi (AAD mengikat id)
        let id2 = v.put(Host { alias: "b".into(), address: "b".into(), ..Default::default() }).unwrap();
        v.conn
            .execute(
                "UPDATE entities SET enc_blob = (SELECT enc_blob FROM entities WHERE id = ?1) WHERE id = ?2",
                params![id, id2],
            )
            .unwrap();
        assert!(matches!(v.get::<Host>(&id2), Err(VaultError::Crypto(_))));
    }

    #[test]
    fn settings_default_and_update() {
        let (_t, paths) = tmp("set");
        let (mut v, _) = Vault::create(&paths, PW, P).unwrap();
        assert_eq!(v.settings(), Settings::default());
        let mut s = v.settings();
        s.font_size = 16;
        v.save_settings(s).unwrap();
        assert_eq!(v.settings().font_size, 16);
    }
}
