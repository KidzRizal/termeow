//! Server SFTP sederhana di atas folder lokal (KHUSUS uji/dev, bukan produksi).
//! Path virtual "/" dipetakan ke `root`. chmod dan symlink diemulasikan di memori
//! (Windows tidak punya mode Unix; symlink butuh hak admin).

use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status, StatusCode, Version,
};
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

#[derive(Default)]
pub struct Shared {
    pub modes: HashMap<String, u32>,
    pub links: HashMap<String, String>,
}

pub struct FsSftp {
    root: PathBuf,
    shared: Arc<Mutex<Shared>>,
    next: u64,
    files: HashMap<String, std::fs::File>,
    dirs: HashMap<String, Option<Vec<File>>>,
}

impl FsSftp {
    pub fn new(root: PathBuf, shared: Arc<Mutex<Shared>>) -> Self {
        Self { root, shared, next: 1, files: HashMap::new(), dirs: HashMap::new() }
    }

    fn norm(p: &str) -> String {
        let mut parts: Vec<&str> = vec![];
        for c in p.split('/') {
            match c {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                c => parts.push(c),
            }
        }
        format!("/{}", parts.join("/"))
    }

    fn real(&self, p: &str) -> PathBuf {
        let n = Self::norm(p);
        let mut r = self.root.clone();
        for c in n.split('/').filter(|c| !c.is_empty()) {
            r.push(c);
        }
        r
    }

    fn attrs(&self, vpath: &str) -> Result<FileAttributes, StatusCode> {
        let v = Self::norm(vpath);
        let sh = self.shared.lock().unwrap();
        if let Some(t) = sh.links.get(&v) {
            let mut a = FileAttributes::empty();
            a.size = Some(t.len() as u64);
            a.permissions = Some(S_IFLNK | 0o777);
            return Ok(a);
        }
        let md = std::fs::metadata(self.real(&v)).map_err(io_code)?;
        let mut a = FileAttributes::empty();
        a.size = Some(md.len());
        let default = if md.is_dir() { 0o755 } else { 0o644 };
        let mode = sh.modes.get(&v).copied().unwrap_or(default);
        a.permissions = Some(if md.is_dir() { S_IFDIR } else { S_IFREG } | mode);
        a.mtime =
            md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as u32);
        Ok(a)
    }

    fn handle(&mut self) -> String {
        self.next += 1;
        format!("h{}", self.next)
    }
}

fn io_code(e: std::io::Error) -> StatusCode {
    match e.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

fn ok(id: u32) -> Status {
    Status { id, status_code: StatusCode::Ok, error_message: "Ok".into(), language_tag: "en-US".into() }
}

fn hstr(h: &SftpHandle) -> String {
    String::from_utf8_lossy(h.as_bytes()).to_string()
}

impl russh_sftp::server::Handler for FsSftp {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(&mut self, _v: u32, _e: HashMap<String, String>) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        Ok(Name { id, files: vec![File::dummy(Self::norm(&path.to_string()))] })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _a: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let p = self.real(&filename.to_string());
        let mut o = std::fs::OpenOptions::new();
        o.read(pflags.contains(OpenFlags::READ))
            .write(pflags.contains(OpenFlags::WRITE) || pflags.contains(OpenFlags::APPEND))
            .append(pflags.contains(OpenFlags::APPEND))
            .create(pflags.contains(OpenFlags::CREATE))
            .truncate(pflags.contains(OpenFlags::TRUNCATE));
        let f = o.open(p).map_err(io_code)?;
        let h = self.handle();
        self.files.insert(h.clone(), f);
        Ok(Handle { id, handle: h.into() })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        let h = hstr(&handle);
        self.files.remove(&h);
        self.dirs.remove(&h);
        Ok(ok(id))
    }

    async fn read(&mut self, id: u32, handle: SftpHandle, offset: u64, len: u32) -> Result<Data, Self::Error> {
        // khusus uji manual/smoke: perlambat download agar progress & putus koneksi bisa diamati
        if let Some(kbps) =
            std::env::var("DEV_SSHD_THROTTLE_KBPS").ok().and_then(|v| v.parse::<u64>().ok()).filter(|v| *v > 0)
        {
            let ms = (len.min(256 * 1024) as u64) * 1000 / (kbps * 1024);
            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
        }
        let f = self.files.get_mut(&hstr(&handle)).ok_or(StatusCode::Failure)?;
        f.seek(SeekFrom::Start(offset)).map_err(io_code)?;
        let mut buf = vec![0u8; len.min(256 * 1024) as usize];
        let n = f.read(&mut buf).map_err(io_code)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(&mut self, id: u32, handle: SftpHandle, offset: u64, data: Vec<u8>) -> Result<Status, Self::Error> {
        let f = self.files.get_mut(&hstr(&handle)).ok_or(StatusCode::Failure)?;
        f.seek(SeekFrom::Start(offset)).map_err(io_code)?;
        f.write_all(&data).map_err(io_code)?;
        Ok(ok(id))
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        Ok(Attrs { id, attrs: self.attrs(&path.to_string())? })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let v = Self::norm(&path.to_string());
        let target = self.shared.lock().unwrap().links.get(&v).cloned();
        let p = match target {
            Some(t) if t.starts_with('/') => t,
            Some(t) => format!("{}/{}", v.rsplit_once('/').map(|x| x.0).unwrap_or(""), t),
            None => v,
        };
        Ok(Attrs { id, attrs: self.attrs(&p)? })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let f = self.files.get(&hstr(&handle)).ok_or(StatusCode::Failure)?;
        let md = f.metadata().map_err(io_code)?;
        let mut a = FileAttributes::empty();
        a.size = Some(md.len());
        a.permissions = Some(S_IFREG | 0o644);
        Ok(Attrs { id, attrs: a })
    }

    async fn setstat(&mut self, id: u32, path: SftpString, attrs: FileAttributes) -> Result<Status, Self::Error> {
        let v = Self::norm(&path.to_string());
        self.attrs(&v)?;
        if let Some(m) = attrs.permissions {
            self.shared.lock().unwrap().modes.insert(v, m & 0o7777);
        }
        Ok(ok(id))
    }

    async fn fsetstat(&mut self, id: u32, _h: SftpHandle, _a: FileAttributes) -> Result<Status, Self::Error> {
        Ok(ok(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let v = Self::norm(&path.to_string());
        let rd = std::fs::read_dir(self.real(&v)).map_err(io_code)?;
        let mut files = vec![];
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let child = if v == "/" { format!("/{name}") } else { format!("{v}/{name}") };
            if let Ok(a) = self.attrs(&child) {
                files.push(File::new(name, a));
            }
        }
        let prefix = if v == "/" { "/".to_string() } else { format!("{v}/") };
        let links: Vec<String> = self
            .shared
            .lock()
            .unwrap()
            .links
            .keys()
            .filter(|k| k.starts_with(&prefix) && !k[prefix.len()..].contains('/'))
            .cloned()
            .collect();
        for l in links {
            let a = self.attrs(&l)?;
            files.push(File::new(l[prefix.len()..].to_string(), a));
        }
        let h = self.handle();
        self.dirs.insert(h.clone(), Some(files));
        Ok(Handle { id, handle: h.into() })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        match self.dirs.get_mut(&hstr(&handle)).and_then(|d| d.take()) {
            Some(files) if !files.is_empty() => Ok(Name { id, files }),
            _ => Err(StatusCode::Eof),
        }
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        let v = Self::norm(&filename.to_string());
        if self.shared.lock().unwrap().links.remove(&v).is_some() {
            return Ok(ok(id));
        }
        std::fs::remove_file(self.real(&v)).map_err(io_code)?;
        Ok(ok(id))
    }

    async fn mkdir(&mut self, id: u32, path: SftpString, _a: FileAttributes) -> Result<Status, Self::Error> {
        std::fs::create_dir(self.real(&path.to_string())).map_err(io_code)?;
        Ok(ok(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        std::fs::remove_dir(self.real(&path.to_string())).map_err(io_code)?;
        Ok(ok(id))
    }

    async fn rename(&mut self, id: u32, oldpath: SftpString, newpath: SftpString) -> Result<Status, Self::Error> {
        std::fs::rename(self.real(&oldpath.to_string()), self.real(&newpath.to_string())).map_err(io_code)?;
        Ok(ok(id))
    }

    async fn readlink(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let v = Self::norm(&path.to_string());
        let t = self.shared.lock().unwrap().links.get(&v).cloned().ok_or(StatusCode::NoSuchFile)?;
        Ok(Name { id, files: vec![File::dummy(t)] })
    }

    async fn symlink(&mut self, id: u32, linkpath: SftpString, targetpath: SftpString) -> Result<Status, Self::Error> {
        let v = Self::norm(&linkpath.to_string());
        if self.real(&v).exists() {
            return Err(StatusCode::Failure);
        }
        self.shared.lock().unwrap().links.insert(v, targetpath.to_string());
        Ok(ok(id))
    }
}
