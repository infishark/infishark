//! Endpoint-bound tokens: never printed; terminal-only secrets, private Unix
//! files, Windows DPAPI.
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use clap::Subcommand;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::ctf_http::{MAX_RESPONSE, USER_AGENT as UA};
use crate::{ctf, ctf_http, ui};
const MAX_STORE: u64 = 16 * 1024;
const STARTUP_DEADLINE: Duration = Duration::from_millis(1500);

#[derive(Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub id: String,
    pub email: String,
    pub username: String,
    pub created_at: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    token: String,
    token_type: String,
    expires_at: i64,
    #[serde(deserialize_with = "ctf::deserialize_object")]
    account: Account,
}
// Deliberately no Debug: neither JSON output nor diagnostics expose bearer
// secrets.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    version: u32,
    endpoint: String,
    token: String,
    expires_at: i64,
    #[serde(deserialize_with = "ctf::deserialize_object")]
    account: Account,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn shaped(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn validate_account(account: &Account) -> Result<()> {
    ensure!(
        shaped(&account.id, "acct_")
            && account.created_at > 0
            && (3..=24).contains(&account.username.len())
            && account
                .username
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && account.email.len() <= 254
            && account.email.is_ascii()
            && account.email.contains('@')
            && !account.email.chars().any(char::is_control),
        "invalid account response"
    );
    Ok(())
}

pub(crate) fn normalize_endpoint(raw: &str) -> Result<String> {
    let url = Url::parse(raw.trim()).context("invalid CTF API URL")?;
    let loopback = matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
        || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback());
    ensure!(
        (url.scheme() == "https" || url.scheme() == "http" && loopback)
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "CTF API requires HTTPS (HTTP is allowed only on literal loopback), without URL credentials, query or fragment"
    );
    Ok(url.as_str().trim_end_matches('/').to_string())
}
fn endpoint(explicit: Option<&str>) -> Result<String> {
    let raw = ctf::pick(
        explicit.map(str::to_owned),
        &["INFISHARK_CTF_URL", "CTF_URL"],
    )
    .unwrap_or_else(|| ctf::DEFAULT_URL.into());
    normalize_endpoint(&raw)
}

struct Store {
    directory: PathBuf,
}
impl Store {
    fn locate() -> Result<Self> {
        #[cfg(windows)]
        let base = std::env::var_os("APPDATA").map(PathBuf::from);
        #[cfg(not(windows))]
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|s| PathBuf::from(s).join(".config")));
        let base = base.context("cannot find account config directory")?;
        ensure!(
            base.is_absolute(),
            "account config directory must be absolute"
        );
        Ok(Self {
            directory: base.join("infishark").join("ctf"),
        })
    }
    fn path(&self) -> PathBuf {
        self.directory.join("account.json")
    }
    fn check_directory(&self) -> Result<bool> {
        match fs::symlink_metadata(&self.directory) {
            Ok(meta) => {
                check_private(&meta, true)?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e).context("inspect account directory"),
        }
    }
    fn load(&self) -> Result<Option<Credential>> {
        if !self.check_directory()? {
            return Ok(None);
        }
        let path = self.path();
        match fs::symlink_metadata(&path) {
            Ok(meta) => check_private(&meta, false)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).context("inspect account credential"),
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let file = options.open(path).context("open account credential")?;
        check_private(&file.metadata()?, false)?;
        let mut bytes = Vec::new();
        file.take(MAX_STORE + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= MAX_STORE,
            "account credential is too large"
        );
        let bytes = unprotect(bytes)?;
        let ctf::JsonObject(credential) =
            serde_json::from_slice::<ctf::JsonObject<Credential>>(&bytes).map_err(|_| {
                anyhow::anyhow!("invalid stored account credential; use ctf account logout --local")
            })?;
        ensure!(
            credential.version == 1
                && shaped(&credential.token, "ctf_")
                && credential.expires_at > 0
                && normalize_endpoint(&credential.endpoint)? == credential.endpoint,
            "invalid stored account credential"
        );
        validate_account(&credential.account)?;
        Ok(Some(credential))
    }
    fn save(&self, credential: &Credential) -> Result<()> {
        if !self.check_directory()? {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(&self.directory)
                .context("create private account directory")?;
        }
        self.check_directory()?;
        if let Ok(meta) = fs::symlink_metadata(self.path()) {
            check_private(&meta, false)?;
        }
        let data = protect(serde_json::to_vec(credential)?)?;
        let mut random = [0; 16];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let temporary = self.directory.join(format!(
            ".account-{}.tmp",
            infishark::hex::encode_lower(&random)
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let mut file = options
            .open(&temporary)
            .context("create private credential file")?;
        let result = (|| -> Result<()> {
            file.write_all(&data)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, self.path()).context("save account credential")?;
            Ok(())
        })();
        // Only this call's create_new temporary file is ever cleaned up.
        if temporary.exists() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
    fn clear(&self) -> Result<()> {
        if !self.check_directory()? {
            return Ok(());
        }
        let path = self.path();
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                check_private(&meta, false)?;
                fs::remove_file(path).context("remove account credential")
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).context("inspect account credential"),
        }
    }
}
fn check_private(meta: &fs::Metadata, directory: bool) -> Result<()> {
    ensure!(
        !meta.file_type().is_symlink()
            && if directory {
                meta.is_dir()
            } else {
                meta.is_file()
            },
        "unsafe account credential path (symlink or wrong file type)"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        ensure!(
            meta.uid() == unsafe { libc::geteuid() } && meta.permissions().mode() & 0o077 == 0,
            "account storage must be owned by you and private (directory 0700, file 0600)"
        );
    }
    Ok(())
}
#[cfg(unix)]
fn protect(bytes: Vec<u8>) -> Result<Vec<u8>> {
    Ok(bytes)
}
#[cfg(unix)]
fn unprotect(bytes: Vec<u8>) -> Result<Vec<u8>> {
    Ok(bytes)
}
#[cfg(windows)]
fn protect(bytes: Vec<u8>) -> Result<Vec<u8>> {
    dpapi(bytes, true)
}
#[cfg(windows)]
fn unprotect(bytes: Vec<u8>) -> Result<Vec<u8>> {
    dpapi(bytes, false)
}
#[cfg(windows)]
fn dpapi(mut bytes: Vec<u8>, encrypt: bool) -> Result<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len().try_into()?,
        pbData: bytes.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // User-scoped DPAPI, never CRYPTPROTECT_LOCAL_MACHINE or interactive OS
    // prompts.
    let ok = unsafe {
        if encrypt {
            CryptProtectData(
                &input,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    ensure!(ok != 0, "Windows account credential protection failed");
    let result =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        windows_sys::Win32::Foundation::LocalFree(output.pbData.cast());
    }
    Ok(result)
}
#[cfg(not(any(unix, windows)))]
fn protect(_: Vec<u8>) -> Result<Vec<u8>> {
    bail!("secure account storage is unsupported on this platform")
}
#[cfg(not(any(unix, windows)))]
fn unprotect(_: Vec<u8>) -> Result<Vec<u8>> {
    bail!("secure account storage is unsupported on this platform")
}

fn bound<'a>(credential: &'a Credential, endpoint: &str) -> Result<&'a Credential> {
    ensure!(
        credential.endpoint == endpoint,
        "stored account belongs to a different CTF API; log in explicitly at this URL"
    );
    Ok(credential)
}
pub(crate) fn credential(endpoint: &str, explicit: Option<String>) -> Result<String> {
    // Explicit overrides are intentional; stored tokens never follow a URL
    // override.
    if let Some(token) = explicit {
        return Ok(token);
    }
    let profile = Store::locate()?.load()?.context(
        "log in first with infishark ctf account login <email> (or supply a per-user token)",
    )?;
    let profile = bound(&profile, endpoint)?;
    ensure!(
        profile.expires_at > now(),
        "stored CTF token expired; run infishark ctf account login <email>"
    );
    Ok(profile.token.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn profile() -> Credential {
        Credential {
            version: 1,
            endpoint: "https://ctf.infishark.com".into(),
            token: format!("ctf_{}", "a".repeat(64)),
            expires_at: now() + 3600,
            account: Account {
                id: format!("acct_{}", "b".repeat(64)),
                email: "alice@example.com".into(),
                username: "alice".into(),
                created_at: 1,
            },
        }
    }
    struct Temp(Store);
    impl Temp {
        fn new() -> Self {
            let mut nonce = [0; 16];
            rand::rngs::OsRng.fill_bytes(&mut nonce);
            Self(Store {
                directory: std::env::temp_dir().join(format!(
                    "infishark-account-test-{}",
                    infishark::hex::encode_lower(&nonce)
                )),
            })
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0.directory);
        }
    }

    #[test]
    fn endpoint_validation_is_canonical_and_fail_closed() {
        assert_eq!(
            normalize_endpoint(" HTTPS://CTF.INFISHARK.COM:443/ ").unwrap(),
            "https://ctf.infishark.com"
        );
        assert!(normalize_endpoint("http://127.0.0.1:9999").is_ok());
        assert!(normalize_endpoint("http://[::1]:9999").is_ok());
        for url in [
            "",
            "http://ctf.infishark.com",
            "http://localhost:9999",
            "https://u:p@example.com",
            "https://example.com?token=x",
            "https://example.com#x",
            "file:///tmp/server",
        ] {
            assert!(normalize_endpoint(url).is_err());
        }
    }
    #[test]
    fn stored_token_cannot_follow_another_origin_port_or_path() {
        let p = profile();
        assert!(bound(&p, &p.endpoint).is_ok());
        for endpoint in [
            "https://evil.example",
            "https://ctf.infishark.com:8443",
            "https://ctf.infishark.com/other",
            "http://127.0.0.1:9999",
        ] {
            assert!(bound(&p, endpoint).is_err());
        }
    }
    #[test]
    fn store_roundtrip_private_atomic_replacement_and_clear() {
        let t = Temp::new();
        assert!(t.0.load().unwrap().is_none());
        let mut p = profile();
        t.0.save(&p).unwrap();
        assert_eq!(t.0.load().unwrap().unwrap().token, p.token);
        p.token = format!("ctf_{}", "c".repeat(64));
        t.0.save(&p).unwrap();
        assert_eq!(t.0.load().unwrap().unwrap().token, p.token);
        assert_eq!(fs::read_dir(&t.0.directory).unwrap().count(), 1);
        t.0.clear().unwrap();
        t.0.clear().unwrap();
        assert!(t.0.load().unwrap().is_none());
    }
    #[cfg(unix)]
    #[test]
    fn refuses_symlinks_and_broad_directory_or_file_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let t = Temp::new();
        t.0.save(&profile()).unwrap();
        fs::set_permissions(t.0.path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(t.0.load().is_err());
        assert!(t.0.save(&profile()).is_err());
        fs::set_permissions(t.0.path(), fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&t.0.directory, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(t.0.load().is_err());
        assert!(t.0.save(&profile()).is_err());
        fs::set_permissions(&t.0.directory, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_file(t.0.path()).unwrap();
        let elsewhere = Temp::new();
        elsewhere.0.save(&profile()).unwrap();
        symlink(elsewhere.0.path(), t.0.path()).unwrap();
        assert!(t.0.load().is_err());
        assert!(t.0.save(&profile()).is_err());
        assert!(t.0.clear().is_err());
        fs::remove_file(t.0.path()).unwrap();
        fs::remove_dir(&t.0.directory).unwrap();
        symlink(&elsewhere.0.directory, &t.0.directory).unwrap();
        assert!(t.0.load().is_err());
        assert!(t.0.save(&profile()).is_err());
        fs::remove_file(&t.0.directory).unwrap();
    }
    #[test]
    fn store_rejects_duplicate_unknown_array_invalid_and_oversized_data() {
        let t = Temp::new();
        t.0.save(&profile()).unwrap();
        for data in [
            b"[]".to_vec(),
            b"{\"version\":1,\"version\":1}".to_vec(),
            vec![b'x'; MAX_STORE as usize + 1],
        ] {
            fs::write(t.0.path(), protect(data).unwrap()).unwrap();
            assert!(t.0.load().is_err());
        }
        let mut value = serde_json::to_value(profile()).unwrap();
        value["extra"] = true.into();
        fs::write(
            t.0.path(),
            protect(serde_json::to_vec(&value).unwrap()).unwrap(),
        )
        .unwrap();
        assert!(t.0.load().is_err());
        let mut p = profile();
        p.token = "ctfv_wrong-purpose".into();
        t.0.save(&p).unwrap();
        assert!(t.0.load().is_err());
    }
}
