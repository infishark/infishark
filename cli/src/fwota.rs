//! Signed OTA fetch from firmware.infishark.com (UA "BLEShark Nano").

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use hmac::{Hmac, Mac};
use infishark::hex;
use infishark::paths;
use sha2::{Digest, Sha256};

pub const API_BASE: &str = "https://firmware.infishark.com/api";
const UA: &str = "BLEShark Nano";

type HmacSha256 = Hmac<Sha256>;

const SIG_SEED: &[u8] = b"d0d1b164131df4509658c68f3c2b414f";
const SERIAL_SEED: &[u8] = b"cfef5656aab3c0743051a5291e2bd01b";
const CHECKSUM_KEY: &[u8] = b"Ch3cksumBL3Sh4rk";

fn hmac_sha256(msg: &[u8], key: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

pub fn signature_from_efuse(efuse: &[u8; 6]) -> [u8; 32] {
    let efuse_hex = hex::encode_lower(efuse);
    let hmac_key = hmac_sha256(efuse_hex.as_bytes(), SIG_SEED);
    let hmac_key_hex = hex::encode_lower(&hmac_key);
    hmac_sha256(efuse_hex.as_bytes(), hmac_key_hex.as_bytes())
}

pub fn device_signature(id: &infishark::DeviceFw) -> [u8; 32] {
    id.signature
        .unwrap_or_else(|| signature_from_efuse(&id.efuse))
}

fn base36(mut v: u64) -> String {
    const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if v == 0 {
        return "0".into();
    }
    let mut tmp = Vec::new();
    while v > 0 {
        tmp.push(CHARS[(v % 36) as usize]);
        v /= 36;
    }
    tmp.reverse();
    String::from_utf8(tmp).unwrap()
}

pub fn serial_from_efuse(efuse: &[u8; 6]) -> String {
    let efuse_hex = hex::encode_lower(efuse);
    let hmac = hmac_sha256(efuse_hex.as_bytes(), SERIAL_SEED);
    let mut salt = 0u64;
    for b in &hmac[..8] {
        salt = (salt << 8) | u64::from(*b);
    }
    let mut id = 0u64;
    for b in efuse {
        id = (id << 8) | u64::from(*b);
    }
    format!("BLS-N-{}", base36(id ^ salt))
}

/// OTA API wants the manufacturing serial, not a CTF-mode label.
pub fn stock_ident(mut id: infishark::DeviceFw) -> infishark::DeviceFw {
    if id.mode == "ctf" || id.serial.starts_with("CTF-") {
        id.serial = serial_from_efuse(&id.efuse);
        id.signature = Some(signature_from_efuse(&id.efuse));
    }
    id
}

fn checksum_sig(kind: &str, tag: &str) -> String {
    let mut msg = Vec::with_capacity(kind.len() + 1 + tag.len());
    msg.extend_from_slice(kind.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(tag.as_bytes());
    hex::encode_lower(&hmac_sha256(&msg, CHECKSUM_KEY))
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout(Duration::from_secs(180))
        .build()
}

fn get(url: &str) -> Result<ureq::Response> {
    agent()
        .get(url)
        .set("User-Agent", UA)
        .call()
        .with_context(|| format!("GET {url}"))
}

fn get_text(url: &str) -> Result<String> {
    let body = get(url)?.into_string().context("reading response")?;
    Ok(body.trim().to_string())
}

pub fn with_v(tag: &str) -> String {
    let t = tag.trim().trim_start_matches(['v', 'V']);
    format!("v{t}")
}

pub fn latest_tag(kind: &str) -> Result<String> {
    let url = format!("{API_BASE}/version?type={kind}");
    let tag = get_text(&url)?;
    if tag.is_empty() {
        bail!("empty firmware tag from {url}");
    }
    Ok(with_v(&tag))
}

#[derive(Debug, Clone)]
pub struct Release {
    pub tag: String,
    pub released: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ChannelVersions {
    pub latest: Option<String>,
    pub versions: Vec<Release>,
}

pub fn list_versions(kind: &str) -> Result<ChannelVersions> {
    let url = format!("{API_BASE}/versions?type={kind}");
    let v: serde_json::Value = serde_json::from_str(&get_text(&url)?).context("versions JSON")?;
    Ok(parse_channel(&v))
}

pub fn list_catalog() -> Result<BTreeMap<String, ChannelVersions>> {
    let url = format!("{API_BASE}/versions");
    parse_catalog_body(&get_text(&url)?)
}

fn parse_channel(v: &serde_json::Value) -> ChannelVersions {
    let latest = v
        .get("latest")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(with_v);
    let versions = v
        .get("versions")
        .and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|row| {
                    let tag = with_v(row.get("tag")?.as_str()?);
                    let released = row
                        .get("released")
                        .and_then(|x| x.as_str())
                        .map(str::to_string);
                    Some(Release { tag, released })
                })
                .collect()
        })
        .unwrap_or_default();
    ChannelVersions { latest, versions }
}

fn parse_catalog_body(body: &str) -> Result<BTreeMap<String, ChannelVersions>> {
    let v: serde_json::Value = serde_json::from_str(body).context("versions JSON")?;
    let mut out = BTreeMap::new();
    if let Some(ch) = v.get("channels").and_then(|x| x.as_object()) {
        for (k, val) in ch {
            out.insert(k.clone(), parse_channel(val));
        }
    } else if v.get("versions").is_some() {
        let kind = v
            .get("type")
            .and_then(|x| x.as_str())
            .unwrap_or("main")
            .to_string();
        out.insert(kind, parse_channel(&v));
    } else {
        bail!("versions API did not return a catalog");
    }
    Ok(out)
}

pub fn known_tag(kind: &str, tag: &str) -> Result<bool> {
    match list_versions(kind) {
        Ok(ch) => Ok(ch.versions.iter().any(|r| infishark::fw::same(&r.tag, tag))),
        // Setup changelogs are not published on /api/changelog.
        Err(_) if kind == "setup" => Ok(true),
        Err(_) => changelog_exists(tag),
    }
}

fn changelog_exists(tag: &str) -> Result<bool> {
    let url = format!("{API_BASE}/changelog?version={tag}");
    match agent().get(&url).set("User-Agent", UA).call() {
        Ok(_) => Ok(true),
        Err(ureq::Error::Status(404, _)) => Ok(false),
        Err(e) => Err(e).context(format!("GET {url}")),
    }
}

pub fn expected_checksum(serial: &str, kind: &str, tag: &str) -> Result<String> {
    let sig = checksum_sig(kind, tag);
    let url = format!("{API_BASE}/checksum?serial={serial}&type={kind}&tag={tag}&sig={sig}");
    let hash = get_text(&url)?;
    if hash.len() != 64 {
        bail!("checksum response was not a SHA-256 hex digest");
    }
    Ok(hash.to_ascii_lowercase())
}

pub struct SignedImage {
    pub url: String,
    pub sha256: Option<String>,
}

pub fn signed_image(
    serial: &str,
    signature_hex: &str,
    kind: &str,
    tag: &str,
) -> Result<SignedImage> {
    let url =
        format!("{API_BASE}/ota?serial={serial}&type={kind}&signature={signature_hex}&fw={tag}");
    parse_signed_body(&get_text(&url)?)
}

fn parse_signed_body(body: &str) -> Result<SignedImage> {
    let v: serde_json::Value = serde_json::from_str(body).context("OTA JSON")?;
    let url = v
        .get("url")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow::anyhow!("OTA API did not return a url"))?;
    if !url.starts_with("https://") {
        bail!("refusing non-HTTPS firmware URL");
    }
    let sha256 = v
        .get("sha256")
        .or_else(|| v.get("hash"))
        .and_then(|x| x.as_str())
        .filter(|s| s.len() == 64)
        .map(|s| s.to_ascii_lowercase());
    Ok(SignedImage {
        url: url.to_string(),
        sha256,
    })
}

pub fn download(url: &str, dest: &Path) -> Result<u64> {
    copy_to(url, dest, None)
}

pub fn download_verified(url: &str, expected_sha256: &str, dest: &Path) -> Result<u64> {
    copy_to(url, dest, Some(expected_sha256))
}

fn copy_to(url: &str, dest: &Path, expected_sha256: Option<&str>) -> Result<u64> {
    let resp = get(url)?;
    store_download(resp.into_reader(), dest, expected_sha256)
}

struct PartialDownload {
    path: PathBuf,
    file: Option<std::fs::File>,
}

impl PartialDownload {
    fn create(dest: &Path) -> Result<Self> {
        let path = dest
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!(
                ".infishark-download-{:016x}.tmp",
                rand::random::<u64>()
            ));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("create firmware download in {}", dest.display()))?;
        Ok(Self {
            path,
            file: Some(file),
        })
    }

    fn commit(mut self, dest: &Path) -> Result<()> {
        let mut file = self.file.take().expect("uncommitted download");
        file.flush().context("flush firmware download")?;
        file.sync_all().context("sync firmware download")?;
        drop(file);
        std::fs::rename(&self.path, dest).context("commit verified firmware download")
    }
}

impl Drop for PartialDownload {
    fn drop(&mut self) {
        // Close before unlinking, including on Windows.
        self.file.take();
        let _ = std::fs::remove_file(&self.path);
    }
}

fn store_download(
    mut reader: impl Read,
    dest: &Path,
    expected_sha256: Option<&str>,
) -> Result<u64> {
    let mut hasher = expected_sha256.map(|_| Sha256::new());
    let mut partial = PartialDownload::create(dest)?;
    let file = partial.file.as_mut().expect("uncommitted download");
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        if !crate::signals::RUNNING.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(crate::signals::cancelled());
        }
        let n = reader.read(&mut buf).context("reading firmware")?;
        if n == 0 {
            break;
        }
        if let Some(h) = hasher.as_mut() {
            h.update(&buf[..n]);
        }
        file.write_all(&buf[..n])
            .with_context(|| format!("write {}", dest.display()))?;
        total += n as u64;
    }
    if let (Some(h), Some(expect)) = (hasher, expected_sha256) {
        let got = hex::encode_lower(&h.finalize());
        if got != expect.to_ascii_lowercase() {
            bail!("firmware SHA-256 mismatch (got {got})");
        }
    }
    crate::signals::ensure_running()?;
    partial.commit(dest)?;
    Ok(total)
}

pub fn cache_file(name: &str) -> Result<PathBuf> {
    let dir = paths::infishark_dir()?.join("firmware");
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let name = name.replace(['/', '\\'], "-");
    Ok(dir.join(name))
}

pub fn cache_path(kind: &str, tag: &str) -> Result<PathBuf> {
    let tag = tag.replace(['/', '\\'], "-");
    cache_file(&format!("nano-{kind}-{tag}.bin"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_download_keeps_previous_verified_image_and_removes_partial_file() {
        struct Broken(bool);
        impl Read for Broken {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0 {
                    return Err(std::io::Error::other("stream lost"));
                }
                self.0 = true;
                buf[..3].copy_from_slice(b"new");
                Ok(3)
            }
        }
        let dir = std::env::temp_dir().join(format!(
            "infishark-download-test-{:016x}",
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let dest = dir.join("firmware.bin");
        std::fs::write(&dest, b"verified old image").unwrap();
        assert!(store_download(Broken(false), &dest, None).is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), b"verified old image");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_a_complete_verified_download_replaces_the_cached_image() {
        let dir = std::env::temp_dir().join(format!(
            "infishark-download-test-{:016x}",
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let dest = dir.join("firmware.bin");
        std::fs::write(&dest, b"old image").unwrap();
        // Published SHA-256 test vector for the three-byte ASCII string "abc".
        let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(
            store_download(b"abc".as_slice(), &dest, Some(hash)).unwrap(),
            3
        );
        assert_eq!(std::fs::read(&dest).unwrap(), b"abc");
        assert!(store_download(b"bad".as_slice(), &dest, Some(hash)).is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), b"abc");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn signature_from_efuse_is_stable() {
        let a = signature_from_efuse(&[0xe0, 0x2e, 0x9e, 0x81, 0x8c, 0x58]);
        let b = signature_from_efuse(&[0xe0, 0x2e, 0x9e, 0x81, 0x8c, 0x58]);
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 32]);
        assert_eq!(checksum_sig("main", "1.1.1").len(), 64);
    }

    #[test]
    fn prefers_device_supplied_signature() {
        let mut id = infishark::DeviceFw {
            serial: "x".into(),
            version: "0.0".into(),
            mode: "main".into(),
            efuse: [0xe0, 0x2e, 0x9e, 0x81, 0x8c, 0x58],
            signature: Some([7u8; 32]),
        };
        assert_eq!(device_signature(&id), [7u8; 32]);
        id.signature = None;
        assert_eq!(device_signature(&id), signature_from_efuse(&id.efuse));
    }

    #[test]
    fn signed_ota_json_unescapes_url_and_reads_hash() {
        let img = parse_signed_body(
            r#"{"url":"https:\/\/cdn.example\/fw.bin","hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
        )
        .unwrap();
        assert_eq!(img.url, "https://cdn.example/fw.bin");
        assert_eq!(img.sha256.as_deref().unwrap().len(), 64);
    }

    #[test]
    fn signed_ota_json_rejects_http() {
        assert!(parse_signed_body(r#"{"url":"http://evil/fw.bin"}"#).is_err());
    }

    #[test]
    fn with_v_keeps_prefix() {
        assert_eq!(with_v("1.0.1"), "v1.0.1");
        assert_eq!(with_v("v1.0.1"), "v1.0.1");
        assert_eq!(with_v("V1.1.0"), "v1.1.0");
    }

    #[test]
    fn parses_versions_catalog() {
        let cat = parse_catalog_body(
            r#"{
                "channels": {
                    "main": {
                        "latest": "v1.1.0",
                        "versions": [
                            {"tag": "v1.1.0", "released": "2026-07-14T20:32:13.000Z"},
                            {"tag": "1.0.1", "released": "2026-05-04T15:05:40.000Z"}
                        ]
                    }
                }
            }"#,
        )
        .unwrap();
        let main = cat.get("main").unwrap();
        assert_eq!(main.latest.as_deref(), Some("v1.1.0"));
        assert_eq!(main.versions[0].tag, "v1.1.0");
        assert_eq!(main.versions[1].tag, "v1.0.1");
        assert_eq!(
            main.versions[0].released.as_deref().unwrap().get(..10),
            Some("2026-07-14")
        );
    }
    #[test]
    fn serial_from_efuse_matches_firmware() {
        let efuse = [0x58, 0x8C, 0x81, 0x9E, 0x2E, 0xE0];
        assert_eq!(serial_from_efuse(&efuse), "BLS-N-FK42J1WEHAS4");
    }

    #[test]
    fn stock_ident_rewrites_ctf_serial() {
        let id = infishark::DeviceFw {
            serial: "CTF-588C819E2EE0".into(),
            version: "0.0.1".into(),
            mode: "ctf".into(),
            efuse: [0x58, 0x8C, 0x81, 0x9E, 0x2E, 0xE0],
            signature: None,
        };
        let s = stock_ident(id);
        assert_eq!(s.serial, "BLS-N-FK42J1WEHAS4");
        assert_eq!(
            s.signature.unwrap(),
            signature_from_efuse(&[0x58, 0x8C, 0x81, 0x9E, 0x2E, 0xE0])
        );
    }
}
