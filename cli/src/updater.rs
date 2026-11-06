//! CLI releases from GitHub, with an independent R2 distribution fallback.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const DISTRIBUTION_REVISION: u32 = 1;
const VERSION: &str = env!("CARGO_PKG_VERSION");
const CDN: &str = "https://cdn.infishark.com";
const MANIFEST: &str = "https://cdn.infishark.com/cli/latest.txt";
const GITHUB_API: &str = "https://api.github.com/repos/infishark/infishark/releases/latest";
const GITHUB_ASSETS: &str = "https://github.com/infishark/infishark/releases/download/";
const MAX_ARCHIVE: u64 = 256 * 1024 * 1024;
const TARGETS: [&str; 5] = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
];

#[derive(Clone, Debug)]
struct Asset {
    sha256: String,
    size: u64,
}

#[derive(Debug)]
struct Manifest {
    version: String,
    revision: u32,
    assets: BTreeMap<String, Asset>,
}

fn stable_version(version: &str) -> Result<()> {
    let parts: Vec<_> = version.split('.').collect();
    ensure!(parts.len() == 3, "Invalid release version");
    for part in parts {
        ensure!(
            !part.is_empty()
                && part.bytes().all(|c| c.is_ascii_digit())
                && (part == "0" || !part.starts_with('0')),
            "Invalid release version"
        );
        part.parse::<u64>()
            .context("Release version is too large")?;
    }
    Ok(())
}

fn digest_valid(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl Manifest {
    fn parse(text: &str) -> Result<Self> {
        ensure!(
            text.len() <= 16 * 1024 && text.is_ascii(),
            "Invalid release manifest"
        );
        let mut lines = text.lines();
        ensure!(
            lines.next() == Some("infishark-cli-release 1"),
            "Unknown release manifest format"
        );
        let version = lines
            .next()
            .and_then(|s| s.strip_prefix("version "))
            .context("Missing release version")?
            .to_owned();
        stable_version(&version)?;
        let revision = lines
            .next()
            .and_then(|s| s.strip_prefix("revision "))
            .context("Missing distribution revision")?
            .parse::<u32>()?;
        ensure!(revision > 0, "Invalid distribution revision");
        let mut assets = BTreeMap::new();
        for line in lines {
            let fields: Vec<_> = line.split(' ').collect();
            ensure!(
                fields.len() == 4 && fields[0] == "asset",
                "Invalid release asset"
            );
            ensure!(
                TARGETS.contains(&fields[1]) && digest_valid(fields[2]),
                "Invalid release asset"
            );
            let size = fields[3].parse::<u64>()?;
            ensure!(
                size > 0 && size <= MAX_ARCHIVE,
                "Invalid release asset size"
            );
            ensure!(
                assets
                    .insert(
                        fields[1].to_owned(),
                        Asset {
                            sha256: fields[2].to_owned(),
                            size
                        }
                    )
                    .is_none(),
                "Duplicate release target"
            );
        }
        ensure!(
            assets.len() == TARGETS.len(),
            "Release manifest is incomplete"
        );
        Ok(Self {
            version,
            revision,
            assets,
        })
    }

    fn candidate(&self, target: &str) -> Result<Candidate> {
        let asset = self
            .assets
            .get(target)
            .context("No release for this platform")?;
        let name = archive_name(target);
        Ok(Candidate {
            version: self.version.clone(),
            revision: self.revision,
            source: "R2",
            url: format!(
                "{CDN}/cli/releases/v{}/r{}/{name}",
                self.version, self.revision
            ),
            name,
            asset: asset.clone(),
        })
    }
}

fn archive_name(target: &str) -> String {
    let extension = if target.ends_with("windows-msvc") {
        "zip"
    } else {
        "tar.gz"
    };
    format!("infishark-{target}.{extension}")
}

#[derive(Debug)]
struct Candidate {
    version: String,
    revision: u32,
    source: &'static str,
    url: String,
    name: String,
    asset: Asset,
}

impl Candidate {
    fn newer_than(&self, version: &str, revision: u32) -> Result<bool> {
        Ok(
            self_update::version::bump_is_greater(version, &self.version)?
                || (self.version == version && self.source == "R2" && self.revision > revision),
        )
    }
}

fn agent(redirects: u32) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .redirects(redirects)
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(60))
        .timeout(Duration::from_secs(180))
        .user_agent(concat!("infishark-cli/", env!("CARGO_PKG_VERSION")))
        .build()
}

fn response(url: &str, github_asset: bool) -> Result<ureq::Response> {
    ensure!(
        url.starts_with("https://"),
        "Release downloads require HTTPS"
    );
    let response = agent(if github_asset { 5 } else { 0 })
        .get(url)
        .call()
        .map_err(|_| anyhow::anyhow!("Release server could not be reached"))?;
    ensure!(
        response.status() == 200,
        "Release server did not return a file"
    );
    let final_url = url::Url::parse(response.get_url())?;
    ensure!(
        final_url.scheme() == "https",
        "Release download redirected away from HTTPS"
    );
    if github_asset {
        ensure!(
            matches!(
                final_url.host_str(),
                Some(
                    "github.com"
                        | "release-assets.githubusercontent.com"
                        | "objects.githubusercontent.com"
                )
            ),
            "Unexpected release download host"
        );
    }
    Ok(response)
}

fn fetch_text(url: &str, limit: u64, github_asset: bool) -> Result<String> {
    let response = response(url, github_asset)?;
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "Release response is too large");
    String::from_utf8(bytes).context("Release response is not UTF-8")
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<GithubAsset>,
}

#[derive(Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    size: u64,
}

fn github_candidate(target: &str) -> Result<Option<Candidate>> {
    github_release_candidate(
        &fetch_text(GITHUB_API, 2 * 1024 * 1024, false)?,
        target,
        VERSION,
        |url| fetch_text(url, 64 * 1024, true),
    )
}

fn github_release_candidate(
    text: &str,
    target: &str,
    current: &str,
    checksums: impl FnOnce(&str) -> Result<String>,
) -> Result<Option<Candidate>> {
    let release: GithubRelease = serde_json::from_str(text)?;
    ensure!(
        !release.draft && !release.prerelease,
        "GitHub returned an unpublished release"
    );
    let version = release
        .tag_name
        .strip_prefix('v')
        .context("Invalid GitHub release tag")?;
    stable_version(version)?;
    if !self_update::version::bump_is_greater(current, version)? {
        return Ok(None);
    }
    let prefix = format!("{GITHUB_ASSETS}{}/", release.tag_name);
    let name = archive_name(target);
    let find = |name: &str| -> Result<&GithubAsset> {
        let mut found = release.assets.iter().filter(|asset| asset.name == name);
        let asset = found.next().context("GitHub release is missing an asset")?;
        ensure!(
            found.next().is_none() && asset.browser_download_url == format!("{prefix}{name}"),
            "Invalid GitHub release asset"
        );
        Ok(asset)
    };
    let asset = find(&name)?;
    ensure!(
        asset.size > 0 && asset.size <= MAX_ARCHIVE,
        "Invalid release asset size"
    );
    let sums = find("SHA256SUMS")?;
    let sums = checksums(&sums.browser_download_url)?;
    let mut hashes = BTreeSet::new();
    for line in sums.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() == 2 && fields[1].trim_start_matches('*') == name {
            ensure!(digest_valid(fields[0]), "Invalid release checksum");
            hashes.insert(fields[0].to_owned());
        }
    }
    ensure!(hashes.len() == 1, "Release checksum missing or ambiguous");
    Ok(Some(Candidate {
        version: version.to_owned(),
        revision: 0,
        source: "GitHub",
        url: asset.browser_download_url.clone(),
        name,
        asset: Asset {
            sha256: hashes.into_iter().next().unwrap(),
            size: asset.size,
        },
    }))
}

struct Prepared {
    _directory: self_update::TempDir,
    executable: PathBuf,
}

fn verified_download(mut reader: impl Read, mut output: impl Write, asset: &Asset) -> Result<()> {
    let mut hash = Sha256::new();
    let mut size = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        ensure!(
            size <= asset.size,
            "Release archive exceeds its declared size"
        );
        hash.update(&buffer[..n]);
        output.write_all(&buffer[..n])?;
    }
    ensure!(size == asset.size, "Release archive size does not match");
    ensure!(
        format!("{:x}", hash.finalize()) == asset.sha256,
        "Release archive checksum does not match"
    );
    Ok(())
}

fn prepare(candidate: &Candidate, response: ureq::Response) -> Result<Prepared> {
    prepare_archive(candidate, response.into_reader())
}

fn prepare_archive(candidate: &Candidate, reader: impl Read) -> Result<Prepared> {
    let directory = self_update::TempDir::new()?;
    let archive = directory.path().join(&candidate.name);
    let mut file = File::create(&archive)?;
    verified_download(reader, &mut file, &candidate.asset)?;
    file.sync_all()?;
    drop(file);
    let name = if cfg!(windows) {
        "infishark.exe"
    } else {
        "infishark"
    };
    self_update::Extract::from_source(&archive).extract_file(directory.path(), name)?;
    let executable = directory.path().join(name);
    let metadata = fs::symlink_metadata(&executable)?;
    ensure!(
        metadata.is_file() && metadata.len() > 0,
        "Release has no regular CLI executable"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755))?;
    }
    Ok(Prepared {
        _directory: directory,
        executable,
    })
}

fn confirm(candidate: &Candidate) -> Result<()> {
    print!(
        "Install v{} from {} (distribution revision {})? [Y/n] ",
        candidate.version, candidate.source, candidate.revision
    );
    io::stdout().flush()?;
    let mut answer = String::new();
    ensure!(
        io::stdin().read_line(&mut answer)? > 0,
        "Update needs confirmation; rerun in a terminal"
    );
    ensure!(
        matches!(
            answer.trim().to_ascii_lowercase().as_str(),
            "" | "y" | "yes"
        ),
        "Update cancelled"
    );
    Ok(())
}

fn install(candidate: &Candidate, response: ureq::Response) -> Result<()> {
    confirm(candidate)?;
    println!("Downloading and verifying {}...", candidate.name);
    let prepared = prepare(candidate, response)?;
    self_update::self_replace::self_replace(&prepared.executable)?;
    println!(
        "Updated to v{} from {} (distribution revision {}).",
        candidate.version, candidate.source, candidate.revision
    );
    Ok(())
}

pub fn run(check: bool) -> Result<()> {
    let target = self_update::get_target();
    ensure!(
        TARGETS.contains(&target),
        "No prebuilt CLI release for {target}"
    );
    println!("Current CLI: v{VERSION} (distribution revision {DISTRIBUTION_REVISION})");
    let mut github_download_failed = false;
    match github_candidate(target) {
        Ok(Some(candidate)) => {
            if check {
                println!("Available: v{} from GitHub", candidate.version);
                return Ok(());
            }
            match response(&candidate.url, true) {
                Ok(response) => return install(&candidate, response),
                Err(_) => {
                    github_download_failed = true;
                    eprintln!("GitHub download unavailable; checking R2.");
                }
            }
        }
        Ok(None) => println!("GitHub has no newer release; checking R2."),
        Err(_) => eprintln!("GitHub release lookup unavailable; checking R2."),
    }
    let manifest = Manifest::parse(
        &fetch_text(MANIFEST, 16 * 1024, false)
            .context("Could not check the R2 release; try again later")?,
    )?;
    let candidate = manifest.candidate(target)?;
    if !candidate.newer_than(VERSION, DISTRIBUTION_REVISION)? {
        ensure!(
            !github_download_failed,
            "A newer GitHub release could not be downloaded, and R2 has no update; try again later"
        );
        println!("Already up to date (v{VERSION}, distribution revision {DISTRIBUTION_REVISION}).");
        return Ok(());
    }
    if check {
        println!(
            "Available: v{} from R2 (distribution revision {})",
            candidate.version, candidate.revision
        );
        return Ok(());
    }
    install(&candidate, response(&candidate.url, false)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_stable_releases_are_pinned_and_verified_before_selection() {
        let name = archive_name(TARGETS[0]);
        let release = serde_json::json!({"tag_name":"v0.3.3", "draft":false, "prerelease":false,
        "assets":[
            {"name":name,"size":3,"browser_download_url":format!("{GITHUB_ASSETS}v0.3.3/{name}")},
            {"name":"SHA256SUMS","size":100,"browser_download_url":format!("{GITHUB_ASSETS}v0.3.3/SHA256SUMS")}
        ]});
        let candidate =
            github_release_candidate(&release.to_string(), TARGETS[0], "0.3.2", |url| {
                assert_eq!(url, format!("{GITHUB_ASSETS}v0.3.3/SHA256SUMS"));
                Ok(format!("{}  {name}\n", "a".repeat(64)))
            })
            .unwrap()
            .unwrap();
        assert_eq!(candidate.source, "GitHub");
        assert!(candidate.newer_than("0.3.2", 99).unwrap());
        assert!(
            github_release_candidate(&release.to_string(), TARGETS[0], "0.3.3", |_| panic!(
                "No checksum request for an equal version"
            ))
            .unwrap()
            .is_none()
        );
        assert!(
            github_release_candidate(&release.to_string(), TARGETS[0], "0.3.4", |_| panic!(
                "No checksum request for an older version"
            ))
            .unwrap()
            .is_none()
        );
        assert!(
            github_release_candidate(&release.to_string(), TARGETS[0], "0.3.2", |_| Ok(
                String::new()
            ))
            .is_err()
        );
        let mut hostile = release;
        hostile["assets"][0]["browser_download_url"] = "https://other.invalid/binary".into();
        assert!(
            github_release_candidate(&hostile.to_string(), TARGETS[0], "0.3.2", |_| panic!(
                "Do not fetch checksums for an untrusted asset URL"
            ))
            .is_err()
        );
    }

    #[test]
    fn windows_deflate_archive_extracts_only_the_expected_binary() {
        let name = if cfg!(windows) {
            "infishark.exe"
        } else {
            "infishark"
        };
        let mut zip = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zip.start_file(name, options).unwrap();
        zip.write_all(b"expected executable").unwrap();
        zip.start_file("../unrelated", options).unwrap();
        zip.write_all(b"must not extract").unwrap();
        let bytes = zip.finish().unwrap().into_inner();
        let candidate = Candidate {
            version: "0.3.2".into(),
            revision: 1,
            source: "R2",
            url: String::new(),
            name: "package.zip".into(),
            asset: Asset {
                size: bytes.len() as u64,
                sha256: format!("{:x}", Sha256::digest(&bytes)),
            },
        };
        let prepared = prepare_archive(&candidate, &bytes[..]).unwrap();
        assert_eq!(
            fs::read(&prepared.executable).unwrap(),
            b"expected executable"
        );
        assert_eq!(fs::read_dir(prepared._directory.path()).unwrap().count(), 2);
    }

    fn fixture(version: &str, revision: u32) -> String {
        let mut text = format!("infishark-cli-release 1\nversion {version}\nrevision {revision}\n");
        for target in TARGETS {
            text += &format!("asset {target} {} 3\n", "a".repeat(64));
        }
        text
    }

    #[test]
    fn complete_manifest_derives_only_versioned_cdn_urls() {
        let manifest = Manifest::parse(&fixture("0.3.2", 1)).unwrap();
        for target in TARGETS {
            let candidate = manifest.candidate(target).unwrap();
            assert_eq!(
                candidate.url,
                format!("{CDN}/cli/releases/v0.3.2/r1/{}", archive_name(target))
            );
            assert!(!candidate.newer_than("0.3.2", 1).unwrap());
        }
    }

    #[test]
    fn distribution_revisions_do_not_downgrade_or_loop() {
        let candidate = Manifest::parse(&fixture("0.3.2", 2))
            .unwrap()
            .candidate(TARGETS[0])
            .unwrap();
        assert!(candidate.newer_than("0.3.2", 1).unwrap());
        assert!(!candidate.newer_than("0.3.2", 2).unwrap());
        assert!(!candidate.newer_than("0.3.3", 1).unwrap());
        assert!(candidate.newer_than("0.3.1", 99).unwrap());
        let mut github = candidate;
        github.source = "GitHub";
        assert!(!github.newer_than("0.3.2", 1).unwrap());
    }

    #[test]
    fn rejects_incomplete_duplicate_and_untrusted_manifests() {
        let good = fixture("0.3.2", 1);
        for bad in [
            fixture("../0.3.2", 1),
            fixture("0.03.2", 1),
            fixture("0.3.2-beta", 1),
            fixture("0.3.2", 0),
            good.lines().take(7).collect::<Vec<_>>().join("\n"),
            good.clone() + &format!("asset {} {} 3\n", TARGETS[0], "a".repeat(64)),
            good.replace(TARGETS[0], "../../other"),
            good.replace(&"a".repeat(64), "bad"),
            good.replace(" 3\n", " 268435457\n"),
            good.replace(" 3\n", " 0\n"),
            good.replace("infishark-cli-release 1", "infishark-cli-release 2"),
        ] {
            assert!(Manifest::parse(&bad).is_err(), "Accepted {bad:?}");
        }
    }

    #[test]
    fn downloads_must_match_both_length_and_checksum() {
        let body = b"verified archive";
        let mut asset = Asset {
            size: body.len() as u64,
            sha256: format!("{:x}", Sha256::digest(body)),
        };
        assert!(verified_download(&body[..], Vec::new(), &asset).is_ok());
        assert!(verified_download(&body[..body.len() - 1], Vec::new(), &asset).is_err());
        assert!(verified_download(&b"verified archive!"[..], Vec::new(), &asset).is_err());
        asset.sha256 = "0".repeat(64);
        assert!(verified_download(&body[..], Vec::new(), &asset).is_err());
    }
}
