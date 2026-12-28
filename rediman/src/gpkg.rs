//! Read-only verification of Gentoo's signed GPKG v1 container.
use anyhow::{Context, Result, bail, ensure};
use blake2::{Blake2b512, Digest};
use md5::Md5;
use sha1::Sha1;
use sha2::Sha512;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tar::Archive;

// Exported with --export-options export-minimal from Gentoo's stage3
// /usr/share/openpgp-keys/gentoo-release.asc. Only the releng binpkg signer
// is included. Updating the trusted certificate is an explicit source change.
const RELEASE_KEY: &[u8] = include_bytes!("../keys/gentoo-binpkg.gpg");
const PRIMARY_FINGERPRINT: &str = "13EBBDBEDE7A12775DFDB1BABB572E0E2D182910";
const MAX_SIGNATURE_SIZE: u64 = 1024 * 1024;
const MAX_METADATA_SIZE: u64 = 64 * 1024 * 1024;

pub struct Verified {
    pub metadata: BTreeMap<String, String>,
    /// Exact authenticated VDB metadata, including binary environment.bz2.
    pub vdb: BTreeMap<String, Vec<u8>>,
    pub blake2b: String,
    pub md5: String,
    pub sha1: String,
    pub size: u64,
    file: File,
    image: Member,
    image_name: String,
}

impl Verified {
    /// Independent cursor on the private, verified GPKG, including signatures.
    pub fn archive_reader(&self) -> io::Result<File> {
        use std::os::fd::AsRawFd;
        File::open(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }

    pub fn image_reader(&self) -> Result<Box<dyn Read>> {
        // Open a new description of the verified inode. A second reader then
        // cannot change this stream's offset, even after the cache name moves.
        let mut file = self.archive_reader()?;
        file.seek(SeekFrom::Start(self.image.offset))?;
        let input = file.take(self.image.size);
        if self.image_name.ends_with(".xz") {
            let stream = xz2::stream::Stream::new_stream_decoder(256 * 1024 * 1024, 0)?;
            Ok(Box::new(xz2::read::XzDecoder::new_stream(input, stream)))
        } else {
            let mut decoder = zstd::stream::read::Decoder::new(input)?;
            decoder.window_log_max(28)?;
            Ok(Box::new(decoder))
        }
    }
}

#[derive(Copy, Clone)]
struct Member {
    offset: u64,
    size: u64,
}

impl Member {
    fn reader<'a>(&self, file: &'a mut File) -> Result<io::Take<&'a mut File>> {
        file.seek(SeekFrom::Start(self.offset))?;
        Ok(file.take(self.size))
    }

    fn read_small(&self, file: &mut File) -> Result<Vec<u8>> {
        ensure!(self.size <= MAX_SIGNATURE_SIZE, "oversized OpenPGP record");
        let mut bytes = Vec::new();
        self.reader(file)?.read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 == self.size, "truncated OpenPGP record");
        Ok(bytes)
    }
}

fn outer_members(file: &mut File, size: u64, local: bool) -> Result<BTreeMap<String, Member>> {
    // The tar reader buffers GNU long names and pax extension records. Inspect
    // their declared sizes before it interprets metadata from an unsigned file.
    for (i, raw) in Archive::new(&mut *file)
        .entries_with_seek()?
        .raw(true)
        .enumerate()
    {
        let entry = raw?;
        ensure!(i < 18, "too many outer GPKG headers");
        let kind = entry.header().entry_type();
        if kind.is_gnu_longname() || kind.is_pax_local_extensions() {
            ensure!(entry.size() <= 65536, "oversized extended GPKG header");
        } else {
            ensure!(kind.is_file(), "expected a regular GPKG member");
        }
    }
    file.rewind()?;
    let mut prefix = None;
    let mut members = BTreeMap::new();
    let mut archive = Archive::new(&mut *file);
    for entry in archive.entries_with_seek()? {
        let entry = entry?;
        ensure!(
            entry.header().entry_type().is_file(),
            "expected a regular GPKG member"
        );
        let path = entry.path_bytes();
        let (dir, name) = std::str::from_utf8(&path)?
            .split_once('/')
            .context("missing GPKG directory")?;
        ensure!(
            !dir.is_empty() && !matches!(dir, "." | ".."),
            "invalid GPKG directory"
        );
        ensure!(
            prefix.get_or_insert_with(|| dir.to_owned()) == dir,
            "mixed GPKG directories"
        );
        ensure!(
            matches!(
                name,
                "gpkg-1"
                    | "Manifest"
                    | "image.tar.xz"
                    | "image.tar.zst"
                    | "metadata.tar.xz"
                    | "metadata.tar.zst"
                    | "image.tar.xz.sig"
                    | "image.tar.zst.sig"
                    | "metadata.tar.xz.sig"
                    | "metadata.tar.zst.sig"
            ),
            "unknown GPKG member {name:?}"
        );
        let member = Member {
            offset: entry.raw_file_position(),
            size: entry.size(),
        };
        ensure!(
            member.offset <= size && member.size <= size - member.offset,
            "truncated {name}"
        );
        ensure!(
            members.insert(name.to_owned(), member).is_none(),
            "duplicate GPKG member {name}"
        );
    }
    ensure!(
        (members.len() == 6 || (local && members.len() == 4))
            && members.get("gpkg-1").is_some_and(|m| m.size == 0),
        "unexpected GPKG v1 member count or marker"
    );
    // Standard tar blocking may add zero bytes after the end marker.
    // Reject a concatenated, unverified second archive.
    let mut tail = [0u8; 8192];
    loop {
        let n = file.read(&mut tail)?;
        if n == 0 {
            break;
        }
        ensure!(
            tail[..n].iter().all(|&b| b == 0),
            "trailing data after GPKG archive"
        );
    }
    Ok(members)
}

fn gpgv(home: &Path) -> Command {
    let mut cmd = Command::new("/usr/bin/gpgv");
    cmd.env_clear().env("LC_ALL", "C").current_dir(home).args([
        "--homedir",
        ".",
        "--keyring",
        "./gentoo-binpkg.gpg",
        "--weak-digest",
        "SHA1",
        "--status-fd",
        "2",
    ]);
    cmd
}

fn check_signature(output: &Output, name: &str) -> Result<()> {
    let log = String::from_utf8_lossy(&output.stderr);
    let good = log
        .lines()
        .any(|line| line.starts_with("[GNUPG:] GOODSIG "));
    let valid = log.lines().any(|line| {
        line.starts_with("[GNUPG:] VALIDSIG ")
            && line.split_ascii_whitespace().last() == Some(PRIMARY_FINGERPRINT)
    });
    ensure!(
        output.status.success() && good && valid,
        "invalid Gentoo signature on {name}: {log}"
    );
    Ok(())
}

struct Record {
    size: u64,
    blake2b: String,
    sha512: Option<String>,
}

fn verified_manifest(home: &Path, bytes: &[u8]) -> Result<BTreeMap<String, Record>> {
    let armor = std::str::from_utf8(bytes)?.trim_end();
    ensure!(
        armor.starts_with("-----BEGIN PGP SIGNED MESSAGE-----")
            && armor.ends_with("-----END PGP SIGNATURE-----")
            && armor
                .lines()
                .filter(|&line| line == "-----END PGP SIGNATURE-----")
                .count()
                == 1,
        "expected a single clear-signed GPKG Manifest"
    );
    fs::write(home.join("Manifest"), bytes)?;
    let output = gpgv(home)
        .args(["--output", "-", "Manifest"])
        .output()
        .context("run /usr/bin/gpgv")?;
    check_signature(&output, "Manifest")?;
    // Parse only the plaintext emitted by the verifier.
    manifest_records(&output.stdout)
}

fn manifest_records(bytes: &[u8]) -> Result<BTreeMap<String, Record>> {
    let mut records = BTreeMap::new();
    for line in std::str::from_utf8(bytes)?.lines() {
        let mut fields = line.split_ascii_whitespace();
        ensure!(
            fields.next() == Some("DATA"),
            "invalid GPKG Manifest record"
        );
        let name = fields.next().context("missing Manifest member")?;
        let size = fields.next().context("missing Manifest size")?.parse()?;
        let mut hashes = BTreeMap::new();
        while let Some(algorithm) = fields.next() {
            let digest = fields.next().context("missing Manifest digest")?;
            ensure!(
                hashes
                    .insert(algorithm, digest.to_ascii_lowercase())
                    .is_none(),
                "duplicate {algorithm} in Manifest"
            );
        }
        let blake2b = hashes
            .remove("BLAKE2B")
            .context("missing Manifest BLAKE2B")?;
        let record = Record {
            size,
            blake2b,
            sha512: hashes.remove("SHA512"),
        };
        ensure!(
            records.insert(name.to_owned(), record).is_none(),
            "duplicate Manifest member {name}"
        );
    }
    Ok(records)
}

fn check_member(file: &mut File, member: Member, name: &str, record: &Record) -> Result<()> {
    ensure!(member.size == record.size, "wrong Manifest size for {name}");
    let mut input = member.reader(file)?;
    let mut blake = Blake2b512::new();
    let mut sha = <Sha512 as sha2::Digest>::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        blake.update(&buffer[..n]);
        sha2::Digest::update(&mut sha, &buffer[..n]);
    }
    ensure!(input.limit() == 0, "truncated {name}");
    ensure!(
        hex::encode(blake.finalize()) == record.blake2b,
        "Manifest BLAKE2B mismatch for {name}"
    );
    if let Some(expected) = &record.sha512 {
        ensure!(
            hex::encode(sha2::Digest::finalize(sha)) == *expected,
            "Manifest SHA512 mismatch for {name}"
        );
    }
    Ok(())
}

fn payload_member<'a>(
    members: &'a BTreeMap<String, Member>,
    stem: &str,
) -> Result<(&'a str, Member)> {
    for ext in ["xz", "zst"] {
        if let Some((name, member)) = members.get_key_value(&format!("{stem}.tar.{ext}")) {
            return Ok((name, *member));
        }
    }
    bail!("missing {stem} tar member")
}

fn verify_detached(
    home: &Path,
    file: &mut File,
    name: &str,
    data: Member,
    signature: Member,
) -> Result<()> {
    fs::write(home.join("member.sig"), signature.read_small(file)?)?;
    let mut input = data.reader(file)?;
    let mut child = gpgv(home)
        .args(["member.sig", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("run /usr/bin/gpgv")?;
    let mut stdin = child.stdin.take().context("missing gpgv stdin")?;
    let copied = io::copy(&mut input, &mut stdin);
    drop(stdin);
    let output = child.wait_with_output()?;
    check_signature(&output, name)?;
    ensure!(copied? == data.size, "truncated {name}");
    Ok(())
}

type Metadata = (BTreeMap<String, String>, BTreeMap<String, Vec<u8>>);

fn metadata(file: &mut File, name: &str, member: Member) -> Result<Metadata> {
    let input = member.reader(file)?;
    let decoder: Box<dyn Read> = if name.ends_with(".xz") {
        let stream = xz2::stream::Stream::new_stream_decoder(MAX_METADATA_SIZE * 2, 0)?;
        Box::new(xz2::read::XzDecoder::new_stream(input, stream))
    } else {
        let mut decoder = zstd::stream::read::Decoder::new(input)?;
        decoder.window_log_max(27)?;
        Box::new(decoder)
    };
    let mut bytes = Vec::new();
    decoder
        .take(MAX_METADATA_SIZE + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        (bytes.len() as u64) <= MAX_METADATA_SIZE,
        "oversized GPKG metadata"
    );
    let mut archive = Archive::new(Cursor::new(bytes));
    let mut fields = BTreeMap::new();
    let mut vdb = BTreeMap::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path_bytes();
        let path = std::str::from_utf8(&path)?;
        if entry.header().entry_type().is_dir() && matches!(path, "metadata" | "metadata/") {
            continue;
        }
        let key = path
            .strip_prefix("metadata/")
            .context("invalid metadata member path")?;
        ensure!(
            !key.is_empty()
                && !key.starts_with('.')
                && !key.contains('/')
                && !key.contains(char::is_control),
            "invalid metadata key {key:?}"
        );
        ensure!(
            entry.header().entry_type().is_file() && !vdb.contains_key(key),
            "invalid or duplicate metadata entry {key}"
        );
        let key = key.to_owned();
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        if matches!(
            key.as_str(),
            "CATEGORY"
                | "PF"
                | "repository"
                | "BUILD_ID"
                | "BUILD_TIME"
                | "CHOST"
                | "SLOT"
                | "EAPI"
                | "USE"
                | "IUSE"
                | "IUSE_EFFECTIVE"
                | "DEFINED_PHASES"
                | "KEYWORDS"
                | "LICENSE"
                | "RESTRICT"
                | "BDEPEND"
                | "DEPEND"
                | "IDEPEND"
                | "PDEPEND"
                | "RDEPEND"
                | "PROVIDES"
                | "REQUIRES"
                | "INHERITED"
                | "REPO_REVISIONS"
        ) {
            fields.insert(key.clone(), std::str::from_utf8(&data)?.trim().to_owned());
        }
        vdb.insert(key, data);
    }
    Ok((fields, vdb))
}

/// The caller supplies a private, stable copy. Hold one descriptor from the
/// whole-file digest through verification and metadata decoding.
pub fn verify_file(file: File) -> Result<Verified> {
    verify_archive(file, None)
}

// Only the builder can supply a locally trusted, digest-pinned archive.
// Signed packages always go through the normal Gentoo signature checks.
#[cfg(feature = "catalyst")]
pub fn verify_cached(file: File, digest: &str) -> Result<Verified> {
    verify_archive(file, Some(digest))
}

fn verify_archive(mut file: File, local_digest: Option<&str>) -> Result<Verified> {
    file.rewind()?;
    ensure!(
        file.metadata()?.is_file(),
        "GPKG input must be a regular file"
    );
    let mut md5 = Md5::new();
    let mut sha1 = Sha1::new();
    let mut blake = Blake2b512::new();
    let mut buf = [0u8; 65536];
    let mut size = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        md5.update(&buf[..n]);
        sha1.update(&buf[..n]);
        blake.update(&buf[..n]);
        size += n as u64;
    }
    file.rewind()?;
    let blake2b = hex::encode(blake.finalize());
    if let Some(expected) = local_digest {
        ensure!(
            blake2b == expected,
            "Catalyst archive changed after selection"
        );
    }
    let members = outer_members(&mut file, size, local_digest.is_some())?;
    let local = local_digest.is_some() && members.len() == 4;
    let home = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    fs::write(home.path().join("gentoo-binpkg.gpg"), RELEASE_KEY)?;
    let manifest = members.get("Manifest").context("missing signed Manifest")?;
    let bytes = manifest.read_small(&mut file)?;
    let mut records = if local {
        manifest_records(&bytes)?
    } else {
        verified_manifest(home.path(), &bytes)?
    };
    for (name, &member) in &members {
        if name == "Manifest" {
            continue;
        }
        let record = records
            .remove(name)
            .with_context(|| format!("missing {name} in Manifest"))?;
        check_member(&mut file, member, name, &record)?;
    }
    ensure!(
        records.is_empty(),
        "Manifest lists members absent from archive"
    );
    let (image_name, image) = payload_member(&members, "image")?;
    let (metadata_name, meta) = payload_member(&members, "metadata")?;
    if !local {
        for (name, data) in [(metadata_name, meta), (image_name, image)] {
            let sig = members
                .get(&format!("{name}.sig"))
                .with_context(|| format!("missing signature for {name}"))?;
            verify_detached(home.path(), &mut file, name, data, *sig)?;
        }
    }
    let (metadata, vdb) = metadata(&mut file, metadata_name, meta)?;
    Ok(Verified {
        metadata,
        vdb,
        file,
        image,
        image_name: image_name.to_owned(),
        blake2b,
        md5: hex::encode(md5.finalize()),
        sha1: hex::encode(sha1.finalize()),
        size,
    })
}
