// SPDX-License-Identifier: MPL-2.0
//! Boot evidence for `doctor`: facts about the running system, checks of one UKI file on disk
//! and the dm-verity tree check are kept apart.
use crate::{
    diagnostics::{command, passed},
    measured,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
};
use tungral_kernel::{probe, read};

/// The vendor GUID of the variables that systemd-boot and systemd-stub set.
const LOADER: &str = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

pub struct Inputs<'a> {
    pub uki: &'a Path,
    pub cert: Option<&'a Path>,
    pub verity: &'a Path,
    pub image: Option<&'a Path>,
}

fn signature_present(list: &str) -> bool {
    list.lines().any(|line| {
        line.trim()
            .strip_prefix("signature ")
            .is_some_and(|n| n.parse::<u32>().is_ok_and(|n| n > 0))
    })
}

/// A UTF-16 string variable: four attribute bytes, the text and a terminating zero.
fn efi_text(data: &[u8]) -> Option<String> {
    let units: Vec<u16> = data
        .get(4..)?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .take_while(|&unit| unit != 0)
        .collect();
    (!units.is_empty())
        .then(|| String::from_utf16(&units).ok())
        .flatten()
}

fn variable(name: &str) -> Option<String> {
    efi_text(&fs::read(format!("/sys/firmware/efi/efivars/{name}-{LOADER}")).ok()?)
}

/// What the loader and stub say about the image that started this system. Without
/// systemd-boot the stub's own device and path variables may be the only ones set.
fn loader() -> Value {
    let (stub, loader) = (variable("StubInfo"), variable("LoaderInfo"));
    let fallback = stub.is_some() && loader.is_none();
    let pick = |own: &str, other: &str| {
        variable(own).or_else(|| fallback.then(|| variable(other)).flatten())
    };
    json!({"stub":stub,"loader":loader,"entry_selected":variable("LoaderEntrySelected"),
        "image_path":pick("StubImageIdentifier", "LoaderImageIdentifier"),
        "image_partition":pick("StubDevicePartUUID", "LoaderDevicePartUUID"),
        "measured_into":variable("StubPcrKernelImage")})
}

/// Name, size and file offset of each section in `objdump -h` output.
fn sections(listing: &str) -> Vec<(&str, u64, u64)> {
    listing
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            fields.first()?.parse::<u32>().ok()?;
            let hex = |index: usize| u64::from_str_radix(fields.get(index)?, 16).ok();
            Some((*fields.get(1)?, hex(2)?, hex(5)?))
        })
        .collect()
}

/// The text of every section called `name`.
fn section_texts(file: &Path, list: &[(&str, u64, u64)], name: &str) -> Option<Vec<String>> {
    let mut input = fs::File::open(file).ok()?;
    list.iter()
        .filter(|section| section.0 == name)
        .map(|&(_, size, offset)| {
            let mut data = vec![0; usize::try_from(size).ok().filter(|&n| n <= 65536)?];
            input.seek(SeekFrom::Start(offset)).ok()?;
            input.read_exact(&mut data).ok()?;
            let text = String::from_utf8(data).ok()?;
            Some(text.trim_matches(['\0', ' ', '\n']).to_owned())
        })
        .collect()
}

/// The mount point of `file` and the path below it in the form that the firmware uses.
fn below_mount(file: &Path) -> Option<(PathBuf, String)> {
    let file = file.canonicalize().ok()?;
    let device = fs::metadata(&file).ok()?.dev();
    let root = file
        .ancestors()
        .take_while(|path| fs::metadata(path).is_ok_and(|m| m.dev() == device))
        .last()?
        .to_owned();
    let below = file.strip_prefix(&root).ok()?.to_str()?.replace('/', "\\");
    Some((root, format!("\\{below}")))
}

/// Observations that relate one file to the running system. None is a part that cannot be read.
#[derive(Default, Clone, Copy)]
struct Relation {
    partition: Option<bool>,
    path: Option<bool>,
    kernel: Option<bool>,
    cmdline: Option<Cmdline>,
    changed_since_boot: Option<bool>,
    /// PCR 11 against the sections of the file.
    content: Option<bool>,
}

#[derive(Clone, Copy, PartialEq)]
enum Cmdline {
    Equal,
    /// The running line holds the embedded one and more, as add-ons and boot loaders can do.
    Extended,
    Different,
}

fn compare_cmdline(embedded: &[String], running: &str) -> Cmdline {
    let words = |text: &str| {
        format!(
            " {} ",
            text.split_whitespace().collect::<Vec<_>>().join(" ")
        )
    };
    let running = words(running);
    if embedded.iter().any(|line| words(line) == running) {
        Cmdline::Equal
    } else if embedded
        .iter()
        .any(|line| !line.is_empty() && running.contains(&words(line)))
    {
        Cmdline::Extended
    } else {
        Cmdline::Different
    }
}

/// Whether the inspected file is the booted image, with the reason unless the answer is yes.
fn booted(seen: Relation) -> (&'static str, Option<&'static str>) {
    match seen.content {
        Some(true) => return ("yes", None),
        Some(false) => return ("no", Some("PCR 11 does not hold its sections")),
        None => {}
    }
    let no = if seen.partition == Some(false) {
        Some("it is not on the partition that the firmware loaded")
    } else if seen.path == Some(false) {
        Some("the firmware loaded another path")
    } else if seen.kernel == Some(false) {
        Some("it holds another kernel release")
    } else if seen.cmdline == Some(Cmdline::Different) {
        Some("its command line differs from the running one")
    } else {
        None
    };
    if no.is_some() {
        return ("no", no);
    }
    let unknown = if seen.partition.is_none() || seen.path.is_none() {
        Some("the loaded partition and path cannot be compared")
    } else if seen.cmdline != Some(Cmdline::Equal) {
        Some("its command line cannot be matched to the running one")
    } else if seen.changed_since_boot != Some(false) {
        Some("the file may have changed since this boot")
    } else {
        None
    };
    match unknown {
        Some(_) => ("unknown", unknown),
        None => ("yes", None),
    }
}

fn relation(file: &Path, list: &[(&str, u64, u64)], loader: &Value) -> Relation {
    let mount = below_mount(file);
    let meta = fs::metadata(file).ok();
    let partition = loader["image_partition"].as_str().and_then(|uuid| {
        let link = format!("/dev/disk/by-partuuid/{}", uuid.to_ascii_lowercase());
        Some(fs::metadata(link).ok()?.rdev() == meta.as_ref()?.dev())
    });
    let path = loader["image_path"]
        .as_str()
        .zip(mount.as_ref())
        .map(|(loaded, (_, below))| loaded.eq_ignore_ascii_case(below));
    let kernel = section_texts(file, list, ".uname")
        .filter(|texts| !texts.is_empty())
        .zip(read("/proc/sys/kernel/osrelease"))
        .map(|(texts, running)| texts.contains(&running));
    let cmdline = section_texts(file, list, ".cmdline")
        .filter(|texts| !texts.is_empty())
        .zip(read("/proc/cmdline"))
        .map(|(texts, running)| compare_cmdline(&texts, &running));
    let changed_since_boot = read("/proc/stat").zip(meta).and_then(|(stat, meta)| {
        let boot: i64 = stat
            .lines()
            .find_map(|l| l.strip_prefix("btime "))?
            .parse()
            .ok()?;
        Some(meta.mtime().max(meta.ctime()) >= boot)
    });
    Relation {
        partition,
        path,
        kernel,
        cmdline,
        changed_since_boot,
        content: None,
    }
}

fn root_hash(cmdline: &str) -> Result<&str, &'static str> {
    let mut hashes = cmdline
        .split_whitespace()
        .filter_map(|s| s.strip_prefix("roothash="));
    let hash = hashes
        .next()
        .ok_or("the running command line has no roothash")?;
    if hashes.next().is_some() {
        return Err("the running command line has more than one roothash");
    }
    if hash.len() != 64 || !hash.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("the roothash of the running command line is not a SHA-256 value");
    }
    Ok(hash)
}

/// The meaning of an exit status of `veritysetup verify` on two readable files. 1 covers a
/// wrong root hash, a damaged superblock and missing data, 2 covers changed data.
fn verify_result(status: Option<i32>) -> (&'static str, Option<String>) {
    match status {
        Some(0) => ("verified", None),
        Some(1 | 2) => ("failed", None),
        Some(127) => ("not_possible", Some("veritysetup is not installed".into())),
        Some(124) | None => ("not_possible", Some("veritysetup did not finish".into())),
        Some(n) => ("not_possible", Some(format!("veritysetup exit status {n}"))),
    }
}

fn tree_check(image: &Path, tree: &Path) -> (&'static str, Option<String>) {
    let impossible = |reason: String| ("not_possible", Some(reason));
    let Some(line) = read("/proc/cmdline") else {
        return impossible("/proc/cmdline cannot be read".into());
    };
    let hash = match root_hash(&line) {
        Ok(hash) => hash,
        Err(reason) => return impossible(reason.into()),
    };
    if let Some(path) = [image, tree].iter().find(|p| fs::File::open(p).is_err()) {
        return impossible(format!("{} cannot be read", path.display()));
    }
    let status = Command::new("/usr/bin/timeout")
        .args(["30m", "/usr/sbin/veritysetup", "verify", "--"])
        .args([image, tree])
        .arg(hash)
        .env("LC_ALL", "C")
        .output();
    verify_result(status.ok().and_then(|out| out.status.code()))
}

pub fn report(state: &Value, inputs: &Inputs) -> Value {
    let file = inputs.uki.to_str().unwrap_or_default();
    let listing = command("/usr/bin/objdump", &["-h", "--", file]);
    let list = listing.as_deref().map(sections);
    let uki = list.as_ref().map(|list| {
        [".linux", ".osrel", ".cmdline"]
            .iter()
            .all(|name| list.iter().any(|section| section.0 == *name))
    });
    let signed = command("/usr/bin/sbverify", &["--list", file]).map(|s| signature_present(&s));
    let trusted = inputs.cert.map(|cert| {
        uki == Some(true)
            && signed == Some(true)
            && cert
                .to_str()
                .is_some_and(|c| command("/usr/bin/sbverify", &["--cert", c, file]).is_some())
    });
    let loader = loader();
    let sections = list.as_deref().unwrap_or_default();
    let content = measured::compare(inputs.uki, sections, loader["measured_into"].as_str());
    let (answer, reason) = booted(Relation {
        content: content.ok(),
        ..relation(inputs.uki, sections, &loader)
    });
    let (content, content_reason) = match content {
        Ok(true) => ("matches", None),
        Ok(false) => ("differs", None),
        Err(reason) => ("not_compared", Some(reason)),
    };
    if inputs.uki.exists() {
        if list.is_none() {
            probe::failed("uki sections", "objdump cannot read the file");
        }
        if signed.is_none() {
            probe::failed("uki signature", "sbverify cannot list the signatures");
        }
    }
    // Up to 30 minutes, apart from the limit of the report.
    let (tree_state, tree_reason) = inputs.image.map_or(("not_requested", None), |image| {
        probe::apart(|| tree_check(image, inputs.verity))
    });
    json!({
        "running":{"dm_verity_root":passed(state,"dm-verity-ro"),"secure_boot":passed(state,"secure-boot"),
            "lockdown_cmdline":passed(state,"lockdown=confidentiality"),"lockdown_active":passed(state,"lockdown"),
            "loaded_image":loader},
        "uki_file":{"path":inputs.uki,"sections":uki,"signature_present":signed,"certificate_verified":trusted,
            "booted_image":answer,"booted_image_reason":reason,
            "content":content,"content_reason":content_reason},
        "verity_tree":{"path":inputs.verity,"file_present":inputs.verity.is_file(),"image":inputs.image,
            "state":tree_state,"reason":tree_reason},
    })
}

pub fn warnings(boot: &Value) -> Vec<String> {
    let mut found = Vec::new();
    let mut add = |text: &str| found.push(text.to_owned());
    if boot["running"]["dm_verity_root"] != true {
        add("HIGH: read-only dm-verity root not confirmed");
    }
    if boot["running"]["secure_boot"] != true {
        add("Secure Boot not confirmed");
    }
    let file = &boot["uki_file"];
    if file["sections"] != true
        || file["signature_present"] != true
        || file["certificate_verified"] == false
    {
        add("Signed UKI not confirmed");
    }
    if file["sections"].is_null() || file["signature_present"].is_null() {
        add(
            "Boot evidence missing: the UKI file cannot be inspected, check --uki, objdump and sbverify",
        );
    }
    match file["booted_image"].as_str() {
        Some("yes") => {}
        Some("no") => {
            add("The inspected UKI is not the booted image, its checks say nothing about this boot")
        }
        _ => add("Whether the inspected UKI is the booted image is unknown (see boot.uki_file)"),
    }
    let tree = &boot["verity_tree"];
    match tree["state"].as_str() {
        Some("verified" | "not_requested") => {}
        Some("failed") => add(
            "HIGH: the dm-verity tree check failed, the image and tree do not match the running roothash",
        ),
        _ => add(&format!(
            "The requested dm-verity tree check could not be made: {}",
            tree["reason"].as_str().unwrap_or("unknown reason")
        )),
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_need_a_record() {
        assert!(!signature_present("No signature table present"));
        assert!(signature_present("signature 1\nimage signature issuers:"));
    }

    #[test]
    fn a_tree_check_that_fails_or_cannot_be_made_is_named() {
        let report = |state: &str, reason: Option<&str>| {
            warnings(&json!({
                "running":{"dm_verity_root":true,"secure_boot":true},
                "uki_file":{"sections":true,"signature_present":true,"booted_image":"yes"},
                "verity_tree":{"state":state,"reason":reason},
            }))
        };
        assert!(report("verified", None).is_empty());
        assert!(report("not_requested", None).is_empty());
        assert!(report("failed", None)[0].starts_with("HIGH: the dm-verity tree check failed"));
        assert!(
            report("not_possible", Some("x cannot be read"))[0].ends_with(": x cannot be read")
        );
        for status in [Some(1), Some(2)] {
            assert_eq!(verify_result(status).0, "failed");
        }
        for status in [None, Some(3), Some(4), Some(124), Some(127)] {
            assert_eq!(verify_result(status).0, "not_possible");
        }
        let hash = "a".repeat(64);
        assert!(root_hash(&format!("ro roothash={hash}")).is_ok());
        assert!(root_hash("ro").unwrap_err().contains("no roothash"));
        let twice = format!("roothash={hash} roothash={hash}");
        assert!(root_hash(&twice).unwrap_err().contains("more than one"));
        assert!(root_hash("roothash=12").is_err());
    }

    #[test]
    fn missing_evidence_is_named() {
        let text = warnings(&json!({
            "running":{"dm_verity_root":false,"secure_boot":false},
            "uki_file":{"sections":null,"signature_present":null,"booted_image":"unknown"},
            "verity_tree":{"state":"not_requested"},
        }));
        assert!(text.iter().any(|w| w.starts_with("Boot evidence missing")));
        assert!(text.iter().any(|w| w.contains("is unknown")));
    }

    #[test]
    fn only_a_matching_file_is_the_booted_image() {
        let good = Relation {
            partition: Some(true),
            path: Some(true),
            kernel: Some(true),
            cmdline: Some(Cmdline::Equal),
            changed_since_boot: Some(false),
            content: None,
        };
        let answer = |seen: Relation| booted(seen).0;
        assert_eq!(answer(good), "yes");
        let measured = |content| Relation {
            content: Some(content),
            ..Relation::default()
        };
        assert_eq!(answer(measured(true)), "yes");
        assert_eq!(
            answer(Relation {
                content: Some(false),
                ..good
            }),
            "no"
        );
        assert_eq!(
            answer(Relation {
                kernel: None,
                ..good
            }),
            "yes"
        );
        for seen in [
            Relation {
                partition: Some(false),
                ..good
            },
            Relation {
                path: Some(false),
                ..good
            },
            Relation {
                kernel: Some(false),
                ..good
            },
            Relation {
                cmdline: Some(Cmdline::Different),
                ..good
            },
        ] {
            assert_eq!(answer(seen), "no");
        }
        for seen in [
            Relation::default(),
            Relation {
                partition: None,
                ..good
            },
            Relation {
                cmdline: None,
                ..good
            },
            Relation {
                cmdline: Some(Cmdline::Extended),
                ..good
            },
            Relation {
                changed_since_boot: Some(true),
                ..good
            },
        ] {
            assert_eq!(answer(seen), "unknown");
        }
        let embedded = ["ro  quiet\n".to_owned()];
        assert!(compare_cmdline(&embedded, "ro quiet") == Cmdline::Equal);
        assert!(compare_cmdline(&embedded, "ro quiet x=1") == Cmdline::Extended);
        assert!(compare_cmdline(&embedded, "ro quietly") == Cmdline::Different);
    }

    #[test]
    fn loader_text_and_section_tables_are_read() {
        let data = [7, 0, 0, 0, b'\\', 0, b'a', 0, 0, 0];
        assert_eq!(efi_text(&data).as_deref(), Some("\\a"));
        assert_eq!(efi_text(&[7, 0, 0, 0, 0, 0]), None);
        assert_eq!(efi_text(&[7]), None);
        let listing = "Idx Name Size VMA LMA File off Algn\n  0 .cmdline 00000004 0001 0001 00000002 2**2\n          CONTENTS";
        assert_eq!(sections(listing), [(".cmdline", 4, 2)]);
        let mut file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, b"xxro\0\0").unwrap();
        let texts = section_texts(file.path(), &sections(listing), ".cmdline");
        assert_eq!(texts, Some(vec!["ro".to_owned()]));
    }
}
