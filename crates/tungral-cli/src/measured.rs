// SPDX-License-Identifier: MPL-2.0
//! Compares PCR 11 with what systemd-stub and systemd-pcrphase of systemd 257 extend for one UKI.
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};
use tungral_kernel::read;

/// The sections that the stub measures, in its order. `.pcrsig` is not measured.
const MEASURED: [&str; 12] = [
    ".linux", ".osrel", ".cmdline", ".initrd", ".ucode", ".splash", ".dtb", ".uname", ".sbat",
    ".pcrpkey", ".dtbauto", ".hwids",
];
/// The phases that a running system has passed, each of them at most once and in this order.
const PHASES: [&str; 4] = ["enter-initrd", "leave-initrd", "sysinit", "ready"];

fn extend(pcr: [u8; 32], digest: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(pcr)
        .chain_update(digest)
        .finalize()
        .into()
}

/// PCR 11 after the stub. None for a file with several profiles or several sections of one
/// name, of which the stub measures a selection that the file alone does not tell.
fn stub_value(file: &Path, sections: &[(&str, u64, u64)]) -> Option<[u8; 32]> {
    let count = |name| sections.iter().filter(|s| s.0 == name).count();
    if count(".profile") > 0 || MEASURED.iter().any(|name| count(name) > 1) || count(".linux") == 0
    {
        return None;
    }
    let mut input = fs::File::open(file).ok()?;
    let mut pcr = [0; 32];
    for name in MEASURED {
        let Some(&(_, size, offset)) = sections.iter().find(|s| s.0 == name) else {
            continue;
        };
        input.seek(SeekFrom::Start(offset)).ok()?;
        let mut hash = Sha256::new();
        if io::copy(&mut (&mut input).take(size), &mut hash).ok()? != size {
            return None;
        }
        pcr = extend(pcr, &Sha256::digest(format!("{name}\0")));
        pcr = extend(pcr, &hash.finalize());
    }
    Some(pcr)
}

/// True when `actual` follows from `stub` by some of the phases.
fn reached(stub: [u8; 32], actual: [u8; 32]) -> bool {
    (0..1u8 << PHASES.len()).any(|chosen| {
        let value = PHASES
            .iter()
            .enumerate()
            .filter(|(index, _)| chosen & (1 << index) != 0)
            .fold(stub, |pcr, (_, phase)| extend(pcr, &Sha256::digest(phase)));
        value == actual
    })
}

fn register(text: &str) -> Option<[u8; 32]> {
    let mut value = [0; 32];
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    for (index, byte) in value.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16).ok()?;
    }
    Some(value)
}

/// Whether the measured image holds the sections of `file`, else why that was not compared.
/// `measured_into` is the stub's `StubPcrKernelImage` variable.
pub fn compare(
    file: &Path,
    sections: &[(&str, u64, u64)],
    measured_into: Option<&str>,
) -> Result<bool, &'static str> {
    if measured_into != Some("11") {
        return Err("the stub does not report a measurement into PCR 11");
    }
    let number = tungral_kernel::tpm_device()
        .and_then(|path| tungral_kernel::tpm_index(&path))
        .ok_or("there is no TPM")?;
    let actual = read(format!("/sys/class/tpm/tpm{number}/pcr-sha256/11"))
        .and_then(|text| register(&text))
        .ok_or("PCR 11 cannot be read")?;
    if actual == [0; 32] {
        return Err("nothing was measured into PCR 11");
    }
    let stub = stub_value(file, sections).ok_or("the sections of the file cannot be measured")?;
    Ok(reached(stub, actual))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The expected values are those of `systemd-measure calculate` of systemd 257.13 for
    /// sections that hold their own name followed by `-bytes`.
    #[test]
    fn the_value_is_that_of_systemd_measure() {
        let names = [".sbat", ".uname", ".initrd", ".cmdline", ".osrel", ".linux"];
        let (mut data, mut sections) = (Vec::new(), Vec::new());
        for name in names {
            let text = format!("{}-bytes", &name[1..]);
            sections.push((name, text.len() as u64, data.len() as u64));
            data.extend_from_slice(text.as_bytes());
        }
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), &data).unwrap();
        let stub = stub_value(file.path(), &sections).unwrap();
        let value = |text| register(text).unwrap();
        assert_eq!(
            stub,
            value("cc2675a8557aff10dd411d8c2dc7e4302c2ec015b730eb9e3286fd9d9ce127ea")
        );
        let ready = value("db9bf1206cfd7e4eeed15c309d87b403659aa13a6c183a51d9c1caa4371d2396");
        assert!(reached(stub, stub) && reached(stub, ready));
        assert!(!reached(stub, [1; 32]));
        sections.push((".linux", 1, 0));
        assert_eq!(stub_value(file.path(), &sections), None);
    }
}
