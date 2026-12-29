// SPDX-License-Identifier: MPL-2.0
//! The kernel command line baseline as a GRUB drop-in. It adds to the administrator's
//! arguments and never replaces them.

use super::{Store, managed};
use crate::{CMDLINE, boot_matches};
use anyhow::{Context, Result, bail, ensure};
use rustix::process::geteuid;
use std::{fs, path::Path, process::Command};

const DROP_IN: &str = "/etc/default/grub.d/60-tungral.cfg";
const DEFAULTS: &str = "/etc/default/grub";
const GENERATED: &str = "/boot/grub/grub.cfg";
const UPDATE: &str = "/usr/sbin/update-grub";
const HEADER: &str =
    "# Written by tungral kernel-args. Remove with: tungral kernel-args --rollback";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    /// Zeroed and shuffled allocations.
    Memory,
    /// Kernel lockdown.
    Lockdown,
    /// Strict IOMMU translation.
    Iommu,
    /// CPU vulnerability mitigations.
    Cpu,
    /// A failed early boot halts.
    Failure,
}

impl std::str::FromStr for Group {
    type Err = String;
    fn from_str(name: &str) -> std::result::Result<Self, String> {
        match name {
            "memory" => Ok(Self::Memory),
            "lockdown" => Ok(Self::Lockdown),
            "iommu" => Ok(Self::Iommu),
            "cpu" => Ok(Self::Cpu),
            "failure" => Ok(Self::Failure),
            _ => Err("expected memory, lockdown, iommu, cpu or failure".into()),
        }
    }
}

const GROUPS: [Group; 5] = [
    Group::Memory,
    Group::Lockdown,
    Group::Iommu,
    Group::Cpu,
    Group::Failure,
];

fn key(word: &str) -> String {
    word.split('=').next().unwrap_or(word).replace('-', "_")
}

fn group(word: &str) -> Group {
    match key(word).as_str() {
        "lockdown" => Group::Lockdown,
        "iommu.strict" | "iommu.passthrough" => Group::Iommu,
        "pti" | "spectre_v2" | "spec_store_bypass_disable" | "l1tf" | "mds" => Group::Cpu,
        "panic" | "rd.shell" | "rd.emergency" => Group::Failure,
        _ => Group::Memory,
    }
}

fn selected(without: &[Group]) -> Vec<&'static str> {
    CMDLINE
        .split_ascii_whitespace()
        .filter(|word| !without.contains(&group(word)))
        .collect()
}

impl Group {
    fn name(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Lockdown => "lockdown",
            Self::Iommu => "iommu",
            Self::Cpu => "cpu",
            Self::Failure => "failure",
        }
    }
}

/// One warning for the parts of the baseline that the running command line lacks.
pub fn baseline_warning(cmdline: Option<&str>) -> Option<String> {
    let Some(cmdline) = cmdline else {
        return Some("The kernel command line cannot be read, the baseline is unconfirmed".into());
    };
    let missing: Vec<&str> = selected(&[])
        .into_iter()
        .filter(|flag| !boot_matches(cmdline, flag))
        .collect();
    if missing.is_empty() {
        return None;
    }
    let groups: Vec<&str> = GROUPS
        .into_iter()
        .filter(|g| missing.iter().any(|word| group(word) == *g))
        .map(Group::name)
        .collect();
    Some(format!(
        "The running kernel command line lacks {} (groups: {}). `sudo tungral kernel-args` shows how to set them with GRUB",
        missing.join(" "),
        groups.join(", ")
    ))
}

fn render(args: &[&str]) -> String {
    format!(
        "{HEADER}\nGRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX {}\"\n",
        args.join(" ")
    )
}

/// Whether the content is one of the files this command writes.
fn ours(content: &str) -> bool {
    (0..1u32 << GROUPS.len()).any(|mask| {
        let without: Vec<_> = GROUPS
            .into_iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, group)| group)
            .collect();
        render(&selected(&without)) == content
    })
}

/// The arguments already configured that would undo one of `args`.
fn contradictions(existing: &str, args: &[&str]) -> Vec<String> {
    let cpu = args.iter().any(|a| group(a) == Group::Cpu);
    existing
        .split_ascii_whitespace()
        .filter(|word| {
            let disables =
                cpu && matches!(
                    key(word).as_str(),
                    "nopti" | "nospectre_v2" | "nospec_store_bypass_disable"
                ) || cpu && *word == "mitigations=off";
            disables
                || args.iter().any(|arg| key(arg) == key(word))
                    && !args
                        .iter()
                        .any(|arg| arg.replace('-', "_") == word.replace('-', "_"))
        })
        .map(str::to_owned)
        .collect()
}

// Read the configuration the way grub-mkconfig does, leaving out the file of this command.
fn configured(defaults: &Path, drop_in: &Path) -> Result<String> {
    let out = Command::new("/bin/sh")
        .args([
            "-c",
            r#". "$1" || exit 1
for file in "$2"/*.cfg; do
    [ -e "$file" ] && [ "$file" != "$3" ] && { . "$file" || exit 1; }
done
printf '%s %s' "$GRUB_CMDLINE_LINUX" "$GRUB_CMDLINE_LINUX_DEFAULT""#,
            "sh",
        ])
        .arg(defaults)
        .arg(drop_in.parent().context("Invalid drop-in path")?)
        .arg(drop_in)
        .output()?;
    ensure!(out.status.success(), "Cannot read the GRUB configuration");
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Every Linux entry of the generated menu has to carry every argument.
fn check_menu(menu: &str, args: &[&str]) -> Result<()> {
    let entries: Vec<Vec<&str>> = menu
        .lines()
        .map(|line| line.split_ascii_whitespace().collect::<Vec<_>>())
        .filter(|words| {
            matches!(words.first(), Some(&("linux" | "linuxefi")))
                && words.get(1).is_some_and(|k| k.contains("vmlinuz"))
        })
        .collect();
    ensure!(!entries.is_empty(), "The generated menu has no Linux entry");
    for words in entries {
        if let Some(missing) = args.iter().find(|arg| !words.contains(arg)) {
            bail!("A generated menu entry lacks {missing}");
        }
    }
    Ok(())
}

fn grub() -> bool {
    Path::new(UPDATE).exists() && Path::new(DEFAULTS).exists()
}

const NO_GRUB: &str = "GRUB is not installed. Nothing was changed. Add the arguments of \
configs/kernel/cmdline-tungral.txt to the boot loader in use, or build a signed UKI with them";

fn apply(
    store: &Store,
    drop_in: &Path,
    target: Option<&str>,
    update: impl Fn(Option<&str>) -> Result<()>,
) -> Result<()> {
    managed::change(
        store,
        drop_in,
        "kernel-args",
        target,
        |before| {
            ensure!(
                before.is_none_or(ours),
                "Preserving a locally edited file at {}",
                drop_in.display()
            );
            Ok(before != target)
        },
        // Also run after a restore, so the check follows what the file now says.
        || match fs::read_to_string(drop_in) {
            Ok(now) => update(Some(&now)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => update(None),
            Err(e) => Err(e.into()),
        },
    )
}

fn update_grub(content: Option<&str>) -> Result<()> {
    ensure!(
        Command::new(UPDATE).status()?.success(),
        "update-grub failed"
    );
    let Some(content) = content else {
        return Ok(());
    };
    let args: Vec<&str> = CMDLINE
        .split_ascii_whitespace()
        .filter(|arg| content.split([' ', '"']).any(|word| word.trim() == *arg))
        .collect();
    let menu = fs::read_to_string(GENERATED).context("Cannot read the generated GRUB menu")?;
    check_menu(&menu, &args)
}

/// Preview, write or remove the baseline. Returns the text to show.
pub fn run(commit: bool, rollback: bool, without: &[Group]) -> Result<String> {
    let args = selected(without);
    ensure!(!args.is_empty(), "Every group was left out");
    if commit || rollback {
        ensure!(geteuid().is_root(), "Administrator privileges required");
    }
    if !grub() {
        ensure!(!commit && !rollback, NO_GRUB);
        return Ok(NO_GRUB.into());
    }
    let drop_in = Path::new(DROP_IN);
    if rollback {
        apply(&Store::host()?, drop_in, None, update_grub)?;
        return Ok("Removed. The arguments stay in effect until the next boot.".into());
    }
    let conflicting = contradictions(&configured(Path::new(DEFAULTS), drop_in)?, &args);
    ensure!(
        conflicting.is_empty(),
        "The configured arguments {} contradict the baseline. Remove them or leave their group out with --without. Nothing was changed",
        conflicting.join(" ")
    );
    if commit {
        apply(&Store::host()?, drop_in, Some(&render(&args)), update_grub)?;
        return Ok("Written and checked in the generated menu. Reboot to apply.".into());
    }
    Ok(format!(
        "Would write {DROP_IN} and run update-grub:\n{}\n\
         Consequences: SMT is turned off on affected processors, unsigned modules and hibernation \
         are blocked, a failed early boot halts, and some workloads lose a few percent of speed.\n\
         Leave groups out with --without memory, lockdown, iommu, cpu or failure.",
        render(&args)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_cover_the_baseline_and_can_be_left_out() {
        let all = selected(&[]);
        assert_eq!(all.len(), CMDLINE.split_ascii_whitespace().count());
        for group in GROUPS {
            assert!(selected(&[group]).len() < all.len(), "{group:?}");
        }
        assert!(selected(&GROUPS).is_empty());
        assert!(ours(&render(&all)) && ours(&render(&selected(&[Group::Cpu]))));
        assert!(!ours(&format!("{}quiet\n", render(&all))));
    }

    #[test]
    fn a_missing_part_of_the_baseline_is_named_once() {
        assert_eq!(baseline_warning(Some(CMDLINE)), None);
        let without = CMDLINE.replace("init_on_free=1", "").replace("pti=on", "");
        let warning = baseline_warning(Some(&without)).unwrap();
        assert!(warning.contains("init_on_free=1 pti=on") && warning.contains("memory, cpu"));
        assert!(warning.contains("tungral kernel-args"));
        assert!(
            baseline_warning(Some("quiet"))
                .unwrap()
                .contains("init_on_free=1")
        );
        assert!(baseline_warning(None).is_some());
    }

    #[test]
    fn contradicting_arguments_are_named() {
        let all = selected(&[]);
        assert_eq!(
            contradictions(
                "quiet init-on-free=0 mitigations=off nopti panic=0 console=tty0",
                &all
            ),
            ["init-on-free=0", "mitigations=off", "nopti"]
        );
        assert!(contradictions("mitigations=off", &selected(&[Group::Cpu])).is_empty());
    }

    #[test]
    fn every_menu_entry_has_to_carry_the_arguments() {
        let good = "\tlinux\t/boot/vmlinuz-6 root=x ro init_on_free=1\n\
                    linux16 /boot/memtest86+x64.bin\n";
        check_menu(good, &["init_on_free=1"]).unwrap();
        check_menu(
            &format!("{good}linux /boot/vmlinuz-5 root=x\n"),
            &["init_on_free=1"],
        )
        .unwrap_err();
        check_menu("", &["init_on_free=1"]).unwrap_err();
    }

    #[test]
    fn a_failed_menu_check_restores_the_old_state() {
        let dir = tempfile::tempdir().unwrap();
        let drop_in = dir.path().join("60-tungral.cfg");
        let store = Store {
            sys: dir.path().into(),
            active: dir.path().join("active"),
            state: dir.path().join("state"),
            boot: "test".into(),
        };
        let text = render(&selected(&[]));
        let failing = |content: Option<&str>| {
            ensure!(content.is_none(), "menu lacks an argument");
            Ok(())
        };
        assert!(apply(&store, &drop_in, Some(&text), failing).is_err());
        assert!(!drop_in.exists());
        apply(&store, &drop_in, Some(&text), |_| Ok(())).unwrap();
        assert_eq!(fs::read_to_string(&drop_in).unwrap(), text);
        apply(&store, &drop_in, None, |_| Ok(())).unwrap();
        assert!(!drop_in.exists());
    }
}
