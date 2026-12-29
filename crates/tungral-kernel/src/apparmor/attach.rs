// SPDX-License-Identifier: MPL-2.0
//! Read which programs AppArmor profiles attach to, from the policy files and the loaded policy.

use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
};

const POLICY: &str = "etc/apparmor.d";
const LOADED: &str = "sys/kernel/security/apparmor/policy/profiles";
// Package and editor leftovers that apparmor_parser does not load.
const SKIPPED: [&str; 12] = [
    ".dpkg-new",
    ".dpkg-old",
    ".dpkg-dist",
    ".dpkg-bak",
    ".dpkg-remove",
    ".pacsave",
    ".pacnew",
    ".rpmnew",
    ".rpmsave",
    ".orig",
    ".rej",
    "~",
];
const LIMIT: usize = 4096;

/// A top-level profile header in a policy file.
#[derive(Debug)]
pub struct Declared {
    pub name: String,
    /// Path globs without variables or alternations. Empty when nothing attaches by path.
    pub patterns: Vec<String>,
    /// Location of the file, relative to the root that was searched.
    pub file: String,
    /// Listed in `disable/`, so the boot loader skips the file.
    pub disabled: bool,
}

/// A top-level profile held by the kernel.
#[derive(Debug)]
pub struct Loaded {
    pub name: String,
    pub mode: String,
    /// `None` when the kernel does not print the attachment.
    pub patterns: Option<Vec<String>>,
}

fn missing(error: &io::Error) -> bool {
    error.kind() == ErrorKind::NotFound
}

fn entries(dir: &Path) -> Result<Vec<PathBuf>> {
    let list = match fs::read_dir(dir) {
        Ok(list) => list,
        Err(e) if missing(&e) => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("Cannot list {}", dir.display())),
    };
    let mut paths = list
        .map(|entry| entry.map(|e| e.path()))
        .collect::<io::Result<Vec<_>>>()
        .with_context(|| format!("Cannot list {}", dir.display()))?;
    paths.sort();
    Ok(paths)
}

fn loadable(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| !n.starts_with('.') && !SKIPPED.iter().any(|s| n.ends_with(s)))
}

#[derive(Debug, PartialEq)]
enum Token {
    Word(String),
    Open,
    Close,
}

/// Split one line into words and block braces. Braces inside a word are alternations.
fn tokens(line: &str, depth: &mut usize, word: &mut String, out: &mut Vec<Token>) {
    let mut quoted = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                word.push(c);
                word.extend(chars.next());
            }
            '"' => quoted = !quoted,
            _ if quoted => word.push(c),
            '#' if word.is_empty() && *depth == 0 => break,
            '(' => {
                *depth += 1;
                word.push(c);
            }
            ')' => {
                *depth = depth.saturating_sub(1);
                word.push(c);
            }
            c if c.is_whitespace() && *depth == 0 => finish(word, out),
            c => word.push(c),
        }
    }
    if *depth == 0 {
        finish(word, out);
    } else {
        word.push(' ');
    }
}

fn finish(word: &mut String, out: &mut Vec<Token>) {
    let mut rest = std::mem::take(word);
    if rest == "{}" {
        out.extend([Token::Open, Token::Close]);
        return;
    }
    let braces = |s: &str| (s.matches('{').count(), s.matches('}').count());
    let (open, close) = braces(&rest);
    let opens = open > close && rest.ends_with('{');
    if opens {
        rest.pop();
    }
    let (open, close) = braces(&rest);
    if close > open && rest.starts_with('}') {
        rest.remove(0);
        out.push(Token::Close);
    }
    if !rest.is_empty() {
        out.push(Token::Word(rest));
    }
    if opens {
        out.push(Token::Open);
    }
}

fn include_target(line: &str) -> Option<(&str, bool)> {
    let rest = line
        .strip_prefix('#')
        .unwrap_or(line)
        .strip_prefix("include")?;
    if !rest.starts_with([' ', '\t', '<', '"']) {
        return None;
    }
    let mut rest = rest.trim_start();
    let optional = rest.strip_prefix("if exists");
    if let Some(after) = optional {
        rest = after.trim_start();
    }
    let target = match rest.chars().next()? {
        '<' => rest.get(..=rest.find('>')?)?,
        '"' => rest.get(..=1 + rest.get(1..)?.find('"')?)?,
        _ => rest.split_whitespace().next()?,
    };
    Some((target, optional.is_some()))
}

fn assignment(line: &str) -> Option<(&str, bool, &str)> {
    let (name, rest) = line.strip_prefix("@{")?.split_once('}')?;
    let rest = rest.trim_start();
    if let Some(values) = rest.strip_prefix("+=") {
        Some((name, true, values))
    } else {
        Some((name, false, rest.strip_prefix('=')?))
    }
}

struct Reader<'a> {
    root: &'a Path,
    variables: BTreeMap<String, Vec<String>>,
    included: BTreeSet<PathBuf>,
    /// Profile names with their unexpanded attachments.
    headers: Vec<(String, Option<String>)>,
}

impl Reader<'_> {
    fn include(&mut self, target: &str, optional: bool) -> Result<()> {
        let base = self.root.join(POLICY);
        let name = target.trim_matches(['<', '>', '"']);
        let path = match name.strip_prefix('/') {
            Some(absolute) => self.root.join(absolute),
            None => base.join(name),
        };
        let files = match fs::metadata(&path) {
            Ok(m) if m.is_dir() => entries(&path)?,
            Ok(_) => vec![path],
            // A staging tree can lack distribution includes. Unset variables then match anything.
            Err(e) if missing(&e) && (optional || self.root != Path::new("/")) => return Ok(()),
            Err(e) => return Err(e).with_context(|| format!("Cannot include {}", path.display())),
        };
        for file in files.into_iter().filter(|f| loadable(f)) {
            if self.included.insert(file.clone()) {
                ensure!(self.included.len() <= LIMIT, "Too many AppArmor includes");
                self.file(&file)?;
            }
        }
        Ok(())
    }

    fn file(&mut self, path: &Path) -> Result<()> {
        let bytes = fs::read(path).with_context(|| format!("Cannot read {}", path.display()))?;
        self.text(&String::from_utf8_lossy(&bytes))
    }

    fn text(&mut self, policy: &str) -> Result<()> {
        let (mut blocks, mut parens, mut word) = (0usize, 0usize, String::new());
        let mut header = Vec::new();
        for line in policy.lines() {
            let trimmed = line.trim();
            if blocks == 0 && parens == 0 {
                if let Some((target, optional)) = include_target(trimmed) {
                    self.include(target, optional)?;
                    continue;
                }
                if let Some((name, append, values)) = assignment(trimmed) {
                    let mut list = Vec::new();
                    tokens(values, &mut 0, &mut String::new(), &mut list);
                    let slot = self.variables.entry(name.into()).or_default();
                    if !append {
                        slot.clear();
                    }
                    slot.extend(list.into_iter().filter_map(|t| match t {
                        Token::Word(w) => Some(w),
                        _ => None,
                    }));
                    continue;
                }
            }
            let mut list = Vec::new();
            tokens(line, &mut parens, &mut word, &mut list);
            for token in list {
                match token {
                    Token::Word(w) if blocks == 0 => {
                        let ends_rule = w.ends_with(',');
                        header.push(w);
                        if ends_rule {
                            header.clear();
                        }
                    }
                    Token::Word(_) => {}
                    Token::Open => {
                        if blocks == 0 {
                            self.header(&header);
                            header.clear();
                        }
                        blocks += 1;
                    }
                    Token::Close => blocks = blocks.saturating_sub(1),
                }
            }
        }
        Ok(())
    }

    fn header(&mut self, words: &[String]) {
        let path = |w: &&String| w.starts_with('/') || w.starts_with("@{");
        let found = match words.first().map(String::as_str) {
            Some("profile") => words
                .get(1)
                .map(|name| (name, words.get(2).filter(path).or(Some(name).filter(path)))),
            _ => words.first().filter(path).map(|w| (w, Some(w))),
        };
        if let Some((name, attachment)) = found {
            self.headers.push((name.clone(), attachment.cloned()));
        }
    }
}

// Variables can name themselves. Past these bounds the pattern matches any path.
const EXPANDED: usize = 8192;

/// Replace variables with alternations. An unset variable matches any path.
fn substitute(pattern: &str, variables: &BTreeMap<String, Vec<String>>, depth: usize) -> String {
    let mut budget = LIMIT;
    replace(pattern, variables, depth, &mut budget).unwrap_or_else(|| "**".into())
}

fn replace(
    pattern: &str,
    variables: &BTreeMap<String, Vec<String>>,
    depth: usize,
    budget: &mut usize,
) -> Option<String> {
    let Some((before, rest)) = pattern.split_once("@{") else {
        return Some(pattern.into());
    };
    let Some((name, after)) = rest.split_once('}') else {
        return Some("**".into());
    };
    *budget = budget.checked_sub(1)?;
    let value = match variables.get(name).filter(|_| depth < 16) {
        Some(values) => {
            let values = values
                .iter()
                .map(|v| replace(v, variables, depth + 1, budget))
                .collect::<Option<Vec<_>>>()?;
            match values.as_slice() {
                [one] => one.clone(),
                many => format!("{{{}}}", many.join(",")),
            }
        }
        None => "**".into(),
    };
    let out = format!(
        "{before}{value}{}",
        replace(after, variables, depth, budget)?
    );
    (out.len() <= EXPANDED).then_some(out)
}

/// Expand `{a,b}` groups. Returns `None` when the result would be too large.
fn alternatives(pattern: &str, out: &mut Vec<String>) -> Option<()> {
    let bytes = pattern.as_bytes();
    let (mut depth, mut start, mut commas, mut i) = (0, 0, Vec::new(), 0);
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 1,
            b'{' => {
                if depth == 0 {
                    start = i;
                }
                depth += 1;
            }
            b',' if depth == 1 => commas.push(i),
            b'}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    let mut from = start + 1;
                    for to in commas.iter().copied().chain([i]) {
                        let next = [&pattern[..start], &pattern[from..to], &pattern[i + 1..]];
                        alternatives(&next.concat(), out)?;
                        from = to + 1;
                    }
                    return Some(());
                }
            }
            _ => {}
        }
        i += 1;
    }
    // Repeated separators collapse, as in the parser.
    let mut path = pattern.to_owned();
    while path.contains("//") {
        path = path.replace("//", "/");
    }
    out.push(path);
    (out.len() <= LIMIT).then_some(())
}

fn expand(pattern: &str) -> Vec<String> {
    let mut out = Vec::new();
    if alternatives(pattern, &mut out).is_none() {
        out = vec!["**".into()];
    }
    out
}

/// Match a glob without alternations: `*` and `?` stop at `/`, `**` does not.
pub fn matches(pattern: &str, path: &str) -> bool {
    fn glob(p: &[u8], s: &[u8], failed: &mut BTreeSet<(usize, usize)>) -> bool {
        if failed.contains(&(p.len(), s.len())) {
            return false;
        }
        let found = match p.first() {
            None => s.is_empty(),
            Some(b'*') => {
                let stars = p.iter().take_while(|&&c| c == b'*').count();
                let limit = match stars {
                    1 => s.iter().position(|&c| c == b'/').unwrap_or(s.len()),
                    _ => s.len(),
                };
                (0..=limit).any(|i| glob(&p[stars..], &s[i..], failed))
            }
            Some(b'?') => s.first().is_some_and(|&c| c != b'/') && glob(&p[1..], &s[1..], failed),
            Some(b'[') => match (p.iter().position(|&c| c == b']'), s.first()) {
                (Some(end), Some(&c)) => {
                    let negated = p.get(1) == Some(&b'^');
                    let set = &p[if negated { 2 } else { 1 }..end];
                    let mut inside = false;
                    let mut i = 0;
                    while i < set.len() {
                        if i + 2 < set.len() && set[i + 1] == b'-' {
                            inside |= (set[i]..=set[i + 2]).contains(&c);
                            i += 3;
                        } else {
                            inside |= set[i] == c;
                            i += 1;
                        }
                    }
                    inside != negated && glob(&p[end + 1..], &s[1..], failed)
                }
                _ => false,
            },
            Some(&c) => {
                let (c, used) = match p.get(1) {
                    Some(&next) if c == b'\\' => (next, 2),
                    _ => (c, 1),
                };
                s.first() == Some(&c) && glob(&p[used..], &s[1..], failed)
            }
        };
        if !found {
            failed.insert((p.len(), s.len()));
        }
        found
    }
    glob(pattern.as_bytes(), path.as_bytes(), &mut BTreeSet::new())
}

/// Whether a pattern names exactly one path.
pub fn literal(pattern: &str) -> bool {
    !pattern.contains(['*', '?', '['])
}

/// The expanded attachments of one policy text. Includes are read below `root`.
pub fn attachments(policy: &str, root: &Path) -> Result<Vec<String>> {
    let mut reader = Reader {
        root,
        variables: BTreeMap::new(),
        included: BTreeSet::new(),
        headers: Vec::new(),
    };
    reader.text(policy)?;
    Ok(reader
        .headers
        .iter()
        .filter_map(|(_, attachment)| attachment.as_deref())
        .flat_map(|a| expand(&substitute(a, &reader.variables, 0)))
        .collect())
}

/// Every top-level profile in the policy directory under `root`.
pub fn declared(root: &Path) -> Result<Vec<Declared>> {
    let dir = root.join(POLICY);
    let disabled: BTreeSet<_> = entries(&dir.join("disable"))?
        .into_iter()
        .filter_map(|p| p.file_name().map(ToOwned::to_owned))
        .collect();
    let mut result = Vec::new();
    for path in entries(&dir)?.into_iter().filter(|p| loadable(p)) {
        match fs::metadata(&path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => continue,
            Err(e) if missing(&e) => continue,
            Err(e) => return Err(e).with_context(|| format!("Cannot read {}", path.display())),
        }
        let mut reader = Reader {
            root,
            variables: BTreeMap::new(),
            included: BTreeSet::new(),
            headers: Vec::new(),
        };
        reader.file(&path)?;
        let name = path.file_name().unwrap_or_default();
        let file = format!("/{POLICY}/{}", name.to_string_lossy());
        for (profile, attachment) in &reader.headers {
            let patterns = attachment
                .as_deref()
                .map(|a| expand(&substitute(a, &reader.variables, 0)))
                .unwrap_or_default();
            result.push(Declared {
                name: profile.clone(),
                patterns,
                file: file.clone(),
                disabled: disabled.contains(name),
            });
        }
    }
    Ok(result)
}

/// Top-level profiles that the kernel reports under `root`.
pub fn loaded(root: &Path) -> Result<Vec<Loaded>> {
    let mut result = Vec::new();
    for dir in entries(&root.join(LOADED))? {
        let field = |name: &str| fs::read_to_string(dir.join(name)).map(|s| s.trim().to_owned());
        let (name, mode, attach) = match (field("name"), field("mode"), field("attach")) {
            (Ok(name), Ok(mode), Ok(attach)) => (name, mode, attach),
            // The profile was removed while the list was read.
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) if missing(&e) => continue,
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                return Err(e).with_context(|| format!("Cannot read {}", dir.display()));
            }
        };
        let patterns = match attach.as_str() {
            "<unknown>" => None,
            a if a.starts_with(['/', '{']) || a.contains("@{") => Some(expand(a)),
            _ => Some(Vec::new()),
        };
        result.push(Loaded {
            name,
            mode,
            patterns,
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A denied read makes the audit report a setting that is in place as missing.
    #[test]
    fn confined_programs_can_read_every_audited_sysctl() {
        let policies = [
            include_str!("../../../../configs/apparmor/tungral-profiles/tungrald"),
            include_str!("../../../../configs/apparmor/tungral-profiles/tungral-panel"),
        ];
        for policy in policies {
            let readable: Vec<_> = policy
                .lines()
                .filter_map(|line| line.trim().strip_suffix(" r,"))
                .filter(|rule| rule.starts_with("/proc/sys/"))
                .flat_map(expand)
                .collect();
            for line in crate::SYSCTL.lines() {
                let (key, _) = line.split_once('=').unwrap();
                let path = format!("/proc/sys/{}", key.trim().replace('.', "/"));
                assert!(
                    readable.iter().any(|rule| matches(rule, &path)),
                    "No profile rule reads {path}"
                );
            }
        }
    }

    #[test]
    fn globs() {
        for (pattern, path) in [
            ("/usr/lib/xorg/Xorg", "/usr/lib/xorg/Xorg"),
            ("/usr/lib/xorg/*", "/usr/lib/xorg/Xorg"),
            ("/usr/**/Xorg", "/usr/lib/xorg/Xorg"),
            ("/**", "/usr/bin/weston"),
            ("/usr/bin/westo?", "/usr/bin/weston"),
            ("/usr/bin/[vw]eston", "/usr/bin/weston"),
            ("/usr/bin/[^a-v]eston", "/usr/bin/weston"),
            ("/usr/bin/a\\*", "/usr/bin/a*"),
        ] {
            assert!(matches(pattern, path), "{pattern} {path}");
        }
        for (pattern, path) in [
            ("/usr/*/Xorg", "/usr/lib/xorg/Xorg"),
            ("/usr/*", "/usr/bin/weston"),
            ("/usr/bin/weston", "/usr/bin/weston-terminal"),
            ("/usr/bin/[^w]eston", "/usr/bin/weston"),
            ("/usr/bin?weston", "/usr/bin/weston"),
            ("/usr/bin/a\\*", "/usr/bin/ab"),
        ] {
            assert!(!matches(pattern, path), "{pattern} {path}");
        }
        assert!(!matches(&"**a".repeat(40), &"a".repeat(30)));
    }

    #[test]
    fn alternations_and_variables() {
        assert_eq!(
            expand("/{,usr/}{s,}bin/x"),
            ["/sbin/x", "/bin/x", "/usr/sbin/x", "/usr/bin/x"]
        );
        assert_eq!(expand("/a/{b,c{d,e}}"), ["/a/b", "/a/cd", "/a/ce"]);
        assert_eq!(expand(&"{a,b}".repeat(20)), ["**"]);
        let vars = BTreeMap::from([
            ("lib".into(), vec!["/usr/lib".into(), "/lib".into()]),
            ("xorg".into(), vec!["@{lib}/xorg/".into()]),
        ]);
        assert_eq!(
            expand(&substitute("@{xorg}/Xorg", &vars, 0)),
            ["/usr/lib/xorg/Xorg", "/lib/xorg/Xorg"]
        );
        assert_eq!(substitute("@{unset}/x", &vars, 0), "**/x");
        for value in ["@{a}@{a}@{a}@{a}", "/long/path/@{a}@{a}@{a}@{a}"] {
            let vars = BTreeMap::from([("a".into(), vec![value.into()])]);
            assert_eq!(substitute("@{a}", &vars, 0), "**");
        }
    }

    #[test]
    fn profile_headers() {
        let root = tempfile::tempdir().unwrap();
        let policy = root.path().join(POLICY);
        fs::create_dir_all(policy.join("tunables")).unwrap();
        fs::create_dir_all(policy.join("disable")).unwrap();
        let write = |name: &str, text: &str| fs::write(policy.join(name), text).unwrap();
        write("tunables/global", "@{lib}=/usr/lib\n@{lib}+=/lib # both\n");
        write(
            "a",
            "abi <abi/4.0>,\n#include <tunables/global>\n@{exec}=@{lib}/a/run\n\
             alias /x/ -> /y/,\nprofile first @{exec} flags=(complain, attach_disconnected) {\n\
             \x20 /etc/{a,b} r,\n  profile child /usr/bin/child {\n  }\n}\n\
             /usr/bin/second flags=(unconfined){\n}\nprofile third {\n}\n\
             profile \"quoted name\" \"/opt/with space/bin\" {}\n",
        );
        write(
            "b",
            "include <tunables/global>\n@{lib}/b {\n  @{lib}/b mr,\n}\n",
        );
        write("a.dpkg-old", "profile stale /usr/bin/stale {\n}\n");
        write("disable/b", "");
        let found = declared(root.path()).unwrap();
        let names: Vec<_> = found.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "first",
                "/usr/bin/second",
                "third",
                "quoted name",
                "@{lib}/b"
            ]
        );
        assert_eq!(found[0].patterns, ["/usr/lib/a/run", "/lib/a/run"]);
        assert_eq!(found[1].patterns, ["/usr/bin/second"]);
        assert!(found[2].patterns.is_empty());
        assert_eq!(found[3].patterns, ["/opt/with space/bin"]);
        assert_eq!(found[4].patterns, ["/usr/lib/b", "/lib/b"]);
        assert!(found[4].disabled && !found[0].disabled);
        assert_eq!(found[0].file, "/etc/apparmor.d/a");
    }

    #[test]
    fn loaded_attachments() {
        let root = tempfile::tempdir().unwrap();
        for (dir, name, attach) in [
            ("a.0", "hidden", "<unknown>"),
            ("b.1", "/usr/bin/b", "/usr/bin/b"),
            ("c.2", "c", "c"),
        ] {
            let path = root.path().join(LOADED).join(dir);
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("name"), format!("{name}\n")).unwrap();
            fs::write(path.join("mode"), "enforce\n").unwrap();
            fs::write(path.join("attach"), format!("{attach}\n")).unwrap();
        }
        let found = loaded(root.path()).unwrap();
        assert_eq!(found[0].patterns, None);
        assert_eq!(found[1].patterns, Some(vec!["/usr/bin/b".into()]));
        assert_eq!(found[2].patterns, Some(vec![]));
    }
}
