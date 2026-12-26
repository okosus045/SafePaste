use regex::Regex;
use serde_json::{json, Value};
use std::{collections::HashSet, io::Read, path::Path, sync::OnceLock};
use unicode_general_category::{get_general_category, GeneralCategory};
pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_WARNINGS: usize = 500;
include!("rules.rs");
static COMPILED: OnceLock<Vec<Regex>> = OnceLock::new();
static SPECIAL: OnceLock<[Regex; 3]> = OnceLock::new();
const NOTICE:&str="Heuristic text inspection only. No finding does not mean safe. Commands have not been executed.";
#[derive(Debug)]
struct Finding {
    line: usize,
    category: &'static str,
    severity: &'static str,
    explanation: &'static str,
}
impl Finding {
    fn json(&self) -> Value {
        json!({"line":self.line,"category":self.category,"severity":self.severity,"explanation":self.explanation})
    }
}
pub fn decode(bytes: Vec<u8>) -> Result<String, String> {
    if bytes.len() > MAX_BYTES {
        return Err("Input exceeds 256 KiB".into());
    }
    String::from_utf8(
        bytes
            .strip_prefix(&[0xef, 0xbb, 0xbf])
            .unwrap_or(&bytes)
            .to_vec(),
    )
    .map_err(|_| "Input must be UTF-8 text".into())
}
pub fn read_text(path: &Path) -> Result<String, String> {
    let text = path.to_string_lossy();
    if text.starts_with("\\\\") || text.starts_with("//") {
        return Err("Remote paths are not supported".into());
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| "Unable to read selected file")?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err("Choose a regular local text file".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err("Choose a regular local text file".into());
        }
    }
    if meta.len() > MAX_BYTES as u64 {
        return Err("Input exceeds 256 KiB".into());
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x00200000);
    }
    let f = opts
        .open(path)
        .map_err(|_| "Unable to read selected file")?;
    let opened = f.metadata().map_err(|_| "Unable to read selected file")?;
    if !opened.is_file() || opened.len() != meta.len() {
        return Err("Selected file changed while opening".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (opened.dev(), opened.ino()) {
            return Err("Selected file changed while opening".into());
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if opened.file_attributes() & 0x400 != 0 {
            return Err("Choose a regular local text file".into());
        }
    }
    let mut b = Vec::new();
    (&f).take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut b)
        .map_err(|_| "Unable to read selected file")?;
    let after = f
        .metadata()
        .map_err(|_| "Selected file changed during read")?;
    if after.len() != opened.len()
        || after.modified().ok() != opened.modified().ok()
        || b.len() as u64 != opened.len()
    {
        return Err("Selected file changed during read".into());
    }
    decode(b)
}
pub fn analyze(text: &str) -> Result<Value, String> {
    if text.len() > MAX_BYTES {
        return Err("Input exceeds 256 KiB".into());
    }
    let rules = COMPILED.get_or_init(|| {
        RULES
            .iter()
            .map(|r| Regex::new(&format!("(?i){}", r.2)).unwrap())
            .collect()
    });
    let [network,pipe,cont]=SPECIAL.get_or_init(||[
 Regex::new(r"(?i)\b(?:curl(?:\.exe)?|wget|invoke-webrequest|invoke-restmethod|iwr|irm)\b").unwrap(),
 Regex::new(r"(?i)\|\s*(?:&\s*)?(?:bash|sh|zsh|fish|pwsh|powershell(?:\.exe)?|cmd(?:\.exe)?|iex|invoke-expression)\b").unwrap(),
 Regex::new(r"(?:\\|`|\^)\s*$").unwrap()]);
    let rows: Vec<_> = text.split('\n').collect();
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen = HashSet::new();
    let mut omitted = 0;
    let mut add = |line, c, s, e| {
        if seen.insert((line, c)) {
            if findings.len() < MAX_WARNINGS {
                findings.push(Finding {
                    line,
                    category: c,
                    severity: s,
                    explanation: e,
                })
            } else {
                omitted += 1
            }
        }
    };
    let mut previous = "";
    let mut joined_network = false;
    for (i, row) in rows.iter().enumerate() {
        let n = i + 1;
        for (r, regex) in RULES.iter().zip(rules) {
            if regex.is_match(row) {
                add(n, r.0, r.1, r.3)
            }
        }
        if row.char_indices().any(|(idx, ch)| {
            let cat = get_general_category(ch);
            (matches!(
                cat,
                GeneralCategory::Format
                    | GeneralCategory::Control
                    | GeneralCategory::LineSeparator
                    | GeneralCategory::ParagraphSeparator
            ) && ch != '\t'
                && ch != '\r')
                || (ch == '\r' && (idx != row.len() - 1 || n == rows.len()))
        }) {
            add(
                n,
                "hidden-character",
                "high",
                "Invisible, control or unusual line-separator character detected.",
            )
        }
        if cont.is_match(row) {
            add(
                n,
                "continuation",
                "warning",
                "A possible line continuation can conceal a joined command.",
            )
        }
        let combined = format!("{previous} {row}");
        let net = joined_network || network.is_match(&combined);
        if net && pipe.is_match(&combined) {
            add(
                n,
                "network-to-shell",
                "high",
                "Possible direct transfer of network content into an interpreter.",
            )
        }
        let continues = cont.is_match(row) || row.trim_end().ends_with('|');
        previous = if continues { row } else { "" };
        joined_network = net && continues;
    }
    if rows.len() > 1 && rows[1..].iter().any(|r| !r.trim().is_empty()) {
        add(
            1,
            "multiple-lines",
            "warning",
            "Pasted text contains multiple nonempty lines; a shell can execute more than one.",
        )
    }
    findings.sort_by_key(|r| (r.line, r.category));
    Ok(
        json!({"input_bytes":text.len(),"line_count":rows.len(),"warning_count":findings.len(),"omitted_warnings":omitted,"findings":findings.iter().map(Finding::json).collect::<Vec<_>>(),"notice":NOTICE}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    fn has(s: &str, c: &str) -> bool {
        analyze(s).unwrap()["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["category"] == c)
    }
    #[test]
    fn normal() {
        assert_eq!(analyze("").unwrap()["warning_count"], 0);
        assert_eq!(analyze("echo hello").unwrap()["warning_count"], 0);
    }
    #[test]
    fn lexical() {
        for (x, c) in [
            ("example remove-item placeholder", "delete"),
            ("example DEL placeholder", "delete"),
            ("example format-volume placeholder", "disk-reset"),
            ("documentation sudo placeholder", "system-change"),
            ("documentation curl placeholder", "network"),
            ("documentation invoke-expression placeholder", "execution"),
            ("placeholder --password=FIXTURE_ONLY", "credential"),
            ("Authorization: Bearer FIXTURE_ONLY", "credential"),
            ("documentation encodedcommand placeholder", "encoded-input"),
        ] {
            assert!(has(x, c), "{c}");
        }
    }
    #[test]
    fn pipelines() {
        assert!(has(
            "documentation curl placeholder | bash",
            "network-to-shell"
        ));
        assert!(has(
            "documentation curl placeholder |\n bash",
            "network-to-shell"
        ));
        assert!(has(
            "documentation curl placeholder\\\n example |\n bash",
            "network-to-shell"
        ));
    }
    #[test]
    fn multiline() {
        assert!(has("one\ntwo", "multiple-lines"));
        assert!(has("some text \\\n next", "continuation"));
    }
    #[test]
    fn unicode() {
        assert!(has("hello\u{202e}world", "hidden-character"));
        assert!(!has("hello\r\nworld", "hidden-character"));
        assert!(has("hello\r", "hidden-character"));
    }
    #[test]
    fn no_literals() {
        let v = analyze("password=FIXTURE_ONLY very-private-command-line")
            .unwrap()
            .to_string();
        assert!(!v.contains("FIXTURE_ONLY"));
        assert!(!v.contains("very-private-command-line"));
    }
    #[test]
    fn cap() {
        assert!(
            analyze(&"documentation DEL\n".repeat(501)).unwrap()["omitted_warnings"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert!(analyze(&"A".repeat(MAX_BYTES + 1)).is_err());
    }
    #[test]
    fn utf8() {
        assert_eq!(decode(vec![0xef, 0xbb, 0xbf, b'a']).unwrap(), "a");
        assert!(decode(vec![0xff]).is_err());
    }
}
