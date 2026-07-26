use envtui_core::{EnvironmentEntry, ParseDiagnostic, SensitiveValue};
use std::path::Path;
use thiserror::Error;

#[derive(Clone)]
pub struct ParsedFile {
    pub entries: Vec<EnvironmentEntry>,
    pub diagnostics: Vec<ParseDiagnostic>,
}

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("environment file is binary: {0}")]
    Binary(String),
    #[error("environment file is not valid UTF-8: {0}")]
    InvalidUtf8(String),
}

pub fn parse(path: &Path, bytes: &[u8]) -> Result<ParsedFile, ParseError> {
    if bytes.contains(&0) {
        return Err(ParseError::Binary(path.display().to_string()));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| ParseError::InvalidUtf8(path.display().to_string()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines: Vec<&str> = text.lines().collect();
    let mut entries = Vec::new();
    let mut diagnostics = Vec::new();
    let mut comments = Vec::new();
    let mut index = 0;

    while index < lines.len() {
        let raw = lines[index].trim_end_matches('\r');
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            comments.clear();
            index += 1;
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix('#') {
            comments.push(comment.trim().to_owned());
            index += 1;
            continue;
        }
        let start_line = index + 1;
        let mut logical = raw.to_owned();
        while needs_more_quoted_input(&logical) && index + 1 < lines.len() {
            index += 1;
            logical.push('\n');
            logical.push_str(lines[index].trim_end_matches('\r'));
        }
        match parse_entry(&logical, start_line, std::mem::take(&mut comments)) {
            Ok(entry) => entries.push(entry),
            Err(message) => diagnostics.push(ParseDiagnostic {
                line: start_line,
                message,
            }),
        }
        index += 1;
    }
    Ok(ParsedFile {
        entries,
        diagnostics,
    })
}

fn parse_entry(
    line: &str,
    line_number: usize,
    comments: Vec<String>,
) -> Result<EnvironmentEntry, String> {
    let mut input = line.trim_start();
    let exported = input
        .strip_prefix("export ")
        .map(|rest| {
            input = rest.trim_start();
            true
        })
        .unwrap_or(false);
    let Some(equal) = input.find('=') else {
        return Err("expected KEY=value".into());
    };
    let key = input[..equal].trim();
    if !valid_key(key) {
        return Err("invalid environment key".into());
    }
    let raw_value = input[equal + 1..].trim_start();
    let (value, quoted) =
        if let Some(quote) = raw_value.chars().next().filter(|c| "'\"".contains(*c)) {
            parse_quoted(raw_value, quote)?
        } else {
            (strip_inline_comment(raw_value).trim_end().to_owned(), false)
        };
    let dynamic = value.contains("$(") || value.contains("${") || value.contains('`');
    Ok(EnvironmentEntry {
        key: key.to_owned(),
        value: SensitiveValue::new(value),
        line: line_number,
        quoted,
        exported,
        dynamic,
        comments,
    })
}

fn parse_quoted(input: &str, quote: char) -> Result<(String, bool), String> {
    let mut value = String::new();
    let mut escaped = false;
    let mut closed_at = None;
    for (offset, ch) in input.char_indices().skip(1) {
        if quote == '"' && escaped {
            if matches!(ch, '"' | '\\') {
                value.push(ch);
            } else {
                value.push('\\');
                value.push(ch);
            }
            escaped = false;
        } else if quote == '"' && ch == '\\' {
            escaped = true;
        } else if ch == quote {
            closed_at = Some(offset + ch.len_utf8());
            break;
        } else {
            value.push(ch);
        }
    }
    if escaped {
        value.push('\\');
    }
    let end = closed_at.ok_or_else(|| "unterminated quoted value".to_owned())?;
    let remainder = input[end..].trim();
    if !remainder.is_empty() && !remainder.starts_with('#') {
        return Err("unexpected text after quoted value".into());
    }
    Ok((value, true))
}

fn needs_more_quoted_input(line: &str) -> bool {
    let Some(equal) = line.find('=') else {
        return false;
    };
    let value = line[equal + 1..].trim_start();
    let Some(quote) = value.chars().next().filter(|c| "'\"".contains(*c)) else {
        return false;
    };
    let mut escaped = false;
    for ch in value.chars().skip(1) {
        if quote == '"' && escaped {
            escaped = false;
        } else if quote == '"' && ch == '\\' {
            escaped = true;
        } else if ch == quote {
            return false;
        }
    }
    true
}

fn strip_inline_comment(value: &str) -> &str {
    let mut previous_whitespace = false;
    for (offset, ch) in value.char_indices() {
        if ch == '#' && previous_whitespace {
            return &value[..offset];
        }
        previous_whitespace = ch.is_whitespace();
    }
    value
}

fn valid_key(key: &str) -> bool {
    let mut chars = key.chars();
    chars
        .next()
        .is_some_and(|first| first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_syntax_without_execution() {
        let parsed = parse(
            Path::new(".env"),
            b"\xef\xbb\xbf# db\nexport DATABASE_URL=\"postgres://a=b\"\r\nEMPTY=\r\nCMD=$(id)\n",
        )
        .unwrap();
        assert_eq!(parsed.entries.len(), 3);
        assert_eq!(parsed.entries[0].value.expose(), "postgres://a=b");
        assert!(parsed.entries[0].exported);
        assert!(parsed.entries[2].dynamic);
    }

    #[test]
    fn preserves_duplicates_and_multiline_quotes() {
        let parsed = parse(Path::new(".env"), b"A=1\nA=2\nTEXT=\"one\n two\"\n").unwrap();
        assert_eq!(parsed.entries.len(), 3);
        assert_eq!(parsed.entries[2].value.expose(), "one\n two");
    }

    #[test]
    fn reports_malformed_lines_without_echoing_them() {
        let parsed = parse(Path::new(".env"), b"PASSWORD=secret\nbad line secret\n").unwrap();
        assert_eq!(parsed.diagnostics.len(), 1);
        assert!(!parsed.diagnostics[0].message.contains("secret"));
    }

    #[test]
    fn rejects_invalid_utf8_and_sanitizes_no_raw_line_into_errors() {
        let error = match parse(
            Path::new(".env"),
            &[0xff, b'S', b'E', b'C', b'R', b'E', b'T'],
        ) {
            Err(error) => error.to_string(),
            Ok(_) => panic!("invalid UTF-8 unexpectedly parsed"),
        };
        assert!(error.contains(".env"));
        assert!(!error.contains("SECRET"));
    }

    #[test]
    fn terminal_escape_sequences_remain_in_sensitive_storage_only() {
        let parsed = parse(Path::new(".env"), b"TOKEN=abc\x1b[31msecret\n").unwrap();
        assert_eq!(parsed.entries.len(), 1);
        assert!(parsed.entries[0].value.expose().contains('\u{1b}'));
        assert!(!format!("{:?}", parsed.entries[0].value).contains('\u{1b}'));
    }
}
