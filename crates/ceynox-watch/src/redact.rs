//! Best-effort command titles for reports and baselines, not raw recordings.

use std::ops::Range;

// Keep the list explicit: these are common spellings, not a secret detector.
const SECRET_OPTIONS: &[&str] = &["--token", "--password", "--secret", "--api-key", "--auth"];
const SECRET_SUFFIXES: &[&str] = &["TOKEN", "SECRET", "PASSWORD", "KEY"];

/// Hide recognizable credentials without changing the arguments that run or
/// the events written to a recording. Positional secrets are not recognizable.
pub fn command(text: &str) -> String {
    redact(text, 0)
}

/// Keep argument boundaries until sensitive values have been removed. Joining
/// first loses the boundary of an unquoted value that happens to contain spaces.
pub fn arguments<S: AsRef<str>>(args: &[S]) -> Vec<String> {
    let mut hide_next = false;
    args.iter()
        .map(|arg| {
            let arg = arg.as_ref();
            if hide_next {
                hide_next = false;
                return "***".into();
            }
            if SECRET_OPTIONS.contains(&arg) {
                hide_next = true;
                return arg.to_string();
            }
            if let Some((name, _)) = arg.split_once('=')
                && (SECRET_OPTIONS.contains(&name) || secret_name(name))
            {
                return format!("{name}=***");
            }
            if let Some((prefix, header, quote)) = authorization(arg) {
                return format!("{prefix}{}", quoted(&format!("{} ***", &header[.."authorization:".len()]), quote));
            }
            command(arg)
        })
        .collect()
}

fn redact(text: &str, depth: usize) -> String {
    let words = words(text);
    let mut out = String::with_capacity(text.len());
    let mut previous = 0;
    let mut i = 0;
    while i < words.len() {
        let span = &words[i];
        out.push_str(&text[previous..span.start]);
        let raw = &text[span.clone()];
        let (word, quote) = unquote(raw);
        let mut end = span.end;
        let replacement = if SECRET_OPTIONS.contains(&word) {
            if let Some(next) = words.get(i + 1) {
                out.push_str(raw);
                out.push_str(&text[span.end..next.start]);
                out.push_str(&masked(&text[next.clone()]));
                previous = next.end;
                i += 2;
                continue;
            }
            raw.to_string()
        } else if let Some((name, value)) = word.split_once('=')
            && (SECRET_OPTIONS.contains(&name) || secret_name(name))
        {
            quoted(&format!("{name}={}", masked(value)), quote)
        } else if let Some((prefix, header, header_quote)) = authorization(word) {
            if header["authorization:".len()..].trim().is_empty()
                && let Some(next) = words.get(i + 1)
            {
                end = next.end;
                i += 1;
                let (scheme, _) = unquote(&text[next.clone()]);
                if ["basic", "bearer", "digest", "negotiate"].iter().any(|s| scheme.eq_ignore_ascii_case(s))
                    && let Some(value) = words.get(i + 1)
                {
                    end = value.end;
                    i += 1;
                }
            }
            quoted(
                &format!("{prefix}{}", quoted(&format!("{} ***", &header[.."authorization:".len()]), header_quote)),
                quote,
            )
        } else if quote.is_some() && word.bytes().any(|b| b.is_ascii_whitespace()) && depth < 4 {
            // A shell -c script may itself be quoted in the displayed title.
            quoted(&redact(word, depth + 1), quote)
        } else {
            url_password(raw)
        };
        out.push_str(&replacement);
        previous = end;
        i += 1;
    }
    out.push_str(&text[previous..]);
    out
}

fn authorization(word: &str) -> Option<(&str, &str, Option<u8>)> {
    let (prefix, header) = if let Some(header) = word.strip_prefix("--header=") {
        ("--header=", header)
    } else if let Some(header) = word.strip_prefix("-H") {
        ("-H", header)
    } else {
        ("", word)
    };
    let (header, quote) = unquote(header);
    header.to_ascii_lowercase().starts_with("authorization:").then_some((prefix, header, quote))
}

fn secret_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else { return false };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && SECRET_SUFFIXES.iter().any(|suffix| name.to_ascii_uppercase().ends_with(suffix))
}

fn masked(word: &str) -> String {
    quoted("***", unquote(word).1)
}

fn quoted(word: &str, quote: Option<u8>) -> String {
    match quote {
        Some(q) => format!("{}{word}{}", q as char, q as char),
        None => word.to_string(),
    }
}

fn unquote(word: &str) -> (&str, Option<u8>) {
    if word.len() >= 2 {
        let first = word.as_bytes()[0];
        if matches!(first, b'\'' | b'"') && word.as_bytes().last() == Some(&first) {
            return (&word[1..word.len() - 1], Some(first));
        }
    }
    (word, None)
}

fn url_password(word: &str) -> String {
    let Some(scheme) = word.find("://") else { return word.to_string() };
    let start = scheme + 3;
    let authority_end = word[start..].find(['/', '?', '#']).map_or(word.len(), |n| start + n);
    let authority = &word[start..authority_end];
    let Some(at) = authority.rfind('@') else { return word.to_string() };
    let Some(colon) = authority[..at].find(':') else { return word.to_string() };
    format!("{}***{}", &word[..start + colon + 1], &word[start + at..])
}

/// Retain byte offsets and spelling; this is a bounded shell-word scan, not
/// an interpreter. No interpolation or execution is involved.
fn words(text: &str) -> Vec<Range<usize>> {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let start = i;
        let mut quote = None;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\\' && quote != Some(b'\'') && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if Some(b) == quote {
                quote = None;
            } else if quote.is_none() {
                if b.is_ascii_whitespace() {
                    break;
                }
                if matches!(b, b'\'' | b'"') {
                    quote = Some(b);
                }
            }
            i += 1;
        }
        spans.push(start..i);
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argument_boundaries_keep_entire_secret_values_hidden() {
        let input = [
            "tool",
            "--token",
            "synthetic token tail",
            "--password=synthetic password tail",
            "SERVICE_KEY=synthetic key tail",
            "-H",
            "Authorization: Bearer synthetic header tail",
            "--secret",
            "synthetic 'quoted' tail",
            "ordinary argument",
        ];
        assert_eq!(
            arguments(&input),
            [
                "tool",
                "--token",
                "***",
                "--password=***",
                "SERVICE_KEY=***",
                "-H",
                "Authorization: ***",
                "--secret",
                "***",
                "ordinary argument"
            ]
        );
        assert_eq!(input[2], "synthetic token tail");
        assert_eq!(
            arguments(&["curl", "https://user:pa'ss@example.com/path"]),
            ["curl", "https://user:***@example.com/path"]
        );
    }

    #[test]
    fn options_and_assignments() {
        for name in SECRET_OPTIONS {
            assert_eq!(command(&format!("tool {name} fake-secret --verbose")), format!("tool {name} *** --verbose"));
            assert_eq!(command(&format!("tool {name}='two words'")), format!("tool {name}='***'"));
            assert_eq!(command(&format!("tool {name} \"two words\"")), format!("tool {name} \"***\""));
        }
        for name in ["TOKEN", "MY_SECRET", "SERVICE_PASSWORD", "API_KEY", "api_key"] {
            assert_eq!(command(&format!("env {name}=fake-secret tool")), format!("env {name}=*** tool"));
        }
        assert_eq!(command("env API_KEY='two words' tool"), "env API_KEY='***' tool");
    }

    #[test]
    fn headers_and_url_passwords() {
        assert_eq!(
            command("curl -H 'Authorization: Bearer fake-token' https://user:fake-password@example.com/a"),
            "curl -H 'Authorization: ***' https://user:***@example.com/a"
        );
        assert_eq!(
            command("curl -H Authorization: Bearer fake-token https://example.com"),
            "curl -H Authorization: *** https://example.com"
        );
        assert_eq!(
            command("curl --header=\"authorization: Basic fake-token\""),
            "curl --header=\"authorization: ***\""
        );
        assert_eq!(
            command("curl --header=Authorization: Bearer fake-token https://example.com"),
            "curl --header=Authorization: *** https://example.com"
        );
        assert_eq!(command("curl -HAuthorization:Bearer-fake"), "curl -HAuthorization: ***");
        assert_eq!(command("curl 'https://user:p:a:ss@[::1]/path?q=ok'"), "curl 'https://user:***@[::1]/path?q=ok'");
        assert_eq!(
            command("tool --url=https://user:fake-password@example.com"),
            "tool --url=https://user:***@example.com"
        );
    }

    #[test]
    fn scripts_unicode_and_incomplete_input() {
        assert_eq!(command("bash -c 'tool --token fake-token; echo done'"), "bash -c 'tool --token *** echo done'");
        assert_eq!(command("tool --token '秘密 value'"), "tool --token '***'");
        assert_eq!(command("tool --token"), "tool --token");
        assert_eq!(command("tool --token 'fake-unfinished"), "tool --token ***");
        assert_eq!(command("Authorization:"), "Authorization: ***");
    }

    #[test]
    fn ordinary_text_is_unchanged_and_redaction_is_idempotent() {
        for text in [
            "",
            "npm ci",
            "tool  --verbose\tfile",
            "curl https://user@example.com/a",
            "tool --token-count=3",
            "tool bare-positional-secret",
            "NAME=value command",
        ] {
            assert_eq!(command(text), text);
        }
        for text in [
            "tool --token fake",
            "curl -H 'Authorization: Bearer fake'",
            "env API_KEY=fake curl https://u:p@example.com",
        ] {
            assert_eq!(command(&command(text)), command(text));
        }
    }

    #[test]
    fn shared_outputs_hide_secrets_but_the_raw_event_does_not() {
        use crate::{
            baseline::Baseline,
            classify::Classifier,
            event::{Event, What},
            render::{Header, Style},
            report::Report,
        };

        let args = [
            "curl",
            "--token",
            "synthetic-token-26",
            "--password=synthetic-password-26",
            "-H",
            "Authorization: Bearer synthetic-auth-26",
            "https://user:synthetic-url-26@example.com",
            "SERVICE_KEY=synthetic-key-26",
        ];
        let event = Event {
            ts: 1,
            pid: 123,
            what: What::Exec {
                ppid: 1,
                uid: 501,
                exe: "/usr/bin/curl".into(),
                argv: args.iter().map(|s| s.to_string()).collect(),
                cwd: None,
                existing: false,
            },
        };
        let raw = serde_json::to_string(&event).expect("serialize event");
        let mut report = Report::new(Classifier::new(None));
        report.ingest(&event);
        let style = Style { color: false, width: 100, base: None };
        let header = Header { title: args.join(" "), elapsed_ms: 1, exit: None };
        let baseline = Baseline::of(&report, &header.title, &style);
        let outputs = [
            baseline.to_json(),
            crate::export::markdown(&report, &header, &style, None),
            crate::export::html(&report, &header, &style, None),
            crate::render::summary(&report, &header, &style),
        ];
        for secret in
            ["synthetic-token-26", "synthetic-password-26", "synthetic-auth-26", "synthetic-url-26", "synthetic-key-26"]
        {
            assert!(raw.contains(secret));
            for output in &outputs {
                assert!(!output.contains(secret), "shared output exposed {secret}");
            }
        }
        assert_eq!(serde_json::to_string(&event).expect("serialize unchanged event"), raw);
        assert_eq!(report.procs[0].argv[2], "synthetic-token-26");
        let earlier = Baseline { command: "an older unsanitized title".into(), ..baseline.clone() };
        assert!(baseline.since(&earlier).new.is_empty());
    }

    #[test]
    fn nested_headers_and_long_inputs_do_not_recurse() {
        let input = format!("{}ordinary", "--header=".repeat(10_000));
        assert_eq!(command(&input), input);
        assert_eq!(command("tool --token \"a\\\"b\" next"), "tool --token \"***\" next");
        assert_eq!(command("tool --token ''"), "tool --token '***'");
    }
}
