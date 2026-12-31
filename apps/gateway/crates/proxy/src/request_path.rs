//! One path for a request: the one the rules judge is the one sent.
//!
//! The rules match the request path as text, but the HTTP client that sends
//! it parses it as a URL first, and that parser rewrites it: `/a/../b` and
//! `/a/%2e%2e/b` become `/b`, and `\` becomes `/`. Judged before and sent
//! after, a request could satisfy the rule for one route and reach another.
//! A provider can also read more into a path than the parser does (`//` as
//! `/`, `%2F` as `/`, a second round of percent-decoding).
//!
//! So every door settles the path before anything reads it ([`settle`]):
//! - a path that could be read as another route is refused ([`Refusal`]);
//! - what is left is put in the exact spelling the client will send, and the
//!   request carries that from then on: rules, approvals, limits, logs and
//!   the upstream all see the same bytes.
//!
//! An encoded delimiter (`%2F`, `%3A`) is legitimate data: a branch named
//! `feature/x` is `feature%2Fx` in GitHub's API. The path is kept as sent,
//! and refused only when the rules would decide differently for the route a
//! provider that decodes it would run ([`other_reading`]).

use std::borrow::Cow;
use std::fmt::Write as _;

use hyper::http::uri::PathAndQuery;
use hyper::{Request, Uri};
use percent_encoding::percent_decode;
use policy_engine::PreviewDecision;

/// Why a path is refused. Holds nothing of the path itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Not a path that starts with `/`.
    NotAPath,
    /// A `.` or `..` segment, plain or encoded.
    DotSegment,
    /// A `\`, plain or encoded.
    Backslash,
    /// A control character, plain or encoded.
    Control,
    /// An empty segment (`//`).
    EmptySegment,
    /// A `/` encoded twice or more, or a path encoded over and over.
    NestedEncoding,
    /// A `%` that does not begin an escape.
    BadEscape,
    /// An encoded delimiter the rules decide differently once decoded.
    EncodedDelimiter,
}

impl Refusal {
    /// What is wrong, for the answer and the log.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::NotAPath => "it does not start with \"/\"",
            Self::DotSegment => "it has a \".\" or \"..\" segment",
            Self::Backslash => "it has a backslash",
            Self::Control => "it has a control character",
            Self::EmptySegment => "it has an empty segment (\"//\")",
            Self::NestedEncoding => "it is percent-encoded more than once",
            Self::BadEscape => "it has a \"%\" that is not followed by two hex digits",
            Self::EncodedDelimiter => {
                "it has an encoded delimiter (such as %2F), and the rules decide \
                 differently for the path once decoded"
            }
        }
    }
}

/// Rounds of percent-decoding looked through. A path that still changes
/// after them is refused.
const MAX_ROUNDS: usize = 4;

/// Refuse the request's path, or give the request the spelling that will be
/// sent. Called at each door before the path is read for anything.
pub fn settle<B>(req: &mut Request<B>) -> Result<(), Refusal> {
    let Some(sent) = req.uri().path_and_query() else {
        return Ok(());
    };
    let settled = canonical(sent.as_str())?;
    if settled == sent.as_str() {
        return Ok(());
    }
    let mut parts = req.uri().clone().into_parts();
    parts.path_and_query = Some(PathAndQuery::try_from(settled).map_err(|_| Refusal::NotAPath)?);
    *req.uri_mut() = Uri::from_parts(parts).map_err(|_| Refusal::NotAPath)?;
    Ok(())
}

/// The spelling of `path_and_query` that goes upstream, or why it is
/// refused. An escape for a character that needs none (`%71` for `q`) is
/// undone and hex digits are uppercased, both equivalent by RFC 3986 6.2.2,
/// so no spelling of a route slips past the rule that names it. What the URL
/// parser would encode is encoded here. The query's escapes are left alone.
pub fn canonical(path_and_query: &str) -> Result<String, Refusal> {
    let (path, query) = match path_and_query.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path_and_query, None),
    };
    if !path.starts_with('/') || path_and_query.contains('#') {
        return Err(Refusal::NotAPath);
    }
    if query.is_some_and(|q| q.bytes().any(|b| b.is_ascii_control())) {
        return Err(Refusal::Control);
    }
    let path = plain_escapes(path)?;
    check(&path)?;

    // The parser the HTTP client uses, on a scheme it treats as it treats
    // https. After the checks above all it can still do is escape.
    let mut url = String::from("https://path.invalid");
    url.push_str(&path);
    if let Some(query) = query {
        url.push('?');
        url.push_str(query);
    }
    let url = reqwest::Url::parse(&url).map_err(|_| Refusal::NotAPath)?;
    Ok(match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    })
}

/// Whether a credential put into the path left one the client would rewrite.
/// The operator's own `//` is theirs to send.
pub fn reshaped(path_and_query: &str) -> Option<Refusal> {
    canonical(path_and_query).err().filter(|refusal| {
        matches!(
            refusal,
            Refusal::NotAPath | Refusal::DotSegment | Refusal::Backslash | Refusal::Control
        )
    })
}

/// Undo escapes of unreserved characters, uppercase the others' digits.
fn plain_escapes(path: &str) -> Result<Cow<'_, str>, Refusal> {
    if !path.contains('%') {
        return Ok(Cow::Borrowed(path));
    }
    let mut out = String::with_capacity(path.len());
    let mut pieces = path.split('%');
    out.push_str(pieces.next().unwrap_or(""));
    for piece in pieces {
        let byte = piece
            .get(..2)
            .filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            .ok_or(Refusal::BadEscape)?;
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
        out.push_str(&piece[2..]);
    }
    Ok(Cow::Owned(out))
}

/// Refuse a path that is another path to the URL parser, or to a server that
/// decodes it, once or more.
fn check(path: &str) -> Result<(), Refusal> {
    let mut read = path.as_bytes().to_vec();
    check_reading(&read)?;
    if path.contains("//") {
        return Err(Refusal::EmptySegment);
    }
    let slashes = |bytes: &[u8]| bytes.iter().filter(|b| **b == b'/').count();
    for round in 1..=MAX_ROUNDS {
        let next: Vec<u8> = percent_decode(&read).collect();
        if next == read {
            return Ok(());
        }
        check_reading(&next)?;
        if round > 1 && slashes(&next) > slashes(&read) {
            return Err(Refusal::NestedEncoding);
        }
        read = next;
    }
    Err(Refusal::NestedEncoding)
}

fn check_reading(path: &[u8]) -> Result<(), Refusal> {
    if path.iter().any(u8::is_ascii_control) {
        return Err(Refusal::Control);
    }
    if path.contains(&b'\\') {
        return Err(Refusal::Backslash);
    }
    let dots = path.split(|b| *b == b'/').any(|segment| {
        // Some servers drop `;params` before they resolve the segment.
        let end = segment
            .iter()
            .position(|b| matches!(b, b';' | b'?' | b'#'))
            .unwrap_or(segment.len());
        matches!(&segment[..end], b"." | b"..")
    });
    if dots {
        return Err(Refusal::DotSegment);
    }
    Ok(())
}

/// Apps whose API documents an encoded `/` inside one path segment: a
/// project's `group%2Fproject`, a site's `https%3A%2F%2Fexample.com%2F`.
/// Their catalog rules count that as one segment, as the app does.
const SLASH_IN_SEGMENT: &[&str] = &["gitlab", "google-search-console"];

/// The path a server that decodes delimiters before routing would run, when
/// it is not the one sent. `path` is canonical. No query: rules read none.
fn other_reading(path: &str, keep_slash: bool) -> Option<String> {
    let path = path.split('?').next().unwrap_or(path);
    if !path.contains('%') {
        return None;
    }
    let mut out = String::with_capacity(path.len());
    let mut pieces = path.split('%');
    out.push_str(pieces.next().unwrap_or(""));
    for piece in pieces {
        let byte = piece
            .get(..2)
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match byte {
            Some(b'/') if !keep_slash => {
                // `//` is `/` to a server that collapses it.
                if !out.ends_with('/') {
                    out.push('/');
                }
                let rest = &piece[2..];
                out.push_str(rest.strip_prefix('/').unwrap_or(rest));
            }
            Some(
                b @ (b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
                | b':' | b'@'),
            ) => {
                out.push(char::from(b));
                out.push_str(&piece[2..]);
            }
            _ => {
                out.push('%');
                out.push_str(piece);
            }
        }
    }
    (out != path).then_some(out)
}

/// Whether the rules let the path through as sent and decide differently for
/// its [`other_reading`]. `decide` answers with the rules' decision and the
/// credentials a path gets, and must have no side effect. A path the rules
/// refuse as sent is theirs to answer.
pub fn decided_two_ways(
    host: &str,
    path: &str,
    decide: impl Fn(&str) -> (PreviewDecision, Vec<String>),
) -> bool {
    let keep_slash = apps::provider_for_host_and_path(common::util::strip_port(host), path)
        .is_some_and(|(provider, _)| SLASH_IN_SEGMENT.contains(&provider));
    let Some(other) = other_reading(path, keep_slash) else {
        return false;
    };
    let sent = decide(path);
    if matches!(
        sent.0,
        PreviewDecision::Blocked { .. } | PreviewDecision::BlockedByDefault
    ) {
        return false;
    }
    decide(&other) != sent
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the gateway's HTTP client puts on the wire for a path.
    fn on_the_wire(path: &str) -> String {
        let request = reqwest::Client::new()
            .get(format!("https://api.example.com{path}"))
            .build()
            .expect("a request");
        let url = request.url();
        match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        }
    }

    #[test]
    fn a_path_that_is_another_route_is_refused() {
        use Refusal::*;
        for (path, why) in [
            ("/allowed/../secret", DotSegment),
            ("/allowed/./secret", DotSegment),
            ("/allowed/..", DotSegment),
            ("/..", DotSegment),
            ("/allowed/%2e%2e/secret", DotSegment),
            ("/allowed/%2E%2e/secret", DotSegment),
            ("/allowed/.%2e/secret", DotSegment),
            ("/allowed/%2e/secret", DotSegment),
            ("/allowed/%252e%252e/secret", DotSegment),
            ("/allowed/%25252e%25252e/secret", DotSegment),
            ("/allowed/..%2Fsecret", DotSegment),
            ("/allowed/x%2F..%2F..%2Fsecret", DotSegment),
            ("/allowed/x%252F..%252Fsecret", DotSegment),
            ("/allowed/..;/secret", DotSegment),
            ("/allowed/..;v=1/secret", DotSegment),
            ("/allowed/..%3Bv/secret", DotSegment),
            ("/allowed/..\\secret", Backslash),
            ("/allowed\\secret", Backslash),
            ("/allowed/%5csecret", Backslash),
            ("/allowed/%255Csecret", Backslash),
            ("/allowed//secret", EmptySegment),
            ("//evil.example/secret", EmptySegment),
            ("/allowed/%00", Control),
            ("/allowed/%0d%0aX", Control),
            ("/allowed/%250a", Control),
            ("/allowed/%7f", Control),
            ("/allowed/\tsecret", Control),
            ("/allowed?a=\n", Control),
            ("/allowed/a%252Fb", NestedEncoding),
            ("/allowed/%2525252525", NestedEncoding),
            ("/allowed/%", BadEscape),
            ("/allowed/%2", BadEscape),
            ("/allowed/%zz", BadEscape),
            ("/allowed/%%32e%%32e/secret", BadEscape),
            ("/allowed/%é", BadEscape),
            ("*", NotAPath),
            ("", NotAPath),
            ("/a#b", NotAPath),
        ] {
            assert_eq!(canonical(path), Err(why), "{path}");
        }
    }

    /// Paths of the services in use, and data that only looks odd.
    #[test]
    fn an_ordinary_path_is_sent_as_it_came() {
        for path in [
            "/",
            "/?q=1",
            "/a?",
            "/a/",
            "/graphql",
            "/mcp/readonly",
            "/v1/data_sources/2f26ee68-df30-4251-aad4-8ddc420cba3d/query",
            "/acme/web.git/info/refs?service=git-upload-pack",
            "/acme/web.git/git-receive-pack",
            "/acme/.github.git/info/refs?service=git-receive-pack",
            "/repos/acme/web/branches/feature%2Fx",
            "/repos/acme/web/contents/docs/a%20b.md?ref=feature%2Fx",
            "/repos/acme/web/contents/100%25.md",
            "/repos/acme/web/labels/good%20first%20issue",
            "/repos/acme/web/contents/%C3%A9t%C3%A9.md",
            "/repos/acme/web/compare/main...feature%2Fx",
            "/repos/acme/web/contents/.github/..hidden/...",
            "/@scope%2Fpackage",
            "/v1/models/gemini:generateContent",
            "/storage/v1/b/bucket/o/folder%2F",
            // A query is data to every reader.
            "/search?q=../..%2F%5C%0A//x&next=https://a.example/../b",
        ] {
            assert_eq!(canonical(path).as_deref(), Ok(path), "{path}");
            assert_eq!(on_the_wire(path), path, "{path}");
        }
    }

    #[test]
    fn an_equivalent_spelling_becomes_the_one_the_rules_name() {
        for (path, sent) in [
            ("/graph%71l", "/graphql"),
            ("/%72epos/a%2Db/c%5Fd/%7Ee", "/repos/a-b/c_d/~e"),
            ("/file%2Etxt", "/file.txt"),
            ("/g%2fp", "/g%2Fp"),
            ("/bot{value}/getMe", "/bot%7Bvalue%7D/getMe"),
            ("/é", "/%C3%A9"),
            ("/a?q={\"a\":'b'}", "/a?q={%22a%22:%27b%27}"),
        ] {
            assert_eq!(canonical(path).as_deref(), Ok(sent), "{path}");
        }
    }

    /// The guarantee itself: settled once, neither the client nor a second
    /// pass changes a byte.
    #[test]
    fn what_is_settled_is_what_is_sent() {
        let pieces = [
            "a", "/", ".", "%2e", "%2E", "%2F", "%5c", "\\", "%25", "2e", "%71", "{", "\"", "^",
            "|", "'", ";", "%", "é", "?", "&", ":", "@", "%3A", "`", "[", "]", "<", " ",
        ];
        let mut settled = 0;
        for a in pieces {
            for b in pieces {
                for c in pieces {
                    for d in pieces {
                        let Ok(path) = canonical(&format!("/{a}{b}{c}{d}/z")) else {
                            continue;
                        };
                        settled += 1;
                        let url = reqwest::Url::parse(&format!("https://h.invalid{path}"))
                            .expect("a URL");
                        assert_eq!(url.as_str(), format!("https://h.invalid{path}"));
                        assert_eq!(canonical(&path).as_deref(), Ok(path.as_str()));
                    }
                }
            }
        }
        assert!(settled > 1000, "{settled}");
    }

    #[test]
    fn a_deeply_nested_escape_is_refused_quickly() {
        let path = format!("/{}", "%".to_string() + &"25".repeat(30_001));
        assert_eq!(canonical(&path), Err(Refusal::NestedEncoding));
    }

    #[test]
    fn settle_rewrites_the_request_and_keeps_its_authority() {
        let mut req = Request::builder()
            .uri("https://api.example.com:8443/graph%71l?a=%2e")
            .body(())
            .unwrap();
        settle(&mut req).expect("settled");
        assert_eq!(
            req.uri().to_string(),
            "https://api.example.com:8443/graphql?a=%2e"
        );

        let mut req = Request::builder().uri("/a/%2e%2e/b").body(()).unwrap();
        assert_eq!(settle(&mut req), Err(Refusal::DotSegment));
        let mut req = Request::builder()
            .method("OPTIONS")
            .uri("*")
            .body(())
            .unwrap();
        assert_eq!(settle(&mut req), Err(Refusal::NotAPath));
    }

    #[test]
    fn a_credential_that_reshapes_the_path_is_caught() {
        assert_eq!(reshaped("/bot123:abc/getMe"), None);
        assert_eq!(reshaped("/key//getMe"), None, "the operator's own path");
        assert_eq!(reshaped("/bot/../getMe"), Some(Refusal::DotSegment));
        assert_eq!(reshaped("/a\\b"), Some(Refusal::Backslash));
    }

    #[test]
    fn the_other_reading_decodes_delimiters_only() {
        for (path, slash_kept, other) in [
            ("/a/b", false, None),
            ("/a%20b/%25", false, None),
            ("/a%2Fb", false, Some("/a/b")),
            ("/a%2Fb", true, None),
            ("/a/%2F%2Fb%2F/c", false, Some("/a/b/c")),
            ("/m/x%3Arun?q=%2F", false, Some("/m/x:run")),
        ] {
            assert_eq!(
                other_reading(path, slash_kept).as_deref(),
                other,
                "{path} {slash_kept}"
            );
        }
    }

    #[test]
    fn an_encoded_delimiter_is_refused_only_where_the_rules_disagree() {
        // Every path is allowed but the Actions secrets.
        let decide = |path: &str| {
            let blocked = inject::path_matches(path, "/repos/*/*/actions/*");
            let decision = if blocked {
                PreviewDecision::Blocked {
                    rule_name: "no actions".into(),
                }
            } else {
                PreviewDecision::Allow
            };
            (decision, vec![])
        };
        let two_ways = |path| decided_two_ways("api.github.com", path, decide);
        assert!(two_ways("/repos/acme/web/actions%2Fsecrets"));
        assert!(two_ways("/repos/acme%2Fweb/actions/secrets"));
        assert!(!two_ways("/repos/acme/web/branches/feature%2Fx"));
        // Refused as sent: the rule answers, not this.
        assert!(!two_ways("/repos/acme/web/actions/a%2Fb"));

        // The credential would differ, the decision would not.
        let keyed = |path: &str| {
            let ids = inject::path_matches(path, "/repos/*/issues").then(|| "key".to_string());
            (PreviewDecision::Allow, ids.into_iter().collect())
        };
        assert!(decided_two_ways(
            "api.github.com",
            "/repos/a%2Fsecrets/issues",
            keyed
        ));

        // GitLab's own form of a project id.
        let project = |path: &str| {
            let read = inject::path_matches(path, "/api/v4/projects/*/repository/branches/*");
            let decision = if read {
                PreviewDecision::Allow
            } else {
                PreviewDecision::BlockedByDefault
            };
            (decision, vec![])
        };
        let path = "/api/v4/projects/group%2Fweb/repository/branches/main";
        assert!(!decided_two_ways("gitlab.com", path, project));
        assert!(decided_two_ways("other.example", path, project));
    }
}
