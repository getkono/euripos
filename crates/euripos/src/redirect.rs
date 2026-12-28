//! Following redirects (RFC 9110 §15.4): which responses are followed, the
//! request each one turns into, and resolving `Location` against the
//! request's URI (RFC 3986 §5).
//!
//! See docs/design/parity.md, "Redirects".

use std::fmt::Write as _;

use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};

use crate::pool::Dst;

/// How many redirects a request follows by default before failing.
pub(crate) const DEFAULT_MAX_REDIRECTS: u32 = 10;

/// The request a redirect turns into.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Redirect {
    pub(crate) method: Method,
    pub(crate) uri: Uri,
    /// Whether the request body is sent again: `307` and `308` keep it, and
    /// `301` and `302` keep it unless they turn a `POST` into a `GET`.
    pub(crate) keep_body: bool,
}

/// The redirect a response with `status` and `location` to a request of
/// `method` for `uri` asks for, or `None` when the response is the answer:
/// it is not a redirect the client follows, or its `Location` is missing
/// or not an `http` or `https` URI.
pub(crate) fn follow(
    status: StatusCode,
    location: Option<&HeaderValue>,
    method: &Method,
    uri: &Uri,
) -> Option<Redirect> {
    let (method, keep_body) = match status {
        // RFC 9110 §15.4.2 and §15.4.3: a user agent may change POST to GET,
        // as every browser does.
        StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND if method == Method::POST => {
            (Method::GET, false)
        }
        StatusCode::MOVED_PERMANENTLY
        | StatusCode::FOUND
        | StatusCode::TEMPORARY_REDIRECT
        | StatusCode::PERMANENT_REDIRECT => (method.clone(), true),
        // §15.4.4: the target is fetched with GET (HEAD stays HEAD).
        StatusCode::SEE_OTHER if method == Method::HEAD => (Method::HEAD, false),
        StatusCode::SEE_OTHER => (Method::GET, false),
        // 300 needs a choice, 304 answers a conditional request, 305 and
        // 306 are deprecated (§15.4.6, §15.4.7).
        _ => return None,
    };
    let uri = resolve(uri, location?.to_str().ok()?)?;
    matches!(uri.scheme_str(), Some("http" | "https")).then_some(Redirect {
        method,
        uri,
        keep_body,
    })
}

/// Removes from `headers`, the caller's headers for a request redirected
/// from `from` to `to`, those that must not follow it (RFC 9110 §15.4):
/// credentials, values marked sensitive and `Host` when the origin changes,
/// and the body's headers when the body is not sent again.
pub(crate) fn strip(headers: &mut HeaderMap, from: &Uri, to: &Uri, keep_body: bool) {
    let same_origin = matches!(
        (Dst::from_uri(from), Dst::from_uri(to)),
        (Ok(from), Ok(to)) if from == to
    );
    if !same_origin {
        let sensitive: Vec<_> = headers
            .iter()
            .filter(|(_, value)| value.is_sensitive())
            .map(|(name, _)| name.clone())
            .collect();
        for name in [
            header::AUTHORIZATION,
            header::PROXY_AUTHORIZATION,
            header::COOKIE,
            header::HOST,
        ]
        .into_iter()
        .chain(sensitive)
        {
            headers.remove(name);
        }
    }
    if !keep_body {
        for name in [
            header::CONTENT_TYPE,
            header::CONTENT_LENGTH,
            header::CONTENT_ENCODING,
            header::CONTENT_LANGUAGE,
            header::CONTENT_LOCATION,
            header::TRANSFER_ENCODING,
        ] {
            headers.remove(name);
        }
    }
}

/// `reference` resolved against `base` (RFC 3986 §5.2), without its
/// fragment, or `None` when the result is not a valid URI. Characters a path
/// or query may not hold, such as a space, are percent-encoded.
pub(crate) fn resolve(base: &Uri, reference: &str) -> Option<Uri> {
    let reference = reference
        .split_once('#')
        .map_or(reference, |(head, _)| head);
    let parts = Reference::parse(reference);
    let path = encode(parts.path, " \"<>^`{}");
    let query = parts.query.map(|query| encode(query, " \"<>'"));
    let parts = Reference {
        path: &path,
        query: query.as_deref(),
        ..parts
    };
    let base_scheme = base.scheme_str()?;
    let base_authority = base.authority()?.as_str();
    let (scheme, authority, path, query) = if let Some(scheme) = parts.scheme {
        (
            scheme,
            // Without `//` it names no host (RFC 9110 §4.2.1); the path is
            // not one.
            parts.authority?,
            remove_dot_segments(parts.path),
            parts.query,
        )
    } else if let Some(authority) = parts.authority {
        (
            base_scheme,
            authority,
            remove_dot_segments(parts.path),
            parts.query,
        )
    } else if parts.path.is_empty() {
        (
            base_scheme,
            base_authority,
            base.path().to_owned(),
            parts.query.or(base.query()),
        )
    } else if parts.path.starts_with('/') {
        (
            base_scheme,
            base_authority,
            remove_dot_segments(parts.path),
            parts.query,
        )
    } else {
        // §5.2.3: the base's path up to its last segment, then the reference.
        let directory = base.path().rsplit_once('/').map_or("", |(dir, _)| dir);
        let merged = format!("{directory}/{}", parts.path);
        (
            base_scheme,
            base_authority,
            remove_dot_segments(&merged),
            parts.query,
        )
    };
    let path = if path.is_empty() { "/" } else { &path };
    let query = query.map(|query| format!("?{query}")).unwrap_or_default();
    format!("{scheme}://{authority}{path}{query}").parse().ok()
}

/// `text` with each character of `set`, all ASCII, percent-encoded (RFC 3986
/// §2.1). Escapes already in `text` are kept: `%` is in neither set
/// [`resolve`] passes, the URL Standard's path and special-query
/// percent-encode sets without the controls and non-ASCII characters.
fn encode(text: &str, set: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if set.contains(c) {
            // Writing to a `String` never fails.
            let _ = write!(out, "%{:02X}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// A URI reference split into its components (RFC 3986 §3, Appendix B).
struct Reference<'a> {
    scheme: Option<&'a str>,
    authority: Option<&'a str>,
    path: &'a str,
    query: Option<&'a str>,
}

impl<'a> Reference<'a> {
    fn parse(reference: &'a str) -> Self {
        let (rest, query) = match reference.split_once('?') {
            Some((rest, query)) => (rest, Some(query)),
            None => (reference, None),
        };
        // A scheme is a letter, then letters, digits, `+`, `-` and `.`,
        // before the first `:` and before any `/` (§3.1, §4.2).
        let (scheme, rest) = match rest.split_once(':') {
            Some((scheme, after))
                if scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                    && scheme
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) =>
            {
                (Some(scheme), after)
            }
            _ => (None, rest),
        };
        let (authority, path) = match rest.strip_prefix("//") {
            Some(after) => {
                let end = after.find('/').unwrap_or(after.len());
                (Some(&after[..end]), &after[end..])
            }
            None => (None, rest),
        };
        Self {
            scheme,
            authority,
            path,
            query,
        }
    }
}

/// `path` with its `.` and `..` segments applied (RFC 3986 §5.2.4).
fn remove_dot_segments(path: &str) -> String {
    let mut input = path;
    let mut output = String::with_capacity(path.len());
    while !input.is_empty() {
        if let Some(rest) = input
            .strip_prefix("../")
            .or_else(|| input.strip_prefix("./"))
        {
            input = rest;
        } else if input.starts_with("/./") {
            input = &input[2..];
        } else if input == "/." {
            input = "/";
        } else if input.starts_with("/../") || input == "/.." {
            input = if input == "/.." { "/" } else { &input[3..] };
            let cut = output.rfind('/').unwrap_or(0);
            output.truncate(cut);
        } else if input == "." || input == ".." {
            input = "";
        } else {
            let start = usize::from(input.starts_with('/'));
            let end = input[start..]
                .find('/')
                .map_or(input.len(), |at| at + start);
            output.push_str(&input[..end]);
            input = &input[end..];
        }
    }
    output
}

/// The request's URI and the `Location` that an input of [`check`] holds, or
/// `None` for one that `check` skips.
#[cfg(any(test, fuzzing))]
pub(crate) fn check_input(input: &[u8]) -> Option<(Uri, HeaderValue)> {
    let mut lines = input.splitn(2, |&byte| byte == b'\n');
    let base = Uri::try_from(lines.next()?).ok()?;
    let location = HeaderValue::from_bytes(lines.next()?).ok()?;
    Some((base, location))
}

/// Checks what must hold for any `Location`, `input` being the URI of the
/// request, a line feed and the header's value: it is resolved without a
/// panic, to an `http` or `https` URI on the origin of the request or on one
/// that the header names after `//`.
#[cfg(any(test, fuzzing))]
pub(crate) fn check(input: &[u8]) {
    let Some((base, location)) = check_input(input) else {
        return;
    };
    let Some(redirect) = follow(StatusCode::FOUND, Some(&location), &Method::GET, &base) else {
        return;
    };
    let target = redirect.uri;
    let authority = target.authority().expect("an authority").as_str();
    let location = location.to_str().expect("followed only as text");
    assert!(
        base.authority().is_some_and(|base| base == authority)
            || location.contains(&format!("//{authority}")),
        "{location:?} led to {authority:?}"
    );
    assert!(target.path().starts_with('/'));
    // The base's own path and query are kept as they are; what is resolved
    // once more is settled.
    let settle = |uri: &Uri| resolve(uri, &uri.to_string()).expect("a URI resolves to itself");
    let settled = settle(&target);
    assert_eq!(settle(&settled), settled);
    assert!(
        !settled
            .path()
            .split('/')
            .any(|segment| matches!(segment, "." | ".."))
    );
}

#[cfg(test)]
mod tests {
    use super::{Redirect, check, follow, remove_dot_segments, resolve, strip};
    use crate::property::{bytes, config};
    use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
    use proptest::prelude::{prop_assert_eq, proptest};

    proptest! {
        #![proptest_config(config())]

        #[test]
        fn any_location_leads_where_it_says(
            input in bytes(b"http://a.example/b/c;d?e\nhttps://f.example:8443/../g h/./i?j#k"),
            text in "(https?:|HTTP:|//|/|\\.\\.?/|[?#]|@|:[0-9]{0,6}|[a-z.]{1,8}|[ -~]){0,10}",
        ) {
            check(&input);
            check(format!("https://a.example/b/c?d\n{text}").as_bytes());
        }

        #[test]
        fn a_uri_resolves_to_itself(
            uri in "https?://[a-z]{1,8}(:[1-9][0-9]{0,3})?(/[a-z0-9%~_-]{0,8}){1,4}(\\?[a-z=&/?]{0,8})?",
        ) {
            let base = Uri::from_static("http://a.example/b/c?d");
            prop_assert_eq!(resolve(&base, &uri), Some(uri.parse().expect("a URI")));
        }
    }

    /// The examples of RFC 3986 §5.4.1 and §5.4.2 that an HTTP client can
    /// meet, against the RFC's base URI (with `http` for its scheme).
    #[test]
    fn references_resolve_as_rfc_3986_section_5_4_shows() {
        let base: Uri = "http://a/b/c/d;p?q".parse().expect("a URI");
        for (reference, expected) in [
            ("g", "http://a/b/c/g"),
            ("./g", "http://a/b/c/g"),
            ("g/", "http://a/b/c/g/"),
            ("/g", "http://a/g"),
            ("//g", "http://g/"),
            ("?y", "http://a/b/c/d;p?y"),
            ("g?y", "http://a/b/c/g?y"),
            ("#s", "http://a/b/c/d;p?q"),
            ("g#s", "http://a/b/c/g"),
            (";x", "http://a/b/c/;x"),
            ("", "http://a/b/c/d;p?q"),
            (".", "http://a/b/c/"),
            ("./", "http://a/b/c/"),
            ("..", "http://a/b/"),
            ("../g", "http://a/b/g"),
            ("../..", "http://a/"),
            ("../../g", "http://a/g"),
            ("../../../g", "http://a/g"),
            ("/./g", "http://a/g"),
            ("/../g", "http://a/g"),
            ("g.", "http://a/b/c/g."),
            ("..g", "http://a/b/c/..g"),
            ("./../g", "http://a/b/g"),
            ("g/./h", "http://a/b/c/g/h"),
            ("g/../h", "http://a/b/c/h"),
            ("g;x=1/../y", "http://a/b/c/y"),
            ("https://other:8443/x/../y?z", "https://other:8443/y?z"),
        ] {
            assert_eq!(
                resolve(&base, reference).map(|uri| uri.to_string()),
                Some(expected.to_owned()),
                "{reference}"
            );
        }
    }

    /// A `Location` with characters a URI does not allow is encoded as the
    /// URL Standard says; escapes it already holds, and the base, are kept.
    #[test]
    fn characters_a_uri_does_not_allow_are_encoded() {
        let base: Uri = "http://a/b/{c}?q".parse().expect("a URI");
        for (reference, expected) in [
            ("/my file.pdf", Some("http://a/my%20file.pdf")),
            ("my file.pdf#a b", Some("http://a/b/my%20file.pdf")),
            ("//g/x y?p=1 2", Some("http://g/x%20y?p=1%202")),
            ("https://g/a%20b c", Some("https://g/a%20b%20c")),
            ("/\"<>^`{|}'", Some("http://a/%22%3C%3E%5E%60%7B|%7D'")),
            ("/?\"<>^`{|}'", Some("http://a/?%22%3C%3E^`{|}%27")),
            ("?a b", Some("http://a/b/{c}?a%20b")),
            ("http://a b/", None),
            ("/a\tb", None),
        ] {
            assert_eq!(
                resolve(&base, reference).map(|uri| uri.to_string()),
                expected.map(str::to_owned),
                "{reference}"
            );
        }
    }

    #[test]
    fn dot_segments_are_removed_as_section_5_2_4_shows() {
        assert_eq!(remove_dot_segments("/a/b/c/./../../g"), "/a/g");
        assert_eq!(remove_dot_segments("mid/content=5/../6"), "mid/6");
    }

    fn location(value: &'static str) -> HeaderValue {
        HeaderValue::from_static(value)
    }

    #[test]
    fn each_redirect_status_keeps_or_changes_the_method_as_rfc_9110_says() {
        let uri: Uri = "http://a/x".parse().expect("a URI");
        let to: Uri = "http://a/y".parse().expect("a URI");
        let next = |status: u16, method: Method| {
            follow(
                StatusCode::from_u16(status).expect("a status"),
                Some(&location("/y")),
                &method,
                &uri,
            )
        };
        let redirect = |method: Method, keep_body| {
            Some(Redirect {
                method,
                uri: to.clone(),
                keep_body,
            })
        };
        assert_eq!(next(301, Method::POST), redirect(Method::GET, false));
        assert_eq!(next(302, Method::POST), redirect(Method::GET, false));
        assert_eq!(next(302, Method::PUT), redirect(Method::PUT, true));
        assert_eq!(next(303, Method::PUT), redirect(Method::GET, false));
        assert_eq!(next(303, Method::HEAD), redirect(Method::HEAD, false));
        assert_eq!(next(307, Method::POST), redirect(Method::POST, true));
        assert_eq!(next(308, Method::DELETE), redirect(Method::DELETE, true));
        for status in [300, 304, 305, 306, 200, 404] {
            assert_eq!(next(status, Method::GET), None, "{status}");
        }
    }

    #[test]
    fn a_missing_or_non_http_location_is_not_followed() {
        let uri: Uri = "http://a/x".parse().expect("a URI");
        let found = StatusCode::FOUND;
        assert_eq!(follow(found, None, &Method::GET, &uri), None);
        let ftp = location("ftp://a/file");
        assert_eq!(follow(found, Some(&ftp), &Method::GET, &uri), None);
    }

    /// Its path must not be taken for the host the redirect leads to.
    #[test]
    fn a_location_with_a_scheme_and_no_host_is_not_followed() {
        let uri: Uri = "https://a/x".parse().expect("a URI");
        for text in [
            "https:b",
            "http:b/c",
            "https:b:8443/c",
            "https:/b",
            "https:///b",
        ] {
            let followed = follow(StatusCode::FOUND, Some(&location(text)), &Method::GET, &uri);
            assert_eq!(followed, None, "{text}");
        }
    }

    #[test]
    fn credentials_are_stripped_only_when_the_origin_changes() {
        let headers = || {
            let mut headers = HeaderMap::new();
            headers.insert(header::AUTHORIZATION, location("Bearer secret"));
            headers.insert(header::PROXY_AUTHORIZATION, location("Basic cHJveHk="));
            headers.insert(header::COOKIE, location("a=b"));
            headers.insert(header::HOST, location("a"));
            headers.insert(header::CONTENT_TYPE, location("text/plain"));
            headers.insert(header::ACCEPT, location("*/*"));
            // One sensitive value takes the whole header with it.
            let mut key = location("secret");
            key.set_sensitive(true);
            headers.insert("x-api-key", location("public"));
            headers.append("x-api-key", key);
            headers
        };
        let from: Uri = "https://a/x".parse().expect("a URI");
        for (to, kept) in [
            ("https://a:443/y", true),
            ("http://a/y", false),
            ("https://b/y", false),
            ("https://a:8443/y", false),
        ] {
            let mut stripped = headers();
            strip(&mut stripped, &from, &to.parse().expect("a URI"), true);
            for name in [
                header::AUTHORIZATION,
                header::PROXY_AUTHORIZATION,
                header::COOKIE,
                header::HOST,
            ] {
                assert_eq!(stripped.contains_key(&name), kept, "{name} to {to}");
            }
            assert_eq!(stripped.contains_key("x-api-key"), kept, "to {to}");
            assert!(stripped.contains_key(header::CONTENT_TYPE));
            assert!(stripped.contains_key(header::ACCEPT));
        }
        let mut stripped = headers();
        strip(&mut stripped, &from, &from, false);
        assert!(!stripped.contains_key(header::CONTENT_TYPE));
        assert!(stripped.contains_key(header::AUTHORIZATION));
        assert!(stripped.contains_key(header::ACCEPT));
    }
}
