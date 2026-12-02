//! HTTP request classification and error formatting helpers.

use std::sync::LazyLock;

use http::{HeaderMap, HeaderName, Method, header};

/// Browser fetch-metadata header names, materialized once.
static SEC_FETCH_MODE: LazyLock<HeaderName> =
    LazyLock::new(|| HeaderName::from_static("sec-fetch-mode"));
static SEC_FETCH_DEST: LazyLock<HeaderName> =
    LazyLock::new(|| HeaderName::from_static("sec-fetch-dest"));
static SEC_FETCH_SITE: LazyLock<HeaderName> =
    LazyLock::new(|| HeaderName::from_static("sec-fetch-site"));
static SEC_FETCH_USER: LazyLock<HeaderName> =
    LazyLock::new(|| HeaderName::from_static("sec-fetch-user"));
static X_REQUESTED_WITH: LazyLock<HeaderName> =
    LazyLock::new(|| HeaderName::from_static("x-requested-with"));
static SEC_PURPOSE: LazyLock<HeaderName> = LazyLock::new(|| HeaderName::from_static("sec-purpose"));
static PURPOSE: LazyLock<HeaderName> = LazyLock::new(|| HeaderName::from_static("purpose"));

/// Returns `true` for a CORS preflight (`OPTIONS` + `Access-Control-Request-Method`).
pub fn is_cors_preflight(method: &Method, headers: &HeaderMap) -> bool {
    *method == Method::OPTIONS && headers.contains_key(header::ACCESS_CONTROL_REQUEST_METHOD)
}

/// Returns `true` if this looks like a top-level browser navigation, using
/// fetch-metadata headers (`Sec-Fetch-Mode`/`-Dest`/`-User`,
/// `X-Requested-With`) with an `Accept: text/html` fallback for older clients.
/// Frame loads (`Sec-Fetch-Dest: iframe` etc.) and speculative
/// prefetch/prerender loads (`Sec-Purpose`) are not navigations — see
/// [the adapter guide](crate::_docs::how_to::adapter#speculative-loads-and-frames).
pub fn is_navigation_request(headers: &HeaderMap) -> bool {
    // Classic XHR signal — never a top-level navigation.
    if headers
        .get(&*X_REQUESTED_WITH)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"XMLHttpRequest"))
    {
        return false;
    }

    // Speculative prefetch/prerender — the user may never look at the result,
    // so don't start a login flow for it. `Sec-Purpose` is only ever sent on
    // such loads (`prefetch`, `prefetch;prerender`, ...); `Purpose: prefetch`
    // is the legacy spelling still sent by Chrome and Safari.
    if headers.contains_key(&*SEC_PURPOSE)
        || headers
            .get(&*PURPOSE)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"prefetch"))
    {
        return false;
    }

    // Fetch Metadata (all modern browsers send both).
    if let Some(mode) = headers.get(&*SEC_FETCH_MODE) {
        // Iframe/embed loads also send `mode=navigate`; when the browser also
        // says where the response lands, require a top-level document.
        return mode.as_bytes() == b"navigate"
            && headers
                .get(&*SEC_FETCH_DEST)
                .is_none_or(|dest| dest.as_bytes() == b"document");
    }
    if let Some(dest) = headers.get(&*SEC_FETCH_DEST) {
        return dest.as_bytes() == b"document";
    }

    // Affirmative navigation signal: only sent on user-activated top-level
    // navigations, always `?1`. Reached only when `Sec-Fetch-Mode`/`-Dest`
    // were stripped, so its presence rescues such a navigation more precisely
    // than the `Accept` heuristic below.
    if headers
        .get(&*SEC_FETCH_USER)
        .is_some_and(|v| v.as_bytes() == b"?1")
    {
        return true;
    }

    // Fallback for older clients.
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html") || v.contains("application/xhtml+xml"))
}

/// Returns `true` when `Sec-Fetch-Site` identifies the request as cross-site.
/// Requests without the header are not considered cross-site.
#[must_use]
pub fn is_cross_site_request(headers: &HeaderMap) -> bool {
    headers
        .get(&*SEC_FETCH_SITE)
        .is_some_and(|v| v.as_bytes() == b"cross-site")
}

/// Formats an error and its full source chain as a colon-separated string,
/// e.g. `"outer: middle: root cause"`.
pub fn error_chain(e: &dyn std::error::Error) -> String {
    use std::fmt::Write as _;
    let mut s = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        let _ = write!(s, ": {cause}");
        source = cause.source();
    }
    s
}

