//! Cookies and storage, third-party origins, security posture and challenges.

use crate::domain::{
    EvidenceRef, EvidenceSnapshot, EvidenceSource, PerformanceAttributionEvidence,
    RuntimeCookieObs, SecurityChallengeEvidence, SecurityPostureSummary, StorageKeyObs,
    ThirdPartyOriginObs,
};
use serde::Serialize;

use super::browser::extract_browser_with_status;
use super::browser::serialize_prompt_context;
use super::interaction::StorageCookieFilter;
use super::{EvidenceQueryStatus, PAGE_SIZE};

/// Type alias for cookie and storage filter.
pub type CookieStorageFilter = StorageCookieFilter;

/// Paginated offline view over [`crate::domain::BrowserEvidence::cookie_and_storage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CookiesAndStorageQueryPage<'a> {
    /// Availability status of the cookie and storage collector.
    pub status: EvidenceQueryStatus,
    /// Total cookies matching the filter.
    pub total_matching_cookies: usize,
    /// Current page of matching cookies (capped at [`PAGE_SIZE`]).
    pub cookies: Vec<&'a RuntimeCookieObs>,
    /// Total Web Storage keys matching the filter.
    pub total_matching_storage_keys: usize,
    /// Current page of matching storage keys (capped at [`PAGE_SIZE`]).
    pub storage_keys: Vec<&'a StorageKeyObs>,
    /// Number of `IndexedDB` databases detected.
    pub indexed_db_count: u32,
    /// Offset of the next page when more cookies or storage keys exist.
    pub next_offset: Option<usize>,
}

/// Queries sanitized cookie metadata and Web Storage keys from [`EvidenceSnapshot`].
#[must_use]
pub fn query_storage_and_cookies<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &StorageCookieFilter,
    offset: usize,
) -> CookiesAndStorageQueryPage<'a> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return CookiesAndStorageQueryPage {
                status,
                total_matching_cookies: 0,
                cookies: Vec::new(),
                total_matching_storage_keys: 0,
                storage_keys: Vec::new(),
                indexed_db_count: 0,
                next_offset: None,
            };
        }
    };
    let Some(inv) = browser.cookie_and_storage.as_ref() else {
        return CookiesAndStorageQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "cookie and storage inventory was not captured".to_owned(),
            },
            total_matching_cookies: 0,
            cookies: Vec::new(),
            total_matching_storage_keys: 0,
            storage_keys: Vec::new(),
            indexed_db_count: 0,
            next_offset: None,
        };
    };

    let matching_cookies: Vec<&'a RuntimeCookieObs> = inv
        .cookies
        .iter()
        .filter(|c| {
            (!filter.only_third_party_cookies || c.third_party == Some(true))
                && (!filter.only_insecure_cookies || !c.secure || !c.http_only)
                && filter.same_site.is_none_or(|ss| c.same_site == ss)
        })
        .collect();
    let matching_keys: Vec<&'a StorageKeyObs> = inv
        .storage_keys
        .iter()
        .filter(|k| filter.storage_area.is_none_or(|area| k.area == area))
        .collect();

    let total_matching_cookies = matching_cookies.len();
    let total_matching_storage_keys = matching_keys.len();
    let c_start = offset.min(total_matching_cookies);
    let c_end = c_start
        .saturating_add(PAGE_SIZE)
        .min(total_matching_cookies);
    let k_start = offset.min(total_matching_storage_keys);
    let k_end = k_start
        .saturating_add(PAGE_SIZE)
        .min(total_matching_storage_keys);
    let next_offset = (c_end < total_matching_cookies || k_end < total_matching_storage_keys)
        .then_some(offset.saturating_add(PAGE_SIZE));

    CookiesAndStorageQueryPage {
        status,
        total_matching_cookies,
        cookies: matching_cookies[c_start..c_end].to_vec(),
        total_matching_storage_keys,
        storage_keys: matching_keys[k_start..k_end].to_vec(),
        indexed_db_count: inv.indexed_db_count,
        next_offset,
    }
}

/// Alias for [`query_storage_and_cookies`].
#[must_use]
pub fn query_cookies_and_storage<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &StorageCookieFilter,
    offset: usize,
) -> CookiesAndStorageQueryPage<'a> {
    query_storage_and_cookies(snapshot, filter, offset)
}

pub(crate) fn cookies_and_storage_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "cookies and storage unavailable".to_owned();
    };
    let page = query_storage_and_cookies(snapshot, &StorageCookieFilter::default(), 0);
    serialize_prompt_context(&page, "cookies and storage unavailable")
}

pub(crate) fn cited_cookie_or_storage_refs(
    snapshot: &EvidenceSnapshot,
    names: &[String],
) -> Vec<EvidenceRef> {
    let page = query_storage_and_cookies(snapshot, &StorageCookieFilter::default(), 0);
    let mut refs = Vec::new();
    for cookie in &page.cookies {
        if names.iter().any(|n| n == &cookie.name) {
            refs.push(EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("cookie={}:domain={}", cookie.name, cookie.domain),
            ));
        }
    }
    for key in &page.storage_keys {
        if names.iter().any(|n| n == &key.key) {
            refs.push(EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("storage-key={}:area={:?}", key.key, key.area),
            ));
        }
    }
    refs
}

/// Filter predicates for [`query_third_party_origins`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThirdPartyOriginFilter<'a> {
    /// Case-insensitive substring match against the third-party origin.
    pub origin_contains: Option<&'a str>,
    /// Match only origins executing JavaScript in the main frame.
    pub only_main_frame_scripts: bool,
    /// Match only origins with external scripts lacking Subresource Integrity (`script_without_sri_count > 0`).
    pub only_missing_sri: bool,
}

/// Paginated offline view over [`crate::domain::BrowserEvidence::third_party_inventory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ThirdPartyOriginsQueryPage<'a> {
    /// Availability status of the third-party inventory collector.
    pub status: EvidenceQueryStatus,
    /// Total third-party origins matching the filter.
    pub total_matching: usize,
    /// Current page of matching third-party origins (capped at [`PAGE_SIZE`]).
    pub origins: Vec<&'a ThirdPartyOriginObs>,
    /// Offset of the next page, if any.
    pub next_offset: Option<usize>,
    /// Whether the 128-origin cap truncated additional origins.
    pub truncated: bool,
}

/// Queries up to [`PAGE_SIZE`] third-party origins and capabilities from [`EvidenceSnapshot`].
#[must_use]
pub fn query_third_party_origins<'a>(
    snapshot: &'a EvidenceSnapshot,
    filter: &ThirdPartyOriginFilter<'_>,
    offset: usize,
) -> ThirdPartyOriginsQueryPage<'a> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return ThirdPartyOriginsQueryPage {
                status,
                total_matching: 0,
                origins: Vec::new(),
                next_offset: None,
                truncated: false,
            };
        }
    };
    let Some(inv) = browser.third_party_inventory.as_ref() else {
        return ThirdPartyOriginsQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "third-party origin inventory was not captured".to_owned(),
            },
            total_matching: 0,
            origins: Vec::new(),
            next_offset: None,
            truncated: false,
        };
    };

    let matching: Vec<&'a ThirdPartyOriginObs> = inv
        .origins
        .iter()
        .filter(|o| {
            filter.origin_contains.is_none_or(|needle| {
                o.origin
                    .to_ascii_lowercase()
                    .contains(&needle.to_ascii_lowercase())
            }) && (!filter.only_main_frame_scripts
                || o.capability.script_element_present_in_main_frame)
                && (!filter.only_missing_sri || o.capability.script_without_sri_count > 0)
        })
        .collect();
    let total_matching = matching.len();
    let start = offset.min(total_matching);
    let end = start.saturating_add(PAGE_SIZE).min(total_matching);

    ThirdPartyOriginsQueryPage {
        status,
        total_matching,
        origins: matching[start..end].to_vec(),
        next_offset: (end < total_matching).then_some(end),
        truncated: inv.truncated,
    }
}

pub(crate) fn third_party_origins_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "third-party origins unavailable".to_owned();
    };
    let page = query_third_party_origins(snapshot, &ThirdPartyOriginFilter::default(), 0);
    serialize_prompt_context(&page, "third-party origins unavailable")
}

pub(crate) fn cited_third_party_origin_refs(
    snapshot: &EvidenceSnapshot,
    origins: &[String],
) -> Vec<EvidenceRef> {
    let page = query_third_party_origins(snapshot, &ThirdPartyOriginFilter::default(), 0);
    page.origins
        .iter()
        .filter(|o| origins.iter().any(|c| c.eq_ignore_ascii_case(&o.origin)))
        .map(|o| {
            EvidenceRef::new(
                EvidenceSource::BrowserRuntime,
                format!("third-party-origin={}", o.origin),
            )
        })
        .collect()
}

/// Offline view over [`crate::domain::BrowserEvidence::security_posture`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecurityPostureQueryPage<'a> {
    /// Availability status of the security posture summary.
    pub status: EvidenceQueryStatus,
    /// Captured security posture summary, if available.
    pub posture: Option<&'a SecurityPostureSummary>,
}

/// Queries the consolidated HTTP/DOM security posture from [`EvidenceSnapshot`].
#[must_use]
pub fn query_security_posture(snapshot: &EvidenceSnapshot) -> SecurityPostureQueryPage<'_> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return SecurityPostureQueryPage {
                status,
                posture: None,
            };
        }
    };
    let Some(posture) = browser.security_posture.as_ref() else {
        return SecurityPostureQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "security posture summary was not captured".to_owned(),
            },
            posture: None,
        };
    };
    SecurityPostureQueryPage {
        status,
        posture: Some(posture),
    }
}

pub(crate) fn security_posture_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "security posture unavailable".to_owned();
    };
    let page = query_security_posture(snapshot);
    serialize_prompt_context(&page, "security posture unavailable")
}

pub(crate) fn cited_security_posture_refs(
    snapshot: &EvidenceSnapshot,
    cited: bool,
) -> Vec<EvidenceRef> {
    if !cited {
        return Vec::new();
    }
    let page = query_security_posture(snapshot);
    let Some(p) = page.posture else {
        return Vec::new();
    };
    vec![EvidenceRef::new(
        EvidenceSource::BrowserRuntime,
        format!(
            "security-posture:csp={}:hsts={}:mixed_content={}",
            p.csp_present, p.hsts_present, p.mixed_content_request_count
        ),
    )]
}

/// Offline view over [`crate::domain::BrowserEvidence::security_challenge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecurityChallengeQueryPage<'a> {
    /// Availability status of the security challenge collector.
    pub status: EvidenceQueryStatus,
    /// Captured challenge and anti-bot evidence, if available.
    pub challenge: Option<&'a SecurityChallengeEvidence>,
}

/// Queries anti-bot challenge, WAF interstitial, and CAPTCHA wall evidence from [`EvidenceSnapshot`].
#[must_use]
pub fn query_security_challenge(snapshot: &EvidenceSnapshot) -> SecurityChallengeQueryPage<'_> {
    let (browser, status) = match extract_browser_with_status(snapshot) {
        Ok(pair) => pair,
        Err(status) => {
            return SecurityChallengeQueryPage {
                status,
                challenge: None,
            };
        }
    };
    let Some(challenge) = browser.security_challenge.as_ref() else {
        return SecurityChallengeQueryPage {
            status: EvidenceQueryStatus::Unavailable {
                reason: "security challenge evidence was not captured".to_owned(),
            },
            challenge: None,
        };
    };
    SecurityChallengeQueryPage {
        status,
        challenge: Some(challenge),
    }
}

/// Alias for [`query_security_challenge`].
#[must_use]
pub fn query_security_challenges(snapshot: &EvidenceSnapshot) -> SecurityChallengeQueryPage<'_> {
    query_security_challenge(snapshot)
}

pub(crate) fn security_challenges_context(snapshot: Option<&EvidenceSnapshot>) -> String {
    let Some(snapshot) = snapshot else {
        return "security challenges unavailable".to_owned();
    };
    let page = query_security_challenge(snapshot);
    serialize_prompt_context(&page, "security challenges unavailable")
}

pub(crate) fn cited_security_challenge_refs(
    snapshot: &EvidenceSnapshot,
    cited: bool,
) -> Vec<EvidenceRef> {
    if !cited {
        return Vec::new();
    }
    let page = query_security_challenge(snapshot);
    let Some(c) = page.challenge else {
        return Vec::new();
    };
    vec![EvidenceRef::new(
        EvidenceSource::BrowserRuntime,
        format!(
            "security-challenge:detected={}:provider={:?}",
            c.challenge_detected, c.provider
        ),
    )]
}

// ============================================================================
// Wave IV-E: Performance Attribution, Media & Fonts
// ============================================================================

/// Offline view over [`crate::domain::BrowserEvidence::performance_attribution`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PerformanceAttributionQueryPage<'a> {
    /// Availability status of the performance attribution collector.
    pub status: EvidenceQueryStatus,
    /// Captured LCP candidate, CLS shift regions, and render-blocking chain, if available.
    pub attribution: Option<&'a PerformanceAttributionEvidence>,
}
