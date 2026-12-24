/// `SameSite` cookie attribute controlling cross-site transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SameSite {
    Lax,
    Strict,
    None,
}

/// Request classification used for `SameSite=Lax` checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestContext {
    TopLevelNavigation,
    Subresource,
}

/// Origin relationship between the request initiator and target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteContext {
    SameSite,
    CrossSite,
}

pub(crate) fn samesite_allows(
    ss: Option<SameSite>,
    site_ctx: SiteContext,
    req_ctx: RequestContext,
    method: &str,
) -> bool {
    match ss {
        None | Some(SameSite::None) => true,
        Some(SameSite::Strict) => site_ctx == SiteContext::SameSite,
        Some(SameSite::Lax) => {
            if site_ctx == SiteContext::SameSite {
                return true;
            }
            req_ctx == RequestContext::TopLevelNavigation && method.eq_ignore_ascii_case("GET")
        }
    }
}
