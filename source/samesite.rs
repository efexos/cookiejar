use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SameSite {
    Lax,
    Strict,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestContext {
    TopLevelNavigation,
    Subresource,
}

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
        None => true,
        Some(SameSite::None) => true,
        Some(SameSite::Strict) => site_ctx == SiteContext::SameSite,
        Some(SameSite::Lax) => {
            if site_ctx == SiteContext::SameSite {
                return true;
            }
            req_ctx == RequestContext::TopLevelNavigation && method.eq_ignore_ascii_case("GET")
        }
    }
}
