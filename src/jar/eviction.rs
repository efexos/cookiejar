//! Quota enforcement and deterministic RFC 6265 §5.3 / priority-aware cookie eviction.

use std::cmp::Ordering;

use crate::cookie::{Cookie, CookieKey};
use crate::jar::CookieJar;
use crate::timestamp::Timestamp;

/// Compare two cookies to decide which should be evicted first (`Ordering::Less` = evict first).
///
/// Order:
/// 1. Lower [`CookiePriority`](crate::cookie::CookiePriority) (`Low < Medium < High`)
/// 2. Non-secure cookies before `Secure` cookies
/// 3. Least-recently-accessed (`last_access_at` ascending)
/// 4. Oldest creation time (`created_at` ascending)
/// 5. Deterministic tie-breaker `(domain, path, name, partition_key)`
fn eviction_cmp(a: &Cookie, b: &Cookie) -> Ordering {
    a.priority
        .cmp(&b.priority)
        .then_with(|| a.secure.cmp(&b.secure))
        .then_with(|| a.last_access_at.cmp(&b.last_access_at))
        .then_with(|| a.created_at.cmp(&b.created_at))
        .then_with(|| a.domain.cmp(&b.domain))
        .then_with(|| a.path.cmp(&b.path))
        .then_with(|| a.name.cmp(&b.name))
        .then_with(|| a.partition_key.cmp(&b.partition_key))
}

impl CookieJar {
    /// Ensure space exists to insert a cookie under `incoming_key` for `target_domain`.
    ///
    /// Returns `true` if insertion may proceed, or `false` if a configured quota is `0`.
    pub(crate) fn enforce_limits_for_insert(
        &mut self,
        target_domain: &str,
        incoming_key: &CookieKey,
        now: Timestamp,
    ) -> bool {
        let max_total = self.config.limits.max_cookies;
        let max_per_domain = self.config.limits.max_cookies_per_domain;
        if max_total == 0 || max_per_domain == 0 {
            return false;
        }

        // Updating an existing entry does not increase domain or global counts.
        if self.cookies.contains_key(incoming_key) {
            return true;
        }

        // Step 1: purge expired cookies before evicting live entries (RFC 6265 §5.3).
        let needs_domain_check = max_per_domain != usize::MAX;
        let needs_total_check = max_total != usize::MAX;
        if !needs_domain_check && !needs_total_check {
            return true;
        }

        self.cleanup_expired(now);

        // Step 2: enforce per-domain limit.
        if needs_domain_check {
            loop {
                let domain_count = self
                    .cookies
                    .values()
                    .filter(|c| c.domain == target_domain)
                    .count();
                if domain_count < max_per_domain {
                    break;
                }
                let victim = self
                    .cookies
                    .iter()
                    .filter(|(_, c)| c.domain == target_domain)
                    .min_by(|(_, a), (_, b)| eviction_cmp(a, b))
                    .map(|(k, _)| k.clone());
                match victim {
                    Some(k) => {
                        self.cookies.remove(&k);
                    }
                    None => break,
                }
            }
        }

        // Step 3: enforce global limit.
        if needs_total_check {
            while self.cookies.len() >= max_total {
                let victim = self
                    .cookies
                    .iter()
                    .min_by(|(_, a), (_, b)| eviction_cmp(a, b))
                    .map(|(k, _)| k.clone());
                match victim {
                    Some(k) => {
                        self.cookies.remove(&k);
                    }
                    None => break,
                }
            }
        }

        true
    }
}
