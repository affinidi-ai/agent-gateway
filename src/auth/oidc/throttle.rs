//! The per-client limits on OIDC sign-in, always on: a request budget that `/oidc/login`,
//! `/oidc/initiate` and `/oidc/callback` share, and a lockout after repeated callbacks whose code
//! the provider refused. `oidc.json` `login_throttle` sets their numbers
//! ([`SignInLimits`]); the constants here are the defaults. Sign-out and back-channel logout are
//! not limited.
//! A client is its address (an IPv6 address by its /64), resolved by
//! [`crate::source_auth::client_ip`], which trusts forwarded headers only from
//! `client_ip.trusted_proxies`, so every user behind one address shares its limits.

use std::net::IpAddr;

use super::config::SignInLimits;
use crate::config::types::{LoginThrottleConfig, RateLimitConfig, TokenEndpointThrottleConfig};
use crate::sts::throttle::TokenEndpointThrottle;

/// Sign-in requests (login, initiate and callback together) one client may send per window.
pub const SIGN_IN_REQUESTS_PER_WINDOW: u32 = 10;
/// How long one request budget lasts.
pub(super) const WINDOW_SECS: u64 = 60;
/// Refused codes after which a client is locked out of OIDC sign-in.
pub const MAX_FAILED_SIGN_INS: u32 = 10;
/// How long a lockout lasts.
pub(super) const LOCKOUT_SECS: u64 = 15 * 60;

/// The request budget of `limits`, as the login throttle settings it is built from.
pub fn request_budget(limits: &SignInLimits) -> LoginThrottleConfig {
    LoginThrottleConfig {
        enabled: true,
        per_ip: RateLimitConfig {
            requests: limits.per_ip.requests,
            window_secs: limits.per_ip.window_secs,
            burst: None,
        },
    }
}

pub struct SignInThrottle {
    requests: TokenEndpointThrottle,
    failures: TokenEndpointThrottle,
}

impl SignInThrottle {
    /// The limits `limits` sets. A client is locked out at its `max_failed_sign_ins`th refused
    /// code within `lockout_secs`.
    pub fn new(limits: &SignInLimits) -> Self {
        let failures_per_client = RateLimitConfig {
            requests: limits
                .max_failed_sign_ins
                .saturating_sub(1),
            window_secs: limits.lockout_secs,
            burst: None,
        };
        Self {
            requests: TokenEndpointThrottle::per_client_ip(&request_budget(limits)),
            failures: TokenEndpointThrottle::from_config(&TokenEndpointThrottleConfig {
                enabled: true,
                failed_attempts_only: true,
                per_client: failures_per_client.clone(),
                per_ip: failures_per_client,
                lockout_secs: limits.lockout_secs,
            }),
        }
    }

    /// Count one sign-in request from `client`, and return how long it must wait when it is
    /// locked out or over its budget.
    pub fn admit(
        &self,
        client: Option<IpAddr>,
    ) -> Option<u64> {
        self.failures
            .client_retry_after(client)
            .or_else(|| {
                self.requests
                    .record_client_attempt(client)
            })
    }

    /// A callback whose code the provider refused: the one thing a caller sends that could be a
    /// guess.
    pub fn record_failure(
        &self,
        client: Option<IpAddr>,
    ) {
        self.failures
            .record_client_failure(client);
    }

    /// A completed sign-in clears the client's failures.
    pub fn clear_failures(
        &self,
        client: Option<IpAddr>,
    ) {
        self.failures
            .forget_client(client);
    }
}

#[cfg(test)]
mod tests {
    use super::super::config::RequestBudget;
    use super::*;

    fn client(last: u8) -> Option<IpAddr> {
        Some(IpAddr::from([192, 0, 2, last]))
    }

    fn default_throttle() -> SignInThrottle {
        SignInThrottle::new(&SignInLimits::default())
    }

    #[test]
    fn the_default_limits_are_ten_requests_a_minute_and_a_lockout_of_fifteen_minutes_after_ten_refused_codes() {
        let limits = SignInLimits::default();

        assert_eq!(limits.per_ip, RequestBudget { requests: 10, window_secs: 60 });
        assert_eq!((limits.max_failed_sign_ins, limits.lockout_secs), (10, 900));
        let budget = request_budget(&limits);
        assert!(budget.enabled, "the limit is always on");
        assert_eq!((budget.per_ip.requests, budget.per_ip.window_secs), (10, 60));
    }

    #[test]
    fn a_client_gets_its_request_budget_and_then_waits_at_most_a_window() {
        let throttle = default_throttle();
        for _ in 0..SIGN_IN_REQUESTS_PER_WINDOW {
            assert_eq!(throttle.admit(client(1)), None);
        }

        let wait = throttle
            .admit(client(1))
            .expect("over the budget");

        assert!(wait <= WINDOW_SECS, "{wait}");
        assert_eq!(throttle.admit(client(2)), None, "another client has its own budget");
    }

    #[test]
    fn repeated_refused_codes_lock_a_client_out_until_a_sign_in_completes() {
        let throttle = default_throttle();
        for _ in 0..MAX_FAILED_SIGN_INS - 1 {
            throttle.record_failure(client(3));
        }
        assert_eq!(throttle.admit(client(3)), None, "one failure short of the lockout");

        throttle.record_failure(client(3));
        let wait = throttle
            .admit(client(3))
            .expect("locked out");
        assert!(wait > WINDOW_SECS && wait <= LOCKOUT_SECS, "{wait}");
        assert_eq!(throttle.admit(client(4)), None);

        throttle.clear_failures(client(3));
        assert_eq!(throttle.admit(client(3)), None);
    }

    #[test]
    fn configured_limits_set_the_budget_its_window_the_lockout_threshold_and_its_length() {
        let throttle = SignInThrottle::new(&SignInLimits {
            per_ip: RequestBudget { requests: 3, window_secs: 30 },
            max_failed_sign_ins: 2,
            lockout_secs: 7200,
        });
        for _ in 0..3 {
            assert_eq!(throttle.admit(client(5)), None);
        }
        let wait = throttle
            .admit(client(5))
            .expect("over a budget of 3");
        assert!(wait <= 30, "waits at most the configured window: {wait}");

        throttle.record_failure(client(6));
        assert_eq!(throttle.admit(client(6)), None, "one refused code is not enough");
        throttle.record_failure(client(6));
        let wait = throttle
            .admit(client(6))
            .expect("locked out at the second refused code");
        assert!(wait > LOCKOUT_SECS && wait <= 7200, "locked out for the configured time: {wait}");
    }
}
