//! IDs of outstanding SP-initiated AuthnRequests, so a response's `InResponseTo` can be matched
//! once against a request this service actually sent.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, MutexGuard, PoisonError};

use chrono::{DateTime, Utc};

use super::service::AUTHN_REQUEST_TTL;

/// Caps memory held by AuthnRequests whose response never came back, at about 20 MB. A full store
/// drops its oldest request to take a new one, so a client flooding `/saml/login` cannot stop
/// sign-ins: to push out a real person's request it has to start this many others while that
/// person is at the identity provider.
pub(super) const MAX_PENDING_AUTHN_REQUESTS: usize = 100_000;

/// Lets a store sweep out expired entries at most once per second, so a burst of inserts does not
/// rescan a large map on every call.
#[derive(Default)]
pub(super) struct SweepGate {
    last_second: Option<i64>,
}

impl SweepGate {
    /// `true` for the first call in each second of `now`.
    pub(super) fn due(
        &mut self,
        now: DateTime<Utc>,
    ) -> bool {
        let second = now.timestamp();
        if self
            .last_second
            .is_some_and(|last| second <= last)
        {
            return false;
        }
        self.last_second = Some(second);
        true
    }
}

/// Where an entry sits in expiry order; the sequence number keeps equal expiries apart.
type Age = (DateTime<Utc>, u64);

#[derive(Default)]
struct Entries {
    ages: HashMap<String, Age>,
    by_age: BTreeMap<Age, String>,
    next_sequence: u64,
    sweep: SweepGate,
}

impl Entries {
    fn remove(
        &mut self,
        request_id: &str,
    ) -> Option<DateTime<Utc>> {
        let age = self.ages.remove(request_id)?;
        self.by_age.remove(&age);
        Some(age.0)
    }

    fn remove_oldest(&mut self) {
        if let Some((_, request_id)) = self.by_age.pop_first() {
            self.ages.remove(&request_id);
        }
    }

    fn remove_expired(
        &mut self,
        now: DateTime<Utc>,
    ) {
        while let Some(entry) = self.by_age.first_entry() {
            if entry.key().0 > now {
                break;
            }
            let request_id = entry.remove();
            self.ages.remove(&request_id);
        }
    }
}

#[derive(Default)]
pub(super) struct PendingRequests {
    entries: Mutex<Entries>,
}

impl PendingRequests {
    /// Records a request that expires after [`AUTHN_REQUEST_TTL`]. Expired requests are swept out
    /// at most once per second. A full store drops its oldest request first.
    pub(super) fn register(
        &self,
        request_id: String,
        now: DateTime<Utc>,
    ) {
        let mut entries = self.lock();
        if entries.sweep.due(now) {
            entries.remove_expired(now);
        }
        entries.remove(&request_id);
        while entries.ages.len() >= MAX_PENDING_AUTHN_REQUESTS {
            entries.remove_oldest();
        }
        let age = (now + AUTHN_REQUEST_TTL, entries.next_sequence);
        entries.next_sequence += 1;
        entries
            .by_age
            .insert(age, request_id.clone());
        entries
            .ages
            .insert(request_id, age);
    }

    /// Whether the request is held and has not expired. Unlike [`Self::consume`] it leaves the
    /// request in place, so a response that later fails verification cannot use it up.
    pub(super) fn is_outstanding(
        &self,
        request_id: &str,
        now: DateTime<Utc>,
    ) -> bool {
        self.lock()
            .ages
            .get(request_id)
            .is_some_and(|(expiry, _)| *expiry > now)
    }

    /// Removes the request, so it matches once, and returns its expiry.
    pub(super) fn consume(
        &self,
        request_id: &str,
    ) -> Option<DateTime<Utc>> {
        self.lock().remove(request_id)
    }

    /// How many requests are held, expired ones included until the next sweep.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.lock().ages.len()
    }

    fn lock(&self) -> MutexGuard<'_, Entries> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn fill(
        pending: &PendingRequests,
        now: DateTime<Utc>,
    ) {
        for index in 0..MAX_PENDING_AUTHN_REQUESTS {
            pending.register(format!("req-{index}"), now);
        }
    }

    #[test]
    fn a_request_is_consumed_once() {
        let pending = PendingRequests::default();
        let now = Utc::now();
        pending.register("req-1".to_string(), now);

        assert_eq!(pending.consume("req-1"), Some(now + AUTHN_REQUEST_TTL));
        assert_eq!(pending.consume("req-1"), None);
    }

    #[test]
    fn a_full_store_drops_its_oldest_request_to_take_a_new_one() {
        let pending = PendingRequests::default();
        let now = Utc::now();
        fill(&pending, now);

        pending.register("req-extra".to_string(), now);

        assert_eq!(pending.len(), MAX_PENDING_AUTHN_REQUESTS);
        assert_eq!(pending.consume("req-0"), None);
        assert!(
            pending
                .consume("req-1")
                .is_some()
        );
        assert!(
            pending
                .consume("req-extra")
                .is_some()
        );
    }

    #[test]
    fn checking_a_request_leaves_it_to_be_consumed() {
        let pending = PendingRequests::default();
        let now = Utc::now();
        pending.register("req-1".to_string(), now);

        assert!(pending.is_outstanding("req-1", now));
        assert!(pending.is_outstanding("req-1", now));
        assert!(
            pending
                .consume("req-1")
                .is_some()
        );
        assert!(!pending.is_outstanding("req-1", now));
    }

    #[test]
    fn an_unknown_or_expired_request_is_not_outstanding() {
        let pending = PendingRequests::default();
        let now = Utc::now();
        pending.register("req-1".to_string(), now);

        assert!(!pending.is_outstanding("req-unknown", now));
        assert!(!pending.is_outstanding("req-1", now + AUTHN_REQUEST_TTL));
    }

    #[test]
    fn registering_an_id_again_keeps_one_entry() {
        let pending = PendingRequests::default();
        let now = Utc::now();
        pending.register("req-1".to_string(), now);
        pending.register("req-1".to_string(), now + Duration::seconds(1));

        assert_eq!(pending.len(), 1);
        assert_eq!(pending.consume("req-1"), Some(now + Duration::seconds(1) + AUTHN_REQUEST_TTL));
    }

    #[test]
    fn register_purges_expired_requests_before_checking_the_cap() {
        let pending = PendingRequests::default();
        let now = Utc::now();
        fill(&pending, now);

        pending.register("req-later".to_string(), now + AUTHN_REQUEST_TTL);
        assert_eq!(pending.len(), 1);
    }

    #[test]
    fn expired_requests_are_swept_at_most_once_per_second() {
        let pending = PendingRequests::default();
        let now = Utc::now();
        pending.register("first".to_string(), now);
        pending.register("already-expired".to_string(), now - AUTHN_REQUEST_TTL);

        pending.register("same-second".to_string(), now);
        assert_eq!(pending.len(), 3);
        pending.register("next-second".to_string(), now + Duration::seconds(1));
        assert_eq!(pending.len(), 3);
        assert_eq!(pending.consume("already-expired"), None);
    }

    #[test]
    fn concurrent_registers_never_exceed_the_cap() {
        const CONCURRENT_REGISTERS: usize = 32;
        let pending = PendingRequests::default();
        let now = Utc::now();
        for index in 0..(MAX_PENDING_AUTHN_REQUESTS - 1) {
            pending.register(format!("req-{index}"), now);
        }

        let barrier = std::sync::Barrier::new(CONCURRENT_REGISTERS);
        std::thread::scope(|scope| {
            for index in 0..CONCURRENT_REGISTERS {
                let (barrier, pending) = (&barrier, &pending);
                scope.spawn(move || {
                    barrier.wait();
                    pending.register(format!("burst-{index}"), now);
                });
            }
        });

        assert_eq!(pending.len(), MAX_PENDING_AUTHN_REQUESTS);
        for index in 0..CONCURRENT_REGISTERS {
            assert!(pending.is_outstanding(&format!("burst-{index}"), now));
        }
    }
}
