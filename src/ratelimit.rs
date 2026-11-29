use std::{
    net::IpAddr,
    num::NonZeroU32,
    sync::{LazyLock, Mutex},
    time::Duration,
};

use governor::{
    Quota, RateLimiter,
    clock::{Clock, DefaultClock},
    middleware::NoOpMiddleware,
    state::keyed::DashMapStateStore,
};

use crate::{CONFIG, Error};

const PRUNE_AT: usize = 10_000;
const PRUNE_INTERVAL: Duration = Duration::from_secs(60);

struct Limiter<C: Clock = DefaultClock> {
    inner: RateLimiter<IpAddr, DashMapStateStore<IpAddr>, C, NoOpMiddleware<C::Instant>>,
    next_prune: Mutex<Option<C::Instant>>,
}

impl<C: Clock> Limiter<C> {
    fn new(quota: Quota, clock: C) -> Self {
        Self {
            inner: RateLimiter::new(quota, DashMapStateStore::default(), clock),
            next_prune: Mutex::new(None),
        }
    }

    fn check(&self, ip: &IpAddr) -> Result<(), ()> {
        // Do not queue requests behind the pruning lock.
        if let Ok(mut next_prune) = self.next_prune.try_lock()
            && next_prune.is_none_or(|deadline| self.inner.clock().now() >= deadline)
        {
            if self.inner.len() >= PRUNE_AT {
                self.inner.retain_recent();
            }
            *next_prune = Some(self.inner.clock().now() + PRUNE_INTERVAL.into());
        }
        self.inner.check_key(ip).map_err(drop)
    }
}

static LIMITER_LOGIN: LazyLock<Limiter> = LazyLock::new(|| {
    let seconds = Duration::from_secs(u64::from(CONFIG.login_ratelimit_seconds()));
    let burst = NonZeroU32::new(u32::from(CONFIG.login_ratelimit_max_burst())).expect("Non-zero login ratelimit burst");
    Limiter::new(
        Quota::with_period(seconds).expect("Non-zero login ratelimit seconds").allow_burst(burst),
        DefaultClock::default(),
    )
});

static LIMITER_ADMIN: LazyLock<Limiter> = LazyLock::new(|| {
    let seconds = Duration::from_secs(u64::from(CONFIG.admin_ratelimit_seconds()));
    let burst = NonZeroU32::new(u32::from(CONFIG.admin_ratelimit_max_burst())).expect("Non-zero admin ratelimit burst");
    Limiter::new(
        Quota::with_period(seconds).expect("Non-zero admin ratelimit seconds").allow_burst(burst),
        DefaultClock::default(),
    )
});

static LIMITER_UNAUTHENTICATED: LazyLock<Limiter> = LazyLock::new(|| {
    let seconds = Duration::from_secs(u64::from(CONFIG.unauthenticated_ratelimit_seconds()));
    let burst = NonZeroU32::new(u32::from(CONFIG.unauthenticated_ratelimit_max_burst()))
        .expect("Non-zero unauthenticated ratelimit burst");
    Limiter::new(
        Quota::with_period(seconds).expect("Non-zero unauthenticated ratelimit seconds").allow_burst(burst),
        DefaultClock::default(),
    )
});

pub fn check_limit_unauthenticated(ip: &IpAddr) -> Result<(), Error> {
    match LIMITER_UNAUTHENTICATED.check(ip) {
        Ok(()) => Ok(()),
        Err(_e) => {
            err_code!("Too many requests", 429);
        }
    }
}

pub fn check_limit_login(ip: &IpAddr) -> Result<(), Error> {
    match LIMITER_LOGIN.check(ip) {
        Ok(()) => Ok(()),
        Err(_e) => {
            err_code!("Too many login requests", 429);
        }
    }
}

pub fn check_limit_admin(ip: &IpAddr) -> Result<(), Error> {
    match LIMITER_ADMIN.check(ip) {
        Ok(()) => Ok(()),
        Err(_e) => {
            err_code!("Too many admin requests", 429);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use governor::clock::FakeRelativeClock;

    #[test]
    fn pruning_is_throttled_but_still_drops_idle_addresses() {
        let clock = FakeRelativeClock::default();
        let limiter = Limiter::new(Quota::per_second(NonZeroU32::MIN), clock.clone());
        for i in 0..=PRUNE_AT as u32 {
            limiter.inner.check_key(&IpAddr::from(i.to_be_bytes())).unwrap();
        }
        let ip = IpAddr::from([255, 255, 255, 255]);
        limiter.check(&ip).unwrap();
        assert_eq!(limiter.inner.len(), PRUNE_AT + 2);
        assert!(limiter.check(&ip).is_err());

        let idle_after = Duration::from_secs(3);
        clock.advance(idle_after);
        limiter.check(&ip).unwrap();
        for _ in 0..2_000 {
            assert!(limiter.check(&ip).is_err());
        }
        assert_eq!(limiter.inner.len(), PRUNE_AT + 2, "pruned during cooldown");

        clock.advance(PRUNE_INTERVAL - idle_after);
        limiter.check(&ip).unwrap();
        assert_eq!(limiter.inner.len(), 1, "idle addresses were not pruned");
    }
}
