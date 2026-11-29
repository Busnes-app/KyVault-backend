use std::{net::IpAddr, num::NonZeroU32, sync::LazyLock, time::Duration};

use governor::{Quota, RateLimiter, clock::DefaultClock, state::keyed::DashMapStateStore};

use crate::{CONFIG, Error};

type Limiter<T = IpAddr> = RateLimiter<T, DashMapStateStore<T>, DefaultClock>;

static LIMITER_LOGIN: LazyLock<Limiter> = LazyLock::new(|| {
    let seconds = Duration::from_secs(u64::from(CONFIG.login_ratelimit_seconds()));
    let burst = NonZeroU32::new(u32::from(CONFIG.login_ratelimit_max_burst())).expect("Non-zero login ratelimit burst");
    RateLimiter::keyed(Quota::with_period(seconds).expect("Non-zero login ratelimit seconds").allow_burst(burst))
});

static LIMITER_ADMIN: LazyLock<Limiter> = LazyLock::new(|| {
    let seconds = Duration::from_secs(u64::from(CONFIG.admin_ratelimit_seconds()));
    let burst = NonZeroU32::new(u32::from(CONFIG.admin_ratelimit_max_burst())).expect("Non-zero admin ratelimit burst");
    RateLimiter::keyed(Quota::with_period(seconds).expect("Non-zero admin ratelimit seconds").allow_burst(burst))
});

static LIMITER_UNAUTHENTICATED: LazyLock<Limiter> = LazyLock::new(|| {
    let seconds = Duration::from_secs(u64::from(CONFIG.unauthenticated_ratelimit_seconds()));
    let burst = NonZeroU32::new(u32::from(CONFIG.unauthenticated_ratelimit_max_burst()))
        .expect("Non-zero unauthenticated ratelimit burst");
    RateLimiter::keyed(
        Quota::with_period(seconds).expect("Non-zero unauthenticated ratelimit seconds").allow_burst(burst),
    )
});

/// Past this many addresses, idle ones (back to a full burst) are dropped, so the maps shrink (L2).
const PRUNE_AT: usize = 10_000;

fn check(limiter: &Limiter, ip: &IpAddr) -> Result<(), ()> {
    if limiter.len() >= PRUNE_AT {
        limiter.retain_recent();
    }
    limiter.check_key(ip).map_err(drop)
}

pub fn check_limit_unauthenticated(ip: &IpAddr) -> Result<(), Error> {
    match check(&LIMITER_UNAUTHENTICATED, ip) {
        Ok(()) => Ok(()),
        Err(_e) => {
            err_code!("Too many requests", 429);
        }
    }
}

pub fn check_limit_login(ip: &IpAddr) -> Result<(), Error> {
    match check(&LIMITER_LOGIN, ip) {
        Ok(()) => Ok(()),
        Err(_e) => {
            err_code!("Too many login requests", 429);
        }
    }
}

pub fn check_limit_admin(ip: &IpAddr) -> Result<(), Error> {
    match check(&LIMITER_ADMIN, ip) {
        Ok(()) => Ok(()),
        Err(_e) => {
            err_code!("Too many admin requests", 429);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_addresses_are_dropped() {
        let quota = Quota::with_period(Duration::from_millis(1)).unwrap();
        let limiter: Limiter = RateLimiter::keyed(quota);
        for i in 0..PRUNE_AT as u32 {
            check(&limiter, &IpAddr::from(i.to_be_bytes())).unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
        check(&limiter, &IpAddr::from([255, 255, 255, 255])).unwrap();
        assert!(limiter.len() <= 1, "{} addresses kept", limiter.len());
    }
}
