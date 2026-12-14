//! Fixed-space admission before TLS/HTTP work. Transport peers only; no forwarded headers.
use std::{
    collections::{HashMap, hash_map::RandomState},
    hash::BuildHasher,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
const PEERS: usize = 256;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rejection {
    Draining,
    GlobalActive,
    PeerActive,
    GlobalRate,
    PeerRate,
    PeerTableFull,
    StateUnavailable,
}
impl Rejection {
    pub const ALL: [Self; 7] = [
        Self::Draining,
        Self::GlobalActive,
        Self::PeerActive,
        Self::GlobalRate,
        Self::PeerRate,
        Self::PeerTableFull,
        Self::StateUnavailable,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::Draining => "draining",
            Self::GlobalActive => "global_active",
            Self::PeerActive => "peer_active",
            Self::GlobalRate => "global_rate",
            Self::PeerRate => "peer_rate",
            Self::PeerTableFull => "peer_table_full",
            Self::StateUnavailable => "state_unavailable",
        }
    }
}
fn gate(
    active: u64,
    peer: u64,
    tokens: u64,
    draining: bool,
    global: bool,
    shared_nat: bool,
) -> Result<(), Rejection> {
    match pathward::release::capacity_rejection(active, peer, tokens, draining, shared_nat) {
        0 => Ok(()),
        1 => Err(Rejection::Draining),
        2 => Err(Rejection::GlobalActive),
        3 => Err(Rejection::PeerActive),
        4 => Err(if global {
            Rejection::GlobalRate
        } else {
            Rejection::PeerRate
        }),
        _ => Err(Rejection::StateUnavailable),
    }
}
struct Bucket {
    credit: u64,
    updated: Instant,
    rate: u64,
    burst: u64,
}
impl Bucket {
    fn new(now: Instant, shared_nat: bool, peer: bool) -> Self {
        let (rate, burst, credit) = pathward::release::capacity_bucket(shared_nat, peer);
        Self {
            credit,
            updated: now,
            rate,
            burst,
        }
    }
    fn refill(&mut self, now: Instant) {
        let elapsed_ns = now.saturating_duration_since(self.updated).as_nanos();
        let (credit, advance) =
            pathward::release::capacity_refill(self.credit, self.rate, self.burst, elapsed_ns);
        self.credit = credit;
        if advance {
            self.updated = now;
        }
    }
}
/// A listener's unverified senders must never allocate entries in the
/// regular peer table or spend its credits. Randomly keyed hash slots
/// bound memory even for arbitrary source addresses. Collisions only share
/// a challenge limit. The HTTP/3 accept loop owns both debits.
pub(crate) struct RetryBudget {
    global: Bucket,
    slots: [Bucket; PEERS],
    hash: RandomState,
}
impl RetryBudget {
    pub(crate) fn take(&mut self, ip: IpAddr, now: Instant) -> bool {
        let slot = self.hash.hash_one(key(ip)) as usize % PEERS;
        let peer = &mut self.slots[slot];
        self.global.refill(now);
        peer.refill(now);
        let Some((global_credit, peer_credit)) =
            pathward::release::retry_take(self.global.credit, peer.credit)
        else {
            return false;
        };
        self.global.credit = global_credit;
        peer.credit = peer_credit;
        true
    }
}
struct Peer {
    active: u64,
    bucket: Bucket,
    seen: Instant,
}
struct State {
    active: u64,
    global: Bucket,
    peers: HashMap<IpAddr, Peer>,
}
pub(crate) struct Admission(Mutex<State>, bool);
pub(crate) struct Permit {
    admission: Arc<Admission>,
    peer: IpAddr,
}
pub(crate) fn key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let mut b = ip.octets();
                b[8..].fill(0);
                IpAddr::V6(Ipv6Addr::from(b))
            }
        },
        ip => ip,
    }
}
impl Admission {
    pub fn new(shared_nat: bool) -> Self {
        Self(
            Mutex::new(State {
                active: 0,
                global: Bucket::new(Instant::now(), shared_nat, false),
                peers: HashMap::new(),
            }),
            shared_nat,
        )
    }
    pub(crate) fn retry_budget(&self) -> RetryBudget {
        let now = Instant::now();
        let bucket = |peer| Bucket::new(now, self.1, peer);
        RetryBudget {
            global: bucket(false),
            slots: std::array::from_fn(|_| bucket(true)),
            hash: RandomState::new(),
        }
    }
    pub fn acquire(self: &Arc<Self>, ip: IpAddr, draining: bool) -> Result<Permit, Rejection> {
        self.at(ip, draining, Instant::now())
    }
    fn at(self: &Arc<Self>, ip: IpAddr, draining: bool, now: Instant) -> Result<Permit, Rejection> {
        let ip = key(ip);
        let mut state = self.0.lock().map_err(|_| Rejection::StateUnavailable)?;
        state.global.refill(now);
        gate(
            state.active,
            0,
            state.global.credit / 1000,
            draining,
            true,
            self.1,
        )?;
        if !state.peers.contains_key(&ip) {
            if state.peers.len() == PEERS {
                state.peers.retain(|_, p| {
                    p.active != 0 || now.saturating_duration_since(p.seen) < Duration::from_secs(60)
                });
            }
            if state.peers.len() == PEERS {
                return Err(Rejection::PeerTableFull);
            }
            state.peers.insert(
                ip,
                Peer {
                    active: 0,
                    bucket: Bucket::new(now, self.1, true),
                    seen: now,
                },
            );
        }
        let global = state.active;
        let peer = state
            .peers
            .get_mut(&ip)
            .ok_or(Rejection::StateUnavailable)?;
        peer.bucket.refill(now);
        peer.seen = now;
        gate(
            global,
            peer.active,
            peer.bucket.credit / 1000,
            draining,
            false,
            self.1,
        )?;
        peer.active += 1;
        peer.bucket.credit -= 1000;
        state.active += 1;
        state.global.credit -= 1000;
        Ok(Permit {
            admission: self.clone(),
            peer: ip,
        })
    }
}
impl Permit {
    pub fn peer(&self) -> IpAddr {
        self.peer
    }
    pub fn next_request(&self, draining: bool) -> Result<(), Rejection> {
        self.request_at(draining, Instant::now())
    }
    fn request_at(&self, draining: bool, now: Instant) -> Result<(), Rejection> {
        let mut state = self
            .admission
            .0
            .lock()
            .map_err(|_| Rejection::StateUnavailable)?;
        state.global.refill(now);
        let global = state.global.credit / 1000;
        let peer = state
            .peers
            .get_mut(&self.peer)
            .ok_or(Rejection::StateUnavailable)?;
        peer.bucket.refill(now);
        peer.seen = now;
        if !pathward::delivery::request_credit(global, peer.bucket.credit / 1000, draining) {
            return Err(if draining {
                Rejection::Draining
            } else if global == 0 {
                Rejection::GlobalRate
            } else {
                Rejection::PeerRate
            });
        }
        peer.bucket.credit -= 1000;
        state.global.credit -= 1000;
        Ok(())
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.admission.0.lock() {
            state.active = state.active.saturating_sub(1);
            if let Some(peer) = state.peers.get_mut(&self.peer) {
                peer.active = peer.active.saturating_sub(1);
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use pathward::release::{
        RetryGate, capacity_burst, capacity_millis, capacity_rate, capacity_refill, retry_gate,
        retry_take,
    };

    #[test]
    fn retry_gate_and_paired_debit_cover_all_boundaries() {
        assert_eq!(retry_gate(true, false), RetryGate::CheckLimits);
        assert_eq!(retry_gate(false, false), RetryGate::Ignore);
        for validated in [false, true] {
            assert_eq!(retry_gate(validated, true), RetryGate::CheckBudget);
        }
        for global in [0, 999, 1000, 1001, u64::MAX] {
            for peer in [0, 999, 1000, 1001, u64::MAX] {
                assert_eq!(
                    retry_take(global, peer),
                    global.checked_sub(1000).zip(peer.checked_sub(1000))
                );
            }
        }
    }

    #[test]
    fn refill_matches_duration_rounding_and_keeps_the_timestamp_until_one_ms() {
        assert_eq!(capacity_millis(999_999), 0);
        assert_eq!(capacity_millis(1_000_000), 1);
        assert_eq!(capacity_millis(59_999_999_999), 59_999);
        assert_eq!(capacity_millis(60_000_000_000), 60_000);
        assert_eq!(capacity_millis(u128::MAX), 60_000);
        let start = Instant::now();
        for nat in [false, true] {
            for peer in [false, true] {
                let rate = capacity_rate(nat, peer);
                let burst = capacity_burst(nat, peer);
                let mut bucket = Bucket::new(start, nat, peer);
                assert_eq!(bucket.credit, burst * 1000);
                bucket.credit = 0;
                let mut previous = start;
                let mut expected = 0;
                for nanos in [
                    0,
                    999_999,
                    1_000_000,
                    0,
                    1_999_999,
                    2_000_001,
                    90_000_000_000,
                ] {
                    let now = start + Duration::from_nanos(nanos);
                    let ms = now
                        .saturating_duration_since(previous)
                        .as_millis()
                        .min(60_000) as u64;
                    if ms != 0 {
                        expected = (expected + ms * rate).min(burst * 1000);
                        previous = now;
                    }
                    bucket.refill(now);
                    assert_eq!((bucket.credit, bucket.updated), (expected, previous));
                }
            }
        }
        for (credit, rate, burst) in [(512_001, 1, 1), (0, 513, 1), (0, 1, 513)] {
            assert_eq!(capacity_refill(credit, rate, burst, u128::MAX), (0, false));
        }
    }

    #[test]
    fn retry_slot_respects_elapsed_time_at_every_submillisecond_sample() {
        let ip = IpAddr::from([127, 0, 0, 1]);
        for nat in [false, true] {
            let mut budget = Admission::new(nat).retry_budget();
            let start = budget.global.updated;
            let burst = capacity_burst(nat, true);
            let rate = capacity_rate(nat, true);
            for _ in 0..burst {
                assert!(budget.take(ip, start));
            }
            let mut issued = burst;
            for micros in (0..=1_000_000).step_by(250) {
                issued += u64::from(budget.take(ip, start + Duration::from_micros(micros)));
                assert!(issued <= burst + micros * rate / 1_000_000);
            }
            assert_eq!(issued, burst + rate);
        }
    }

    #[test]
    fn retry_credit_is_bounded_separate_and_charged_only_in_pairs() {
        let admission = Arc::new(Admission::new(false));
        let mut budget = admission.retry_budget();
        let now = Instant::now();
        let ip = IpAddr::from([127, 0, 0, 1]);
        for _ in 0..16 {
            assert!(budget.take(ip, now));
        }
        let global = budget.global.credit;
        assert!(!budget.take("::ffff:127.0.0.1".parse().unwrap(), now));
        assert_eq!(budget.global.credit, global);
        assert!(admission.0.lock().unwrap().peers.is_empty());
        let _permit = admission.at(ip, false, now).unwrap();
        assert!(!budget.take(ip, now + Duration::from_millis(124)));
        let next = now + Duration::from_millis(125);
        budget.global.updated = next;
        budget.global.credit = 999;
        assert!(!budget.take(ip, next));
        budget.global.credit = 1000;
        assert!(budget.take(ip, next));
        assert_eq!(budget.global.credit, 0);
        assert!(!budget.take(ip, now));
    }

    #[test]
    fn retry_budget_groups_ipv6_prefixes_and_allows_shared_nat_reconnections() {
        let mut budget = Admission::new(true).retry_budget();
        let now = Instant::now();
        let ip = "2001:db8::1".parse().unwrap();
        for _ in 0..pathward::release::capacity_burst(true, true) {
            assert!(budget.take(ip, now));
        }
        assert!(!budget.take("2001:db8::2".parse().unwrap(), now));
        let later = now + Duration::from_secs(1);
        for _ in 0..24 {
            assert!(budget.take(ip, later));
        }
    }

    #[test]
    fn reuse_charges_both_request_buckets_without_another_connection() {
        let a = Arc::new(Admission::new(false));
        let now = Instant::now();
        let ip = IpAddr::from([127, 0, 0, 1]);
        let permit = a.at(ip, false, now).unwrap();
        let burst = pathward::release::capacity_burst(false, true);
        for _ in 1..burst {
            permit.request_at(false, now).unwrap();
        }
        assert_eq!(permit.request_at(false, now), Err(Rejection::PeerRate));
        {
            let s = a.0.lock().unwrap();
            assert_eq!(s.active, 1);
            assert_eq!(s.peers[&ip].active, 1);
            assert_eq!(s.peers[&ip].bucket.credit, 0);
            assert_eq!(
                s.global.credit,
                (pathward::release::capacity_burst(false, false) - burst) * 1000
            );
        }
        assert_eq!(
            permit.request_at(true, now + Duration::from_secs(1)),
            Err(Rejection::Draining)
        );
        permit
            .request_at(false, now + Duration::from_secs(1))
            .unwrap();
        a.0.lock().unwrap().global.credit = 0;
        assert_eq!(
            permit.request_at(false, now + Duration::from_secs(1)),
            Err(Rejection::GlobalRate)
        );
        drop(permit);
        assert_eq!(a.0.lock().unwrap().active, 0);
    }

    #[test]
    fn shared_nat_profile_retains_finite_occupancy_credit_and_drain_gates() {
        let a = Arc::new(Admission::new(true));
        let now = Instant::now();
        let ip = "127.0.0.20".parse().unwrap();
        let held: Vec<_> = (0..192).map(|_| a.at(ip, false, now).unwrap()).collect();
        assert_eq!(a.at(ip, false, now).err(), Some(Rejection::PeerActive));
        let other: Vec<_> = (0..64)
            .map(|i| a.at(IpAddr::from([127, 0, 1, i]), false, now).unwrap())
            .collect();
        assert_eq!(
            a.at(IpAddr::from([127, 0, 2, 1]), false, now).err(),
            Some(Rejection::GlobalActive)
        );
        drop((held, other));
        for _ in 0..192 {
            drop(a.at(ip, false, now).unwrap());
        }
        assert_eq!(a.at(ip, false, now).err(), Some(Rejection::PeerRate));
        for _ in 0..256 {
            drop(a.at(ip, false, now + Duration::from_secs(1)).unwrap());
        }
        assert_eq!(
            a.at(ip, false, now + Duration::from_secs(1)).err(),
            Some(Rejection::PeerRate)
        );
        assert_eq!(a.at(ip, true, now).err(), Some(Rejection::Draining));
        assert_eq!(a.0.lock().unwrap().active, 0);
    }
    #[test]
    fn shared_nat_browser_reload_wave_leaves_other_peer_credit() {
        // Real 24-browser reloads can repeat image fetches while the room UI
        // renders. A one-off cold asset burst or 700 ms polling misses this
        // multi-second wave. Virtual time makes the regression deterministic.
        let a = Arc::new(Admission::new(true));
        let now = Instant::now();
        let browsers = "127.0.0.20".parse().unwrap();
        let independent = "127.0.0.21".parse().unwrap();
        for tick in 0..4000 {
            let at = now + Duration::from_micros(tick * 1_000_000 / 200);
            drop(a.at(browsers, false, at).unwrap());
            if tick % 2 == 0 {
                drop(a.at(independent, false, at).unwrap());
            }
        }
        assert_eq!(a.0.lock().unwrap().active, 0);
    }
    #[test]
    fn peer_global_rate_limits_refill_and_leases() {
        let a = Arc::new(Admission::new(false));
        let now = Instant::now();
        let ip = "127.0.0.1".parse().unwrap();
        let leases: Vec<_> = (0..6).map(|_| a.at(ip, false, now).unwrap()).collect();
        assert_eq!(a.at(ip, false, now).err(), Some(Rejection::PeerActive));
        drop(leases);
        for _ in 0..10 {
            drop(a.at(ip, false, now).unwrap());
        }
        assert_eq!(a.at(ip, false, now).err(), Some(Rejection::PeerRate));
        assert!(a.at(ip, false, now + Duration::from_secs(1)).is_ok());
        assert_eq!(a.at(ip, true, now).err(), Some(Rejection::Draining));
        let mut leases = Vec::new();
        for i in 2..14 {
            leases.push(a.at(IpAddr::from([127, 0, 0, i]), false, now).unwrap());
        }
        assert_eq!(
            a.at(IpAddr::from([127, 0, 0, 20]), false, now).err(),
            Some(Rejection::GlobalActive)
        );
        drop(leases);
        assert_eq!(a.0.lock().unwrap().active, 0);
    }

    #[test]
    fn global_rate_and_poison_are_distinguished_without_admitting_work() {
        let a = Arc::new(Admission::new(false));
        let now = Instant::now();
        for i in 0..128 {
            drop(a.at(IpAddr::from([10, 0, 0, i]), false, now).unwrap());
        }
        assert_eq!(
            a.at(IpAddr::from([10, 0, 1, 1]), false, now).err(),
            Some(Rejection::GlobalRate)
        );
        assert_eq!(a.0.lock().unwrap().peers.len(), 128);
        assert!(
            a.at(
                IpAddr::from([10, 0, 1, 1]),
                false,
                now + Duration::from_secs(1)
            )
            .is_ok()
        );
        let b = a.clone();
        let _ = std::thread::spawn(move || {
            let _guard = b.0.lock().unwrap();
            panic!("poison test");
        })
        .join();
        assert_eq!(
            a.at(IpAddr::from([10, 0, 1, 2]), false, now).err(),
            Some(Rejection::StateUnavailable)
        );
    }

    #[test]
    fn denied_new_peers_cannot_fill_the_table_while_all_slots_are_in_use() {
        let a = Arc::new(Admission::new(false));
        let now = Instant::now();
        let held: Vec<_> = (0..12)
            .map(|i| a.at(IpAddr::from([10, 0, 0, i]), false, now).unwrap())
            .collect();
        for i in 0..255 {
            assert!(a.at(IpAddr::from([10, 0, 1, i]), false, now).is_err());
        }
        assert_eq!(a.0.lock().unwrap().peers.len(), 12);
        drop(held);
        assert!(a.at(IpAddr::from([10, 0, 2, 1]), false, now).is_ok());
    }
    #[test]
    fn ipv6_prefix_and_mapped_v4_share_a_limit_and_table_is_bounded() {
        assert_eq!(
            key("::ffff:127.0.0.1".parse().unwrap()),
            key("127.0.0.1".parse().unwrap())
        );
        assert_eq!(
            key("2001:db8::1".parse().unwrap()),
            key("2001:db8::2".parse().unwrap())
        );
        let a = Arc::new(Admission::new(false));
        let now = Instant::now();
        for i in 0..256 {
            drop(
                a.at(
                    IpAddr::from([10, 0, 0, i as u8]),
                    false,
                    now + Duration::from_millis(i * 20),
                )
                .unwrap(),
            );
        }
        assert_eq!(
            a.at(
                IpAddr::from([10, 0, 1, 1]),
                false,
                now + Duration::from_secs(6)
            )
            .err(),
            Some(Rejection::PeerTableFull)
        );
        assert_eq!(a.0.lock().unwrap().peers.len(), 256);
        assert!(
            a.at(
                IpAddr::from([10, 0, 1, 1]),
                false,
                now + Duration::from_secs(66)
            )
            .is_ok()
        );
    }
}
