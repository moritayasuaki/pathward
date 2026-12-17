//! Exercise the separate ledgers used by a single serving loop.
//! No payload-sized allocation is needed to saturate a byte reservation.
use crate::{Server, admission, delivery, file_work, multiplex};
use pathward_config::ParsedConfig;
use std::{
    net::IpAddr,
    sync::{Arc, atomic::AtomicBool, mpsc},
    time::{Duration, Instant},
};

#[test]
fn resource_limits_span_reload_and_deferred_file_cancellation() {
    for shared in [false, true] {
        let kdl = |port: u16| {
            let capacity = if shared {
                "capacity \"shared-nat\"\n"
            } else {
                ""
            };
            ParsedConfig::parse(&format!(
                "{capacity}site \"app.example\" {{\n tls \"auto\"\n reverse-proxy \"127.0.0.1:{port}\"\n proxy-limit \"connections\" \"1\"\n}}\n"
            )).unwrap()
        };
        let initial = kdl(8080);
        let server = Server::new(&initial.compile().unwrap()).unwrap();
        let admission = Arc::new(admission::Admission::new(server.shared_nat));
        let budget = delivery::Budget::default();
        let a: IpAddr = "127.0.0.1".parse().unwrap();
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let b: IpAddr = "127.0.0.2".parse().unwrap();
        let c: IpAddr = "127.0.0.3".parse().unwrap();
        let (all, peer) = if shared { (256, 192) } else { (12, 6) };
        let mib = 1_u64 << 20;

        let before = server.state.read().unwrap().snapshot.clone();
        let service = before.sites[0].acquire().unwrap();
        let first = (0..peer)
            .map(|_| admission.acquire(a, false).unwrap())
            .collect::<Vec<_>>();
        let relays = (0..8)
            .map(|_| server.stream_quota.acquire_for(Some(a), false).unwrap())
            .collect::<Vec<_>>();
        let pending = (0..64)
            .map(|_| multiplex::pending(&server).unwrap())
            .collect::<Vec<_>>();

        // Wait for the blocking closure to begin before cancelling its caller.
        let storage = file_work::storage(u64::MAX);
        assert_eq!(storage, 147456);
        let work = budget.reserve(first[0].peer(), storage, false).unwrap();
        let bytes = budget.reserve(a, 192 * mib - storage, false).unwrap();
        let (started, running) = mpsc::channel();
        let (finish, wait) = mpsc::channel();
        let (done, finished) = mpsc::channel();
        let timeout = Duration::from_secs(10);
        let task = file_work::Task::start(Instant::now() + timeout, move || {
            started.send(()).unwrap();
            wait.recv_timeout(timeout).unwrap();
            drop(work);
            done.send(()).unwrap();
            Ok(())
        })
        .unwrap();
        running.recv_timeout(timeout).unwrap();
        drop(task);
        let next = kdl(8081);
        assert_eq!(
            server
                .reload(&next.compile().unwrap(), &AtomicBool::new(false))
                .unwrap(),
            2
        );
        let after = server.state.read().unwrap().snapshot.clone();
        assert!(!Arc::ptr_eq(&before, &after));
        assert!(after.sites[0].acquire().is_none());
        assert!(multiplex::pending(&server).is_none());
        assert!(matches!(
            admission.acquire(mapped, false),
            Err(admission::Rejection::PeerActive)
        ));
        assert!(
            server
                .stream_quota
                .acquire_for(Some(mapped), false)
                .is_none()
        );
        assert!(budget.reserve(a, 1, false).is_none());

        let second = (peer..all)
            .map(|_| admission.acquire(b, false).unwrap())
            .collect::<Vec<_>>();
        let other_relays = (0..8)
            .map(|_| server.stream_quota.acquire_for(Some(b), false).unwrap())
            .collect::<Vec<_>>();
        let other_bytes = budget.reserve(b, 64 * mib, false).unwrap();
        assert!(matches!(
            admission.acquire(c, false),
            Err(admission::Rejection::GlobalActive)
        ));
        assert!(server.stream_quota.acquire_for(Some(c), false).is_none());
        assert!(budget.reserve(c, 1, false).is_none());

        finish.send(()).unwrap();
        finished.recv_timeout(timeout).unwrap();
        let returned = budget.reserve(a, storage, false).unwrap();
        assert!(budget.reserve(c, 1, false).is_none());
        drop((
            returned,
            bytes,
            other_bytes,
            first,
            second,
            relays,
            other_relays,
            pending,
            service,
        ));
        assert!(budget.reserve(c, 192 * mib, false).is_some());
        assert!(admission.acquire(c, false).is_ok());
        assert!(server.stream_quota.acquire_for(Some(c), false).is_some());
        assert!(multiplex::pending(&server).is_some());
        let last = after.sites[0].acquire().unwrap();
        assert!(before.sites[0].acquire().is_none());
        drop(last);
    }
}
