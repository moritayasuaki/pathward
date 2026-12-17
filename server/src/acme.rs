//! One bounded ACME worker per configured certificate group.
use crate::{
    secrets::SecretStore,
    tls::{Certificate, Identity, unix_now},
};
use futures_lite::future;
use rustls::{ClientConfig, RootCertStore};
use rustls_acme::{
    acme::{Account, AcmeError, AuthStatus, Directory, Identifier, OrderStatus},
    https_helper::{HttpsClient, HttpsRequestError, RetryAfter},
};
use std::{
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

pub const STAGING: &str = rustls_acme::acme::LETS_ENCRYPT_STAGING_DIRECTORY;
pub const PRODUCTION: &str = rustls_acme::acme::LETS_ENCRYPT_PRODUCTION_DIRECTORY;

/// An empty list keeps the original single-certificate cache layout.
pub struct Groups {
    managers: Vec<Manager>,
    _directory_lock: Option<SecretStore>,
}
impl Groups {
    pub fn new(
        domains: Vec<String>,
        groups: Vec<Vec<String>>,
        roots: &[&str],
        cache: &Path,
        directory: &str,
        contact: Vec<String>,
        client: Arc<ClientConfig>,
    ) -> io::Result<Self> {
        Self::prepare(
            domains, groups, roots, cache, directory, contact, client, false,
        )
    }
    /// A replacement can only read a previously bound cache. Its supervisor
    /// releases the old process before the new ACME writer obtains the locks.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        domains: Vec<String>,
        groups: Vec<Vec<String>>,
        roots: &[&str],
        cache: &Path,
        directory: &str,
        contact: Vec<String>,
        client: Arc<ClientConfig>,
        standby: bool,
    ) -> io::Result<Self> {
        if groups.is_empty() {
            return Ok(Self {
                managers: vec![Manager::prepare(
                    domains, roots, cache, directory, contact, client, standby,
                )?],
                _directory_lock: None,
            });
        }
        validated_names(&domains, &contact)?;
        HttpsClient::new(directory, client.clone())?;
        let groups = partition(domains, groups)?;
        let parent = SecretStore::prepare(cache, roots, standby)?;
        // Versioned cache identities must match already issued accounts and certificates.
        parent.bind(
            format!(
                "pathward-acme-groups-v1\n{directory}\n{}\n",
                contact.join("\n")
            )
            .as_bytes(),
        )?;
        let mut managers = Vec::with_capacity(groups.len());
        for group in groups {
            let digest = ring::digest::digest(&ring::digest::SHA256, group.join("\n").as_bytes());
            let id: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
            managers.push(Manager::prepare(
                group,
                roots,
                &cache.join(id),
                directory,
                contact.clone(),
                client.clone(),
                standby,
            )?);
        }
        Ok(Self {
            managers,
            _directory_lock: Some(parent),
        })
    }
    pub fn claim_renewal(&self, stop: &AtomicBool) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(30);
        for store in self
            ._directory_lock
            .iter()
            .chain(self.managers.iter().map(|m| &m.cache))
        {
            loop {
                if stop.load(Ordering::Acquire) {
                    return Err(error());
                }
                match store.promote() {
                    Ok(()) => break,
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(50))
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        for manager in &self.managers {
            if manager.cache.load_account()?.as_ref() != Some(&manager.account_key) {
                return Err(error());
            }
            let latest = manager.cache.load_certificate()?.ok_or_else(error)?;
            manager
                .identity
                .install(Certificate::parse(&latest, &manager.domains)?, true)?;
        }
        Ok(())
    }
    pub fn workers(&self) -> &[Manager] {
        &self.managers
    }
    pub fn set_observability(&mut self, observe: Arc<crate::observe::Observability>) {
        for manager in &mut self.managers {
            manager.set_observability(observe.clone());
        }
    }
}

fn validated_names(domains: &[String], contact: &[String]) -> io::Result<Vec<String>> {
    if domains.is_empty()
        || domains.len() > 16
        || domains.iter().any(|d| {
            !d.contains('.')
                || d.len() > 253
                || d.parse::<std::net::IpAddr>().is_ok()
                || !d.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                        && label.as_bytes()[0].is_ascii_alphanumeric()
                        && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                })
        })
    {
        return Err(error());
    }
    let mut unique = domains.to_vec();
    unique.sort();
    unique.dedup();
    if unique.len() != domains.len()
        || contact.len() > 1
        || contact.iter().any(|c| {
            c.len() > 254
                || !c.starts_with("mailto:")
                || !c.bytes().all(|b| (0x21..=0x7e).contains(&b))
        })
    {
        return Err(error());
    }
    Ok(unique)
}

fn partition(
    mut domains: Vec<String>,
    mut groups: Vec<Vec<String>>,
) -> io::Result<Vec<Vec<String>>> {
    if domains.is_empty()
        || domains.len() > 16
        || groups.len() > domains.len()
        || groups.iter().any(Vec::is_empty)
    {
        return Err(io::Error::other("invalid ACME group count"));
    }
    domains.sort_unstable();
    for group in &mut groups {
        group.sort_unstable();
    }
    let mut assigned: Vec<_> = groups.iter().flatten().collect();
    assigned.sort_unstable();
    if domains.windows(2).any(|w| w[0] == w[1]) || !assigned.into_iter().eq(&domains) {
        return Err(io::Error::other(
            "ACME groups must cover every configured hostname exactly once",
        ));
    }
    groups.sort_unstable();
    Ok(groups)
}
const ORDER_BUDGET: Duration = Duration::from_secs(600);
fn error() -> io::Error {
    io::Error::other("ACME operation failed")
}

/// Fixed categories only: never retain CA response bodies, account URLs, tokens,
/// private keys, resolver strings, or arbitrary error messages in the log.
#[derive(Debug)]
struct Failure {
    stage: &'static str,
    reason: &'static str,
    transport: &'static str,
    status: u16,
    retry_after: u64,
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ACME {} failed: {} ({}, HTTP {})",
            self.stage, self.reason, self.transport, self.status
        )
    }
}
impl std::error::Error for Failure {}
fn request_error(stage: &'static str, error: AcmeError) -> io::Error {
    let mut failure = Failure {
        stage,
        reason: "protocol",
        transport: "none",
        status: 0,
        retry_after: 0,
    };
    match error {
        AcmeError::HttpRequest(HttpsRequestError::Timeout { phase }) => {
            failure.reason = "timed_out";
            failure.transport = phase;
        }
        AcmeError::HttpRequest(HttpsRequestError::Transport { phase, .. }) => {
            failure.reason = "transport";
            failure.transport = phase;
        }
        AcmeError::HttpRequest(HttpsRequestError::Non2xxStatus {
            status_code,
            retry_after,
        }) => {
            failure.reason = "http_status";
            failure.status = status_code;
            failure.retry_after = hint_seconds(retry_after.as_ref());
        }
        AcmeError::Json(_) => failure.reason = "response_format",
        AcmeError::MissingHeader(_) | AcmeError::HttpResponseNonStringHeader(_) => {
            failure.reason = "response_header";
        }
        _ => {}
    }
    io::Error::other(failure)
}

// Convert wall-clock dates once. All subsequent waits use the monotonic clock.
fn retry_seconds(raw: &str, now: SystemTime) -> u64 {
    if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
        return raw.parse().unwrap_or(u64::MAX);
    }
    httpdate::parse_http_date(raw)
        .ok()
        .and_then(|at| at.duration_since(now).ok())
        .map_or(0, |d| {
            d.as_secs().saturating_add(u64::from(d.subsec_nanos() != 0))
        })
}

fn hint_seconds(header: Option<&RetryAfter>) -> u64 {
    header.map_or(0, |h| retry_seconds(h.as_str(), SystemTime::now()))
}

// The CA can defer a poll beyond this order. Leave the order promptly and
// carry the delay into the next renewal cycle instead of timing out and
// discarding the hint. Never extend the challenge's lifetime or order budget.
fn poll_delay(
    stage: &'static str,
    deadline: Instant,
    floor: u64,
    hint: u64,
) -> io::Result<Duration> {
    let delay = Duration::from_secs(floor.max(hint));
    if delay >= deadline.saturating_duration_since(Instant::now()) {
        return Err(io::Error::other(Failure {
            stage,
            reason: "poll_deferred",
            transport: "none",
            status: 0,
            retry_after: hint,
        }));
    }
    Ok(delay)
}

struct RenewalBackoff {
    local: u64,
}

impl RenewalBackoff {
    fn new() -> Self {
        Self { local: 60 }
    }

    fn failed(&mut self, hint: u64) -> u64 {
        let delay = pathward::tls::renewal_delay(self.local, hint);
        self.local = (self.local * 2).min(3600);
        delay
    }
}

pub fn public_client_config() -> io::Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| error())?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

pub struct Manager {
    domains: Vec<String>,
    contact: Vec<String>,
    directory: String,
    client: Arc<HttpsClient>,
    account_key: Vec<u8>,
    cache: SecretStore,
    identity: Arc<Identity>,
    observe: Arc<crate::observe::Observability>,
}
impl Manager {
    /// Custom HTTPS origins/trust roots are an explicit library/test boundary.
    /// The shipped CLI permits only the two fixed Let's Encrypt directories.
    pub fn new(
        domains: Vec<String>,
        roots: &[&str],
        cache_path: &Path,
        directory: &str,
        contact: Vec<String>,
        client: Arc<ClientConfig>,
    ) -> io::Result<Self> {
        Self::prepare(
            domains, roots, cache_path, directory, contact, client, false,
        )
    }
    fn prepare(
        domains: Vec<String>,
        roots: &[&str],
        cache_path: &Path,
        directory: &str,
        contact: Vec<String>,
        client: Arc<ClientConfig>,
        standby: bool,
    ) -> io::Result<Self> {
        let unique = validated_names(&domains, &contact)?;
        let client = Arc::new(HttpsClient::new(directory, client)?);
        let cache = SecretStore::prepare(cache_path, roots, standby)?;
        let binding = format!(
            "pathward-acme-v1\n{directory}\n{}\n{}\n",
            unique.join("\n"),
            contact.join("\n")
        );
        cache.bind(binding.as_bytes())?;
        let account_key = match cache.load_account()? {
            Some(bytes) => bytes,
            None if standby => return Err(error()),
            None => {
                let bytes = Account::generate_key_pair().map_err(|_| error())?;
                cache.store_account(&bytes)?;
                bytes
            }
        };
        // Corrupt account data fails startup; never silently create a replacement account.
        ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &account_key,
            &ring::rand::SystemRandom::new(),
        )
        .map_err(|_| error())?;
        let certificate = cache
            .load_certificate()?
            .map(|pem| Certificate::parse(&pem, &domains))
            .transpose()?;
        if standby && !certificate.as_ref().is_some_and(|c| c.active()) {
            return Err(error());
        }
        let identity = Arc::new(Identity::new(domains.clone(), certificate));
        Ok(Self {
            domains,
            contact,
            directory: directory.to_owned(),
            client,
            account_key,
            cache,
            identity,
            observe: Arc::new(crate::observe::Observability::default()),
        })
    }
    pub fn set_observability(&mut self, observe: Arc<crate::observe::Observability>) {
        self.observe = observe;
    }
    pub fn identity(&self) -> Arc<Identity> {
        self.identity.clone()
    }
    fn due(&self) -> bool {
        let Ok(now) = unix_now() else { return true };
        self.identity
            .certificate
            .read()
            .ok()
            .and_then(|c| {
                c.as_ref()
                    .map(|c| pathward::tls::renewal_due(c.not_before, c.not_after, now))
            })
            .unwrap_or(true)
    }
    async fn order(&self, deadline: Instant) -> io::Result<Vec<u8>> {
        let directory = Directory::discover(&self.client, &self.directory)
            .await
            .map_err(|e| request_error("directory", e))?;
        for url in [
            &directory.new_nonce,
            &directory.new_account,
            &directory.new_order,
        ] {
            self.client.check_url(url)?;
        }
        let account =
            Account::create_with_keypair(&self.client, directory, &self.contact, &self.account_key)
                .await
                .map_err(|e| request_error("account", e))?;
        self.client.check_url(&account.kid)?;
        let mut params =
            rcgen::CertificateParams::new(self.domains.clone()).map_err(|_| error())?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|_| error())?;
        let csr = params.serialize_request(&key).map_err(|_| error())?;
        let (order_url, mut order) = account
            .new_order(&self.client, self.domains.clone())
            .await
            .map_err(|e| request_error("new_order", e))?;
        self.client.check_url(&order_url)?;
        let mut finalized = false;
        for _ in 0..64 {
            if order.authorizations.len() > self.domains.len() {
                return Err(error());
            }
            match order.status {
                OrderStatus::Pending if !finalized => {
                    let mut authorized = Vec::new();
                    for url in &order.authorizations {
                        let auth = account
                            .auth(&self.client, url)
                            .await
                            .map_err(|e| request_error("authorization", e))?;
                        let Identifier::Dns(domain) = auth.identifier;
                        if !self.domains.contains(&domain)
                            || authorized.contains(&domain)
                            || auth.challenges.len() > 16
                        {
                            return Err(error());
                        }
                        authorized.push(domain.clone());
                        match auth.status {
                            AuthStatus::Valid => continue,
                            AuthStatus::Pending => {}
                            _ => return Err(error()),
                        }
                        let (challenge, cert) = account
                            .tls_alpn_01(&auth.challenges, domain.clone())
                            .map_err(|_| error())?;
                        self.identity.challenge(domain.clone(), cert)?;
                        let challenge_hint = account
                            .challenge(&self.client, &challenge.url)
                            .await
                            .map_err(|e| request_error("challenge", e))?;
                        let mut valid = false;
                        let mut hint = hint_seconds(auth.retry_after.as_ref())
                            .max(hint_seconds(challenge_hint.as_ref()));
                        for _ in 0..60 {
                            async_io::Timer::after(poll_delay(
                                "authorization_poll",
                                deadline,
                                1,
                                hint,
                            )?)
                            .await;
                            let auth = account
                                .auth(&self.client, url)
                                .await
                                .map_err(|e| request_error("authorization_poll", e))?;
                            let Identifier::Dns(name) = auth.identifier;
                            if name != domain {
                                return Err(error());
                            }
                            match auth.status {
                                AuthStatus::Valid => {
                                    valid = true;
                                    break;
                                }
                                AuthStatus::Pending => {
                                    hint = hint_seconds(auth.retry_after.as_ref());
                                }
                                _ => return Err(error()),
                            }
                        }
                        self.identity.clear_challenge();
                        if !valid {
                            return Err(error());
                        }
                    }
                }
                OrderStatus::Ready if !finalized => {
                    order = account
                        .finalize(&self.client, &order.finalize, csr.der())
                        .await
                        .map_err(|e| request_error("finalize", e))?;
                    finalized = true;
                    continue;
                }
                // Once the CA accepted our CSR, only poll this order. A
                // repeated Ready response must not submit the CSR again.
                OrderStatus::Processing | OrderStatus::Ready | OrderStatus::Pending => {}
                OrderStatus::Valid { certificate } => {
                    let chain = account
                        .certificate(&self.client, certificate)
                        .await
                        .map_err(|e| request_error("certificate", e))?;
                    let pem = format!("{}\n{chain}", key.serialize_pem()).into_bytes();
                    if pem.len() > 1_048_576 {
                        return Err(error());
                    }
                    return Ok(pem);
                }
                OrderStatus::Invalid => return Err(error()),
            }
            let hint = hint_seconds(order.retry_after.as_ref());
            async_io::Timer::after(poll_delay("order_poll", deadline, 2, hint)?).await;
            order = account
                .order(&self.client, &order_url)
                .await
                .map_err(|e| request_error("order_poll", e))?;
        }
        Err(error())
    }
    /// Failed orders keep the last durable certificate, with bounded backoff.
    /// Poll continuously; stopping this worker stops automatic renewal.
    pub fn run(&self, shutdown: &AtomicBool) {
        if !self.cache.writable() {
            return;
        }
        future::block_on(async {
            let mut next = Instant::now();
            let mut backoff = RenewalBackoff::new();
            let mut previous = "";
            while !shutdown.load(Ordering::Acquire) {
                let now = unix_now().unwrap_or(0);
                let health = self
                    .identity
                    .certificate
                    .read()
                    .ok()
                    .and_then(|c| {
                        c.as_ref().map(|c| {
                            if now < c.not_before || now >= c.not_after {
                                "unavailable"
                            } else if pathward::tls::renewal_due(c.not_before, c.not_after, now) {
                                "renewal_due"
                            } else {
                                "ready"
                            }
                        })
                    })
                    .unwrap_or("awaiting_certificate");
                if health != previous {
                    self.observe.event(
                        match health {
                            "ready" => "certificate_ready",
                            "renewal_due" => "certificate_renewal_due",
                            "unavailable" => "certificate_unavailable",
                            _ => "certificate_pending",
                        },
                        0,
                        0,
                    );
                    previous = health;
                }
                if self.due() && Instant::now() >= next {
                    self.observe.acme(None, 0);
                    let deadline = Instant::now() + ORDER_BUDGET;
                    let result = future::or(self.order(deadline), async {
                        loop {
                            if shutdown.load(Ordering::Acquire) || Instant::now() >= deadline {
                                return Err(error());
                            }
                            async_io::Timer::after(Duration::from_millis(100)).await;
                        }
                    })
                    .await;
                    self.identity.clear_challenge();
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let result = result.and_then(|pem| {
                        let cert = Certificate::parse(&pem, &self.domains)?;
                        if !pathward::tls::activate(
                            cert.not_before,
                            cert.not_after,
                            unix_now()?,
                            true,
                            true,
                            true,
                        ) {
                            return Err(error());
                        }
                        self.cache.store_certificate(&pem)?;
                        self.identity.install(cert, true)
                    });
                    if result.is_ok() {
                        self.observe.acme(Some(true), 0);
                        backoff = RenewalBackoff::new();
                        // Even an unusually short-lived CA certificate cannot cause a tight order loop.
                        next = Instant::now() + Duration::from_secs(1);
                    } else {
                        let hint = if let Some(failure) = result
                            .as_ref()
                            .err()
                            .and_then(|e| e.get_ref())
                            .and_then(|e| e.downcast_ref::<Failure>())
                        {
                            self.observe.acme_diagnostic(
                                failure.stage,
                                failure.reason,
                                failure.transport,
                                failure.status,
                            );
                            failure.retry_after
                        } else {
                            self.observe.acme_diagnostic(
                                "local_validation",
                                "policy_or_io",
                                "none",
                                0,
                            );
                            0
                        };
                        let retry = backoff.failed(hint);
                        self.observe.acme(Some(false), retry);
                        next = Instant::now() + Duration::from_secs(retry);
                    }
                }
                async_io::Timer::after(Duration::from_secs(1)).await;
            }
            self.identity.clear_challenge();
        });
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "acme_retry_tests.rs"]
mod retry_tests;

#[cfg(test)]
mod diagnostic_tests {
    use super::*;
    #[test]
    fn retry_after_supports_dates_seconds_and_bounded_overflow() {
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        let date = httpdate::fmt_http_date(at);
        assert_eq!(retry_seconds(&date, at - Duration::from_millis(1001)), 2);
        assert_eq!(retry_seconds(&date, at + Duration::from_secs(1)), 0);
        assert_eq!(retry_seconds("0000120", at), 120);
        assert_eq!(retry_seconds(&"9".repeat(100), at), u64::MAX);
        for invalid in ["", "-60", "+45", "1.5", "2,4", "not a date"] {
            assert_eq!(retry_seconds(invalid, at), 0);
        }
    }

    #[test]
    fn polling_observes_hints_without_extending_an_order_or_discarding_deferrals() {
        let deadline = Instant::now() + ORDER_BUDGET;
        let delay = |hint| poll_delay("order_poll", deadline, 2, hint);
        assert_eq!(delay(0).unwrap(), Duration::from_secs(2));
        assert_eq!(delay(30).unwrap(), Duration::from_secs(30));
        for hint in [600, 3_601, u64::MAX] {
            let err = delay(hint).unwrap_err();
            let failure = err.get_ref().unwrap().downcast_ref::<Failure>().unwrap();
            assert_eq!(failure.reason, "poll_deferred");
            assert_eq!(failure.retry_after, hint);
            assert_eq!(
                RenewalBackoff::new().failed(failure.retry_after),
                hint.min(86_400)
            );
        }
    }

    #[test]
    fn renewal_rate_limit_extends_one_delay_without_resetting_local_backoff() {
        let response = http_types::Response::builder()
            .status(429)
            .header("Retry-After", "7200")
            .body(String::new())
            .unwrap();
        let error = request_error(
            "new_order",
            AcmeError::HttpRequest(HttpsRequestError::Non2xxStatus {
                status_code: 429,
                retry_after: RetryAfter::from_response(&response),
            }),
        );
        let failure = error.get_ref().unwrap().downcast_ref::<Failure>().unwrap();
        let mut retry = RenewalBackoff::new();
        assert_eq!(retry.failed(failure.retry_after), 7200);
        for expected in [120, 240, 480, 960, 1920, 3600, 3600] {
            assert_eq!(retry.failed(0), expected);
        }
        assert_eq!(retry.failed(u64::MAX), 86_400);
        assert_eq!(RenewalBackoff::new().failed(0), 60);
    }

    #[test]
    fn errors_report_fixed_stages_without_transport_secrets() {
        let source = io::Error::other("PRIVATE_TOKEN_AND_ACCOUNT_URL");
        let error = request_error(
            "directory",
            AcmeError::HttpRequest(HttpsRequestError::Transport {
                phase: "connect",
                source,
            }),
        );
        let message = error.to_string();
        assert!(message.contains("directory") && message.contains("connect"));
        assert!(!message.contains("PRIVATE_TOKEN"));
        let timeout = request_error(
            "account",
            AcmeError::HttpRequest(HttpsRequestError::Timeout { phase: "dns" }),
        );
        assert!(timeout.to_string().contains("timed_out"));
        let status = request_error(
            "new_order",
            AcmeError::HttpRequest(HttpsRequestError::Non2xxStatus {
                status_code: 429,
                retry_after: None,
            }),
        );
        assert!(status.to_string().contains("429"));
    }
}

#[cfg(test)]
mod group_tests {
    use super::partition;
    #[test]
    fn partitions_are_exact_and_independent_of_order() {
        let names = vec![
            "a.test".to_owned(),
            "b.test".to_owned(),
            "c.test".to_owned(),
        ];
        let group = |indices: &[usize]| {
            indices
                .iter()
                .map(|&i| names[i].clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            partition(names.clone(), vec![group(&[2]), group(&[1, 0])]).unwrap(),
            vec![group(&[0, 1]), group(&[2])]
        );
        for invalid in [
            vec![group(&[0, 1])],
            vec![group(&[0, 1]), group(&[1, 2])],
            vec![vec![], group(&[0, 1, 2])],
            vec![group(&[0, 1]), vec!["other.test".to_owned()]],
        ] {
            assert!(partition(names.clone(), invalid).is_err());
        }
    }
}
