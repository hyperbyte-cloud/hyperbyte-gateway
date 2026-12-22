//! The config channel: the controller streams each data plane its snapshot.
//!
//! Like NGINX Gateway Fabric's agent channel and Istio's xDS, data planes hold no
//! Kubernetes API credentials. A data plane dials the controller over TLS pinned to the
//! controller's CA, presents a projected ServiceAccount token (audience
//! [`AUDIENCE`]), and receives the snapshot for the Gateway that ServiceAccount was
//! provisioned for. The controller decides the Gateway from the token's identity, never
//! from anything the client asks for.
//!
//! Wire format, after `GET /v1/stream` with `Authorization: Bearer <token>`: HTTP/1.1
//! 200, then one JSON [`Snapshot`] per line whenever it changes. Empty lines are
//! heartbeats. The controller ends a stream after [`ServeOptions::max_stream`] so the
//! token is checked again on reconnect.

use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use openssl::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::X509;
use pingora::tls::tokio_ssl::SslStream;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::controller::snapshot::Snapshot;

/// Audience of the projected ServiceAccount token data planes present.
pub const AUDIENCE: &str = "hyperbyte-gateway";
/// Where provisioned data planes find that token.
pub const TOKEN_PATH: &str = "/var/run/secrets/hyperbyte-gateway/token";
/// Environment variable carrying the controller's CA certificate (PEM) to data planes.
pub const CA_ENV: &str = "HYPERBYTE_CONTROLLER_CA";

const MAX_HEAD: usize = 8 * 1024;
const MAX_LINE: usize = 256 * 1024 * 1024;

/// Maps a bearer token to the ServiceAccount (`namespace`, `name`) it was issued to.
#[async_trait]
pub trait Authenticator: Send + Sync {
    async fn service_account(&self, token: &str) -> Option<(String, String)>;
}

struct Entry {
    version: u64,
    line: Arc<Vec<u8>>,
}

type Entries = Arc<HashMap<String, Arc<Entry>>>;

/// The latest snapshot per data-plane identity (`namespace/serviceaccount`).
#[derive(Clone)]
pub struct Store {
    tx: Arc<tokio::sync::watch::Sender<Entries>>,
}

impl Default for Store {
    fn default() -> Self {
        Store { tx: Arc::new(tokio::sync::watch::channel(Arc::new(HashMap::new())).0) }
    }
}

fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3))
}

impl Store {
    /// Replace every identity's snapshot. Streams are woken only for identities whose
    /// content changed; identities left out are closed.
    pub fn publish(&self, snapshots: HashMap<String, Snapshot>) {
        let current = self.tx.borrow().clone();
        let mut next = HashMap::with_capacity(snapshots.len());
        let mut changed = snapshots.len() != current.len();
        for (identity, snapshot) in snapshots {
            let mut line = match serde_json::to_vec(&snapshot) {
                Ok(line) => line,
                Err(err) => {
                    log::warn!("snapshot for {identity}: {err}");
                    continue;
                }
            };
            line.push(b'\n');
            let version = fnv(&line);
            let entry = match current.get(&identity) {
                Some(old) if old.version == version => Arc::clone(old),
                _ => {
                    changed = true;
                    Arc::new(Entry { version, line: Arc::new(line) })
                }
            };
            next.insert(identity, entry);
        }
        if changed {
            self.tx.send_replace(Arc::new(next));
        }
    }

    fn get(&self, identity: &str) -> Option<Arc<Entry>> {
        self.tx.borrow().get(identity).cloned()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ServeOptions {
    /// How long a new stream waits for its identity's first snapshot before 403.
    pub wait_for_entry: Duration,
    pub heartbeat: Duration,
    pub max_stream: Duration,
    /// How long a server certificate is used before a new one is issued. They last a year.
    pub renew_after: Duration,
}

impl Default for ServeOptions {
    fn default() -> Self {
        ServeOptions {
            wait_for_entry: Duration::from_secs(10),
            heartbeat: Duration::from_secs(15),
            max_stream: Duration::from_secs(600),
            renew_after: Duration::from_secs(30 * 86_400),
        }
    }
}

fn acceptor(identity: &(Vec<u8>, Vec<u8>)) -> anyhow::Result<SslAcceptor> {
    let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
    b.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    let key = openssl::pkey::PKey::private_key_from_pem(&identity.1)?;
    b.set_private_key(&key)?;
    let mut chain = X509::stack_from_pem(&identity.0)?.into_iter();
    let leaf = chain.next().ok_or_else(|| anyhow::anyhow!("empty certificate chain"))?;
    b.set_certificate(&leaf)?;
    for extra in chain {
        b.add_extra_chain_cert(extra)?;
    }
    b.check_private_key()?;
    Ok(b.build())
}

/// Serve the config channel on `listener` with the server certificate chain and key in
/// `issue` returns (PEM). Runs until the task is dropped.
pub async fn serve(
    listener: TcpListener,
    issue: impl Fn() -> anyhow::Result<(Vec<u8>, Vec<u8>)>,
    store: Store,
    auth: Arc<dyn Authenticator>,
    opts: ServeOptions,
) {
    let fresh = || issue().and_then(|identity| acceptor(&identity)).map(Arc::new);
    let mut acceptor = match fresh() {
        Ok(acceptor) => acceptor,
        Err(err) => {
            log::error!("config channel TLS: {err:#}");
            return;
        }
    };
    let mut issued = Instant::now();
    loop {
        let Ok((sock, peer)) = listener.accept().await else {
            // Out of file descriptors, most likely: do not spin.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        if issued.elapsed() >= opts.renew_after {
            match fresh() {
                Ok(renewed) => acceptor = renewed,
                Err(err) => log::error!("config channel certificate not renewed: {err:#}"),
            }
            issued = Instant::now();
        }
        let (acceptor, store, auth) = (Arc::clone(&acceptor), store.clone(), Arc::clone(&auth));
        tokio::spawn(async move {
            if let Err(err) = connection(sock, &acceptor, &store, auth.as_ref(), opts).await {
                log::debug!("config channel {peer}: {err:#}");
            }
        });
    }
}

async fn respond(tls: &mut SslStream<TcpStream>, status: &str) -> anyhow::Result<()> {
    let body = format!("{status}\n");
    let head =
        format!("HTTP/1.1 {status}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
    tls.write_all(head.as_bytes()).await?;
    tls.shutdown().await.ok();
    Ok(())
}

async fn connection(
    sock: TcpStream,
    acceptor: &SslAcceptor,
    store: &Store,
    auth: &dyn Authenticator,
    opts: ServeOptions,
) -> anyhow::Result<()> {
    let ssl = openssl::ssl::Ssl::new(acceptor.context())?;
    let mut tls = SslStream::new(ssl, sock)?;
    tokio::time::timeout(Duration::from_secs(10), Pin::new(&mut tls).accept()).await??;

    let mut head = Vec::new();
    let mut tmp = [0u8; 1024];
    tokio::time::timeout(Duration::from_secs(10), async {
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tls.read(&mut tmp).await?;
            if n == 0 || head.len() + n > MAX_HEAD {
                anyhow::bail!("incomplete request head");
            }
            head.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    })
    .await??;
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let request = lines.next().unwrap_or("");
    if !request.starts_with("GET /v1/stream ") {
        return respond(&mut tls, "404 Not Found").await;
    }
    let token = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("authorization"))
        .and_then(|(_, value)| value.trim().strip_prefix("Bearer ").map(|t| t.trim().to_string()));
    let Some(token) = token else {
        return respond(&mut tls, "401 Unauthorized").await;
    };
    let Some((ns, name)) = auth.service_account(&token).await else {
        return respond(&mut tls, "401 Unauthorized").await;
    };
    let identity = format!("{ns}/{name}");

    let mut rx = store.tx.subscribe();
    let deadline = Instant::now() + opts.wait_for_entry;
    let mut entry = store.get(&identity);
    while entry.is_none() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || tokio::time::timeout(left, rx.changed()).await.is_err() {
            break;
        }
        entry = store.get(&identity);
    }
    let Some(mut entry) = entry else {
        log::info!("config channel: {identity} is not a data plane of this controller");
        return respond(&mut tls, "403 Forbidden").await;
    };
    tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\ncache-control: no-store\r\n\r\n").await?;
    tls.write_all(&entry.line).await?;
    let end = tokio::time::Instant::now() + opts.max_stream;
    let mut heartbeat = tokio::time::interval(opts.heartbeat);
    heartbeat.tick().await;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(end) => break,
            _ = heartbeat.tick() => tls.write_all(b"\n").await?,
            changed = rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let Some(next) = store.get(&identity) else { break };
                if next.version != entry.version {
                    tls.write_all(&next.line).await?;
                    entry = next;
                }
            }
        }
    }
    tls.shutdown().await.ok();
    Ok(())
}

/// Where a data plane finds its controller.
#[derive(Clone, Debug)]
pub struct Subscription {
    /// `host:port` to dial.
    pub address: String,
    /// Name the server certificate must carry.
    pub server_name: String,
    /// The controller CA (PEM); the only trusted root.
    pub ca_pem: Vec<u8>,
    /// Projected ServiceAccount token, re-read on every connection.
    pub token_path: PathBuf,
}

fn connector(ca_pem: &[u8]) -> anyhow::Result<SslConnector> {
    let mut store = X509StoreBuilder::new()?;
    for cert in X509::stack_from_pem(ca_pem)? {
        store.add_cert(cert)?;
    }
    let mut b = SslConnector::builder(SslMethod::tls_client())?;
    b.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    b.set_verify(SslVerifyMode::PEER);
    b.set_verify_cert_store(store.build())?;
    Ok(b.build())
}

/// One connection: call `on_snapshot` for each snapshot until it returns false or the
/// stream ends. Heartbeats must arrive at least every 45 s.
pub async fn stream_once(sub: &Subscription, mut on_snapshot: impl FnMut(Snapshot) -> bool) -> anyhow::Result<()> {
    let config = connector(&sub.ca_pem)?.configure()?;
    let ssl = config.into_ssl(&sub.server_name)?;
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&sub.address)).await??;
    tcp.set_nodelay(true).ok();
    let mut tls = SslStream::new(ssl, tcp)?;
    tokio::time::timeout(Duration::from_secs(10), Pin::new(&mut tls).connect())
        .await?
        .map_err(|e| anyhow::anyhow!("TLS to {}: {e} (certificate not signed by the controller CA?)", sub.address))?;
    // Read the token only after the server proved it holds a certificate from our CA.
    let token = tokio::fs::read_to_string(&sub.token_path).await.map_err(|e| anyhow::anyhow!("{}: {e}", sub.token_path.display()))?;
    let request = format!("GET /v1/stream HTTP/1.1\r\nhost: {}\r\nauthorization: Bearer {}\r\n\r\n", sub.server_name, token.trim());
    tls.write_all(request.as_bytes()).await?;

    let mut reader = BufReader::new(tls);
    let mut status = String::new();
    tokio::time::timeout(Duration::from_secs(30), reader.read_line(&mut status)).await??;
    let code = status.split_whitespace().nth(1).unwrap_or("");
    if code != "200" {
        anyhow::bail!("controller answered {}", status.trim());
    }
    loop {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(30), reader.read_line(&mut line)).await??;
        if line == "\r\n" {
            break;
        }
        if line.is_empty() {
            anyhow::bail!("stream closed before the headers ended");
        }
    }
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = tokio::time::timeout(Duration::from_secs(45), (&mut reader).take(MAX_LINE as u64).read_until(b'\n', &mut line))
            .await
            .map_err(|_| anyhow::anyhow!("no heartbeat from the controller for 45 s"))??;
        if n == 0 {
            return Ok(());
        }
        if line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let snapshot: Snapshot = serde_json::from_slice(&line)?;
        if !on_snapshot(snapshot) {
            return Ok(());
        }
    }
}

/// Keep a stream open forever, reconnecting with backoff.
pub async fn run(sub: Subscription, mut on_snapshot: impl FnMut(Snapshot)) {
    let mut backoff = Duration::from_millis(500);
    loop {
        let started = Instant::now();
        match stream_once(&sub, |s| {
            on_snapshot(s);
            true
        })
        .await
        {
            Ok(()) => log::debug!("config stream from {} ended; reconnecting", sub.address),
            Err(err) => log::warn!("config stream from {}: {err:#}", sub.address),
        }
        if started.elapsed() > Duration::from_secs(30) {
            backoff = Duration::from_millis(500);
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(10));
    }
}

/// A token's ServiceAccount (or none), and when that was learned.
type Reviewed = (Option<(String, String)>, Instant);

/// Validates tokens with the TokenReview API, caching answers briefly.
pub struct TokenReviewer {
    client: kube::Client,
    cache: Mutex<ReviewCache>,
    /// Caps TokenReview calls in flight, so a flood of made-up tokens cannot turn
    /// into a flood of API requests.
    reviews: tokio::sync::Semaphore,
}

/// Most TokenReview requests in flight at once.
const REVIEWS_IN_FLIGHT: usize = 8;
/// Most cached answers.
const REVIEW_CACHE_CAPACITY: usize = 10_000;
/// Longest a connection waits for a TokenReview slot; the data plane retries.
const REVIEW_SLOT_WAIT: Duration = Duration::from_secs(5);

/// A TokenReview slot, or `None` if none frees up within `wait`, so a slow API server
/// does not leave connections queueing without bound.
async fn review_slot(reviews: &tokio::sync::Semaphore, wait: Duration) -> Option<tokio::sync::SemaphorePermit<'_>> {
    tokio::time::timeout(wait, reviews.acquire()).await.ok()?.ok()
}

impl TokenReviewer {
    pub fn new(client: kube::Client) -> TokenReviewer {
        TokenReviewer {
            client,
            cache: Mutex::new(ReviewCache::new(REVIEW_CACHE_CAPACITY)),
            reviews: tokio::sync::Semaphore::new(REVIEWS_IN_FLIGHT),
        }
    }
}

/// TokenReview answers keyed by the SHA-256 of the token: no other token can match an
/// entry, and every key is 32 bytes however long the token. Valid identities live 60 s
/// and refusals 5 s. When full, expired entries go first, then refusals; a refusal never
/// pushes out a valid identity.
struct ReviewCache {
    entries: HashMap<[u8; 32], Reviewed>,
    capacity: usize,
    /// When expired entries were last swept out; sweeping is O(n), so it runs at most
    /// once a second and a flood of refusals against a full cache stays O(1) each.
    last_sweep: Option<Instant>,
    /// How many sweeps ran (for tests).
    sweeps: usize,
}

impl ReviewCache {
    fn new(capacity: usize) -> Self {
        ReviewCache { entries: HashMap::new(), capacity, last_sweep: None, sweeps: 0 }
    }

    fn key(token: &str) -> [u8; 32] {
        openssl::sha::sha256(token.as_bytes())
    }

    fn ttl(answer: &Option<(String, String)>) -> Duration {
        Duration::from_secs(if answer.is_some() { 60 } else { 5 })
    }

    /// The cached answer for `token`; `None` when there is none or it has expired.
    fn get(&self, token: &str, now: Instant) -> Option<Option<(String, String)>> {
        let (answer, at) = self.entries.get(&Self::key(token))?;
        (now.duration_since(*at) < Self::ttl(answer)).then(|| answer.clone())
    }

    fn put(&mut self, token: &str, answer: Option<(String, String)>, now: Instant) {
        let key = Self::key(token);
        let due = self.last_sweep.is_none_or(|at| now.duration_since(at) >= Duration::from_secs(1));
        if due && self.entries.len() >= self.capacity && !self.entries.contains_key(&key) {
            self.entries.retain(|_, (a, at)| now.duration_since(*at) < Self::ttl(a));
            self.last_sweep = Some(now);
            self.sweeps += 1;
        }
        if self.entries.len() >= self.capacity && !self.entries.contains_key(&key) {
            if answer.is_none() {
                return;
            }
            let oldest_refusal = self.entries.iter().filter(|(_, (a, _))| a.is_none()).min_by_key(|(_, (_, at))| *at).map(|(k, _)| *k);
            match oldest_refusal {
                Some(oldest) => {
                    self.entries.remove(&oldest);
                }
                None => return,
            }
        }
        self.entries.insert(key, (answer, now));
    }
}

/// `system:serviceaccount:<namespace>:<name>` to (`namespace`, `name`).
pub fn parse_service_account(username: &str) -> Option<(String, String)> {
    let rest = username.strip_prefix("system:serviceaccount:")?;
    let (ns, name) = rest.split_once(':')?;
    (!ns.is_empty() && !name.is_empty() && !name.contains(':')).then(|| (ns.to_string(), name.to_string()))
}

#[async_trait]
impl Authenticator for TokenReviewer {
    async fn service_account(&self, token: &str) -> Option<(String, String)> {
        use k8s_openapi::api::authentication::v1::{TokenReview, TokenReviewSpec};
        let cached = self.cache.lock().unwrap_or_else(|e| e.into_inner()).get(token, Instant::now());
        if let Some(answer) = cached {
            return answer;
        }
        let Some(_permit) = review_slot(&self.reviews, REVIEW_SLOT_WAIT).await else {
            log::warn!("token review: {REVIEWS_IN_FLIGHT} reviews already in flight; refusing for now");
            return None;
        };
        let review = TokenReview {
            spec: TokenReviewSpec { token: token.to_string(), audiences: Some(vec![AUDIENCE.to_string()]) },
            ..Default::default()
        };
        let api: kube::Api<TokenReview> = kube::Api::all(self.client.clone());
        let answer = match api.create(&Default::default(), &review).await {
            Ok(done) => done.status.and_then(|s| {
                let audience_ok = s.audiences.as_ref().is_some_and(|a| a.iter().any(|x| x == AUDIENCE));
                if s.authenticated == Some(true) && audience_ok {
                    s.user.and_then(|u| u.username).and_then(|u| parse_service_account(&u))
                } else {
                    None
                }
            }),
            Err(err) => {
                log::warn!("token review: {err}");
                return None;
            }
        };
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).put(token, answer.clone(), Instant::now());
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_service_account, review_slot, ReviewCache};
    use std::time::{Duration, Instant};

    #[test]
    fn cache_keys_are_fixed_size_whatever_the_token_length() {
        // Request heads allow 8 KiB, so a token can be that long; 10,000 cached
        // refusals keyed by the token itself could hold ~80 MB.
        assert_eq!(ReviewCache::key(&"x".repeat(8 * 1024)).len(), 32);
        assert_ne!(ReviewCache::key("token-a"), ReviewCache::key("token-b"));
    }

    #[test]
    fn a_full_cache_does_not_rescan_for_every_refusal() {
        // A flood of made-up tokens against a full cache must cost O(1) each, not a
        // scan of every entry; expired entries are swept at most once a second.
        let t0 = Instant::now();
        let mut c = ReviewCache::new(2);
        c.put("good-1", Some(("gw".into(), "a".into())), t0);
        c.put("good-2", Some(("gw".into(), "b".into())), t0);
        for i in 0..100 {
            c.put(&format!("forged-{i}"), None, t0);
        }
        assert_eq!(c.sweeps, 1);
        c.put("forged-late", None, t0 + Duration::from_secs(2));
        assert_eq!(c.sweeps, 2);
    }

    #[tokio::test]
    async fn waiting_for_a_review_slot_gives_up() {
        let full = tokio::sync::Semaphore::new(0);
        let started = Instant::now();
        assert!(review_slot(&full, Duration::from_millis(50)).await.is_none());
        assert!(started.elapsed() >= Duration::from_millis(50));
        let free = tokio::sync::Semaphore::new(1);
        assert!(review_slot(&free, Duration::from_millis(50)).await.is_some());
    }

    #[test]
    fn the_cache_matches_only_the_exact_token() {
        let t0 = Instant::now();
        let mut c = ReviewCache::new(10);
        c.put("token-a", Some(("gw".into(), "web".into())), t0);
        assert_eq!(c.get("token-a", t0), Some(Some(("gw".into(), "web".into()))));
        assert_eq!(c.get("token-b", t0), None);
    }

    #[test]
    fn answers_expire_after_their_ttl() {
        let t0 = Instant::now();
        let mut c = ReviewCache::new(10);
        c.put("good", Some(("gw".into(), "web".into())), t0);
        c.put("bad", None, t0);
        assert_eq!(c.get("bad", t0 + Duration::from_secs(4)), Some(None));
        assert_eq!(c.get("bad", t0 + Duration::from_secs(6)), None);
        assert!(c.get("good", t0 + Duration::from_secs(59)).is_some());
        assert_eq!(c.get("good", t0 + Duration::from_secs(61)), None);
    }

    #[test]
    fn a_full_cache_keeps_valid_identities() {
        let t0 = Instant::now();
        let mut c = ReviewCache::new(2);
        c.put("good-1", Some(("gw".into(), "a".into())), t0);
        c.put("good-2", Some(("gw".into(), "b".into())), t0);
        for i in 0..100 {
            c.put(&format!("forged-{i}"), None, t0);
        }
        assert!(c.get("good-1", t0).is_some() && c.get("good-2", t0).is_some());
    }

    #[test]
    fn expired_entries_make_room_first() {
        let t0 = Instant::now();
        let mut c = ReviewCache::new(2);
        c.put("bad-1", None, t0);
        c.put("bad-2", None, t0);
        let later = t0 + Duration::from_secs(10);
        c.put("good", Some(("gw".into(), "web".into())), later);
        assert!(c.get("good", later).is_some());
    }

    #[test]
    fn only_service_account_usernames_are_identities() {
        assert_eq!(parse_service_account("system:serviceaccount:gw:web-hyperbyte"), Some(("gw".into(), "web-hyperbyte".into())));
        assert_eq!(parse_service_account("system:node:worker-1"), None);
        assert_eq!(parse_service_account("alice"), None);
        assert_eq!(parse_service_account("system:serviceaccount::x"), None);
        assert_eq!(parse_service_account("system:serviceaccount:gw:a:b"), None);
    }
}
