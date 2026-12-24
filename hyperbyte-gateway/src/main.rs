// A panic is for bugs, and the compiler can rule most of those out: handle the case instead.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

#[cfg(unix)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use clap::Parser;
use pingora::listeners::tls::TlsSettings;
use pingora::listeners::TcpSocketOptions;
use pingora::server::configuration::Opt;
use pingora::server::{RunArgs, Server};
use pingora::services::background::background_service;

use hyperbyte_gateway::controller::{Controller, Flags, GatewayMode};
use hyperbyte_gateway::health::Health;
use hyperbyte_gateway::runtime::{serve_http_with, AccessLog, DynamicCerts, IngressProxy, ServeOptions};
use hyperbyte_gateway::runtime::{Drain, DrainSignal};
use hyperbyte_gateway::{share, static_plan};

#[derive(Parser, Debug)]
#[command(name = "hyperbyte-gateway")]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,
    /// IngressClass name to serve. Existing Ingress objects keep `ingressClassName: nginx`.
    #[arg(long, default_value = "nginx")]
    ingress_class: String,
    /// Controller name written on the IngressClass we install.
    #[arg(long, default_value = "hyperbyte.cloud/ingress")]
    controller_class: String,
    /// namespace/name of the controller ConfigMap.
    #[arg(long)]
    configmap: Option<String>,
    /// namespace/name of the Service whose load balancer address is written to Ingress status.
    #[arg(long)]
    publish_service: Option<String>,
    /// namespace/name of the default TLS secret.
    #[arg(long)]
    default_ssl_certificate: Option<String>,
    /// Also serve Ingresses that name no class, neither in ingressClassName nor in the old
    /// kubernetes.io/ingress.class annotation.
    #[arg(long, default_value_t = false)]
    watch_ingress_without_class: bool,
    /// Lease name used for leader election.
    #[arg(long, default_value = "hyperbyte-gateway")]
    election_id: String,
    #[arg(long, default_value = "hyperbyte-gateway")]
    election_namespace: String,
    #[arg(long, default_value_t = 10254)]
    healthz_port: u16,
    #[arg(long, default_value_t = 80)]
    http_port: u16,
    #[arg(long, default_value_t = 443)]
    https_port: u16,
    /// Pingora worker threads. Defaults to the machine's parallelism.
    #[arg(long)]
    threads: Option<usize>,
    /// Serve one static upstream and do not talk to the Kubernetes API.
    #[arg(long, default_value_t = false)]
    static_mode: bool,
    /// Comma-separated socket addresses used with --static-mode.
    #[arg(long, default_value = "127.0.0.1:8080")]
    upstream: String,
    #[arg(long, default_value = "")]
    host: String,
    #[arg(long, default_value = "/")]
    path: String,
    /// Access log path. Lines are written on a side thread.
    #[arg(long)]
    access_log: Option<String>,
    /// PEM certificate for the static HTTPS listener. Paired with --tls-key.
    #[arg(long)]
    tls_cert: Option<std::path::PathBuf>,
    /// PEM private key for the static HTTPS listener.
    #[arg(long)]
    tls_key: Option<std::path::PathBuf>,
    /// Address published on Ingress status (and Gateway status in shared mode) when the
    /// publish Service has none.
    #[arg(long)]
    status_address: Option<String>,
    /// Engine for cleartext HTTP on --http-port: `fast` (custom poll loop) or `pingora`.
    #[arg(long, value_enum, default_value_t = HttpEngine::Fast)]
    http_engine: HttpEngine,
    /// Engine for HTTPS on --https-port. `fast`: HTTP/1.1 over TLS on the HTTP/1 event loop;
    /// clients whose ClientHello offers h2 are handed to Pingora for HTTP/2. `pingora`:
    /// Pingora terminates all TLS.
    #[arg(long, value_enum, default_value_t = HttpsEngine::Fast)]
    https_engine: HttpsEngine,
    /// Unix socket where Pingora takes port-80 requests for HTTPS and gRPC backends.
    #[arg(long, default_value = "/run/hyperbyte-gateway/h1.sock")]
    handoff_socket: std::path::PathBuf,
    /// Data-plane mode: serve only this Gateway (namespace/name). Set by the controller
    /// on the Deployments it provisions.
    #[arg(long)]
    gateway: Option<String>,
    /// provisioned: one data plane per Gateway, created by this controller. shared: every
    /// Gateway is served by this process on its address (run one Gateway per controller).
    #[arg(long, value_enum, default_value_t = GatewayModeArg::Provisioned)]
    gateway_mode: GatewayModeArg,
    /// Longest wait, in seconds, for requests in progress when the process is stopped. With
    /// the 5 s preStop delay and 3 s for the endpoint to be removed, 20 fits in Kubernetes'
    /// default 30 s; raise terminationGracePeriodSeconds along with it.
    #[arg(long, default_value_t = 20)]
    drain_timeout: u64,
    /// Image for provisioned data planes. Normally the controller's own image.
    #[arg(long)]
    dataplane_image: Option<String>,
    /// Port of the config channel provisioned data planes dial.
    #[arg(long, default_value_t = 18000)]
    config_port: u16,
    /// namespace/name of the Service in front of the config channel. Its namespace holds
    /// the channel's CA Secret.
    #[arg(long, default_value = "hyperbyte-gateway/hyperbyte-gateway-config")]
    config_service: String,
    /// Data-plane mode: host:port of the controller's config channel. Set by the
    /// controller on the Deployments it provisions; the CA comes from
    /// $HYPERBYTE_CONTROLLER_CA.
    #[arg(long)]
    controller: Option<String>,
    /// Data-plane mode: projected ServiceAccount token presented to the controller.
    #[arg(long, default_value = hyperbyte_gateway::controller::push::TOKEN_PATH)]
    controller_token: std::path::PathBuf,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum GatewayModeArg {
    Provisioned,
    Shared,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum HttpsEngine {
    Fast,
    Pingora,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum HttpEngine {
    Fast,
    Pingora,
}

#[derive(clap::Subcommand, Debug)]
enum Command {
    /// List Ingresses whose annotations will not behave as on ingress-nginx, and its global
    /// settings that will not. Exit status: 0 nothing to fix, 1 something is not supported,
    /// 2 an Ingress would not be served.
    Audit(AuditArgs),
}

#[derive(clap::Args, Debug)]
struct AuditArgs {
    /// Manifest files or directories (multi-document YAML). Without -f, read the cluster.
    #[arg(short = 'f', long = "file")]
    files: Vec<std::path::PathBuf>,
    /// IngressClass the controller will serve.
    #[arg(long, default_value = "nginx")]
    ingress_class: String,
    /// Also include Ingresses that name no class, neither in ingressClassName nor in the old
    /// kubernetes.io/ingress.class annotation.
    #[arg(long)]
    watch_ingress_without_class: bool,
    /// ingress-nginx's ConfigMap with its global settings (namespace/name), to check too. In
    /// files, one with the name its chart gives it is found without this.
    #[arg(long)]
    configmap: Option<String>,
    #[arg(long, value_enum, default_value_t = AuditFormat::Text)]
    format: AuditFormat,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
enum AuditFormat {
    Text,
    Json,
}

fn yaml_files(paths: &[std::path::PathBuf]) -> anyhow::Result<Vec<std::path::PathBuf>> {
    let mut out = Vec::new();
    for path in paths {
        if path.is_dir() {
            let mut entries: Vec<_> = std::fs::read_dir(path)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "yaml" || x == "yml"))
                .collect();
            entries.sort();
            out.extend(entries);
        } else {
            out.push(path.clone());
        }
    }
    Ok(out)
}

fn run_audit(args: &AuditArgs) -> anyhow::Result<i32> {
    use hyperbyte_gateway::audit;
    let results = if args.files.is_empty() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let (ingresses, config) = runtime.block_on(async {
            let client = kube::Client::try_default().await?;
            let api: kube::Api<k8s_openapi::api::networking::v1::Ingress> = kube::Api::all(client.clone());
            let ingresses = api.list(&kube::api::ListParams::default()).await?.items;
            let config = match &args.configmap {
                Some(spec) => {
                    let (ns, name) = spec.split_once('/').ok_or_else(|| anyhow::anyhow!("expected namespace/name, got {spec}"))?;
                    Some(kube::Api::<k8s_openapi::api::core::v1::ConfigMap>::namespaced(client, ns).get(name).await?)
                }
                None => None,
            };
            anyhow::Ok((ingresses, config))
        })?;
        let mut results = audit::audit_ingresses(&ingresses, &args.ingress_class, args.watch_ingress_without_class);
        results.extend(config.as_ref().map(audit::report_configmap));
        results
    } else {
        let mut results = Vec::new();
        for file in yaml_files(&args.files)? {
            let text = std::fs::read_to_string(&file).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
            results.extend(audit::audit_documents(
                &text,
                &args.ingress_class,
                args.watch_ingress_without_class,
                args.configmap.as_deref(),
            )?);
        }
        results
    };
    match args.format {
        AuditFormat::Text => print!("{}", audit::render_text(&results)),
        AuditFormat::Json => println!("{}", audit::render_json(&results)),
    }
    Ok(audit::exit_code(&results))
}

/// Opt this process out of transparent huge pages, before any thread starts.
///
/// With THP set to `always`, each touched 2 MiB region of anonymous memory is backed by
/// a resident huge page, so every thread stack and allocator extent costs 2 MiB however
/// little of it is used. With several threads per core that was about 1 GiB on an idle
/// 48-core node. A proxy gains nothing measurable from huge pages; nginx does not use them.
fn disable_transparent_huge_pages() {
    #[cfg(target_os = "linux")]
    // SAFETY: PR_SET_THP_DISABLE takes integer arguments only and changes no memory we hold.
    unsafe {
        libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0);
    }
}

fn main() {
    disable_transparent_huge_pages();
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).try_init();
    let args = Args::parse();
    if let Some(Command::Audit(audit)) = &args.command {
        match run_audit(audit) {
            Ok(code) => std::process::exit(code),
            Err(err) => {
                eprintln!("hyperbyte-gateway audit: {err}");
                std::process::exit(3);
            }
        }
    }
    if let Err(err) = run(args) {
        eprintln!("hyperbyte-gateway: {err}");
        std::process::exit(1);
    }
}

fn run(args: Args) -> anyhow::Result<()> {
    let threads = args.threads.unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1));
    let conf = write_server_conf(threads)?;
    let opt = Opt { conf: Some(conf.clone()), ..Opt::default() };
    let mut server = Server::new(Some(opt)).map_err(|e| anyhow::anyhow!("{e}"))?;
    server.bootstrap();

    let plan = if args.static_mode {
        let upstreams = parse_upstreams(&args.upstream)?;
        let mut plan = static_plan(&args.host, &args.path, upstreams, args.https_port);
        if let (Some(cert), Some(key)) = (&args.tls_cert, &args.tls_key) {
            let cert_pem = std::fs::read(cert)?;
            let key_pem = std::fs::read(key)?;
            let certified = hyperbyte_gateway::plan::CertifiedKey::from_pem(&cert_pem, &key_pem).map_err(|e| anyhow::anyhow!(e))?;
            let host = args.host.split(':').next().unwrap_or(&args.host).to_ascii_lowercase();
            if let Some(route) = plan.hosts.first_mut() {
                route.tls = true;
                route.paths.iter_mut().for_each(|p| p.ssl_redirect = Some(false));
            }
            plan.ssl_redirect = false;
            let certified = std::sync::Arc::new(certified);
            // The only certificate also answers clients that send no SNI.
            plan.default_cert = Some(std::sync::Arc::clone(&certified));
            plan.certs.insert(host, certified);
        }
        share(plan)
    } else {
        share(hyperbyte_gateway::plan::Plan::empty())
    };
    let drain = Arc::new(Drain::default());
    let access = args.access_log.as_deref().map(AccessLog::open).transpose()?;
    let proxy = IngressProxy { plan: Arc::clone(&plan), access: access.clone() };
    // Cleartext HTTP/1 bypasses Pingora's phase machine. TLS and HTTP/2 stay on it.
    let mut service = pingora::proxy::http_proxy_service(&server.configuration, proxy);
    if let Some(app) = service.app_logic_mut() {
        app.server_options = Some(hyperbyte_gateway::runtime::h2_handoff::client_options(&plan.load()));
    }
    // Pingora answers on this socket for either event loop: HTTPS and gRPC backends, and
    // bcrypt logins.
    let fast = matches!(args.http_engine, HttpEngine::Fast) || matches!(args.https_engine, HttpsEngine::Fast);
    let handoff = match fast.then(|| prepare_handoff_socket(&args.handoff_socket)) {
        None => None,
        Some(Ok(())) => {
            use std::os::unix::fs::PermissionsExt;
            service.add_uds(&args.handoff_socket.to_string_lossy(), Some(std::fs::Permissions::from_mode(0o600)));
            Some(args.handoff_socket.clone())
        }
        Some(Err(err)) => {
            log::warn!("handoff socket {}: {err}; HTTPS and gRPC backends answer 502", args.handoff_socket.display());
            None
        }
    };
    // `[::]` takes IPv4 clients too.
    let both_families = || {
        let mut options = TcpSocketOptions::default();
        options.ipv6_only = Some(false);
        options
    };
    match args.http_engine {
        HttpEngine::Fast => {
            let handoff = handoff.clone();
            let opts = ServeOptions { handoff, drain: Arc::clone(&drain), ..ServeOptions::default() };
            serve_http_with(Arc::clone(&plan), args.http_port, threads, opts)?;
        }
        HttpEngine::Pingora => {
            let addr = hyperbyte_gateway::any_address(args.http_port);
            let options = if addr.is_ipv6() { both_families() } else { Default::default() };
            service.add_tcp_with_settings(&addr.to_string(), options);
        }
    }
    match args.https_engine {
        HttpsEngine::Fast => {
            let tls = hyperbyte_gateway::runtime::tls_acceptor(Arc::clone(&plan))?;
            // Clients that offer h2 in their ClientHello are served HTTP/2 by Pingora.
            let (h2, h2_service) = hyperbyte_gateway::runtime::h2_handoff::h2_handoff(
                Arc::clone(&plan),
                access.clone(),
                &server.configuration,
                Arc::clone(&drain),
            )?;
            // One runtime thread per worker; each connection stays on one of them.
            let mut h2_service = background_service(hyperbyte_gateway::runtime::h2_handoff::SERVICE_NAME, h2_service);
            h2_service.threads = Some(threads);
            server.add_service(h2_service);
            let opts = ServeOptions { tls: Some(tls), h2: Some(h2), handoff, drain: Arc::clone(&drain), ..ServeOptions::default() };
            serve_http_with(Arc::clone(&plan), args.https_port, threads, opts)?;
        }
        HttpsEngine::Pingora => {
            let mut tls =
                TlsSettings::with_callbacks(Box::new(DynamicCerts { plan: Arc::clone(&plan) })).map_err(|e| anyhow::anyhow!("tls: {e}"))?;
            tls.enable_h2();
            let addr = hyperbyte_gateway::any_address(args.https_port);
            service.add_tls_with_settings(&addr.to_string(), addr.is_ipv6().then(both_families), tls);
        }
    }

    // Until the first config every host is answered with 404: a rollout must not send traffic.
    let ready = Arc::new(AtomicBool::new(args.static_mode));
    let health = background_service("health", Health { port: args.healthz_port, ready: Arc::clone(&ready), plan: Arc::clone(&plan) });
    server.add_service(service);
    server.add_service(health);
    if !args.static_mode {
        let controller = Controller {
            flags: Flags {
                ingress_class: args.ingress_class,
                controller_class: args.controller_class,
                configmap: args.configmap,
                publish_service: args.publish_service,
                default_ssl_certificate: args.default_ssl_certificate,
                watch_ingress_without_class: args.watch_ingress_without_class,
                election_id: args.election_id,
                election_namespace: args.election_namespace,
                http_port: args.http_port,
                https_port: args.https_port,
                identity: std::env::var("HOSTNAME").unwrap_or_else(|_| "hyperbyte-gateway".into()),
                status_address: args.status_address,
                gateway: args.gateway,
                gateway_mode: match args.gateway_mode {
                    GatewayModeArg::Provisioned => GatewayMode::Provisioned,
                    GatewayModeArg::Shared => GatewayMode::Shared,
                },
                dataplane_image: args.dataplane_image,
                config_port: args.config_port,
                config_service: args.config_service,
                controller: args.controller,
                controller_token: args.controller_token,
            },
            plan,
            leader: Arc::new(AtomicBool::new(false)),
            ready,
        };
        server.add_service(background_service("controller", controller));
    }
    let signal = DrainSignal { drain, limit: std::time::Duration::from_secs(args.drain_timeout) };
    server.run(RunArgs { shutdown_signal: Box::new(signal) });
    Ok(())
}

/// Create the socket's directory and remove a stale socket file. A socket that another
/// live process still answers on is left alone.
fn prepare_handoff_socket(path: &std::path::Path) -> anyhow::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if path.exists() {
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            anyhow::bail!("another process is listening on it");
        }
        std::fs::remove_file(path)?;
    }
    // Pingora panics when it cannot listen, and takes its other ports down with it.
    std::os::unix::net::UnixListener::bind(path)?;
    std::fs::remove_file(path)?;
    Ok(())
}

fn parse_upstreams(raw: &str) -> anyhow::Result<Vec<SocketAddr>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        out.push(part.parse::<SocketAddr>()?);
    }
    if out.is_empty() {
        anyhow::bail!("--upstream needs at least one socket address");
    }
    Ok(out)
}

fn write_server_conf(threads: usize) -> anyhow::Result<String> {
    let dir = std::env::temp_dir().join("hyperbyte-gateway");
    std::fs::create_dir_all(&dir)?;
    // One file per process, renamed into place: processes sharing /tmp (tests, a host
    // running several) must never read another's half-written file and fall back to
    // Pingora's defaults (a 300 s shutdown grace period).
    let path = dir.join(format!("server-{}.yaml", std::process::id()));
    let tmp = dir.join(format!("server-{}.yaml.tmp", std::process::id()));
    let pid = dir.join("hyperbyte-gateway.pid");
    let upgrade = dir.join("upgrade.sock");
    let body = format!(
        // Connections are drained before Pingora hears of the signal (runtime/drain.rs), so
        // what is left is quick. Its defaults wait minutes, past any pod grace period.
        "---\nversion: 1\nthreads: {threads}\npid_file: {}\nupgrade_sock: {}\ndaemon: false\nwork_stealing: false\nupstream_keepalive_pool_size: 1024\ngrace_period_seconds: 0\ngraceful_shutdown_timeout_seconds: 1\n",
        pid.display(),
        upgrade.display()
    );
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, &path)?;
    Ok(path.display().to_string())
}

#[cfg(test)]
mod server_conf_tests {
    #[test]
    fn an_unusable_handoff_socket_is_found_before_pingora_needs_it() {
        let dir = std::env::temp_dir().join(format!("hb-handoff-{}", std::process::id()));
        let usable = dir.join("h1.sock");
        super::prepare_handoff_socket(&usable).unwrap();
        assert!(!usable.exists());
        assert!(super::prepare_handoff_socket(&dir.join("x".repeat(120))).is_err(), "longer than a socket's path may be");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn each_process_writes_its_own_complete_server_conf() {
        let path = super::write_server_conf(2).unwrap();
        assert!(path.contains(&std::process::id().to_string()), "per-process file: {path}");
        let conf: serde_yaml::Value = serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(conf["grace_period_seconds"], 0);
        assert_eq!(conf["graceful_shutdown_timeout_seconds"], 1);
        assert_eq!(conf["threads"], 2);
        let dir = std::path::Path::new(&path).parent().unwrap();
        let leftovers = std::fs::read_dir(dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".tmp")).count();
        assert_eq!(leftovers, 0, "written through a temporary file and renamed into place");
    }
}
