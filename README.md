# hyperbyte-gateway

Kubernetes ingress on Cloudflare Pingora. Existing Ingress objects keep `ingressClassName: nginx`. Gateway API HTTP routes use the same process and the same plan.

HTTP/1.1, cleartext and over TLS, runs on hyperbyte-gateway's own per-thread event loop. On the HTTPS port each ClientHello is read before the handshake; clients that offer HTTP/2 are handed to Pingora, which serves HTTP/2 on one thread per connection. `--https-engine pingora` lets Pingora terminate all TLS instead.

Image: `ghcr.io/hyperbyte-cloud/hyperbyte-gateway:0.1.7`, for `linux/amd64` and `linux/arm64`. Controller name: `hyperbyte.cloud/ingress`. License: Apache-2.0.

## Why we built it

Hyperbyte Cloud takes about 120,000 Telegraf writes a second over HTTPS, and Traefik was spending more CPU on that ingress than we wanted. hyperbyte-gateway carries the same traffic on a quarter of the cores:

- **7 vCPUs** at 120,000 writes/s, where Traefik 3.7 could not hold the rate on 28
- **58 MB** of memory and a **4.7 ms** p99
- **About $740 a month saved**, at GCP n2-standard on-demand prices

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/telegraf-cpu-dark.svg">
  <img alt="vCPUs to carry 120,000 Telegraf writes per second over HTTPS: hyperbyte-gateway 7.1; Traefik 3.7 tuned 28 or more and defaults 29.5 or more, neither holding the rate." src="docs/img/telegraf-cpu-light.svg">
</picture>

## Performance

More requests per CPU-second than nginx on HTTP/1.1, cleartext and TLS, and about three times Traefik, Envoy and the Istio gateway. On HTTP/2, nginx still leads: at 128 clients hyperbyte-gateway does 17% fewer requests per CPU-second and 8% less throughput.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/efficiency-dark.svg">
  <img alt="Requests per CPU-second at 128 clients. HTTP/1: hyperbyte-gateway 32.9k, nginx 27.2k, Traefik 9.9k, Envoy 9.6k, istio-gateway 10.3k. HTTP/1 TLS: 25.8k, 20.7k, 9.4k, 9.0k, 9.8k. HTTP/2: 16.8k, 20.2k, 7.3k, 8.5k, 8.4k." src="docs/img/efficiency-light.svg">
</picture>

Throughput, latency and every number behind these charts: [gateway.hyperbyte.cloud](https://gateway.hyperbyte.cloud/#benchmark).

## Install

### Audit before you migrate

`hyperbyte-gateway audit` lists every Ingress whose annotations will not behave as on ingress-nginx. Point it at your manifests, or run it without `-f` to read the current cluster:

```sh
hyperbyte-gateway audit -f k8s/manifests/          # or: hyperbyte-gateway audit --format json
```

Without installing anything, run it from the image:

```sh
docker run --rm -v "$PWD/k8s/manifests:/manifests:ro" ghcr.io/hyperbyte-cloud/hyperbyte-gateway:0.1.7 audit -f /manifests
```

Exit status 0 means everything carries over, 1 means some annotations are unsupported and will be ignored, and 2 means a snippet annotation would stop an Ingress from being served. The controller also reports these as Warning Events on each Ingress.

### Quick install

```sh
curl -sSfL https://gateway.hyperbyte.cloud/install.sh | sh
```

[install.sh](docs/install.sh) applies the Gateway API CRDs if they're missing, installs the Helm chart (or `install.yaml` without Helm) and waits for the controller. Arguments after `sh -s --` go to `helm`.

### Helm

Gateway API CRDs go first, because the chart creates a GatewayClass.

```sh
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml
helm repo add hyperbyte https://hyperbyte-cloud.github.io/hyperbyte-gateway/charts
helm install hyperbyte-gateway hyperbyte/hyperbyte-gateway \
  --namespace hyperbyte-gateway --create-namespace
```

`helm upgrade` moves to a new release and `helm uninstall` removes everything. The values are listed in [charts/hyperbyte-gateway](charts/hyperbyte-gateway/README.md). The chart is also at `oci://ghcr.io/hyperbyte-cloud/charts/hyperbyte-gateway`.

### Without Helm

`install.yaml` is the chart rendered with its defaults. Each [release](https://github.com/hyperbyte-cloud/hyperbyte-gateway/releases) attaches one pinned to its version, and the site serves the latest release's:

```sh
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml
kubectl apply -f https://gateway.hyperbyte.cloud/install.yaml
```

Either way, the Deployment runs one replica behind a LoadBalancer Service on ports 80 and 443. Readiness is `GET /readyz` on port 10254 (200 once the first configuration is served) and liveness `GET /healthz`; the port also serves Prometheus metrics at `/metrics`. The chart can add a ServiceMonitor and [a Grafana dashboard](https://gateway.hyperbyte.cloud/docs.html#observability).

On a cluster whose Service never receives an address (bare metal, kind), install a load balancer such as MetalLB. Until then, `--status-address` with an IP clients can open puts an address in Ingress status. Gateway data planes publish their own Service's address, so they need the load balancer. More than one replica can share the Service. Only the leader writes status.

## Gateway API

One Gateway, HTTP on 80 and HTTPS on 443, and HTTPRoutes to Services. Same-namespace backends need no ReferenceGrant. Cross-namespace Services and Secrets do.

Programmed: path Prefix and Exact, exact headers, weights, request redirects, and request header changes. A rule with no backends returns 500.

Each Gateway gets its own data plane, like Istio and NGINX Gateway Fabric: a Deployment, LoadBalancer Service and ServiceAccount named `<gateway>-<gatewayclass>` in the Gateway's namespace, owned by the Gateway. Data planes have no Kubernetes API access. The controller streams each one only its own Gateway's routes, endpoints and certificates, over TLS authenticated with a ServiceAccount token. GATEWAY-HTTP conformance (v1.7.0): 40 passed, 0 failed.

Not in this release: GRPCRoute, TLSRoute, TCPRoute, UDPRoute, TLS passthrough, method and query matches, response header changes, and URL rewrite. See the [feature matrix](https://gateway.hyperbyte.cloud/gateway-api.html) and the [conformance report](https://gateway.hyperbyte.cloud/conformance.html).

## Ingress

The class stays `nginx`. These `nginx.ingress.kubernetes.io` annotations are enforced:

- `ssl-redirect`, `force-ssl-redirect`, `rewrite-target`, `use-regex`, `app-root`
- `permanent-redirect`, `temporal-redirect` and their `-code`, `relative-redirects`, `from-to-www-redirect`, `server-alias`
- `proxy-connect-timeout`, `proxy-read-timeout`, `proxy-send-timeout`, `proxy-body-size`, `proxy-buffer-size` (largest upstream response head on port 80, default 4k), `proxy-next-upstream`, `proxy-next-upstream-tries`
- `auth-type: basic`, `auth-secret`, `auth-secret-type`, `auth-realm`
- `auth-url`, `auth-method`, `auth-signin`, `auth-signin-redirect-param`, `auth-request-redirect`, `auth-response-headers`, `auth-always-set-cookie`, `enable-global-auth`
- `auth-tls-secret`, `auth-tls-verify-client`, `auth-tls-verify-depth`, `auth-tls-match-cn`, `auth-tls-error-page`, `auth-tls-pass-certificate-to-upstream`
- `enable-cors` and the `cors-*` annotations
- `canary`, `canary-by-header`, `canary-by-header-value`, `canary-weight`
- `affinity`, `session-cookie-name`, `session-cookie-max-age`
- `limit-rps`, `limit-rpm` (per client IP; burst is the rate times `limit-burst-multiplier`, default 5), `limit-connections` (counted across all clients, not per IP yet)
- `whitelist-source-range`, `denylist-source-range`, `satisfy`
- `load-balance`, `upstream-hash-by`
- `proxy-ssl-verify` (`on` checks HTTPS/gRPCS upstream certificates; default `off`, as in ingress-nginx)
- `backend-protocol` (`HTTP`, `HTTPS`, `GRPC`, `GRPCS`). HTTPS and gRPC backends are reached through Pingora over the local socket set by `--handoff-socket` (default `/run/hyperbyte-gateway/h1.sock`). Upstream certificates are not checked, as with nginx; `proxy-ssl-verify: "on"` turns checking on.

`configuration-snippet`, `server-snippet`, `auth-snippet`, `modsecurity-snippet`, and the ConfigMap keys `http-snippet`, `server-snippet`, and `location-snippet` are rejected.

## Build

```sh
cargo test                                  # unit, integration and Helm chart tests (the chart tests need helm)
cargo build --release                       # target/release/hyperbyte-gateway
docker build -t hyperbyte-gateway .         # PGO build, as releases are; --build-arg PGO=0 for a quick plain build
```

Release images are built with profile-guided optimisation: [pgo/build.sh](pgo/build.sh) trains an instrumented build for about a minute on HTTP/1.1, HTTP/1.1 over TLS and HTTP/2, then rebuilds with the profile. On a 48-core node that gave 4–9% more requests per CPU-second on HTTP/1.1 and 30–54% on HTTP/2.

The Rust code is in [hyperbyte-gateway](hyperbyte-gateway). It builds against two patched Pingora crates in [hyperbyte-gateway/vendor](hyperbyte-gateway/vendor/README.md). `deploy/install.yaml` is generated from the chart by `deploy/render-install.sh`, and a test fails when the two differ.
