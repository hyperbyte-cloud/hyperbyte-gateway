# Gateway API compatibility

Checked against Gateway API **v1.7.0**, profile **GATEWAY-HTTP**, standard channel. The conformance suite on kind reported **40 passed, 0 failed** for that profile. The report is [conformance-gateway-http.yaml](conformance-gateway-http.yaml). Ingress class `nginx` is a separate API on the same process and is not in this matrix.

Support means the object is watched, compiled into the plan of the Gateway's data plane, and the data plane enforces it. Partial means the happy path works and a conformance test still fails on status or an edge case.

## Profiles

| Profile | Support |
| --- | --- |
| GATEWAY-HTTP Core | Yes. 40 passed, 0 failed. |
| GATEWAY-GRPC | No. `GRPCRoute` is not watched. |
| GATEWAY-TLS | No. `TLSRoute` is not watched. |
| GATEWAY-TCP | No. `TCPRoute` is not watched. |
| GATEWAY-UDP | No. `UDPRoute` is not watched. |
| MESH-HTTP / MESH-GRPC | No. |

## GatewayClass and Gateway

| Feature | Support | Notes |
| --- | --- | --- |
| GatewayClass `Accepted` | Yes | `spec.controllerName` must be `hyperbyte.cloud/ingress`. |
| Gateway HTTP listener | Yes | Port 80 on this process. |
| Gateway HTTPS listener, TLS `Terminate` | Yes | Certificate from a `Secret` (`tls.crt` / `tls.key`). SNI map plus a default cert when the listener has no hostname. |
| TLS `Passthrough` | No | Listener is not programmed. |
| Listener hostname | Yes | Exact and `*.` suffix. Gateway wildcards match more than one label. |
| `allowedRoutes` `Same` / `All` / `Selector` | Yes | Selector uses namespace `matchLabels` only. |
| `allowedRoutes.kinds` | Yes | An unknown kind is omitted from `supportedKinds` and `ResolvedRefs` is `InvalidRouteKinds`. A list that also contains `HTTPRoute` keeps that kind. |
| `parentRef` name, namespace, `sectionName`, port | Yes | A `sectionName` or port that matches nothing yields `NoMatchingParent`. |
| ReferenceGrant for cross-namespace Secrets | Yes | Missing grant is `RefNotPermitted`. |
| Invalid certificate ref | Yes | Missing secret, malformed PEM, unsupported group, and unsupported kind are `InvalidCertificateRef`. |
| Unsupported listener protocol | Yes | Protocol other than HTTP or HTTPS is `UnsupportedProtocol` with an empty `supportedKinds`. A Gateway whose listeners are all unsupported is `Accepted=False` / `ListenersNotValid`. |
| Gateway addresses | Yes | From the publish Service, or `--status-address` when that Service has no address. |
| Conditions `Accepted`, `Programmed` | Yes | Written with `observedGeneration`. A condition this controller does not own is kept on the Gateway and on each listener. |
| `BackendTLSPolicy` | No | |

## HTTPRoute

| Feature | Level in v1.7 | Support | Notes |
| --- | --- | --- | --- |
| Attachment to a parent Gateway | Core | Yes | One status entry per matching listener. |
| Hostnames and listener intersection | Core | Yes | |
| Several Gateways | Core | Yes | Each Gateway has its own data plane and address. |
| Path `PathPrefix` and `Exact` | Core | Yes | Prefix is a segment boundary. Exact wins over prefix. |
| Path `RegularExpression` | Extended | No | The match is skipped. |
| Header match `Exact` | Core | Yes | Names are case-insensitive. Values are exact. |
| Header match `RegularExpression` | Extended | No | The match is skipped. |
| Method match | Extended | No | A match that sets `method` is skipped. |
| Query param match | Extended | No | A match that sets `queryParams` is skipped. |
| `backendRefs` to `Service` | Core | Yes | Port is the Service port. Ready EndpointSlice addresses are used. |
| Weight | Core | Yes | Weight 0 sends no traffic. Weight is split across the Service's addresses. |
| Cross-namespace Service via ReferenceGrant | Core | Yes | Without a grant the route is `RefNotPermitted` and the request is 500. |
| Unknown backend kind | Core | Yes | `InvalidKind`. The route still matches and the data plane returns 500. |
| Missing Service or port | Core | Yes | `BackendNotFound`. The data plane returns 500. |
| Rule with no `backendRefs` | Core | Yes | A redirect-only rule redirects. A rule with neither backends nor a redirect is programmed and the data plane returns 500. |
| Filter `RequestHeaderModifier` | Core | Yes | `set`, `add`, and `remove` on the request sent upstream. |
| Filter `RequestRedirect` | Core for scheme, host, path, and port. 303/307/308 are extended. | Yes | `ReplaceFullPath` and `ReplacePrefixMatch`. Status 301, 302, 303, 307, and 308. |
| Filter `ResponseHeaderModifier` | Extended | No | Ignored. |
| Filter `URLRewrite` | Extended | No | Ignored. |
| Filter `RequestMirror` | Extended | No | Ignored. |
| Filter `ExtensionRef` | Implementation-specific | No | Ignored. |
| Timeouts, retry, CORS on HTTPRoute | Extended | No | CORS exists for Ingress annotations, not for HTTPRoute filters. |
| Backend protocol `HTTP` | Core | Yes | Both listeners. |
| Backend protocol `HTTPS` / `h2c` | Extended | Partial | Pingora opens TLS or HTTP/2 upstream. Port 80 hands these requests to Pingora over a local Unix socket (`--handoff-socket`). Upstream certificates are not checked, as with nginx (`proxy_ssl_verify off`). On Ingress, `nginx.ingress.kubernetes.io/proxy-ssl-verify: "on"` checks them against the system trust store. `BackendTLSPolicy` is not supported. |

## Status reasons the controller writes

| Object | Condition | Reasons |
| --- | --- | --- |
| GatewayClass | `Accepted` | `Accepted` |
| Gateway | `Accepted` | `Accepted`, `ListenersNotValid` |
| Gateway | `Programmed` | `Programmed`, `Invalid`, `AddressNotAssigned` |
| Listener | `Accepted` | `Accepted`, `UnsupportedProtocol` |
| Listener | `ResolvedRefs` | `ResolvedRefs`, `InvalidCertificateRef`, `RefNotPermitted`, `Invalid` |
| Listener | `Programmed` | `Programmed`, `Invalid` |
| HTTPRoute parent | `Accepted` | `Accepted`, `NotAllowedByListeners`, `NoMatchingListenerHostname`, `NoMatchingParent` |
| HTTPRoute parent | `ResolvedRefs` | `ResolvedRefs`, `InvalidKind`, `BackendNotFound`, `RefNotPermitted` |

## How Gateways are served

Like Istio and NGINX Gateway Fabric, the controller provisions one data plane per Gateway: a Deployment (2 replicas), a LoadBalancer Service and a ServiceAccount in the Gateway's namespace, named `<gateway>-<gatewayclass>` (for example `web-hyperbyte`), owned by the Gateway and labelled `gateway.networking.k8s.io/gateway-name`. Labels and annotations in the Gateway's `spec.infrastructure` are copied onto them. Each Gateway's address is its own Service's load-balancer address. A data plane serves one HTTP and one HTTPS port; listeners on any other port are `Accepted=False` with reason `PortUnavailable`. Deleting the Gateway removes its data plane.

### How a data plane gets its config

Data planes have no Kubernetes API access. Their pods run with `automountServiceAccountToken: false`, and there is no Role or ClusterRoleBinding for them. As in NGINX Gateway Fabric and Istio, the controller sends each data plane its config:

- The controller compiles a snapshot per Gateway: its GatewayClass, the HTTPRoutes attached to it, the Services and EndpointSlices those routes may use, the namespaces and ReferenceGrants involved, and only the TLS Secrets the Gateway's listeners reference and are allowed to use. A data plane never holds another Gateway's certificates or any other Secret.
- Data planes dial the `hyperbyte-gateway-config` Service (port 18000) over TLS. They trust only the controller's own CA, kept in Secret `hyperbyte-gateway-config-ca` in the controller's namespace and passed to each data plane as `HYPERBYTE_CONTROLLER_CA`.
- A data plane authenticates with a projected ServiceAccount token whose audience is `hyperbyte-gateway`, not the API server's. The controller checks it with TokenReview, and the ServiceAccount decides which Gateway's snapshot it gets.
- The controller pushes a new snapshot whenever it changes. A data plane keeps serving its last config if the controller is unavailable. `/readyz` stays 503 until the first snapshot arrives, so new pods take traffic only once configured.

The controller needs `tokenreviews` create and Secret create in its own namespace (for the CA). It has no RBAC write access outside the objects it provisions.

`--gateway-mode=shared` keeps the older model: every Gateway is served by the controller's own pods on the controller's address, so run one Gateway per controller there.
