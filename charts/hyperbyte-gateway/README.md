# hyperbyte-gateway Helm chart

Kubernetes ingress controller in Rust. It serves your existing ingress-nginx `Ingress` objects unchanged, and Gateway API `HTTPRoute`s from the same process. Documentation: <https://gateway.hyperbyte.cloud/docs.html>.

## Install

The Gateway API CRDs go first, because the chart creates a GatewayClass (set `gatewayClass.create=false` to skip it).

```sh
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml
helm repo add hyperbyte https://hyperbyte-cloud.github.io/hyperbyte-gateway/charts
helm install hyperbyte-gateway hyperbyte/hyperbyte-gateway \
  --namespace hyperbyte-gateway --create-namespace
```

The same chart is at `oci://ghcr.io/hyperbyte-cloud/charts/hyperbyte-gateway`, and each version is attached to its [GitHub Release](https://github.com/hyperbyte-cloud/hyperbyte-gateway/releases). From a checkout, use `charts/hyperbyte-gateway`.

## Take over from another controller

Ingresses are matched by `ingressClassName` alone, so you can serve the class your current controller uses without editing any Ingress. An IngressClass's controller field cannot be changed, so don't create the class again:

```sh
helm install hyperbyte-gateway hyperbyte/hyperbyte-gateway \
  --namespace hyperbyte-gateway --create-namespace \
  --set ingressClass.name=nginx --set ingressClass.create=false \
  --set service.type=NodePort --set publishService.enabled=false
```

Test every host through the node ports, then move ports 80 and 443 over: `service.type=LoadBalancer`, `publishService.enabled=true`. The [migration guide](https://gateway.hyperbyte.cloud/docs.html#migrate) has the details.

## Values

| Key | Default | Description |
| --- | --- | --- |
| `image.repository` | `ghcr.io/hyperbyte-cloud/hyperbyte-gateway` | Controller image, published for `linux/amd64` and `linux/arm64`. |
| `image.tag` | chart `appVersion` | Image tag. |
| `image.pullPolicy` | `IfNotPresent` | |
| `imagePullSecrets` | `[]` | |
| `replicaCount` | `1` | Replicas share the Service; a Lease elects the one that writes status. |
| `ingressClass.name` | `nginx` | IngressClass name served. |
| `ingressClass.create` | `true` | Create the IngressClass object. |
| `ingressClass.default` | `false` | Make it the cluster's default class. |
| `watchIngressWithoutClass` | `false` | Also serve Ingresses that name no class, neither in `ingressClassName` nor in the old `kubernetes.io/ingress.class` annotation. |
| `controllerName` | `hyperbyte.cloud/ingress` | Controller name on the IngressClass and GatewayClass. |
| `gatewayClass.create` | `true` | Create the GatewayClass (needs the Gateway API CRDs). |
| `gatewayClass.name` | `hyperbyte` | GatewayClass name. |
| `gatewayMode` | `provisioned` | `provisioned`: a data plane per Gateway. `shared`: Gateways served by the controller's pods. |
| `dataplane.image` | controller image | Image for provisioned data planes. |
| `publishService.enabled` | `true` | Write the Service's address into Ingress and Gateway status. |
| `publishService.pathOverride` | `""` | `namespace/name` of another Service to publish. |
| `statusAddress` | `""` | Address for Ingress status when the Service never gets one. Gateway data planes publish their own Service's address. |
| `defaultSSLCertificate` | `""` | `namespace/name` of the TLS Secret for clients without a matching SNI. |
| `config` | `{}` | ConfigMap defaults for every Ingress: `ssl-redirect`, `proxy-connect-timeout`, `proxy-read-timeout`, `proxy-send-timeout`, `proxy-body-size`, `proxy-buffer-size`. |
| `httpEngine` | `fast` | `fast` or `pingora` for cleartext HTTP. |
| `httpsEngine` | `fast` | `fast` (HTTP/1.1 on the event loop, HTTP/2 handed to Pingora) or `pingora`. |
| `threads` | CPU count | Worker threads per engine. |
| `logLevel` | `""` | `RUST_LOG`, for example `info` or `debug`. |
| `extraArgs` | `[]` | Extra controller flags. |
| `extraEnv` | `[]` | Extra environment variables. |
| `containerPorts.*` | `80`, `443`, `10254`, `18000` | HTTP, HTTPS, health and metrics, data-plane config channel. |
| `service.type` | `LoadBalancer` | |
| `service.externalTrafficPolicy` | `""` | `Local` keeps the client address, which allow lists and rate limits need. |
| `service.annotations`, `service.labels` | `{}` | |
| `service.loadBalancerIP`, `service.loadBalancerClass`, `service.loadBalancerSourceRanges` | unset | |
| `service.ports.http`, `service.ports.https` | `80`, `443` | |
| `service.nodePorts.http`, `service.nodePorts.https` | unset | Fixed node ports. |
| `resources` | requests `100m`, `64Mi` | |
| `podAnnotations`, `podLabels` | `{}` | |
| `nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints` | empty | Scheduling. |
| `priorityClassName` | `""` | |
| `terminationGracePeriodSeconds` | `30` | |
| `preStopSleepSeconds` | `5` | Seconds to keep serving while the endpoint is removed, before SIGTERM. |
| `podSecurityContext` | `{}` | |
| `securityContext` | read-only root, no privilege escalation, only `NET_BIND_SERVICE` | |
| `podDisruptionBudget.enabled` | `false` | |
| `podDisruptionBudget.minAvailable` | `1` | |
| `serviceAccount.create` | `true` | |
| `serviceAccount.name` | release name | |
| `serviceAccount.annotations` | `{}` | |
| `rbac.create` | `true` | |
| `metrics.service.enabled` | `false` | ClusterIP Service for `/metrics`. |
| `metrics.serviceMonitor.enabled` | `false` | Prometheus Operator ServiceMonitor (needs `metrics.service.enabled`). |
| `metrics.serviceMonitor.interval` | `30s` | |
| `metrics.serviceMonitor.additionalLabels` | `{}` | |
| `metrics.podMonitor.enabled` | `false` | PodMonitor for the data planes of Gateways, in every namespace. |
| `metrics.podMonitor.interval` | `30s` | |
| `metrics.podMonitor.additionalLabels` | `{}` | |
| `metrics.dashboard.enabled` | `false` | The Grafana dashboard, as a ConfigMap for Grafana's sidecar. |
| `metrics.dashboard.namespace` | release namespace | |
| `metrics.dashboard.labels` | `grafana_dashboard: "1"` | What the sidecar selects. |
| `metrics.dashboard.annotations` | `{}` | For example `grafana_folder: Networking`. |

`deploy/install.yaml` in the repository is this chart rendered with its defaults (`deploy/render-install.sh`).
