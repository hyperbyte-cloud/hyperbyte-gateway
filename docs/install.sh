#!/bin/sh
# Install hyperbyte-gateway into the current kubectl context.
#
#   curl -sSfL https://gateway.hyperbyte.cloud/install.sh | sh
#   curl -sSfL .../install.sh | sh -s -- --set replicaCount=2   # extra args go to helm
#
# 1. Applies the Gateway API v1.7.0 CRDs, unless the cluster already has them.
# 2. Installs or upgrades the Helm chart; without helm, applies install.yaml.
#
# Environment:
#   HBG_NAMESPACE  namespace (default hyperbyte-gateway)
#   HBG_VERSION    chart version (default: latest)
#   HBG_REPO       Helm repository (default: the project's)
set -eu

SITE="https://gateway.hyperbyte.cloud"
REPO="${HBG_REPO:-https://hyperbyte-cloud.github.io/hyperbyte-gateway/charts}"
NAMESPACE="${HBG_NAMESPACE:-hyperbyte-gateway}"
VERSION="${HBG_VERSION:-}"
CRDS="https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml"

if [ -t 1 ]; then bold=$(printf '\033[1m'); off=$(printf '\033[0m'); else bold=; off=; fi
say() { printf '%s==>%s %s\n' "$bold" "$off" "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

command -v kubectl >/dev/null 2>&1 || die "kubectl is required"
context=$(kubectl config current-context 2>/dev/null) || die "kubectl has no current context"
kubectl version >/dev/null 2>&1 || die "cannot reach the cluster for context $context"
say "Installing into context $context, namespace $NAMESPACE"

# Applying older CRDs over newer ones would downgrade them, so existing ones are kept.
if kubectl get crd gateways.gateway.networking.k8s.io >/dev/null 2>&1; then
  have=$(kubectl get crd gateways.gateway.networking.k8s.io \
    -o jsonpath='{.metadata.annotations.gateway\.networking\.k8s\.io/bundle-version}' 2>/dev/null || true)
  say "Gateway API CRDs already installed (${have:-unknown version}), leaving them"
else
  say "Applying the Gateway API v1.7.0 CRDs"
  kubectl apply --server-side -f "$CRDS" >/dev/null
fi

if command -v helm >/dev/null 2>&1; then
  say "Installing the Helm chart${VERSION:+ $VERSION}"
  helm repo add hyperbyte "$REPO" --force-update >/dev/null
  helm repo update hyperbyte >/dev/null
  helm upgrade --install hyperbyte-gateway hyperbyte/hyperbyte-gateway \
    --namespace "$NAMESPACE" --create-namespace \
    ${VERSION:+--version "$VERSION"} "$@" >/dev/null
else
  [ "$#" -eq 0 ] || die "extra arguments need helm; install helm or drop: $*"
  [ "$NAMESPACE" = hyperbyte-gateway ] || die "HBG_NAMESPACE needs helm; install.yaml uses hyperbyte-gateway"
  [ -z "$VERSION" ] || die "HBG_VERSION needs helm; without it, apply a release's install.yaml"
  say "helm not found: applying install.yaml"
  kubectl apply -f "$SITE/install.yaml" >/dev/null
fi

say "Waiting for the controller"
kubectl -n "$NAMESPACE" rollout status deploy/hyperbyte-gateway --timeout=300s

cat <<EOF

hyperbyte-gateway is running. Its address:
  kubectl -n $NAMESPACE get svc hyperbyte-gateway
Ingresses with ingressClassName: nginx are served by it. Docs: $SITE/docs.html
EOF
