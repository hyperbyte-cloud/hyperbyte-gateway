#!/usr/bin/env bash
# Render deploy/install.yaml from the Helm chart's defaults:
#   deploy/render-install.sh > deploy/install.yaml
#   deploy/render-install.sh dist/hyperbyte-gateway-0.2.0.tgz   (a packaged release)
# hyperbyte-gateway/tests/helm_chart.rs fails when the committed file differs from this output.
set -euo pipefail
cd "$(dirname "$0")/.."
cat <<'HEADER'
# hyperbyte-gateway, plain manifests. Generated from charts/hyperbyte-gateway by
# deploy/render-install.sh; edit the chart, not this file.
#
#   kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml
#   kubectl apply -f install.yaml
#
# Or with Helm:
#   helm install hyperbyte-gateway charts/hyperbyte-gateway -n hyperbyte-gateway --create-namespace
apiVersion: v1
kind: Namespace
metadata:
  name: hyperbyte-gateway
HEADER
helm template hyperbyte-gateway "${1:-charts/hyperbyte-gateway}" --namespace hyperbyte-gateway 2>/dev/null
