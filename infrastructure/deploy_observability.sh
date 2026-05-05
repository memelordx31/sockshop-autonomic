#!/usr/bin/env bash
# deploy_observability.sh - Stands up Prometheus + metrics-server access
# for the autonomic agents to query.
set -euo pipefail

NAMESPACE="${KUBE_NAMESPACE:-sock-shop}"
MON_NS="monitoring"

echo "==> Creating ${MON_NS} namespace"
kubectl get ns "${MON_NS}" >/dev/null 2>&1 || kubectl create ns "${MON_NS}"

echo "==> Installing Prometheus via kube-prometheus-stack manifest"
kubectl apply -n "${MON_NS}" \
  -f "https://raw.githubusercontent.com/prometheus-operator/prometheus-operator/main/bundle.yaml"

cat <<'YAML' | kubectl apply -n "${MON_NS}" -f -
apiVersion: monitoring.coreos.com/v1
kind: Prometheus
metadata:
  name: sockshop-prom
spec:
  serviceAccountName: prometheus-operator
  serviceMonitorSelector: {}
  resources:
    requests:
      memory: 400Mi
YAML

echo "==> Exposing Prometheus on localhost:9090"
kubectl port-forward -n "${MON_NS}" svc/sockshop-prom 9090:9090 \
  >/tmp/prom-portforward.log 2>&1 &

echo "    PID $! - logs at /tmp/prom-portforward.log"
echo "==> Done."
