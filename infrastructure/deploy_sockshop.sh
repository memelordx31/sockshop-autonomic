#!/usr/bin/env bash
# deploy_sockshop.sh - Provisions Minikube and deploys Sock Shop matching
# the experimental environment described in Zhang et al. (2024).
set -euo pipefail

CPUS="${MINIKUBE_CPUS:-6}"
MEMORY="${MINIKUBE_MEMORY:-16384}"
NAMESPACE="${KUBE_NAMESPACE:-sock-shop}"

echo "==> Starting Minikube (cpus=${CPUS}, memory=${MEMORY}MB)"
if ! minikube status >/dev/null 2>&1; then
  minikube start --cpus="${CPUS}" --memory="${MEMORY}" --driver=docker
else
  echo "    minikube already running"
fi

echo "==> Enabling metrics-server addon"
minikube addons enable metrics-server

echo "==> Creating namespace ${NAMESPACE}"
kubectl get ns "${NAMESPACE}" >/dev/null 2>&1 || \
  kubectl create namespace "${NAMESPACE}"

echo "==> Deploying Sock Shop microservices-demo manifests"
kubectl apply \
  -n "${NAMESPACE}" \
  -f "https://raw.githubusercontent.com/microservices-demo/microservices-demo/master/deploy/kubernetes/complete-demo.yaml"

echo "==> Waiting for Sock Shop deployments to be Ready"
kubectl rollout status -n "${NAMESPACE}" deployment/front-end --timeout=300s
kubectl rollout status -n "${NAMESPACE}" deployment/catalogue --timeout=300s
kubectl rollout status -n "${NAMESPACE}" deployment/orders    --timeout=300s

echo "==> Sock Shop is up. Front-end NodePort:"
kubectl get svc -n "${NAMESPACE}" front-end

echo "==> Done."
