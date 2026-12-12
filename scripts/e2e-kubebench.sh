#!/usr/bin/env bash
# End to end test of the README quickstart for kube-bench on a real kind cluster.
#
# It creates a kind cluster with its own kubeconfig, installs Kyverno, runs a real
# kube-bench Job with --json, runs the tool on the Job log, applies the generated
# policies in Audit mode (a bad pod is still admitted), runs the tool again with
# --kyverno-mode deny --force on the same directory, applies those policies (a bad
# pod is refused, the same pod in kube-system is admitted), then removes the
# policies with kubectl delete and checks that the bad pod is admitted again.
#
# Needs docker, kind and kubectl. Set E2E_KEEP=1 to keep the work directory.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORK=${E2E_WORKDIR:-$ROOT/temp/e2e-kubebench}
KEEP=${E2E_KEEP:-0}

KYVERNO_VERSION=1.19.1
KUBE_BENCH_IMAGE=docker.io/aquasec/kube-bench:v0.16.0
GO_IMAGE=golang:1.27.2
CLUSTER=${E2E_CLUSTER:-nis2-kubebench}

log() { printf '\n==> %s\n' "$*"; }
die() { echo "error: $*" >&2; exit 1; }

command -v docker >/dev/null || die "docker is required"
command -v kind >/dev/null || die "kind is required"
command -v kubectl >/dev/null || die "kubectl is required"
docker info >/dev/null 2>&1 || die "docker daemon is not reachable"

cleanup() {
  local rc=$?
  set +e
  log "teardown"
  kind delete cluster --name "$CLUSTER" >/dev/null 2>&1
  if [ "$KEEP" != 1 ]; then rm -rf "$WORK"; else echo "kept $WORK"; fi
  exit $rc
}
trap cleanup EXIT

rm -rf "$WORK"
mkdir -p "$WORK/bin"
export KUBECONFIG="$WORK/kubeconfig"
TOOL="$WORK/bin/k8s-remediate-nis2"

log "build the CLI in $GO_IMAGE"
docker run --rm --cpus 2 -v "$ROOT:/src:ro" -v "$WORK/bin:/out" -w /src \
  -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false "$GO_IMAGE" \
  sh -c "go build -trimpath -o /out/k8s-remediate-nis2 ./cmd/k8s-remediate-nis2"

log "create the kind cluster $CLUSTER"
kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" --wait 180s

log "install Kyverno $KYVERNO_VERSION"
kubectl create -f "https://github.com/kyverno/kyverno/releases/download/v$KYVERNO_VERSION/install.yaml" >/dev/null
kubectl -n kyverno wait --for=condition=Available deploy --all --timeout=300s

log "run kube-bench with --json as a Job"
cat > "$WORK/kube-bench.yaml" <<EOF
apiVersion: batch/v1
kind: Job
metadata:
  name: kube-bench
spec:
  template:
    spec:
      hostPID: true
      nodeSelector:
        node-role.kubernetes.io/control-plane: ""
      tolerations:
        - key: node-role.kubernetes.io/control-plane
          operator: Exists
          effect: NoSchedule
      restartPolicy: Never
      containers:
        - name: kube-bench
          image: $KUBE_BENCH_IMAGE
          command: ["kube-bench", "run", "--json"]
          volumeMounts:
            - {name: var-lib-etcd, mountPath: /var/lib/etcd, readOnly: true}
            - {name: var-lib-kubelet, mountPath: /var/lib/kubelet, readOnly: true}
            - {name: etc-systemd, mountPath: /etc/systemd, readOnly: true}
            - {name: etc-kubernetes, mountPath: /etc/kubernetes, readOnly: true}
            - {name: usr-bin, mountPath: /usr/local/mount-from-host/bin, readOnly: true}
      volumes:
        - {name: var-lib-etcd, hostPath: {path: /var/lib/etcd}}
        - {name: var-lib-kubelet, hostPath: {path: /var/lib/kubelet}}
        - {name: etc-systemd, hostPath: {path: /etc/systemd}}
        - {name: etc-kubernetes, hostPath: {path: /etc/kubernetes}}
        - {name: usr-bin, hostPath: {path: /usr/bin}}
EOF
kubectl apply -f "$WORK/kube-bench.yaml"
kubectl wait --for=condition=complete job/kube-bench --timeout=300s
kubectl logs job/kube-bench > "$WORK/bench.json"
[ -s "$WORK/bench.json" ] || die "kube-bench wrote no report"

log "quickstart: remediate"
cd "$WORK"
"$TOOL" remediate --kube-bench bench.json --out remediation/ --export-evidence
for f in mapping.md evidence.md manifest.json kyverno/block_privileged.yaml; do
  [ -s "remediation/$f" ] || die "remediation/$f is missing"
done
grep -q 'validationActions: \[Audit\]' remediation/kyverno/block_privileged.yaml || die "the default policy is not in Audit mode"

BADPOD='{"spec":{"containers":[{"name":"c","image":"nginx:alpine","securityContext":{"privileged":true}}]}}'

log "quickstart: apply in Audit mode, a privileged pod is still admitted"
kubectl apply -f remediation/kyverno/
kubectl get validatingpolicies.policies.kyverno.io nis2-block-privileged >/dev/null
sleep 15
kubectl run bad-audit --image=nginx:alpine --overrides="$BADPOD" >/dev/null || die "Audit mode refused a pod"
echo "privileged pod admitted in Audit mode, as expected"

log "upgrade: run again with --kyverno-mode deny --force into the same directory"
"$TOOL" remediate --kube-bench bench.json --out remediation/ --kyverno-mode deny --force 2>deny.log
grep -q "Deny mode" deny.log || die "the deny run did not warn"
kubectl apply -f remediation/kyverno/

refused=0
for _ in $(seq 1 12); do
  if msg=$(kubectl run bad-deny --image=nginx:alpine --overrides="$BADPOD" 2>&1); then
    kubectl delete pod bad-deny --now >/dev/null 2>&1 || true
    sleep 5
  else
    refused=1
    break
  fi
done
[ "$refused" = 1 ] || die "Deny mode did not refuse a privileged pod"
grep -q "Privileged containers are prohibited" <<<"$msg" || die "the refusal does not name the policy: $msg"
echo "privileged pod refused in Deny mode, as expected"

kubectl -n kube-system run ok-system --image=nginx:alpine --overrides="$BADPOD" >/dev/null || die "a privileged pod in kube-system was refused"
echo "privileged pod in kube-system admitted, as expected"

log "uninstall: kubectl delete -f remediation/kyverno/"
kubectl delete -f remediation/kyverno/ >/dev/null
[ -z "$(kubectl get validatingpolicies.policies.kyverno.io -o name)" ] || die "policies are left after the delete"
admitted=0
for _ in $(seq 1 12); do
  if kubectl run bad-after --image=nginx:alpine --overrides="$BADPOD" >/dev/null 2>&1; then
    admitted=1
    break
  fi
  sleep 5
done
[ "$admitted" = 1 ] || die "a privileged pod is still refused after the policies were deleted"
echo "privileged pod admitted after the delete, as expected"

log "done"
