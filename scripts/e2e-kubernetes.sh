#!/usr/bin/env bash
# End to end test of the Prowler Kubernetes path on a real kind cluster.
#
# It creates a kind cluster, installs Kyverno, deploys pods that break the pod
# security rules, scans the cluster with Prowler, runs the tool on the OCSF
# report, applies the generated policies in Audit mode, checks that the Kyverno
# policy reports list the bad pods, runs the tool again with --kyverno-mode deny,
# applies those policies and checks that a new bad pod for every policy is
# refused and a pod that follows all the rules is admitted. It then checks the
# Deny policies on the pods and on every pod controller, that a pod and a Job
# that broke the rules before the switch can still be labelled, lose a finalizer
# and finish, and that kubectl debug is checked. The cluster is deleted at the end.
#
# Needs docker, kind, kubectl and python3. Prowler runs in a venv under the
# work directory, never global. Set E2E_KEEP=1 to keep the work directory.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORK=${E2E_WORKDIR:-$ROOT/temp/e2e-k8s}
KEEP=${E2E_KEEP:-0}

PROWLER_VERSION=5.51.0
KYVERNO_VERSION=1.19.1
GO_IMAGE=golang:1.27.2
CLUSTER=${E2E_CLUSTER:-nis2-e2e}

log() { printf '\n==> %s\n' "$*"; }
die() { echo "error: $*" >&2; exit 1; }

command -v docker >/dev/null || die "docker is required"
command -v kind >/dev/null || die "kind is required"
command -v kubectl >/dev/null || die "kubectl is required"
command -v python3 >/dev/null || die "python3 is required"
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

log "build the CLI in $GO_IMAGE"
docker run --rm --cpus 2 -v "$ROOT:/src:ro" -v "$WORK/bin:/out" -w /src \
  -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false "$GO_IMAGE" \
  sh -c "go build -trimpath -o /out/k8s-remediate-nis2 ./cmd/k8s-remediate-nis2"

log "create the kind cluster $CLUSTER"
kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
kind create cluster --name "$CLUSTER" --wait 180s

log "install Kyverno $KYVERNO_VERSION"
kubectl create -f "https://github.com/kyverno/kyverno/releases/download/v$KYVERNO_VERSION/install.yaml"
kubectl -n kyverno wait --for=condition=Available deploy --all --timeout=300s

log "deploy the bad pods"
cat > "$WORK/badpods.yaml" <<'EOF'
apiVersion: v1
kind: Namespace
metadata:
  name: nis2demo
---
apiVersion: v1
kind: Pod
metadata:
  name: bad-privileged
  namespace: nis2demo
spec:
  containers:
    - name: c
      image: nginx:alpine
      securityContext:
        privileged: true
---
apiVersion: v1
kind: Pod
metadata:
  name: bad-hostpid
  namespace: nis2demo
spec:
  hostPID: true
  containers:
    - name: c
      image: nginx:alpine
---
apiVersion: v1
kind: Pod
metadata:
  name: bad-hostipc
  namespace: nis2demo
spec:
  hostIPC: true
  containers:
    - name: c
      image: nginx:alpine
---
apiVersion: v1
kind: Pod
metadata:
  name: bad-hostnet
  namespace: nis2demo
spec:
  hostNetwork: true
  containers:
    - name: c
      image: nginx:alpine
---
apiVersion: v1
kind: Pod
metadata:
  name: bad-root
  namespace: nis2demo
spec:
  containers:
    - name: c
      image: nginx:alpine
      securityContext:
        runAsUser: 0
---
apiVersion: v1
kind: Pod
metadata:
  name: bad-privesc
  namespace: nis2demo
spec:
  containers:
    - name: c
      image: nginx:alpine
      securityContext:
        allowPrivilegeEscalation: true
---
apiVersion: v1
kind: Pod
metadata:
  name: bad-hostpath
  namespace: nis2demo
spec:
  containers:
    - name: c
      image: nginx:alpine
      volumeMounts:
        - name: h
          mountPath: /host
          readOnly: true
  volumes:
    - name: h
      hostPath:
        path: /var/log
        type: Directory
---
apiVersion: v1
kind: Pod
metadata:
  name: bad-caps
  namespace: nis2demo
spec:
  containers:
    - name: c
      image: nginx:alpine
      securityContext:
        capabilities:
          add: [NET_RAW]
---
apiVersion: v1
kind: Pod
metadata:
  name: bad-hostport
  namespace: nis2demo
spec:
  containers:
    - name: c
      image: nginx:alpine
      ports:
        - containerPort: 8080
          hostPort: 8080
---
apiVersion: v1
kind: Pod
metadata:
  name: bad-seccomp
  namespace: nis2demo
spec:
  containers:
    - name: c
      image: nginx:alpine
      securityContext:
        seccompProfile:
          type: Unconfined
---
apiVersion: v1
kind: Pod
metadata:
  name: bad-rofs
  namespace: nis2demo
spec:
  containers:
    - name: c
      image: nginx:alpine
---
apiVersion: v1
kind: Pod
metadata:
  name: bad-held
  namespace: nis2demo
  finalizers: ["nis2.example/hold"]
spec:
  containers:
    - name: c
      image: nginx:alpine
      securityContext:
        privileged: true
EOF
kubectl apply -f "$WORK/badpods.yaml"
kubectl -n nis2demo wait --for=condition=Ready pods --all --timeout=240s

log "run Prowler $PROWLER_VERSION in a venv"
python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install -q "prowler-cloud==$PROWLER_VERSION"
set +e
"$WORK/venv/bin/prowler" kubernetes --kubeconfig-file "${KUBECONFIG:-$HOME/.kube/config}" --no-banner -M json-ocsf -o "$WORK/scan" --output-filename scan >"$WORK/scan.log" 2>&1
rc=$?
set -e
[ "$rc" = 0 ] || [ "$rc" = 3 ] || { tail -20 "$WORK/scan.log" >&2; die "prowler failed with exit code $rc"; }
[ -s "$WORK/scan/scan.ocsf.json" ] || die "prowler wrote no OCSF report"
grep -E "Failed|Passed" "$WORK/scan.log" | sed 's/\x1b\[[0-9;]*m//g' | head -1

log "remediate the OCSF report"
cat > "$WORK/bench.json" <<'EOF'
{"Controls":[{"id":"5","version":"cis-1.12","text":"Kubernetes Policies","node_type":"policies","total_pass":0,"total_fail":0,"total_warn":1,"total_info":0,"tests":[{"section":"5.2","type":"","pass":0,"fail":0,"warn":1,"info":0,"desc":"Pod Security Standards","results":[{"test_number":"5.2.12","test_desc":"Minimize the admission of containers which use HostPorts (Manual)","audit":"","type":"manual","remediation":"","status":"WARN","scored":false,"IsMultiple":false,"expected_result":"","actual_value":""}]}]}]}
EOF
"$WORK/bin/k8s-remediate-nis2" remediate --prowler "$WORK/scan/scan.ocsf.json" --kube-bench "$WORK/bench.json" --out "$WORK/rem"
ls "$WORK/rem/kyverno" | sed 's/^/  /'

log "apply the generated policies in Audit mode"
kubectl apply -f "$WORK/rem/kyverno/"

log "check that the policy reports list the bad pods"
python3 - "$WORK" <<'PY'
import json, subprocess, sys, time

bad = ["bad-privileged", "bad-hostpid", "bad-hostipc", "bad-hostnet", "bad-root", "bad-privesc", "bad-hostpath", "bad-caps", "bad-hostport", "bad-seccomp", "bad-rofs"]
found = set()
deadline = time.time() + 300
while time.time() < deadline and len(found) < len(bad):
    data = subprocess.run(
        ["kubectl", "get", "policyreports.wgpolicyk8s.io,clusterpolicyreports.wgpolicyk8s.io", "-A", "-o", "json"],
        capture_output=True, text=True)
    if data.returncode == 0:
        doc = json.loads(data.stdout or "{}")
        for item in doc.get("items", []):
            scope = (item.get("scope") or {}).get("name", "")
            for result in item.get("results", []):
                if not str(result.get("policy", "")).startswith("nis2-") or result.get("result") != "fail":
                    continue
                names = json.dumps(result.get("subjects", [])) + json.dumps(result.get("resources", [])) + " " + scope
                for pod in bad:
                    if pod not in found and pod in names:
                        found.add(pod)
    time.sleep(10)
missing = sorted(set(bad) - found)
if missing:
    sys.exit("policy reports do not list the failing pods: " + ", ".join(missing))
print("policy reports list all %d bad pods" % len(bad))
PY

log "start a Job whose pod breaks the privileged rule, before the Deny switch"
cat > "$WORK/bad-job.yaml" <<'EOF'
apiVersion: batch/v1
kind: Job
metadata:
  name: bad-job
  namespace: nis2demo
spec:
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: c
          image: busybox:1.36
          command: ["sleep", "90"]
          securityContext:
            privileged: true
EOF
kubectl apply -f "$WORK/bad-job.yaml"
kubectl -n nis2demo wait --for=condition=Ready pod -l job-name=bad-job --timeout=120s

log "generate the policies with --kyverno-mode deny, apply them and check new bad pods are refused"
"$WORK/bin/k8s-remediate-nis2" remediate --prowler "$WORK/scan/scan.ocsf.json" --kube-bench "$WORK/bench.json" --out "$WORK/rem-deny" --kyverno-mode deny 2>"$WORK/deny.log"
grep -q "policies are generated in Deny mode: new pods that break them are refused" "$WORK/deny.log" \
  || die "the deny run did not print the Deny mode warning"
kubectl apply -f "$WORK/rem-deny/kyverno/"

cat > "$WORK/bad-extra-privileged.yaml" <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: bad-privileged-extra
  namespace: nis2demo
spec:
  containers:
    - name: c
      image: nginx:alpine
      securityContext:
        privileged: true
EOF
cat > "$WORK/bad-extra-caps.yaml" <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: bad-caps-extra
  namespace: nis2demo
spec:
  containers:
    - name: c
      image: nginx:alpine
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
          add: [NET_RAW]
EOF
cat > "$WORK/bad-extra-hostport.yaml" <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: bad-hostport-extra
  namespace: nis2demo
spec:
  containers:
    - name: c
      image: nginx:alpine
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
      ports:
        - containerPort: 8081
          hostPort: 8081
EOF
cat > "$WORK/bad-extra-seccomp.yaml" <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: bad-seccomp-extra
  namespace: nis2demo
spec:
  containers:
    - name: c
      image: nginx:alpine
      securityContext:
        runAsNonRoot: true
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
        seccompProfile:
          type: Unconfined
EOF
cat > "$WORK/bad-extra-rofs.yaml" <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: bad-rofs-extra
  namespace: nis2demo
spec:
  containers:
    - name: c
      image: nginx:alpine
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
        capabilities:
          drop: [ALL]
EOF
cat > "$WORK/good-pod.yaml" <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: good-pod
  namespace: nis2demo
spec:
  containers:
    - name: c
      image: nginx:alpine
      securityContext:
        runAsNonRoot: true
        runAsUser: 101
        allowPrivilegeEscalation: false
        seccompProfile:
          type: RuntimeDefault
        capabilities:
          drop: [ALL]
        readOnlyRootFilesystem: true
EOF

deadline=$((SECONDS + 120))
until ! kubectl apply --dry-run=server -f "$WORK/bad-extra-privileged.yaml" >/dev/null 2>&1; do
  [ "$SECONDS" -lt "$deadline" ] || die "the Deny policies are not active after 120 s"
  sleep 3
done

for f in "$WORK"/bad-extra-*.yaml; do
  name=$(basename "$f")
  if kubectl apply --dry-run=server -f "$f" >/dev/null 2>&1; then
    die "$name was admitted while the policies are in Deny mode"
  fi
  echo "$name refused, as expected"
done
kubectl apply -f "$WORK/good-pod.yaml" >/dev/null
echo "good pod admitted, as expected"
kubectl -n nis2demo delete pod good-pod --ignore-not-found >/dev/null

log "Deny mode does not block updates that leave the pod spec alone"
[ -z "$(kubectl -n nis2demo get job bad-job -o jsonpath='{.status.succeeded}')" ] \
  || die "the Job finished before the Deny policies were active: run the script again"
kubectl -n nis2demo label pod bad-privileged checked=yes >/dev/null
echo "a pod that already breaks the rules can still be labelled"
kubectl -n nis2demo patch pod bad-held --type=merge -p '{"metadata":{"finalizers":null}}' >/dev/null
echo "a finalizer of a pod that already breaks the rules can still be removed"
kubectl -n nis2demo wait --for=condition=complete job/bad-job --timeout=240s >/dev/null
echo "the Job whose pod already breaks the rules completed"

log "Deny mode checks Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob and ReplicationController"
python3 "$ROOT/scripts/e2e/kyverno_matrix.py" nis2demo

log "ReplicaSet objects are skipped by the default Kyverno resource filters, and checked without them"
if python3 "$ROOT/scripts/e2e/kyverno_matrix.py" nis2demo ReplicaSet >/dev/null 2>&1; then
  die "a ReplicaSet that breaks the rules was refused with the default Kyverno resource filters"
fi
echo "ReplicaSets that break the rules are admitted with the default resource filters, as documented"
filters=$(kubectl -n kyverno get configmap kyverno -o jsonpath='{.data.resourceFilters}')
python3 - "$filters" <<'PY'
import json, subprocess, sys
filters = sys.argv[1].replace("[ReplicaSet,*,*] ", "").replace("[ReplicaSet/?*,*,*] ", "")
patch = json.dumps({"data": {"resourceFilters": filters}})
subprocess.run(["kubectl", "-n", "kyverno", "patch", "configmap", "kyverno", "--type=merge", "-p", patch], check=True)
PY
sleep 40
python3 "$ROOT/scripts/e2e/kyverno_matrix.py" nis2demo ReplicaSet

log "kubectl debug is checked by the -ephemeral policies"
cat > "$WORK/debug-pod.yaml" <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: debug-target
  namespace: nis2demo
spec:
  containers:
    - name: c
      image: busybox:1.36
      command: ["sleep", "3600"]
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        allowPrivilegeEscalation: false
        seccompProfile:
          type: RuntimeDefault
        capabilities:
          drop: [ALL]
        readOnlyRootFilesystem: true
EOF
echo '{"securityContext":{"readOnlyRootFilesystem":true,"runAsUser":1000}}' > "$WORK/debug-custom.json"
kubectl apply -f "$WORK/debug-pod.yaml" >/dev/null
kubectl -n nis2demo wait --for=condition=Ready pod/debug-target --timeout=120s >/dev/null
for profile in sysadmin general; do
  if kubectl -n nis2demo debug debug-target --image=busybox:1.36 --profile="$profile" -c "dbg-$profile" --attach=false -- sleep 30 >/dev/null 2>&1; then
    die "kubectl debug --profile=$profile was admitted while the policies are in Deny mode"
  fi
  echo "kubectl debug --profile=$profile refused, as expected"
done
kubectl -n nis2demo debug debug-target --image=busybox:1.36 --profile=restricted --custom="$WORK/debug-custom.json" -c dbg-hardened --attach=false -- sleep 30 >/dev/null
echo "a hardened ephemeral container admitted, as expected"

log "done"
