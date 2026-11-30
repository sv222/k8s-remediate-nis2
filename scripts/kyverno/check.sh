#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
image=${KYVERNO_CLI_IMAGE:-ghcr.io/kyverno/kyverno-cli:v1.19.1}
check() {
  local out
  out=$(docker run --rm -v "$root/templates/kyverno:/pol:ro" -v "$here:/res:ro" "$image" apply "/pol/$1" --resource /res/pods.yaml 2>&1 || true)
  if ! grep -q "pass: $2, fail: $3, warn: 0, error: 0, skip: $4" <<<"$out"; then
    echo "FAIL $1: expected pass $2 fail $3 skip $4"
    echo "$out"
    exit 1
  fi
  echo "ok $1 (pass $2, fail $3, skip $4)"
}
check block_privileged.yaml 43 3 5
check block_hostnet.yaml 45 1 5
check require_nonroot.yaml 25 21 5
check block_hostpid.yaml 45 1 5
check block_hostipc.yaml 45 1 5
check block_privilege_escalation.yaml 43 3 5
check block_hostpath.yaml 45 1 5
check restrict_capabilities.yaml 19 27 5
check block_hostport.yaml 43 3 5
check require_seccomp.yaml 19 27 5
check require_readonly_rootfs.yaml 20 26 5
check_controllers() {
  local out
  out=$(docker run --rm -v "$root/templates/kyverno:/pol:ro" -v "$here:/res:ro" "$image" apply "/pol/$1" --resource /res/controllers.yaml 2>&1 || true)
  if ! grep -q "pass: 0, fail: 2, warn: 0, error: 0, skip: 0" <<<"$out"; then
    echo "FAIL $1: expected the bad Deployment and CronJob to fail"
    echo "$out"
    return 1
  fi
  echo "ok $1 (bad Deployment and CronJob fail)"
}
broken=0
for f in "$root"/templates/kyverno/*.yaml; do
  check_controllers "$(basename "$f")" || broken=1
done
[ "$broken" = 0 ]
