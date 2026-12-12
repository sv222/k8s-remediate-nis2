import copy
import json
import subprocess
import sys

NS = sys.argv[1] if len(sys.argv) > 1 else "nis2demo"
KINDS = sys.argv[2].split(",") if len(sys.argv) > 2 else [
    "Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicationController",
]

GOOD_CONTAINER = {
    "name": "c",
    "image": "busybox:1.36",
    "securityContext": {
        "runAsNonRoot": True,
        "runAsUser": 1000,
        "allowPrivilegeEscalation": False,
        "seccompProfile": {"type": "RuntimeDefault"},
        "capabilities": {"drop": ["ALL"]},
        "readOnlyRootFilesystem": True,
    },
}


def good_pod_spec():
    return {"containers": [copy.deepcopy(GOOD_CONTAINER)]}


def with_sc(**kw):
    def f(spec):
        spec["containers"][0]["securityContext"].update(kw)
    return f


def privileged(spec):
    sc = spec["containers"][0]["securityContext"]
    sc["privileged"] = True
    del sc["allowPrivilegeEscalation"]


def host(field):
    def f(spec):
        spec[field] = True
    return f


def hostpath(spec):
    spec["containers"][0]["volumeMounts"] = [{"name": "h", "mountPath": "/host", "readOnly": True}]
    spec["volumes"] = [{"name": "h", "hostPath": {"path": "/var/log", "type": "Directory"}}]


def hostport(spec):
    spec["containers"][0]["ports"] = [{"containerPort": 8080, "hostPort": 8080}]


def init_priv(spec):
    c = copy.deepcopy(GOOD_CONTAINER)
    c["name"] = "i"
    c["securityContext"]["privileged"] = True
    del c["securityContext"]["allowPrivilegeEscalation"]
    spec["initContainers"] = [c]


VIOLATIONS = [
    ("nis2-block-privileged", privileged),
    ("nis2-block-privileged", init_priv),
    ("nis2-block-hostpid", host("hostPID")),
    ("nis2-block-hostipc", host("hostIPC")),
    ("nis2-block-hostnetwork", host("hostNetwork")),
    ("nis2-require-run-as-non-root", with_sc(runAsUser=0, runAsNonRoot=False)),
    ("nis2-block-privilege-escalation", with_sc(allowPrivilegeEscalation=True)),
    ("nis2-block-hostpath", hostpath),
    ("nis2-restrict-capabilities", with_sc(capabilities={"drop": ["ALL"], "add": ["NET_RAW"]})),
    ("nis2-block-hostport", hostport),
    ("nis2-require-seccomp", with_sc(seccompProfile={"type": "Unconfined"})),
    ("nis2-require-readonly-rootfs", with_sc(readOnlyRootFilesystem=False)),
]


def wrap(kind, name, spec):
    meta = {"name": name, "namespace": NS}
    labels = {"app": name}
    tpl = {"metadata": {"labels": labels}, "spec": spec}
    if kind == "Pod":
        return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": NS}, "spec": spec}
    if kind == "ReplicationController":
        return {"apiVersion": "v1", "kind": kind, "metadata": meta, "spec": {"selector": labels, "template": tpl}}
    if kind in ("Deployment", "DaemonSet", "ReplicaSet"):
        return {"apiVersion": "apps/v1", "kind": kind, "metadata": meta, "spec": {"selector": {"matchLabels": labels}, "template": tpl}}
    if kind == "StatefulSet":
        return {"apiVersion": "apps/v1", "kind": kind, "metadata": meta, "spec": {"serviceName": name, "selector": {"matchLabels": labels}, "template": tpl}}
    spec["restartPolicy"] = "Never"
    if kind == "Job":
        return {"apiVersion": "batch/v1", "kind": kind, "metadata": meta, "spec": {"template": {"spec": spec}}}
    if kind == "CronJob":
        return {"apiVersion": "batch/v1", "kind": kind, "metadata": meta,
                "spec": {"schedule": "0 * * * *", "jobTemplate": {"spec": {"template": {"spec": spec}}}}}
    raise SystemExit("unknown kind " + kind)


def admit(obj):
    r = subprocess.run(["kubectl", "create", "--dry-run=server", "-o", "name", "-f", "-"],
                       input=json.dumps(obj), capture_output=True, text=True)
    return r.returncode == 0, (r.stdout + r.stderr)


failures = []
total = 0
for kind in KINDS:
    ok, out = admit(wrap(kind, "good-" + kind.lower(), good_pod_spec()))
    total += 1
    if not ok:
        failures.append("%s: compliant object refused: %s" % (kind, out.strip()[-300:]))
    for i, (policy, mutate) in enumerate(VIOLATIONS):
        spec = good_pod_spec()
        mutate(spec)
        ok, out = admit(wrap(kind, "bad-%s-%d" % (kind.lower(), i), spec))
        total += 1
        if ok:
            failures.append("%s: violation of %s admitted" % (kind, policy))
        elif "Policy " + policy + " failed" not in out:
            failures.append("%s: violation of %s refused by another policy: %s" % (kind, policy, out.strip()[-300:]))
    print("%-22s %d violations refused by the right policy, compliant object admitted" % (kind, len(VIOLATIONS)))

if failures:
    print("\n".join(failures))
    sys.exit("matrix failed: %d of %d cases" % (len(failures), total))
print("matrix ok: %d cases" % total)
