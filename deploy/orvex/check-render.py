#!/usr/bin/env python3
"""Validate the committed Kustomize renders for the MA-26 deployment."""
from __future__ import annotations

import re
import sys
from typing import Any

import yaml

ALLOWED_KINDS = {
    "Cluster", "ConfigMap", "CronJob", "Deployment", "ExternalSecret", "HTTPRoute",
    "Job", "ObjectBucketClaim", "PodDisruptionBudget", "ScheduledBackup", "Service",
    "ServiceAccount",
}
# A Kubernetes $(NAME) reference; $$(NAME) is an escaped literal.
REFERENCE = re.compile(r"(?<!\$)\$\(([A-Za-z_][A-Za-z0-9_]*)\)")
ADMIN_EMAIL = "ARTIFACT_SERVER_BOOTSTRAP_ADMIN_EMAIL"
ADMIN_EMAIL_SECRET = {"name": "artifact-server-runtime", "key": "bootstrap-admin-email"}
FORBIDDEN_TEXT = ("my-idp-eu-central-1", "ObjectStorageClaim", "rook-ceph-block-xfs-120s", "recovery:")


def labels_at(obj: dict[str, Any], path: tuple[str, ...]) -> dict[str, Any]:
    value: Any = obj
    for key in path:
        if not isinstance(value, dict):
            return {}
        value = value.get(key)
    return value.get("labels", {}) if isinstance(value, dict) else {}


def has_cnpg_template_label(obj: dict[str, Any]) -> bool:
    kind = obj.get("kind")
    if kind == "Pod":
        paths = [("metadata",)]
    elif kind == "CronJob":
        paths = [("spec", "jobTemplate", "spec", "template", "metadata")]
    elif kind == "Job":
        paths = [("spec", "template", "metadata")]
    elif kind in {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet"}:
        paths = [("spec", "template", "metadata")]
    else:
        return False
    for path in paths:
        if any(str(key).startswith("cnpg.io/") for key in labels_at(obj, path)):
            return True
    return False


def containers_of(doc: dict[str, Any]) -> list[dict[str, Any]]:
    spec = doc.get("spec") or {}
    if doc.get("kind") == "CronJob":
        spec = (spec.get("jobTemplate") or {}).get("spec") or {}
    pod = (spec.get("template") or {}).get("spec") or {}
    return [*pod.get("initContainers", []), *pod.get("containers", [])]


def refuse_broken_env(env: str, documents: list[dict[str, Any]]) -> None:
    """Refuse, in every container, what the server would reject at start."""
    config_maps = {d["metadata"]["name"]: set(d.get("data") or {}) for d in documents if d and d.get("kind") == "ConfigMap"}
    for doc in documents:
        if not doc:
            continue
        for container in containers_of(doc):
            where = f"{env}: {doc['kind']} {doc['metadata']['name']} container {container.get('name')}"
            defined: set[str] = set()
            for source in container.get("envFrom", []):
                defined |= config_maps.get((source.get("configMapRef") or {}).get("name"), set())
            for entry in container.get("env", []):
                for name in REFERENCE.findall(str(entry.get("value") or "")):
                    if name not in defined:
                        raise SystemExit(f"{where}: {entry['name']} refers to {name}, which is not defined before it")
                defined.add(entry["name"])
                if entry["name"] == ADMIN_EMAIL and env == "production" and (
                    "value" in entry or entry.get("valueFrom", {}).get("secretKeyRef") != ADMIN_EMAIL_SECRET
                ):
                    raise SystemExit(f"{where}: bootstrap admin address must come from the carried runtime Secret")
            for word in [*container.get("command", []), *container.get("args", [])]:
                for name in REFERENCE.findall(str(word)):
                    if name not in defined:
                        raise SystemExit(f"{where}: command refers to {name}, which is not defined")


def self_test() -> None:
    def job(env_list: list[dict[str, Any]]) -> list[dict[str, Any]]:
        pod = {"containers": [{"name": "c", "env": env_list}]}
        return [{"kind": "Job", "metadata": {"name": "j"}, "spec": {"template": {"spec": pod}}}]

    refuse_broken_env("production", job([{"name": "A", "value": "x"}, {"name": "B", "value": "$(A)"}]))
    for broken in ([{"name": "B", "value": "$(A)"}], [{"name": ADMIN_EMAIL, "value": ""}]):
        try:
            refuse_broken_env("production", job(broken))
        except SystemExit:
            pass
        else:
            raise AssertionError(f"broken env was not refused: {broken}")
    safe = {"kind": "Deployment", "spec": {"template": {"metadata": {"labels": {"app": "safe"}}}}}
    unsafe = {"kind": "Deployment", "spec": {"template": {"metadata": {"labels": {"cnpg.io/cluster": "db"}}}}}
    cron = {"kind": "CronJob", "spec": {"jobTemplate": {"spec": {"template": {"metadata": {"labels": {"cnpg.io/podRole": "instance"}}}}}}}
    assert not has_cnpg_template_label(safe)
    assert has_cnpg_template_label(unsafe)
    assert has_cnpg_template_label(cron)
    try:
        refuse_invalid_production_values("production", [{"data": {"email": "admin@placeholder.invalid"}}])
    except SystemExit:
        pass
    else:
        raise AssertionError("production .invalid placeholder was not refused")
    print("check-render self-test: PASS (CNPG pod-template labels and production placeholders refused)")


def refuse_invalid_production_values(env: str, documents: list[dict[str, Any]]) -> None:
    if env == "production":
        rendered = "\n".join(yaml.safe_dump(doc, sort_keys=False) for doc in documents if doc)
        if ".invalid" in rendered:
            raise SystemExit("production: placeholder .invalid value must be replaced before deployment")


def check(env: str, documents: list[dict[str, Any]]) -> None:
    namespace = "artifact-server" if env == "production" else "artifact-server-rehearsal"
    kinds = {doc.get("kind") for doc in documents if doc}
    unknown = sorted(kind for kind in kinds if kind not in ALLOWED_KINDS)
    if unknown:
        raise SystemExit(f"{env}: kinds outside allow-list: {unknown}")
    if "Ingress" in kinds:
        raise SystemExit(f"{env}: Ingress is forbidden; use HTTPRoute")
    for doc in documents:
        if not doc:
            continue
        if has_cnpg_template_label(doc):
            raise SystemExit(f"{env}: {doc.get('kind')} {doc.get('metadata', {}).get('name')} has a cnpg.io/ pod-template label")
        meta = doc.get("metadata") or {}
        if meta.get("namespace") != namespace:
            raise SystemExit(f"{env}: {doc.get('kind')} {meta.get('name')} has namespace {meta.get('namespace')!r}, expected {namespace}")
    text = "\n".join(yaml.safe_dump(doc, sort_keys=False) for doc in documents if doc)
    refuse_invalid_production_values(env, documents)
    refuse_broken_env(env, documents)
    for forbidden in FORBIDDEN_TEXT:
        if forbidden in text:
            raise SystemExit(f"{env}: forbidden old-cluster reference {forbidden!r}")
    for doc in documents:
        if not doc:
            continue
        def walk(value: Any, path: str = "") -> None:
            if isinstance(value, dict):
                for key, child in value.items():
                    if key == "image" and isinstance(child, str) and "@sha256:" not in child:
                        raise SystemExit(f"{env}: image is not digest-pinned at {path}: {child}")
                    walk(child, f"{path}.{key}")
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    walk(child, f"{path}[{index}]")
        walk(doc)
    clusters = [d for d in documents if d and d.get("kind") == "Cluster"]
    if len(clusters) != 1:
        raise SystemExit(f"{env}: expected exactly one CNPG Cluster, found {len(clusters)}")
    cluster = clusters[0]
    spec = cluster.get("spec", {})
    expected_instances = 3 if env == "production" else 1
    if spec.get("instances") != expected_instances:
        raise SystemExit(f"{env}: expected {expected_instances} CNPG instances")
    if not (spec.get("bootstrap") or {}).get("initdb") or spec.get("externalClusters") or "recovery" in spec.get("bootstrap", {}):
        raise SystemExit(f"{env}: CNPG must start empty through initdb")
    if "imageName" in spec or "storageClass" in spec.get("storage", {}):
        raise SystemExit(f"{env}: forbidden imageName or storage class in CNPG Cluster")
    if env == "production":
        if spec.get("postgresql", {}).get("synchronous", {}).get("dataDurability") != "required":
            raise SystemExit("production: CNPG durability must be required")
        backups = [d for d in documents if d and d.get("kind") == "ScheduledBackup"]
        if len(backups) != 1 or backups[0].get("metadata", {}).get("name") != "artifact-server-db-daily":
            raise SystemExit("production: expected the artifact-server daily backup component")
        if backups[0].get("spec", {}).get("method") != "plugin" or backups[0].get("spec", {}).get("pluginConfiguration", {}).get("name") != "barman-cloud.cloudnative-pg.io":
            raise SystemExit("production: daily backup must use the barman-cloud plug-in")
        plugins = spec.get("plugins", [])
        if len(plugins) != 1 or plugins[0].get("name") != "barman-cloud.cloudnative-pg.io" or not plugins[0].get("isWALArchiver"):
            raise SystemExit("production: Cluster must enable the barman-cloud WAL archiver")
        deployments = [d for d in documents if d and d.get("kind") == "Deployment" and d.get("metadata", {}).get("name") == "artifact-server"]
        if len(deployments) != 1:
            raise SystemExit("production: expected one artifact-server Deployment")
        admin_env = [e for e in deployments[0].get("spec", {}).get("template", {}).get("spec", {}).get("containers", [{}])[0].get("env", []) if e.get("name") == "ARTIFACT_SERVER_BOOTSTRAP_ADMIN_EMAIL"]
        if len(admin_env) != 1 or "value" in admin_env[0] or admin_env[0].get("valueFrom", {}).get("secretKeyRef") != {"name": "artifact-server-runtime", "key": "bootstrap-admin-email"}:
            raise SystemExit("production: bootstrap admin address must come from the carried runtime Secret")
        if not any(d and d.get("kind") == "HTTPRoute" for d in documents):
            raise SystemExit("production: expected gateway HTTPRoutes")
    else:
        if any(d and "auth.eu-central-1.myidp.cloud" in str(d) for d in documents):
            raise SystemExit("rehearsal: today's Keycloak hostname is production-only")
        if any(d and d.get("kind") in {"ScheduledBackup", "HTTPRoute"} for d in documents):
            raise SystemExit("rehearsal: backups and HTTPRoutes are forbidden")
        if any(d and d.get("kind") == "CronJob" and not (d.get("spec") or {}).get("suspend") for d in documents):
            raise SystemExit("rehearsal: every outbound worker CronJob must be suspended")
        if any(d and d.get("kind") == "ExternalSecret" and any(x.get("secretKey") == "oidc-directory-client-secret" for x in (d.get("spec", {}).get("data") or [])) for d in documents):
            raise SystemExit("rehearsal: directory client secret is forbidden")
    print(f"{env}: PASS ({len(documents)} resources; digest pins, allow-list, CNPG, routes, backup policy and pod-label guard)")


if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
    self_test()
elif len(sys.argv) == 2 and sys.argv[1] in {"production", "rehearsal"}:
    check(sys.argv[1], list(yaml.safe_load_all(sys.stdin)))
else:
    raise SystemExit("usage: check-render.py --self-test | production | rehearsal")
