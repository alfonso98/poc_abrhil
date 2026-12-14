"""Static checks on the Kubernetes manifests and the deploy script (story 15). Nothing here talks to a cluster."""

import os
import re
import subprocess
import sys
from pathlib import Path
from string import Template
from typing import Any

import yaml

DEPLOY = Path(__file__).parents[1] / "deploy"
VALUES = {
    "IMAGE": "acrexample.azurecr.io/file-service:abc123",
    "AZURE_CLIENT_ID": "00000000-0000-0000-0000-000000000001",
    "AZURE_TENANT_ID": "00000000-0000-0000-0000-000000000002",
    "AZURE_STORAGE_ACCOUNT_URL": "https://stexample.blob.core.windows.net/",
    "AZURE_STORAGE_CONTAINER": "quarantine",
    "SCAN_LOG_WORKSPACE_ID": "00000000-0000-0000-0000-000000000003",
    "APP_DB_ROLE": "file_service_app",
}


def render() -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for path in sorted((DEPLOY / "k8s").glob("*.yaml")):
        text = Template(path.read_text(encoding="utf-8")).substitute(VALUES)  # fails on a variable nobody provides
        out[path.name] = [d for d in yaml.safe_load_all(text) if d]
    return out


def one(kind: str) -> dict[str, Any]:
    found = [d for docs in render().values() for d in docs if d["kind"] == kind]
    assert len(found) == 1, f"expected one {kind}, found {len(found)}"
    return found[0]


def pod(doc: dict[str, Any]) -> dict[str, Any]:
    spec = doc["spec"]
    if doc["kind"] == "CronJob":
        return spec["jobTemplate"]["spec"]["template"]["spec"]  # type: ignore[no-any-return]
    return spec["template"]["spec"]  # type: ignore[no-any-return]


def test_every_manifest_renders_to_valid_yaml_with_no_variable_left_over() -> None:
    rendered = render()
    assert len(rendered) == 7  # namespace, account, config, migrate, api, cronjob, ingress
    for docs in rendered.values():
        for d in docs:
            assert d["apiVersion"] and d["kind"] and d["metadata"]["name"]
    raw = "\n".join(p.read_text(encoding="utf-8") for p in (DEPLOY / "k8s").glob("*.yaml"))
    used = set(re.findall(r"\$\{(\w+)\}", raw))
    assert used == set(VALUES)  # exactly the variables deploy.sh substitutes, no more, no fewer
    deploy_sh = (DEPLOY / "deploy.sh").read_text(encoding="utf-8")
    for name in used:
        assert "${" + name + "}" in deploy_sh.split("VARS='")[1].split("'")[0]


def test_the_reconcile_cronjob_runs_every_five_minutes_and_never_overlaps() -> None:
    cron = one("CronJob")
    assert cron["spec"]["schedule"] == "*/5 * * * *"
    assert cron["spec"]["concurrencyPolicy"] == "Forbid"
    job = cron["spec"]["jobTemplate"]["spec"]
    assert job["backoffLimit"] == 0 and job["activeDeadlineSeconds"] < 300  # a hung run ends before the next is due
    env = {e["name"]: e.get("value") for e in pod(cron)["containers"][0]["env"]}
    assert env["APP_MODE"] == "reconcile"


def test_workloads_are_locked_down() -> None:
    for kind in ("Deployment", "CronJob", "Job"):
        spec = pod(one(kind))
        assert spec["securityContext"]["runAsNonRoot"] is True and spec["securityContext"]["runAsUser"] == 10001
        for c in spec["containers"]:
            sc = c["securityContext"]
            assert sc["allowPrivilegeEscalation"] is False and sc["readOnlyRootFilesystem"] is True
            assert sc["capabilities"]["drop"] == ["ALL"]
            assert "limits" in c["resources"] and "memory" in c["resources"]["limits"]
            assert c["image"] == VALUES["IMAGE"]  # one image, never a floating tag
            assert c["command"][0] == "/srv/.venv/bin/python"


def test_api_and_cronjob_sign_in_with_workload_identity_the_migration_job_does_not() -> None:
    for kind in ("Deployment", "CronJob"):
        doc = one(kind)
        template = doc["spec"]["template"] if kind == "Deployment" else doc["spec"]["jobTemplate"]["spec"]["template"]
        assert template["metadata"]["labels"]["azure.workload.identity/use"] == "true"
        assert template["spec"]["serviceAccountName"] == "file-service"
    migrate = one("Job")
    assert "azure.workload.identity/use" not in migrate["spec"]["template"]["metadata"]["labels"]
    sa = one("ServiceAccount")
    assert sa["metadata"]["annotations"]["azure.workload.identity/client-id"] == VALUES["AZURE_CLIENT_ID"]
    assert (sa["metadata"]["namespace"], sa["metadata"]["name"]) == (
        "file-service",
        "file-service",
    )  # = the Bicep subject


def test_only_the_migration_job_can_see_the_administrator_connection() -> None:
    def secrets(doc: dict[str, Any]) -> list[str]:
        return [r["secretRef"]["name"] for c in pod(doc)["containers"] for r in c["envFrom"] if "secretRef" in r]

    assert secrets(one("Deployment")) == ["file-service-app"]
    assert secrets(one("CronJob")) == ["file-service-app"]
    assert secrets(one("Job")) == ["file-service-migrate"]


def test_production_settings_are_fixed_in_the_config_map() -> None:
    data = one("ConfigMap")["data"]
    assert data["ENVIRONMENT"] == "production"
    assert (data["STORAGE_ADAPTER"], data["SCAN_ADAPTER"]) == ("azure", "azure")  # fakes are refused in production
    assert data["SCAN_CROSS_CHECK"] == "on" and data["AZURE_AUTH"] == "workload_identity"
    assert int(data["SCAN_WAIT_SECONDS"]) >= 600  # the scan-log row takes minutes to arrive on real Azure
    assert not [k for k in data if re.search(r"SECRET|PASSWORD|KEY|TOKEN|URL$", k) and k != "AZURE_STORAGE_ACCOUNT_URL"]


def test_ingress_limits_match_the_api() -> None:
    ingress = one("Ingress")
    ann = ingress["metadata"]["annotations"]
    assert ann["nginx.ingress.kubernetes.io/proxy-body-size"] == "101m"
    assert int(ann["nginx.ingress.kubernetes.io/proxy-read-timeout"]) > 600  # above UPLOAD_TRANSFER_TIMEOUT_SECONDS
    assert (
        ingress["spec"]["ingressClassName"] == "webapprouting.kubernetes.azure.com"
    )  # the add-on's default controller


def test_the_api_has_probes_and_room_for_an_upload_in_temporary_disk() -> None:
    c = pod(one("Deployment"))["containers"][0]
    assert c["readinessProbe"]["httpGet"]["path"] == "/health" and c["livenessProbe"]["httpGet"]["path"] == "/health"
    assert c["resources"]["limits"]["ephemeral-storage"] == "1Gi"  # a 100 MB upload plus the multipart copy


def test_no_secret_value_is_written_in_the_manifests_or_the_script() -> None:
    text = "\n".join(p.read_text(encoding="utf-8") for p in DEPLOY.rglob("*") if p.is_file())
    assert "kind: Secret" not in text  # Secrets are created at deploy time only
    script = (DEPLOY / "deploy.sh").read_text(encoding="utf-8")
    assert "--from-literal" not in script  # would show the value in the process list
    assert "--from-env-file" in script and "trap 'rm -f \"$ENV_FILE\"' EXIT" in script
    code = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r"(PASSWORD|SECRET)=[^$\"\s]", code)  # never assigned a literal value
    assert "az acr build" in script and "INCLUDE_FAKES=false" in script  # the image never carries the fakes
    assert 'echo "$POSTGRES_ADMIN_PASSWORD"' not in script and 'echo "$IDENTITY_JWT_SECRET"' not in script


def test_the_script_is_valid_bash() -> None:
    result = subprocess.run(["bash", "-n", str(DEPLOY / "deploy.sh")], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_the_image_workflow_pushes_only_with_oidc_and_without_the_fakes() -> None:
    wf = (DEPLOY.parent / ".github" / "workflows" / "build-image.yml").read_text(encoding="utf-8")
    doc = yaml.safe_load(wf)
    assert list(doc[True]) == ["workflow_dispatch"]  # by hand only; never on a pull request
    assert doc["permissions"] == {"id-token": "write", "contents": "read"}
    assert "INCLUDE_FAKES=false" in wf and "! test -e app/adapters/fakes" in wf
    assert "azure/login" in wf and "vars.AZURE_CLIENT_ID" in wf
    assert "secrets." not in wf and "password" not in wf.lower()  # no stored credential


def test_the_script_can_use_an_image_built_elsewhere_and_checks_that_it_exists() -> None:
    script = (DEPLOY / "deploy.sh").read_text(encoding="utf-8")
    assert "SKIP_BUILD:-0" in script and "az acr repository show" in script


def test_the_default_controller_is_the_only_ingress_and_runs_one_pod_with_the_dns_label() -> None:
    script = (DEPLOY / "deploy.sh").read_text(encoding="utf-8")
    assert "patch nginxingresscontroller default" in script and '"minReplicas\\":1' in script
    assert "azure-dns-label-name" in script and "$INGRESS_DNS_LABEL" in script
    kinds = [d["kind"] for docs in render().values() for d in docs]
    assert "NginxIngressController" not in kinds  # a second controller does not fit the single node
    assert "delete nginxingresscontroller file-service --ignore-not-found" in script  # cleans up the earlier version


def test_live_tests_are_never_collected_by_the_normal_run_and_skip_without_a_deployment() -> None:
    root = DEPLOY.parent
    cfg = (root / "pyproject.toml").read_text(encoding="utf-8")
    assert 'testpaths = ["tests"]' in cfg
    env = {k: v for k, v in os.environ.items() if k not in ("LIVE_BASE_URL",)}
    out = subprocess.run(
        [sys.executable, "-m", "pytest", "livetests", "-q", "-p", "no:cacheprovider"],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=root,
        env=env,
    )
    assert out.returncode == 0, out.stdout[-400:]
    assert set(out.stdout.split("[")[0].strip()) == {"s"}, out.stdout[-400:]  # every test skipped, none ran


def test_the_rollback_switch_is_in_the_config_map_and_documented() -> None:
    cfg = (DEPLOY / "k8s" / "20-config.yaml").read_text(encoding="utf-8")
    assert 'UPLOADS_ENABLED: "true"' in cfg  # on by default; turning it off is a deliberate act
    doc = (DEPLOY.parent / "docs" / "pilot-launch.md").read_text(encoding="utf-8")
    for needle in ("UPLOADS_ENABLED", "UPLOADS_DISABLED", "stay blocked", "Exit criteria", "Real Knox adapter"):
        assert needle in doc, needle
