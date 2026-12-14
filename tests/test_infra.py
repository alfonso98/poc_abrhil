"""Static checks on the Azure templates (story 06). They cannot deploy anything; they stop safety regressions."""

import re
from pathlib import Path

INFRA = Path(__file__).parents[1] / "infra"
BICEP = (INFRA / "main.bicep").read_text(encoding="utf-8")
PARAMS = (INFRA / "dev.bicepparam").read_text(encoding="utf-8")


def _block(text: str, start: str) -> str:
    """The text of the resource whose declaration contains `start`, up to the next top-level resource or output."""
    i = text.index(start)
    nxt = [m.start() for m in re.finditer(r"^(resource|output|var|param)\b", text[i + 1 :], re.M)]
    return text[i : i + 1 + (nxt[0] if nxt else len(text))]


def test_role_can_read_tags_but_never_write_them() -> None:
    role = _block(BICEP, "resource blobRole")
    actions = re.findall(r"'(Microsoft\.Storage/[^']+)'", role)
    assert "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/tags/read" in actions
    assert not [a for a in actions if "tags/write" in a or a.endswith("*") or "/add/" in a or "/move/" in a]
    assert "*" not in role.replace("// ", "")  # no wildcard action at all


def test_built_in_blob_contributor_is_never_assigned() -> None:
    for text in (BICEP, PARAMS):
        assert "ba92f5b4-2d11-453d-a403-e96b0029c9fe" not in text  # Storage Blob Data Contributor
        assert "b7e6dc6d-f1e8-4753-8033-0f276bb0955b" not in text  # Storage Blob Data Owner


def test_role_is_assigned_to_the_service_identity_on_the_storage_account_only() -> None:
    assignment = _block(BICEP, "resource blobRoleAssignment")
    assert "scope: storage" in assignment
    assert "identity.properties.principalId" in assignment
    assert "roleDefinitionId: blobRole.id" in assignment


def test_storage_has_no_keys_no_anonymous_access_and_a_private_container() -> None:
    storage = _block(BICEP, "resource storage ")
    assert "allowSharedKeyAccess: false" in storage
    assert "allowBlobPublicAccess: false" in storage
    assert "minimumTlsVersion: 'TLS1_2'" in storage
    assert "defaultAction: 'Deny'" in storage
    assert "publicAccess: 'None'" in _block(BICEP, "resource quarantine")


def test_soft_delete_and_versioning_are_off() -> None:
    blob = _block(BICEP, "resource blobService")
    assert "deleteRetentionPolicy: { enabled: false }" in blob
    assert "isVersioningEnabled: false" in blob


def test_defender_scans_on_upload_with_a_monthly_cap() -> None:
    d = _block(BICEP, "resource defender ")
    assert "isEnabled: true" in d and "overrideSubscriptionLevelSettings: true" in d
    assert "capGBPerMonth: defenderMonthlyCapGb" in d
    assert re.search(r"@minValue\(1\)\s*\nparam defenderMonthlyCapGb int", BICEP)  # a cap of 0 or less is refused
    assert "category: 'ScanResults'" in _block(BICEP, "resource scanResultsDiagnostics")


def test_no_secret_is_written_into_the_repository() -> None:
    assert re.search(r"@secure\(\)\s*\n(@description\([^\n]*\)\s*\n)?param postgresAdminPassword string\s*\n", BICEP)
    assert "param postgresAdminPassword string =" not in BICEP  # no default value
    assert not re.search(r"password\s*=\s*'[^']+'", PARAMS, re.I)
    for text in (BICEP, PARAMS):
        assert "AccountKey" not in text and "sig=" not in text and "client_secret" not in text.lower()
    outputs = BICEP[BICEP.index("output storageAccountName") :]
    assert "listKeys" not in BICEP and "assword" not in outputs


def test_workload_identity_is_bound_to_one_service_account() -> None:
    fed = _block(BICEP, "resource federation")
    assert "system:serviceaccount:${aksNamespace}:${serviceAccountName}" in fed
    assert "api://AzureADTokenExchange" in fed


def test_no_write_capable_log_or_monitoring_role_is_given_to_anyone() -> None:
    module = (INFRA / "modules" / "log-reader.bicep").read_text(encoding="utf-8")
    for role in (
        "92aaf0da-9dab-42b6-94a3-d43ce8d16293",
        "749f88d5-cbae-40b8-bcfc-e573ddc772fa",
    ):  # Log Analytics Contributor, Monitoring Contributor
        assert role not in BICEP and role not in module


def test_the_service_uses_the_existing_workspace_and_does_not_change_its_retention() -> None:
    logs = _block(BICEP, "resource logs ")
    assert "existing" in logs and "retentionInDays" not in logs
    assert "param logWorkspaceName string = 'File-Service-Logs'" in BICEP  # decision D2
    assert "logRetentionDays" not in BICEP


def test_the_log_reader_role_is_given_by_a_module_on_the_workspace_only() -> None:
    assert "module logReader 'modules/log-reader.bicep'" in BICEP
    module = (INFRA / "modules" / "log-reader.bicep").read_text(encoding="utf-8")
    assert "scope: logs" in module and "73c42c96-874c-492b-b04d-ab87d138a893" in module
    assert "92aaf0da-9dab-42b6-94a3-d43ce8d16293" not in module


def test_aks_is_minimum_cost_and_uses_workload_identity() -> None:
    aks = _block(BICEP, "resource aks ")
    assert "tier: 'Free'" in aks
    assert "enableAutoScaling: false" in aks
    assert "oidcIssuerProfile: { enabled: true }" in aks
    assert "workloadIdentity: { enabled: true }" in aks
    assert re.search(r"param aksNodeCount int = 1\b", BICEP)
    assert "param aksNodeVmSize string = 'Standard_D2as_v4'" in BICEP  # B2s is not offered to this subscription
    assert "issuer: aks.properties.oidcIssuerProfile.issuerURL" in _block(BICEP, "resource federation")


def test_the_registry_has_no_admin_user_and_the_nodes_may_only_pull() -> None:
    acr = _block(BICEP, "resource acr ")
    assert "adminUserEnabled: false" in acr and "anonymousPullEnabled: true" not in acr and "name: 'Basic'" in acr
    pull = _block(BICEP, "resource acrPull")
    assert "scope: acr" in pull and "7f951dda-4ed3-4680-a7ca-43fe172d538d" in BICEP  # AcrPull
    assert "8311e382-0749-4cb8-b61a-304f252e45ec" not in BICEP  # AcrPush
    assert "b24988ac-6180-42a0-ab88-20f7382dd24c" not in BICEP  # Contributor


def test_storage_allows_the_aks_subnet_and_stays_closed_to_everyone_else() -> None:
    storage = _block(BICEP, "resource storage ")
    assert "concat([aksSubnetId], allowedSubnetIds)" in storage and "defaultAction: 'Deny'" in storage
    assert "Microsoft.Storage" in _block(BICEP, "resource vnet")  # the service endpoint


def test_postgres_defaults_to_the_cheapest_tier_without_high_availability() -> None:
    assert "param postgresSkuName string = 'Standard_B1ms'" in BICEP
    assert "param postgresSkuTier string = 'Burstable'" in BICEP
    pg = _block(BICEP, "resource postgres ")
    assert "highAvailability: { mode: 'Disabled' }" in pg and "geoRedundantBackup: 'Disabled'" in pg
    firewall = _block(BICEP, "resource allowAzureServices")
    assert "startIpAddress: '0.0.0.0', endIpAddress: '0.0.0.0'" in firewall  # never a wide-open range
    assert "255.255.255.255" not in BICEP


def test_postgres_region_and_version_can_be_set_without_touching_the_rest() -> None:
    pg = _block(BICEP, "resource postgres ")
    assert "location: postgresLocation" in pg and "version: postgresVersion" in pg
    assert "param postgresLocation string = location" in BICEP
    assert "@allowed(['16', '17'])" in BICEP


# ------------------------------------------------------------------------------------------------ story 16 alerts
MONITORING = (INFRA / "modules" / "monitoring.bicep").read_text(encoding="utf-8")
ALERTS = (
    "reconcile-silent",
    "reconcile-errors",
    "overdue-pending",
    "no-verdicts",
    "incident",
    "scan-cap",
    "forged-tags",
)


def test_every_alert_has_a_query_file_a_rule_and_a_runbook_section() -> None:
    runbook = (INFRA.parent / "docs" / "runbook.md").read_text(encoding="utf-8")
    for key in ALERTS:
        assert (INFRA / "queries" / f"{key}.kql").is_file(), key
        assert f"queries/{key}.kql" in MONITORING, key
        assert f"key: '{key}'" in MONITORING, key
        assert f"### {key}" in runbook, key  # the alert description points to this heading


def test_the_alerts_email_the_action_group_and_the_cap_alert_follows_the_cap_parameter() -> None:
    assert "emailAddress: alertEmail" in MONITORING and "actionGroups: [actionGroup.id]" in MONITORING
    assert "'__CAP_GB__', string(defenderMonthlyCapGb)" in MONITORING
    assert "module monitoring 'modules/monitoring.bicep'" in BICEP and "scannerObjectId: scannerObjectId" in BICEP


def test_the_forged_tag_alert_stays_off_until_the_scanner_identity_is_known() -> None:
    assert "enabled: !empty(scannerObjectId)" in MONITORING
    assert "param scannerObjectId string = ''" in BICEP


def test_container_logs_reach_the_workspace_without_account_keys() -> None:
    aks = _block(BICEP, "resource aks ")
    assert "omsagent" in aks and "useAADAuth: 'true'" in aks and "logAnalyticsWorkspaceResourceID: logs.id" in aks


def test_queries_read_only_this_service_and_never_print_request_content() -> None:
    for path in (INFRA / "queries").glob("*.kql"):
        text = path.read_text(encoding="utf-8")
        if path.stem in ("forged-tags",):
            continue  # storage logs, not our own
        assert 'PodNamespace == "file-service"' in text, path.name
        assert "original_name" not in text and "Authorization" not in text, path.name
