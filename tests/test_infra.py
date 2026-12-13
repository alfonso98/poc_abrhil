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


def test_the_service_can_read_the_scan_log_but_not_write_to_it() -> None:
    reader = _block(BICEP, "resource logReaderAssignment")
    assert "scope: logs" in reader  # the workspace only, not the resource group
    assert "73c42c96-874c-492b-b04d-ab87d138a893" in reader  # built-in Log Analytics Reader
    assert "identity.properties.principalId" in reader
    # no write-capable Log Analytics or Monitoring role is given to anyone
    for role in (
        "92aaf0da-9dab-42b6-94a3-d43ce8d16293",
        "749f88d5-cbae-40b8-bcfc-e573ddc772fa",
    ):  # Log Analytics Contributor, Monitoring Contributor
        assert role not in BICEP


def test_log_retention_is_90_days_by_default_and_the_workspace_uses_it() -> None:
    assert re.search(r"param logRetentionDays int = 90", BICEP)
    assert "retentionInDays: logRetentionDays" in _block(BICEP, "resource logs ")
