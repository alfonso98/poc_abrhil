# Azure infrastructure (story 06)

`main.bicep` creates, in one resource group per environment: the private quarantine storage account, Defender for
Storage malware scanning (per-account plan, monthly cap), Log Analytics with the scan results, the service identity
(Workload Identity) with a custom role, PostgreSQL, a cost budget and policy guardrails.

## Status: written, not yet compiled or deployed

The template was written without access to Azure or the Bicep compiler, so nobody has compiled it yet. Run these first
and fix what they report (API versions and a few property names are the likely candidates):

```bash
az bicep build --file infra/main.bicep
export POSTGRES_ADMIN_PASSWORD="<from the secret store>"
az deployment group what-if -g rg-abrhil-dev --parameters infra/dev.bicepparam
```

`tests/test_infra.py` checks the safety-critical settings as text on every CI run (no tag write in the role, no account
keys, no anonymous access, scan cap present, no secrets in the files). That guards against regressions; it is not a
substitute for the two commands above.

## What each part is for

| Piece | Why |
| --- | --- |
| Storage account, container `quarantine` | Every upload lands here first. No account keys (`allowSharedKeyAccess: false`), no anonymous access, TLS 1.2, network default `Deny`. Soft delete and versioning are off so an infected blob cannot survive in a hidden version. |
| Defender for Storage `defenderForStorageSettings` | Scan on upload, per-account plan (`overrideSubscriptionLevelSettings`), monthly cap `defenderMonthlyCapGb`. When the cap is reached files stay unscanned and the service shows `SCAN_REVIEW_REQUIRED`. |
| Diagnostic setting `ScanResults` | Sends every scan result to Log Analytics (table `StorageMalwareScanningResults`). Second evidence source for `CLEAN` (decision pending, see the decision log). |
| Diagnostic setting on blob service | Read, write and delete logs: shows who wrote or changed blobs and tags. |
| Managed identity + federated credential | The pod's Kubernetes service account `<namespace>/<serviceAccount>` becomes this Azure identity. No secrets in the cluster. |
| Custom role (no tag write) | Read, write, delete blobs and **read** index tags. Built-in *Storage Blob Data Contributor* can write tags, which lets its holder forge a clean verdict (confirmed in the spike), so it is not used. Assigned at the storage account only. |
| PostgreSQL flexible server | Database `files`. Private when `postgresDelegatedSubnetId` is given. The API role is created and granted by the migrate job (`APP_DB_ROLE`). |
| Budget | Alerts at 80% actual and 100% forecast. A cost proxy for the Defender cap, because there is no direct "cap reached" alert. |
| Policy assignments | Audit (or Deny) for secure transfer, no shared key, Defender for Storage enabled. Only policy ids that were checked against the Azure policy repository are used. |

## What infra still has to decide or provide

- AKS cluster, container registry, namespace and service account (`aksOidcIssuerUrl`, `aksNamespace`, `serviceAccountName`).
- Network: subnets for `allowedSubnetIds` (with the `Microsoft.Storage` service endpoint), PostgreSQL delegated subnet and
  private DNS zone. With `storagePublicNetworkAccess = Disabled` private endpoints are needed, and it must be confirmed that
  Defender malware scanning still works with that network setup (not verified).
- Where the PostgreSQL admin password lives (Key Vault) and rotation.
- The two policies not included (public network access, blob public access) because their ids were not confirmed.
- RBAC for the people who deploy: Contributor plus permission to create role definitions and assignments on the resource group.

## Config the service needs from the outputs

`STORAGE_ADAPTER=azure`, `AZURE_STORAGE_ACCOUNT_URL=<blobEndpoint>`, `AZURE_STORAGE_CONTAINER=<quarantineContainer>`,
`AZURE_CLIENT_ID=<identityClientId>`, `DATABASE_URL` for the PostgreSQL host.

## Scan log access

The service identity gets the built-in `Log Analytics Reader` role on the workspace (read only) so it can confirm a clean tag
against Defender's scan log. Retention is `logRetentionDays` (default 90). After deploying, set the service's
`SCAN_LOG_WORKSPACE_ID` to the output `logAnalyticsCustomerId`.
