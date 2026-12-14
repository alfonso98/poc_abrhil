# Azure infrastructure (story 06)

`main.bicep` creates, in one resource group per environment: the private quarantine storage account, Defender for
Storage malware scanning (per-account plan, monthly cap), Log Analytics with the scan results, the service identity
(Workload Identity) with a custom role, PostgreSQL, a cost budget and policy guardrails.

## Status: written, not yet compiled or deployed (story 15 changes included)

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

## Story 15 additions (minimum cost, decisions D1 to D6)

| Piece | Choice | Cost note |
| --- | --- | --- |
| AKS | Free control plane tier, one `Standard_D2as_v4` node (B2s is not offered to this subscription), no autoscaling, OIDC issuer + Workload Identity + managed NGINX (app routing) | The node is the main running cost (about 2 vCPU / 8 GB). One node means a restart is a short outage. |
| Virtual network | `10.20.0.0/16` with an `aks` subnet and the `Microsoft.Storage` service endpoint; the storage account allows that subnet only | Free. |
| Container registry | Basic, no admin user, nodes get `AcrPull` only | Small fixed monthly fee. |
| PostgreSQL | Burstable `Standard_B1ms`, 32 GB, no HA, 7-day backup, public endpoint with the "allow Azure services" rule | Cheapest option. The rule lets any Azure customer try to connect (TLS and password still needed). Use `postgresDelegatedSubnetId` before real data. |
| Log Analytics | The EXISTING `File-Service-Logs` (in `rg-abrhil-spike`), read-only role given through `modules/log-reader.bicep` | Not created, so nothing new to pay for and its 90-day retention is untouched. |

Deleting `rg-abrhil-spike` later would remove the workspace this environment depends on. Move the workspace first.

## What infra still has to decide or provide

- A domain and a TLS certificate (decision D6: none for now, the address is `http://<label>.<region>.cloudapp.azure.com`).
- Network: PostgreSQL delegated subnet and private DNS zone (optional, stronger than the "allow Azure services" rule). With `storagePublicNetworkAccess = Disabled` private endpoints are needed, and it must be confirmed that
  Defender malware scanning still works with that network setup (not verified).
- Where the PostgreSQL admin password lives (Key Vault) and rotation. For now: Kubernetes Secrets created by `deploy/deploy.sh` (decision D4).
- The two policies not included (public network access, blob public access) because their ids were not confirmed.
- RBAC for the people who deploy: Contributor plus permission to create role definitions and assignments on the resource group.

## Config the service needs from the outputs

`deploy/deploy.sh` reads these outputs and fills the Kubernetes manifests: `STORAGE_ADAPTER=azure`,
`AZURE_STORAGE_ACCOUNT_URL=<blobEndpoint>`, `AZURE_STORAGE_CONTAINER=<quarantineContainer>`, the Workload Identity client id
`<identityClientId>`, `SCAN_LOG_WORKSPACE_ID=<logAnalyticsCustomerId>` and the PostgreSQL host `<postgresHost>`.

## Scan log access

The service identity gets the built-in `Log Analytics Reader` role on the workspace (read only) so it can confirm a clean tag
against Defender's scan log. The workspace and its retention (90 days) are managed outside this template.
