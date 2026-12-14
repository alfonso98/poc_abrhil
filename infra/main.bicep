// Abrhil file service: Azure infrastructure (story 06).
//
// One resource group per environment. Creates the private quarantine storage account with Defender for Storage
// malware scanning (per-account plan, monthly cap), the identity the service runs as (AKS Workload Identity) with
// a custom role that CANNOT write blob index tags, Log Analytics for scan results, PostgreSQL, a cost budget and
// built-in policy guardrails. Story 15 adds the minimum-cost AKS cluster, its network and the container registry, and
// uses an EXISTING Log Analytics workspace (decision D2) instead of creating one.
//
// NOT compiled or deployed from the development sandbox. Before the first real deployment run:
//   az bicep build --file infra/main.bicep
//   az deployment group what-if -g <rg> -f infra/main.bicep -p infra/dev.bicepparam
// See infra/README.md.

targetScope = 'resourceGroup'

@description('Short name used to build resource names.')
param namePrefix string = 'abrhil'

@allowed(['dev', 'staging', 'prod'])
param environmentName string

param location string = resourceGroup().location

@description('Private container that receives every upload until its scan result says it is clean.')
param quarantineContainerName string = 'quarantine'

@description('Defender for Storage malware scanning cap per month, in GB. When it is reached files stay unscanned (the service shows them as SCAN_REVIEW_REQUIRED).')
@minValue(1)
param defenderMonthlyCapGb int = 500

@description('Mailbox for budget alerts.')
param alertEmail string

@description('Object id of the identity Defender uses to write scan tags. Empty keeps the forged-tag alert off (calibrate first, see docs/runbook.md).')
param scannerObjectId string = ''

@description('Size of the single AKS node. B2s is not offered to this subscription in eastus (first deployment failed), so the default is D2as_v4 (2 vCPU, 8 GB), the cheapest general-purpose size in the allowed list.')
param aksNodeVmSize string = 'Standard_D2as_v4'
@minValue(1)
@maxValue(5)
@description('Node count. 1 keeps the cost minimum and means no high availability: a node restart is a short outage.')
param aksNodeCount int = 1

@description('Kubernetes namespace and service account the service runs as.')
param aksNamespace string = 'file-service'
param serviceAccountName string = 'file-service'

@description('Extra subnets (resource ids) allowed to reach the storage account. The AKS subnet created here is always allowed.')
param allowedSubnetIds array = []

@description('Address space of the virtual network created for AKS.')
param vnetAddressPrefix string = '10.20.0.0/16'
param aksSubnetPrefix string = '10.20.0.0/22'

@description('Existing Log Analytics workspace that receives the scan results (decision D2: File-Service-Logs, created in the Defender spike). Its retention is managed there, not here.')
param logWorkspaceName string = 'File-Service-Logs'
@description('Resource group of that workspace.')
param logWorkspaceResourceGroup string = 'rg-abrhil-spike'

@description('Public network access to the storage endpoint. Disabled needs private endpoints, which this template does not create. Confirm with Microsoft that malware scanning still works with your choice before going to production.')
@allowed(['Enabled', 'Disabled'])
param storagePublicNetworkAccess string = 'Enabled'

@allowed(['Standard_LRS', 'Standard_ZRS', 'Standard_GRS'])
param storageSku string = 'Standard_ZRS'

@description('Region of the PostgreSQL server. Defaults to the resource group region. Set it when the subscription cannot create PostgreSQL there (a different region adds latency and cross-region traffic cost).')
param postgresLocation string = location

@description('PostgreSQL major version. The service is tested on 17 (CI) and 16 (development).')
@allowed(['16', '17'])
param postgresVersion string = '17'

param postgresAdminLogin string = 'filesadmin'

@secure()
@description('Initial administrator password. Supply it from the secret store at deploy time. Never commit it.')
param postgresAdminPassword string

@description('Cheapest tier: Burstable B1ms (1 vCPU, 2 GB). Raise it for the real pilot if the database is slow.')
param postgresSkuName string = 'Standard_B1ms'
@allowed(['Burstable', 'GeneralPurpose', 'MemoryOptimized'])
param postgresSkuTier string = 'Burstable'

@description('Lets Azure services (the AKS nodes) reach the public PostgreSQL endpoint, through the "0.0.0.0" firewall rule. Connections still need TLS and the password, but any Azure customer can try to connect. Move to a delegated subnet (below) before real data.')
param postgresAllowAzureServices bool = true

@description('Delegated subnet for private PostgreSQL access. Empty means the public endpoint, with no firewall rule open until infra adds one.')
param postgresDelegatedSubnetId string = ''
@description('Private DNS zone for the delegated subnet. Required when the subnet is set.')
param postgresPrivateDnsZoneId string = ''

@description('Monthly budget for the resource group in the billing currency.')
param monthlyBudgetAmount int = 300
param budgetStartDate string = utcNow('yyyy-MM-01')

@allowed(['Audit', 'Deny'])
@description('Start with Audit, move to Deny once the compliance report is clean.')
param policyEffect string = 'Audit'

var suffix = uniqueString(resourceGroup().id)
var storageAccountName = toLower(take('st${namePrefix}${environmentName}${suffix}', 24))
var usePrivatePostgres = !empty(postgresDelegatedSubnetId)
var aksName = 'aks-${namePrefix}-${environmentName}'
var acrName = toLower(take('acr${namePrefix}${environmentName}${suffix}', 50))
var logWorkspaceResourceId = resourceId(logWorkspaceResourceGroup, 'Microsoft.OperationalInsights/workspaces', logWorkspaceName)
var acrPullRoleId = '7f951dda-4ed3-4680-a7ca-43fe172d538d' // built-in AcrPull

// ---------------------------------------------------------------------------------------------------------------
// Network for AKS. The subnet has the Microsoft.Storage service endpoint, so the storage account (default Deny) can
// allow exactly this subnet and nothing else from the internet.
// ---------------------------------------------------------------------------------------------------------------
resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: 'vnet-${namePrefix}-${environmentName}'
  location: location
  properties: {
    addressSpace: { addressPrefixes: [vnetAddressPrefix] }
    subnets: [
      {
        name: 'aks'
        properties: {
          addressPrefix: aksSubnetPrefix
          serviceEndpoints: [{ service: 'Microsoft.Storage' }]
        }
      }
    ]
  }
}

var aksSubnetId = '${vnet.id}/subnets/aks'

// ---------------------------------------------------------------------------------------------------------------
// Storage: private quarantine container. No account keys, no anonymous access, TLS 1.2, soft delete and versioning
// off (an infected blob must not survive in a hidden version or a recycle bin).
// ---------------------------------------------------------------------------------------------------------------
resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageAccountName
  location: location
  kind: 'StorageV2'
  sku: { name: storageSku }
  properties: {
    isHnsEnabled: false
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    publicNetworkAccess: storagePublicNetworkAccess
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'AzureServices'
      virtualNetworkRules: [for id in concat([aksSubnetId], allowedSubnetIds): { id: id, action: 'Allow' }]
    }
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: storage
  name: 'default'
  properties: {
    deleteRetentionPolicy: { enabled: false }
    containerDeleteRetentionPolicy: { enabled: false }
    isVersioningEnabled: false
  }
}

resource quarantine 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: quarantineContainerName
  properties: { publicAccess: 'None' }
}

// ---------------------------------------------------------------------------------------------------------------
// Log Analytics: the existing workspace gets every scan result (second evidence source for CLEAN, see decision log)
// and blob write logs. It is not created or changed here, so its 90-day retention stays as it was set.
// ---------------------------------------------------------------------------------------------------------------
resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: logWorkspaceName
  scope: resourceGroup(logWorkspaceResourceGroup)
}

// ---------------------------------------------------------------------------------------------------------------
// Defender for Storage: per-account plan (overrides the subscription setting), malware scanning on upload with a
// monthly cap, sensitive data discovery off.
// ---------------------------------------------------------------------------------------------------------------
resource defender 'Microsoft.Security/defenderForStorageSettings@2022-12-01-preview' = {
  name: 'current'
  scope: storage
  properties: {
    isEnabled: true
    overrideSubscriptionLevelSettings: true
    malwareScanning: {
      onUpload: {
        isEnabled: true
        capGBPerMonth: defenderMonthlyCapGb
      }
    }
    sensitiveDataDiscovery: { isEnabled: false }
  }
}

// Scan results into Log Analytics: diagnostic setting on the Defender settings resource, category ScanResults
// (table StorageMalwareScanningResults).
resource scanResultsDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'scan-results-to-log-analytics'
  scope: defender
  properties: {
    workspaceId: logWorkspaceResourceId
    logs: [
      { category: 'ScanResults', enabled: true }
    ]
  }
}

// Blob read/write/delete logs: shows who wrote or changed blobs and blob index tags (tag tampering evidence).
resource blobDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'blob-activity-to-log-analytics'
  scope: blobService
  properties: {
    workspaceId: logWorkspaceResourceId
    logs: [
      { category: 'StorageRead', enabled: true }
      { category: 'StorageWrite', enabled: true }
      { category: 'StorageDelete', enabled: true }
    ]
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Identity of the service: user-assigned managed identity, trusted by the AKS service account (Workload Identity).
// ---------------------------------------------------------------------------------------------------------------
resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-${namePrefix}-file-service-${environmentName}'
  location: location
}

resource federation 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials@2023-01-31' = {
  parent: identity
  name: 'aks-${aksNamespace}-${serviceAccountName}'
  properties: {
    issuer: aks.properties.oidcIssuerProfile.issuerURL
    subject: 'system:serviceaccount:${aksNamespace}:${serviceAccountName}'
    audiences: ['api://AzureADTokenExchange']
  }
}

// Custom role: read, write and delete blobs, and READ blob index tags. There is deliberately no tags/write: whoever
// can write tags can forge a "No threats found" verdict (confirmed in the Defender spike). Defender itself writes the
// verdict tags with its own identity. Built-in Storage Blob Data Contributor includes tags/write, so it must not be used.
resource blobRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'abrhil-file-service-blob-no-tag-write')
  properties: {
    roleName: 'Abrhil File Service Blob (no tag write) ${environmentName}'
    description: 'Read, write and delete blobs and read blob index tags. Cannot write tags.'
    type: 'CustomRole'
    permissions: [
      {
        actions: []
        notActions: []
        dataActions: [
          'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read'
          'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write'
          'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete'
          'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/tags/read'
        ]
        notDataActions: []
      }
    ]
    assignableScopes: [resourceGroup().id]
  }
}

resource blobRoleAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, identity.id, blobRole.id)
  scope: storage
  properties: {
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: blobRole.id
  }
}

// The service reads Defender's scan log to confirm a clean tag (the tags can be forged by anyone with tag-write, the log
// cannot). Built-in "Log Analytics Reader" on the workspace only: read, no write, no other resource.
module logReader 'modules/log-reader.bicep' = {
  name: 'log-reader-${environmentName}'
  scope: resourceGroup(logWorkspaceResourceGroup)
  params: {
    workspaceName: logWorkspaceName
    principalId: identity.properties.principalId
  }
}

// ---------------------------------------------------------------------------------------------------------------
// PostgreSQL (flexible server). Private when a delegated subnet is given.
// ---------------------------------------------------------------------------------------------------------------
resource postgres 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' = {
  name: 'psql-${namePrefix}-${environmentName}-${suffix}'
  location: postgresLocation
  sku: { name: postgresSkuName, tier: postgresSkuTier }
  properties: {
    version: postgresVersion
    administratorLogin: postgresAdminLogin
    administratorLoginPassword: postgresAdminPassword
    storage: { storageSizeGB: 32, autoGrow: 'Enabled' }
    backup: { backupRetentionDays: 7, geoRedundantBackup: 'Disabled' }
    highAvailability: { mode: 'Disabled' }
    network: usePrivatePostgres
      ? {
          delegatedSubnetResourceId: postgresDelegatedSubnetId
          privateDnsZoneArmResourceId: postgresPrivateDnsZoneId
          publicNetworkAccess: 'Disabled'
        }
      : { publicNetworkAccess: 'Enabled' }
  }
}

resource filesDatabase 'Microsoft.DBforPostgreSQL/flexibleServers/databases@2024-08-01' = {
  parent: postgres
  name: 'files'
  properties: { charset: 'UTF8', collation: 'en_US.utf8' }
}

// "0.0.0.0 - 0.0.0.0" is Azure's name for "allow Azure services". Only for the public endpoint.
resource allowAzureServices 'Microsoft.DBforPostgreSQL/flexibleServers/firewallRules@2024-08-01' = if (postgresAllowAzureServices && !usePrivatePostgres) {
  parent: postgres
  name: 'AllowAzureServices'
  properties: { startIpAddress: '0.0.0.0', endIpAddress: '0.0.0.0' }
}

// ---------------------------------------------------------------------------------------------------------------
// Container registry and AKS (story 15). Minimum cost: Basic registry, Free control plane tier, one small node.
// ---------------------------------------------------------------------------------------------------------------
resource acr 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: acrName
  location: location
  sku: { name: 'Basic' }
  properties: {
    adminUserEnabled: false // anonymous pull is off by default and this API version has no setting for it
  }
}

resource aks 'Microsoft.ContainerService/managedClusters@2024-09-01' = {
  name: aksName
  location: location
  sku: { name: 'Base', tier: 'Free' }
  identity: { type: 'SystemAssigned' }
  properties: {
    dnsPrefix: aksName
    agentPoolProfiles: [
      {
        name: 'system'
        mode: 'System'
        count: aksNodeCount
        vmSize: aksNodeVmSize
        osType: 'Linux'
        enableAutoScaling: false
        vnetSubnetID: aksSubnetId
      }
    ]
    networkProfile: {
      networkPlugin: 'azure'
      networkPluginMode: 'overlay'
      serviceCidr: '10.100.0.0/16'
      dnsServiceIP: '10.100.0.10'
    }
    // Workload Identity: pods sign in to Azure with a federated token, no secrets in the cluster.
    oidcIssuerProfile: { enabled: true }
    securityProfile: { workloadIdentity: { enabled: true } }
    // Managed NGINX ingress (the "app routing" add-on): gives the service a public address with no extra install.
    ingressProfile: { webAppRouting: { enabled: true } }
    // Container Insights: stdout of every pod goes to the workspace (ContainerLogV2). The alerts read it from there.
    addonProfiles: {
      omsagent: {
        enabled: true
        config: { logAnalyticsWorkspaceResourceID: logs.id, useAADAuth: 'true' }
      }
    }
    disableLocalAccounts: false
  }
}

// Alerts and their action group, in the workspace's resource group.
module monitoring 'modules/monitoring.bicep' = {
  name: 'monitoring-${environmentName}'
  scope: resourceGroup(logWorkspaceResourceGroup)
  params: {
    workspaceName: logWorkspaceName
    location: location
    alertEmail: alertEmail
    defenderMonthlyCapGb: defenderMonthlyCapGb
    scannerObjectId: scannerObjectId
    namePrefix: namePrefix
    environmentName: environmentName
  }
}

// The nodes may pull images from this registry and nothing else (AcrPull).
resource acrPull 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(acr.id, aks.id, acrPullRoleId)
  scope: acr
  properties: {
    principalId: aks.properties.identityProfile.kubeletidentity.objectId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', acrPullRoleId)
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Cost guard and policy guardrails.
// ---------------------------------------------------------------------------------------------------------------
resource budget 'Microsoft.Consumption/budgets@2023-05-01' = {
  name: 'budget-${namePrefix}-${environmentName}'
  properties: {
    category: 'Cost'
    amount: monthlyBudgetAmount
    timeGrain: 'Monthly'
    timePeriod: { startDate: budgetStartDate }
    notifications: {
      actual80: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 80
        thresholdType: 'Actual'
        contactEmails: [alertEmail]
      }
      forecast100: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 100
        thresholdType: 'Forecasted'
        contactEmails: [alertEmail]
      }
    }
  }
}

// Built-in policy ids, checked against the Azure policy repository:
//   404c3081-...  Secure transfer to storage accounts should be enabled
//   8c6a50c6-...  Storage accounts should prevent shared key access
//   640d2586-...  Microsoft Defender for Storage should be enabled
var policyDefinitionIds = {
  secureTransfer: '404c3081-a854-4457-ae30-26a93ef643f9'
  noSharedKey: '8c6a50c6-9ffd-4ae7-986f-5fa6111f9a54'
  defenderForStorage: '640d2586-54d2-465f-877f-9ffc1d2109f4'
}

resource secureTransferPolicy 'Microsoft.Authorization/policyAssignments@2024-04-01' = {
  name: 'abrhil-${environmentName}-secure-transfer'
  properties: {
    displayName: 'Storage: secure transfer required'
    policyDefinitionId: tenantResourceId('Microsoft.Authorization/policyDefinitions', policyDefinitionIds.secureTransfer)
    parameters: { effect: { value: policyEffect } }
  }
}

resource noSharedKeyPolicy 'Microsoft.Authorization/policyAssignments@2024-04-01' = {
  name: 'abrhil-${environmentName}-no-shared-key'
  properties: {
    displayName: 'Storage: prevent shared key access'
    policyDefinitionId: tenantResourceId('Microsoft.Authorization/policyDefinitions', policyDefinitionIds.noSharedKey)
    parameters: { effect: { value: policyEffect } }
  }
}

resource defenderPolicy 'Microsoft.Authorization/policyAssignments@2024-04-01' = {
  name: 'abrhil-${environmentName}-defender-storage'
  properties: {
    displayName: 'Storage: Defender for Storage enabled'
    policyDefinitionId: tenantResourceId('Microsoft.Authorization/policyDefinitions', policyDefinitionIds.defenderForStorage)
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Outputs: names and ids only, never secrets.
// ---------------------------------------------------------------------------------------------------------------
output storageAccountName string = storage.name
output blobEndpoint string = storage.properties.primaryEndpoints.blob
output quarantineContainer string = quarantine.name
output identityClientId string = identity.properties.clientId
output identityPrincipalId string = identity.properties.principalId
output logAnalyticsWorkspaceId string = logWorkspaceResourceId
// the id the service needs in SCAN_LOG_WORKSPACE_ID (a GUID, not the resource id)
output logAnalyticsCustomerId string = logs.properties.customerId
output postgresHost string = postgres.properties.fullyQualifiedDomainName
output aksName string = aks.name
output aksOidcIssuerUrl string = aks.properties.oidcIssuerProfile.issuerURL
output acrName string = acr.name
output acrLoginServer string = acr.properties.loginServer
output postgresAdminLogin string = postgresAdminLogin
