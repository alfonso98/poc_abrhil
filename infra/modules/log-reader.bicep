// Gives the service identity read access to ONE Log Analytics workspace (story 15).
// A module because the workspace may live in another resource group than the rest of the environment.

targetScope = 'resourceGroup'

param workspaceName string
param principalId string

var logAnalyticsReaderRoleId = '73c42c96-874c-492b-b04d-ab87d138a893' // built-in Log Analytics Reader (read only)

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

// The service reads Defender's scan log to confirm a clean tag (the tags can be forged by anyone with tag-write, the
// log cannot). Read only, on the workspace only, not on the resource group.
resource logReaderAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(logs.id, principalId, logAnalyticsReaderRoleId)
  scope: logs
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', logAnalyticsReaderRoleId)
  }
}
