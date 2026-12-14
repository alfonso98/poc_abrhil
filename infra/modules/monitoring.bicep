// Alerts for the file service (story 16). Lives in the workspace's resource group (a module, like log-reader).
// Every query is the .kql file next to the docs, so what the runbook says is what runs.

targetScope = 'resourceGroup'

param workspaceName string
param location string
param alertEmail string
param defenderMonthlyCapGb int
@description('Object id of the identity Defender uses to write scan tags. Empty keeps the forged-tag alert off.')
param scannerObjectId string = ''
param namePrefix string = 'abrhil'
param environmentName string

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource actionGroup 'Microsoft.Insights/actionGroups@2023-01-01' = {
  name: 'ag-${namePrefix}-files-${environmentName}'
  location: 'global'
  properties: {
    groupShortName: 'abrhil-files'
    enabled: true
    emailReceivers: [
      { name: 'owner', emailAddress: alertEmail, useCommonAlertSchema: true }
    ]
  }
}

var rules = [
  {
    key: 'reconcile-silent'
    title: 'Reconcile job is silent'
    severity: 2
    window: 'PT15M'
    query: loadTextContent('../queries/reconcile-silent.kql')
    enabled: true
  }
  {
    key: 'reconcile-errors'
    title: 'Reconcile job reported errors'
    severity: 2
    window: 'PT15M'
    query: loadTextContent('../queries/reconcile-errors.kql')
    enabled: true
  }
  {
    key: 'overdue-pending'
    title: 'A file waits too long for its scan verdict'
    severity: 2
    window: 'PT15M'
    query: loadTextContent('../queries/overdue-pending.kql')
    enabled: true
  }
  {
    key: 'no-verdicts'
    title: 'Files are waiting and no verdict was produced for 30 minutes'
    severity: 2
    window: 'PT30M'
    query: loadTextContent('../queries/no-verdicts.kql')
    enabled: true
  }
  {
    key: 'incident'
    title: 'Security incident recorded by the file service'
    severity: 1
    window: 'PT5M'
    query: loadTextContent('../queries/incident.kql')
    enabled: true
  }
  {
    key: 'scan-cap'
    title: 'Defender scan cap above 75 percent'
    severity: 3
    window: 'P1D'
    query: replace(loadTextContent('../queries/scan-cap.kql'), '__CAP_GB__', string(defenderMonthlyCapGb))
    enabled: true
  }
  {
    key: 'forged-tags'
    title: 'Blob tags written by an identity other than Defender'
    severity: 1
    window: 'PT15M'
    query: replace(loadTextContent('../queries/forged-tags.kql'), '__SCANNER_OBJECT_ID__', scannerObjectId)
    enabled: !empty(scannerObjectId)
  }
]

resource alertRules 'Microsoft.Insights/scheduledQueryRules@2022-06-15' = [
  for rule in rules: {
    name: 'alert-${namePrefix}-files-${rule.key}-${environmentName}'
    location: location
    properties: {
      displayName: '${rule.title} (${environmentName})'
      description: 'See docs/runbook.md, section "${rule.key}".'
      severity: rule.severity
      enabled: rule.enabled
      scopes: [logs.id]
      evaluationFrequency: 'PT5M'
      windowSize: rule.window
      criteria: {
        allOf: [
          {
            query: rule.query
            timeAggregation: 'Count'
            operator: 'GreaterThan'
            threshold: 0
            failingPeriods: { numberOfEvaluationPeriods: 1, minFailingPeriodsToAlert: 1 }
          }
        ]
      }
      actions: { actionGroups: [actionGroup.id] }
      autoMitigate: true
    }
  }
]
