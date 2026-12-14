using './main.bicep'

// Example values for a dev environment. Copy and adjust. The database password is read from an environment variable
// at deploy time (export POSTGRES_ADMIN_PASSWORD from your secret store); it is never written in this file.
//   az deployment group create -g rg-abrhil-dev --parameters infra/dev.bicepparam
param environmentName = 'dev'
param alertEmail = 'devops@example.com' // placeholder: put the real address before deploying alerts
param defenderMonthlyCapGb = 100
param monthlyBudgetAmount = 100
param postgresAdminPassword = readEnvironmentVariable('POSTGRES_ADMIN_PASSWORD', '')

// Decision D2: the scan results go to the workspace created in the Defender spike.
param logWorkspaceName = 'File-Service-Logs'
param logWorkspaceResourceGroup = 'rg-abrhil-spike'
