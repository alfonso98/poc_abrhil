using './main.bicep'

// Example values for a dev environment. Copy and adjust. The database password is read from an environment variable
// at deploy time (export POSTGRES_ADMIN_PASSWORD from your secret store); it is never written in this file.
//   az deployment group create -g rg-abrhil-dev --parameters infra/dev.bicepparam
param environmentName = 'dev'
param alertEmail = 'devops@example.com'
param aksOidcIssuerUrl = 'https://oidc.prod-aks.azure.com/00000000-0000-0000-0000-000000000000/'
param defenderMonthlyCapGb = 100
param monthlyBudgetAmount = 100
param postgresAdminPassword = readEnvironmentVariable('POSTGRES_ADMIN_PASSWORD', '')
