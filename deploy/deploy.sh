#!/usr/bin/env bash
# Deploys the file service to the AKS cluster created by infra/main.bicep (story 15).
#
# Run it from the repository root in Azure Cloud Shell (bash), signed in to the right subscription:
#   export RESOURCE_GROUP=rg-abrhil-dev
#   export POSTGRES_ADMIN_PASSWORD=...   # the one used for the Bicep deployment
#   export APP_DB_ROLE_PASSWORD=...      # a NEW password (16+ characters) for the API's own database role
#   export IDENTITY_JWT_SECRET=...       # 32+ characters; signs the simplified tokens until Knox exists
#   ./deploy/deploy.sh
#
# If the subscription refuses `az acr build` (TasksOperationsNotAllowed), build the image with the "Build image"
# GitHub workflow and run this with SKIP_BUILD=1 (and IMAGE_TAG=<tag> if it is not this commit's short hash).
#
# Secrets are read from the environment and written only into Kubernetes Secrets, through a temporary file that is
# removed on exit. They are never printed and never stored in this repository.
set -euo pipefail

: "${RESOURCE_GROUP:?set RESOURCE_GROUP (for example rg-abrhil-dev)}"
: "${POSTGRES_ADMIN_PASSWORD:?set POSTGRES_ADMIN_PASSWORD}"
: "${APP_DB_ROLE_PASSWORD:?set APP_DB_ROLE_PASSWORD}"
: "${IDENTITY_JWT_SECRET:?set IDENTITY_JWT_SECRET}"
DEPLOYMENT_NAME="${DEPLOYMENT_NAME:-main}"
APP_DB_ROLE="${APP_DB_ROLE:-file_service_app}"
DATABASE_NAME="${DATABASE_NAME:-files}"
TAG="${IMAGE_TAG:-$(git rev-parse --short HEAD)}"

if [ "${#APP_DB_ROLE_PASSWORD}" -lt 16 ]; then echo "APP_DB_ROLE_PASSWORD must be at least 16 characters." >&2; exit 1; fi
if [ "${#IDENTITY_JWT_SECRET}" -lt 32 ]; then echo "IDENTITY_JWT_SECRET must be at least 32 characters." >&2; exit 1; fi

out() { az deployment group show -g "$RESOURCE_GROUP" -n "$DEPLOYMENT_NAME" --query "properties.outputs.$1.value" -o tsv; }

echo "Reading the Bicep outputs from $RESOURCE_GROUP/$DEPLOYMENT_NAME"
AKS_NAME="$(out aksName)"
ACR_NAME="$(out acrName)"
ACR_LOGIN_SERVER="$(out acrLoginServer)"
AZURE_CLIENT_ID="$(out identityClientId)"
AZURE_STORAGE_ACCOUNT_URL="$(out blobEndpoint)"
AZURE_STORAGE_CONTAINER="$(out quarantineContainer)"
SCAN_LOG_WORKSPACE_ID="$(out logAnalyticsCustomerId)"
POSTGRES_HOST="$(out postgresHost)"
POSTGRES_ADMIN_LOGIN="$(out postgresAdminLogin)"
AZURE_TENANT_ID="$(az account show --query tenantId -o tsv)"
LOCATION="$(az aks show -g "$RESOURCE_GROUP" -n "$AKS_NAME" --query location -o tsv)"
INGRESS_DNS_LABEL="${INGRESS_DNS_LABEL:-abrhil-files-$(az account show --query id -o tsv | cut -c1-8)}"
IMAGE="$ACR_LOGIN_SERVER/file-service:$TAG"

if [ "${SKIP_BUILD:-0}" = "1" ]; then
  # This subscription refuses ACR Tasks (az acr build). The image is built elsewhere (the "Build image" GitHub workflow
  # or a local Docker) and pushed to the registry under the tag IMAGE_TAG (default: this commit's short hash).
  echo "Using the image already in the registry: $IMAGE"
  if ! az acr repository show --name "$ACR_NAME" --image "file-service:$TAG" >/dev/null 2>&1; then
    echo "The image file-service:$TAG is not in $ACR_NAME. Build and push it first (see docs/deployment-notes.md)." >&2
    exit 1
  fi
else
  echo "Building $IMAGE in the registry (without the fake adapters, decision Q13)"
  az acr build --registry "$ACR_NAME" --image "file-service:$TAG" --build-arg INCLUDE_FAKES=false .
fi

az aks get-credentials -g "$RESOURCE_GROUP" -n "$AKS_NAME" --overwrite-existing >/dev/null

export IMAGE AZURE_CLIENT_ID AZURE_TENANT_ID AZURE_STORAGE_ACCOUNT_URL AZURE_STORAGE_CONTAINER \
  SCAN_LOG_WORKSPACE_ID APP_DB_ROLE
VARS='${IMAGE} ${AZURE_CLIENT_ID} ${AZURE_TENANT_ID} ${AZURE_STORAGE_ACCOUNT_URL} ${AZURE_STORAGE_CONTAINER} ${SCAN_LOG_WORKSPACE_ID} ${APP_DB_ROLE}'
apply() { envsubst "$VARS" < "deploy/k8s/$1" | kubectl apply -f -; }

apply 00-namespace.yaml
apply 10-serviceaccount.yaml
apply 20-config.yaml

# Two Secrets, so the API pods never see the administrator connection:
#   file-service-app      DATABASE_URL (the API's own role), IDENTITY_JWT_SECRET
#   file-service-migrate  MIGRATION_DATABASE_URL (administrator), APP_DB_ROLE_PASSWORD
enc() { printf '%s' "$1" | python3 -c 'import sys, urllib.parse as u; print(u.quote(sys.stdin.read(), safe=""))'; }
umask 077
ENV_FILE="$(mktemp)"
trap 'rm -f "$ENV_FILE"' EXIT
URL_TAIL="@$POSTGRES_HOST:5432/$DATABASE_NAME?sslmode=require"
{
  echo "DATABASE_URL=postgresql+psycopg://$APP_DB_ROLE:$(enc "$APP_DB_ROLE_PASSWORD")$URL_TAIL"
  echo "IDENTITY_JWT_SECRET=$IDENTITY_JWT_SECRET"
} > "$ENV_FILE"
kubectl -n file-service create secret generic file-service-app --from-env-file="$ENV_FILE" --dry-run=client -o yaml | kubectl apply -f -
{
  echo "MIGRATION_DATABASE_URL=postgresql+psycopg://$POSTGRES_ADMIN_LOGIN:$(enc "$POSTGRES_ADMIN_PASSWORD")$URL_TAIL"
  echo "APP_DB_ROLE_PASSWORD=$APP_DB_ROLE_PASSWORD"
} > "$ENV_FILE"
kubectl -n file-service create secret generic file-service-migrate --from-env-file="$ENV_FILE" --dry-run=client -o yaml | kubectl apply -f -
rm -f "$ENV_FILE"

echo "Running the migrations"
kubectl -n file-service delete job file-service-migrate --ignore-not-found >/dev/null
apply 30-migrate-job.yaml
if ! kubectl -n file-service wait --for=condition=complete job/file-service-migrate --timeout=600s; then
  echo "The migration job did not finish. Its log:" >&2
  kubectl -n file-service logs job/file-service-migrate --tail=50 >&2 || true
  exit 1
fi
kubectl -n file-service logs job/file-service-migrate --tail=10

apply 60-ingress.yaml
# The add-on's DEFAULT controller serves the ingress. One pod (500m CPU) is all a one-node cluster can spare, and the
# Azure DNS label goes on its public address. An earlier version created a second controller; remove it if it exists.
kubectl delete nginxingresscontroller file-service --ignore-not-found
kubectl patch nginxingresscontroller default --type merge -p \
  "{\"spec\":{\"scaling\":{\"minReplicas\":1,\"maxReplicas\":1},\"loadBalancerAnnotations\":{\"service.beta.kubernetes.io/azure-dns-label-name\":\"$INGRESS_DNS_LABEL\"}}}"
apply 40-api.yaml
apply 50-reconcile-cronjob.yaml
kubectl -n file-service rollout status deployment/file-service-api --timeout=300s

echo
echo "Deployed $IMAGE"
echo "Public address (plain HTTP, no domain yet): http://$INGRESS_DNS_LABEL.$LOCATION.cloudapp.azure.com"
echo "Check it with:  curl http://$INGRESS_DNS_LABEL.$LOCATION.cloudapp.azure.com/health"
