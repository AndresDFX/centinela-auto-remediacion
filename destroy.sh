#!/usr/bin/env bash
set -euo pipefail

# ─────────────────────────────────────────────────────────────
# Centinela — Elimina TODOS los recursos del taller.
# ─────────────────────────────────────────────────────────────

REGION="${AWS_REGION:-us-east-1}"
CALLER_ARN=$(aws sts get-caller-identity --query Arn --output text)

# Mismo calculo de sufijo/stack que deploy.sh
PROJECT_SUFFIX="${PROJECT_SUFFIX:-}"
if [ -z "${PROJECT_SUFFIX}" ] && [[ "${CALLER_ARN}" =~ :user/ ]]; then
  PROJECT_SUFFIX="${CALLER_ARN##*/}"
fi
if [ -n "${PROJECT_SUFFIX}" ]; then
  STACK_NAME="centinela-${PROJECT_SUFFIX}"
else
  STACK_NAME="centinela"
fi

echo "==> Destruyendo stack '${STACK_NAME}' en ${REGION}..."

# 1) Vaciar los buckets S3 gestionados por el stack (CloudFormation no puede
#    borrar buckets con objetos). Trail logs + sitio web.
echo "==> Vaciando buckets S3 del stack..."
BUCKETS=$(aws cloudformation list-stack-resources \
  --stack-name "${STACK_NAME}" --region "${REGION}" \
  --query "StackResourceSummaries[?ResourceType=='AWS::S3::Bucket'].PhysicalResourceId" \
  --output text 2>/dev/null || echo "")
for b in ${BUCKETS}; do
  [ -z "${b}" ] && continue
  echo "    Vaciando s3://${b} ..."
  aws s3 rm "s3://${b}" --recursive --region "${REGION}" >/dev/null 2>&1 || true
done

# 2) Borrar el stack y esperar
echo "==> Eliminando el stack (puede tardar 1-2 min)..."
aws cloudformation delete-stack --stack-name "${STACK_NAME}" --region "${REGION}"
aws cloudformation wait stack-delete-complete --stack-name "${STACK_NAME}" --region "${REGION}" 2>/dev/null \
  && echo "    ✅ Stack eliminado." \
  || echo "    (El wait expiro o el stack ya no existe; verifica en la consola si quedo algo.)"

# 3) Borrar el bucket de despliegue (no lo gestiona CFN)
STATE_FILE=".deploy-state"
if [ -f "${STATE_FILE}" ]; then
  # shellcheck disable=SC1090
  source "${STATE_FILE}"
  if [ -n "${BUCKET_NAME:-}" ]; then
    echo "==> Borrando bucket de despliegue s3://${BUCKET_NAME} ..."
    aws s3 rm "s3://${BUCKET_NAME}" --recursive --region "${REGION}" >/dev/null 2>&1 || true
    aws s3api delete-bucket --bucket "${BUCKET_NAME}" --region "${REGION}" 2>/dev/null \
      && echo "    Bucket de despliegue borrado." \
      || echo "    (No se pudo borrar el bucket de despliegue; quiza ya no existe.)"
  fi
  rm -f "${STATE_FILE}"
fi

# 4) Limpiar archivos locales
rm -f analyzer.zip web_lambda.zip centinela.env
echo ""
echo "🧹 Limpieza completada. No deberian quedar recursos consumiendo."
