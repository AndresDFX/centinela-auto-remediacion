#!/usr/bin/env bash
set -euo pipefail

# ─────────────────────────────────────────────────────────────
# Centinela — Despliegue del sistema de auto-remediacion (Bedrock + CFN)
# Pensado para ejecutarse 100% desde AWS CloudShell.
#
# Variables opcionales:
#   EMAIL=tu@correo.com   -> suscribe ese correo al topic SNS de alertas
#   AUTO_REMEDIATE=false  -> despliega en modo "solo analiza, no toca nada"
#   PROJECT_SUFFIX=xxx    -> fuerza modo multi-tenant con ese sufijo
# ─────────────────────────────────────────────────────────────

REGION="${AWS_REGION:-us-east-1}"

echo "==> Verificando credenciales AWS..."
IDENTITY=$(aws sts get-caller-identity --output json)
ACCOUNT_ID=$(echo "${IDENTITY}" | python3 -c "import json,sys; print(json.load(sys.stdin)['Account'])")
CALLER_ARN=$(echo "${IDENTITY}" | python3 -c "import json,sys; print(json.load(sys.stdin)['Arn'])")
echo "    Cuenta:    ${ACCOUNT_ID}"
echo "    Identidad: ${CALLER_ARN}"
echo "    Region:    ${REGION}"

if [ "${REGION}" != "us-east-1" ]; then
  echo ""
  echo "⚠️  ADVERTENCIA: estas desplegando en '${REGION}', no en us-east-1."
  echo "    La Guia del taller asume us-east-1. Para alinear:"
  echo "        export AWS_REGION=us-east-1 && aws configure set region us-east-1"
  echo "    Esperando 5 s por si quieres cancelar con Ctrl+C..."
  sleep 5
fi

# ─────────────────────────────────────────────────────────────
# Deteccion multi-tenant (igual que en el taller de agentes): si el
# caller es un IAM user, usamos su username como sufijo para que varios
# estudiantes desplieguen en paralelo sin colisionar.
# ─────────────────────────────────────────────────────────────
PROJECT_SUFFIX="${PROJECT_SUFFIX:-}"
if [ -z "${PROJECT_SUFFIX}" ] && [[ "${CALLER_ARN}" =~ :user/ ]]; then
  PROJECT_SUFFIX="${CALLER_ARN##*/}"
fi

if [ -n "${PROJECT_SUFFIX}" ]; then
  PROJECT_NAME="cen-${PROJECT_SUFFIX}"
  STACK_NAME="centinela-${PROJECT_SUFFIX}"
  echo "    Modo:      multi-tenant (sufijo='${PROJECT_SUFFIX}')"
else
  PROJECT_NAME="centinela"
  STACK_NAME="centinela"
  echo "    Modo:      single-tenant"
fi

# ─────────────────────────────────────────────────────────────
# Bucket de despliegue (para los ZIP de las Lambdas). Timestamp para
# evitar el namespace S3 retenido tras un delete. Se persiste en
# .deploy-state para idempotencia; destroy.sh lo lee para borrarlo.
# ─────────────────────────────────────────────────────────────
STATE_FILE=".deploy-state"
if [ -f "${STATE_FILE}" ]; then
  # shellcheck disable=SC1090
  source "${STATE_FILE}"
fi

if [ -z "${BUCKET_NAME:-}" ]; then
  BUCKET_NAME="centinela-deploy-${ACCOUNT_ID}-$(date +%s)"
  echo "BUCKET_NAME=\"${BUCKET_NAME}\"" > "${STATE_FILE}"
  echo "    Bucket:    ${BUCKET_NAME} (nuevo, persistido en ${STATE_FILE})"
else
  echo "    Bucket:    ${BUCKET_NAME} (reusado de ${STATE_FILE})"
fi
echo "    Stack:     ${STACK_NAME}"

AUTO_REMEDIATE="${AUTO_REMEDIATE:-true}"
EMAIL="${EMAIL:-}"
echo "    AutoRemediate: ${AUTO_REMEDIATE}"
[ -n "${EMAIL}" ] && echo "    Email alertas: ${EMAIL}"

# VPC por defecto: ahi se crean los Security Groups INSEGUROS de demo
# (los "problemas" que se remedian en la demo web). Si no hay default VPC,
# se omiten (el stack igual despliega; la demo web mostrara la lista vacia).
VPC_ID="${VPC_ID:-}"
if [ -z "${VPC_ID}" ]; then
  VPC_ID=$(aws ec2 describe-vpcs --region "${REGION}" \
    --filters Name=isDefault,Values=true \
    --query "Vpcs[0].VpcId" --output text 2>/dev/null || echo "")
  [ "${VPC_ID}" = "None" ] && VPC_ID=""
fi
if [ -n "${VPC_ID}" ]; then
  echo "    VPC demo:      ${VPC_ID} (se crearan los SGs de problemas)"
else
  echo "    ⚠️  Sin VPC por defecto: no se crearan los SGs de demo."
  echo "       Crea una con: aws ec2 create-default-vpc --region ${REGION}"
fi

# ─────────────────────────────────────────────────────────────
# Asegurar bucket S3 (con retry por el namespace retenido tras delete)
# ─────────────────────────────────────────────────────────────
create_bucket_with_retry() {
  local max_attempts=12 attempt=1
  while [ ${attempt} -le ${max_attempts} ]; do
    if [ "${REGION}" = "us-east-1" ]; then
      aws s3api create-bucket --bucket "${BUCKET_NAME}" --region "${REGION}" 2>/tmp/s3err && return 0
    else
      aws s3api create-bucket --bucket "${BUCKET_NAME}" --region "${REGION}" \
        --create-bucket-configuration LocationConstraint="${REGION}" 2>/tmp/s3err && return 0
    fi
    if grep -q "OperationAborted\|conflicting conditional operation" /tmp/s3err 2>/dev/null; then
      echo "    Intento ${attempt}/${max_attempts}: namespace S3 ocupado. Esperando 20 s..."
      sleep 20; attempt=$((attempt + 1)); continue
    fi
    cat /tmp/s3err; return 1
  done
  echo "    ❌ S3 sigue procesando la liberacion del nombre. Espera 5 min y reintenta."; return 1
}

echo "==> Asegurando bucket S3 (${BUCKET_NAME})..."
if aws s3api head-bucket --bucket "${BUCKET_NAME}" 2>/dev/null; then
  echo "    Bucket ya existe."
else
  create_bucket_with_retry || exit 1
  echo "    Bucket creado."
fi

# ─────────────────────────────────────────────────────────────
# Empaquetar Lambdas
# ─────────────────────────────────────────────────────────────
echo "==> Empaquetando Lambda analizadora (analyzer.zip)..."
rm -f analyzer.zip
( cd src && zip -q -r ../analyzer.zip lambda_function.py )
aws s3 cp analyzer.zip "s3://${BUCKET_NAME}/analyzer.zip" --region "${REGION}" >/dev/null

echo "==> Empaquetando Lambda web (web_lambda.zip, Node.js sin npm install)..."
rm -f web_lambda.zip
(
  cd src-web
  cp web_lambda.js index.js
  zip -q ../web_lambda.zip index.js
  rm -f index.js
)
aws s3 cp web_lambda.zip "s3://${BUCKET_NAME}/web_lambda.zip" --region "${REGION}" >/dev/null

# ─────────────────────────────────────────────────────────────
# Desplegar el stack
# ─────────────────────────────────────────────────────────────
echo "==> Desplegando stack CloudFormation (${STACK_NAME})..."
PARAM_OVERRIDES=(
  "DeployBucketName=${BUCKET_NAME}"
  "ProjectName=${PROJECT_NAME}"
  "AutoRemediate=${AUTO_REMEDIATE}"
)
[ -n "${EMAIL}" ] && PARAM_OVERRIDES+=("NotificationEmail=${EMAIL}")
[ -n "${VPC_ID}" ] && PARAM_OVERRIDES+=("VpcId=${VPC_ID}")

aws cloudformation deploy \
  --template-file template.yaml \
  --stack-name "${STACK_NAME}" \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides "${PARAM_OVERRIDES[@]}" \
  --region "${REGION}"

# ─────────────────────────────────────────────────────────────
# Outputs
# ─────────────────────────────────────────────────────────────
get_out() {
  aws cloudformation describe-stacks --stack-name "${STACK_NAME}" --region "${REGION}" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}

echo "==> Obteniendo outputs..."
ANALYZER_FN=$(get_out AnalyzerFunctionName)
TOPIC_ARN=$(get_out AlertTopicArn)
TRAIL=$(get_out TrailName)
RULE=$(get_out EventRuleName)
FRONT_BUCKET=$(get_out FrontendBucket)
FRONT_URL=$(get_out FrontendUrl)
WEB_API=$(get_out WebApiUrl)

# ─────────────────────────────────────────────────────────────
# Publicar el sitio web (parchea app.js con la URL real del API)
# ─────────────────────────────────────────────────────────────
if [ -n "${FRONT_BUCKET}" ] && [ "${FRONT_BUCKET}" != "None" ] && [ -n "${WEB_API}" ] && [ "${WEB_API}" != "None" ]; then
  echo "==> Publicando sitio web en s3://${FRONT_BUCKET}/ ..."
  TMP_JS="$(mktemp)"
  export WEB_API TMP_JS
  python3 - <<'PY'
import os
from pathlib import Path
api = os.environ["WEB_API"]
Path(os.environ["TMP_JS"]).write_text(
    Path("web/app.js").read_text(encoding="utf-8").replace("__API_URL__", api),
    encoding="utf-8")
PY
  aws s3 sync web/ "s3://${FRONT_BUCKET}/" --region "${REGION}" --delete --exclude "app.js" >/dev/null
  aws s3 cp "${TMP_JS}" "s3://${FRONT_BUCKET}/app.js" --region "${REGION}" \
    --content-type "application/javascript; charset=utf-8" \
    --cache-control "no-cache, must-revalidate" >/dev/null
  rm -f "${TMP_JS}"
  echo "    Sitio sincronizado."
fi

# ─────────────────────────────────────────────────────────────
# Guardar variables utiles
# ─────────────────────────────────────────────────────────────
cat > centinela.env <<EOF
export ANALYZER_FN="${ANALYZER_FN}"
export TOPIC_ARN="${TOPIC_ARN}"
export TRAIL_NAME="${TRAIL}"
export RULE_NAME="${RULE}"
export WEB_API_URL="${WEB_API}"
export FRONTEND_URL="${FRONT_URL}"
export AWS_REGION="${REGION}"
EOF

echo ""
echo "✅ Despliegue completado."
echo "    Lambda analizadora : ${ANALYZER_FN}"
echo "    Topic SNS alertas  : ${TOPIC_ARN}"
echo "    CloudTrail         : ${TRAIL}"
echo "    Regla EventBridge  : ${RULE}"
if [ -n "${FRONT_URL}" ] && [ "${FRONT_URL}" != "None" ]; then
  echo ""
  echo "🌐 Frontend URL (demo comparativa, HTTP): ${FRONT_URL}"
fi
[ -n "${WEB_API}" ] && [ "${WEB_API}" != "None" ] && echo "    HTTP API (backend, HTTPS):           ${WEB_API}"
if [ -n "${EMAIL}" ]; then
  echo ""
  echo "📧 Revisa tu correo (${EMAIL}) y CONFIRMA la suscripcion a SNS para recibir alertas."
fi
echo ""
echo "Para cargar las variables en tu shell:  source centinela.env"
echo "Para probar:                            bash test.sh"
