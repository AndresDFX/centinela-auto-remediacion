#!/usr/bin/env bash
set -uo pipefail

# ─────────────────────────────────────────────────────────────
# Centinela — Suite de pruebas del taller.
#
#   bash test.sh            -> demo estrella: abre el puerto 22 al mundo,
#                              invoca el analizador y verifica que lo cierre.
#   bash test.sh 3389       -> variante RDP
#   bash test.sh 3306       -> variante base de datos (MySQL)
#   bash test.sh all        -> variante "todo el trafico"
#   bash test.sh 443        -> caso seguro (HTTPS): la IA NO remedia (contraste)
#   bash test.sh e2e        -> camino REAL: abre el puerto y espera a que
#                              CloudTrail+EventBridge disparen la remediacion sola.
#   bash test.sh web        -> prueba el backend de la demo web
#   bash test.sh logs       -> tail de los logs de la Lambda
# ─────────────────────────────────────────────────────────────

REGION="${AWS_REGION:-us-east-1}"

# Cargar variables del deploy si existen
if [ -f centinela.env ]; then
  # shellcheck disable=SC1091
  source centinela.env
fi
ANALYZER_FN="${ANALYZER_FN:-centinela-analyzer}"

MODE="${1:-22}"

# ── Helpers ──────────────────────────────────────────────────
default_vpc() {
  aws ec2 describe-vpcs --region "${REGION}" \
    --filters Name=isDefault,Values=true \
    --query "Vpcs[0].VpcId" --output text 2>/dev/null
}

crear_sg() {
  local vpc="$1"
  aws ec2 create-security-group --region "${REGION}" \
    --group-name "centinela-test-$(date +%s)" \
    --description "SG de prueba del taller Centinela (borrar)" \
    --vpc-id "${vpc}" \
    --query "GroupId" --output text
}

# Construye el evento sintetico (mismo shape que entrega EventBridge)
build_event() {
  local sg="$1" proto="$2" from="$3" to="$4" cidr="$5"
  ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
  export SG="$sg" PROTO="$proto" FROM="$from" TO="$to" CIDR="$cidr" REGION ACCOUNT_ID
  python3 - <<'PY'
import json, os
proto = os.environ["PROTO"]
perm = {"ipProtocol": proto,
        "ipRanges": {"items": [{"cidrIp": os.environ["CIDR"]}]}}
if proto != "-1":
    perm["fromPort"] = int(os.environ["FROM"])
    perm["toPort"] = int(os.environ["TO"])
evt = {
  "version": "0", "source": "aws.ec2",
  "detail-type": "AWS API Call via CloudTrail",
  "region": os.environ["REGION"], "account": os.environ["ACCOUNT_ID"],
  "detail": {
    "eventSource": "ec2.amazonaws.com",
    "eventName": "AuthorizeSecurityGroupIngress",
    "awsRegion": os.environ["REGION"],
    "userIdentity": {"arn": f"arn:aws:iam::{os.environ['ACCOUNT_ID']}:user/test-centinela"},
    "requestParameters": {"groupId": os.environ["SG"],
                          "ipPermissions": {"items": [perm]}},
  },
}
print(json.dumps(evt))
PY
}

regla_existe() {
  local sg="$1" proto="$2" from="$3"
  aws ec2 describe-security-groups --region "${REGION}" --group-ids "${sg}" \
    --query "SecurityGroups[0].IpPermissions[?IpProtocol=='${proto}'] | [?contains(IpRanges[].CidrIp, '0.0.0.0/0')]" \
    --output text 2>/dev/null
}

# ── Escenario directo (invoca la Lambda; no espera a CloudTrail) ──
escenario() {
  local proto="$1" from="$2" to="$3" cidr="${4:-0.0.0.0/0}" etiqueta="$5"
  echo "════════════════════════════════════════════════════════"
  echo " ESCENARIO: ${etiqueta}"
  echo "════════════════════════════════════════════════════════"

  local vpc; vpc=$(default_vpc)
  if [ -z "${vpc}" ] || [ "${vpc}" = "None" ]; then
    echo "❌ No hay VPC por defecto en ${REGION}. Crea una o usa otra region."; return 1
  fi

  local sg; sg=$(crear_sg "${vpc}")
  echo "· SG de prueba creado: ${sg}"

  echo "· Abriendo el puerto al mundo (simulando el error humano)..."
  if [ "${proto}" = "-1" ]; then
    aws ec2 authorize-security-group-ingress --region "${REGION}" --group-id "${sg}" \
      --ip-permissions IpProtocol=-1,IpRanges='[{CidrIp=0.0.0.0/0}]' >/dev/null
  else
    aws ec2 authorize-security-group-ingress --region "${REGION}" --group-id "${sg}" \
      --protocol "${proto}" --port "${from}-${to}" --cidr "${cidr}" >/dev/null
  fi

  echo "· Invocando al analizador (Bedrock)..."
  local evt; evt=$(build_event "${sg}" "${proto}" "${from}" "${to}" "${cidr}")
  echo "${evt}" > /tmp/centinela-event.json
  aws lambda invoke --region "${REGION}" --function-name "${ANALYZER_FN}" \
    --payload file:///tmp/centinela-event.json \
    --cli-binary-format raw-in-base64-out \
    /tmp/centinela-out.json >/dev/null

  echo ""
  echo "── Análisis del Arquitecto de Seguridad IA ──"
  python3 - <<'PY'
import json
d = json.load(open("/tmp/centinela-out.json", encoding="utf-8"))
a = d.get("analisis", {})
print(f"  Severidad : {a.get('severidad')}")
print(f"  Título    : {a.get('titulo')}")
print(f"  Riesgo    : {a.get('riesgo')}")
print(f"  Remediado : {d.get('remediado')}  ({d.get('accion','')[:90]})")
print(f"\n  Terraform sugerido:\n    " + (a.get('terraform','') or '').replace('\\n','\n    '))
PY

  echo ""
  echo "· Verificando el Security Group tras la remediación..."
  sleep 2
  if [ -z "$(regla_existe "${sg}" "${proto}" "${from}")" ]; then
    echo "  ✅ La regla insegura YA NO existe — Centinela la cerró."
  else
    echo "  ⚠️  La regla sigue abierta (esperado en el caso seguro 443, o si AUTO_REMEDIATE=false)."
  fi

  echo "· Limpiando SG de prueba ${sg}..."
  aws ec2 delete-security-group --region "${REGION}" --group-id "${sg}" >/dev/null 2>&1 || true
  echo ""
}

# ── Camino real end-to-end (CloudTrail -> EventBridge -> Lambda) ──
e2e() {
  echo "════════════════════════════════════════════════════════"
  echo " END-TO-END REAL — sin invocar la Lambda a mano"
  echo "════════════════════════════════════════════════════════"
  echo "⚠️  CloudTrail puede tardar varios minutos en propagar el evento a EventBridge."

  local vpc; vpc=$(default_vpc)
  [ -z "${vpc}" ] && { echo "❌ Sin VPC por defecto."; return 1; }
  local sg; sg=$(crear_sg "${vpc}")
  echo "· SG de prueba: ${sg}"
  echo "· Abriendo puerto 22 al mundo..."
  aws ec2 authorize-security-group-ingress --region "${REGION}" --group-id "${sg}" \
    --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null

  echo "· Esperando a que Centinela cierre la regla solo (hasta 8 min)..."
  local cerrado=0
  for i in $(seq 1 48); do
    sleep 10
    if [ -z "$(regla_existe "${sg}" "tcp" "22")" ]; then
      echo "  ✅ [t=$((i*10))s] La regla fue revocada AUTOMÁTICAMENTE por el camino real."
      cerrado=1; break
    fi
    [ $((i % 6)) -eq 0 ] && echo "  · t=$((i*10))s, aún abierta, esperando a CloudTrail..."
  done
  [ "${cerrado}" = "0" ] && echo "  ⏱️  No se cerró dentro del tiempo. Revisa 'bash test.sh logs' y la consola de CloudTrail."

  echo "· Limpiando SG ${sg}..."
  aws ec2 delete-security-group --region "${REGION}" --group-id "${sg}" >/dev/null 2>&1 || true
}

# ── Demo web ─────────────────────────────────────────────────
web() {
  : "${WEB_API_URL:?Falta WEB_API_URL. Ejecuta: source centinela.env}"
  echo "· Llamando al backend web: ${WEB_API_URL}"
  curl -s -X POST "${WEB_API_URL}" \
    -H "content-type: application/json" \
    -d '{"evento":"Se abrió el puerto 22 (SSH) a 0.0.0.0/0 en el security group sg-0test123."}' \
    | python3 -m json.tool
}

logs() {
  aws logs tail "/aws/lambda/${ANALYZER_FN}" --since 15m --region "${REGION}" --follow
}

# ── Dispatcher ───────────────────────────────────────────────
case "${MODE}" in
  22)   escenario tcp 22 22 0.0.0.0/0 "SSH (22) abierto a internet — debería ser CRÍTICO y remediarse" ;;
  3389) escenario tcp 3389 3389 0.0.0.0/0 "RDP (3389) abierto a internet" ;;
  3306) escenario tcp 3306 3306 0.0.0.0/0 "MySQL (3306) abierto a internet" ;;
  all)  escenario -1 0 0 0.0.0.0/0 "TODO el tráfico abierto a internet" ;;
  443)  escenario tcp 443 443 0.0.0.0/0 "HTTPS (443) público — caso SEGURO: la IA no debería remediar" ;;
  e2e)  e2e ;;
  web)  web ;;
  logs) logs ;;
  *) echo "Modo desconocido: ${MODE}. Usa: 22 | 3389 | 3306 | all | 443 | e2e | web | logs"; exit 1 ;;
esac
