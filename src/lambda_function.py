"""
Centinela — Lambda analizadora/remediadora de seguridad.

Flujo:
  1. EventBridge nos entrega un evento de CloudTrail (AuthorizeSecurityGroupIngress).
  2. Extraemos el Security Group y las reglas de ingreso recien creadas.
  3. Detectamos si alguna abre un puerto sensible al mundo (0.0.0.0/0 o ::/0).
  4. Le pedimos a Claude (Amazon Bedrock) que actue como Arquitecto de Seguridad:
     evalua la gravedad, explica el riesgo y propone el codigo Terraform para cerrarlo.
  5. Si AUTO_REMEDIATE=true y la IA lo recomienda, revocamos la regla insegura con boto3.
  6. Notificamos el analisis completo por SNS (y siempre queda en CloudWatch Logs).

Esta misma Lambda se puede invocar directo (test.sh) pasandole un evento sintetico,
sin esperar a que CloudTrail propague el evento real (que puede tardar minutos).
"""

import json
import os

import boto3

MODEL_ID = os.environ.get("MODEL_ID", "us.anthropic.claude-sonnet-4-5-20250929-v1:0")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")
AUTO_REMEDIATE = os.environ.get("AUTO_REMEDIATE", "true").lower() == "true"
PROJECT_NAME = os.environ.get("PROJECT_NAME", "centinela")

ec2 = boto3.client("ec2")
sns = boto3.client("sns")
bedrock = boto3.client("bedrock-runtime")

# Puertos que NUNCA deberian estar abiertos a internet (0.0.0.0/0).
PUERTOS_SENSIBLES = {
    22: "SSH",
    23: "Telnet",
    135: "RPC",
    445: "SMB",
    1433: "Microsoft SQL Server",
    1521: "Oracle DB",
    2375: "Docker API (sin TLS)",
    3306: "MySQL/MariaDB",
    3389: "RDP (Escritorio Remoto)",
    5432: "PostgreSQL",
    5984: "CouchDB",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}

CIDRS_ABIERTOS = {"0.0.0.0/0", "::/0"}


# ─────────────────────────────────────────────────────────────
# Parseo del evento de CloudTrail
# ─────────────────────────────────────────────────────────────
def _items(node):
    """CloudTrail anida las listas dentro de {'items': [...]}. Esto las aplana."""
    if isinstance(node, dict):
        return node.get("items", []) or []
    if isinstance(node, list):
        return node
    return []


def parsear_permisos(cloudtrail_detail):
    """
    Convierte requestParameters.ipPermissions (formato CloudTrail) a la forma
    que espera boto3 revoke_security_group_ingress (IpPermissions), y de paso
    detecta cuales son 'ofensivos' (abren puerto sensible o todo el trafico al mundo).

    Devuelve (group_id, lista_de_permisos) donde cada permiso es un dict:
      { boto3: {...}, abierto_al_mundo: bool, ofensivo: bool, resumen: str }
    """
    req = cloudtrail_detail.get("requestParameters") or {}
    group_id = req.get("groupId") or req.get("groupName") or "desconocido"

    permisos = []
    for perm in _items(req.get("ipPermissions")):
        proto = str(perm.get("ipProtocol", "-1"))
        from_port = perm.get("fromPort")
        to_port = perm.get("toPort")

        ipv4 = [r.get("cidrIp") for r in _items(perm.get("ipRanges")) if r.get("cidrIp")]
        ipv6 = [r.get("cidrIpv6") for r in _items(perm.get("ipv6Ranges")) if r.get("cidrIpv6")]

        # Reconstruimos el permiso en formato boto3 (para poder revocarlo igual).
        boto_perm = {"IpProtocol": proto}
        if from_port is not None:
            boto_perm["FromPort"] = from_port
        if to_port is not None:
            boto_perm["ToPort"] = to_port
        if ipv4:
            boto_perm["IpRanges"] = [{"CidrIp": c} for c in ipv4]
        if ipv6:
            boto_perm["Ipv6Ranges"] = [{"CidrIpv6": c} for c in ipv6]

        abierto = any(c in CIDRS_ABIERTOS for c in ipv4 + ipv6)

        # ¿Que puertos sensibles caen dentro del rango declarado?
        afectados = []
        es_todo_el_trafico = proto in ("-1", "all")
        if es_todo_el_trafico:
            afectados = ["TODO el trafico (todos los puertos y protocolos)"]
        elif from_port is not None and to_port is not None:
            for p, nombre in PUERTOS_SENSIBLES.items():
                if from_port <= p <= to_port:
                    afectados.append(f"{p} ({nombre})")
            # Rango gigante => tambien es ofensivo
            if (to_port - from_port) >= 1000 and not afectados:
                afectados.append(f"rango amplio {from_port}-{to_port}")

        ofensivo = abierto and bool(afectados)

        if es_todo_el_trafico:
            puerto_txt = "TODO"
        elif from_port == to_port and from_port is not None:
            puerto_txt = str(from_port)
        elif from_port is not None:
            puerto_txt = f"{from_port}-{to_port}"
        else:
            puerto_txt = "?"

        origen = ", ".join(ipv4 + ipv6) or "(sin CIDR)"
        resumen = f"proto={proto} puerto={puerto_txt} origen={origen}"

        permisos.append({
            "boto3": boto_perm,
            "abierto_al_mundo": abierto,
            "ofensivo": ofensivo,
            "afectados": afectados,
            "resumen": resumen,
        })

    return group_id, permisos


# ─────────────────────────────────────────────────────────────
# Consulta a Bedrock (el Arquitecto de Seguridad)
# ─────────────────────────────────────────────────────────────
SYSTEM_PROMPT = """Eres un Arquitecto de Seguridad Cloud senior, especializado en AWS.
Recibes un evento de CloudTrail que describe un cambio de configuracion (apertura de
puertos en un Security Group). Tu trabajo es evaluar el riesgo con criterio profesional
y proponer la solucion exacta.

Respondes UNICAMENTE con un objeto JSON valido (sin markdown, sin ```json, sin texto antes
ni despues) con EXACTAMENTE estas claves:

{
  "severidad": "CRITICA" | "ALTA" | "MEDIA" | "BAJA" | "INFORMATIVA",
  "titulo": "resumen corto del hallazgo (max 80 caracteres)",
  "riesgo": "2-3 frases explicando que puede pasar si esto queda asi (ataque concreto)",
  "remediar_automaticamente": true | false,
  "justificacion": "1 frase: por que recomiendas (o no) revocar la regla automaticamente",
  "terraform": "bloque Terraform (aws_security_group_rule o ingress) que deja el acceso seguro, restringiendo el CIDR. Usa \\n para saltos de linea.",
  "cli_remediacion": "comando aws ec2 revoke-security-group-ingress que cierra exactamente este hueco"
}

Criterios:
- Puerto 22 (SSH), 3389 (RDP), bases de datos (3306, 5432, 1433, 27017, 6379...) o TODO el
  trafico abiertos a 0.0.0.0/0 => severidad CRITICA y remediar_automaticamente=true.
- Puertos web (80, 443) abiertos al mundo => normalmente esperado: severidad BAJA/INFORMATIVA
  y remediar_automaticamente=false.
- Si el origen NO es 0.0.0.0/0 (un rango corporativo, por ejemplo) => severidad baja y no remediar.
Responde en espanol."""


def analizar_con_ia(contexto):
    """Llama a Claude via Converse y devuelve el dict del analisis."""
    user_msg = (
        "Analiza este cambio de Security Group detectado por CloudTrail y responde "
        "con el JSON especificado.\n\n"
        f"```json\n{json.dumps(contexto, indent=2, ensure_ascii=False)}\n```"
    )
    resp = bedrock.converse(
        modelId=MODEL_ID,
        system=[{"text": SYSTEM_PROMPT}],
        messages=[{"role": "user", "content": [{"text": user_msg}]}],
        inferenceConfig={"maxTokens": 1200, "temperature": 0.0},
    )
    texto = resp["output"]["message"]["content"][0]["text"].strip()
    return _extraer_json(texto)


def _extraer_json(texto):
    """Claude casi siempre devuelve JSON limpio, pero por si acaso lo extraemos."""
    try:
        return json.loads(texto)
    except json.JSONDecodeError:
        ini = texto.find("{")
        fin = texto.rfind("}")
        if ini != -1 and fin != -1 and fin > ini:
            try:
                return json.loads(texto[ini:fin + 1])
            except json.JSONDecodeError:
                pass
    # Fallback defensivo: nunca rompemos el flujo por un parseo.
    return {
        "severidad": "ALTA",
        "titulo": "Cambio de Security Group detectado",
        "riesgo": "No se pudo parsear el analisis del modelo; revisar manualmente.",
        "remediar_automaticamente": False,
        "justificacion": "Respuesta del modelo no era JSON valido.",
        "terraform": "",
        "cli_remediacion": "",
        "_raw": texto[:500],
    }


# ─────────────────────────────────────────────────────────────
# Remediacion (boto3)
# ─────────────────────────────────────────────────────────────
def revocar(group_id, permisos_ofensivos):
    """Revoca exactamente las reglas inseguras (no toca el resto del SG)."""
    ip_permissions = [p["boto3"] for p in permisos_ofensivos]
    resp = ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=ip_permissions)
    # En la VPC por defecto, revocar una regla que ya no existe NO da error: vuelve
    # Return=True con la regla en UnknownIpPermissions. Por eso se cuenta lo que de
    # verdad se quito (RevokedSecurityGroupRules) en vez de dar por hecho que se quito.
    return resp.get("RevokedSecurityGroupRules") or []


def es_sg_demo(group_id):
    """
    ¿Es uno de los Security Groups de demostracion (tag centinela-demo=true)?
    Esos NO se remedian automaticamente: son los "problemas" que se cierran
    a mano desde la demo web. Asi persisten tras el deploy hasta la demo.
    """
    try:
        resp = ec2.describe_security_groups(GroupIds=[group_id])
        tags = resp["SecurityGroups"][0].get("Tags", [])
        return any(t.get("Key") == "centinela-demo" and t.get("Value") == "true" for t in tags)
    except Exception:  # noqa: BLE001 — si no se puede resolver, seguimos el flujo normal
        return False


# ─────────────────────────────────────────────────────────────
# Notificacion (SNS)
# ─────────────────────────────────────────────────────────────
EMOJI = {
    "CRITICA": "🔴", "ALTA": "🟠", "MEDIA": "🟡",
    "BAJA": "🔵", "INFORMATIVA": "⚪",
}


def notificar(group_id, analisis, accion, region, actor):
    sev = (analisis.get("severidad") or "ALTA").upper()
    asunto = f"[Centinela {sev}] {analisis.get('titulo', 'Hallazgo de seguridad')}"[:100]
    cuerpo = f"""{EMOJI.get(sev, '⚠️')} CENTINELA — Auto-Remediacion de Seguridad

Severidad : {sev}
Recurso   : {group_id} ({region})
Autor     : {actor}

▶ Riesgo
{analisis.get('riesgo', '(sin descripcion)')}

▶ Accion tomada
{accion}

▶ Remediacion sugerida (Terraform)
{analisis.get('terraform', '(no provista)')}

▶ Remediacion via CLI
{analisis.get('cli_remediacion', '(no provista)')}

— Generado por Amazon Bedrock ({MODEL_ID})
"""
    if SNS_TOPIC_ARN:
        sns.publish(TopicArn=SNS_TOPIC_ARN, Subject=asunto, Message=cuerpo)
    return cuerpo


# ─────────────────────────────────────────────────────────────
# Handler
# ─────────────────────────────────────────────────────────────
def lambda_handler(event, context):
    # EventBridge envuelve el evento de CloudTrail en 'detail'. Si nos invocan
    # directo (test.sh) puede venir el detail ya en la raiz: soportamos ambos.
    detail = event.get("detail", event)
    region = event.get("region") or detail.get("awsRegion") or os.environ.get("AWS_REGION", "us-east-1")
    actor = (detail.get("userIdentity") or {}).get("arn", "desconocido")
    event_name = detail.get("eventName", "AuthorizeSecurityGroupIngress")

    print(f"[centinela] Evento {event_name} de {actor} en {region}")

    group_id, permisos = parsear_permisos(detail)

    # Los SGs de demostracion (taggeados) NO se tocan aqui: se remedian a mano
    # desde la demo web. Asi los "problemas" persisten tras el deploy.
    if es_sg_demo(group_id):
        print(f"[centinela] {group_id} es SG de demo (centinela-demo=true) -> "
              f"no se remedia automaticamente; lo gestiona la demo web.")
        return {"security_group": group_id, "skipped": "demo", "remediado": False}

    ofensivos = [p for p in permisos if p["ofensivo"]]

    print(f"[centinela] SG={group_id} permisos={len(permisos)} ofensivos={len(ofensivos)}")
    for p in permisos:
        print(f"[centinela]   - {p['resumen']} ofensivo={p['ofensivo']} afecta={p['afectados']}")

    contexto = {
        "evento": event_name,
        "security_group": group_id,
        "region": region,
        "autor": actor,
        "reglas_creadas": [
            {"resumen": p["resumen"], "abierto_a_internet": p["abierto_al_mundo"],
             "puertos_sensibles_afectados": p["afectados"]}
            for p in permisos
        ],
    }

    # 1) Analisis con IA
    analisis = analizar_con_ia(contexto)
    print(f"[centinela] Analisis IA: severidad={analisis.get('severidad')} "
          f"remediar={analisis.get('remediar_automaticamente')}")

    # 2) Decision de remediacion: nuestro detector + recomendacion del modelo + flag global
    debe_remediar = (
        AUTO_REMEDIATE
        and bool(analisis.get("remediar_automaticamente"))
        and bool(ofensivos)
    )

    if debe_remediar:
        try:
            revocadas = revocar(group_id, ofensivos)
            if revocadas:
                accion = (f"✅ REMEDIADO AUTOMATICAMENTE: se revocaron {len(revocadas)} regla(s) "
                          f"insegura(s) del {group_id}. El acceso desde internet quedo cerrado.")
            else:
                debe_remediar = False
                accion = (f"ℹ️ No habia nada que revocar en {group_id}: la regla ya no existia "
                          f"(otra invocacion o una persona la cerro antes).")
            print(f"[centinela] {accion}")
        except Exception as exc:  # noqa: BLE001 — en el taller nunca rompemos el flujo
            accion = (f"⚠️ No se pudo revocar la regla del {group_id}: {exc}. "
                      f"Revisar manualmente.")
            print(f"[centinela] ERROR remediando: {exc}")
    elif ofensivos and not AUTO_REMEDIATE:
        accion = ("🔍 SOLO ANALISIS (AUTO_REMEDIATE=false): se detecto una regla insegura "
                  "pero NO se modifico nada. Aplica la remediacion sugerida manualmente.")
    elif ofensivos:
        accion = ("🔍 La IA NO recomendo remediacion automatica para esta regla; "
                  "se notifica para revision humana.")
    else:
        accion = ("ℹ️ No se detectaron reglas abiertas a internet en puertos sensibles. "
                  "No se requiere accion.")

    # 3) Notificar
    cuerpo = notificar(group_id, analisis, accion, region, actor)

    resultado = {
        "security_group": group_id,
        "severidad": analisis.get("severidad"),
        "remediado": debe_remediar,
        "reglas_ofensivas": len(ofensivos),
        "analisis": analisis,
        "accion": accion,
    }
    print(f"[centinela] RESULTADO: {json.dumps(resultado, ensure_ascii=False)[:800]}")
    return resultado
