# Centinela — Auto-Remediación de Seguridad con Amazon Bedrock

¡Bienvenido al taller práctico! Vas a construir un **motor de SecOps inteligente**:
una arquitectura orientada a eventos (*Event-Driven*) que detecta configuraciones
inseguras en AWS, le pide a una IA que las analice **y las cierra sola**.

El cambio de paradigma: pasamos de una seguridad **reactiva** (te llega un correo y
vas a arreglarlo) a una seguridad **automatizada e inteligente** (la IA ya analizó el
riesgo, ya cerró el hueco y te entregó el código para que no vuelva a pasar).

Usaremos **AWS CloudTrail + Amazon EventBridge** (detección), **AWS Lambda** (orquestación),
**Amazon Bedrock con Claude Sonnet 4.5** (el cerebro), **boto3** (remediación) y
**Amazon SNS** (notificación). Todo desplegado con **AWS CloudFormation**.

---

## ¿Qué diferencia a esto de una alerta tradicional?

| Alerta tradicional (SIEM / correo) | Centinela (este taller) |
|---|---|
| Te avisa que "algo pasó" | Explica **qué** pasó y **por qué** es peligroso |
| Sin contexto ni prioridad | Clasifica severidad (CRÍTICA → INFORMATIVA) |
| Tú investigas el riesgo | La IA describe el **ataque concreto** que habilita |
| Tú buscas cómo arreglarlo | La IA te da el **Terraform** y el **comando CLI** del fix |
| Tú lo cierras a mano (horas/días) | Se cierra **solo, en segundos** |
| Trata todo igual | Distingue lo peligroso (SSH al mundo) de lo legítimo (HTTPS al mundo) |

---

## Prerrequisito único

- Una cuenta de AWS activa (trabajaremos **100% en la nube** con **AWS CloudShell**).
- **Claude Sonnet 4.5** habilitado en Amazon Bedrock (ver [`docs/Guia-Participantes.md`](docs/Guia-Participantes.md), paso 0.1).

---

## Estructura del proyecto

```
.
├── template.yaml           → Infraestructura CloudFormation (todo el stack)
├── deploy.sh               → Script único: empaqueta, sube y despliega
├── destroy.sh              → Script único: elimina todos los recursos
├── test.sh                 → Pruebas (escenarios, e2e real, web, logs)
├── src/
│   └── lambda_function.py  → El "Arquitecto de Seguridad": analiza + remedia
├── src-web/
│   └── web_lambda.js       → Backend Node.js de la demo web (sin npm install)
├── web/                    → Sitio estático (S3): tarjetas de problemas reales
│   ├── index.html          →   analizar con IA + remediar de verdad + re-armar
│   ├── styles.css
│   └── app.js
└── events/                 → Eventos CloudTrail de ejemplo (invocación manual)
    ├── ejemplo-ssh-abierto.json
    └── ejemplo-https-publico.json
```

---

## La arquitectura, pieza por pieza

```
  Alguien abre el puerto 22 a 0.0.0.0/0
                │
                ▼
        ┌───────────────┐     ┌──────────────────┐     ┌─────────────────────┐
        │  CloudTrail   │ ──▶ │   EventBridge    │ ──▶ │  Lambda analyzer     │
        │ (caja negra)  │     │ (regla: ingress) │     │  (Python)            │
        └───────────────┘     └──────────────────┘     └──────────┬──────────┘
                                                                   │
                              ┌────────────────────────────────────┼───────────────┐
                              ▼                                     ▼               ▼
                    ┌──────────────────┐              ┌────────────────────┐  ┌──────────┐
                    │ Amazon Bedrock   │              │ boto3: revoke      │  │ SNS      │
                    │ Claude Sonnet 4.5│              │ security-group rule│  │ (correo) │
                    │ "Arquitecto Sec" │              └────────────────────┘  └──────────┘
                    └──────────────────┘
```

1. **CloudTrail** registra la llamada `AuthorizeSecurityGroupIngress`.
2. **EventBridge** tiene una regla que escucha ese evento y dispara la Lambda.
3. **Lambda** extrae el Security Group y las reglas recién creadas, detecta si abren
   un puerto sensible al mundo, y consulta a **Bedrock**.
4. **Bedrock (Claude)** actúa como Arquitecto de Seguridad: severidad, riesgo, decisión y fix.
5. Si procede, la Lambda **revoca la regla con boto3** y **notifica por SNS**.

> El stack incluye además una **demo web con remediación REAL** (Lambda Node.js + HTTP API +
> sitio S3). Al desplegar, el stack crea **5 Security Groups inseguros de demostración** (los
> "problemas") y la web te deja **analizarlos con la IA y cerrarlos de verdad** con un clic
> (revoca la regla del recurso real), además de **re-armarlos** para repetir la práctica.

## Los "problemas" de la demo (Security Groups reales)

El stack levanta 5 Security Groups en tu VPC por defecto, **taggeados `centinela-demo=true`**:

| SG | Regla insegura | Veredicto esperado |
|---|---|---|
| `centinela-demo-ssh` | TCP 22 → `0.0.0.0/0` | 🔴 CRÍTICA → remediar |
| `centinela-demo-rdp` | TCP 3389 → `0.0.0.0/0` | 🔴 CRÍTICA → remediar |
| `centinela-demo-mysql` | TCP 3306 → `0.0.0.0/0` | 🔴 CRÍTICA → remediar |
| `centinela-demo-all` | TODO el tráfico → `0.0.0.0/0` | 🔴 CRÍTICA → remediar |
| `centinela-demo-https` | TCP 443 → `0.0.0.0/0` | 🔵 BAJA → **NO** remediar (caso seguro) |

> 💡 **¿Por qué no los cierra el camino automático?** El analyzer (event-driven) **ignora** los SGs
> con tag `centinela-demo=true` (los registra y sale sin remediar), para que los problemas
> **persistan** tras el deploy y los cierres tú en la demo. El analyzer **sí** remedia cualquier
> SG **no** taggeado (protección real para cambios reales). Verificado: tras el deploy, el analyzer
> deja los 5 SGs intactos (0 remediaciones automáticas) y los marca como "es SG de demo".

> 🔒 **Seguridad:** la Lambda web valida en código que el SG tenga el tag `centinela-demo=true`
> **antes** de revocar/re-armar. El permiso IAM va amplio por simplicidad del taller; en producción se
> acota también en IAM, porque `revoke`/`authorize` sí admiten el ARN del Security Group y la condición
> `aws:ResourceTag/centinela-demo`.

---

## La Lambda — el cerebro (`src/lambda_function.py`)

Tres responsabilidades, todas auditable por CloudWatch Logs:

| Función | Qué hace |
|---|---|
| `parsear_permisos` | Convierte el evento de CloudTrail al formato de boto3 y detecta reglas "ofensivas" (puerto sensible / todo el tráfico abierto a `0.0.0.0/0` o `::/0`) |
| `analizar_con_ia` | Llama a Claude vía la **Converse API** y obtiene un JSON estructurado: `severidad`, `riesgo`, `remediar_automaticamente`, `terraform`, `cli_remediacion` |
| `revocar` | Ejecuta `ec2.revoke_security_group_ingress` **solo sobre la regla insegura** (no toca el resto del SG) |

La remediación tiene **tres compuertas** que deben cumplirse a la vez:

```python
debe_remediar = (
    AUTO_REMEDIATE                                # 1) flag global del stack
    and analisis["remediar_automaticamente"]      # 2) la IA lo recomienda
    and bool(ofensivos)                           # 3) nuestro detector confirma el riesgo
)
```

> 💡 **Por qué tres compuertas y no solo la IA:** nunca dejamos una acción destructiva a
> merced de una sola señal. El detector determinista (regex de puertos/CIDR) evita que una
> alucinación del modelo cierre algo legítimo, y la IA evita que cerremos a ciegas algo que
> el detector marcó pero que en contexto es válido. Y `AUTO_REMEDIATE=false` permite un modo
> "solo observa" para auditorías.

---

## La infraestructura (`template.yaml`)

El template crea:

1. **Bucket S3 + política** para los logs de CloudTrail.
2. **CloudTrail Trail** (`WriteOnly`, eventos de gestión) — la fuente de los eventos.
3. **Topic SNS** + suscripción de correo opcional.
4. **Rol IAM de la Lambda** — logs + `bedrock:InvokeModel` + `ec2:Revoke...` + `sns:Publish`.
5. **Lambda analizadora** (Python 3.12) + su Log Group.
6. **Regla de EventBridge** (`AuthorizeSecurityGroupIngress`) + permiso de invocación.
7. **5 Security Groups inseguros de demo** (condicionados a `VpcId`, taggeados `centinela-demo`).
8. **Demo web**: bucket S3 (sitio), Lambda Node.js 20 (con permisos `ec2:Describe/Revoke/Authorize`
   para la remediación real), HTTP API (API Gateway) con CORS.

> 💡 **Nota arquitectónica:** EventBridge solo recibe eventos `AWS API Call via CloudTrail`
> **si existe un trail activo** en la región. Por eso el stack crea el trail: sin él, la regla
> de EventBridge nunca se dispararía. Es un detalle que cuesta horas de debug si no se sabe.

### Parámetros útiles

| Parámetro | Default | Para qué |
|---|---|---|
| `AutoRemediate` | `true` | `false` = modo "solo analiza y notifica", no toca nada |
| `NotificationEmail` | `""` | Si lo llenas, te suscribe al topic SNS |
| `ModelId` | `us.anthropic.claude-sonnet-4-5-20250929-v1:0` | El modelo de Bedrock |
| `ProjectName` | `centinela` | Prefijo de todos los recursos |
| `VpcId` | `""` | VPC para los SGs de demo (`deploy.sh` resuelve la default). Vacío = sin SGs de demo |

---

## Desplegar

```bash
bash deploy.sh
# o, para recibir alertas por correo:
EMAIL="tu-correo@ejemplo.com" bash deploy.sh
```

El despliegue tarda ~3–4 minutos. Al terminar:

```bash
source centinela.env
```

---

## Probar

```bash
bash test.sh         # ⭐ Demo estrella: abre el puerto 22 y míralo cerrarse solo
bash test.sh 3389    # RDP   → CRÍTICA, se remedia
bash test.sh 3306    # MySQL → CRÍTICA, se remedia
bash test.sh all     # Todo el tráfico → CRÍTICA, se remedia
bash test.sh 443     # HTTPS → INFORMATIVA, NO se remedia (la IA entiende el contexto)
bash test.sh e2e     # Camino REAL: CloudTrail → EventBridge → Lambda (sin invocar a mano)
bash test.sh web     # Prueba el backend de la demo web
bash test.sh logs    # Tail de los logs de la Lambda
```

> **Probado en vivo (cuenta real, us-east-1):** los 5 escenarios devuelven la severidad
> esperada; SSH/RDP/MySQL/all se remedian y 443 se respeta. El camino `e2e` cerró la regla
> en **menos de 15 segundos** desde la apertura del puerto.

### Demo web con remediación REAL

Abre la **Frontend URL** que imprime `deploy.sh`. Verás los 5 Security Groups reales como tarjetas:

- **Analizar con IA** → el Arquitecto de Seguridad (Bedrock) evalúa el SG real y muestra el contraste
  "alerta tonta" vs análisis con severidad + Terraform + CLI.
- **Remediar ahora** → revoca **de verdad** la regla insegura del SG (la tarjeta pasa a `CERRADO`).
- **Re-armar problemas** → vuelve a abrir las reglas para repetir la demo.

El backend (`src-web/web_lambda.js`) expone 4 acciones por `POST /` (`list` / `analyze` /
`remediate` / `reset`), todas scopeadas por el tag `centinela-demo`. Ejemplo:

```bash
source centinela.env
curl -s -X POST "$WEB_API_URL" -H "content-type: application/json" -d '{"action":"list"}' | python3 -m json.tool
```

> **Probado en vivo (cuenta real, us-east-1):** `list` devuelve 5 problemas; `analyze` da CRÍTICA
> para SSH y BAJA para 443; `remediate` revoca la regla de verdad (estado→cerrado); `reset`
> re-arma los 5. El analyzer event-driven **saltó los 5 SGs de demo** (0 remediaciones automáticas).

### Invocación manual con un evento de ejemplo

```bash
# Edita events/ejemplo-ssh-abierto.json y pon un sg-... real, luego:
aws lambda invoke --function-name centinela-analyzer \
  --payload file://events/ejemplo-ssh-abierto.json \
  --cli-binary-format raw-in-base64-out \
  /tmp/out.json && cat /tmp/out.json | python3 -m json.tool
```

---

## Destruir (evitar costos)

```bash
bash destroy.sh
```

Vacía los buckets (logs + web + despliegue), elimina el stack y limpia los archivos locales.

> ⚠️ CloudTrail genera cargos mínimos mientras esté activo. **No olvides el `destroy.sh`.**

---

## De taller a producción

Esto **no** es un PoC: es la base de un sistema real de SecOps automatizado. Lo que falta
es **operación**, no Bedrock:

- 🛡️ **Más detecciones:** añade `eventName` a la regla de EventBridge (S3 públicos,
  `PutBucketPolicy`, cambios de IAM, RDS públicos…). La Lambda ya está lista para más tipos.
- 🧯 **Human-in-the-loop:** para acciones de alto impacto, en vez de remediar, abre un
  ticket o pide aprobación por Slack antes de ejecutar.
- 🔒 **Menos privilegios:** restringe `bedrock:InvokeModel` al ARN del modelo y `ec2:Revoke...`
  por tags/condición en vez de `*`.
- 🔁 **Multi-región y multi-cuenta:** trail multi-región + bus de eventos centralizado
  (EventBridge en una cuenta de seguridad).
- 🚦 **Guardrails de Bedrock:** filtra PII y limita el alcance de las respuestas del modelo.

---

## Tecnologías utilizadas

- Amazon Bedrock — Claude Sonnet 4.5 (Cross-Region Inference Profile) · Converse API
- AWS CloudTrail (detección de API calls)
- Amazon EventBridge (enrutamiento por eventos)
- AWS Lambda (Python 3.12 + Node.js 20)
- Amazon SNS (notificación)
- Amazon API Gateway (HTTP API) + Amazon S3 (sitio estático)
- AWS CloudFormation (IaC) · AWS IAM · boto3

---

Desarrollado con 🛡️ para AWS Community Day Bolivia 2026 — Julián Andrés Castaño.


## Material del taller

- [Guía de participantes](docs/Guia-Participantes.md), con las capturas de la corrida del 19-08-2026 en us-east-1 (el ID de la cuenta y los de los recursos se sustituyeron por valores de ejemplo).
- [Preguntas frecuentes](docs/FAQ.md).
