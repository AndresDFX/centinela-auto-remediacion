# Guía para participantes — Construye un sistema de auto-remediación de seguridad

**Workshop:** Construye un sistema de auto-remediación de seguridad con Amazon Bedrock
**Ponente:** Julián Andrés Castaño
**Comunidad:** AWS Community Day Bolivia 2026
**Duración estimada:** 60–75 min
**Modalidad:** 100% en la nube (AWS CloudShell), no requiere instalación local

---

> 📷 **Los pantallazos de terminal son de una corrida real**, no recreaciones: el taller se
> desplegó completo contra una cuenta de AWS el **19 de agosto de 2026** (`us-east-1`), se
> ejecutaron los escenarios y se borró todo al terminar. La salida literal está en
> [`salidas-reales/`](salidas-reales/).


## Qué vas a construir

Con un único `bash deploy.sh` vas a desplegar en tu cuenta un motor de SecOps que detecta
configuraciones inseguras y las cierra solo:

1. **Detección en tiempo real** — **AWS CloudTrail** y **Amazon EventBridge** capturan el evento
   exacto en que alguien abre un puerto peligroso (por ejemplo el 22/SSH a `0.0.0.0/0`).
2. **Análisis con IA** — una **AWS Lambda** recibe el evento y le pide a **Amazon Bedrock**
   (Claude Sonnet 4.5) que actúe como Arquitecto de Seguridad: evalúa la gravedad, explica el
   riesgo y redacta el **Terraform** y el **comando de AWS CLI** para arreglarlo.
3. **Remediación y aviso** — si la IA lo recomienda, la Lambda **revoca la regla insegura** con
   boto3 y publica el análisis en un topic de **Amazon SNS** (correo).

Además el stack crea **5 Security Groups inseguros reales** en tu cuenta y una **demo web** en
**Amazon S3** desde la que puedes analizarlos con la IA y **cerrarlos de verdad** con un clic.

![Diagrama 2 — detectar (CloudTrail y EventBridge) y analizar y remediar (Lambda, Bedrock, SNS)](capturas/diagrams-claro/s2.png)
*Pie: la fila de arriba es la detección; la de abajo, la decisión y la acción. El paso 7 es el que cierra el hueco.*

> 🎯 **La idea:** pasamos de una seguridad reactiva ("te llegó un correo, ve y arréglalo") a una
> automatizada ("ya lo analicé, ya lo cerré, y aquí está el fix para que no vuelva a pasar").

---

## Prerrequisitos

| Requisito | Detalle |
|---|---|
| Cuenta de AWS activa | Personal o de taller |
| Región | **us-east-1** (N. Virginia) |
| Acceso al modelo | Habilitar **Claude Sonnet 4.5** en Amazon Bedrock (Paso 0.1) |
| Navegador | Chrome, Edge o Firefox actualizado |
| Conocimientos | Nivel intermedio: terminal, nociones de AWS IAM y de Security Groups |

No instalas nada: todo el taller corre desde **AWS CloudShell**, en el navegador.

El gasto de una sesión es **inferior a USD $1** (todo es pago por uso) y al final se apaga con
`bash destroy.sh` — está en el **Paso 7** y no es opcional.

> ⚠️ **Cuidado:** este sistema **revoca reglas de Security Groups de tu cuenta**. Solo toca reglas
> que abren puertos sensibles a `0.0.0.0/0`, y solo en la cuenta donde lo despliegas. Aun así,
> úsalo en una **cuenta de pruebas**, nunca en producción.

---

## Paso 0 — Preparación del entorno

### 0.1 Habilitar acceso a Claude Sonnet 4.5

1. Entra a la consola de AWS y ponte en la región **N. Virginia (us-east-1)** (esquina superior derecha).
2. Busca **Amazon Bedrock**.
3. En el menú lateral, **Model catalog**.
4. Busca **Claude Sonnet 4.5** (Anthropic).
5. Pulsa **Open in Playground**.
6. AWS te pide un formulario breve de uso. Escribe algo como:

   ```text
   Educational purposes for a security auto-remediation workshop
   ```

7. Confirma. El modelo queda habilitado en tu cuenta.

El taller invoca el **cross-region inference profile** `us.anthropic.claude-sonnet-4-5-20250929-v1:0`,
que enruta a us-east-1, us-east-2 o us-west-2 según capacidad. Habilitas el modelo una sola vez.
Te llegará un correo con el asunto **"You accepted an AWS Marketplace offer"** y un cargo de **$0.00**.

📷 **Pantallazo pendiente:** consola de Amazon Bedrock → Model catalog → tarjeta de Claude Sonnet 4.5
con el estado **Available to use**, con el selector de región mostrando **N. Virginia**.

---

### 0.2 Abrir AWS CloudShell y fijar la región

1. En la barra superior de la consola, pulsa el icono de **terminal** (CloudShell).
2. Espera a que inicialice (10–20 s).
3. **Lo primero que ejecutas**, para fijar la región de toda la sesión:

   ```bash
   export AWS_REGION=us-east-1
   aws configure set region us-east-1
   ```

4. Verifica el entorno:

   ```bash
   aws sts get-caller-identity
   aws --version
   echo "Region: ${AWS_REGION}"
   ```

   Tienes que ver tu **Account**, tu **Arn**, `aws-cli/2.x` y `Region: us-east-1`.

> ⚠️ **Cuidado:** CloudShell arranca con la región según tu geografía. El trail de CloudTrail y la
> regla de EventBridge de este taller son de **us-east-1**: si abres un puerto en otra región, el
> evento no llega a tu Lambda. Si `deploy.sh` detecta otra región te avisa con
> `⚠️ ADVERTENCIA: estas desplegando en '<region>', no en us-east-1` y espera 5 s para que canceles.

> 💡 **Truco:** si CloudShell dice que está lleno, **Actions → Delete AWS CloudShell home directory**
> y reábrelo. Al reabrir, **repite el `export AWS_REGION=us-east-1`**.

![AWS CloudShell mostrando cuenta, identidad y region](capturas/cloudshell-identidad.png)
*Pie: comprueba que la region dice `us-east-1` antes de seguir. Es el error mas comun del taller.*

---

### 0.3 Clonar el código del taller

```bash
git clone https://github.com/AndresDFX/centinela-auto-remediacion.git
cd centinela-auto-remediacion
ls
```

Estructura clave:

```text
.
├── template.yaml            → toda la infraestructura (AWS CloudFormation)
├── deploy.sh                → empaqueta, sube y despliega TODO en un comando
├── destroy.sh               → elimina TODO al final
├── test.sh                  → escenarios de prueba (22 | 3389 | 3306 | all | 443 | e2e | web | logs)
├── src/
│   └── lambda_function.py   → el "Arquitecto de Seguridad" (analiza y remedia)
├── src-web/
│   └── web_lambda.js        → backend Node.js de la demo web
├── web/                     → sitio estático en S3 (index.html, app.js, styles.css)
└── events/                  → eventos de CloudTrail de ejemplo
```
![Los 23 recursos que crea el stack, listados por CloudFormation](capturas/cfn-recursos.png)
*Pie: 23 recursos de un solo `template.yaml`. Ese es el argumento de la infraestructura como código.*

Todo lo demás se ejecuta **desde esta carpeta**: `deploy.sh`, `test.sh` y `destroy.sh` leen aquí sus
archivos de estado (`centinela.env`, `.deploy-state`).

---

### 0.4 Validaciones antes de desplegar

**(a) ¿Está el modelo en la región?**

```bash
aws bedrock list-foundation-models \
  --region us-east-1 \
  --query "modelSummaries[?contains(modelId, 'sonnet-4-5')].modelId" \
  --output table
```

Debe aparecer `anthropic.claude-sonnet-4-5-20250929-v1:0`. Ojo: esto confirma que el modelo existe
en la región, **no** que tengas acceso. La prueba real es el Paso 2: si ahí sale
`AccessDeniedException`, te falta el Paso 0.1.

**(b) ¿Tienes VPC por defecto?** Ahí se crean los Security Groups de la demo.

```bash
aws ec2 describe-vpcs --region us-east-1 \
  --filters Name=isDefault,Values=true \
  --query "Vpcs[0].VpcId" --output text
```

Tiene que imprimir un `vpc-...`. Si imprime `None`:

```bash
aws ec2 create-default-vpc --region us-east-1
```

**(c) ¿Hay un stack residual de un intento anterior?**

```bash
aws cloudformation describe-stacks --region us-east-1 \
  --query "Stacks[?starts_with(StackName,'centinela')].[StackName,StackStatus]" \
  --output table
```

Si no imprime nada, estás limpio. Si ves `ROLLBACK_COMPLETE` o cualquier `*_FAILED`, corre
`bash destroy.sh` antes de desplegar.

---

## Paso 1 — Desplegar la infraestructura (3–4 min)

![Diagrama 7 — pipeline de deploy.sh: empaqueta, sube a S3, despliega, parchea la web y escribe centinela.env](capturas/diagrams-claro/s7.png)
*Pie: fíjate en la flecha del paso 4 al 5, «la URL nace aquí». Hasta que CloudFormation no devuelve los outputs no se sabe a qué API tiene que llamar `app.js`: por eso el sitio web se publica al final y no al principio.*

Un solo comando. Conviene guardar el log:

```bash
bash deploy.sh 2>&1 | tee deploy.log
```

> 💡 **Truco:** ¿quieres las alertas por correo? Corre esta variante **en vez** del comando anterior.
> AWS te mandará un email para **confirmar** la suscripción a Amazon SNS.

```bash
EMAIL="tu-correo@ejemplo.com" bash deploy.sh
```

Lo que hace el script:

1. Crea el bucket de despliegue `centinela-deploy-<ACCOUNT_ID>-<timestamp>` y lo anota en `.deploy-state`.
2. Empaqueta `src/lambda_function.py` como `analyzer.zip` y lo sube a S3.
3. Empaqueta `src-web/web_lambda.js` como `web_lambda.zip` (el runtime Node.js 20 ya trae el SDK de AWS: no hay `npm install`).
4. Resuelve tu **VPC por defecto**, donde se crearán los 5 Security Groups inseguros de la demo.
5. Despliega el stack con AWS CloudFormation: CloudTrail, EventBridge, las dos Lambda, SNS, IAM, los 5 Security Groups y la demo web.
6. Publica el sitio en S3 reemplazando el marcador `__API_URL__` de `app.js` por la URL real del HTTP API de **Amazon API Gateway**.
7. Escribe `centinela.env` con los nombres y ARNs de los recursos.

Al final imprime:

```text
✅ Despliegue completado.
    Lambda analizadora : centinela-analyzer
    Topic SNS alertas  : arn:aws:sns:us-east-1:<ACCOUNT_ID>:centinela-alertas
    CloudTrail         : centinela-trail
    Regla EventBridge  : centinela-sg-ingress

🌐 Frontend URL (demo comparativa, HTTP): http://centinela-webfrontendbucket-XXXX.s3-website-us-east-1.amazonaws.com
    HTTP API (backend, HTTPS):           https://<api-id>.execute-api.us-east-1.amazonaws.com/

Para cargar las variables en tu shell:  source centinela.env
Para probar:                            bash test.sh
```

Carga las variables en tu shell (guarda también la URL de la web, la vas a necesitar en el Paso 5):

```bash
source centinela.env
echo "Lambda: $ANALYZER_FN | Trail: $TRAIL_NAME"
echo "Web:    $FRONTEND_URL"
```

![La salida final de deploy.sh con los cuatro recursos y las dos URLs](capturas/deploy-salida.png)
*Pie: apunta la **Frontend URL**: es la web de la demo. El **HTTP API** es su backend.*

### Cómo se llaman tus recursos

`deploy.sh` detecta si tu identidad es un **usuario de IAM** y, si lo es, le pone tu nombre de
usuario como sufijo a todo, para que varios participantes desplieguen en la misma cuenta sin pisarse:

| Recurso | Si eres rol/root | Si eres el usuario IAM `ana` |
|---|---|---|
| Stack de CloudFormation | `centinela` | `centinela-ana` |
| Lambda analizadora | `centinela-analyzer` | `cen-ana-analyzer` |
| Lambda de la demo web | `centinela-web-demo` | `cen-ana-web-demo` |
| Trail de CloudTrail | `centinela-trail` | `cen-ana-trail` |
| Regla de EventBridge | `centinela-sg-ingress` | `cen-ana-sg-ingress` |
| Topic de SNS | `centinela-alertas` | `cen-ana-alertas` |
| Security Groups de la demo | `centinela-demo-ssh`, `-rdp`, `-mysql`, `-all`, `-https` | `cen-ana-demo-ssh`, … |

> 💡 **Truco:** no teclees los nombres a mano. `source centinela.env` te deja `$ANALYZER_FN`,
> `$TRAIL_NAME`, `$RULE_NAME`, `$TOPIC_ARN`, `$WEB_API_URL` y `$FRONTEND_URL` ya resueltos, y
> `test.sh` los lee solo si lo corres desde esta carpeta.

---

## Paso 2 — El momento "wow": abre un puerto y míralo cerrarse solo

Un comando crea un Security Group de prueba, **abre el puerto 22 al mundo** (el error humano de
siempre), invoca al Arquitecto de Seguridad y verifica si cerró el hueco:

```bash
bash test.sh
```

Salida:

```text
════════════════════════════════════════════════════════
 ESCENARIO: SSH (22) abierto a internet — debería ser CRÍTICO y remediarse
════════════════════════════════════════════════════════
· SG de prueba creado: sg-0ec42009cd64a1682
· Abriendo el puerto al mundo (simulando el error humano)...
· Invocando al analizador (Bedrock)...

── Análisis del Arquitecto de Seguridad IA ──
  Severidad : CRITICA
  Título    : SSH (puerto 22) expuesto a Internet en sg-0ec42009...
  Riesgo    : Cualquier atacante puede intentar acceso SSH por fuerza bruta...
  Remediado : True  (✅ REMEDIADO AUTOMATICAMENTE: se revocaron 1 regla(s)...)

  Terraform sugerido:
    resource "aws_security_group_rule" "ssh_restricted" { ... }

· Verificando el Security Group tras la remediación...
  ✅ La regla insegura YA NO existe — Centinela la cerró.
· Limpiando SG de prueba sg-0ec42009cd64a1682...
```

![La verificación tras remediar: la regla insegura ya no existe](capturas/test-22-verificado.png)
*Pie: el script vuelve a consultar el Security Group. No se fía del veredicto de la IA: lo comprueba.*

El script borra su propio Security Group de prueba al terminar. La IA tarda unos 7–9 s en responder.

> 💡 **Truco:** aquí la Lambda se invoca **directo**, con un evento sintético del mismo formato que
> entrega EventBridge. Así ves el resultado al instante. El camino real (Paso 4) hace exactamente lo
> mismo, pero CloudTrail tarda minutos en propagar el evento.

![El analisis de Claude sobre el puerto 22: severidad CRITICA y remediado](capturas/test-22-remediado.png)
*Pie: `Severidad: CRITICA` y `Remediado: True`, con el motivo escrito en espanol.*

---

## Paso 3 — Más escenarios (la inteligencia se ve en el contraste)

```bash
bash test.sh 3389   # RDP abierto al mundo
bash test.sh 3306   # MySQL abierto al mundo
bash test.sh all    # TODO el tráfico al mundo
bash test.sh 443    # HTTPS público: el caso legítimo
```

| Escenario | Severidad esperada | ¿Remedia? | Por qué |
|---|---|---|---|
| `22` (SSH) | 🔴 CRITICA | ✅ Sí | Puerta de entrada #1 a fuerza bruta |
| `3389` (RDP) | 🔴 CRITICA | ✅ Sí | Escritorio remoto expuesto: ransomware |
| `3306` (MySQL) | 🔴 CRITICA | ✅ Sí | Exfiltración directa de la base de datos |
| `all` (todo) | 🔴 CRITICA | ✅ Sí | La instancia entera expuesta |
| `443` (HTTPS) | 🔵 BAJA o ⚪ INFORMATIVA | ❌ **No** | Es lo normal para un servicio web público |

En el caso `443` la última línea **no** es un `✅`, y eso es lo correcto:

```text
  ⚠️  La regla sigue abierta (esperado en el caso seguro 443, o si AUTO_REMEDIATE=false).
```

> 🎯 **La idea:** la IA no remedia lo legítimo. Abrir HTTPS al mundo es exactamente lo que hace un
> balanceador de carga. No es un `if puerto == 22`: es criterio sobre el contexto.

Y no depende de una sola señal. Para revocar algo tienen que abrirse **tres compuertas**:

![Diagrama 6 — las tres compuertas: AUTO_REMEDIATE, la recomendación de la IA y el detector de reglas fijas](capturas/diagrams-claro/s6.png)
*Pie: si cualquiera de las tres dice "no", el sistema solo avisa. Nunca toca nada.*

> 💡 **Truco:** para ver el sistema en modo "solo analiza y avisa", despliega con
> `AUTO_REMEDIATE=false bash deploy.sh`. La compuerta 1 queda cerrada y la Lambda te manda el
> análisis sin modificar ni una regla.

![El mismo sistema ante HTTPS 443: severidad INFORMATIVA y sin remediar](capturas/test-443-no-remediado.png)
*Pie: el contraste: aqui `Severidad: INFORMATIVA` y `Remediado: False`. El mismo codigo, otra decision.*

---

## Paso 4 — El camino real: end-to-end con CloudTrail y EventBridge

Hasta aquí invocamos la Lambda a mano. Ahora abrimos un puerto y **no tocamos nada más**.

![Diagrama 3 — secuencia: abres el puerto, CloudTrail avisa a EventBridge, la Lambda consulta a Bedrock y revoca](capturas/diagrams-claro/s3.png)
*Pie: nadie invoca la Lambda en este camino. El disparador es el propio evento de la API.*

```bash
bash test.sh e2e
```

![El camino real cerrando la regla sin que nadie invoque la Lambda](capturas/e2e-automatico.png)
*Pie: la línea que importa es `[t=10s] La regla fue revocada AUTOMÁTICAMENTE`. Nadie tocó la Lambda.*

El script abre el puerto 22 en un Security Group nuevo y sondea cada 10 s **hasta 8 minutos**
esperando que el sistema lo cierre solo. Cada minuto te da señales de vida
(`· t=60s, aún abierta, esperando a CloudTrail...`, luego `t=120s`, `t=180s`…). Cuando cierra:

```text
  ✅ [t=10s] La regla fue revocada AUTOMÁTICAMENTE por el camino real.
```

> ⚠️ **Cuidado:** CloudTrail entrega los eventos de gestión a EventBridge con latencia variable.
> En la prueba que hicimos el puerto quedó cerrado en **menos de 15 segundos**, pero lo típico son
> **2 a 6 minutos** y puede irse a más. No es instantáneo: es el precio de capturar **cualquier**
> llamada a la API sin instrumentar nada. Por eso en la demo en vivo se usa el Paso 2.

Mientras esperas, mira llegar el evento (Ctrl+C para salir):

```bash
bash test.sh logs
```

Busca estas líneas:

```text
[centinela] Evento AuthorizeSecurityGroupIngress de arn:aws:iam::<ACCOUNT_ID>:user/... en us-east-1
[centinela] SG=sg-... permisos=1 ofensivos=1
[centinela] Analisis IA: severidad=CRITICA remediar=True
[centinela] ✅ REMEDIADO AUTOMATICAMENTE: se revocaron 1 regla(s) insegura(s) del sg-...
```

![La traza de la Lambda en CloudWatch Logs, del evento al remediado](capturas/logs-e2e-remediado.png)
*Pie: sigue el orden: el evento entra, se analiza, y la ultima linea dice `REMEDIADO AUTOMATICAMENTE`.*

---

## Paso 5 — La demo web con remediación REAL

El stack dejó **5 Security Groups inseguros reales** en tu cuenta. La web los lista, los analiza con
la IA y los **cierra de verdad**.

![Diagrama 4 — la web lista los SGs abiertos y de ahí salen tres acciones: analizar, remediar y re-armar](capturas/diagrams-claro/s4.png)
*Pie: los tres botones de la web y qué hace cada uno sobre el recurso real.*

**1. Abre la Frontend URL** que imprimió `deploy.sh` (`echo $FRONTEND_URL` si la perdiste). Verás una
tarjeta por problema, con su `sg-...`, la regla insegura y el estado `ABIERTO`:

![Tablero de Centinela con los 5 Security Groups de demo, todos en estado ABIERTO](capturas/ui-problemas.png)
*Pie: arriba a la derecha, el contador `5 recursos · 5 con problemas abiertos`. La tarjeta de HTTPS (443) es la única con borde azul: es el caso legítimo.*

| Problema | Regla insegura | Veredicto de la IA |
|---|---|---|
| 🔴 SSH (22) | `tcp/22 ← 0.0.0.0/0` | CRITICA → remediar |
| 🔴 RDP (3389) | `tcp/3389 ← 0.0.0.0/0` | CRITICA → remediar |
| 🔴 MySQL (3306) | `tcp/3306 ← 0.0.0.0/0` | CRITICA → remediar |
| 🔴 TODO el tráfico | `-1/TODO ← 0.0.0.0/0` | CRITICA → remediar |
| 🔵 HTTPS (443) | `tcp/443 ← 0.0.0.0/0` | BAJA → **no** remediar |

**2. 🧠 Analizar con IA** abre una ventana con el contraste: **📟 Alerta tradicional** a la izquierda
contra **🧠 Arquitecto de Seguridad IA** a la derecha. El backend le manda a Claude las reglas
actuales de **ese** Security Group, así que el análisis es real:

![Ventana de análisis: alerta tradicional sin prioridad frente al análisis de la IA con severidad CRITICA, Terraform y comando CLI](capturas/ui-analisis-ia.png)
*Pie: la columna izquierda dice `Prioridad: (sin clasificar)`. La derecha trae severidad, el ataque concreto, el Terraform y el `aws ec2 revoke-security-group-ingress` con el `sg-...` real.*

**3. Remediar** revoca de verdad la regla. La tarjeta pasa a `✓ CERRADO`, la regla se sustituye por
`regla revocada ✅` y el botón queda en `✓ Remediado`:

![El SG de SSH en estado CERRADO mientras los otros cuatro siguen ABIERTO](capturas/ui-remediado.png)
*Pie: la barra de estado confirma `1 regla(s) revocada(s). Remediación real aplicada.` Los otros cuatro siguen abiertos: solo tocó el que pulsaste.*

**4. ⟳ Re-armar problemas** vuelve a abrir todas las reglas de demo (te pide confirmación) para
repetir la práctica cuantas veces quieras. **↻ Refrescar** solo recarga el estado.

### Verlos en la consola de AWS

Cada tarjeta tiene un enlace **🔗 consola** que abre **ese** Security Group en la consola de
Amazon EC2, en otra pestaña. Úsalo para comprobar el antes y el después:

1. Antes de remediar, abre **🔗 consola** del de SSH: en **Inbound rules** está `SSH 22 0.0.0.0/0`.
2. Vuelve a la web y pulsa **Remediar**.
3. Refresca la consola: la regla **ya no está**.

También puedes ir a **EC2 → Security Groups** y buscar `centinela-demo-`.

📷 **Pantallazo pendiente:** consola de EC2 → Security Groups → `centinela-demo-ssh`, pestaña
**Inbound rules**, dos capturas: una con la regla `SSH 22 0.0.0.0/0` y otra ya sin ninguna regla.

> 🎯 **La idea:** deja el de 443 abierto mientras cierras los otros cuatro. Esa pantalla —cuatro
> cerrados y el legítimo intacto— es todo el argumento del taller.

> 💡 **Truco:** ¿por qué el camino automático no cerró estos cinco solo, en el despliegue? Porque el
> analyzer **ignora** los Security Groups con el tag `centinela-demo=true` (lo dice en el log:
> `es SG de demo -> no se remedia automaticamente`). Así los problemas te esperan hasta la demo.
> Con cualquier otro Security Group sí remedia solo: eso es el Paso 4.

> ⚠️ **Cuidado:** el botón Remediar solo puede tocar los Security Groups de la demo — el backend
> valida el tag antes de revocar y responde `403` si no lo tiene. La ruta `POST /` del HTTP API está
> abierta sin autorizador por simplicidad del taller; en producción va detrás de Amazon Cognito,
> IAM o AWS WAF.

> ⚠️ **Cuidado:** dentro de la demo, Remediar revoca **todas** las reglas abiertas a internet de ese
> grupo sin volver a preguntarle a la IA. Si lo pulsas en la tarjeta de HTTPS (443), también la
> cierra: el veredicto de la IA es un consejo para ti, no un candado del botón. Quien decide con el
> veredicto en la mano es el camino automático del Paso 4, no la web.

---

## Paso 6 — (Opcional) Recibir las alertas por correo

Si no desplegaste con `EMAIL=...`, suscríbete ahora:

```bash
source centinela.env
aws sns subscribe --topic-arn "$TOPIC_ARN" \
  --protocol email --notification-endpoint tu-correo@ejemplo.com \
  --region us-east-1
```

Confirma el correo **"AWS Notification - Subscription Confirmation"** y vuelve a correr
`bash test.sh`. Te llegará el análisis completo, con el asunto `[Centinela CRITICA] ...` y el bloque
de Terraform en el cuerpo.

📷 **Pantallazo pendiente:** el correo de SNS abierto, con el asunto `[Centinela CRITICA]` y el
cuerpo mostrando `▶ Riesgo`, `▶ Accion tomada` y `▶ Remediacion sugerida (Terraform)`.

---

## Paso 7 — Limpiar todo

```bash
bash destroy.sh
```

![La salida de destroy.sh: stack, buckets y bucket de despliegue borrados](capturas/destroy-completado.png)
*Pie: el orden importa — primero se vacían los buckets, luego el stack, y al final el bucket de despliegue, que CloudFormation no gestiona.*

| Qué | ¿Lo borra `destroy.sh`? |
|---|---|
| El stack completo: CloudTrail, EventBridge, las dos Lambda, SNS, IAM, HTTP API | ✅ |
| Los 5 Security Groups de la demo | ✅ (son parte del stack) |
| Bucket de logs del trail y bucket del sitio web | ✅ (los vacía y luego los borra el stack) |
| Bucket de despliegue `centinela-deploy-...` | ✅ (lo borra el script; no lo gestiona CloudFormation) |
| Archivos locales `analyzer.zip`, `web_lambda.zip`, `centinela.env`, `.deploy-state` | ✅ |
| Security Groups `centinela-test-*` de un `test.sh` que cortaste con Ctrl+C | ❌ los borras tú |
| El acceso al modelo en Amazon Bedrock | ❌ dejarlo habilitado no cuesta nada |

Termina con `🧹 Limpieza completada. No deberian quedar recursos consumiendo.`

Borra los Security Groups de prueba huérfanos, si quedó alguno:

```bash
for sg in $(aws ec2 describe-security-groups --region us-east-1 \
  --filters "Name=group-name,Values=centinela-test-*" \
  --query "SecurityGroups[].GroupId" --output text); do
  aws ec2 delete-security-group --region us-east-1 --group-id "$sg"
done
```

Y comprueba que no queda stack (si no imprime nada, está limpio):

```bash
aws cloudformation describe-stacks --region us-east-1 \
  --query "Stacks[?starts_with(StackName,'centinela')].[StackName,StackStatus]" \
  --output table
```

> ⚠️ **Cuidado:** lo único que sigue generando cargo si lo dejas es el trail de CloudTrail con su
> bucket. Los logs del taller caducan en 1 día por política de ciclo de vida, y la primera copia de
> eventos de gestión de un trail no tiene costo adicional — pero **corre el `destroy.sh` igual**.

📷 **Pantallazo pendiente:** consola de AWS CloudFormation con el stack `centinela` en estado
`DELETE_COMPLETE` (activa "View deleted stacks" para verlo).

---

## Diagnóstico rápido si algo falla

### Al desplegar

| Síntoma | Causa | Arreglo |
|---|---|---|
| `⚠️ ADVERTENCIA: estas desplegando en '<region>', no en us-east-1` | La región de CloudShell no es us-east-1 | Ctrl+C y repite el Paso 0.2 |
| `Intento N/12: namespace S3 ocupado. Esperando 20 s...` | S3 aún libera el nombre de un bucket borrado | Deja que reintente. Si acaba con `❌ S3 sigue procesando`, espera 5 min y vuelve a `bash deploy.sh` |
| El stack queda en `ROLLBACK_COMPLETE` o `*_FAILED` | Intento previo fallido | `bash destroy.sh` y luego `bash deploy.sh` |
| `deploy.sh` aborta con un error de CloudFormation | Un recurso no se pudo crear | Lee el primer `CREATE_FAILED` con el comando de «Logs y comprobaciones» |
| `⚠️ Sin VPC por defecto: no se crearan los SGs de demo` | La cuenta no tiene default VPC | `aws ec2 create-default-vpc --region us-east-1` y vuelve a desplegar |
| Tus comandos con `centinela-analyzer` fallan con `ResourceNotFoundException` | Entraste como usuario de IAM: tus recursos llevan sufijo | `source centinela.env` y usa `$ANALYZER_FN` (mira la tabla del Paso 1) |

### Al probar y en la demo web

| Síntoma | Causa | Arreglo |
|---|---|---|
| `AccessDeniedException` al invocar el modelo | Claude Sonnet 4.5 no habilitado | Repite el Paso 0.1 |
| `ThrottlingException` en Bedrock | Cuota del modelo | Espera 30 s y reintenta |
| `❌ No hay VPC por defecto en us-east-1` | Sin default VPC | `aws ec2 create-default-vpc --region us-east-1` |
| `Remediado : False` con severidad `CRITICA` | El interruptor global está apagado, o el rol perdió el permiso de EC2 | Revisa `AUTO_REMEDIATE` en las variables de entorno de la Lambda y la política `Ec2Remediation` de su rol |
| `⚠️ No se pudo revocar la regla ...: InvalidPermission.NotFound` | El Security Group ya no existe, o estás fuera de la VPC por defecto y la regla ya no estaba | Normal. La Lambda lo reporta; lanza el escenario de nuevo. En la VPC por defecto revocar una regla que no existe no da error: la Lambda dice «No había nada que revocar» |
| El `e2e` no cierra la regla en 8 min | CloudTrail no ha propagado, o el trail no está grabando | `aws cloudtrail get-trail-status --name "$TRAIL_NAME" --region us-east-1` debe decir `IsLogging: true` |
| Abrí un puerto en un `centinela-demo-*` y no se cerró solo | El analyzer ignora los SGs con tag `centinela-demo` | Es a propósito. Para el camino automático usa `bash test.sh e2e`, que crea un SG normal |
| La Lambda se ejecutó dos veces para el mismo cambio | Probaste a mano y además llegó el evento por CloudTrail | Es lo esperado |
| La web dice `No se encontraron Security Groups de demo (tag centinela-demo)` | El stack se desplegó sin `VpcId` | `aws ec2 create-default-vpc --region us-east-1` y `bash deploy.sh` otra vez |
| La web devuelve `HTTP 500` | Permiso de IAM faltante o modelo no habilitado | F12 → Network → mira el body del `POST` a `execute-api`, y los logs de la Lambda `-web-demo` |
| `Remediar` responde `No había reglas abiertas a Internet` | Ese Security Group ya estaba cerrado | Pulsa **⟳ Re-armar problemas** |
| `ResourceNotFoundException` al hacer tail del log de la web | La Lambda de la web todavía no se ha invocado: su log group no existe | Abre la web una vez y repite el comando |

### Logs y comprobaciones

```bash
source centinela.env

# Lambda analizadora/remediadora
aws logs tail "/aws/lambda/${ANALYZER_FN}" --since 15m --region us-east-1

# Backend de la demo web (mismo prefijo de proyecto que la analizadora)
aws logs tail "/aws/lambda/${ANALYZER_FN%-analyzer}-web-demo" --since 15m --region us-east-1

# ¿El trail está grabando de verdad?
aws cloudtrail get-trail-status --name "$TRAIL_NAME" --region us-east-1 \
  --query "{IsLogging:IsLogging,Latest:LatestDeliveryTime}"

# ¿Responde el backend de la web? Devuelve el JSON con los 5 problemas
bash test.sh web
```

¿Por qué falló el despliegue? Esto resuelve el nombre de tu stack (con sufijo o sin él) y saca solo
los recursos que fallaron:

```bash
aws cloudformation describe-stack-events --region us-east-1 \
  --stack-name "$(aws cloudformation describe-stacks --region us-east-1 \
    --query "Stacks[?starts_with(StackName,'centinela')].StackName | [0]" --output text)" \
  --query "StackEvents[?ResourceStatus=='CREATE_FAILED'].[LogicalResourceId,ResourceStatusReason]" \
  --output table
```

---

## Glosario rápido

- **AWS CloudTrail:** registra cada llamada a la API de AWS (quién hizo qué y cuándo). La caja negra de tu cuenta.
- **Amazon EventBridge:** bus de eventos. Una *regla* filtra los eventos de CloudTrail y dispara una acción (aquí, la Lambda).
- **Event-Driven:** la arquitectura reacciona a lo que pasa, en vez de revisar el estado cada cierto tiempo (*polling*).
- **Security Group:** firewall virtual de una instancia. Una regla de ingreso a `0.0.0.0/0` significa "cualquiera en internet puede conectarse".
- **Remediación:** la acción que cierra el hueco. Aquí, `revoke-security-group-ingress` ejecutada con boto3 desde la Lambda.
- **Auto-remediación:** que esa acción ocurra sola, sin que un humano la dispare.
- **Cross-region inference profile:** identificador `us.*` (`us.anthropic.claude-sonnet-4-5-20250929-v1:0`) que enruta las invocaciones entre us-east-1, us-east-2 y us-west-2 según capacidad.
- **Converse API:** la API de Amazon Bedrock que usa la Lambda. Con `temperature: 0.0` y un esquema de JSON fijo, la respuesta del modelo es un dato con el que el código puede decidir.
- **Amazon SNS:** notificaciones. Publicamos el análisis en un *topic* y quien esté suscrito lo recibe.

---

## Recursos

- Repositorio: <https://github.com/AndresDFX/centinela-auto-remediacion>
- Guion de la presentación: `Diapositivas.md`
- Diagramas editables: `Diagramas-Mermaid.md`
- Preguntas frecuentes: `FAQ.md`
- Amazon Bedrock — <https://docs.aws.amazon.com/bedrock/>
- Eventos de CloudTrail en EventBridge — <https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event.html>
