# FAQ — Construye un sistema de auto-remediación de seguridad con Amazon Bedrock

Preguntas frecuentes del taller, agrupadas por tema. Si tu duda no está aquí, revisa la
sección **Diagnóstico** de `Guia-Participantes.md`.

---

## Conceptos

### ¿Qué es "auto-remediación"?
Es que la corrección de un problema de seguridad ocurra **sola**, sin que un humano la
dispare. El sistema detecta el problema, decide qué hacer y ejecuta la acción correctiva
(aquí: revocar una regla insegura de un Security Group).

### ¿Qué es una arquitectura "Event-Driven"?
Una que **reacciona a eventos** en vez de revisar el estado periódicamente (*polling*).
Cuando alguien abre un puerto, ese cambio **es** un evento; el sistema actúa en ese instante,
no en la próxima pasada de un cron. Menos latencia, menos costo, más precisión.

### ¿Por qué necesito CloudTrail si solo quiero que EventBridge me avise?
Porque los eventos de **llamadas a la API** (como `AuthorizeSecurityGroupIngress`) llegan a
EventBridge **a través de CloudTrail**. EventBridge solo recibe los `AWS API Call via
CloudTrail` si existe un trail activo en la región. Sin trail, tu regla nunca se dispara.
Es el error #1 que cuesta horas de debug — por eso el template crea el trail por ti.

### ¿Esto reemplaza a un SIEM o a AWS Security Hub?
No. Lo **complementa**. Un SIEM/Security Hub centraliza y correlaciona; este patrón **actúa**
sobre un tipo concreto de evento en segundos. En producción real conviven: Security Hub para
la postura global, y auto-remediación dirigida para los "esto-no-puede-quedar-abierto".

### ¿Por qué Security Groups y no S3 públicos / IAM?
Es el ejemplo más visual y rápido de demostrar (abrir el puerto 22 y verlo cerrarse). Pero el
patrón es idéntico para cualquier mala configuración: agregas el `eventName` a la regla de
EventBridge (`PutBucketPolicy`, `PutBucketPublicAccessBlock`, cambios de IAM…) y enseñas a la
Lambda a parsear ese tipo de evento.

---

## Amazon Bedrock y la IA

### ¿Por qué le pido al modelo que responda en JSON y no en texto?
Porque un componente de software necesita **datos**, no prosa. Con un JSON de esquema fijo
(`severidad`, `remediar_automaticamente`, `terraform`…) la Lambda puede **decidir y actuar**.
Si le pidiéramos un párrafo, tendríamos que parsearlo con expresiones regulares frágiles. El
*system prompt* obliga al modelo a devolver solo JSON, y la Lambda lo valida.

### ¿Qué es la Converse API y por qué la usamos?
Es la API unificada de Bedrock para conversar con cualquier modelo (`bedrock.converse(...)`).
Abstrae las diferencias entre modelos: el mismo código sirve para Claude, Titan, Llama, etc.
Soporta `system`, `messages` y `inferenceConfig` (tokens, temperatura) de forma estándar.

### ¿Por qué `temperature: 0.0`?
Para análisis de seguridad queremos respuestas **deterministas y consistentes**, no creativas.
Temperatura 0 hace que el mismo evento produzca prácticamente el mismo análisis siempre.

### ¿Qué es el "cross-region inference profile" `us.*`?
Un identificador (ej. `us.anthropic.claude-sonnet-4-5-20250929-v1:0`) que enruta tus
invocaciones automáticamente entre us-east-1, us-east-2 y us-west-2 según capacidad
disponible. Mejora throughput y disponibilidad. Solo habilitas el modelo una vez en tu región.

### ¿Cuánto cuesta cada análisis?
Hasta unos 2 centavos de dólar por evento: la salida está topada en 1.200 tokens (`maxTokens`), que con
Sonnet 4.5 (15 USD por millón de tokens de salida) son 1,8 centavos, más la entrada. Una sesión de taller
(decenas de invocaciones) queda por debajo de USD $1.

### ¿Puedo usar Haiku en vez de Sonnet para ahorrar?
Sí. Cambia el parámetro `ModelId` del stack a un perfil de Haiku. Para alto volumen de eventos
con análisis simple, Haiku es más barato y rápido. Para criterio de seguridad con matices
(distinguir SSH peligroso de HTTPS legítimo), Sonnet acierta más. Puedes incluso enrutar:
Haiku para triaje, Sonnet para los CRÍTICOS.

---

## Seguridad de la automatización

### ¿Y si la IA se equivoca y cierra algo importante?
Por eso la remediación pasa por **tres compuertas** que deben cumplirse a la vez:
1. `AUTO_REMEDIATE=true` (flag global del stack).
2. La IA recomienda remediar (`remediar_automaticamente: true`).
3. Un **detector determinista** (regex de puertos sensibles + CIDR `0.0.0.0/0`) confirma que la
   regla es realmente ofensiva.

El detector evita que una alucinación cierre algo legítimo; la IA evita cerrar a ciegas lo que
el detector marcó pero que en contexto es válido. Defensa en profundidad, no fe ciega.

### ¿Cómo lo pruebo sin que toque nada?
Despliega en modo observación:
```bash
AUTO_REMEDIATE=false bash deploy.sh
```
El sistema analiza y notifica, pero **no revoca** ninguna regla. Ideal para validar el criterio
de la IA antes de darle "las manos".

### ¿La Lambda borra todo el Security Group?
No. Revoca **solo la regla insegura** (el permiso exacto: protocolo + puerto + CIDR ofensivo),
reconstruido desde el evento. El resto del Security Group queda intacto.

### ¿Por qué no remedia el puerto 443 abierto al mundo?
Porque abrir HTTPS a `0.0.0.0/0` es **exactamente** lo que hace un balanceador o un servidor
web público. La IA lo clasifica como INFORMATIVA y **no** lo toca. Un script tonto (`if puerto
en lista`) rompería tu web; el Arquitecto entiende el contexto. Ese contraste es el corazón del
taller.

### ¿No es peligroso dar `ec2:RevokeSecurityGroupIngress` a una Lambda?
En el taller usamos permisos amplios por simplicidad. En producción restringes con:
- Condiciones por **tags** (solo SGs etiquetados como gestionables).
- Un **boundary** de permisos.
- Human-in-the-loop para SGs críticos (en vez de revocar, abrir un ticket o pedir aprobación).

### ¿Y si el evento trae texto malicioso (prompt injection)?
Buen punto. En producción añadirías **Guardrails de Bedrock** para filtrar PII y mitigar
prompt injection, y nunca dejarías que el texto libre del evento determine la acción sin la
compuerta del detector determinista.

---

## Arquitectura y decisiones

### ¿Por qué EventBridge + CloudTrail y no AWS Config?
| | AWS Config | EventBridge + CloudTrail |
|---|---|---|
| Modelo | Evalúa snapshots de estado | Reacciona al evento exacto |
| Latencia | Minutos | Segundos a pocos minutos |
| Costo | Por regla + evaluación | Por evento (muy bajo) |
| Ideal para | Compliance/postura continua | Auto-remediación "esto acaba de pasar" |

Config es excelente para *compliance*; EventBridge gana para reaccionar al cambio en el acto.

### ¿Por qué SNS y no enviar directo a Slack/Teams?
SNS es el punto de fan-out neutral: un correo, una cola, una Lambda, un webhook… todos se
suscriben al mismo topic. Para Slack/Teams, suscribes una Lambda (o una integración) al topic
que haga el POST al webhook. Así el código del analizador no se acopla a un canal concreto.

### ¿Por qué el trail es de un solo región y `WriteOnly`?
- **Single-region (us-east-1):** los Security Groups del taller viven ahí; multi-región
  duplicaría costo y eventos sin aportar a la demo.
- **WriteOnly:** `AuthorizeSecurityGroupIngress` es un evento de escritura. Filtrar lecturas
  reduce ruido y costo.

### ¿Cuánto tarda el camino real (CloudTrail → EventBridge → Lambda)?
Variable. CloudTrail entrega los eventos de gestión con una latencia típica de **2–6 minutos**
(a veces segundos, a veces hasta 15 min). En la prueba real de este taller se cerró en **menos
de 15 segundos**, pero no lo garantices en vivo: por eso la demo usa la invocación directa
(instantánea) para enseñar el resultado, y el `e2e` para probar que el camino real funciona.

### ¿Por qué la Lambda se dispara dos veces si pruebo manual y luego real?
Porque la apertura real del puerto (`bash test.sh`) genera una llamada a la API que CloudTrail
captura y reenvía por EventBridge, **además** de tu invocación directa. Ver la Lambda actuar dos
veces es esperado y benigno (la segunda vez la regla ya no existe y se maneja con gracia).

---

## La demo web (remediación real)

### ¿La demo web toca recursos reales?
Sí. Al desplegar, el stack crea **5 Security Groups inseguros reales** en tu VPC por defecto (los
"problemas"). En la web, **Remediar ahora** ejecuta `ec2:RevokeSecurityGroupIngress` de verdad sobre
ese SG: la regla insegura desaparece. No es una simulación.

### ¿Por qué el camino automático (analyzer) no cierra esos 5 SGs en el deploy?
Porque están taggeados `centinela-demo=true` y el analyzer los **ignora** a propósito (los registra
en logs como "es SG de demo" y sale sin remediar). Así los problemas **persisten** tras el deploy y
los cierras tú en la demo. El analyzer **sí** remedia cualquier SG **no** taggeado: la protección
automática sigue activa para cambios reales.

### ¿Cómo repito la demo si ya cerré los problemas?
Con el botón **⟳ Re-armar problemas (reset)**: la Lambda web vuelve a abrir las reglas inseguras de
los 5 SGs de demo. Puedes repetir la práctica cuantas veces quieras.

### ¿Es seguro tener un endpoint web que revoca reglas sin login?
La ruta `POST /` está abierta por simplicidad del taller, pero la Lambda **valida en código** que el
SG tenga el tag `centinela-demo=true` **antes** de revocar o re-armar. El permiso IAM va
amplio por simplicidad del taller (`revoke`/`authorize` sí se pueden acotar por el ARN del SG y su tag), y el endpoint **solo puede tocar los SGs de la
demo** — nunca otros Security Groups de tu cuenta. En producción, además, le pondrías Cognito/IAM/WAF.

### ¿Por qué el de HTTPS (443) no se remedia?
Es el caso de contraste: exponer 443 a `0.0.0.0/0` es legítimo (un balanceador, una web pública). La
IA lo clasifica BAJA/INFORMATIVA y **no** lo remedia. Demuestra que el sistema entiende el contexto,
no aplica un `if puerto == 22`.

### ¿La web necesita una VPC?
Sí, los SGs de demo se crean en tu **VPC por defecto** (`deploy.sh` la resuelve sola). Si la cuenta no
tiene default VPC, el stack despliega igual pero sin SGs de demo (la web muestra la lista vacía). Crea
una con `aws ec2 create-default-vpc --region us-east-1` y redespliega.

## Operación y producción

### ¿Cómo agrego más tipos de detección?
1. Añade el `eventName` a la regla de EventBridge (ej. `PutBucketPublicAccessBlock`).
2. Enseña a la Lambda a parsear ese tipo de evento y a construir el contexto para la IA.
3. (Opcional) Ajusta el *system prompt* con criterios para ese recurso.

### ¿Funciona multi-cuenta?
Sí, es el patrón típico de un SOC: trails de varias cuentas reenvían a un **bus de eventos
centralizado** en una cuenta de seguridad, donde vive una sola Lambda remediadora con roles
*cross-account*.

### ¿Puedo correrlo en modo multi-tenant (50 alumnos en una sola cuenta)?
Este taller está pensado para **una cuenta por participante** (single-tenant). El `deploy.sh`
detecta usuarios IAM y agrega un sufijo a los nombres para evitar colisiones, **pero** AWS limita
a **5 trails de CloudTrail por región**: más de 5 stacks en la misma cuenta fallarían al crear el
trail. Además, EventBridge entrega los eventos al **bus por defecto** de toda la cuenta, así que
las reglas de varios alumnos se dispararían entre sí. Para multi-tenant real necesitarías **un
único trail compartido** y aislar por bus de eventos o por tags. Recomendación: una cuenta por
persona.

### ¿Esto es un PoC o sirve en producción?
La **arquitectura** es de producción (es un mini-SOAR). Lo que falta es **operación**: menos
privilegios, más detecciones, observabilidad, Guardrails, human-in-the-loop para lo crítico, y
pruebas. No falta Bedrock; falta endurecerlo.

---

## Problemas comunes

### El stack quedó en `ROLLBACK_COMPLETE`.
Un intento previo falló. `bash destroy.sh` y vuelve a `bash deploy.sh`.

### `test.sh` dice "No hay VPC por defecto".
Tu cuenta no tiene default VPC. Créala: `aws ec2 create-default-vpc --region us-east-1`.

### La regla no se cierra aunque la IA diga CRÍTICA.
Revisa que `AUTO_REMEDIATE=true` (variable de entorno de la Lambda) y que el rol conserve la
política `Ec2Remediation`. Si corriste el escenario dos veces sobre el mismo SG, la regla ya no
existe — crea uno nuevo.

### El camino `e2e` no cierra la regla.
Verifica que el trail esté logueando:
```bash
aws cloudtrail get-trail-status --name centinela-trail --region us-east-1 \
  --query "{IsLogging:IsLogging,Latest:LatestDeliveryTime}"
```
Si `IsLogging` es `true`, solo es la latencia de CloudTrail; espera unos minutos más.

### `AccessDeniedException` al invocar el modelo.
Sonnet 4.5 no está habilitado en tu cuenta. Repite el paso **0.1** de la guía.

### La web da `HTTP 500`.
Abre DevTools (F12 → Network), mira el body del POST a `execute-api`, y revisa
`aws logs tail /aws/lambda/centinela-web-demo`. Suele ser modelo no habilitado o permiso IAM.

---

## Limpieza y costos

### ¿Cuánto cuesta dejar esto corriendo?
Casi nada, pero **no es cero**: CloudTrail y los buckets generan cargos mínimos continuos.
Bedrock/Lambda/SNS solo cobran cuando se usan.

### ¿Qué borra `destroy.sh`?
Todo: vacía los buckets (logs + web + despliegue), elimina el stack completo (incluido el
trail) y limpia los archivos locales. Tras ejecutarlo, no debería quedar nada consumiendo.

---

*Workshop: Construye un sistema de auto-remediación de seguridad — Bedrock + CloudFormation — Bolivia 2026*
