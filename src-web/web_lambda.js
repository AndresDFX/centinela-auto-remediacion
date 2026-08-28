// Centinela — Backend de la demo web (Node.js 20) CON REMEDIACIÓN REAL.
//
// Opera sobre los Security Groups de demostración que crea el stack (taggeados
// centinela-demo=true). Acciones (POST /, body JSON {action: ...}):
//   - list      : lista los problemas reales y su estado (abierto/cerrado)
//   - analyze   : el Arquitecto de Seguridad IA (Bedrock) analiza un SG real
//   - remediate : revoca de verdad la regla insegura de un SG (remediación real)
//   - reset     : re-arma los problemas (re-abre las reglas) para repetir la demo
//
// SEGURIDAD: remediate/reset SOLO actúan sobre SGs con tag centinela-demo=true.
// El runtime Lambda Node.js 20 ya trae @aws-sdk/* (no requiere npm install).

const {
  BedrockRuntimeClient,
  ConverseCommand,
} = require("@aws-sdk/client-bedrock-runtime");
const {
  EC2Client,
  DescribeSecurityGroupsCommand,
  RevokeSecurityGroupIngressCommand,
  AuthorizeSecurityGroupIngressCommand,
} = require("@aws-sdk/client-ec2");

const MODEL_ID =
  process.env.MODEL_ID || "us.anthropic.claude-sonnet-4-5-20250929-v1:0";
const REGION = process.env.AWS_REGION || "us-east-1";

const bedrock = new BedrockRuntimeClient({});
const ec2 = new EC2Client({});

// Catálogo de problemas: tag centinela-problema -> regla canónica + metadatos.
const PROBLEMAS = {
  "ssh-22": { label: "SSH (22) abierto a Internet", peligroso: true,
    perm: { IpProtocol: "tcp", FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: "0.0.0.0/0" }] } },
  "rdp-3389": { label: "RDP (3389) abierto a Internet", peligroso: true,
    perm: { IpProtocol: "tcp", FromPort: 3389, ToPort: 3389, IpRanges: [{ CidrIp: "0.0.0.0/0" }] } },
  "mysql-3306": { label: "MySQL (3306) abierto a Internet", peligroso: true,
    perm: { IpProtocol: "tcp", FromPort: 3306, ToPort: 3306, IpRanges: [{ CidrIp: "0.0.0.0/0" }] } },
  "all-traffic": { label: "TODO el tráfico abierto a Internet", peligroso: true,
    perm: { IpProtocol: "-1", IpRanges: [{ CidrIp: "0.0.0.0/0" }] } },
  "https-443": { label: "HTTPS (443) público (caso seguro)", peligroso: false,
    perm: { IpProtocol: "tcp", FromPort: 443, ToPort: 443, IpRanges: [{ CidrIp: "0.0.0.0/0" }] } },
};

const SYSTEM_PROMPT = `Eres un Arquitecto de Seguridad Cloud senior, especializado en AWS.
Recibes la descripción de un evento de seguridad (apertura de un puerto en un Security Group).
Evalúa el riesgo con criterio profesional y propón la solución exacta.
Respondes UNICAMENTE con un objeto JSON válido (sin markdown, sin texto antes ni después) con
EXACTAMENTE estas claves:
{
  "severidad": "CRITICA" | "ALTA" | "MEDIA" | "BAJA" | "INFORMATIVA",
  "titulo": "resumen corto (max 80 caracteres)",
  "riesgo": "2-3 frases con el ataque concreto que esto habilita",
  "remediar_automaticamente": true | false,
  "justificacion": "1 frase: por qué recomiendas (o no) revocar automáticamente",
  "terraform": "bloque Terraform que deja el acceso seguro (usa \\n para saltos de línea)",
  "cli_remediacion": "comando aws ec2 revoke-security-group-ingress que cierra el hueco"
}
Criterios:
- SSH(22), RDP(3389), bases de datos o TODO el tráfico abiertos a 0.0.0.0/0 => CRITICA, remediar=true.
- Puertos web (80, 443) al mundo => esperado: BAJA/INFORMATIVA, remediar=false.
- Origen restringido (no 0.0.0.0/0) => severidad baja, remediar=false.
Responde en español.`;

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "content-type,accept,authorization",
  "Access-Control-Allow-Methods": "POST,OPTIONS",
  "Content-Type": "application/json; charset=utf-8",
};
const reply = (statusCode, body) => ({ statusCode, headers: cors, body: JSON.stringify(body) });

const OPEN_CIDRS = new Set(["0.0.0.0/0", "::/0"]);

// ¿Qué permisos de ingreso del SG están abiertos al mundo? (formato para revoke)
function openIngress(sg) {
  const out = [];
  for (const p of sg.IpPermissions || []) {
    const v4 = (p.IpRanges || []).filter((r) => OPEN_CIDRS.has(r.CidrIp));
    const v6 = (p.Ipv6Ranges || []).filter((r) => OPEN_CIDRS.has(r.CidrIpv6));
    if (v4.length || v6.length) {
      const perm = { IpProtocol: p.IpProtocol };
      if (p.FromPort !== undefined) perm.FromPort = p.FromPort;
      if (p.ToPort !== undefined) perm.ToPort = p.ToPort;
      if (v4.length) perm.IpRanges = v4.map((r) => ({ CidrIp: r.CidrIp }));
      if (v6.length) perm.Ipv6Ranges = v6.map((r) => ({ CidrIpv6: r.CidrIpv6 }));
      out.push(perm);
    }
  }
  return out;
}

function tagOf(sg, key) {
  return (sg.Tags || []).find((t) => t.Key === key)?.Value;
}

function reglasResumen(sg) {
  return (sg.IpPermissions || []).flatMap((p) => {
    const cidrs = [...(p.IpRanges || []).map((r) => r.CidrIp), ...(p.Ipv6Ranges || []).map((r) => r.CidrIpv6)];
    const puerto = p.IpProtocol === "-1" ? "TODO" : (p.FromPort === p.ToPort ? `${p.FromPort}` : `${p.FromPort}-${p.ToPort}`);
    return cidrs.map((c) => ({ proto: p.IpProtocol, puerto, cidr: c }));
  });
}

async function demoSgs() {
  const r = await ec2.send(new DescribeSecurityGroupsCommand({
    Filters: [{ Name: "tag:centinela-demo", Values: ["true"] }],
  }));
  return r.SecurityGroups || [];
}

function sgView(sg) {
  const problema = tagOf(sg, "centinela-problema") || "";
  const meta = PROBLEMAS[problema] || { label: sg.GroupName, peligroso: true };
  const abierto = openIngress(sg).length > 0;
  return {
    groupId: sg.GroupId,
    nombre: sg.GroupName,
    problema,
    label: meta.label,
    peligroso: meta.peligroso,
    estado: abierto ? "abierto" : "cerrado",
    reglas: reglasResumen(sg),
    region: REGION,
  };
}

async function getSgById(groupId) {
  const r = await ec2.send(new DescribeSecurityGroupsCommand({ GroupIds: [groupId] }));
  return (r.SecurityGroups || [])[0];
}

function esDemo(sg) {
  return sg && tagOf(sg, "centinela-demo") === "true";
}

function extractJson(text) {
  try { return JSON.parse(text); } catch (_) {}
  const i = text.indexOf("{"), j = text.lastIndexOf("}");
  if (i !== -1 && j > i) { try { return JSON.parse(text.slice(i, j + 1)); } catch (_) {} }
  return { severidad: "ALTA", titulo: "Análisis no parseable",
    riesgo: "El modelo no devolvió JSON válido.", remediar_automaticamente: false,
    justificacion: "Respuesta inválida.", terraform: "", cli_remediacion: "" };
}

async function analizar(sg) {
  const view = sgView(sg);
  const reglasTxt = view.reglas.map((r) => `proto=${r.proto} puerto=${r.puerto} origen=${r.cidr}`).join("; ");
  const evento = `Security Group ${sg.GroupId} (${REGION}): reglas de ingreso actuales -> ${reglasTxt || "(ninguna)"}.`;
  const out = await bedrock.send(new ConverseCommand({
    modelId: MODEL_ID,
    system: [{ text: SYSTEM_PROMPT }],
    messages: [{ role: "user", content: [{ text: "Analiza este Security Group real y responde con el JSON especificado:\n\n" + evento }] }],
    inferenceConfig: { maxTokens: 1200, temperature: 0.0 },
  }));
  const analisis = extractJson(out.output.message.content[0].text.trim());
  return { evento, analisis };
}

exports.handler = async (event) => {
  const method = event?.requestContext?.http?.method || event?.httpMethod || "POST";
  if (method === "OPTIONS") return reply(204, {});

  let body = {};
  try { body = event.body ? JSON.parse(event.body) : (typeof event === "object" ? event : {}); }
  catch (_) { return reply(400, { error: "Body JSON inválido" }); }
  const action = body.action || "list";

  try {
    if (action === "list") {
      const sgs = await demoSgs();
      // Orden estable: peligrosos primero, luego por label.
      const items = sgs.map(sgView).sort((a, b) => (b.peligroso - a.peligroso) || a.label.localeCompare(b.label));
      return reply(200, { items, region: REGION });
    }

    if (action === "analyze") {
      const sg = await getSgById(body.groupId);
      if (!esDemo(sg)) return reply(403, { error: "Solo se analizan Security Groups de la demo (tag centinela-demo)." });
      const { evento, analisis } = await analizar(sg);
      return reply(200, { groupId: sg.GroupId, evento, analisis, sg: sgView(sg) });
    }

    if (action === "remediate") {
      const sg = await getSgById(body.groupId);
      if (!esDemo(sg)) return reply(403, { error: "Remediación bloqueada: el SG no es de la demo (tag centinela-demo)." });
      const abiertos = openIngress(sg);
      if (!abiertos.length) return reply(200, { groupId: sg.GroupId, remediado: false, mensaje: "No había reglas abiertas a Internet.", sg: sgView(sg) });
      await ec2.send(new RevokeSecurityGroupIngressCommand({ GroupId: sg.GroupId, IpPermissions: abiertos }));
      const sg2 = await getSgById(sg.GroupId);
      return reply(200, { groupId: sg.GroupId, remediado: true, revocadas: abiertos.length, sg: sgView(sg2) });
    }

    if (action === "reset") {
      const sgs = await demoSgs();
      const resultados = [];
      for (const sg of sgs) {
        const problema = tagOf(sg, "centinela-problema");
        const meta = PROBLEMAS[problema];
        if (!meta) continue;
        try {
          await ec2.send(new AuthorizeSecurityGroupIngressCommand({ GroupId: sg.GroupId, IpPermissions: [meta.perm] }));
          resultados.push({ groupId: sg.GroupId, rearmado: true });
        } catch (e) {
          // InvalidPermission.Duplicate = ya estaba abierto: lo tratamos como OK.
          const dup = String(e?.name || e).includes("Duplicate");
          resultados.push({ groupId: sg.GroupId, rearmado: dup ? true : false, error: dup ? undefined : String(e?.message || e) });
        }
      }
      const sgs2 = await demoSgs();
      return reply(200, { reset: true, resultados, items: sgs2.map(sgView) });
    }

    return reply(400, { error: `Acción desconocida: ${action}` });
  } catch (err) {
    console.error("Error:", err);
    return reply(500, { error: String(err?.message || err) });
  }
};
