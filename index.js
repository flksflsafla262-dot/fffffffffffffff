"use strict";

const http = require("node:http");
const https = require("node:https");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const net = require("node:net");

const VERSION = "3.0.0";
const ROOT = __dirname;
const CONFIG_FILE = path.join(ROOT, "bot-config.txt");
const DATA_DIR = path.join(ROOT, "data");
const RATE_FILE = path.join(DATA_DIR, "rate-limits.json");
const MAX_BODY = 20 * 1024;
const FORM_TYPES = new Set(["callback", "calculation", "contact", "lead"]);
const FORM_LABELS = {
  callback: "ОБРАТНЫЙ ЗВОНОК",
  calculation: "РАСЧЁТ УПАКОВКИ",
  contact: "КОНТАКТНАЯ ФОРМА",
  lead: "ЗАЯВКА"
};

function parseConfig(text) {
  const result = Object.create(null);
  for (const rawLine of String(text || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const pos = line.indexOf("=");
    if (pos < 1) continue;
    result[line.slice(0, pos).trim().toUpperCase()] = line.slice(pos + 1).trim();
  }
  return result;
}

function loadConfig() {
  let file = {};
  try { if (fs.existsSync(CONFIG_FILE)) file = parseConfig(fs.readFileSync(CONFIG_FILE, "utf8")); } catch {}
  const value = (name, fallback = "") => String(process.env[name] ?? file[name] ?? fallback).trim();
  const origins = value("ALLOWED_ORIGINS").split(",").map((item) => item.trim()).filter(Boolean);
  const allowedOrigins = [...new Set(origins.map((item) => {
    try {
      const url = new URL(item);
      if (url.pathname !== "/" || url.search || url.hash) return "";
      if (url.protocol !== "https:" && !["localhost", "127.0.0.1"].includes(url.hostname)) return "";
      return url.origin;
    } catch { return ""; }
  }).filter(Boolean))];
  return {
    token: value("BOT_TOKEN"),
    chatId: value("CHAT_ID"),
    allowedOrigins,
    siteId: value("SITE_ID"),
    turnstileSecret: value("TURNSTILE_SECRET"),
    bitrixWebhook: value("BITRIX24_WEBHOOK"),
    bitrixAssignedById: Number(value("BITRIX24_ASSIGNED_BY_ID", "0")) || 0,
    bitrixSourceId: value("BITRIX24_SOURCE_ID", "WEB") || "WEB",
    bitrixStatusId: value("BITRIX24_STATUS_ID", "NEW") || "NEW",
    port: Number(process.env.PORT || file.PORT || 3000)
  };
}

function clean(value, max = 2000) {
  return String(value ?? "").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "").trim().slice(0, max);
}

function json(res, status, body, origin = "") {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-Robots-Tag", "noindex, nofollow");
  if (origin) { res.setHeader("Access-Control-Allow-Origin", origin); res.setHeader("Vary", "Origin"); }
  res.end(JSON.stringify(body));
}

function isAllowedOrigin(origin, cfg) {
  if (!origin) return false;
  try { return cfg.allowedOrigins.includes(new URL(origin).origin); } catch { return false; }
}

function clientIp(req) {
  const candidates = [req.headers["cf-connecting-ip"], req.headers["x-real-ip"], String(req.headers["x-forwarded-for"] || "").split(",")[0], req.socket.remoteAddress];
  for (const candidate of candidates) {
    const value = clean(candidate, 80).replace(/^::ffff:/, "");
    if (net.isIP(value)) return value;
  }
  return "unknown";
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers["content-length"] || 0);
    if (declared > MAX_BODY) return reject(Object.assign(new Error("too-large"), { status: 413 }));
    let size = 0; const chunks = []; let done = false;
    const fail = (error) => { if (done) return; done = true; reject(error); };
    req.on("data", (chunk) => {
      if (done) return;
      size += chunk.length;
      if (size > MAX_BODY) { req.pause(); return fail(Object.assign(new Error("too-large"), { status: 413 })); }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (done) return;
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("json");
        done = true; resolve(parsed);
      } catch { fail(Object.assign(new Error("json"), { status: 400 })); }
    });
    req.on("error", fail);
  });
}

function ensureDataDir() { fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 }); }
function loadRateState() { ensureDataDir(); try { const p=JSON.parse(fs.readFileSync(RATE_FILE,"utf8")); return p && typeof p === "object" ? p : {}; } catch { return {}; } }
function saveRateState(state) { ensureDataDir(); const tmp=RATE_FILE+".tmp"; fs.writeFileSync(tmp,JSON.stringify(state),{mode:0o600}); fs.renameSync(tmp,RATE_FILE); }
function hashKey(kind, value, siteId) { return `${kind}:${crypto.createHash("sha256").update(`${siteId}|${kind}|${value}`).digest("hex")}`; }
function hitLimit(state,key,limit,windowSeconds,now) {
  const min=now-windowSeconds*1000; const events=Array.isArray(state[key])?state[key].filter((t)=>Number(t)>min):[];
  if (events.length>=limit) { state[key]=events; return Math.max(1,Math.ceil((events[0]+windowSeconds*1000-now)/1000)); }
  events.push(now); state[key]=events; return 0;
}
function enforceRateLimits(ip, phoneDigits, duplicateHash, siteId) {
  const now=Date.now(); const state=loadRateState();
  for (const [key,events] of Object.entries(state)) {
    if (!Array.isArray(events)) { delete state[key]; continue; }
    state[key]=events.filter((t)=>Number(t)>now-86400000); if (!state[key].length) delete state[key];
  }
  const checks=[
    [hashKey("ip10",ip,siteId),5,600], [hashKey("ipday",ip,siteId),20,86400],
    [hashKey("phone1h",phoneDigits,siteId),3,3600], [`duplicate:${duplicateHash}`,1,600]
  ];
  let retry=0; for (const [key,limit,window] of checks) retry=Math.max(retry,hitLimit(state,key,limit,window,now));
  saveRateState(state); return retry;
}

function postJson(url, payload) {
  return new Promise((resolve,reject)=>{
    const target=new URL(url); const body=Buffer.from(JSON.stringify(payload));
    const request=https.request({protocol:target.protocol,hostname:target.hostname,port:target.port||443,path:target.pathname+target.search,method:"POST",timeout:15000,headers:{"Content-Type":"application/json","Content-Length":body.length,"User-Agent":`PERUZA-RUS-Lead-Gateway/${VERSION}`}},(response)=>{
      const chunks=[]; let size=0;
      response.on("data",(chunk)=>{ size+=chunk.length; if(size<=65536) chunks.push(chunk); });
      response.on("end",()=>resolve({status:response.statusCode||0,body:Buffer.concat(chunks).toString("utf8")}));
    });
    request.on("timeout",()=>request.destroy(new Error("timeout"))); request.on("error",reject); request.end(body);
  });
}
async function verifyTurnstile(secret,token,ip) {
  if(!secret) return true; if(!token) return false;
  const result=await postJson("https://challenges.cloudflare.com/turnstile/v0/siteverify",{secret,response:token,remoteip:ip});
  if(result.status!==200) return false; try{return JSON.parse(result.body)?.success===true;}catch{return false;}
}
async function sendTelegram(cfg,text) {
  const result=await postJson(`https://api.telegram.org/bot${cfg.token}/sendMessage`,{chat_id:cfg.chatId,text,disable_web_page_preview:true});
  try{return result.status===200&&JSON.parse(result.body)?.ok===true;}catch{return false;}
}

function normalizeBitrixWebhook(value) {
  try {
    const url = new URL(clean(value, 1200));
    if (url.protocol !== "https:") return "";
    url.search = "";
    url.hash = "";
    url.pathname = url.pathname.replace(/\/crm\.[a-z0-9_.]+(?:\.json)?\/?$/i, "/");
    if (!url.pathname.endsWith("/")) url.pathname += "/";
    return url.toString();
  } catch {
    return "";
  }
}

function buildCrmComments(data) {
  const lines = [
    `Форма: ${FORM_LABELS[data.formType] || FORM_LABELS.lead}`,
    `Имя: ${data.name}`,
    `Телефон: ${data.phone}`
  ];
  if (data.email) lines.push(`E-mail: ${data.email}`);
  if (data.type) lines.push(`Упаковка: ${data.type}`);
  if (data.size) lines.push(`Размеры: ${data.size}`);
  if (data.qty) lines.push(`Тираж: ${data.qty}`);
  if (data.message) lines.push(`Комментарий: ${data.message}`);
  if (data.page) lines.push(`Страница заявки: ${data.page}`);
  if (data.landingPage) lines.push(`Первая страница: ${data.landingPage}`);
  if (data.referrer) lines.push(`Реферер: ${data.referrer}`);
  if (data.yclid) lines.push(`yclid: ${data.yclid}`);
  return lines.join("\n").slice(0, 10000);
}

function bitrixCommonFields(cfg, data) {
  const sourceId = data.formType === "callback" ? "CALLBACK" : cfg.bitrixSourceId;
  const fields = {
    title: `${FORM_LABELS[data.formType] || FORM_LABELS.lead} — ${data.name}`,
    name: data.name,
    sourceId,
    sourceDescription: `Сайт rena-tlt.ru · ${data.page || "форма сайта"}`.slice(0, 500),
    stageId: cfg.bitrixStatusId,
    opened: true,
    comments: buildCrmComments(data),
    utmSource: data.utmSource || undefined,
    utmMedium: data.utmMedium || undefined,
    utmCampaign: data.utmCampaign || undefined,
    utmContent: data.utmContent || undefined,
    utmTerm: data.utmTerm || undefined,
    fm: {
      PHONE: [{ VALUE: data.phone, VALUE_TYPE: "WORK" }],
      ...(data.email ? { EMAIL: [{ VALUE: data.email, VALUE_TYPE: "WORK" }] } : {})
    }
  };
  if (cfg.bitrixAssignedById > 0) fields.assignedById = cfg.bitrixAssignedById;
  return fields;
}

function bitrixLegacyFields(cfg, data) {
  const sourceId = data.formType === "callback" ? "CALLBACK" : cfg.bitrixSourceId;
  const fields = {
    TITLE: `${FORM_LABELS[data.formType] || FORM_LABELS.lead} — ${data.name}`,
    NAME: data.name,
    SOURCE_ID: sourceId,
    SOURCE_DESCRIPTION: `Сайт rena-tlt.ru · ${data.page || "форма сайта"}`.slice(0, 500),
    STATUS_ID: cfg.bitrixStatusId,
    OPENED: "Y",
    COMMENTS: buildCrmComments(data),
    PHONE: [{ VALUE: data.phone, VALUE_TYPE: "WORK" }]
  };
  if (data.email) fields.EMAIL = [{ VALUE: data.email, VALUE_TYPE: "WORK" }];
  if (data.utmSource) fields.UTM_SOURCE = data.utmSource;
  if (data.utmMedium) fields.UTM_MEDIUM = data.utmMedium;
  if (data.utmCampaign) fields.UTM_CAMPAIGN = data.utmCampaign;
  if (data.utmContent) fields.UTM_CONTENT = data.utmContent;
  if (data.utmTerm) fields.UTM_TERM = data.utmTerm;
  if (cfg.bitrixAssignedById > 0) fields.ASSIGNED_BY_ID = cfg.bitrixAssignedById;
  return fields;
}

async function callBitrix(url, payload, resultParser) {
  const response = await postJson(url, payload);
  let parsed = {};
  try { parsed = JSON.parse(response.body || "{}"); } catch {}
  if (response.status !== 200 || parsed.error) {
    return {
      ok: false,
      error: clean(parsed.error_description || parsed.error || `HTTP ${response.status}`, 300)
    };
  }
  const id = Number(resultParser(parsed));
  return Number.isInteger(id) && id > 0
    ? { ok: true, id }
    : { ok: false, error: "Bitrix24 не вернул ID лида" };
}

async function sendBitrixLead(cfg, data) {
  const base = normalizeBitrixWebhook(cfg.bitrixWebhook);
  if (!base) return { ok: false, skipped: true, error: "not-configured" };

  // Основной современный метод.
  const modern = await callBitrix(
    new URL("crm.item.add.json", base).toString(),
    { entityTypeId: 1, fields: bitrixCommonFields(cfg, data) },
    (parsed) => parsed?.result?.item?.id
  );
  if (modern.ok) return { ...modern, method: "crm.item.add" };

  // Совместимый резерв для порталов, где формат multifield универсального метода отличается.
  const legacy = await callBitrix(
    new URL("crm.lead.add.json", base).toString(),
    { fields: bitrixLegacyFields(cfg, data), params: { REGISTER_SONET_EVENT: "Y" } },
    (parsed) => parsed?.result
  );
  if (legacy.ok) return { ...legacy, method: "crm.lead.add" };

  return {
    ok: false,
    error: `${modern.error}; fallback: ${legacy.error}`.slice(0, 500)
  };
}
function normalizePage(value,cfg) {
  try { const url=new URL(clean(value,700)); return cfg.allowedOrigins.includes(url.origin)?clean(url.href,500):""; } catch { return ""; }
}
function buildMessage(data, crmResult) {
  const lines=["📦 Новая заявка PERUZA RUS",`Форма: ${FORM_LABELS[data.formType] || FORM_LABELS.lead}`,`Имя: ${data.name}`,`Телефон: ${data.phone}`];
  if(data.email) lines.push(`E-mail: ${data.email}`); if(data.type) lines.push(`Упаковка: ${data.type}`); if(data.size) lines.push(`Размеры: ${data.size}`); if(data.qty) lines.push(`Тираж: ${data.qty}`); if(data.message) lines.push(`Комментарий: ${data.message}`);
  const source=[data.utmSource&&`utm_source=${data.utmSource}`,data.utmMedium&&`utm_medium=${data.utmMedium}`,data.utmCampaign&&`utm_campaign=${data.utmCampaign}`,data.utmContent&&`utm_content=${data.utmContent}`,data.utmTerm&&`utm_term=${data.utmTerm}`,data.yclid&&`yclid=${data.yclid}`].filter(Boolean).join(" · ");
  if(source) lines.push(`Источник: ${source}`); if(data.referrer) lines.push(`Реферер: ${data.referrer}`); if(data.landingPage) lines.push(`Первая страница: ${data.landingPage}`); if(data.page) lines.push(`Страница заявки: ${data.page}`);
  if (crmResult?.ok) lines.push(`CRM: Bitrix24, лид #${crmResult.id}`);
  else if (crmResult && !crmResult.skipped) lines.push("CRM: ошибка создания лида — заявка сохранена в Telegram");
  lines.push(`Время: ${new Intl.DateTimeFormat("ru-RU",{timeZone:"Europe/Moscow",dateStyle:"short",timeStyle:"medium"}).format(new Date())} МСК`);
  return lines.join("\n").slice(0,4000);
}

const cfg=loadConfig();
if(!cfg.allowedOrigins.length) console.warn("ALLOWED_ORIGINS is empty");
if(!cfg.siteId) console.warn("SITE_ID is empty");

const server=http.createServer(async(req,res)=>{
  const url=new URL(req.url||"/","http://localhost"); const origin=clean(req.headers.origin,300);
  if(req.method==="OPTIONS"&&url.pathname==="/lead") {
    if(!isAllowedOrigin(origin,cfg)) return json(res,403,{ok:false,code:"origin"});
    res.statusCode=204; res.setHeader("Access-Control-Allow-Origin",origin); res.setHeader("Access-Control-Allow-Methods","POST, OPTIONS"); res.setHeader("Access-Control-Allow-Headers","Content-Type, X-Requested-With"); res.setHeader("Access-Control-Max-Age","600"); res.setHeader("Vary","Origin"); return res.end();
  }
  if(req.method==="GET"&&url.pathname==="/health") return json(res,200,{
    ok:true,
    service:"peruza-rus-lead-gateway",
    version:VERSION,
    telegram_configured:/^\d+:[A-Za-z0-9_-]{20,}$/.test(cfg.token)&&cfg.chatId!=="",
    bitrix24_configured:Boolean(normalizeBitrixWebhook(cfg.bitrixWebhook)),
    bitrix24_assigned_by_id:cfg.bitrixAssignedById||null,
    allowed_origins:cfg.allowedOrigins.length,
    site_id_configured:Boolean(cfg.siteId),
    turnstile_enabled:Boolean(cfg.turnstileSecret)
  });
  if(url.pathname!=="/lead") return json(res,404,{ok:false,code:"not-found"});
  if(req.method!=="POST") return json(res,405,{ok:false,code:"method"},isAllowedOrigin(origin,cfg)?origin:"");
  if(!isAllowedOrigin(origin,cfg)) return json(res,403,{ok:false,code:"origin"});
  if(!String(req.headers["content-type"]||"").toLowerCase().includes("application/json")) return json(res,415,{ok:false,code:"content-type"},origin);
  try {
    const raw=await readJsonBody(req);
    if(clean(raw.website,100)) return json(res,200,{ok:true},origin);
    const elapsed=Number(raw.elapsed_ms||0); if(!Number.isFinite(elapsed)||elapsed<1800||elapsed>3600000) return json(res,422,{ok:false,code:"timing"},origin);
    if(clean(raw.site_id,100)!==cfg.siteId) return json(res,403,{ok:false,code:"site-id"},origin);
    const consent=clean(raw.consent,16).toLowerCase(); if(!["yes","true","1","on"].includes(consent)) return json(res,422,{ok:false,code:"consent"},origin);
    const requestedType=clean(raw.form_type||"lead",32); const formType=FORM_TYPES.has(requestedType)?requestedType:"lead";
    const data={formType,name:clean(raw.name,80),phone:clean(raw.phone,32),email:clean(raw.email,160),type:clean(raw.type,160),size:clean(raw.size,120),qty:clean(raw.qty,80),message:clean(raw.message,1800),page:normalizePage(raw.page,cfg),utmSource:clean(raw.utm_source,300),utmMedium:clean(raw.utm_medium,300),utmCampaign:clean(raw.utm_campaign,300),utmContent:clean(raw.utm_content,300),utmTerm:clean(raw.utm_term,300),yclid:clean(raw.yclid,300),referrer:clean(raw.referrer,500),landingPage:clean(raw.landing_page,500)};
    const phoneDigits=data.phone.replace(/\D/g,""); if(!data.name||phoneDigits.length<10||phoneDigits.length>15) return json(res,422,{ok:false,code:"validation"},origin);
    if(data.email&&!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/i.test(data.email)) return json(res,422,{ok:false,code:"email"},origin);
    const ip=clientIp(req); if(!await verifyTurnstile(cfg.turnstileSecret,clean(raw.turnstile_token,2048),ip)) return json(res,403,{ok:false,code:"captcha"},origin);
    const duplicateHash=crypto.createHash("sha256").update([data.formType,phoneDigits,data.type,data.size,data.qty,data.message].join("|")).digest("hex");
    const retry=enforceRateLimits(ip,phoneDigits,duplicateHash,cfg.siteId); if(retry>0){res.setHeader("Retry-After",String(retry));return json(res,429,{ok:false,code:"rate-limit",retry_after:retry},origin);}
    const telegramConfigured=/^\d+:[A-Za-z0-9_-]{20,}$/.test(cfg.token)&&Boolean(cfg.chatId);
    const bitrixConfigured=Boolean(normalizeBitrixWebhook(cfg.bitrixWebhook));
    if(!telegramConfigured&&!bitrixConfigured) return json(res,503,{ok:false,code:"destinations-not-configured"},origin);

    const crmResult=bitrixConfigured
      ? await sendBitrixLead(cfg,data)
      : {ok:false,skipped:true,error:"not-configured"};

    if(bitrixConfigured&&!crmResult.ok) console.error("Bitrix24 lead error:",crmResult.error);

    const telegramOk=telegramConfigured
      ? await sendTelegram(cfg,buildMessage(data,crmResult))
      : false;

    if(!crmResult.ok&&!telegramOk) return json(res,502,{ok:false,code:"delivery"},origin);

    return json(res,200,{
      ok:true,
      telegram_ok:telegramOk,
      crm_ok:crmResult.ok,
      crm_lead_id:crmResult.ok?crmResult.id:null
    },origin);
  } catch(error) {
    const status=Number(error?.status||500); console.error("Lead error:",error?.message||error); return json(res,status,{ok:false,code:status===500?"server":clean(error.message,40)},origin);
  }
});
server.requestTimeout=20000; server.headersTimeout=10000; server.keepAliveTimeout=5000; server.maxHeadersCount=50;
server.listen(cfg.port,"0.0.0.0",()=>console.log(`PERUZA gateway v${VERSION} listening on port ${cfg.port}`));
