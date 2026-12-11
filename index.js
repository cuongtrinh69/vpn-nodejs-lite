import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { pathToFileURL } from "node:url";
import zlib from "node:zlib";

const XRAY_VERSION = "v26.7.11";
const CLOUDFLARED_VERSION = "2026.8.2";
const BACKOFF_MS = [1000, 3000, 5000, 15000, 30000];
const TRYCLOUDFLARE_RE = /https:\/\/[a-zA-Z0-9-]+\.trycloudflare\.com/;
const REGISTERED_RE = /registered tunnel connection/i;

export function parseEnvText(content) {
  const out = {};
  for (const raw of String(content || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    out[key] = val;
  }
  return out;
}

export function parseAddrPort(raw = "127.0.0.1:8888") {
  const item = String(raw).trim();
  if (item.startsWith("[")) {
    const end = item.indexOf("]");
    const ip = item.slice(1, end) || "::";
    const port = Number.parseInt(item.slice(end + 2), 10);
    return { ip, port };
  }
  if (item.includes(":")) {
    const idx = item.lastIndexOf(":");
    return { ip: item.slice(0, idx) || "0.0.0.0", port: Number.parseInt(item.slice(idx + 1), 10) };
  }
  return { ip: "0.0.0.0", port: Number.parseInt(item, 10) };
}

export function loadConfig({ env = process.env, envPath = ".env" } = {}) {
  let fileEnv = {};
  if (envPath && fs.existsSync(envPath)) {
    fileEnv = parseEnvText(fs.readFileSync(envPath, "utf8"));
  }
  const get = (k, d = "") => {
    const v = env[k] ?? fileEnv[k];
    return v !== undefined && v !== "" ? String(v).trim() : d;
  };

  const listen = parseAddrPort(get("PORT", "127.0.0.1:8888"));
  const transport = get("TRANSPORT", "xhttp").toLowerCase() === "ws" ? "ws" : "xhttp";
  const xhttpMode = get("XHTTP_MODE", "auto").toLowerCase();
  let wsPath = get("WS_PATH", "/ws");
  if (!wsPath.startsWith("/")) wsPath = `/${wsPath}`;

  let targetIp = listen.ip;
  if (targetIp === "0.0.0.0") targetIp = "127.0.0.1";
  else if (targetIp === "::") targetIp = "::1";
  const targetHost = targetIp.includes(":") ? `[${targetIp}]` : targetIp;

  return {
    listen,
    targetUrl: `http://${targetHost}:${listen.port}`,
    uuid: get("XRAY_UUID", "") || crypto.randomUUID(),
    transport,
    xhttpMode: ["auto", "packet-up", "stream-up", "stream-one"].includes(xhttpMode) ? xhttpMode : "auto",
    wsPath,
    wsHost: get("WS_HOST", "trycloudflare.com"),
    tunnelToken: get("TUNNEL_TOKEN", ""),
    remark: get("REMARK", "vpn-lite"),
    fp: get("FP", "chrome"),
    alpn: get("ALPN", "h3,h2"),
    logLevel: get("LOG_LEVEL", "warning"),
    webhookUrl: get("WEBHOOK_URL", "")
  };
}

export function buildXrayConfig(cfg) {
  const streamSettings =
    cfg.transport === "xhttp"
      ? { network: "xhttp", security: "none", xhttpSettings: { path: cfg.wsPath, mode: cfg.xhttpMode } }
      : { network: "ws", security: "none", wsSettings: { path: cfg.wsPath, headers: {} } };

  return {
    log: { loglevel: cfg.logLevel },
    inbounds: [
      {
        port: cfg.listen.port,
        listen: cfg.listen.ip,
        protocol: "vless",
        sniffing: { enabled: true, destOverride: ["http", "tls", "quic"], routeOnly: true },
        settings: { clients: [{ id: cfg.uuid, level: 0 }], decryption: "none" },
        streamSettings
      }
    ],
    outbounds: [{ tag: "direct", protocol: "freedom", settings: { domainStrategy: "UseIPv4" } }],
    dns: { servers: ["https+local://1.1.1.1/dns-query"], queryStrategy: "UseIP" }
  };
}

export function buildVlessLink(cfg, publicHost) {
  const host = cfg.wsHost && cfg.wsHost !== "trycloudflare.com" ? cfg.wsHost : publicHost;
  const pathEnc = encodeURIComponent(cfg.wsPath);
  const tag = encodeURIComponent(cfg.remark);

  if (cfg.transport === "xhttp") {
    const extra = encodeURIComponent(JSON.stringify({ mode: cfg.xhttpMode }));
    const alpn = cfg.alpn ? `&alpn=${encodeURIComponent(cfg.alpn)}` : "";
    return `vless://${cfg.uuid}@${host}:443?encryption=none&security=tls&type=xhttp&host=${host}&sni=${host}&path=${pathEnc}&mode=${cfg.xhttpMode}&extra=${extra}&fp=${encodeURIComponent(cfg.fp)}${alpn}#${tag}`;
  }
  return `vless://${cfg.uuid}@${host}:443?encryption=none&security=tls&type=ws&host=${host}&sni=${host}&path=${pathEnc}&fp=${encodeURIComponent(cfg.fp)}#${tag}`;
}

function extractZipFile(zipBuf, targetName) {
  let eocd = -1;
  for (let i = zipBuf.length - 22; i >= Math.max(0, zipBuf.length - 65557); i--) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd === -1) throw new Error("Invalid ZIP archive");
  const count = zipBuf.readUInt16LE(eocd + 10);
  let cd = zipBuf.readUInt32LE(eocd + 16);
  for (let i = 0; i < count; i++) {
    const method = zipBuf.readUInt16LE(cd + 10);
    const compSize = zipBuf.readUInt32LE(cd + 20);
    const fnLen = zipBuf.readUInt16LE(cd + 28);
    const exLen = zipBuf.readUInt16LE(cd + 30);
    const cmLen = zipBuf.readUInt16LE(cd + 32);
    const lh = zipBuf.readUInt32LE(cd + 42);
    const name = zipBuf.toString("utf8", cd + 46, cd + 46 + fnLen);
    if (name === targetName) {
      const start = lh + 30 + zipBuf.readUInt16LE(lh + 26) + zipBuf.readUInt16LE(lh + 28);
      const slice = zipBuf.subarray(start, start + compSize);
      return method === 0 ? slice : zlib.inflateRawSync(slice);
    }
    cd += 46 + fnLen + exLen + cmLen;
  }
  throw new Error(`Missing ${targetName} in ZIP`);
}

async function ensureBinaries(runtimeDir) {
  fs.mkdirSync(runtimeDir, { recursive: true });
  const isWin = process.platform === "win32";
  const arch = process.arch === "arm64" ? "arm64" : "64";
  const xrayBin = path.join(runtimeDir, isWin ? "xray.exe" : "xray");
  const cfBin = path.join(runtimeDir, isWin ? "cloudflared.exe" : "cloudflared");

  if (!fs.existsSync(xrayBin)) {
    const archive = isWin ? "Xray-windows-64.zip" : `Xray-linux-${arch}.zip`;
    const base = `https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}`;
    console.log(`[binary] Downloading ${archive}...`);
    const [zipRes, dgstRes] = await Promise.all([fetch(`${base}/${archive}`), fetch(`${base}/${archive}.dgst`)]);
    if (!zipRes.ok || !dgstRes.ok) throw new Error("Failed to download Xray");
    const zipBuf = Buffer.from(await zipRes.arrayBuffer());
    const expected = (await dgstRes.text()).match(/SHA2-256\s*=\s*([a-fA-F0-9]{64})/)?.[1]?.toLowerCase();
    const actual = crypto.createHash("sha256").update(zipBuf).digest("hex");
    if (!expected || actual !== expected) throw new Error("Xray SHA256 mismatch");
    fs.writeFileSync(xrayBin, extractZipFile(zipBuf, isWin ? "xray.exe" : "xray"));
    if (!isWin) fs.chmodSync(xrayBin, 0o755);
  }

  if (!fs.existsSync(cfBin)) {
    const asset = isWin
      ? "cloudflared-windows-amd64.exe"
      : `cloudflared-linux-${process.arch === "arm64" ? "arm64" : "amd64"}`;
    console.log(`[binary] Downloading ${asset}...`);
    const res = await fetch(`https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED_VERSION}/${asset}`);
    if (!res.ok) throw new Error("Failed to download cloudflared");
    fs.writeFileSync(cfBin, Buffer.from(await res.arrayBuffer()));
    if (!isWin) fs.chmodSync(cfBin, 0o755);
  }

  return { xrayBin, cfBin };
}

async function main() {
  const cfg = loadConfig();
  fs.mkdirSync("data", { recursive: true });
  const xrayCfgPath = path.join("data", "xray.config.json");
  fs.writeFileSync(xrayCfgPath, JSON.stringify(buildXrayConfig(cfg), null, 2));

  const { xrayBin, cfBin } = await ensureBinaries("runtime");
  let stopping = false;
  const children = new Set();

  const spawnManaged = (name, cmd, args, extraEnv, onLine) => {
    let retries = 0;
    const start = () => {
      if (stopping) return;
      const child = spawn(cmd, args, {
        env: extraEnv ? { ...process.env, ...extraEnv } : process.env,
        stdio: ["ignore", "pipe", "pipe"]
      });
      children.add(child);
      const started = Date.now();
      for (const s of [child.stdout, child.stderr]) {
        readline.createInterface({ input: s, crlfDelay: Infinity }).on("line", (l) => onLine?.(l));
      }
      child.on("exit", (code) => {
        children.delete(child);
        if (stopping) return;
        if (Date.now() - started > 60_000) retries = 0;
        const delay = BACKOFF_MS[Math.min(retries++, BACKOFF_MS.length - 1)];
        console.log(`[${name}] exited (${code}), restarting in ${delay}ms...`);
        setTimeout(start, delay);
      });
    };
    start();
  };

  let printedHost = null;
  const emitLink = async (host) => {
    if (host === printedHost) return;
    printedHost = host;
    const link = buildVlessLink(cfg, host);
    fs.writeFileSync(path.join("data", "link.txt"), `${link}\n`, "utf8");
    console.log(`\n==================== VLESS CONFIG ====================\n${link}\n======================================================\n`);
    if (cfg.webhookUrl) {
      fetch(cfg.webhookUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ host, link, uuid: cfg.uuid }),
        signal: AbortSignal.timeout(10_000)
      }).catch(() => {});
    }
  };

  spawnManaged("xray", xrayBin, ["run", "-c", xrayCfgPath], null, (line) => {
    if (cfg.logLevel === "info" || line.includes("[Error]") || line.includes("started")) console.log(`[xray] ${line}`);
  });

  const cfArgs = cfg.tunnelToken
    ? ["tunnel", "--no-autoupdate", "--protocol", "http2", "run"]
    : ["tunnel", "--no-autoupdate", "--protocol", "http2", "--url", cfg.targetUrl];

  spawnManaged("cloudflared", cfBin, cfArgs, cfg.tunnelToken ? { TUNNEL_TOKEN: cfg.tunnelToken } : null, (line) => {
    if (cfg.tunnelToken && REGISTERED_RE.test(line)) emitLink(cfg.wsHost);
    const m = line.match(TRYCLOUDFLARE_RE);
    if (m) emitLink(m[0].replace("https://", ""));
  });

  const shutdown = () => {
    if (stopping) return;
    stopping = true;
    for (const c of children) try { c.kill("SIGTERM"); } catch {}
    setTimeout(() => process.exit(0), 1500);
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => { console.error(`[fatal] ${err.message}`); process.exit(1); });
}
