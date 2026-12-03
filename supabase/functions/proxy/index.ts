// Supabase Edge Function: generic CORS proxy
// Usage: https://<project-ref>.supabase.co/functions/v1/proxy?url=<encoded target URL>
// (or send the target in an `x-target-url` header)
//
// Optional secrets (supabase secrets set NAME=value):
//   ALLOWED_ORIGINS  comma-separated origins allowed to call the proxy (default "*")
//   ALLOWED_HOSTS    comma-separated target hostnames allowed (default: any public host)
//   PROXY_KEY        if set, callers must send header `x-proxy-key: <value>`

const ALLOWED_ORIGINS = list(Deno.env.get("ALLOWED_ORIGINS") ?? "*");
const ALLOWED_HOSTS = list(Deno.env.get("ALLOWED_HOSTS") ?? "");
const PROXY_KEY = Deno.env.get("PROXY_KEY") ?? "";
const MAX_REDIRECTS = 5;
const TIMEOUT_MS = 25_000;

function list(s: string) {
  return s.split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
}

function corsHeaders(req: Request): Headers {
  const origin = req.headers.get("origin") ?? "";
  const allowAll = ALLOWED_ORIGINS.includes("*");
  const ok = allowAll || ALLOWED_ORIGINS.includes(origin.toLowerCase());
  const h = new Headers();
  h.set("Access-Control-Allow-Origin", ok ? (allowAll ? "*" : origin) : "null");
  h.set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,HEAD,OPTIONS");
  h.set(
    "Access-Control-Allow-Headers",
    req.headers.get("access-control-request-headers") ?? "*",
  );
  h.set("Access-Control-Expose-Headers", "*");
  h.set("Access-Control-Max-Age", "86400");
  h.set("Vary", "Origin");
  return h;
}

function originAllowed(req: Request) {
  if (ALLOWED_ORIGINS.includes("*")) return true;
  return ALLOWED_ORIGINS.includes((req.headers.get("origin") ?? "").toLowerCase());
}

// ---- SSRF protection ----
function isPrivateIPv4(ip: string) {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => isNaN(n))) return false;
  const [a, b] = p;
  return (
    a === 0 || a === 10 || a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a >= 224
  );
}

function isPrivateIPv6(ip: string) {
  const s = ip.toLowerCase();
  return (
    s === "::" || s === "::1" ||
    s.startsWith("fc") || s.startsWith("fd") ||
    s.startsWith("fe8") || s.startsWith("fe9") ||
    s.startsWith("fea") || s.startsWith("feb") ||
    s.startsWith("::ffff:")
  );
}

async function assertSafeTarget(u: URL) {
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error("Only http/https targets are allowed");
  }
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (ALLOWED_HOSTS.length && !ALLOWED_HOSTS.includes(host)) {
    throw new Error("Target host is not in ALLOWED_HOSTS");
  }
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".internal") || host.endsWith(".local")) {
    throw new Error("Blocked host");
  }
  if (isPrivateIPv4(host) || (host.includes(":") && isPrivateIPv6(host))) {
    throw new Error("Blocked private address");
  }
  // Resolve DNS and make sure it doesn't point at a private IP
  if (!/^[\d.]+$/.test(host) && !host.includes(":")) {
    try {
      const v4 = await Deno.resolveDns(host, "A").catch(() => []);
      const v6 = await Deno.resolveDns(host, "AAAA").catch(() => []);
      if (v4.some(isPrivateIPv4) || v6.some(isPrivateIPv6)) {
        throw new Error("Blocked private address");
      }
    } catch (e) {
      if (e instanceof Error && e.message === "Blocked private address") throw e;
      // DNS API unavailable: fall through
    }
  }
}

const STRIP_REQ = new Set([
  "host", "connection", "content-length", "origin", "referer", "x-target-url",
  "x-proxy-key", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
  "x-real-ip", "cf-connecting-ip", "x-deno-subhost", "x-deno-execution-id",
  "sb-request-id", "apikey",
]);

const STRIP_RES = new Set([
  "content-encoding", "content-length", "transfer-encoding", "connection",
  "access-control-allow-origin", "access-control-allow-methods",
  "access-control-allow-headers", "access-control-expose-headers",
  "content-security-policy", "x-frame-options",
]);

Deno.serve(async (req: Request) => {
  const cors = corsHeaders(req);

  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });

  const fail = (status: number, msg: string) => {
    const h = new Headers(cors);
    h.set("Content-Type", "application/json");
    return new Response(JSON.stringify({ error: msg }), { status, headers: h });
  };

  if (!originAllowed(req)) return fail(403, "Origin not allowed");
  if (PROXY_KEY && req.headers.get("x-proxy-key") !== PROXY_KEY) {
    return fail(401, "Bad or missing x-proxy-key");
  }

  const reqUrl = new URL(req.url);
  const raw = reqUrl.searchParams.get("url") ?? req.headers.get("x-target-url");
  if (!raw) {
    return fail(
      400,
      "Missing ?url= parameter. Usage: " + reqUrl.origin + reqUrl.pathname +
        "?url=" + encodeURIComponent("https://api.github.com"),
    );
  }

  let target: URL;
  try {
    target = new URL(raw);
  } catch {
    return fail(400, "Invalid target URL");
  }

  // Forward headers
  const headers = new Headers();
  req.headers.forEach((v, k) => {
    if (!STRIP_REQ.has(k.toLowerCase()) && !k.toLowerCase().startsWith("sb-")) headers.set(k, v);
  });
  // Let callers pass the real Authorization header via x-forward-authorization
  const fwdAuth = req.headers.get("x-forward-authorization");
  if (fwdAuth) headers.set("authorization", fwdAuth);
  else headers.delete("authorization");
  headers.delete("x-forward-authorization");

  const hasBody = !["GET", "HEAD"].includes(req.method);
  const body = hasBody ? await req.arrayBuffer() : undefined;

  try {
    let current = target;
    let method = req.method;
    let res: Response | null = null;

    for (let i = 0; i <= MAX_REDIRECTS; i++) {
      await assertSafeTarget(current);
      res = await fetch(current.toString(), {
        method,
        headers,
        body: method === "GET" || method === "HEAD" ? undefined : body,
        redirect: "manual",
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (res.status >= 300 && res.status < 400 && res.headers.get("location")) {
        current = new URL(res.headers.get("location")!, current);
        if (res.status === 303 || ((res.status === 301 || res.status === 302) && method === "POST")) {
          method = "GET";
        }
        continue;
      }
      break;
    }
    if (!res) return fail(502, "No response");
    if (res.status >= 300 && res.status < 400) return fail(502, "Too many redirects");

    const out = new Headers(cors);
    res.headers.forEach((v, k) => {
      if (!STRIP_RES.has(k.toLowerCase())) out.set(k, v);
    });
    out.set("x-final-url", current.toString());
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers: out });
  } catch (e) {
    return fail(502, e instanceof Error ? e.message : "Proxy error");
  }
});
