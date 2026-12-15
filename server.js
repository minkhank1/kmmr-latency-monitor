const express = require("express");
const { spawn } = require("child_process");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
app.use(express.json({ limit: "2mb" }));

const API_SECRET = process.env.CHECKER_SECRET || "kmmr-check-2026";

function parseUriToOutbound(uri) {
  const clean = uri.trim().split("#")[0];
  if (clean.startsWith("vless://")) {
    const u = new URL(clean);
    const p = u.searchParams;
    const sec = p.get("security") || "";
    const net = p.get("type") || "tcp";
    const outbound = {
      type: "vless",
      tag: "proxy",
      server: u.hostname,
      server_port: Number(u.port) || 443,
      uuid: decodeURIComponent(u.username),
      flow: p.get("flow") || undefined,
    };
    if (sec === "tls" || sec === "reality") {
      outbound.tls = {
        enabled: true,
        server_name: p.get("sni") || p.get("host") || u.hostname,
        insecure: true,
        utls: p.get("fp") ? { enabled: true, fingerprint: p.get("fp") } : undefined,
        reality: sec === "reality" ? {
          enabled: true,
          public_key: p.get("pbk") || "",
          short_id: p.get("sid") || "",
        } : undefined,
      };
    }
    if (net === "ws") {
      outbound.transport = {
        type: "ws",
        path: p.get("path") || "/",
        headers: p.get("host") ? { Host: p.get("host") } : undefined,
      };
    } else if (net === "grpc") {
      outbound.transport = {
        type: "grpc",
        service_name: p.get("serviceName") || "",
      };
    }
    return outbound;
  }

  if (clean.startsWith("vmess://")) {
    const b64 = clean.slice(8).replace(/-/g, "+").replace(/_/g, "/");
    const j = JSON.parse(Buffer.from(b64, "base64").toString("utf-8"));
    const outbound = {
      type: "vmess",
      tag: "proxy",
      server: j.add,
      server_port: Number(j.port),
      uuid: j.id,
      security: j.scy || "auto",
      alter_id: Number(j.aid || 0),
    };
    if (j.tls === "tls") {
      outbound.tls = {
        enabled: true,
        server_name: j.sni || j.host || j.add,
        insecure: true,
      };
    }
    if (j.net === "ws") {
      outbound.transport = {
        type: "ws",
        path: j.path || "/",
        headers: j.host ? { Host: j.host } : undefined,
      };
    }
    return outbound;
  }

  if (clean.startsWith("trojan://")) {
    const u = new URL(clean);
    const p = u.searchParams;
    return {
      type: "trojan",
      tag: "proxy",
      server: u.hostname,
      server_port: Number(u.port) || 443,
      password: decodeURIComponent(u.username),
      tls: {
        enabled: true,
        server_name: p.get("sni") || u.hostname,
        insecure: true,
      },
    };
  }

  if (clean.startsWith("ss://")) {
    const raw = clean.slice(5).split("?")[0];
    let userInfo = "", hp = "";
    if (raw.includes("@")) {
      const idx = raw.lastIndexOf("@");
      const left = raw.slice(0, idx);
      hp = raw.slice(idx + 1);
      userInfo = left.includes(":") ? left : Buffer.from(left, "base64").toString("utf-8");
    } else {
      const dec = Buffer.from(raw, "base64").toString("utf-8");
      const idx = dec.lastIndexOf("@");
      userInfo = dec.slice(0, idx);
      hp = dec.slice(idx + 1);
    }
    const cIdx = userInfo.indexOf(":");
    const hIdx = hp.lastIndexOf(":");
    return {
      type: "shadowsocks",
      tag: "proxy",
      server: hp.slice(0, hIdx).replace(/^\[|\]$/g, ""),
      server_port: Number(hp.slice(hIdx + 1)),
      method: userInfo.slice(0, cIdx),
      password: userInfo.slice(cIdx + 1),
    };
  }
  return null;
}

async function testSingleKey(uri) {
  const outbound = parseUriToOutbound(uri);
  if (!outbound || !outbound.server || !outbound.server_port) {
    return { alive: false, ping: 9999, reason: "invalid_format" };
  }

  const id = crypto.randomBytes(6).toString("hex");
  const port = 20000 + Math.floor(Math.random() * 25000);
  const cfgPath = `/tmp/sb_${id}.json`;

  const config = {
    log: { level: "error" },
    inbounds: [{ type: "http", tag: "http-in", listen: "127.0.0.1", listen_port: port }],
    outbounds: [outbound],
  };

  fs.writeFileSync(cfgPath, JSON.stringify(config));
  const child = spawn("sing-box", ["run", "-c", cfgPath]);

  await new Promise((r) => setTimeout(r, 450));

  let result = { alive: false, ping: 9999 };
  try {
    const start = Date.now();
    // Use curl through local sing-box HTTP proxy to test real tunnel to Google generate_204
    const exitCode = await new Promise((resolve) => {
      const curl = spawn("curl", [
        "-s", "-o", "/dev/null",
        "-x", `http://127.0.0.1:${port}`,
        "--max-time", "5",
        "-w", "%{http_code}",
        "https://www.gstatic.com/generate_204",
      ]);
      let code = "";
      curl.stdout.on("data", (d) => (code += d.toString()));
      curl.on("close", () => resolve(code.trim()));
      curl.on("error", () => resolve("000"));
    });

    const elapsed = Date.now() - start;
    if (exitCode === "204" || exitCode === "200") {
      result = { alive: true, ping: Math.max(20, elapsed) };
    }
  } finally {
    child.kill("SIGKILL");
    try { fs.unlinkSync(cfgPath); } catch {}
  }
  return result;
}

app.get("/", (_, res) => res.json({ status: "ok", service: "K-MMR Real Delay Checker" }));

app.post("/check-batch", async (req, res) => {
  if (req.headers["x-checker-secret"] !== API_SECRET) {
    return res.status(403).json({ error: "Forbidden" });
  }
  const keys = Array.isArray(req.body?.keys) ? req.body.keys : [];
  const results = await Promise.all(keys.map((k) => testSingleKey(k)));
  res.json({ results });
});

app.listen(7860, "0.0.0.0", () => console.log("Checker running on 7860"));
