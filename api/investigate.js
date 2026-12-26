import { investigate } from "../lib/agent.js";

export const config = { maxDuration: 60 };

const hits = new Map(); // per-instance rate limit; enough to protect a small free credit

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "POST only" });
  const ip = String(req.headers["x-forwarded-for"] || "local").split(",")[0].trim();
  const recent = (hits.get(ip) || []).filter((t) => Date.now() - t < 60_000);
  if (recent.length >= 8) return res.status(429).json({ error: "Too many checks. Wait a minute." });
  if (hits.size > 5000) hits.clear();
  hits.set(ip, [...recent, Date.now()]);

  let body = req.body;
  if (typeof body === "string") { try { body = JSON.parse(body); } catch { body = null; } }
  const message = typeof body?.message === "string" ? body.message.trim() : "";
  if (!message || message.length > 2000) return res.status(400).json({ error: "Paste a message of up to 2000 characters." });

  res.writeHead(200, { "content-type": "application/x-ndjson; charset=utf-8", "cache-control": "no-store" });
  const emit = (event) => res.write(JSON.stringify(event) + "\n");
  try {
    const token = process.env.AI_GATEWAY_API_KEY || req.headers["x-vercel-oidc-token"] || process.env.VERCEL_OIDC_TOKEN;
    emit({ type: "verdict", ...(await investigate(message, { token, emit })) });
  } catch (error) {
    console.error(error);
    emit({ type: "error", error: "The investigation failed. Try again." });
  }
  res.end();
}
