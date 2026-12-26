// The investigator's instruments. Each returns evidence: facts plus weighted flags.
import { followRedirects } from "./safefetch.js";

export const BRANDS = {
  "PTT": ["ptt.gov.tr"], "e-Devlet": ["turkiye.gov.tr"], "GİB (tax office)": ["gib.gov.tr"],
  "Ziraat Bankası": ["ziraatbank.com.tr"], "İş Bankası": ["isbank.com.tr"], "Garanti BBVA": ["garantibbva.com.tr"],
  "Yapı Kredi": ["yapikredi.com.tr"], "Akbank": ["akbank.com"], "Trendyol": ["trendyol.com"],
  "Hepsiburada": ["hepsiburada.com"], "Turkcell": ["turkcell.com.tr"], "PayPal": ["paypal.com"],
  "Amazon": ["amazon.com", "amazon.com.tr"], "Apple": ["apple.com", "icloud.com"], "Netflix": ["netflix.com"],
  "Microsoft": ["microsoft.com", "live.com", "office.com"], "Google": ["google.com", "youtube.com"],
  "Instagram": ["instagram.com"], "WhatsApp": ["whatsapp.com"], "DHL": ["dhl.com"], "FedEx": ["fedex.com"],
  "USPS": ["usps.com"], "Steam": ["steampowered.com", "steamcommunity.com"], "Discord": ["discord.com", "discord.gg"],
};

// Words a lookalike domain borrows, mapped to the brand they imitate.
const TOKENS = {
  ptt: "PTT", edevlet: "e-Devlet", turkiye: "e-Devlet", gib: "GİB (tax office)", ziraat: "Ziraat Bankası",
  isbank: "İş Bankası", garanti: "Garanti BBVA", yapikredi: "Yapı Kredi", akbank: "Akbank",
  trendyol: "Trendyol", hepsiburada: "Hepsiburada", turkcell: "Turkcell", paypal: "PayPal", amazon: "Amazon",
  apple: "Apple", icloud: "Apple", netflix: "Netflix", microsoft: "Microsoft", google: "Google",
  instagram: "Instagram", whatsapp: "WhatsApp", dhl: "DHL", fedex: "FedEx", usps: "USPS", steam: "Steam",
  discord: "Discord",
};

const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "t.ly", "ow.ly", "shorturl.at", "rebrand.ly"]);
const RISKY_TLDS = new Set(["top", "xyz", "icu", "shop", "click", "live", "cfd", "sbs", "rest", "buzz", "quest", "monster", "cyou", "bond", "lol", "vip", "zip", "mov"]);
const SECOND_LEVEL = new Set(["com", "net", "org", "gov", "edu", "co", "ac", "k12", "bel", "gen"]);

export function registrableDomain(host) {
  const parts = host.toLowerCase().replace(/\.$/, "").split(".");
  if (parts.length <= 2) return parts.join(".");
  const take = parts.at(-1).length === 2 && SECOND_LEVEL.has(parts.at(-2)) ? 3 : 2;
  return parts.slice(-take).join(".");
}

export function extractLinks(text) {
  const found = text.match(/\b(?:https?:\/\/[^\s<>"']+|(?:[\p{L}0-9-]+\.)+[a-z]{2,}(?:\/[^\s<>"']*)?)/giu) || [];
  const cleaned = found
    .filter((link) => /^https?:/i.test(link) || !/@/.test(text.slice(Math.max(0, text.indexOf(link) - 1), text.indexOf(link))))
    .map((link) => link.replace(/[).,;:!?\]]+$/, ""))
    .map((link) => (/^https?:\/\//i.test(link) ? link : `http://${link}`));
  return [...new Set(cleaned)].slice(0, 3);
}

const flag = (weight, text) => ({ weight, text });

export function analyzeAddress(raw) {
  const url = new URL(raw);
  const host = url.hostname;
  const domain = registrableDomain(host);
  const official = Object.entries(BRANDS).find(([, list]) => list.includes(domain));
  const flags = [];
  if (official) return { domain, officialBrand: official[0], flags };

  const words = host.replace(/\.[^.]+$/, "").split(/[.-]/);
  const squashed = words.join("").replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/5/g, "s");
  const imitated = Object.entries(TOKENS).find(([token]) =>
    token.length <= 4 ? words.includes(token) : squashed.includes(token));
  if (imitated) flags.push(flag(45, `"${domain}" borrows the name of ${imitated[1]} but is not its official domain (${BRANDS[imitated[1]].join(", ")}).`));
  if (host.includes("xn--")) flags.push(flag(35, "The address uses look-alike international characters (punycode)."));
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) flags.push(flag(35, "The link points to a bare IP address instead of a named website."));
  if (RISKY_TLDS.has(host.split(".").at(-1))) flags.push(flag(15, `The ".${host.split(".").at(-1)}" ending is cheap and common in throwaway scam sites.`));
  if (url.username) flags.push(flag(30, "The link hides its real destination behind an @ sign."));
  if (url.protocol === "http:" && /^http:\/\//i.test(raw)) flags.push(flag(5, "The link does not ask for an encrypted (https) connection."));
  return { domain, officialBrand: null, imitatedBrand: imitated?.[1] ?? null, flags };
}

export function formAsks(html) {
  const markup = html.replace(/<(script|style)\b[\s\S]*?<\/\1>/gi, "");
  const fields = (markup.match(/<input\b[^>]*>/gi) || []).filter((tag) => !/type\s*=\s*["']?(hidden|submit|button)/i.test(tag)).join(" ");
  const asks = [];
  if (/type\s*=\s*["']?password/i.test(fields)) asks.push("password");
  if (/card.?num|cc-number|cc-csc|\bcvv|\bcvc|kart.?(no|numaras)/i.test(fields)) asks.push("bank card");
  if (/tckn|tc.?kimlik|kimlik.?no|national.?id|\bssn\b/i.test(fields)) asks.push("national ID");
  return asks;
}

export async function openLink(raw) {
  const flags = [];
  const startDomain = registrableDomain(new URL(raw).hostname);
  if (SHORTENERS.has(startDomain)) flags.push(flag(15, `"${startDomain}" is a link shortener that hides where you will land.`));
  try {
    const page = await followRedirects(raw);
    const finalDomain = registrableDomain(new URL(page.finalUrl).hostname);
    if (finalDomain !== startDomain) flags.push(flag(10, `The link redirects from ${startDomain} to ${finalDomain}.`));
    const html = page.body;
    const title = (html.match(/<title[^>]*>([^<]{0,200})/i)?.[1] || "").trim();
    const official = Object.entries(BRANDS).find(([, list]) => list.includes(finalDomain))?.[0] ?? null;
    const asks = official ? [] : formAsks(html);
    if (asks.length) flags.push(flag(30, `The page asks for your ${asks.join(" and ")}.`));
    return { reachable: true, finalUrl: page.finalUrl, officialBrand: official, status: page.status, title, asksFor: asks, hops: page.chain.map((c) => c.url), flags };
  } catch (error) {
    const reason = String(error.message || error).startsWith("blocked") ? error.message : "the site did not answer";
    return { reachable: false, reason, flags };
  }
}

export async function domainAge(host) {
  const domain = registrableDomain(host);
  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { signal: AbortSignal.timeout(6000) });
    if (!res.ok) return { domain, known: false, flags: [] };
    const data = await res.json();
    const created = data.events?.find((e) => e.eventAction === "registration")?.eventDate;
    if (!created) return { domain, known: false, flags: [] };
    const days = Math.floor((Date.now() - Date.parse(created)) / 86_400_000);
    const flags = days < 30 ? [flag(35, `${domain} was registered only ${days} days ago.`)]
      : days < 180 ? [flag(20, `${domain} is less than six months old (${days} days).`)] : [];
    return { domain, known: true, registered: created.slice(0, 10), ageDays: days, flags };
  } catch {
    return { domain, known: false, flags: [] };
  }
}

const PRESSURE = [
  [15, /(within \d+ ?(hours?|minutes?)|immediately|urgent|expires? (today|soon)|last chance|hemen|acil|son (gün|uyarı|şans)|\d+ ?saat içinde|aksi (halde|takdirde))/iu, "It pushes you to act fast."],
  [15, /(suspend|blocked|locked|legal action|penalty|fine of|askıya|bloke|engellen|kapatılacak|icra|ceza)/iu, "It threatens you with a penalty or a lock-out."],
  [15, /(you('| ha)ve won|prize|gift|refund|reward|free money|kazandınız|hediye|iade|ödül|çekiliş)/iu, "It dangles money or a prize."],
  [20, /(verification code|one.?time (code|password)|otp|\bpin\b|password|şifre|onay kodu|doğrulama kodu|sms kodu)/iu, "It talks about a code or password. Real companies never ask you to share one."],
  [15, /(?<!\p{L})(pay(?!pal)|fee(?!\p{L})|fees|transfer|gift card|bitcoin|crypto|usdt|ödeme|ücret|havale|eft(?!\p{L})|iban|kripto)/iu, "It asks for money."],
  [10, /(?<!\p{L})((mom|dad|anne|baba)(?!\p{L})|new number|yeni numaram)/iu, "It may be posing as a relative on a new number."],
];

export function analyzeWording(text) {
  return { flags: PRESSURE.filter(([, pattern]) => pattern.test(text)).map(([weight, , why]) => flag(weight, why)) };
}

export function scoreFrom(evidence) {
  const unique = new Map(evidence.flatMap((e) => e.flags || []).map((f) => [f.text, f.weight]));
  return Math.min(100, [...unique.values()].reduce((a, b) => a + b, 0));
}
export const verdictFor = (score) => (score >= 55 ? "scam" : score >= 25 ? "suspicious" : "no_red_flags");
