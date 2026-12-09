#!/usr/bin/env node
// check-brand: fleet-presence STANDARD.md requirement 8, section 8.10, on built static output.
//
//   node check-brand.mjs --site public            # a marketing or docs site (repeat --site for both)
//   node check-brand.mjs --app dist               # an app's built web output
//   node check-brand.mjs --site dist --json       # machine-readable result
//
// Reads presence/brand.json (override: --brand <file>). One line per finding, exit 1 on any finding,
// exit 2 when it cannot run (bad arguments, no brand.json, no such directory). No dependencies.
//
// A repo vendors this one file at a pinned fleet-presence commit (see README.md). The 8.5 colour table is
// embedded below; kits/brand/fleet-colours.json is the source of truth and test/colours.test.mjs keeps
// the two equal. Use --colours <file> to read a different table.
//
// Fonts, the muted band, contrast, the 8.5 distance rule, favicons, names, the mark, the footer and the
// tagline follow the section numbers in STANDARD.md. Calibrated against TDPPublic's scripts/check-brand.mjs,
// which this script grew from (its colour, font and footer checks), and teamtide-site's.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const VERSION = '1.0.0';

// ---------------------------------------------------------------------------------------------
// The 8.5 table (embedded copy of fleet-colours.json)
// ---------------------------------------------------------------------------------------------
export const FLEET = {
  minDeltaE: 10,
  properties: {
    Antiphona: { light: '#0f766e', dark: '#2dd4bf', paper: '#fbfaf7' },
    BidJoy: { light: '#3a6a29', dark: '#b5d96a', paper: '#faf8ee' },
    Chores: { light: '#8a5300', dark: '#ebb353', paper: '#fbf7ec', status: 'approved', card: 'TDP-879' },
    Claviger: { light: '#1b2540', dark: '#9db6f0', paper: '#faf7f0' },
    Foliolum: { light: '#8e241e', dark: '#e58a82', paper: '#fbf8f2' },
    MassCast: { light: '#2f4a8a', dark: '#aebfe8', paper: '#faf8ee' },
    FamilyTech: { light: '#634590', dark: '#bea6eb', paper: '#fbf8f2', status: 'approved', card: 'TDP-879' },
    'Federated Journalists': { light: '#005779', dark: '#78bee5', paper: '#fbf8f2', status: 'approved', card: 'TDP-879' },
    FedHome: { light: '#7d3d6f', dark: '#dd9ccc', paper: '#f7f5ef', status: 'approved', card: 'TDP-879' },
    'Fediverse relay': { light: '#734a2e', dark: '#c9ae9d', paper: '#fbf8f2', status: 'approved', card: 'TDP-879' },
    Nannaline: { light: '#153766', dark: '#cdc7fc', paper: '#fff8ef', status: 'approved', card: 'TDP-877' },
    SyncCraft: { light: '#656019', dark: '#bcb873', paper: '#f7f9f9', status: 'approved', card: 'TDP-879' },
    TDPForm: { light: '#404b5b', dark: '#8b9aab', paper: '#fbf8f2', status: 'approved', card: 'TDP-879' },
    TDPVault: { light: '#0f3d3e', dark: '#6eb3b0', paper: '#f7f3ea', status: 'approved', card: 'TDP-879' },
    TeamTide: { light: '#156c7b', dark: '#88d6e6', paper: '#f6f9fb', status: 'approved', card: 'TDP-879' },
  },
  exceptions: [
    { properties: ['Nannaline', 'MassCast'], approvedBy: 'Derek', card: 'TDP-877', date: '2026-12-07' },
    { properties: ['Nannaline', 'Claviger'], approvedBy: 'Derek', card: 'TDP-877', date: '2026-12-07' },
  ],
  darkOnly: {
    TDPdf: { dark: '#75b683', paper: '#1a1a1a' },
    'TDPdf Sign': { dark: '#75b683', paper: '#1a1a1a', sharesWith: 'TDPdf' },
  },
};

/** The approved pairwise exception (fleet.exceptions) covering two properties, or undefined. Only a valid one counts. */
export function approvedPair(fleet, a, b) {
  return (fleet.exceptions ?? []).find((e) => !exceptionError(fleet, e) && e.properties.includes(a) && e.properties.includes(b) && a !== b);
}
function exceptionError(fleet, e) {
  const p = e?.properties;
  if (!Array.isArray(p) || p.length !== 2 || p[0] === p[1]) return 'an exception must name exactly two different properties';
  for (const n of p) if (!fleet.properties?.[n]) return `exception names "${n}", which has no row in the table`;
  const label = p.join(' and ');
  if (typeof e.card !== 'string' || !/^TDP-\d+$/.test(e.card)) return `exception for ${label} needs a card id (TDP-nnn)`;
  if (typeof e.approvedBy !== 'string' || !e.approvedBy.trim()) return `exception for ${label} needs "approvedBy"`;
  return '';
}
/** Everything wrong with the table's exceptions and proposed rows (each needs a card id). Empty when fine. */
export function exceptionProblems(fleet) {
  const out = [];
  for (const e of fleet.exceptions ?? []) { const m = exceptionError(fleet, e); if (m) out.push(m); }
  for (const [n, v] of Object.entries(fleet.properties ?? {})) {
    if (v.status !== undefined && v.status !== 'approved' && v.status !== 'proposed') out.push(`${n}: status must be "approved" or "proposed"`);
    if (v.status === 'proposed' && (!/^TDP-\d+$/.test(v.card ?? '') || !v.current)) out.push(`${n}: a proposed row needs a card id (TDP-nnn) and its current hex`);
  }
  return out;
}

// Approved exceptions (8.3, 8.6): who may claim them. The claim itself must carry a card id.
export const APPROVED_EXCEPTIONS = {
  drawnWordmark: ['Claviger', 'TeamTide'],
  darkOnly: ['TDPdf', 'TDPdf Sign'],
};

// ---------------------------------------------------------------------------------------------
// Colour maths (same formulas as fleet_colours.py)
// ---------------------------------------------------------------------------------------------
const normHex = (h) => {
  const m = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec((h ?? '').trim());
  if (!m) return null;
  const v = m[1].length === 3 ? [...m[1]].map((c) => c + c).join('') : m[1];
  return `#${v.toLowerCase()}`;
};
const rgb = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255);
const lin = (c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
const lum = (h) => { const [r, g, b] = rgb(h).map(lin); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
export const contrast = (a, b) => { const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05); };
export function oklch(h) {
  const [r, g, b] = rgb(h).map(lin);
  const l = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b);
  const m = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b);
  const s = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b);
  const L = 0.2104542553 * l + 0.793617785 * m - 0.0040720468 * s;
  const a = 1.9779984951 * l - 2.428592205 * m + 0.4505937099 * s;
  const bb = 0.0259040371 * l + 0.7827717662 * m - 0.808675766 * s;
  return { L, C: Math.hypot(a, bb), H: ((Math.atan2(bb, a) * 180) / Math.PI + 360) % 360 };
}
function lab(h) {
  const [r, g, b] = rgb(h).map(lin);
  const x = (0.4124564 * r + 0.3575761 * g + 0.1804375 * b) / 0.95047;
  const y = 0.2126729 * r + 0.7151522 * g + 0.072175 * b;
  const z = (0.0193339 * r + 0.119192 * g + 0.9503041 * b) / 1.08883;
  const f = (t) => (t > 216 / 24389 ? Math.cbrt(t) : ((24389 / 27) * t + 16) / 116);
  return [116 * f(y) - 16, 500 * (f(x) - f(y)), 200 * (f(y) - f(z))];
}
export function de2000(h1, h2) {
  const [L1, a1, b1] = lab(h1); const [L2, a2, b2] = lab(h2);
  const rad = (d) => (d * Math.PI) / 180; const deg = (r) => (r * 180) / Math.PI;
  const cb = (Math.hypot(a1, b1) + Math.hypot(a2, b2)) / 2;
  const g = 0.5 * (1 - Math.sqrt(cb ** 7 / (cb ** 7 + 25 ** 7)));
  const a1p = (1 + g) * a1; const a2p = (1 + g) * a2;
  const c1p = Math.hypot(a1p, b1); const c2p = Math.hypot(a2p, b2);
  const h1p = (deg(Math.atan2(b1, a1p)) + 360) % 360; const h2p = (deg(Math.atan2(b2, a2p)) + 360) % 360;
  const dl = L2 - L1; const dc = c2p - c1p;
  let dh = 0;
  if (c1p * c2p) { dh = h2p - h1p; dh = dh > 180 ? dh - 360 : dh < -180 ? dh + 360 : dh; }
  const dH = 2 * Math.sqrt(c1p * c2p) * Math.sin(rad(dh / 2));
  const lb = (L1 + L2) / 2; const cbp = (c1p + c2p) / 2;
  let hb;
  if (!(c1p * c2p)) hb = h1p + h2p;
  else if (Math.abs(h1p - h2p) <= 180) hb = (h1p + h2p) / 2;
  else hb = h1p + h2p < 360 ? (h1p + h2p + 360) / 2 : (h1p + h2p - 360) / 2;
  const t = 1 - 0.17 * Math.cos(rad(hb - 30)) + 0.24 * Math.cos(rad(2 * hb)) + 0.32 * Math.cos(rad(3 * hb + 6)) - 0.2 * Math.cos(rad(4 * hb - 63));
  const dth = 30 * Math.exp(-(((hb - 275) / 25) ** 2));
  const rc = 2 * Math.sqrt(cbp ** 7 / (cbp ** 7 + 25 ** 7));
  const sl = 1 + (0.015 * (lb - 50) ** 2) / Math.sqrt(20 + (lb - 50) ** 2);
  const sc = 1 + 0.045 * cbp; const sh = 1 + 0.015 * cbp * t;
  const rt = -Math.sin(rad(2 * dth)) * rc;
  return Math.sqrt((dl / sl) ** 2 + (dc / sc) ** 2 + (dH / sh) ** 2 + rt * (dc / sc) * (dH / sh));
}
const hueGap = (a, b) => { const d = Math.abs(a - b) % 360; return d > 180 ? 360 - d : d; };

// ---------------------------------------------------------------------------------------------
// Font lists (8.2)
// ---------------------------------------------------------------------------------------------
const SERIF = ['Fraunces', 'Newsreader', 'Source Serif 4', 'Literata', 'IBM Plex Serif'];
const SANS = ['Public Sans', 'Inter', 'Source Sans 3', 'IBM Plex Sans'];
const MONO = ['JetBrains Mono', 'IBM Plex Mono', 'Source Code Pro'];
const SYSTEM = ['system-ui', '-apple-system', 'blinkmacsystemfont', 'segoe ui', 'roboto', 'helvetica neue', 'helvetica', 'arial', 'georgia', 'times new roman', 'times',
  'ui-sans-serif', 'ui-serif', 'ui-monospace', 'sfmono-regular', 'menlo', 'monaco', 'consolas', 'courier new', 'courier', 'liberation mono', 'dejavu sans mono'];
const GENERIC = ['serif', 'sans-serif', 'monospace'];
const BANNED = ['Comic Sans', 'Comic Neue', 'Comic Relief', 'Comic Mono', 'Chalkboard', 'Chalkduster', 'Marker Felt', 'Bradley Hand', 'Segoe Print', 'Segoe Script', 'Ink Free',
  'Kristen ITC', 'Jokerman', 'Papyrus', 'Gloria Hallelujah', 'Indie Flower', 'Patrick Hand', 'Permanent Marker', 'Caveat', 'Shadows Into Light', 'Architects Daughter', 'Kalam',
  'Short Stack', 'Schoolbell', 'Fredoka', 'Baloo', 'Bubblegum Sans', 'Sniglet', 'Comfortaa', 'Lobster', 'Pacifico', 'Bangers', 'Luckiest Guy'];
const FONT_CDN = /fonts\.googleapis\.com|fonts\.gstatic\.com|use\.typekit\.net|fonts\.bunny\.net|cdnfonts\.com|fonts\.adobe\.com|use\.fontawesome\.com/i;
const TOKENS = ['ink', 'muted', 'paper', 'surface', 'rule', 'ok', 'warn', 'danger', 'brand', 'on-brand', 'accent', 'focus'];
const lc = (s) => String(s).toLowerCase();
const alnum = (s) => lc(s).replace(/[^a-z0-9]/g, '');

// ---------------------------------------------------------------------------------------------
// Small parsers: HTML bits, CSS, PNG, ICO
// ---------------------------------------------------------------------------------------------
const attr = (tag, name) => {
  const m = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(tag);
  return m ? (m[1] ?? m[2] ?? m[3]) : undefined;
};
const decode = (s) => s.replace(/&nbsp;/g, ' ').replace(/&copy;/gi, '©').replace(/&amp;/g, '&').replace(/&rsquo;|&#8217;/g, '’').replace(/&quot;/g, '"')
  .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d));
const stripNonText = (h) => h.replace(/<!--[\s\S]*?-->/g, ' ').replace(/<(script|style|template)\b[\s\S]*?<\/\1>/gi, ' ');
const textOf = (h) => decode(stripNonText(h).replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
const wordCount = (s) => s.trim().split(/\s+/).filter(Boolean).length;
const metaContent = (html, key, val) => { for (const m of html.matchAll(/<meta\b[^>]*>/gi)) if (attr(m[0], key) === val) return attr(m[0], 'content'); return undefined; };
const headOf = (html) => /<head[\s>][\s\S]*?<\/head>/i.exec(html)?.[0] ?? '';

function stripCssComments(s) { return s.replace(/\/\*[\s\S]*?\*\//g, ''); }

/** Split `text` at top-level `sep`, ignoring separators inside quotes and parentheses. */
function splitTop(text, sep) {
  const out = []; let depth = 0; let q = ''; let cur = '';
  for (const ch of text) {
    if (q) { if (ch === q) q = ''; cur += ch; continue; }
    if (ch === '"' || ch === "'") { q = ch; cur += ch; continue; }
    if (ch === '(') depth++; else if (ch === ')') depth--;
    if (ch === sep && depth === 0) { out.push(cur); cur = ''; } else cur += ch;
  }
  if (cur.trim()) out.push(cur);
  return out;
}

/** Parse CSS into rules: { sel, body, at } where `at` is the chain of enclosing at-rule preludes. */
function parseCss(css) {
  const rules = [];
  const text = stripCssComments(css);
  (function block(src, at) {
    let i = 0; let start = 0; let depth = 0; let q = '';
    while (i < src.length) {
      const ch = src[i];
      if (q) { if (ch === q) q = ''; i++; continue; }
      if (ch === '"' || ch === "'") { q = ch; i++; continue; }
      if (ch === '(') depth++; else if (ch === ')') depth--;
      else if (ch === ';' && depth === 0) start = i + 1;
      else if (ch === '{' && depth === 0) {
        const prelude = src.slice(start, i).trim();
        let d = 1; let j = i + 1; let qq = '';
        while (j < src.length && d > 0) {
          const c = src[j];
          if (qq) { if (c === qq) qq = ''; } else if (c === '"' || c === "'") qq = c; else if (c === '{') d++; else if (c === '}') d--;
          j++;
        }
        const body = src.slice(i + 1, j - 1);
        if (/^@(media|supports|layer|container|document)\b/i.test(prelude)) block(body, [...at, prelude]);
        else rules.push({ sel: prelude, body, at });
        i = j; start = j; continue;
      }
      i++;
    }
  })(text, []);
  return rules;
}
function declarations(body) {
  const out = [];
  for (const d of splitTop(body, ';')) {
    const k = d.indexOf(':');
    if (k < 1) continue;
    let prop = d.slice(0, k).trim();
    if (!prop.startsWith('--')) prop = prop.toLowerCase();
    out.push([prop, d.slice(k + 1).trim().replace(/\s*!important\s*$/i, '')]);
  }
  return out;
}
const isDarkAt = (at) => at.some((a) => /prefers-color-scheme\s*:\s*dark/i.test(a));
const selList = (sel) => splitTop(sel, ',').map((s) => s.trim());

function fontParts(value) {
  return splitTop(value, ',').map((s) => s.trim().replace(/^["']|["']$/g, '').trim()).filter(Boolean);
}
const SIZE_RE = /(?:^|\s)(?:[\d.]+(?:px|rem|em|%|pt|vw|ch)|xx?-small|small|medium|large|x{1,2}-large|smaller|larger)(?:\/[\d.]+[a-z%]*)?\s+(.+)$/i;

function pngInfo(buf) {
  if (buf.length < 33 || buf.toString('latin1', 1, 4) !== 'PNG') return null;
  const w = buf.readUInt32BE(16); const h = buf.readUInt32BE(20); const depth = buf[24]; const ct = buf[25]; const interlace = buf[28];
  let p = 8; const idat = []; let trns = false;
  while (p + 8 <= buf.length) {
    const len = buf.readUInt32BE(p); const type = buf.toString('latin1', p + 4, p + 8);
    if (type === 'IDAT') idat.push(buf.subarray(p + 8, p + 8 + len));
    if (type === 'tRNS') trns = true;
    p += 12 + len;
  }
  let opaque;
  if (ct === 0 || ct === 2 || ct === 3) opaque = !trns;
  else if ((ct === 4 || ct === 6) && interlace === 0 && (depth === 8 || depth === 16)) {
    const channels = ct === 6 ? 4 : 2; const bpp = (channels * depth) / 8; const stride = w * bpp;
    const raw = zlib.inflateSync(Buffer.concat(idat)); const out = Buffer.alloc(h * stride);
    for (let y = 0; y < h; y++) {
      const f = raw[y * (stride + 1)];
      for (let x = 0; x < stride; x++) {
        const v = raw[y * (stride + 1) + 1 + x];
        const a = x >= bpp ? out[y * stride + x - bpp] : 0; const up = y ? out[(y - 1) * stride + x] : 0; const c = x >= bpp && y ? out[(y - 1) * stride + x - bpp] : 0;
        let o = v;
        if (f === 1) o += a; else if (f === 2) o += up; else if (f === 3) o += (a + up) >> 1;
        else if (f === 4) { const pp = a + up - c; const pa = Math.abs(pp - a); const pb = Math.abs(pp - up); const pc = Math.abs(pp - c); o += pa <= pb && pa <= pc ? a : pb <= pc ? up : c; }
        out[y * stride + x] = o & 255;
      }
    }
    opaque = true;
    const step = depth / 8; const aOff = (channels - 1) * step;
    for (let y = 0; y < h && opaque; y++) for (let x = 0; x < w; x++) for (let k = 0; k < step; k++) if (out[y * stride + x * bpp + aOff + k] !== 255) { opaque = false; break; }
  } else opaque = null; // interlaced or exotic: cannot tell
  return { w, h, opaque };
}
function icoSizes(buf) {
  if (buf.length < 6 || buf.readUInt16LE(0) !== 0 || buf.readUInt16LE(2) !== 1) return [];
  return Array.from({ length: buf.readUInt16LE(4) }, (_, i) => buf[6 + i * 16] || 256);
}

// ---------------------------------------------------------------------------------------------
// The checker
// ---------------------------------------------------------------------------------------------
const TEXT_EXT = /\.(html|css|js|mjs|svg|json|webmanifest|txt|xml)$/i;
const HOME_ORIGIN = (domain) => new RegExp(`^https?://(?:www\\.)?${(domain ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?=/|$)`, 'i');

export function checkBrand({ brand, targets, year = new Date().getFullYear(), fleet = FLEET }) {
  const findings = [];
  const warnings = [];
  const notes = [];
  const checked = { pages: 0, css: 0, svgs: 0, fontFaces: 0, manifests: 0, images: 0 };
  const add = (check, area, file, message) => findings.push({ check, area, file, message });
  const note = (message) => { if (!notes.includes(message)) notes.push(message); };
  if (typeof brand?.name !== 'string' || !brand.name) {
    add('setup', 'brand.json', 'presence/brand.json', '"name" is missing');
    return { ok: false, findings, notes, checked };
  }
  const NAME = brand.name;
  const ex = brand.exceptions ?? {};
  const darkOnly = !!ex.darkOnly;
  const notNames = brand.notNames ?? [];
  const fontsEx = (ex.fonts ?? []);
  const approvedFonts = [...SERIF, ...SANS, ...MONO, ...fontsEx.map((f) => f.face)];
  const monoFonts = MONO;
  const BRAND_JSON = 'presence/brand.json';

  // ---- brand.json itself and the approved exceptions (8.1, 8.3, 8.6, 8.10) ----
  for (const k of ['fonts', 'light', 'dark']) if (!brand[k] && !(k === 'light' && darkOnly)) add('setup', 'brand.json', BRAND_JSON, `"${k}" is missing`);
  for (const k of ['display', 'body']) if (!brand.fonts?.[k]) add('setup', 'brand.json', BRAND_JSON, `fonts.${k} is missing`);
  for (const [k, who] of Object.entries(APPROVED_EXCEPTIONS)) {
    const v = ex[k];
    if (!v) continue;
    if (!who.includes(NAME)) add(2, 'exceptions', BRAND_JSON, `exceptions.${k} is set, but ${k === 'darkOnly' ? 'only TDPdf and TDPdf Sign may be dark-only (8.6)' : 'only Claviger and TeamTide have an approved drawn wordmark (8.3)'}`);
    else if (!/^TDP-\d+$/.test(String(v))) add(2, 'exceptions', BRAND_JSON, `exceptions.${k} must hold the approving card id (TDP-NNN), found "${v}"`);
  }
  for (const f of fontsEx) if (!f?.face || !/^TDP-\d+$/.test(String(f.card ?? ''))) add(1, 'fonts', BRAND_JSON, `exceptions.fonts entry ${JSON.stringify(f)} needs { "face", "card": "TDP-NNN" }`);
  const tag = brand.tagline ?? {};
  if (tag.text && wordCount(tag.text) > 12) add(7, 'tagline', BRAND_JSON, `the tagline has ${wordCount(tag.text)} words (limit 12): "${tag.text}"`);
  if (tag.text && !tag.card) add(7, 'tagline', BRAND_JSON, 'a tagline is set but tagline.card is empty (it ships only after Derek approves it)');
  const taglineShown = !!(tag.text && tag.card);

  // ---- per-target checks ----
  for (const { dir, mode } of targets) {
    const isApp = mode === 'app';
    const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => {
      if (e.name.startsWith('._') || e.name === 'node_modules' || e.name === '.git') return [];
      const p = path.join(d, e.name);
      return e.isDirectory() ? walk(p) : [p];
    });
    const ignore = (brand.ignore ?? []).map((s) => s.replace(/^\/+/, ''));
    const relOf = (f) => path.relative(dir, f).split(path.sep).join('/');
    const files = walk(dir).map(relOf).filter((r) => !ignore.some((i) => r === i || r.startsWith(i.endsWith('/') ? i : `${i}/`))).sort();
    const exists = (r) => fs.existsSync(path.join(dir, r));
    const readBuf = (r) => fs.readFileSync(path.join(dir, r));
    const read = (r) => fs.readFileSync(path.join(dir, r), 'utf8');
    const Ef = (check, area, file, msg) => add(check, area, file ? `${dir}/${file}` : dir, msg);

    const pages = files.filter((f) => f.endsWith('.html')).filter((f) => !/<meta[^>]+http-equiv=["']?refresh/i.test(read(f)));
    const svgs = files.filter((f) => f.endsWith('.svg'));
    checked.pages += pages.length; checked.svgs += svgs.length;
    if (!pages.length) { Ef(isApp ? 8 : 5, 'setup', '', `no HTML pages found: nothing to check (is this the built output?)`); continue; }

    // CSS sources: stylesheet files and inline <style> blocks.
    const cssSources = [];
    for (const f of files.filter((x) => x.endsWith('.css'))) cssSources.push({ file: f, text: read(f), base: path.posix.dirname(f) });
    for (const p of pages) for (const m of read(p).matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/gi)) cssSources.push({ file: p, text: m[1], base: path.posix.dirname(p), inline: true });
    checked.css += cssSources.length;
    const rules = [];
    for (const s of cssSources) for (const r of parseCss(s.text)) rules.push({ ...r, file: s.file, base: s.base });
    // inline style="" attributes and SVG font-family attributes count as declarations of a pseudo-rule
    const inlineDecls = [];
    for (const p of pages) for (const m of read(p).matchAll(/\sstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)) inlineDecls.push({ file: p, decls: declarations(m[1] ?? m[2]) });
    for (const s of svgs) { const t = read(s); for (const m of t.matchAll(/\sstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)) inlineDecls.push({ file: s, decls: declarations(m[1] ?? m[2]) }); for (const m of t.matchAll(/\sfont-family\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)) inlineDecls.push({ file: s, decls: [['font-family', m[1] ?? m[2]]] }); }
    const fileHasCss = cssSources.length > 0;
    if (!fileHasCss) Ef(2, 'tokens', '', 'no CSS found (no stylesheet and no <style> block)');

    // ================= 1. Fonts (8.2) =================
    {
      const stacks = []; // { file, value }
      const addStack = (file, v) => { if (!/^var\(/.test(v.trim())) stacks.push({ file, value: v }); };
      const faceDecls = (r) => /^@font-face$/i.test(r.sel);
      for (const r of rules) {
        if (faceDecls(r)) continue;
        for (const [prop, value] of declarations(r.body)) {
          if (value.startsWith('var(')) continue;
          if (prop === 'font-family') addStack(r.file, value);
          else if (prop === 'font') { const m = SIZE_RE.exec(value); if (m) addStack(r.file, m[1]); }
          else if (prop.startsWith('--') && (/font|family|stack/i.test(prop) || GENERIC.some((g) => lc(value).endsWith(g))) && (/["',]/.test(value) || GENERIC.includes(lc(value)))) addStack(r.file, value);
        }
      }
      for (const i of inlineDecls) for (const [prop, value] of i.decls) if (prop === 'font-family' && !value.startsWith('var(')) addStack(i.file, value);

      const used = new Set(); const reported = new Set();
      const once = (k, f) => { if (!reported.has(k)) { reported.add(k); f(); } };
      for (const { file, value } of stacks) {
        const parts = fontParts(value);
        for (const p of parts) {
          if (/^(cursive|fantasy)$/i.test(p)) { once(`cf:${file}:${p}`, () => Ef(1, 'fonts', file, `the generic family "${p}" is banned (on Windows it resolves to Comic Sans)`)); continue; }
          const banned = BANNED.find((b) => lc(p).includes(lc(b)));
          if (banned) { once(`b:${file}:${p}`, () => Ef(1, 'fonts', file, `banned face "${p}" appears (matches "${banned}")`)); continue; }
          if (GENERIC.includes(lc(p)) || SYSTEM.includes(lc(p)) || p.startsWith('var(')) continue;
          const hit = approvedFonts.find((a) => lc(a) === lc(p));
          if (!hit) { once(`u:${file}:${p}`, () => Ef(1, 'fonts', file, `family "${p}" is not on the 8.2 approved list and is not in exceptions.fonts`)); continue; }
          used.add(hit);
        }
        const lastIsGeneric = GENERIC.includes(lc(parts.at(-1) ?? ''));
        if (!lastIsGeneric) once(`g:${file}:${value}`, () => Ef(1, 'fonts', file, `the font stack "${value}" does not end in serif, sans-serif or monospace`));
        else {
          const named = parts.filter((p) => approvedFonts.some((a) => lc(a) === lc(p)));
          const isSerif = named.some((p) => SERIF.some((a) => lc(a) === lc(p)));
          const isSans = named.some((p) => SANS.some((a) => lc(a) === lc(p)));
          if (isSerif && !(parts.some((p) => lc(p) === 'georgia') && parts.some((p) => lc(p) === 'times new roman'))) once(`s:${file}:${value}`, () => Ef(1, 'fonts', file, `the serif stack "${value}" must fall back through Georgia, "Times New Roman"`));
          if (isSans && !parts.some((p) => lc(p) === 'system-ui')) once(`n:${file}:${value}`, () => Ef(1, 'fonts', file, `the sans stack "${value}" must fall back through the system UI stack (system-ui, ...)`));
        }
      }

      // @font-face: local woff2 only, licence file beside it, at most three weights per family
      const perFamily = {};
      for (const r of rules.filter(faceDecls)) {
        checked.fontFaces++;
        const d = Object.fromEntries(declarations(r.body));
        const fam = (d['font-family'] ?? '').replace(/^["']|["']$/g, '').trim();
        const bannedFace = BANNED.find((b) => lc(fam).includes(lc(b)));
        if (bannedFace) Ef(1, 'fonts', r.file, `banned face "${fam}" in @font-face (matches "${bannedFace}")`);
        else if (!approvedFonts.some((a) => lc(a) === lc(fam))) Ef(1, 'fonts', r.file, `@font-face family "${fam}" is not on the 8.2 approved list and is not in exceptions.fonts`);
        else used.add(approvedFonts.find((a) => lc(a) === lc(fam)));
        const key = `${d['font-weight'] ?? '400'}|${d['font-style'] ?? 'normal'}`;
        (perFamily[fam] ??= new Set()).add(key);
        const srcs = [...(d.src ?? '').matchAll(/url\(\s*["']?([^)"']+?)["']?\s*\)(?:\s*format\(\s*["']?([^)"']+?)["']?\s*\))?/gi)];
        if (!srcs.length) Ef(1, 'fonts', r.file, `@font-face "${fam}" has no src url()`);
        for (const [, url, fmt] of srcs) {
          const clean = url.split(/[?#]/)[0];
          if (/^(https?:)?\/\//i.test(url) || url.startsWith('data:')) { Ef(1, 'fonts', r.file, `@font-face "${fam}" loads ${url.slice(0, 80)}, which is not a local woff2 file`); continue; }
          if (!clean.endsWith('.woff2') || (fmt && lc(fmt) !== 'woff2')) { Ef(1, 'fonts', r.file, `@font-face "${fam}" source ${clean} is not woff2`); continue; }
          const target = clean.startsWith('/') ? clean.slice(1) : path.posix.normalize(path.posix.join(r.base, clean));
          if (!exists(target)) { Ef(1, 'fonts', r.file, `@font-face "${fam}" source ${clean} is missing from the build`); continue; }
          const sibling = files.filter((f) => path.posix.dirname(f) === path.posix.dirname(target) && /\.(txt|md)$|^licen[cs]e/i.test(path.posix.basename(f)));
          const want = alnum(fam);
          if (!sibling.some((f) => { const n = alnum(path.posix.basename(f)); return (n.includes('ofl') || n.includes('licen')) && n.includes(want); })) Ef(1, 'fonts', r.file, `licence file (e.g. OFL-${fam.replace(/\s+/g, '')}.txt) is missing beside ${clean}`);
        }
      }
      for (const [f, set] of Object.entries(perFamily)) if (set.size > 3) Ef(1, 'fonts', '', `${f} ships ${set.size} weight/style faces; at most three per family (or one variable file)`);
      // font CDNs in HTML or CSS
      for (const f of [...pages, ...files.filter((x) => x.endsWith('.css'))]) { const m = FONT_CDN.exec(read(f)); if (m) Ef(1, 'fonts', f, `loads fonts from a CDN (${m[0]}); fonts are self-hosted woff2`); }

      // Faces in exceptions.fonts (e.g. an icon font such as remixicon) have no text role: they are not counted as a
      // text family for the two-family limit or the brand.json fonts names test (TDP-887, 2026-12-09).
      const nonMono = [...used].filter((f) => !monoFonts.some((m) => lc(m) === lc(f)) && !fontsEx.some((x) => lc(x.face ?? '') === lc(f)));
      if (nonMono.length > 2) Ef(1, 'fonts', '', `more than two non-mono families: ${nonMono.join(', ')}`);
      const want = [brand.fonts?.display, brand.fonts?.body].filter(Boolean);
      for (const f of nonMono) if (!want.some((w) => lc(w) === lc(f))) Ef(1, 'fonts', '', `family "${f}" is used, but brand.json fonts names ${want.map((w) => `"${w}"`).join(' and ')}`);
      for (const [k, f] of Object.entries(brand.fonts ?? {})) if (f && !SYSTEM.includes(lc(f)) && !used.has(approvedFonts.find((a) => lc(a) === lc(f)) ?? f) && fileHasCss) Ef(1, 'fonts', '', `brand.json fonts.${k} "${f}" is not used in the CSS`);

      // Fraunces needs SOFT 0 and WONK 0 wherever it is used
      if (used.has('Fraunces')) {
        const fVars = new Set();
        for (const r of rules) if (!faceDecls(r)) for (const [p, v] of declarations(r.body)) if (p.startsWith('--') && /["']Fraunces["']/i.test(v)) fVars.add(p);
        const hasSettings = (body) => declarations(body).some(([p, v]) => p === 'font-variation-settings' && /["']SOFT["']\s*0\b/.test(v) && /["']WONK["']\s*0\b/.test(v));
        const global = rules.some((r) => !faceDecls(r) && selList(r.sel).some((s) => ['*', 'html', 'body', ':root'].includes(s)) && hasSettings(r.body));
        if (!global) {
          for (const r of rules) {
            if (faceDecls(r) || /^@/.test(r.sel)) continue;
            const usesF = declarations(r.body).some(([p, v]) => (p === 'font-family' || p === 'font') && (/["']Fraunces["']|\bFraunces\b/.test(v) || [...fVars].some((n) => v.includes(`var(${n}`))));
            if (usesF && !hasSettings(r.body)) Ef(1, 'fonts', r.file, `Fraunces is used without font-variation-settings "SOFT" 0, "WONK" 0 in: ${r.sel.slice(0, 60)}`);
          }
        }
      }
    }

    // ================= 2. Tokens and band (8.4) =================
    const tok = { light: null, dark: null };
    {
      const parseBlocks = (pred) => { const o = {}; for (const r of rules) if (pred(r)) for (const [p, v] of declarations(r.body)) if (p.startsWith('--')) o[p.slice(2)] = v; return o; };
      const lightRaw = parseBlocks((r) => !isDarkAt(r.at) && selList(r.sel).includes(':root'));
      const darkRaw = parseBlocks((r) => isDarkAt(r.at) && selList(r.sel).some((s) => /^:root\b/.test(s)));
      const hasLight = Object.keys(lightRaw).length > 0; const hasDark = Object.keys(darkRaw).length > 0;
      const resolve = (own, base, name) => {
        let v = own[name] ?? base?.[name];
        for (let i = 0; i < 6 && v; i++) {
          const m = /^var\(\s*--([\w-]+)\s*(?:,[^)]*)?\)$/.exec(v);
          if (!m) break;
          v = own[m[1]] ?? base?.[m[1]];
        }
        return v;
      };
      const modes = darkOnly ? ['dark'] : ['light', 'dark'];
      // A dark-only property keeps its one palette in :root (an optional dark block overrides it).
      const raws = darkOnly ? { dark: { ...lightRaw, ...darkRaw } } : { light: lightRaw, dark: darkRaw };
      if (fileHasCss) {
        if (!darkOnly && !hasLight) Ef(2, 'tokens', '', 'no :root block with custom properties');
        if (!darkOnly && !hasDark) Ef(2, 'tokens', '', 'no @media (prefers-color-scheme: dark) block redefining :root');
        if (darkOnly && !hasLight && !hasDark) Ef(2, 'tokens', '', 'no :root block with custom properties');
      }
      for (const mode of modes) {
        const raw = raws[mode];
        if (!Object.keys(raw).length) continue;
        const t = {};
        for (const n of TOKENS) {
          if (!(n in raw)) { Ef(2, 'tokens', '', `--${n} is missing from the ${darkOnly ? ':root' : mode === 'light' ? ':root' : 'dark'} block`); continue; }
          const v = resolve(raw, mode === 'dark' && !darkOnly ? lightRaw : null, n);
          const h = normHex(v);
          if (!h) { Ef(2, 'tokens', '', `--${n} (${mode}) does not resolve to a #rrggbb colour: ${v}`); continue; }
          t[n] = h;
        }
        tok[mode] = t;
        const want = brand[mode];
        for (const [k, name] of [['brand', 'brand'], ['onBrand', 'on-brand'], ['accent', 'accent'], ['paper', 'paper']]) {
          if (!t[name]) continue;
          if (!want?.[k]) { Ef(2, 'tokens', '', `brand.json ${mode}.${k} is missing`); continue; }
          if (normHex(want[k]) !== t[name]) Ef(2, 'tokens', '', `--${name} (${mode}) is ${t[name]}, brand.json ${mode}.${k} says ${want[k]}`);
        }
        const o = Object.fromEntries(Object.entries(t).map(([k, v]) => [k, oklch(v)]));
        const out = (n, ok, rule) => { if (o[n] && !ok(o[n])) Ef(2, 'band', '', `--${n} (${mode}) ${t[n]} is outside the muted band: ${rule} (L ${o[n].L.toFixed(3)}, C ${o[n].C.toFixed(3)}, H ${o[n].H.toFixed(0)})`); };
        if (mode === 'light') {
          out('brand', (c) => c.L >= 0.25 && c.L <= 0.6 && c.C <= 0.15, 'L 0.25-0.60, C <= 0.15');
          out('paper', (c) => c.L >= 0.95 && c.C <= 0.02 && (c.C < 0.005 || (c.H >= 60 && c.H <= 110)), 'L >= 0.95, C <= 0.02, warm hue 60-110');
        } else {
          out('brand', (c) => c.L >= 0.65 && c.L <= 0.88 && c.C <= 0.15, 'L 0.65-0.88, C <= 0.15');
          out('paper', (c) => c.L <= 0.25 && c.C <= 0.035, 'L <= 0.25, C <= 0.035');
        }
        out('accent', (c) => c.C <= 0.15, 'C <= 0.15');
        out('focus', (c) => c.C <= 0.15, 'C <= 0.15');
        const need = (fg, min) => { for (const bg of ['paper', 'surface']) if (t[fg] && t[bg] && contrast(t[fg], t[bg]) < min) Ef(2, 'contrast', '', `--${fg} on --${bg} (${mode}) is ${contrast(t[fg], t[bg]).toFixed(2)}:1, needs ${min}:1`); };
        need('brand', 4.5); need('ink', 4.5); need('muted', 4.5); need('accent', 3); need('focus', 3);
        if (t.brand && t['on-brand'] && contrast(t['on-brand'], t.brand) < 4.5) Ef(2, 'contrast', '', `--on-brand on --brand (${mode}) is ${contrast(t['on-brand'], t.brand).toFixed(2)}:1, needs 4.5:1`);
        if (o.brand && o.accent && o.brand.C > 0.12 && o.accent.C > 0.12 && hueGap(o.brand.H, o.accent.H) > 30) Ef(2, 'band', '', `one saturated hue per page: --brand and --accent (${mode}) are ${hueGap(o.brand.H, o.accent.H).toFixed(0)} degrees apart (limit 30)`);
      }
      if (tok.light && tok.dark && hueGap(oklch(tok.light.brand ?? '#000000').H, oklch(tok.dark.brand ?? '#000000').H) > 45 && tok.light.brand && tok.dark.brand) Ef(2, 'band', '', 'dark --brand is not in the same hue family as light --brand (more than 45 degrees apart)');

      // no gradient behind text, no hard-coded hex outside the token block
      const tokenRule = (r) => selList(r.sel).some((s) => s === ':root' || /^:root\b/.test(s)) && !/^@/.test(r.sel);
      const gradients = new Set(); const hexes = {};
      const scan = (file, prop, value, inTokens) => {
        if (/gradient\(/i.test(value)) gradients.add(file);
        if (!inTokens && !darkOnly && !prop.startsWith('--')) {
          for (const m of value.replace(/url\([^)]*\)/gi, '').matchAll(/(?<![\w&])#([0-9a-f]{3,8})\b/gi)) (hexes[file] ??= new Set()).add(`#${m[1]}`);
        }
      };
      for (const r of rules) {
        if (/^@font-face$/i.test(r.sel)) continue;
        const inTokens = tokenRule(r);
        for (const [p, v] of declarations(r.body)) scan(r.file, p, v, inTokens && p.startsWith('--'));
        if (!inTokens) for (const [p, v] of declarations(r.body)) if (p.startsWith('--') && !darkOnly) for (const m of v.replace(/url\([^)]*\)/gi, '').matchAll(/(?<![\w&])#([0-9a-f]{3,8})\b/gi)) (hexes[r.file] ??= new Set()).add(`#${m[1]}`);
      }
      for (const i of inlineDecls) for (const [p, v] of i.decls) scan(i.file, p, v, false);
      for (const f of gradients) Ef(2, 'band', f, 'a gradient appears (no gradient background behind text)');
      for (const [f, set] of Object.entries(hexes)) Ef(2, 'tokens', f, `hard-coded hex colour outside the token block: ${[...set].slice(0, 5).join(', ')}${set.size > 5 ? ', ...' : ''} (use a token)`);
    }

    // ================= 3. Distinct colour (8.5) =================
    if (!brand.parent) {
      for (const m of exceptionProblems(fleet)) Ef(3, 'colour', '', `fleet-colours.json: ${m}`);
      const own = darkOnly ? tok.dark?.brand : tok.light?.brand;
      if (own) {
        const row = darkOnly ? fleet.darkOnly?.[NAME] : fleet.properties?.[NAME];
        if (!row) Ef(3, 'colour', '', `"${NAME}" has no row in the 8.5 table (kits/brand/fleet-colours.json); add it with a --brand that keeps every pair at least ${fleet.minDeltaE} apart`);
        else {
          // A proposed row (not yet approved) lets the live site keep its current colour; approved makes row.light mandatory.
          const proposed = !darkOnly && row.status === 'proposed';
          const onCurrent = proposed && own !== row.light; // shipping the old colour, not the proposed one
          const rowHex = darkOnly ? row.dark : (proposed ? row.current : row.light);
          if (own !== rowHex && !(proposed && own === row.light)) Ef(3, 'colour', '', `--brand ${darkOnly ? '(dark) ' : ''}${own} differs from its 8.5 row ${rowHex}${proposed ? ` (or the proposed ${row.light})` : ''}`);
          else if (onCurrent) note(`${NAME}: --brand ${own} is its current colour; ${row.light} is proposed in 8.5 and pending approval (${row.card}), and becomes mandatory once the row is approved`);
          const others = darkOnly
            ? [...Object.entries(fleet.properties).map(([n, v]) => [n, v.dark]), ...Object.entries(fleet.darkOnly).filter(([n, v]) => n !== NAME && v.sharesWith !== NAME && row.sharesWith !== n && (!row.sharesWith || v.sharesWith !== row.sharesWith) && n !== row.sharesWith).map(([n, v]) => [n, v.dark])]
            : Object.entries(fleet.properties).filter(([n]) => n !== NAME).map(([n, v]) => [n, v.light]);
          for (const [n, h] of others) {
            const d = de2000(own, h);
            if (d >= fleet.minDeltaE) continue;
            const msg = `--brand ${own} is ΔE2000 ${d.toFixed(1)} from ${n} ${h} (needs at least ${fleet.minDeltaE})`;
            const ex = approvedPair(fleet, NAME, n);
            if (ex && !darkOnly) note(`${NAME}: ${msg}; approved exception for ${ex.properties.join(' and ')} (${ex.card}, ${ex.approvedBy})`);
            else if (onCurrent) note(`${NAME}: ${msg}; not a failure while the row is proposed (${row.card}), its proposed ${row.light} is clear`);
            else Ef(3, 'colour', '', msg);
          }
        }
      }
    }

    // ================= 4. Favicon set (8.3), site mode =================
    const pngCache = {};
    const png = (r) => { if (!exists(r)) return null; if (!(r in pngCache)) { try { pngCache[r] = pngInfo(readBuf(r)); } catch { pngCache[r] = null; } checked.images++; } return pngCache[r]; };
    const sitePath = (href, pageRel) => {
      if (!href) return null;
      let h = href.trim().split(/[?#]/)[0];
      h = h.replace(/^https?:\/\/[^/]+/i, '');
      if (!h.startsWith('/')) h = path.posix.join('/', path.posix.dirname(pageRel), h);
      return path.posix.normalize(h).replace(/^\//, '');
    };
    let manifestFiles = [];
    if (!isApp) {
      for (const f of ['favicon.svg', 'favicon.ico', 'apple-touch-icon.png', 'og.png']) if (!exists(f)) Ef(4, 'favicon', f, `${f} is missing`);
      if (exists('favicon.ico')) { const s = icoSizes(readBuf('favicon.ico')); for (const n of [16, 32]) if (!s.includes(n)) Ef(4, 'favicon', 'favicon.ico', `favicon.ico has no ${n} px image (has ${s.join(', ') || 'none'})`); }
      const want = (f, w, h, opaque) => {
        if (!exists(f)) return;
        const i = png(f);
        if (!i) return Ef(4, 'favicon', f, `${f} is not a readable PNG`);
        if (i.w !== w || i.h !== h) Ef(4, 'favicon', f, `${f} is ${i.w} × ${i.h}, not ${w} × ${h}`);
        if (opaque && i.opaque === false) Ef(4, 'favicon', f, `${f} has transparency; it must be opaque`);
        if (opaque && i.opaque === null) Ef(4, 'favicon', f, `${f} could not be checked for transparency (interlaced or unusual PNG)`);
      };
      want('apple-touch-icon.png', 180, 180, true); want('og.png', 1200, 630, false);
      manifestFiles = files.filter((f) => /(^|\/)(manifest\.webmanifest|manifest\.json|site\.webmanifest)$/i.test(f));
      for (const p of pages) for (const m of headOf(read(p)).matchAll(/<link\b[^>]*>/gi)) if (/\bmanifest\b/i.test(attr(m[0], 'rel') ?? '')) { const t = sitePath(attr(m[0], 'href'), p); if (t && !manifestFiles.includes(t)) manifestFiles.push(t); }
      checked.manifests += manifestFiles.filter(exists).length;
      if (manifestFiles.length) {
        for (const f of ['icon-192.png', 'icon-512.png']) { if (!exists(f)) Ef(4, 'favicon', f, `${f} is missing (the site has a manifest)`); }
        want('icon-192.png', 192, 192, false); want('icon-512.png', 512, 512, false);
        const mf = manifestFiles.find(exists);
        if (!mf) Ef(4, 'favicon', '', `the manifest ${manifestFiles[0]} is linked but missing`);
        else {
          let man = null;
          try { man = JSON.parse(read(mf)); } catch { Ef(4, 'favicon', mf, `${mf} is not valid JSON`); }
          if (man) {
            const icons = man.icons ?? [];
            const mk = icons.find((i) => /maskable/.test(i.purpose ?? ''));
            if (!mk) Ef(4, 'favicon', mf, 'the manifest lists no maskable icon');
            else { const f = sitePath(mk.src, mf); if (!exists(f)) Ef(4, 'favicon', mf, `maskable icon ${mk.src} is missing`); else want(f, 512, 512, true); }
            for (const need of ['icon-192.png', 'icon-512.png']) if (!icons.some((i) => sitePath(i.src, mf) === need)) Ef(4, 'favicon', mf, `the manifest does not list ${need}`);
            for (const k of ['name', 'short_name']) if (man[k] !== NAME) Ef(5, 'name', mf, `manifest ${k} is "${man[k]}", not "${NAME}"`);
          }
        }
      }
      for (const p of pages) {
        const html = read(p); const head = headOf(html);
        const links = [...head.matchAll(/<link\b[^>]*>/gi)].map((m) => m[0]);
        const has = (rel, target) => links.some((l) => (attr(l, 'rel') ?? '').toLowerCase().split(/\s+/).includes(rel) && sitePath(attr(l, 'href'), p) === target);
        for (const [rel, target] of [['icon', 'favicon.svg'], ['icon', 'favicon.ico'], ['apple-touch-icon', 'apple-touch-icon.png']]) if (!has(rel, target)) Ef(4, 'favicon', p, `<head> does not link /${target}`);
        if (manifestFiles.length && !links.some((l) => /\bmanifest\b/i.test(attr(l, 'rel') ?? ''))) Ef(4, 'favicon', p, '<head> does not link the web manifest');
        const og = metaContent(head, 'property', 'og:image');
        if (!og && /noindex/i.test(head)) { /* a noindex page (404) is never shared */ } else if (!og) Ef(4, 'favicon', p, 'og:image is missing');
        else {
          const t = sitePath(og, p);
          if (!exists(t)) Ef(4, 'favicon', p, `og:image ${og} is not in the build`);
          else { const i = png(t); if (!i) Ef(4, 'favicon', p, `og:image ${og} is not a PNG`); else if (i.w !== 1200 || i.h !== 630) Ef(4, 'favicon', p, `og:image ${og} is ${i.w} × ${i.h}, not 1200 × 630`); }
          const w = metaContent(head, 'property', 'og:image:width'); const hh = metaContent(head, 'property', 'og:image:height');
          if ((w !== undefined && w !== '1200') || (hh !== undefined && hh !== '630')) Ef(4, 'favicon', p, `og:image:width/height are ${w}/${hh}, not 1200/630`);
        }
      }
    } else {
      manifestFiles = files.filter((f) => /(^|\/)(manifest\.webmanifest|manifest\.json|site\.webmanifest)$/i.test(f));
      for (const mf of manifestFiles) {
        checked.manifests++;
        let man = null;
        try { man = JSON.parse(read(mf)); } catch { continue; }
        if (!man || typeof man !== 'object' || !('name' in man || 'short_name' in man || 'icons' in man)) continue;
        for (const k of ['name', 'short_name']) if (man[k] !== NAME) Ef(5, 'name', mf, `manifest ${k} is "${man[k]}", not "${NAME}"`);
      }
    }

    // ================= 5. Name (8.1) =================
    for (const p of pages) {
      const html = read(p); const head = headOf(html);
      const title = (/<title[^>]*>([\s\S]*?)<\/title>/i.exec(head)?.[1] ?? '').trim();
      const titleT = decode(title);
      if (!titleT.includes(NAME)) Ef(5, 'name', p, `<title> lacks "${NAME}": "${titleT}"`);
      if (!isApp && p === 'index.html' && !new RegExp(`^${NAME.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}: \\S`).test(titleT)) Ef(5, 'name', p, `the home <title> must be "${NAME}: <tagline or description>", found "${titleT}"`);
      const site = metaContent(head, 'property', 'og:site_name');
      if (site !== undefined ? site !== NAME : !isApp && !/noindex/i.test(head)) Ef(5, 'name', p, site === undefined ? 'og:site_name is missing' : `og:site_name is "${site}", not "${NAME}"`);
    }
    for (const f of files.filter((x) => TEXT_EXT.test(x) && !/\.map$/.test(x))) {
      let body; try { body = read(f); } catch { continue; }
      for (const bad of notNames) if (new RegExp(`(?<![\\w])${bad.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/ /g, '\\s+')}(?![\\w])`).test(body)) Ef(5, 'name', f, `contains the misspelling "${bad}"`);
    }

    // ================= 6. Mark (8.3), site mode =================
    const logoSvgs = new Set(svgs.filter((s) => s === 'favicon.svg' || /(^|[\/_.-])(logo|mark|wordmark|lockup)/i.test(s)));
    if (!isApp) {
      for (const p of pages) {
        const html = read(p);
        const header = /<header\b[\s\S]*?<\/header>/i.exec(html)?.[0] ?? '';
        const origin = HOME_ORIGIN(brand.domain);
        const a = [...header.matchAll(/<a\b[^>]*>([\s\S]*?)<\/a>/gi)].find((m) => { const h = attr(m[0], 'href') ?? ''; return h === '/' || h === '/index.html' || h === './' || (origin.test(h) && /^https?:\/\/[^/]+\/?$/.test(h)); });
        if (!a || attr(a[0], 'aria-label') !== `${NAME} home`) Ef(6, 'mark', p, `the header has no link to / with aria-label="${NAME} home"`);
        else {
          const svg = /<svg[\s\S]*?<\/svg>/i.exec(a[1])?.[0];
          if (svg) {
            if (/<text[\s>]/i.test(svg)) Ef(6, 'mark', p, 'the header logo SVG contains <text> (logos are outlines)');
            const t = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(svg)?.[1]?.trim();
            if (t !== NAME) Ef(6, 'mark', p, `the header logo SVG <title> is "${t}", not "${NAME}"`);
            if (/<(linear|radial)Gradient/i.test(svg)) Ef(6, 'mark', p, 'the header logo SVG uses a gradient (the mark is flat)');
          } else {
            for (const m of a[1].matchAll(/<img\b[^>]*>/gi)) { const s = sitePath(attr(m[0], 'src'), p); if (s && s.endsWith('.svg') && exists(s)) logoSvgs.add(s); }
            if (!/<img\b/i.test(a[1])) Ef(6, 'mark', p, 'the header link to / holds no logo (neither an inline SVG nor an <img>)');
          }
        }
      }
      let wordmarkSeen = null;
      for (const s of logoSvgs) {
        const body = read(s);
        if (/<text[\s>]/i.test(body)) Ef(6, 'mark', s, 'contains <text> (logo SVGs are outlines, a <text> falls back to whatever font the viewer has)');
        const t = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(body)?.[1]?.trim();
        if (t === undefined) Ef(6, 'mark', s, 'has no <title>');
        else if (t !== NAME) Ef(6, 'mark', s, `<title> is "${t}", not "${NAME}"`);
        if (/<(linear|radial)Gradient/i.test(body)) Ef(6, 'mark', s, 'uses a gradient (the mark is flat, one colour plus one accent)');
        if (/wordmark/i.test(s)) wordmarkSeen = s;
      }
      if (wordmarkSeen && !ex.drawnWordmark) note(`review: ${wordmarkSeen} is a wordmark SVG; a reviewer confirms it is outlines of "${brand.fonts?.display}" (a drawn wordmark needs exceptions.drawnWordmark)`);
      if (ex.drawnWordmark) note(`review: drawn wordmark approved by ${ex.drawnWordmark}; a reviewer confirms the spelling, palette and outlines`);
    }

    // ================= 7. Footer and tagline (8.7, 8.8), site mode =================
    if (!isApp) {
      const home = exists('index.html') ? read('index.html') : null;
      if (!home) Ef(7, 'footer', 'index.html', 'the site has no home page index.html');
      const tagRe = /class\s*=\s*["'][^"']*\btagline\b/;
      const expectLine = `© ${year} The Doodle Project, LLC. All rights reserved.`;
      for (const p of pages) {
        const html = read(p);
        const footers = [...html.matchAll(/<footer\b[\s\S]*?<\/footer>/gi)];
        const foot = footers.at(-1)?.[0];
        if (!foot) { Ef(7, 'footer', p, 'has no <footer>'); continue; }
        const marked = decode(stripNonText(foot).replace(/<a\b[^>]*>/gi, ' ⟦ ').replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
        const ft = marked.replace(/⟦ ?/g, '').replace(/\s+([.,;:!?])/g, '$1').replace(/\s+/g, ' ');
        if (!ft.includes(NAME)) Ef(7, 'footer', p, `the footer lacks the display name "${NAME}"`);
        const blurb = taglineShown ? tag.text : brand.description;
        if (!ft.includes(tag.text ?? '\u0000') && !ft.includes(brand.description ?? '\u0000')) Ef(7, 'footer', p, `the footer lacks the ${taglineShown ? 'tagline' : 'description'}${blurb ? ` ("${blurb.slice(0, 50)}")` : ''}`);
        if (!brand.parent && !ft.includes(`${NAME} is a project of The Doodle Project.`)) Ef(7, 'footer', p, `the footer lacks "${NAME} is a project of The Doodle Project."`);
        if (!ft.includes(expectLine)) Ef(7, 'footer', p, `the footer lacks "${expectLine}"`);
        for (const m of ft.matchAll(/©\s*(?:\d{4}\s+)?(.*?)(?=\.\s|\.$|©|$)/g)) if (!/^The Doodle Project, LLC$/.test(m[1].trim())) Ef(7, 'footer', p, `a © in the footer names "${m[1].trim().slice(0, 40)}", not The Doodle Project, LLC`);
        const anchors = [...foot.matchAll(/<a\b[^>]*>[\s\S]*?<\/a>/gi)].map((m) => [attr(m[0], 'href') ?? '', textOf(m[0])]);
        for (const label of ['Privacy', 'Changelog', 'Contact']) if (!anchors.some(([h, t]) => t.toLowerCase() === label.toLowerCase() && h && h !== '#')) Ef(7, 'footer', p, `the footer has no "${label}" link`);
        const based = marked.match(/Based on [^.]*\./g) ?? [];
        if (based.length > 1) Ef(7, 'footer', p, `the footer has ${based.length} "Based on" lines (one is allowed)`);
        for (const b of based) { if (b.includes('©')) Ef(7, 'footer', p, 'the "Based on" line carries a ©'); if ((b.match(/⟦/g) ?? []).length > 1) Ef(7, 'footer', p, 'the "Based on" line has more than one link'); }
        if (based.length && !brand.basedOn) Ef(7, 'footer', p, 'the footer has a "Based on" line but brand.json has no basedOn (this is not a fork)');
        if (!based.length && brand.basedOn) Ef(7, 'footer', p, `the footer lacks the line "Based on ${brand.basedOn}." (brand.json basedOn)`);
        if (based.length && brand.basedOn && !ft.includes(`Based on ${brand.basedOn}.`)) Ef(7, 'footer', p, `the "Based on" line does not read "Based on ${brand.basedOn}."`);
        if (!taglineShown && tagRe.test(html)) Ef(7, 'tagline', p, 'shows a tagline element while tagline.card is empty (show a neutral description until Derek approves)');
      }
      if (home && taglineShown) {
        const body = (/<body[\s\S]*<\/body>/i.exec(home)?.[0] ?? home).replace(/<footer\b[\s\S]*?<\/footer>/gi, '');
        const h1At = body.search(/<h1\b/i);
        const t = tag.text;
        if (!textOf(body).includes(t)) Ef(7, 'tagline', 'index.html', `the home page does not show the tagline "${t}"`);
        else {
          if (h1At >= 0 && textOf(body.slice(0, h1At)).includes(t)) Ef(7, 'tagline', 'index.html', 'the tagline appears above the <h1> (it goes directly under it)');
          const after = /<\/h1>\s*<(p|div|span)\b[^>]*>([\s\S]*?)<\/\1>/i.exec(body);
          const inH1 = textOf(/<h1\b[\s\S]*?<\/h1>/i.exec(body)?.[0] ?? '').includes(t);
          if (!inH1 && (!after || textOf(after[2]) !== t)) Ef(7, 'tagline', 'index.html', `the line directly under the <h1> is "${after ? textOf(after[2]).slice(0, 60) : ''}", not the tagline "${t}"`);
        }
        const title = decode(/<title[^>]*>([\s\S]*?)<\/title>/i.exec(headOf(home))?.[1] ?? '').trim();
        if (title.startsWith(`${NAME}: `) && !title.endsWith(t) && !title.includes(t)) Ef(5, 'name', 'index.html', `the home <title> should carry the tagline: "${NAME}: ${t}"`);
      }
    }

    // ================= 8. Fork deny list =================
    const deny = brand.forkDeny;
    if (deny && ((deny.names ?? []).length || (deny.colours ?? []).length)) {
      const exempt = /(^|\/)(about|licen[cs]es?|credits|legal|third-party|notices?|open-source)([\/.\-_]|$)/i;
      for (const f of files.filter((x) => TEXT_EXT.test(x) && !exempt.test(x))) {
        let body; try { body = read(f); } catch { continue; }
        body = body.replace(/Based on [^.<]*\./g, ' ');
        for (const n of deny.names ?? []) if (new RegExp(`(?<![\\w])${n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w])`).test(body)) Ef(8, 'fork', f, `upstream name "${n}" appears outside the About or Licences route`);
        for (const c of deny.colours ?? []) if (new RegExp(`${c.replace('#', '#')}(?![0-9a-f])`, 'i').test(body)) Ef(8, 'fork', f, `upstream colour ${c} appears outside the About or Licences route`);
      }
    }
  }

  const unique = []; const seen = new Set();
  for (const f of findings) { const k = JSON.stringify(f); if (!seen.has(k)) { seen.add(k); unique.push(f); } }
  void warnings;
  return { ok: unique.length === 0, findings: unique, notes, checked };
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------
const USAGE = `check-brand ${VERSION} (fleet-presence STANDARD.md 8.10)

  node check-brand.mjs --site <dir> [--site <dir2>] [--app <dir>] [options]

  --site <dir>     built static output of a marketing or docs site (checks 1-7)
  --app <dir>      built web output of an app (checks 1, 2, 3, 5, the manifest name, the fork deny list)
  --brand <file>   brand file (default presence/brand.json)
  --colours <file> 8.5 colour table (default: the table embedded in this script)
  --year <yyyy>    the year the footer copyright must show (default: this year)
  --json           print one JSON document instead of lines
  --help

Exit 0: no findings. Exit 1: findings. Exit 2: could not run.`;

export function parseArgs(argv) {
  const o = { targets: [], json: false, brandFile: 'presence/brand.json', coloursFile: null, year: undefined };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]; const next = () => { if (i + 1 >= argv.length) throw new Error(`${a} needs a value`); return argv[++i]; };
    if (a === '--site') o.targets.push({ dir: next(), mode: 'site' });
    else if (a === '--app') o.targets.push({ dir: next(), mode: 'app' });
    else if (a === '--brand') o.brandFile = next();
    else if (a === '--colours') o.coloursFile = next();
    else if (a === '--year') o.year = Number(next());
    else if (a === '--json') o.json = true;
    else if (a === '--help' || a === '-h') o.help = true;
    else throw new Error(`unknown argument ${a}`);
  }
  return o;
}

export function main(argv = process.argv.slice(2), out = (s) => process.stdout.write(`${s}\n`)) {
  let o;
  try { o = parseArgs(argv); } catch (e) { out(`check-brand: ${e.message}\n${USAGE}`); return 2; }
  if (o.help) { out(USAGE); return 0; }
  if (!o.targets.length) { out(`check-brand: give --site <dir> and/or --app <dir>\n${USAGE}`); return 2; }
  let brand; let fleet = FLEET;
  try { brand = JSON.parse(fs.readFileSync(o.brandFile, 'utf8')); } catch (e) { out(`check-brand: cannot read ${o.brandFile}: ${e.message}`); return 2; }
  if (o.coloursFile) { try { fleet = JSON.parse(fs.readFileSync(o.coloursFile, 'utf8')); } catch (e) { out(`check-brand: cannot read ${o.coloursFile}: ${e.message}`); return 2; } }
  for (const t of o.targets) if (!fs.existsSync(t.dir) || !fs.statSync(t.dir).isDirectory()) { out(`check-brand: ${t.dir} is not a directory (build first)`); return 2; }
  const r = checkBrand({ brand, targets: o.targets, year: o.year ?? new Date().getFullYear(), fleet });
  if (o.json) out(JSON.stringify({ tool: 'check-brand', version: VERSION, ok: r.ok, property: brand.name, targets: o.targets, counts: { findings: r.findings.length, ...r.checked }, findings: r.findings, review: r.notes }, null, 2));
  else {
    for (const f of r.findings) out(`FAIL [${f.check} ${f.area}] ${f.file}: ${f.message}`);
    for (const n of r.notes) out(`note: ${n}`);
    out(`check-brand: ${brand.name}: ${r.checked.pages} pages, ${r.findings.length} finding${r.findings.length === 1 ? '' : 's'}${r.ok ? ' (ok)' : ''}`);
  }
  return r.ok ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) process.exitCode = main();
void fileURLToPath;
