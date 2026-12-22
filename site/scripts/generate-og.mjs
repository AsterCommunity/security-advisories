#!/usr/bin/env node
// 为每条公告渲染 1200×630 的 OG 卡片到 public/og/<Product>/<ASA>.png。
// prebuild 阶段运行；dev 下 og 图缺失不影响站点（BaseLayout 有 org 兜底图）。
//
// 色值出处：site/src/styles/tokens.css 的深色档——背景 = 暖炭 surface 系（oklch
// 0.16 0.008 65 的近似 hex），severity 三色 = tokens 深色语义档的近似 hex。
// 近似换算，不追求逐字节；文字渲染交给系统字体（resvg loadSystemFonts）。

import { Resvg } from "@resvg/resvg-js";
import fs from "node:fs";
import path from "node:path";

const SITE_ROOT = path.resolve(import.meta.dirname, "..");
const REPO_ROOT = path.resolve(SITE_ROOT, "..");
const ADVISORIES = path.join(REPO_ROOT, "advisories");
const OUT = path.join(SITE_ROOT, "public", "og");

const COLORS = {
	high: "#f87171",
	critical: "#f87171",
	medium: "#ffed4e",
	low: "#66b3ff",
	unknown: "#a39e93",
};
const BG = "#1d1a14";
const FG = "#f4f1ea";
const MUTED = "#a39e93";
const ACCENT = "#66b3ff";
const FONT = "DejaVu Sans, Helvetica Neue, Helvetica, Arial, sans-serif";

function esc(value) {
	return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function wrapTitle(title, maxCharsPerLine = 34, maxLines = 3) {
	const words = title.split(/\s+/);
	const lines = [];
	let line = "";
	for (const word of words) {
		const candidate = line ? `${line} ${word}` : word;
		if (candidate.length > maxCharsPerLine && line) {
			lines.push(line);
			line = word;
			if (lines.length === maxLines) break;
		} else {
			line = candidate;
		}
	}
	if (lines.length < maxLines && line) lines.push(line);
	if (lines.length > maxLines) {
		lines.length = maxLines;
		lines[maxLines - 1] = `${lines[maxLines - 1].slice(0, maxCharsPerLine - 1)}…`;
	} else if (line && lines[lines.length - 1] !== line) {
		lines.push(line);
		if (lines.length > maxLines) {
			lines.length = maxLines;
			lines[maxLines - 1] = `${lines[maxLines - 1].slice(0, maxCharsPerLine - 1)}…`;
		}
	}
	return lines;
}

function renderCard({ id: asa, product, title, severity }) {
	const color = severity ? COLORS[severity.toLowerCase()] ?? COLORS.unknown : ACCENT;
	const label = severity ? severity.charAt(0).toUpperCase() + severity.slice(1) : "";
	const lines = wrapTitle(esc(title));
	const titleSpans = lines
		.map((line, index) => `<text x="152" y="${310 + index * 72}" font-size="54" font-weight="600" fill="${FG}">${line}</text>`)
		.join("\n  ");
	const severityPill = label
		? `<rect x="152" y="212" width="${60 + label.length * 19}" height="46" rx="23" fill="${color}" fill-opacity="0.14"/>\n  <circle cx="182" cy="235" r="9" fill="${color}"/>\n  <text x="202" y="244" font-size="27" font-weight="600" fill="${color}" font-family="${FONT}">${esc(label)}</text>`
		: "";
	return `<svg width="1200" height="630" viewBox="0 0 1200 630" xmlns="http://www.w3.org/2000/svg">
  <rect width="1200" height="630" fill="${BG}"/>
  <rect x="48" y="52" width="1104" height="526" rx="28" fill="#2a261e"/>
  <rect x="48" y="52" width="10" height="526" rx="5" fill="${color}"/>
  <text x="152" y="152" font-size="28" font-family="${FONT}" fill="${ACCENT}">${esc(product)}<tspan fill="${MUTED}" font-family="DejaVu Sans Mono, monospace"> · ${esc(asa)}</tspan></text>
	  ${severityPill}
  ${titleSpans}
  <g transform="translate(152 482) scale(0.625)" stroke-width="7" stroke-linecap="round" fill="none">
    <line x1="32" y1="9" x2="32" y2="55" stroke="#ffd93d"/>
    <line x1="52.1" y1="20.5" x2="11.9" y2="43.5" stroke="#ff69b4"/>
    <line x1="11.9" y1="20.5" x2="52.1" y2="43.5" stroke="#4da6ff"/>
  </g>
  <text x="204" y="512" font-size="30" font-weight="600" fill="${FG}" font-family="${FONT}">AsterSecurity</text>
  <text x="1104" y="512" font-size="26" text-anchor="end" fill="${MUTED}" font-family="${FONT}">security.astercosm.com</text>
</svg>`;
}

function parseFrontMatter(raw) {
	const block = raw.match(/^---\n([\s\S]*?)\n---/);
	if (!block) return null;
	const get = (key) => {
		const match = block[1].match(new RegExp(`^${key}: "(.*)"$`, "m"));
		return match ? match[1] : "";
	};
	return {
		id: get("id"),
		product: get("product"),
		title: get("title"),
		severity: get("severity") || "unknown",
	};
}

let count = 0;
for (const product of fs.readdirSync(ADVISORIES, { withFileTypes: true })) {
	if (!product.isDirectory()) continue;
	for (const file of fs.readdirSync(path.join(ADVISORIES, product.name))) {
		if (!file.endsWith(".md")) continue;
		const raw = fs.readFileSync(path.join(ADVISORIES, product.name, file), "utf8");
		const meta = parseFrontMatter(raw);
		if (!meta?.id) continue;
		const svg = renderCard(meta);
		const out = path.join(OUT, meta.product, `${meta.id}.png`);
		fs.mkdirSync(path.dirname(out), { recursive: true });
		fs.writeFileSync(out, new Resvg(svg, { fitTo: "original", font: { loadSystemFonts: true } }).render().asPng());
		count += 1;
	}
}
const defaultCard = renderCard({
	id: "advisories",
	product: "AsterCommunity",
	title: "Security advisories for AsterCommunity projects",
});
fs.writeFileSync(path.join(SITE_ROOT, "public", "og.png"), new Resvg(defaultCard, { fitTo: "original", font: { loadSystemFonts: true } }).render().asPng());
console.log(`og: ${count} cards rendered + default og.png`);
