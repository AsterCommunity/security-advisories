import { type CollectionEntry, getCollection } from "astro:content";

export type Advisory = CollectionEntry<"advisories">;

/** 产品顺序即展示顺序；aster-automation 目前没有公告，空节照常渲染。 */
export const PRODUCT_ORDER = [
	"AsterYggdrasil",
	"AsterDrive",
	"AsterForge",
	"aster-automation",
] as const;

export async function advisoriesByProduct(): Promise<Map<string, Advisory[]>> {
	const all = await getCollection("advisories");
	const byProduct = new Map<string, Advisory[]>();
	for (const product of PRODUCT_ORDER) {
		byProduct.set(product, []);
	}
	for (const advisory of all) {
		const list = byProduct.get(advisory.data.product);
		if (list) {
			list.push(advisory);
		}
	}
	for (const list of byProduct.values()) {
		list.sort((a, b) => (a.data.id < b.data.id ? 1 : -1));
	}
	return byProduct;
}

export function ghsaUrl(advisory: Advisory): string {
	return `https://github.com/AsterCommunity/${advisory.data.product}/security/advisories/${advisory.data.ghsa}`;
}

export function osvUrl(advisory: Advisory): string {
	return `https://raw.githubusercontent.com/AsterCommunity/security-advisories/main/osv/${advisory.data.product}/${advisory.data.id}.json`;
}

export function csafUrl(advisory: Advisory): string {
	return `https://github.com/AsterCommunity/security-advisories/blob/main/csaf/${advisory.data.product}/${advisory.data.id}.json`;
}

export function advisoryPath(advisory: Advisory): string {
	return `/advisories/${advisory.data.product}/${advisory.data.id}/`;
}

export type Severity = "critical" | "high" | "medium" | "low" | "unknown";

const SEVERITY_ALIASES: Record<string, Severity> = {
	critical: "critical",
	high: "high",
	moderate: "medium",
	medium: "medium",
	low: "low",
};

export function asSeverity(raw: string | null | undefined): Severity {
	return SEVERITY_ALIASES[(raw ?? "").trim().toLowerCase()] ?? "unknown";
}

/** severity → CSS 变量（tokens.css 的语义档，色值出处见文件头） */
export function severityColor(severity: Severity): string {
	switch (severity) {
		case "critical":
		case "high":
			return "var(--severity-high)";
		case "medium":
			return "var(--severity-medium)";
		case "low":
			return "var(--severity-low)";
		default:
			return "var(--severity-neutral)";
	}
}

/** ISO 时间戳 → 日期（展示用，不发明时区） */
export function formatDate(iso: string): string {
	return iso.slice(0, 10);
}
