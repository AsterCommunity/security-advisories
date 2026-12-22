import { defineCollection, z } from "astro:content";
import { glob } from "astro/loaders";

/**
 * 公告数据源：本仓库的 advisories/（产品仓库 GHSA 的生成投影，禁手写）。
 * content layer 直接读仓库内的生成文件，构建与数据同源。
 */
const advisories = defineCollection({
	loader: glob({ pattern: "**/*.md", base: "../advisories" }),
	schema: z.object({
		id: z.string(),
		product: z.string(),
		title: z.string(),
		// Missing or null projection fields render as "Unknown"/"—" instead of blocking the build.
		severity: z.string().nullish().transform((v) => (v?.trim() ? v : "unknown")),
		cvss: z.string().nullish().transform((v) => v ?? ""),
		cwes: z.array(z.string()).nullish().transform((v) => v ?? []),
		ghsa: z.string(),
		cve: z.string().nullish().transform((v) => v ?? ""),
		published: z.string(),
		updated: z.string().nullish().transform((v) => v ?? ""),
		ecosystem: z.string().nullish().transform((v) => v ?? ""),
		patched: z.string().nullish().transform((v) => v ?? ""),
		affected_ranges: z.string().nullish().transform((v) => v ?? ""),
	}),
});

export const collections = { advisories };
