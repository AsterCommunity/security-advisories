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
		severity: z.string(),
		cvss: z.string().default(""),
		cwes: z.array(z.string()).default([]),
		ghsa: z.string(),
		cve: z.string().default(""),
		published: z.string(),
		updated: z.string().default(""),
		ecosystem: z.string().default(""),
		patched: z.string().default(""),
		affected_ranges: z.string().default(""),
	}),
});

export const collections = { advisories };
