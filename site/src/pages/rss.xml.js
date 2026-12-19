import rss from "@astrojs/rss";
import { getCollection } from "astro:content";
import { advisoryPath, ghsaUrl } from "@/lib/advisories";

/** RSS 2.0 全量公告源：按发布时间倒序，产品/等级/CVE 作分类标签。 */
export async function GET(context) {
	const all = await getCollection("advisories");
	const sorted = all.sort((a, b) => (a.data.published < b.data.published ? 1 : -1));
	return rss({
		title: "AsterCommunity security advisories",
		description: "Published security advisories for AsterCommunity projects.",
		site: context.site,
		items: sorted.map((advisory) => ({
			title: `${advisory.data.id}: ${advisory.data.title}`,
			link: advisoryPath(advisory),
			description: `${advisory.data.title} (${advisory.data.product}, ${advisory.data.severity}). ${ghsaUrl(advisory)}`,
			pubDate: new Date(advisory.data.published),
			categories: [
				advisory.data.product,
				advisory.data.severity,
				...(advisory.data.cve ? [advisory.data.cve] : []),
			],
		})),
		customData: "<language>en</language>",
	});
}
