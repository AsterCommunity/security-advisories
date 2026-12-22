export const languages = {
	en: "English",
	zh: "中文",
} as const;

export type Lang = keyof typeof languages;
export const defaultLang: Lang = "en";

/** 语言切换保持当前页：剥掉 /zh 前缀再按目标语言重贴。 */
export function switchPath(path: string, target: Lang): string {
	const stripped = path.replace(/^\/zh(?=\/|$)/, "");
	if (target === "en") {
		return stripped === "" ? "/" : stripped;
	}
	return stripped === "/" ? "/zh/" : `/zh${stripped}`;
}

/** 本地化首页：logo 和语言兜底回这里。 */
export function localizedPath(lang: Lang): string {
	return lang === defaultLang ? "/" : "/zh/";
}

export const GITHUB_ORG_URL = "https://github.com/AsterCommunity";
export const PROJECTION_URL =
	"https://github.com/AsterCommunity/security-advisories";
export const WWW_URL = "https://www.astercosm.com";

const en = {
	meta: {
		title: "AsterSecurity — AsterCommunity security advisories",
		description:
			"Published security advisories for AsterCommunity projects, with markdown pages and OSV records. The GitHub advisories on the product repositories are the source of truth.",
	},
	nav: {
		advisories: "Advisories",
		osv: "OSV",
		github: "GitHub",
	},
	hero: {
		title: "Security advisories",
		subtitle:
			"Published advisories for AsterCommunity products. Every record is generated from the GitHub advisory on each product repository, which stays the source of truth.",
		osv: "OSV records",
		osvNote: "for tooling that cannot see GitHub advisories",
		csaf: "CSAF documents",
		csafNote: "for enterprise vulnerability-management pipelines",
	},
	severity: {
		unknown: "Unknown",
	},
	list: {
		noAdvisories: "No advisories yet.",
		thead: {
			advisory: "Advisory",
			title: "Title",
			severity: "Severity",
			cve: "CVE",
		},
	},
	detail: {
		back: "All advisories",
		published: "Published",
		updated: "Updated",
		cvss: "CVSS",
		cwes: "CWEs",
		affected: "Affected versions",
		patched: "Patched",
		ecosystem: "Ecosystem",
		ghsa: "GitHub advisory",
		osvRecord: "OSV record",
		csafRecord: "CSAF record",
		cve: "CVE",
		none: "—",
		unknown: "未知",
		unknown: "Unknown",
	},
	footer: {
		tagline: "Security advisories",
		reportNote:
			"Report vulnerabilities through each product repository's security policy, never through public issues.",
		copyright: "© AsterCommunity",
		license: "Advisory content: CC-BY 4.0",
	},
	a11y: {
		skipToContent: "Skip to content",
		toggleLang: "Switch language",
		toggleTheme: "Toggle theme",
		menu: "Menu",
	},
};

const zh: typeof en = {
	meta: {
		title: "AsterSecurity — AsterCommunity 安全公告",
		description:
			"AsterCommunity 各项目的已发布安全公告，提供 Markdown 页面与 OSV 记录；产品仓库上的 GitHub 公告是事实源",
	},
	nav: {
		advisories: "公告",
		osv: "OSV",
		csaf: "CSAF",
		github: "GitHub",
	},
	hero: {
		title: "安全公告",
		subtitle:
			"收录 AsterCommunity 各项目已发布的公告。每条记录都从产品仓库的 GitHub 公告生成，那边始终是事实源",
		osv: "OSV 记录",
		osvNote: "供看不见 GitHub 公告的工具链消费",
		csaf: "CSAF 文档",
		csafNote: "供企业漏洞管理平台消费",
	},
	severity: {
		unknown: "未知",
	},
	list: {
		noAdvisories: "暂无公告",
		thead: {
			advisory: "编号",
			title: "标题",
			severity: "等级",
			cve: "CVE",
		},
	},
	detail: {
		back: "全部公告",
		published: "发布于",
		updated: "更新于",
		cvss: "CVSS",
		cwes: "CWE",
		affected: "受影响版本",
		patched: "修复版本",
		ecosystem: "生态",
		ghsa: "GitHub 公告",
		osvRecord: "OSV 记录",
		csafRecord: "CSAF 记录",
		cve: "CVE",
		none: "—",
		unknown: "未知",
		unknown: "Unknown",
	},
	footer: {
		tagline: "安全公告",
		reportNote: "漏洞请按各产品仓库的安全政策私下报告，不要走公开 issue",
		copyright: "© AsterCommunity",
		license: "公告内容：CC-BY 4.0",
	},
	a11y: {
		skipToContent: "跳到正文",
		toggleLang: "切换语言",
		toggleTheme: "切换主题",
		menu: "菜单",
	},
};

const messages = { en, zh };

export function t(lang: Lang): typeof en {
	return messages[lang];
}
