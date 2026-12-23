# AsterCommunity security advisories

Published security advisories for AsterCommunity projects, in two forms:

- [`advisories/<Product>/ASA-YYYY-NNNN.md`](INDEX.md) — human-readable pages
- [`osv/<Product>/ASA-YYYY-NNNN.json`](INDEX.md) — machine-readable [OSV](https://ossf.github.io/osv-schema/) records, for tooling that cannot see our GitHub advisories (our products ship as binaries and container images, not registry packages)
- [`csaf/<Product>/ASA-YYYY-NNNN.json`](INDEX.md) — [CSAF 2.0](https://oasis-open.github.io/csaf-documentation/) documents for enterprise vulnerability-management pipelines, with CVSS v3 scores computed per the FIRST specification

See [INDEX.md](INDEX.md) for the full list.

## The site

`site/` is a static Astro site (security.astercosm.com) that renders `advisories/` directly: the content layer reads the generated files in this repository, so a merge of a regeneration pull request and the next deploy carry the same data. Deployments run through `.github/workflows/deploy.yml` (Cloudflare Workers, assets-only) on every push to `main` touching `site/`, `advisories/` or `osv/`; the `security.astercosm.com` custom domain is maintained by hand in the Cloudflare console.

Local development:

```bash
cd site
bun install
bun run dev    # http://localhost:5321
```

## This repository is generated

**Do not edit the advisories, OSV records, or `INDEX.md` by hand.** They are a projection of the [GitHub security advisories](https://github.com/AsterCommunity/security/advisories) on each product repository, which are the source of truth. The generator (`scripts/generate.py`) reads the published advisories through the read-only GitHub API and re-renders everything; run it again after publishing or editing an advisory and commit the result.

- Human edits to advisory content happen on the product repository's advisory page; they reach this repository on the next regeneration.
- Internal analysis, work-in-progress advisories, and unpublished vulnerabilities live in the private `advisory` repository and never enter this one: the generator can only see what is already public.

## Identifiers

Every advisory carries an ASA identifier (`ASA-YYYY-NNNN`) assigned in the private repository. The first line of each GitHub advisory description states its ASA id; the generator pairs GitHub advisory and ASA id through that line. OSV records use the GHSA id as their `id` and carry the ASA id in `aliases`.

## Consumption

Point OSV-aware tooling at `osv/` and CSAF consumers at `csaf/`. The markdown pages carry YAML front matter, so an Astro (or similar) site can consume them as a content collection directly.

## License

Advisory content is licensed [CC-BY-4.0](LICENSE), matching the GitHub Advisory Database terms that our advisories are published under.
