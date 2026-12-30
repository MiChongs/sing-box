# sing-box (xiaobaf14g) documentation

Source of the documentation site at <https://michongs.github.io/sing-box/>.

The site is [SagerNet/sing-box.sagernet.org](https://github.com/SagerNet/sing-box.sagernet.org)
(documentation through `22e455767e`, site framework at `21a3f6e`) adapted for this fork:

- served under the `/sing-box` base path (`lib/shared.ts`), with redirects
  from the previous MkDocs URLs (`/sing-box/docs/...`);
- English (`content/docs/**.mdx`) and Simplified Chinese
  (`content/translations/**.zh-Hans.mdx`) only;
- the fork's pages (providers, Smart, AnyX, QUICX, Nowhere, mieru, nested,
  eBPF, EasyTier...) in the navigation (`lib/navigation.json`).

The [fork overview](https://michongs.github.io/sing-box/zh-Hans/docs/features/),
[release guide](https://michongs.github.io/sing-box/zh-Hans/docs/installation/releases/)
and [Clash import guide](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/provider/clash/)
describe the beta.7-xiaobaf14g.4 CLI. When releasing a revision, update the
version on the home page in `lib/labels.json`, both languages of the overview
and release guide, `changelog.md`, `content/translations/changelog.zh-Hans.md`
and `lib/release-times.json`. Verify the assets and tags against the release workflow.

The JSON schema is read from `../docs/schema.json`.

```sh
bun install
bun run dev    # http://localhost:3000/sing-box/
bun run types:check
bun run build  # output in out/
```

Pages are Markdown with the components `Callout`, `Tabs` / `Tab` and
`Mermaid`, each tag on its own line; see `scripts/markdown.ts`.
