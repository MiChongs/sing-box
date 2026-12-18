# sing-box (xiaobaf14g) documentation

Source of the documentation site at <https://michongs.github.io/sing-box/>.

The site is [SagerNet/sing-box.sagernet.org](https://github.com/SagerNet/sing-box.sagernet.org)
(revision `cc0569cf3cdb`) adapted for this fork:

- served under the `/sing-box` base path (`lib/shared.ts`), with redirects
  from the previous MkDocs URLs (`/sing-box/docs/...`);
- English (`content/docs/**.mdx`) and Simplified Chinese
  (`content/translations/**.zh-Hans.mdx`) only;
- the fork's pages (providers, Smart, AnyX, QUICX, Nowhere, mieru, nested,
  eBPF, EasyTier...) in the navigation (`lib/navigation.json`).

The JSON schema is read from `../docs/schema.json`.

```sh
bun install
bun run dev    # http://localhost:3000/sing-box/
bun run build  # output in out/
```

Pages are Markdown with the components `Callout`, `Tabs` / `Tab` and
`Mermaid`, each tag on its own line; see `scripts/markdown.ts`.
