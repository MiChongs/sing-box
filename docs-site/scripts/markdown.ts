import { decodeHTML } from "entities";
import Slugger, { slug } from "github-slugger";
import { pageUrl } from "../lib/navigation";
import { site, withBase } from "../lib/shared";

function text(markup: string) {
  const value = markup.replace(/<[^>]+>/g, "").trim();
  return value.includes("&") ? decodeHTML(value) : value;
}

// Convert the site's MDX blocks to HTML containers. Keep fenced examples
// untouched, including examples containing XML or JSX.
function components(markdown: string, diagrams: string[]) {
  return markdown.replace(
    /^`{3}.*\n[\s\S]*?^`{3}\s*$|^<Mermaid chart=\{`([\s\S]*?)`\} \/>$|<\/(?:Callout|Tabs?)>|^<[A-Z].*>[ \t]*$/gm,
    (line, chart) => {
      if (line.startsWith("`")) return line;
      const tag = line.trim();
      let html: string;
      if (chart !== undefined) {
        html = '<div data-diagram="' + diagrams.push(chart) + '"></div>';
      } else if (tag.startsWith("<Callout ")) {
        const title = tag.match(/title="([^"]*)"/)?.[1] ?? "";
        const type = tag.match(/type="(\w+)"/)?.[1] ?? "info";
        html =
          '<aside data-type="' +
          type +
          '" data-title="' +
          Bun.escapeHTML(decodeHTML(title)) +
          '">' +
          (tag.endsWith("/>") ? "</aside>" : "");
      } else if (tag === "</Callout>") {
        html = "</aside>";
      } else if (tag.startsWith("<Tabs ")) {
        html = "<section>";
      } else if (tag.startsWith("<Tab ")) {
        const match = /^<Tab value="(.*)">$/.exec(tag);
        if (!match) throw new Error("Invalid tab: " + tag);
        html =
          '<section data-tab="' + Bun.escapeHTML(decodeHTML(match[1])) + '">';
      } else if (tag === "</Tab>" || tag === "</Tabs>") {
        html = "</section>";
      } else if (tag.startsWith("<PasswordGenerator ")) {
        html =
          '<div data-password="' + tag.includes("dual={true}") + '"></div>';
      } else {
        throw new Error("Unsupported MDX component: " + tag);
      }
      return "\n\n" + html + "\n\n";
    },
  );
}

export function resolveLinks(
  html: string,
  lang: string,
  aliases: Map<string, string>,
) {
  return html.replace(/<a href="([^"]*)"/g, (tag, href: string) => {
    if (href.startsWith(site + "/")) href = href.slice(site.length);
    if (href.startsWith("/installation/tools/") || href.startsWith("/assets/"))
      return '<a href="' + withBase(href) + '"';
    if (!href.startsWith("/")) return tag;
    const [, path, suffix] = /^([^?#]*)(.*)$/.exec(href)!;
    if (
      !/^\/(?:zh\/)?(?:$|(?:configuration|features|installation|manual|clients|smart|migration|deprecated|changelog|support|sponsors)(?:\/|$))/.test(
        path,
      )
    )
      return tag;
    const slugs = path
      .replace(/^\/zh\//, "/")
      .split("/")
      .filter(Boolean);
    const url = pageUrl(slugs, lang);
    const alias =
      suffix.startsWith("#") && aliases.get(url + decodeURIComponent(suffix));
    return (
      '<a href="' +
      url +
      "/" +
      (alias ? "#" + Bun.escapeHTML(alias) : suffix) +
      '"'
    );
  });
}

export function renderMarkdown(
  markdown: string,
  url: string,
  aliases: Map<string, string>,
  diagram: (chart: string) => string,
) {
  const slugger = new Slugger();
  const diagrams: string[] = [];
  return Bun.markdown
    .html(components(markdown, diagrams), {
      tagFilter: true,
      autolinks: true,
    })
    .replace(
      /<(h[1-6])>([\s\S]*?)<\/\1>/g,
      (_, name: string, inner: string) => {
        const explicit = /\s*\[#([^\]]+)\]\s*$/.exec(inner);
        if (explicit) inner = inner.slice(0, explicit.index);
        const content = text(inner);
        const heading = explicit
          ? decodeHTML(explicit[1])
          : slugger.slug(content);
        // Some translated links use the generated slug of the whole heading,
        // including its [#id] marker. Resolve those to the explicit anchor.
        if (explicit)
          aliases.set(
            url + "#" + slug(content + " [#" + heading + "]"),
            heading,
          );
        return `<${name} id="${Bun.escapeHTML(heading)}">${inner}</${name}>`;
      },
    )
    .replace(/<div data-diagram="(\d+)"><\/div>/g, (_, i) =>
      diagram(diagrams[Number(i) - 1]),
    );
}
