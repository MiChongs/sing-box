import type { Label } from "../lib/labels";
import { releaseTime } from "../lib/release-time";

interface Release {
  id: string;
  version: string;
  body: string;
}

function releases(html: string) {
  const headings = [
    ...html.matchAll(/<h[3-5] id="([^"]+)">([^<]+)<\/h[3-5]>/g),
  ];
  return headings.map(([tag, id, version], i) => ({
    id,
    version,
    body: html
      .slice(headings[i].index + tag.length, headings[i + 1]?.index)
      .trim(),
  }));
}

function releaseDates(group: Release[]) {
  const dates = group.map(({ version }) => releaseTime(version));
  const newest = dates[0];
  const oldest = dates.at(-1);
  if (!newest || !oldest) return "";
  if (group.length === 1)
    return `<time datetime="${newest.iso}" title="${newest.date} ${newest.utc}">${newest.date}</time>`;

  const title = dates
    .map((time, i) => time && `${group[i].version}   ${time.date} ${time.utc}`)
    .filter(Boolean)
    .join("\n");
  const sameYear = newest.date.slice(0, 4) === oldest.date.slice(0, 4);
  const range =
    newest.date === oldest.date
      ? oldest.date
      : `${oldest.date} – ${newest.date.slice(sameYear ? 5 : 0)}`;
  return `<span dir="ltr" title="${title}">${range}</span>`;
}

function releaseNotes({ id, body }: Release) {
  const start = body.search(/<p><(strong|em)>1<\/\1>:?<\/p>/);
  if (start < 0) return body;
  const numbers = new Set<string>();
  const notes = body
    .slice(start)
    .replace(
      /<p><(strong|em)>(\d+)<\/\1>:?<\/p>(\s*<p>)?/g,
      (_, _tag, number, paragraph) => {
        numbers.add(number);
        return `<p id="note-${id}-${number}"><sup>${number}</sup>${paragraph ? " " : "</p>"}`;
      },
    );
  const summary = body
    .slice(0, start)
    .replace(/ ?<(strong|em)>(\d+)<\/\1>/g, (mark, _tag, number) =>
      numbers.has(number)
        ? `<sup><a href="#note-${id}-${number}">${number}</a></sup>`
        : mark,
    );
  return `${summary}<div class="release-notes">${notes}</div>`;
}

export function createChangelog(english: string) {
  const fixes = new Set(
    releases(english)
      .filter((r) =>
        /^<ul>\s*<li>Fixes and improvements<\/li>\s*<\/ul>$/.test(r.body),
      )
      .map((r) => r.id),
  );

  return (html: string, strings: Record<Label, string>) => {
    const label = (key: Label) => Bun.escapeHTML(strings[key]);
    const series = Map.groupBy(
      releases(html),
      ({ version }) => version.match(/^\d+(?:\.\d+)?/)![0],
    );
    const names = [...series.keys()].sort(
      (a, b) =>
        Number(b.includes(".")) - Number(a.includes(".")) ||
        b.localeCompare(a, "en", { numeric: true }),
    );
    const current = names.find((name) =>
      series.get(name)!.some((item) => !item.version.includes("-")),
    );

    function rows(items: Release[]) {
      const groups: Release[][] = [];
      for (const item of items) {
        const group = groups.at(-1);
        const previous = group?.at(-1);
        if (
          previous &&
          fixes.has(previous.id) &&
          fixes.has(item.id) &&
          item.version.replace(/\d+$/, (n) => String(Number(n) + 1)) ===
            previous.version
        )
          group!.push(item);
        else groups.push([item]);
      }
      return groups
        .map((group) => {
          const first = group[0];
          let heading = `<h3 id="${first.id}">${first.version}</h3>`;
          if (group.length > 1) {
            const anchors = group
              .map(
                ({ id, version }) =>
                  `<data id="${id}" value="${version}"></data>`,
              )
              .join("");
            heading = `<bdi class="release-range">${anchors}${first.version} - ${group.at(-1)!.version}</bdi>`;
          }
          const legacyId = group.some((item) => item.id === "11214")
            ? ' id="11214-1"'
            : "";
          return `<div class="release"><header${legacyId}>${heading}${releaseDates(group)}</header><div>${releaseNotes(first)}</div></div>`;
        })
        .join("");
    }

    let content = "";
    for (const name of names) {
      const items = series.get(name)!;
      const stable = items.filter((r) => !r.version.includes("-"));
      const pre = items.filter((r) => r.version.includes("-"));
      const active = name === current;
      const fork = items[0].version.includes("-xiaobaf14g.");
      const badge = active
        ? `<span class="stable">${label("Stable")}</span>`
        : !stable.length
          ? `<span class="preview">${label("Pre-release")}</span>`
          : "";
      let history = rows(pre);
      if (stable.length && pre.length)
        history = `<details class="release-history"><summary>${label("Pre-release")}<span>${pre.length}</span></summary>${history}</details>`;
      content += `<details class="release-series"${active || fork ? " open" : ""}>
<summary><h2 id="series-${name}">${name}</h2>${badge}<bdi>${items[0].version}</bdi></summary>
<div>${rows(stable)}${history}</div></details>`;
    }
    return `<div class="changelog">${content}</div>`;
  };
}
