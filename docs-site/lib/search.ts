import { tableRowToStructuredData } from "fumadocs-core/search";
import {
  initAdvancedSearch,
  type AdvancedIndex,
} from "fumadocs-core/search/server";

type Structure = AdvancedIndex["structuredData"];

export interface SearchPage {
  url: string;
  title: string;
  description?: string;
  blocks: (string | Structure["headings"][number] | string[][])[];
}

function indexPage({
  url,
  title,
  description,
  blocks,
}: SearchPage): AdvancedIndex {
  const structuredData: Structure = { headings: [], contents: [] };
  let heading: string | undefined;
  let tables = 0;
  for (const block of blocks) {
    if (typeof block === "string") {
      structuredData.contents.push({ heading, content: block });
    } else if (Array.isArray(block)) {
      const table = "table-" + ++tables;
      const [header, ...rows] = block;
      for (const row of rows)
        structuredData.contents.push(
          tableRowToStructuredData({ heading, table, header, row }),
        );
    } else {
      heading = block.id;
      structuredData.headings.push(block);
    }
  }
  return { id: url, url, title, description, structuredData };
}

export function createSearch(pages: SearchPage[]) {
  return initAdvancedSearch({ indexes: pages.map(indexPage) });
}
