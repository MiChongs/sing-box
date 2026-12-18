import { $ } from "bun";
import history from "../lib/release-times.json";
import { readPage } from "./content";

const releases: { tagName: string; publishedAt: string }[] =
  await $`gh release list -R SagerNet/sing-box --exclude-drafts --limit 10000 --json tagName,publishedAt`.json();
const published: Record<string, string> = { ...history };
for (const { tagName, publishedAt } of releases)
  published[tagName.replace(/^v/, "")] = publishedAt;

const times: Record<string, string> = {};
for (const [, version] of readPage("changelog.md").markdown.matchAll(
  /^#{3,4} (.+)$/gm,
)) {
  const time = published[version];
  if (time) times[version] = time;
}
await Bun.write(
  "lib/release-times.json",
  JSON.stringify(times, null, 2) + "\n",
);
