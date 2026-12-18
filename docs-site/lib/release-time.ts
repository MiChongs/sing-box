import times from "./release-times.json";

export function releaseTime(version: string) {
  const iso = times[version as keyof typeof times];
  if (!iso) return;
  return { iso, date: iso.slice(0, 10), utc: iso.slice(11, 19) + " UTC" };
}
