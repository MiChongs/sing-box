import times from "./release-times.json";

export function releaseTime(version: string) {
  const time = times[version as keyof typeof times];
  if (!time) return;
  const date = time.slice(0, 10);
  const hour = time.slice(11, 13);
  return { iso: `${date}T${hour}:00Z`, date, utc: `${hour}:00 UTC` };
}
