import { z } from "zod";

const FILETIME_UNIX_EPOCH = 116444736000000000n;
const MAX_DATE_MS = 8_640_000_000_000_000n;

export const windowsFileTimeSchema = z.strictObject({
  raw: z.string().regex(/^(?:0|[1-9][0-9]*)$/u),
  iso8601: z.string().nullable(),
});
export type WindowsFileTime = z.infer<typeof windowsFileTimeSchema>;

export const isoFromUnsigned100ns = (
  ticks: bigint,
  epoch: bigint,
): string | null => {
  const unixMs = ticks / 10000n - epoch / 10000n;
  return unixMs < -MAX_DATE_MS || unixMs > MAX_DATE_MS
    ? null
    : new Date(Number(unixMs)).toISOString();
};

export const windowsFileTime = (raw: bigint): WindowsFileTime => ({
  raw: raw.toString(10),
  iso8601: raw === 0n ? null : isoFromUnsigned100ns(raw, FILETIME_UNIX_EPOCH),
});
