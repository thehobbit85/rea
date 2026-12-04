import { z } from "zod";
import { BinaryReader } from "../binaryContainer.js";
import { BINARY_ARCHITECTURES } from "../binaryTargetTypes.js";
import { digestSchema } from "../digests.js";
import {
  absoluteLocalPathStringSchema,
  localPathStringSchema,
} from "../localPath.js";
import { decodeUtf8PreservingBomOrNull } from "../strictUtf8.js";
import { maxStructureBytesSchema } from "./nativeStructureBudget.js";

export const SBCL_CORE_WORD_BYTES = 8;
export const SBCL_CORE_MAGIC = Buffer.from("4c43425300000000", "hex");
export const SBCL_TRAILER_BYTES = 2 * SBCL_CORE_WORD_BYTES;
export const SBCL_CORE_HEADER_CEILING_BYTES = 65_536;
const SBCL_PAGE_BYTES = [4096, 8192, 16_384, 32_768, 65_536] as const;
export const SBCL_ELF_CORE_SECTION = "lisp.core";
export const SBCL_COMPRESSION_PROBE_BYTES = 4;
export const MAX_INSPECT_SBCL_CORE_FILE_BYTES = 4_294_967_296;

const RUNTIME_OPTIONS_MAGIC = 0x31eb_f355;
const DEFLATED_SPACE_FLAG = 8;

const ENTRY_NAMES = new Map<number, SbclCoreEntryName>([
  [3860, "build-id"],
  [3861, "directory"],
  [3863, "initial-function"],
  [3880, "page-table"],
  [3881, "alien-linkage-table"],
  [3882, "lisp-linkage-space"],
  [3883, "static-constants"],
  [3840, "end"],
  [RUNTIME_OPTIONS_MAGIC, "runtime-options"],
]);

const SPACE_NAMES = new Map<number, SbclSpaceName>([
  [1, "dynamic"],
  [2, "static"],
  [3, "read-only"],
  [4, "fixedobj-or-static-code"],
  [5, "immobile-text"],
  [6, "permgen"],
]);

const GC_STRATEGIES = new Map<number, SbclGcStrategy>([
  [1, "gencgc"],
  [2, "mark-region"],
]);

const SBCL_CORE_ENTRY_NAMES = [
  "build-id",
  "directory",
  "initial-function",
  "page-table",
  "alien-linkage-table",
  "lisp-linkage-space",
  "static-constants",
  "end",
  "runtime-options",
  "unrecognized",
] as const;
type SbclCoreEntryName = (typeof SBCL_CORE_ENTRY_NAMES)[number];

const SBCL_SPACE_NAMES = [
  "dynamic",
  "static",
  "read-only",
  "fixedobj-or-static-code",
  "immobile-text",
  "permgen",
  "unrecognized",
] as const;
type SbclSpaceName = (typeof SBCL_SPACE_NAMES)[number];

const SBCL_GC_STRATEGIES = ["gencgc", "mark-region", "unrecognized"] as const;
type SbclGcStrategy = (typeof SBCL_GC_STRATEGIES)[number];

export const inspectSbclCoreInputSchema = z.strictObject({
  path: absoluteLocalPathStringSchema.describe(
    "Absolute filesystem path to an SBCL executable, an SBCL .core file, or another ELF, PE or Mach-O image",
  ),
  max_file_bytes: z
    .number()
    .int()
    .min(64)
    .max(MAX_INSPECT_SBCL_CORE_FILE_BYTES)
    .default(67_108_864)
    .describe(
      "Maximum bytes this reader reads from the artifact: the trailer, the core header page, compression probes and the runtime image headers (default 64 MiB). The file may be larger; its one hashing pass is not counted",
    ),
  max_structure_bytes: maxStructureBytesSchema,
});
export type InspectSbclCoreInput = z.infer<typeof inspectSbclCoreInputSchema>;

const offset = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
const word = z.string().regex(/^0x[0-9a-f]{1,16}$/);

const spaceSchema = z.strictObject({
  id: z.int().min(0),
  name: z.enum(SBCL_SPACE_NAMES),
  compressed: z.boolean(),
  compression: z.enum(["none", "zstd", "zlib", "unrecognized"]).nullable(),
  words: offset,
  bytes: offset,
  address: word,
  page_count: offset,
  data_page: offset,
  file_offset: offset.nullable(),
  file_bytes: offset.nullable(),
});

const entrySchema = z.strictObject({
  type_code: z.int().min(0),
  name: z.enum(SBCL_CORE_ENTRY_NAMES),
  offset,
  words: offset,
});

const coreSchema = z.strictObject({
  location: z.enum(["file-start", "trailer", "elf-section"]),
  offset,
  bytes: offset,
  word_bytes: z.literal(SBCL_CORE_WORD_BYTES),
  byte_order: z.literal("little"),
  build_id: z.string().nullable(),
  build_id_hex: z
    .string()
    .regex(/^(?:[0-9a-f]{2})*$/)
    .nullable(),
  gc_strategy: z.enum(SBCL_GC_STRATEGIES).nullable(),
  runtime_options: z
    .strictObject({
      dynamic_space_bytes: offset,
      thread_control_stack_bytes: offset,
      thread_tls_bytes: offset,
      accepts_runtime_options: z.boolean(),
    })
    .nullable(),
  page_bytes: z.int().positive().nullable(),
  spaces: z.array(spaceSchema),
  initial_function: word.nullable(),
  page_table: z
    .strictObject({
      entries: offset,
      bytes: offset,
      file_offset: offset.nullable(),
    })
    .nullable(),
  entries: z.array(entrySchema),
});

export const sbclCoreSchema = z.strictObject({
  artifact: z.strictObject({
    path: localPathStringSchema,
    sha256: digestSchema,
    bytes: offset,
  }),
  format: z.enum(["elf", "pe", "macho", "core", "other"]),
  architecture: z.enum(BINARY_ARCHITECTURES).nullable(),
  image_end: offset.nullable(),
  verdict: z.strictObject({
    status: z.enum(["identified", "not-found"]),
    kind: z.enum(["executable", "core"]).nullable(),
    basis: z.string().min(1),
  }),
  trailer: z
    .strictObject({
      offset,
      core_offset: z.string().regex(/^0x[0-9a-f]{1,16}$/),
      valid: z.boolean(),
    })
    .nullable(),
  core: coreSchema.nullable(),
  coverage: z.strictObject({
    header_bytes_examined: offset,
    header_complete: z.boolean(),
    stop_reason: z.enum(["no-end-entry", "malformed-entry"]).nullable(),
  }),
  limitations: z.array(z.string().min(1)).min(1),
});
export type SbclCoreReport = z.infer<typeof sbclCoreSchema>;
export type SbclCore = NonNullable<SbclCoreReport["core"]>;
export type SbclSpace = SbclCore["spaces"][number];

export const hasSbclCoreMagic = (bytes: Uint8Array, at = 0): boolean =>
  bytes.length >= at + SBCL_CORE_WORD_BYTES &&
  SBCL_CORE_MAGIC.equals(bytes.subarray(at, at + SBCL_CORE_WORD_BYTES));

export const readSbclTrailer = (trailer: Buffer): bigint | undefined =>
  trailer.length === SBCL_TRAILER_BYTES && hasSbclCoreMagic(trailer, 8)
    ? coreWords(trailer)(0)
    : undefined;

export const hexWord = (value: bigint): string => `0x${value.toString(16)}`;

const coreWords = (bytes: Buffer) => {
  const reader = new BinaryReader(bytes, true, "sbcl-core");
  return (offset: number): bigint => reader.word(offset, 64);
};

interface RawSpace {
  readonly raw_id: number;
  readonly words: bigint;
  readonly data_page: bigint;
  readonly address: bigint;
  readonly page_count: bigint;
}

export interface SbclCoreHeader {
  readonly entries: SbclCore["entries"];
  readonly build_id: string | null;
  readonly build_id_hex: string | null;
  readonly gc_strategy: SbclCore["gc_strategy"];
  readonly runtime_options: SbclCore["runtime_options"];
  readonly spaces: readonly RawSpace[];
  readonly initial_function: string | null;
  readonly page_table: {
    readonly entries: bigint;
    readonly bytes: bigint;
    readonly data_page: bigint;
  } | null;
  readonly examined: number;
  readonly complete: boolean;
  readonly stop_reason: "no-end-entry" | "malformed-entry" | null;
}

export const parseSbclCoreHeader = (
  header: Buffer,
  coreOffset: number,
): SbclCoreHeader => {
  const W = SBCL_CORE_WORD_BYTES;
  const words = Math.floor(header.length / W);
  const word = coreWords(header);
  const at = (index: number): bigint => word(index * W);
  const entries: SbclCore["entries"][number][] = [];
  const spaces: RawSpace[] = [];
  let buildId: Pick<
    SbclCoreHeader,
    "build_id" | "build_id_hex" | "gc_strategy"
  > = { build_id: null, build_id_hex: null, gc_strategy: null };
  let runtimeOptions: SbclCore["runtime_options"] = null;
  let initialFunction: string | null = null;
  let pageTable: SbclCoreHeader["page_table"] = null;
  let index = 1;
  const result = (
    complete: boolean,
    stop: SbclCoreHeader["stop_reason"],
  ): SbclCoreHeader => ({
    entries,
    ...buildId,
    runtime_options: runtimeOptions,
    spaces,
    initial_function: initialFunction,
    page_table: pageTable,
    examined: Math.min(header.length, index * W),
    complete,
    stop_reason: stop,
  });
  while (index < words) {
    const code = at(index);
    const name =
      code <= 0xffff_ffffn
        ? (ENTRY_NAMES.get(Number(code)) ?? "unrecognized")
        : "unrecognized";
    if (name === "end") {
      entries.push({
        type_code: Number(code),
        name,
        offset: coreOffset + index * W,
        words: 1,
      });
      index += 1;
      return result(true, null);
    }
    if (index + 2 > words) break;
    const length = at(index + 1);
    if (length < 2n || BigInt(index) + length > BigInt(words))
      return result(false, length < 2n ? "malformed-entry" : "no-end-entry");
    const count = Number(length);
    const body = (k: number) => at(index + 2 + k);
    const bodyWords = count - 2;
    entries.push({
      type_code: code <= 0xffff_ffffn ? Number(code) : 0xffff_ffff,
      name,
      offset: coreOffset + index * W,
      words: count,
    });
    switch (name) {
      case "build-id":
        buildId = decodeBuildId(header, word, index, count);
        break;
      case "runtime-options":
        if (bodyWords >= 3)
          runtimeOptions = {
            dynamic_space_bytes: safe(body(0)),
            thread_control_stack_bytes: safe(body(1)),
            thread_tls_bytes: safe(body(2)),
            accepts_runtime_options: count === 6,
          };
        break;
      case "directory":
        for (let k = 0; k + 5 <= bodyWords; k += 5)
          spaces.push({
            raw_id: Number(body(k) & 0xffn),
            words: body(k + 1),
            data_page: body(k + 2),
            address: body(k + 3),
            page_count: body(k + 4),
          });
        break;
      case "initial-function":
        if (bodyWords >= 1) initialFunction = hexWord(body(bodyWords - 1));
        break;
      case "page-table":
        if (bodyWords >= 3)
          pageTable = {
            entries: body(bodyWords - 3),
            bytes: body(bodyWords - 2),
            data_page: body(bodyWords - 1),
          };
        break;
      default:
        break;
    }
    index += count;
  }
  return result(false, "no-end-entry");
};

const safe = (value: bigint): number =>
  value <= BigInt(Number.MAX_SAFE_INTEGER)
    ? Number(value)
    : Number.MAX_SAFE_INTEGER;

const BUILD_ID_FIXED_WORDS = [3, 2, 0] as const;

const decodeBuildId = (
  header: Buffer,
  word: (offset: number) => bigint,
  index: number,
  count: number,
): Pick<SbclCoreHeader, "build_id" | "build_id_hex" | "gc_strategy"> => {
  const W = SBCL_CORE_WORD_BYTES;
  for (const fixed of BUILD_ID_FIXED_WORDS) {
    if (3 + fixed > count) continue;
    const declared = word((index + 2 + fixed) * W);
    if (declared > BigInt((count - 3 - fixed) * W)) continue;
    const length = Number(declared);
    if (3 + fixed + Math.ceil(length / W) !== count) continue;
    const start = (index + 3 + fixed) * W;
    const padding = header.subarray(start + length, (index + count) * W);
    if (!padding.every((byte) => byte === 0xff)) continue;
    const strategy = fixed === 0 ? null : word((index + 2) * W);
    if (strategy !== null && strategy > 0xffn) continue;
    const bytes = header.subarray(start, start + length);
    const text = decodeUtf8PreservingBomOrNull(bytes);
    return {
      build_id: text,
      build_id_hex: text === null ? bytes.toString("hex") : null,
      gc_strategy:
        strategy === null
          ? null
          : (GC_STRATEGIES.get(Number(strategy)) ?? "unrecognized"),
    };
  }
  return { build_id: null, build_id_hex: null, gc_strategy: null };
};

export const inferSbclPageBytes = (
  header: SbclCoreHeader,
  coreBytes: number,
): number | null => {
  const table = header.page_table;
  if (table === null) return null;
  const span = BigInt(coreBytes) - table.bytes;
  const pages = table.data_page + 1n;
  if (span <= 0n || span % pages !== 0n) return null;
  const page = span / pages;
  if (!SBCL_PAGE_BYTES.some((candidate) => BigInt(candidate) === page))
    return null;
  if (BigInt(header.examined) > page) return null;
  for (const space of header.spaces) {
    if (space.raw_id & DEFLATED_SPACE_FLAG) continue;
    const end = (space.data_page + 1n + space.page_count) * page;
    if (end > (table.data_page + 1n) * page) return null;
  }
  return Number(page);
};

export const resolveSbclSpaces = (
  header: SbclCoreHeader,
  coreOffset: number,
  pageBytes: number | null,
): readonly Omit<SbclSpace, "compression">[] =>
  header.spaces.map((space) => {
    const compressed = (space.raw_id & DEFLATED_SPACE_FLAG) !== 0;
    const id = space.raw_id & ~DEFLATED_SPACE_FLAG;
    const fileOffset =
      pageBytes === null
        ? null
        : safe(BigInt(coreOffset) + (space.data_page + 1n) * BigInt(pageBytes));
    return {
      id,
      name: SPACE_NAMES.get(id) ?? "unrecognized",
      compressed,
      words: safe(space.words),
      bytes: safe(space.words * BigInt(SBCL_CORE_WORD_BYTES)),
      address: hexWord(space.address),
      page_count: safe(space.page_count),
      data_page: safe(space.data_page),
      file_offset: fileOffset,
      file_bytes:
        pageBytes === null || compressed
          ? null
          : safe(space.page_count * BigInt(pageBytes)),
    };
  });

const ZSTD_MAGIC = Buffer.from("28b52ffd", "hex");

export const sbclSpaceCompression = (
  compressed: boolean,
  probe: Buffer,
): NonNullable<SbclSpace["compression"]> => {
  if (!compressed) return "none";
  if (probe.length >= 4 && ZSTD_MAGIC.equals(probe.subarray(0, 4)))
    return "zstd";
  if (
    probe.length >= 2 &&
    (probe[0]! & 0x0f) === 8 &&
    ((probe[0]! << 8) | probe[1]!) % 31 === 0
  )
    return "zlib";
  return "unrecognized";
};

export const classifySbclCore = (
  report: Pick<SbclCoreReport, "core" | "trailer" | "format">,
): SbclCoreReport["verdict"] => {
  const core = report.core;
  if (core === null)
    return {
      status: "not-found",
      kind: null,
      basis:
        report.trailer !== null && !report.trailer.valid
          ? "The file ends in CORE_MAGIC, but its trailer's core offset does not hold CORE_MAGIC, so the SBCL runtime would not load a core from it."
          : "No SBCL core magic at the file start, no SBCL core trailer at the file end, and no ELF lisp.core section holding one.",
    };
  if (core.location === "file-start")
    return {
      status: "identified",
      kind: "core",
      basis: "The file starts with the 64-bit SBCL CORE_MAGIC word.",
    };
  return {
    status: "identified",
    kind: "executable",
    basis:
      core.location === "trailer"
        ? `The SBCL trailer at the file end names a core at offset ${String(core.offset)} that starts with CORE_MAGIC.`
        : `The ELF lisp.core section at offset ${String(core.offset)} starts with CORE_MAGIC.`,
  };
};

export const sbclCoreRanges = (
  report: SbclCoreReport,
): readonly { readonly offset: number; readonly bytes: number }[] => {
  const ranges: { offset: number; bytes: number }[] = [];
  if (report.trailer !== null)
    ranges.push({ offset: report.trailer.offset, bytes: SBCL_TRAILER_BYTES });
  if (report.core !== null) {
    ranges.push({ offset: report.core.offset, bytes: report.core.bytes });
    for (const space of report.core.spaces)
      if (space.file_offset !== null && space.file_bytes !== null)
        ranges.push({ offset: space.file_offset, bytes: space.file_bytes });
  }
  return ranges;
};
