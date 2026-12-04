import { SBCL_CORE_MAGIC } from "./sbclCore.js";

const W = 8;

export interface SbclFixtureSpace {
  readonly id: number;
  readonly words: number;
  readonly address: bigint;
  readonly compressedData?: Buffer;
}

export interface SbclCoreFixtureOptions {
  readonly pageBytes?: number;
  readonly buildId?: string | Buffer;
  readonly buildIdFixedWords?: 0 | 2 | 3;
  readonly runtimeOptions?: "saved" | "accept";
  readonly spaces?: readonly SbclFixtureSpace[];
  readonly initialFunction?: bigint;
  readonly omitEnd?: boolean;
  readonly trailerCoreOffset?: number | null;
}

export const DEFAULT_SBCL_FIXTURE_SPACES: readonly SbclFixtureSpace[] = [
  { id: 2, words: 256, address: 0x50100000n },
  { id: 1, words: 9000, address: 0x1000000000n },
  { id: 3, words: 450, address: 0x50000000n },
];

const words = (...values: readonly (number | bigint)[]): Buffer => {
  const bytes = Buffer.alloc(values.length * W);
  values.forEach((value, index) =>
    bytes.writeBigUInt64LE(BigInt(value), index * W),
  );
  return bytes;
};

const padTo = (bytes: Buffer, multiple: number): Buffer =>
  bytes.length % multiple === 0
    ? bytes
    : Buffer.concat([
        bytes,
        Buffer.alloc(multiple - (bytes.length % multiple)),
      ]);

export const sbclCoreFixture = (options: SbclCoreFixtureOptions = {}) => {
  const page = options.pageBytes ?? 32_768;
  const spaces = options.spaces ?? DEFAULT_SBCL_FIXTURE_SPACES;
  const id =
    typeof options.buildId === "string" || options.buildId === undefined
      ? Buffer.from(options.buildId ?? "fixture-host-2026-12-04", "latin1")
      : options.buildId;
  const fixed = options.buildIdFixedWords ?? 3;
  const idWords = Math.ceil(id.length / W);
  const idBytes = Buffer.concat([
    id,
    Buffer.alloc(idWords * W - id.length, 0xff),
  ]);

  const data: Buffer[] = [];
  const directory: bigint[] = [];
  let nextPage = 0;
  for (const space of spaces) {
    const compressed = space.compressedData !== undefined;
    const raw = compressed
      ? padTo(space.compressedData, page)
      : Buffer.alloc(Math.ceil((space.words * W) / page) * page, 0x11);
    const pages = Math.ceil((space.words * W) / page);
    directory.push(
      BigInt(space.id | (compressed ? 8 : 0)),
      BigInt(space.words),
      BigInt(nextPage),
      space.address,
      BigInt(pages),
    );
    data.push(raw);
    nextPage += raw.length / page;
  }
  const pageTable = Buffer.alloc(0x40, 0x22);
  const header = Buffer.concat([
    SBCL_CORE_MAGIC,
    options.runtimeOptions === undefined
      ? Buffer.alloc(0)
      : words(
          0x31ebf355,
          options.runtimeOptions === "accept" ? 6 : 5,
          0x4_0000_0000,
          0x20_0000,
          0x1_0000,
          ...(options.runtimeOptions === "accept" ? [0] : []),
        ),
    words(
      3860,
      3 + fixed + idWords,
      ...(fixed === 3
        ? [1, 19, 0x5010_0117]
        : fixed === 2
          ? [1, 0x5010_0117]
          : []),
      id.length,
    ),
    idBytes,
    words(3861, 2 + directory.length, ...directory),
    words(
      3863,
      6,
      0xcd,
      0x1000_0000_7fn,
      0x370,
      options.initialFunction ?? 0x1000_0224_3bn,
    ),
    words(3880, 5, 8, pageTable.length, nextPage),
    options.omitEnd === true ? Buffer.alloc(0) : words(3840),
  ]);
  const core = Buffer.concat([padTo(header, page), ...data, pageTable]);
  return {
    pageBytes: page,
    pageTableDataPage: nextPage,
    bytes:
      options.trailerCoreOffset === undefined ||
      options.trailerCoreOffset === null
        ? core
        : Buffer.concat([
            core,
            words(options.trailerCoreOffset),
            SBCL_CORE_MAGIC,
          ]),
  };
};

export const sbclExecutableFixture = (
  runtime: Buffer,
  options: Omit<SbclCoreFixtureOptions, "trailerCoreOffset"> = {},
) => {
  const page = options.pageBytes ?? 32_768;
  const prefix = padTo(runtime, page);
  const core = sbclCoreFixture({
    ...options,
    trailerCoreOffset: prefix.length,
  });
  return {
    ...core,
    coreOffset: prefix.length,
    runtimeBytes: runtime.length,
    bytes: Buffer.concat([prefix, core.bytes]),
  };
};
