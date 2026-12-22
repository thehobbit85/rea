export interface BsaFixtureFile {
  readonly folder: string;
  readonly name: string;
  readonly content: Buffer;
  readonly stored?: Buffer;
  readonly originalBytes?: number;
}

export interface BsaFixtureOptions {
  readonly version?: number;
  readonly flags?: number;
  readonly compress?: (content: Buffer) => Buffer;
  readonly declaredFiles?: number;
  readonly folderOffsetDelta?: number;
}

export const BSA_FIXTURE_FILES: readonly BsaFixtureFile[] = [
  {
    folder: "textures\\walls",
    name: "stone.dds",
    content: Buffer.from("DDS stone pixels"),
  },
  {
    folder: "textures\\walls",
    name: "wood.dds",
    content: Buffer.from("wood ".repeat(40)),
    stored: Buffer.alloc(0),
  },
  { folder: "scripts", name: "main.pex", content: Buffer.from("script") },
];

const NAMES = 0x003;
const COMPRESSED = 0x004;
const EMBEDDED_NAMES = 0x100;
const INVERTS_COMPRESSION = 0x4000_0000;

const shortString = (value: string, terminated: boolean): Buffer => {
  const text = Buffer.from(terminated ? `${value}\0` : value, "latin1");
  return Buffer.concat([Buffer.from([text.length]), text]);
};

export const bsa = (
  files: readonly BsaFixtureFile[] = BSA_FIXTURE_FILES,
  options: BsaFixtureOptions = {},
): Buffer => {
  const version = options.version ?? 104;
  const flags = options.flags ?? NAMES;
  const folders = new Map<string, BsaFixtureFile[]>();
  for (const file of files) {
    const group = folders.get(file.folder);
    if (group === undefined) folders.set(file.folder, [file]);
    else group.push(file);
  }
  const ordered = [...folders.values()].flat();
  const recordBytes = version === 105 ? 24 : 16;
  const folderNames = [...folders.keys()].map((name) =>
    (flags & 1) === 0 ? Buffer.alloc(0) : shortString(name, true),
  );
  const fileNames = Buffer.from(
    ordered.map(({ name }) => `${name}\0`).join(""),
    "latin1",
  );
  const namesBytes = folderNames.reduce((sum, name) => sum + name.length, 0);
  const recordsAt = 36 + folders.size * recordBytes;
  const namesAt = recordsAt + namesBytes + ordered.length * 16;
  let dataAt = namesAt + ((flags & 2) === 0 ? 0 : fileNames.length);
  const data: Buffer[] = [];
  const records = ordered.map((file, index) => {
    const compressed = file.stored !== undefined;
    const original = Buffer.alloc(compressed ? 4 : 0);
    if (compressed)
      original.writeUInt32LE(file.originalBytes ?? file.content.length);
    const payload =
      file.stored === undefined
        ? file.content
        : file.stored.length > 0
          ? file.stored
          : (options.compress?.(file.content) ?? file.content);
    const stored = Buffer.concat([
      version !== 103 && (flags & EMBEDDED_NAMES) !== 0
        ? shortString(`${file.folder}\\${file.name}`, false)
        : Buffer.alloc(0),
      original,
      payload,
    ]);
    const record = Buffer.alloc(16);
    record.writeUInt32LE(0x1000 + index, 0);
    record.writeUInt32LE(0xaabb_0000 + index, 4);
    const inverted = compressed !== ((flags & COMPRESSED) !== 0);
    record.writeUInt32LE(
      (stored.length | (inverted ? INVERTS_COMPRESSION : 0)) >>> 0,
      8,
    );
    record.writeUInt32LE(dataAt, 12);
    dataAt += stored.length;
    data.push(stored);
    return record;
  });
  const header = Buffer.alloc(36);
  header.write("BSA\0", 0, "latin1");
  header.writeUInt32LE(version, 4);
  header.writeUInt32LE(36, 8);
  header.writeUInt32LE(flags, 12);
  header.writeUInt32LE(folders.size, 16);
  header.writeUInt32LE(options.declaredFiles ?? ordered.length, 20);
  header.writeUInt32LE((flags & 1) === 0 ? 0 : namesBytes - folders.size, 24);
  header.writeUInt32LE(fileNames.length, 28);
  header.writeUInt32LE(0x2, 32);
  const folderRecords: Buffer[] = [];
  const blocks: Buffer[] = [];
  let blockAt = recordsAt;
  let first = 0;
  for (const [index, group] of [...folders.values()].entries()) {
    const record = Buffer.alloc(recordBytes);
    record.writeUInt32LE(0x2000 + index, 0);
    record.writeUInt32LE(0xccdd_0000 + index, 4);
    record.writeUInt32LE(group.length, 8);
    record.writeUInt32LE(
      blockAt + fileNames.length + (options.folderOffsetDelta ?? 0),
      version === 105 ? 16 : 12,
    );
    folderRecords.push(record);
    const block = Buffer.concat([
      folderNames[index] ?? Buffer.alloc(0),
      ...records.slice(first, first + group.length),
    ]);
    blocks.push(block);
    blockAt += block.length;
    first += group.length;
  }
  return Buffer.concat([
    header,
    ...folderRecords,
    ...blocks,
    (flags & 2) === 0 ? Buffer.alloc(0) : fileNames,
    ...data,
  ]);
};
