import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { deflateSync } from "node:zlib";

import { describe, expect, it } from "vitest";

import { readArtifactEntries } from "../../tests/fixtures/artifactEntries.js";
import {
  inventoryArtifact,
  materializeArtifactInventory,
  scanCanonicalArtifactInventory,
} from "../../tests/fixtures/artifactInventory.js";
import {
  createTestTempDirectory,
  createTestTempFile,
} from "../../tests/fixtures/temporaryDirectory.js";
import { DEFAULT_BSA_READER_LIMITS } from "../domain/artifactReaderLimits.js";
import { recognizeArtifactFormat } from "../domain/artifactFormatRecognition.js";
import {
  BSA_FIXTURE_FILES,
  bsa,
  type BsaFixtureFile,
  type BsaFixtureOptions,
} from "../domain/bsa.fixture.js";
import { bsaMetadataSchema } from "../domain/formatMetadata/bsaMetadata.js";
import { BsaArtifactReader } from "./BsaArtifactReader.js";

const WOOD_LZ4_FRAME = Buffer.from(
  "04224d186440a70f0000005f776f6f64200500ab50776f6f6420000000005e25114e",
  "hex",
);
const EXPECTED = {
  "textures/walls/stone.dds": "DDS stone pixels",
  "textures/walls/wood.dds": "wood ".repeat(40),
  "scripts/main.pex": "script",
};

const write = (bytes: Buffer): Promise<string> =>
  createTestTempFile("rea-bsa-", "data.bsa", bytes);

const read = async (bytes: Buffer) => {
  const { contents, ...rest } = await readArtifactEntries(
    new BsaArtifactReader(await write(bytes)),
  );
  return {
    ...rest,
    text: Object.fromEntries(
      [...contents].map(([path, content]) => [
        path,
        content.toString("latin1"),
      ]),
    ),
  };
};

const packed = (
  options: BsaFixtureOptions = {},
  files: readonly BsaFixtureFile[] = BSA_FIXTURE_FILES,
): Buffer =>
  bsa(files, {
    compress: (content) =>
      options.version === 105 ? WOOD_LZ4_FRAME : deflateSync(content),
    ...options,
  });

describe("BSA reader", () => {
  it.each([
    [103, 0x003, false],
    [103, 0x103, false],
    [104, 0x003, false],
    [104, 0x007, false],
    [104, 0x107, true],
    [105, 0x003, false],
    [105, 0x107, true],
  ])(
    "decodes every member of version %i with flags %i",
    async (version, flags, embedded) => {
      const image = packed({ version, flags });
      const result = await read(image);
      expect(result.coverage).toEqual([
        { status: "complete", limitations: [] },
      ]);
      expect(result.text).toEqual(EXPECTED);
      expect(bsaMetadataSchema.parse(result.metadata)).toEqual({
        kind: "bsa",
        file_bytes: image.length,
        format_version: version,
        archive_flags: flags,
        file_flags: 2,
        folder_count: 2,
        file_count: 3,
        directory_names: true,
        file_names: true,
        embedded_names: embedded,
        default_compressed: (flags & 4) !== 0,
      });
    },
  );

  it("locates stored and compressed members in the inventory", async () => {
    const image = packed({ flags: 0x103 });
    const graph = await inventoryArtifact(await write(image));
    expect(graph.manifest.root_format).toBe("bsa");
    const row = (path: string) =>
      graph.occurrences.find((entry) => entry.logical_path === path);
    const stone = row("textures/walls/stone.dds");
    expect(stone).toMatchObject({
      hash_status: "verified",
      compressed_size: null,
      format_metadata: {
        kind: "bsa-entry",
        folder_hash: "ccdd000000002000",
        name_hash: "aabb000000001000",
        compression: "none",
        embedded_name: "textures\\walls\\stone.dds",
      },
    });
    const location = stone?.source_location;
    expect(
      image
        .subarray(location?.offset, (location?.offset ?? 0) + 16)
        .toString("latin1"),
    ).toBe("DDS stone pixels");
    const compressed = deflateSync(Buffer.from("wood ".repeat(40))).length;
    expect(row("textures/walls/wood.dds")).toMatchObject({
      hash_status: "verified",
      declared_size: 200,
      compressed_size: compressed,
      source_location: { length: compressed },
    });
  });

  it("extracts a compressed member", async () => {
    const path = await write(packed());
    const snapshot = await scanCanonicalArtifactInventory(path);
    const output = join(await createTestTempDirectory("rea-bsa-out-"), "out");
    await materializeArtifactInventory(
      {
        inputPath: path,
        inputFormat: "bsa",
        outputRoot: output,
        occurrenceIds: snapshot.occurrences
          .filter((entry) => entry.logical_path === "textures/walls/wood.dds")
          .map((entry) => entry.occurrence_id),
        environment: process.env,
        integrityPolicy: "fail",
      },
      path,
      snapshot,
    );
    expect(
      await readFile(join(output, "textures/walls/wood.dds"), "latin1"),
    ).toBe("wood ".repeat(40));
  });

  it.each<[string, Buffer | undefined, number | undefined, string]>([
    ["damaged zlib data", Buffer.from("not zlib"), undefined, "zlib data"],
    ["an original size that is too large", undefined, 201, "disagrees"],
    ["an original size that is too small", undefined, 199, "disagrees"],
  ])("keeps other members when one has %s", async (_, stored, size, reason) => {
    const wood = "wood ".repeat(40);
    const image = bsa([
      { folder: "a", name: "whole.txt", content: Buffer.from("ok") },
      {
        folder: "a",
        name: "wood.txt",
        content: Buffer.from(wood),
        stored: stored ?? deflateSync(Buffer.from(wood)),
        ...(size === undefined ? {} : { originalBytes: size }),
      },
    ]);
    const graph = await inventoryArtifact(await write(image));
    expect(graph.coverage.status).toBe("unknown");
    expect(
      graph.occurrences
        .filter((row) => row.logical_path !== ".")
        .map((row) => [row.logical_path, row.hash_status, row.limitations]),
    ).toEqual([
      ["a/whole.txt", "verified", []],
      ["a/wood.txt", "unavailable", [expect.stringContaining(reason)]],
    ]);
  });

  it("lists a member the file ends inside without its bytes", async () => {
    const image = bsa();
    const graph = await inventoryArtifact(
      await write(image.subarray(0, image.length - 2)),
    );
    const last = graph.occurrences.find(
      (row) => row.logical_path === "scripts/main.pex",
    );
    expect(last).toMatchObject({
      hash_status: "unavailable",
      source_location: null,
      limitations: [expect.stringContaining("past the end of the file")],
    });
    expect(graph.coverage.status).toBe("unknown");
  });

  it("names members by hash when the archive stores no names", async () => {
    const { text, coverage } = await read(packed({ flags: 0 }));
    expect(Object.keys(text)).toEqual([
      "folder-ccdd000000002000/file-aabb000000001000",
      "folder-ccdd000000002000/file-aabb000100001001",
      "folder-ccdd000100002001/file-aabb000200001002",
    ]);
    expect(coverage[0]?.limitations).toEqual([
      expect.stringContaining("named by their stored hashes"),
    ]);
  });

  it("says when a name needed an assumed encoding", async () => {
    const { text, coverage } = await read(
      bsa([{ folder: "a", name: "caf\u00e9.txt", content: Buffer.from("x") }]),
    );
    expect(text).toEqual({ "a/caf\u00e9.txt": "x" });
    expect(coverage[0]?.limitations).toEqual([
      expect.stringContaining("Windows-1252"),
    ]);
  });

  it.each<[string, Buffer, string, string]>([
    ["a header cut short", bsa().subarray(0, 30), "truncated", "header"],
    ["a directory cut short", bsa().subarray(0, 90), "truncated", "directory"],
    [
      "an Xbox 360 archive",
      bsa(undefined, { flags: 0x43 }),
      "unsupported",
      "archive-flags",
    ],
    [
      "a misplaced folder",
      bsa(undefined, { folderOffsetDelta: 9_999 }),
      "malformed",
      "folder-offset",
    ],
    [
      "too few declared files",
      bsa(undefined, { declaredFiles: 2 }),
      "malformed",
      "file-count",
    ],
    [
      "too many declared files",
      bsa(undefined, { declaredFiles: 4 }),
      "malformed",
      "file-count",
    ],
  ])("refuses %s", async (_, image, kind, field) => {
    await expect(read(image)).rejects.toMatchObject({
      parseFailure: { kind, format: "bsa", field },
    });
  });

  it.each([
    [
      { ...DEFAULT_BSA_READER_LIMITS, directory_bytes: 16 },
      undefined,
      "artifact_limits.bsa.directory_bytes",
    ],
    [
      { ...DEFAULT_BSA_READER_LIMITS, entry_count: 2 },
      undefined,
      "artifact_limits.bsa.entry_count",
    ],
    [DEFAULT_BSA_READER_LIMITS, 221, "artifact_limits.expanded_bytes"],
  ] as const)(
    "names the limit that refused the archive",
    async (limits, expanded, parameter) => {
      await expect(
        readArtifactEntries(
          new BsaArtifactReader(
            await write(packed()),
            undefined,
            limits,
            expanded,
          ),
        ),
      ).rejects.toMatchObject({ reason: "limit", readerLimit: { parameter } });
    },
  );

  it("recognizes versions 103 to 105 only", () => {
    const recognize = (prefix: Buffer) =>
      recognizeArtifactFormat({
        prefix,
        fileSize: prefix.length,
        espFlashLayout: false,
      });
    expect(recognize(bsa())).toMatchObject({ format: "bsa" });
    expect(recognize(bsa(undefined, { version: 102 }))).toBeUndefined();
  });
});
