import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  inspectSbclCoreInputSchema,
  sbclCoreSchema,
} from "../../domain/native/sbclCore.js";
import {
  sbclCoreFixture,
  sbclExecutableFixture,
} from "../../domain/native/sbclCore.fixture.js";
import { createTestTempDirectory } from "../../../tests/fixtures/temporaryDirectory.js";
import { elfImage, macho64, peImage } from "../dwarf/DwarfUnits.fixture.js";
import { SbclCoreProvider } from "./SbclCoreProvider.js";

const inspect = async (
  bytes: Buffer,
  extra: { readonly max_file_bytes?: number } = {},
) => {
  const root = await createTestTempDirectory("rea-sbcl-core-");
  const path = join(root, "program");
  await writeFile(path, bytes);
  const provider = new SbclCoreProvider();
  try {
    return await provider.inspect(
      inspectSbclCoreInputSchema.parse({ path, ...extra }),
    );
  } finally {
    await provider.close();
  }
};

const report = async (bytes: Buffer, extra?: Parameters<typeof inspect>[1]) => {
  const result = await inspect(bytes, extra);
  if (!result.ok) throw result.error;
  return sbclCoreSchema.parse(result.value);
};

const ELF_RUNTIME = elfImage({
  type: 2,
  machine: 62,
  sections: [{ name: ".text", body: Buffer.alloc(64, 0x90) }],
});

describe("SBCL executables", () => {
  it("finds the core through the trailer of an ELF runtime and maps its spaces", async () => {
    const fixture = sbclExecutableFixture(ELF_RUNTIME, {
      runtimeOptions: "saved",
    });
    const value = await report(fixture.bytes);
    expect(value).toMatchObject({
      format: "elf",
      architecture: "x86_64",
      image_end: null,
      verdict: { status: "identified", kind: "executable" },
      trailer: {
        offset: fixture.bytes.length - 16,
        core_offset: `0x${fixture.coreOffset.toString(16)}`,
        valid: true,
      },
      coverage: { header_complete: true, stop_reason: null },
    });
    const core = value.core!;
    expect(core).toMatchObject({
      location: "trailer",
      offset: fixture.coreOffset,
      bytes: fixture.bytes.length - 16 - fixture.coreOffset,
      build_id: "fixture-host-2026-12-04",
      gc_strategy: "gencgc",
      page_bytes: 32_768,
      initial_function: "0x100002243b",
      runtime_options: { accepts_runtime_options: false },
      page_table: {
        entries: 8,
        bytes: 0x40,
        file_offset:
          fixture.coreOffset + (fixture.pageTableDataPage + 1) * 32_768,
      },
    });
    expect(
      core.spaces.map((space) => [
        space.name,
        space.words,
        space.file_offset,
        space.file_bytes,
        space.compression,
      ]),
    ).toEqual([
      ["static", 256, fixture.coreOffset + 32_768, 32_768, "none"],
      ["dynamic", 9000, fixture.coreOffset + 2 * 32_768, 3 * 32_768, "none"],
      ["read-only", 450, fixture.coreOffset + 5 * 32_768, 32_768, "none"],
    ]);
  });

  it("reports zstd-compressed spaces without decompressing them", async () => {
    const frame = Buffer.concat([
      Buffer.from("28b52ffd", "hex"),
      Buffer.alloc(40, 7),
    ]);
    const fixture = sbclExecutableFixture(ELF_RUNTIME, {
      spaces: [
        { id: 2, words: 256, address: 0x50100000n, compressedData: frame },
        { id: 1, words: 90_000, address: 0x1000000000n, compressedData: frame },
      ],
    });
    const core = (await report(fixture.bytes)).core!;
    expect(core.page_bytes).toBe(32_768);
    expect(
      core.spaces.map((space) => [
        space.compressed,
        space.compression,
        space.file_bytes,
      ]),
    ).toEqual([
      [true, "zstd", null],
      [true, "zstd", null],
    ]);
  });

  it("reports the PE image end of a Windows runtime", async () => {
    const runtime = peImage([{ name: ".text", body: Buffer.alloc(512, 0x90) }]);
    const fixture = sbclExecutableFixture(runtime);
    const value = await report(fixture.bytes);
    expect(value).toMatchObject({
      format: "pe",
      architecture: "x86_64",
      verdict: { kind: "executable" },
      core: { offset: fixture.coreOffset },
    });
    expect(value.image_end).toBeGreaterThan(0);
    expect(value.image_end).toBeLessThanOrEqual(fixture.coreOffset);
  });

  it("reads a thin Mach-O runtime with a 64 KiB page", async () => {
    const runtime = macho64({ cpuType: 0x0100000c });
    const fixture = sbclExecutableFixture(runtime, { pageBytes: 65_536 });
    const value = await report(fixture.bytes);
    expect(value).toMatchObject({
      format: "macho",
      architecture: "arm64",
      core: { location: "trailer", page_bytes: 65_536 },
    });
  });

  it("finds a core in an ELF lisp.core section and leaves its page size unknown", async () => {
    const core = sbclCoreFixture().bytes;
    const image = elfImage({
      type: 2,
      machine: 62,
      sections: [{ name: "lisp.core", body: core }],
    });
    const value = await report(image);
    expect(value).toMatchObject({
      trailer: null,
      verdict: { status: "identified", kind: "executable" },
      core: { location: "elf-section", bytes: core.length, page_bytes: null },
    });
    expect(
      value.core!.spaces.every((space) => space.file_offset === null),
    ).toBe(true);
  });
});

describe("SBCL cores and negative controls", () => {
  it("identifies a standalone core and bounds it by its own trailer", async () => {
    const fixture = sbclCoreFixture({ trailerCoreOffset: 0 });
    const value = await report(fixture.bytes);
    expect(value).toMatchObject({
      format: "core",
      architecture: null,
      verdict: { status: "identified", kind: "core" },
      core: {
        location: "file-start",
        offset: 0,
        bytes: fixture.bytes.length - 16,
        page_bytes: 32_768,
      },
    });
  });

  it("reports an ELF with no core as not found", async () => {
    const value = await report(ELF_RUNTIME);
    expect(value).toMatchObject({
      format: "elf",
      verdict: { status: "not-found", kind: null },
      trailer: null,
      core: null,
      coverage: { header_bytes_examined: 0 },
    });
  });

  it("does not trust a trailer whose core offset lacks the magic", async () => {
    const fixture = sbclExecutableFixture(ELF_RUNTIME);
    const bytes = Buffer.from(fixture.bytes);
    bytes.writeBigUInt64LE(64n, bytes.length - 16);
    const value = await report(bytes);
    expect(value).toMatchObject({
      verdict: { status: "not-found" },
      trailer: { core_offset: "0x40", valid: false },
      core: null,
    });
    expect(value.verdict.basis).toContain("trailer");
  });

  it("does not trust a trailer offset past the file", async () => {
    const fixture = sbclExecutableFixture(ELF_RUNTIME);
    const bytes = Buffer.from(fixture.bytes);
    bytes.writeBigUInt64LE(0xffff_ffff_ffffn, bytes.length - 16);
    const value = await report(bytes);
    expect(value.trailer).toMatchObject({ valid: false });
    expect(value.core).toBeNull();
  });

  it("reports text that is not an image as not found", async () => {
    const value = await report(Buffer.from("not an SBCL program\n".repeat(8)));
    expect(value).toMatchObject({
      format: "other",
      verdict: { status: "not-found" },
    });
  });

  it("refuses reads beyond max_file_bytes", async () => {
    const fixture = sbclExecutableFixture(ELF_RUNTIME);
    const result = await inspect(fixture.bytes, { max_file_bytes: 64 });
    if (result.ok) throw new Error("Expected a read allowance failure");
    expect(result.error).toMatchObject({
      _tag: "AnalysisResourceConstraintError",
      limit: { parameter: "max_file_bytes" },
    });
  });
});
