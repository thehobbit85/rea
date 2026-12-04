import { describe, expect, it } from "vitest";
import {
  inferSbclPageBytes,
  parseSbclCoreHeader,
  readSbclTrailer,
  sbclSpaceCompression,
  SBCL_CORE_HEADER_CEILING_BYTES,
} from "./sbclCore.js";
import { sbclCoreFixture } from "./sbclCore.fixture.js";

const headerOf = (bytes: Buffer) =>
  parseSbclCoreHeader(
    bytes.subarray(0, Math.min(bytes.length, SBCL_CORE_HEADER_CEILING_BYTES)),
    0,
  );

describe("SBCL core header", () => {
  it("decodes the SBCL 2.5+ build ID with its GC strategy word", () => {
    const header = headerOf(
      sbclCoreFixture({ buildId: "host-user-2026" }).bytes,
    );
    expect(header).toMatchObject({
      build_id: "host-user-2026",
      build_id_hex: null,
      gc_strategy: "gencgc",
      complete: true,
      stop_reason: null,
    });
    expect(header.entries.map((entry) => entry.name)).toEqual([
      "build-id",
      "directory",
      "initial-function",
      "page-table",
      "end",
    ]);
  });

  it("decodes the SBCL 2.5.0 build ID, which has two fixed words", () => {
    const header = headerOf(
      sbclCoreFixture({ buildId: "b", buildIdFixedWords: 2 }).bytes,
    );
    expect(header).toMatchObject({ build_id: "b", gc_strategy: "gencgc" });
  });

  it("decodes the pre-2.5 build ID, which has no fixed words", () => {
    const header = headerOf(
      sbclCoreFixture({ buildId: "old-build-id", buildIdFixedWords: 0 }).bytes,
    );
    expect(header.build_id).toBe("old-build-id");
    expect(header.gc_strategy).toBeNull();
  });

  it("keeps a build ID that is not UTF-8 as hex", () => {
    const header = headerOf(
      sbclCoreFixture({ buildId: Buffer.from([0x68, 0xff, 0xfe, 0x69]) }).bytes,
    );
    expect(header).toMatchObject({ build_id: null, build_id_hex: "68fffe69" });
  });

  it("reads saved runtime options and whether the runtime still parses them", () => {
    expect(
      headerOf(sbclCoreFixture({ runtimeOptions: "saved" }).bytes)
        .runtime_options,
    ).toEqual({
      dynamic_space_bytes: 0x4_0000_0000,
      thread_control_stack_bytes: 0x20_0000,
      thread_tls_bytes: 0x1_0000,
      accepts_runtime_options: false,
    });
    expect(
      headerOf(sbclCoreFixture({ runtimeOptions: "accept" }).bytes)
        .runtime_options?.accepts_runtime_options,
    ).toBe(true);
  });

  it("reports the last initial-function word as the tagged function", () => {
    expect(
      headerOf(sbclCoreFixture({ initialFunction: 0x12000030fbn }).bytes)
        .initial_function,
    ).toBe("0x12000030fb");
  });

  it("stops without an end entry and says why", () => {
    const header = headerOf(sbclCoreFixture({ omitEnd: true }).bytes);
    expect(header.complete).toBe(false);
    // The padding after the page table entry reads as a zero-length entry.
    expect(header.stop_reason).toBe("malformed-entry");
  });

  it("stops at an entry whose length runs past the header bytes", () => {
    const bytes = Buffer.from(sbclCoreFixture().bytes.subarray(0, 4096));
    bytes.writeBigUInt64LE(10_000n, 16);
    expect(headerOf(bytes)).toMatchObject({
      complete: false,
      stop_reason: "no-end-entry",
    });
  });
});

describe("SBCL page size", () => {
  it.each([4096, 16_384, 32_768, 65_536])(
    "infers a %i-byte page from the page table and the core end",
    (pageBytes) => {
      const fixture = sbclCoreFixture({ pageBytes });
      expect(
        inferSbclPageBytes(headerOf(fixture.bytes), fixture.bytes.length),
      ).toBe(pageBytes);
    },
  );

  it("refuses a core end that leaves the page table off a page boundary", () => {
    const fixture = sbclCoreFixture();
    expect(
      inferSbclPageBytes(headerOf(fixture.bytes), fixture.bytes.length + 8),
    ).toBeNull();
  });
});

describe("SBCL trailer and compression", () => {
  it("reads the core start from a trailer and ignores other endings", () => {
    const trailer = Buffer.alloc(16);
    trailer.writeBigUInt64LE(0x50000n, 0);
    trailer.write("LCBS", 8, "latin1");
    expect(readSbclTrailer(trailer)).toBe(0x50000n);
    expect(readSbclTrailer(Buffer.alloc(16))).toBeUndefined();
  });

  it("names zstd and zlib data and nothing else", () => {
    expect(sbclSpaceCompression(true, Buffer.from("28b52ffd", "hex"))).toBe(
      "zstd",
    );
    expect(sbclSpaceCompression(true, Buffer.from("78da0000", "hex"))).toBe(
      "zlib",
    );
    expect(sbclSpaceCompression(true, Buffer.from("00000000", "hex"))).toBe(
      "unrecognized",
    );
    expect(sbclSpaceCompression(false, Buffer.alloc(0))).toBe("none");
  });
});
