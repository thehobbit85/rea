import { expect, it } from "vitest";

import { decodeLz4Frame } from "./Lz4Frame.js";

const TOOL_FRAME =
  "04224d186440a70f0000005f776f6f64200500ab50776f6f6420000000005e25114e";

const decode = async (frame: Buffer, expected: number): Promise<string> => {
  const chunks: Buffer[] = [];
  for await (const chunk of decodeLz4Frame(
    {
      bytes: frame.length,
      read: async (offset, length) => frame.subarray(offset, offset + length),
    },
    expected,
  ))
    chunks.push(chunk);
  return Buffer.concat(chunks).toString("latin1");
};

const block = (bytes: Buffer, raw = false): Buffer => {
  const size = Buffer.alloc(4);
  size.writeUInt32LE((bytes.length | (raw ? 0x8000_0000 : 0)) >>> 0);
  return Buffer.concat([size, bytes]);
};

const frame = (flags: number, ...blocks: readonly Buffer[]): Buffer =>
  Buffer.concat([
    Buffer.from([0x04, 0x22, 0x4d, 0x18, flags, 0x40, 0x00]),
    ...blocks,
    Buffer.alloc(4),
  ]);

const LINKED = 0x40;
const INDEPENDENT = 0x60;
const raw = block(Buffer.from("abcdefgh"), true);
const backReference = block(Buffer.from([0x10, 0x58, 0x09, 0x00, 0x10, 0x59]));

it("decodes a frame written by the lz4 command line tool", async () => {
  expect(await decode(Buffer.from(TOOL_FRAME, "hex"), 200)).toBe(
    "wood ".repeat(40),
  );
});

it("lets a linked block copy from the block before it", async () => {
  expect(await decode(frame(LINKED, raw, backReference), 14)).toBe(
    "abcdefghXabcdY",
  );
  await expect(
    decode(frame(INDEPENDENT, raw, backReference), 14),
  ).rejects.toThrow("invalid backward distance");
});

it.each([
  ["the magic", Buffer.alloc(16), 1, "magic is missing"],
  ["a full header", frame(LINKED).subarray(0, 5), 0, "header is truncated"],
  ["version 1", frame(0x00), 0, "version is not 1"],
  ["its dictionary", frame(LINKED | 1), 0, "external dictionary"],
  ["an end mark", frame(LINKED, raw).subarray(0, -4), 8, "no end mark"],
  ["all of a block", frame(LINKED, raw).subarray(0, 15), 8, "stored size"],
  ["the declared length", frame(LINKED, raw), 9, "decoded length disagrees"],
  ["room for its output", frame(LINKED, raw), 7, "declared output"],
] as const)(
  "refuses a frame without %s",
  async (_, bytes, expected, reason) => {
    await expect(decode(bytes, expected)).rejects.toThrow(reason);
  },
);
