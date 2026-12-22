import {
  BinaryReader,
  rejectMalformedBinary as rejectFrame,
} from "../domain/binaryContainer.js";
import { decodeLz4Sequences } from "./Lz4Block.js";

const FRAME_MAGIC = 0x184d_2204;
const FRAME_HEADER_BYTES = 7;
const WINDOW_BYTES = 64 * 1024;
const BLOCK_BYTES = new Map([
  [4, 64 * 1024],
  [5, 256 * 1024],
  [6, 1024 * 1024],
  [7, 4 * 1024 * 1024],
]);

export interface Lz4FrameSource {
  readonly bytes: number;
  readonly read: (offset: number, length: number) => Promise<Buffer>;
}

const wordAt = (bytes: Buffer): number =>
  new BinaryReader(bytes, true, "lz4-frame").u32(0);

export const decodeLz4Frame = async function* (
  source: Lz4FrameSource,
  expected: number,
  signal?: AbortSignal,
): AsyncGenerator<Buffer, void> {
  if (source.bytes < FRAME_HEADER_BYTES)
    rejectFrame("LZ4 frame header is truncated");
  const header = await source.read(0, FRAME_HEADER_BYTES);
  if (wordAt(header) !== FRAME_MAGIC) rejectFrame("LZ4 frame magic is missing");
  const flags = header[4] ?? 0;
  if (flags >>> 6 !== 1) rejectFrame("LZ4 frame version is not 1");
  if ((flags & 0x01) !== 0)
    rejectFrame("LZ4 frame needs an external dictionary");
  const blockBytes = BLOCK_BYTES.get(((header[5] ?? 0) >>> 4) & 7);
  if (blockBytes === undefined)
    return rejectFrame("LZ4 frame block size is invalid");
  const independent = (flags & 0x20) !== 0;
  const checksumBytes = (flags & 0x10) !== 0 ? 4 : 0;
  const window = Buffer.alloc(WINDOW_BYTES + blockBytes);
  let read = FRAME_HEADER_BYTES + ((flags & 0x08) !== 0 ? 8 : 0);
  let filled = 0;
  let written = 0;
  for (;;) {
    if (read + 4 > source.bytes) rejectFrame("LZ4 frame has no end mark");
    const word = wordAt(await source.read(read, 4));
    read += 4;
    if (word === 0) break;
    const size = word & 0x7fff_ffff;
    if (size > blockBytes || size + checksumBytes > source.bytes - read)
      rejectFrame("LZ4 frame block exceeds its declared or stored size");
    const kept = independent ? 0 : Math.min(filled, WINDOW_BYTES);
    window.copyWithin(0, filled - kept, filled);
    const limit = kept + Math.min(blockBytes, expected - written);
    const block = await source.read(read, size);
    if (word >>> 31 === 1) {
      if (size > limit - kept)
        rejectFrame("LZ4 frame block exceeds its declared output");
      block.copy(window, kept);
      filled = kept + size;
    } else
      filled = await decodeLz4Sequences(
        block,
        { output: window, start: kept, limit, windowStart: 0 },
        signal,
      );
    read += size + checksumBytes;
    written += filled - kept;
    if (filled > kept) yield Buffer.from(window.subarray(kept, filled));
  }
  if (written !== expected)
    rejectFrame("LZ4 frame decoded length disagrees with its declaration");
};
