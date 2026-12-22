import type { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { setImmediate } from "node:timers/promises";
import { createInflate } from "node:zlib";

import { decodeLz4Frame } from "../compression/Lz4Frame.js";
import { isAborted } from "../domain/analysisErrorCore.js";
import {
  DEFAULT_BSA_READER_LIMITS,
  type BsaReaderLimits,
} from "../domain/artifactReaderLimits.js";
import { BinaryReader } from "../domain/binaryContainer.js";
import {
  BSA_FORMAT,
  BSA_HEADER_BYTES,
  bsaFiles,
  bsaName,
  parseBsaHeader,
  type BsaFile,
  type BsaHeader,
} from "../domain/bsa.js";
import type {
  BsaEntryMetadata,
  BsaMetadata,
} from "../domain/formatMetadata/bsaMetadata.js";
import { malformedInput, ParseFailureError } from "../domain/parseFailure.js";
import { readFileHandleChunks } from "../filesystem/readFileHandleChunks.js";
import type { StableRegularFileDescriptor } from "../filesystem/RegularFile.js";
import { errorMessage } from "../kernel/errorMessage.js";
import {
  ArtifactEntryContentUnavailable,
  artifactParseFailure,
  artifactReadCancelledBy,
  artifactReaderLimitFailure,
  type ArtifactEntry,
  type ArtifactReaderFailure,
} from "../resources/index.js";
import { admitRepeatedStoredRanges } from "./artifactExpansionAdmission.js";
import {
  createExactArtifactRead,
  readArtifactFileBytes,
} from "./ArtifactFileRange.js";
import {
  decodedArtifactMemberSource,
  type ArtifactMemberLifecycle,
  type DecodedMemberReadState,
} from "./OwnedArtifactStream.js";
import {
  PositionalArtifactReader,
  type PositionalArtifactEntries,
} from "./PositionalArtifactReader.js";

type BsaEntry = ArtifactEntry & {
  readonly declaredSize: number;
  readonly formatMetadata: BsaEntryMetadata;
};

const MEMBER_PREFIX_BYTES = 1 + 0xff + 4;

const isZlibFailure = (cause: unknown): boolean =>
  cause instanceof Error &&
  "code" in cause &&
  typeof cause.code === "string" &&
  cause.code.startsWith("Z_");

export class BsaArtifactReader extends PositionalArtifactReader<
  BsaMetadata,
  BsaEntry
> {
  override readonly format = BSA_FORMAT;
  readonly #unavailable = new Map<string, string>();

  constructor(
    path: string,
    admitted?: StableRegularFileDescriptor,
    private readonly limits: BsaReaderLimits = DEFAULT_BSA_READER_LIMITS,
    private readonly expandedBytes?: number,
  ) {
    super(path, "BSA", admitted);
  }

  protected override contentRefusal(
    entry: BsaEntry,
  ): ArtifactReaderFailure | undefined {
    const limitation = this.#unavailable.get(entry.adapterKey);
    return limitation === undefined
      ? super.contentRefusal(entry)
      : new ArtifactEntryContentUnavailable(
          `BSA member bytes are unavailable: ${entry.path}`,
          limitation,
        );
  }

  protected override entrySource(
    entry: BsaEntry,
    carrier: StableRegularFileDescriptor,
    member: ArtifactMemberLifecycle,
  ): Readable | undefined {
    if (entry.formatMetadata.compression === "none") return undefined;
    return decodedArtifactMemberSource(member, (onStateChange) =>
      this.#decoded(entry, carrier, member, onStateChange),
    );
  }

  async *#decoded(
    entry: BsaEntry,
    { handle, initial }: StableRegularFileDescriptor,
    member: ArtifactMemberLifecycle,
    onStateChange: (state: DecodedMemberReadState) => void,
  ): AsyncIterable<Buffer> {
    const { signal, cancellationFailure } = member;
    const start = entry.byteOffset ?? 0;
    const stored = entry.byteLength ?? 0;
    const chunks =
      entry.formatMetadata.compression === "zlib"
        ? this.#inflated(
            readFileHandleChunks(handle, {
              start,
              end: start + stored - 1,
              signal,
              cancellationFailure,
            }),
            entry.declaredSize,
          )
        : decodeLz4Frame(
            {
              bytes: stored,
              read: (offset, length) =>
                readArtifactFileBytes(
                  this.format,
                  handle,
                  start + offset,
                  length,
                  initial.size,
                  signal,
                ),
            },
            entry.declaredSize,
            signal,
          );
    try {
      for (;;) {
        onStateChange("pending");
        const next = await chunks.next();
        onStateChange("idle");
        if (isAborted(signal)) throw cancellationFailure(signal.reason);
        if (next.done === true) return;
        yield next.value;
      }
    } catch (cause: unknown) {
      onStateChange("failed");
      if (artifactReadCancelledBy(cause, signal))
        throw cancellationFailure(signal.reason);
      if (!(cause instanceof ParseFailureError) && !isZlibFailure(cause))
        throw cause;
      await member.verify((verifySignal) => this.verifyCarrier(verifySignal));
      const detail = `The ${entry.formatMetadata.compression} data of ${entry.path} could not be decoded: ${errorMessage(cause)}`;
      throw new ArtifactEntryContentUnavailable(
        `BSA member data is invalid: ${entry.path}`,
        detail,
        { cause, traversal: { status: "unknown", limitations: [detail] } },
      );
    } finally {
      await chunks.return(undefined);
    }
  }

  async *#inflated(
    input: Readable,
    expected: number,
  ): AsyncGenerator<Buffer, void> {
    const inflater = createInflate();
    const pumping = pipeline(input, inflater);
    void pumping.catch(() => undefined);
    let bytes = 0;
    try {
      for await (const chunk of inflater as AsyncIterable<Buffer>) {
        bytes += chunk.length;
        if (bytes > expected) break;
        yield chunk;
      }
      if (bytes === expected) await pumping;
    } finally {
      inflater.destroy();
      input.destroy();
      await pumping.catch(() => undefined);
    }
    if (bytes !== expected)
      throw malformedInput(
        this.format,
        "The decoded length disagrees with the original size stored before the data.",
        { field: "original-size" },
      );
  }

  protected override async prepareEntries(
    signal?: AbortSignal,
  ): Promise<PositionalArtifactEntries<BsaMetadata, BsaEntry>> {
    this.#unavailable.clear();
    const { handle, initial } = await this.verifyCarrier(signal);
    const fileSize = initial.size;
    const read = createExactArtifactRead(this.format, handle, fileSize, signal);
    try {
      const header = parseBsaHeader(
        await read(0, Math.min(fileSize, BSA_HEADER_BYTES)),
        fileSize,
      );
      if (header.directoryBytes > this.limits.directory_bytes)
        throw artifactReaderLimitFailure(
          "artifact_limits.bsa.directory_bytes",
          this.limits.directory_bytes,
          "bytes",
          header.directoryBytes,
          "memory",
        );
      if (header.fileCount > this.limits.entry_count)
        throw artifactReaderLimitFailure(
          "artifact_limits.bsa.entry_count",
          this.limits.entry_count,
          "count",
          header.fileCount,
          "memory",
        );
      const directory = await read(BSA_HEADER_BYTES, header.directoryBytes);
      const entries: BsaEntry[] = [];
      let assumedNames = 0;
      for (const file of bsaFiles(directory, header)) {
        if (entries.length % 256 === 0) {
          await setImmediate();
          this.assertOpen(signal);
        }
        const available = Math.max(0, fileSize - file.dataOffset);
        const prefix =
          available === 0 || (!header.embedsNames && !file.compressed)
            ? Buffer.alloc(0)
            : await read(
                file.dataOffset,
                Math.min(MEMBER_PREFIX_BYTES, file.storedBytes, available),
              );
        if (file.assumedEncoding) assumedNames += 1;
        entries.push(this.#entry(file, header, prefix, fileSize));
      }
      admitRepeatedStoredRanges(
        entries.flatMap((entry) =>
          this.#unavailable.has(entry.adapterKey) ? [] : [entry.declaredSize],
        ),
        fileSize,
        this.expandedBytes,
      );
      const limitations = [
        this.#unavailable.size === 0
          ? undefined
          : `${String(this.#unavailable.size)} members do not hold the bytes their records declare.`,
        assumedNames === 0
          ? undefined
          : `${String(assumedNames)} member names hold bytes outside ASCII and were read as Windows-1252, which the archive does not record.`,
        header.hasFileNames && header.hasDirectoryNames
          ? undefined
          : "The archive stores no folder or file names, so members are named by their stored hashes.",
      ].filter((limitation) => limitation !== undefined);
      return {
        entries,
        coverage: {
          status: limitations.length === 0 ? "complete" : "unknown",
          limitations,
        },
        formatMetadata: {
          kind: "bsa",
          file_bytes: fileSize,
          format_version: header.version,
          archive_flags: header.archiveFlags,
          file_flags: header.fileFlags,
          folder_count: header.folderCount,
          file_count: header.fileCount,
          directory_names: header.hasDirectoryNames,
          file_names: header.hasFileNames,
          embedded_names: header.embedsNames,
          default_compressed: header.compressedByDefault,
        },
      };
    } catch (cause: unknown) {
      if (cause instanceof ParseFailureError)
        throw artifactParseFailure(cause, signal);
      throw cause;
    }
  }

  #entry(
    file: BsaFile,
    header: BsaHeader,
    prefix: Buffer,
    fileSize: number,
  ): BsaEntry {
    const adapterKey = `${this.format}:${String(file.index)}`;
    const nameBytes = header.embedsNames ? 1 + (prefix[0] ?? 0) : 0;
    const prefixBytes = nameBytes + (file.compressed ? 4 : 0);
    const limitation =
      file.dataOffset + file.storedBytes > fileSize
        ? `The record places ${String(file.storedBytes)} bytes at offset ${String(file.dataOffset)}, past the end of the file.`
        : prefixBytes > file.storedBytes
          ? `The ${String(file.storedBytes)} stored bytes are too few for the embedded name and original size.`
          : undefined;
    if (limitation !== undefined) this.#unavailable.set(adapterKey, limitation);
    const payloadBytes = Math.max(0, file.storedBytes - prefixBytes);
    const compression = !file.compressed
      ? "none"
      : header.version === 105
        ? "lz4-frame"
        : "zlib";
    return {
      path: file.path,
      kind: "file",
      declaredSize:
        limitation === undefined && file.compressed
          ? BinaryReader.fromView(prefix, true, this.format).u32(nameBytes)
          : payloadBytes,
      compressedSize: file.compressed ? payloadBytes : null,
      executable: false,
      encrypted: false,
      byteOffset:
        limitation === undefined ? file.dataOffset + prefixBytes : null,
      ...(limitation === undefined && file.compressed
        ? { byteLength: payloadBytes }
        : {}),
      declaredIntegrity: null,
      unpacked: false,
      limitations: [],
      adapterKey,
      formatMetadata: {
        kind: "bsa-entry",
        index: file.index,
        folder_hash: file.folderHash,
        name_hash: file.nameHash,
        data_offset: file.dataOffset,
        stored_bytes: file.storedBytes,
        compression,
        embedded_name:
          header.embedsNames && limitation === undefined
            ? bsaName(prefix.subarray(1, nameBytes)).text
            : null,
      },
    };
  }
}
