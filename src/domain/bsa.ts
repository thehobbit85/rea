import { BinaryReader } from "./binaryContainer.js";
import type { BsaMetadata } from "./formatMetadata/bsaMetadata.js";
import { hexLiteral as hex } from "./hexLiteral.js";
import { nulTerminatedBytes } from "./nulTerminatedBytes.js";
import {
  malformedInput,
  truncatedInput,
  unsupportedInput,
} from "./parseFailure.js";

export const BSA_FORMAT = "bsa";
export const BSA_HEADER_BYTES = 36;

const FLAG_DIRECTORY_NAMES = 0x001;
const FLAG_FILE_NAMES = 0x002;
const FLAG_COMPRESSED = 0x004;
const FLAG_XBOX_360 = 0x040;
const FLAG_EMBEDDED_NAMES = 0x100;
const SIZE_INVERTS_COMPRESSION = 0x4000_0000;
const FILE_RECORD_BYTES = 16;

const readerOf = (bytes: Uint8Array): BinaryReader =>
  BinaryReader.fromView(bytes, true, BSA_FORMAT);

const versionOf = (
  prefix: Uint8Array,
): BsaMetadata["format_version"] | undefined => {
  if (
    prefix.length < 8 ||
    Buffer.from(prefix.subarray(0, 4)).toString("latin1") !== "BSA\0"
  )
    return undefined;
  const version = readerOf(prefix).u32(4);
  return version === 103 || version === 104 || version === 105
    ? version
    : undefined;
};

export const hasBsaHeader = (prefix: Uint8Array): boolean =>
  versionOf(prefix) !== undefined;

export interface BsaHeader {
  readonly version: BsaMetadata["format_version"];
  readonly archiveFlags: number;
  readonly fileFlags: number;
  readonly folderCount: number;
  readonly fileCount: number;
  readonly fileNamesBytes: number;
  readonly directoryBytes: number;
  readonly hasDirectoryNames: boolean;
  readonly hasFileNames: boolean;
  readonly embedsNames: boolean;
  readonly compressedByDefault: boolean;
}

const folderRecordBytes = (header: Pick<BsaHeader, "version">): number =>
  header.version === 105 ? 24 : 16;

export const parseBsaHeader = (
  prefix: Uint8Array,
  fileSize: number,
): BsaHeader => {
  const version = versionOf(prefix);
  if (version === undefined)
    throw malformedInput(
      BSA_FORMAT,
      "The file does not start with a BSA signature and version 103, 104 or 105.",
      { offset: 0, field: "signature" },
    );
  if (prefix.length < BSA_HEADER_BYTES)
    throw truncatedInput(
      BSA_FORMAT,
      `The header ends at ${hex(BSA_HEADER_BYTES)}; the file ends at offset ${hex(fileSize)}.`,
      {
        offset: fileSize,
        field: "header",
        extent: { availableBytes: fileSize, requiredBytes: BSA_HEADER_BYTES },
      },
    );
  const reader = readerOf(prefix);
  const archiveFlags = reader.u32(12);
  if ((archiveFlags & FLAG_XBOX_360) !== 0)
    throw unsupportedInput(
      BSA_FORMAT,
      "The archive flags mark an Xbox 360 archive, whose big-endian records are not read.",
      { offset: 12, field: "archive-flags" },
    );
  if (reader.u32(8) !== BSA_HEADER_BYTES)
    throw malformedInput(
      BSA_FORMAT,
      `The folder records start at ${hex(reader.u32(8))}, not at the end of the ${String(BSA_HEADER_BYTES)}-byte header.`,
      { offset: 8, field: "folder-records" },
    );
  const folderCount = reader.u32(16);
  const fileCount = reader.u32(20);
  const fileNamesBytes = reader.u32(28);
  const hasDirectoryNames = (archiveFlags & FLAG_DIRECTORY_NAMES) !== 0;
  const hasFileNames = (archiveFlags & FLAG_FILE_NAMES) !== 0;
  const directoryBytes =
    folderCount * folderRecordBytes({ version }) +
    (hasDirectoryNames ? folderCount + reader.u32(24) : 0) +
    fileCount * FILE_RECORD_BYTES +
    (hasFileNames ? fileNamesBytes : 0);
  if (directoryBytes > fileSize - BSA_HEADER_BYTES)
    throw truncatedInput(
      BSA_FORMAT,
      `The folder and file records need ${String(directoryBytes)} bytes after the header; the file has ${String(fileSize - BSA_HEADER_BYTES)}.`,
      {
        offset: fileSize,
        field: "directory",
        extent: {
          availableBytes: fileSize - BSA_HEADER_BYTES,
          requiredBytes: directoryBytes,
        },
      },
    );
  return {
    version,
    archiveFlags,
    fileFlags: reader.u32(32),
    folderCount,
    fileCount,
    fileNamesBytes,
    directoryBytes,
    hasDirectoryNames,
    hasFileNames,
    embedsNames: version !== 103 && (archiveFlags & FLAG_EMBEDDED_NAMES) !== 0,
    compressedByDefault: (archiveFlags & FLAG_COMPRESSED) !== 0,
  };
};

export interface BsaName {
  readonly text: string;
  readonly assumedEncoding: boolean;
}

export const bsaName = (bytes: Uint8Array): BsaName => ({
  text: new TextDecoder("windows-1252").decode(bytes),
  assumedEncoding: bytes.some((byte) => byte > 0x7e),
});

export interface BsaFile {
  readonly index: number;
  readonly path: string;
  readonly assumedEncoding: boolean;
  readonly folderHash: string;
  readonly nameHash: string;
  readonly dataOffset: number;
  readonly storedBytes: number;
  readonly compressed: boolean;
}

export const bsaFiles = function* (
  directory: Uint8Array,
  header: BsaHeader,
): Generator<BsaFile> {
  const reader = readerOf(directory);
  const recordBytes = folderRecordBytes(header);
  const recordsEnd =
    header.directoryBytes - (header.hasFileNames ? header.fileNamesBytes : 0);
  const refuse = (detail: string, at: number, field: string) =>
    malformedInput(BSA_FORMAT, detail, {
      offset: BSA_HEADER_BYTES + at,
      field,
    });
  const hash = (at: number): string =>
    `${reader
      .u32(at + 4)
      .toString(16)
      .padStart(8, "0")}${reader.u32(at).toString(16).padStart(8, "0")}`;
  let listed = 0;
  for (let folder = 0; folder < header.folderCount; folder += 1)
    listed += reader.u32(folder * recordBytes + 8);
  if (listed !== header.fileCount)
    throw refuse(
      `The header declares ${String(header.fileCount)} files; the folder records list ${String(listed)}.`,
      -16,
      "file-count",
    );
  let nameAt = recordsEnd;
  let index = 0;
  for (let folder = 0; folder < header.folderCount; folder += 1) {
    const at = folder * recordBytes;
    const count = reader.u32(at + 8);
    const declaredOffset =
      header.version === 105
        ? reader.u32(at + 16) + reader.u32(at + 20) * 2 ** 32
        : reader.u32(at + 12);
    let cursor = declaredOffset - header.fileNamesBytes - BSA_HEADER_BYTES;
    if (cursor < header.folderCount * recordBytes || cursor > recordsEnd)
      throw refuse(
        `Folder ${String(folder)} places its file records outside the directory.`,
        at,
        "folder-offset",
      );
    let folderName: BsaName | undefined;
    if (header.hasDirectoryNames) {
      const length = directory[cursor] ?? 0;
      if (cursor + 1 + length > recordsEnd)
        throw refuse(
          `The name of folder ${String(folder)} runs past the file records.`,
          cursor,
          "folder-name",
        );
      folderName = bsaName(
        nulTerminatedBytes(directory.subarray(cursor + 1, cursor + 1 + length)),
      );
      cursor += 1 + length;
    }
    if (cursor + count * FILE_RECORD_BYTES > recordsEnd)
      throw refuse(
        `The ${String(count)} file records of folder ${String(folder)} run past the directory.`,
        cursor,
        "file-records",
      );
    const folderHash = hash(at);
    const folderPath =
      folderName === undefined
        ? `folder-${folderHash}`
        : folderName.text.replaceAll("\\", "/");
    for (let file = 0; file < count; file += 1) {
      const nameHash = hash(cursor);
      let fileName: BsaName = {
        text: `file-${nameHash}`,
        assumedEncoding: false,
      };
      if (header.hasFileNames) {
        const end = directory.indexOf(0, nameAt);
        if (end < 0 || end >= header.directoryBytes)
          throw refuse(
            `The name of file ${String(index)} has no NUL before the file names end.`,
            nameAt,
            "file-name",
          );
        fileName = bsaName(directory.subarray(nameAt, end));
        nameAt = end + 1;
      }
      const size = reader.u32(cursor + 8);
      const inverted = (size & SIZE_INVERTS_COMPRESSION) !== 0;
      yield {
        index,
        path:
          folderPath === "" || folderPath === "."
            ? fileName.text
            : `${folderPath}/${fileName.text}`,
        assumedEncoding:
          (folderName?.assumedEncoding ?? false) || fileName.assumedEncoding,
        folderHash,
        nameHash,
        dataOffset: reader.u32(cursor + 12),
        storedBytes: size & (SIZE_INVERTS_COMPRESSION - 1),
        compressed: header.compressedByDefault !== inverted,
      };
      cursor += FILE_RECORD_BYTES;
      index += 1;
    }
  }
};
