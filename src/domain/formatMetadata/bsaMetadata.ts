import { z } from "zod";

import { offset, uint32 } from "./primitives.js";

const nameHash = z.string().regex(/^[0-9a-f]{16}$/u);

export const bsaMetadataSchema = z.strictObject({
  kind: z.literal("bsa"),
  file_bytes: offset,
  format_version: z.union([z.literal(103), z.literal(104), z.literal(105)]),
  archive_flags: uint32,
  file_flags: uint32,
  folder_count: uint32,
  file_count: uint32,
  directory_names: z.boolean(),
  file_names: z.boolean(),
  embedded_names: z.boolean(),
  default_compressed: z.boolean(),
});
export type BsaMetadata = z.infer<typeof bsaMetadataSchema>;

export const bsaEntryMetadataSchema = z.strictObject({
  kind: z.literal("bsa-entry"),
  index: offset,
  folder_hash: nameHash,
  name_hash: nameHash,
  data_offset: uint32,
  stored_bytes: uint32,
  compression: z.enum(["none", "zlib", "lz4-frame"]),
  embedded_name: z.string().nullable(),
});
export type BsaEntryMetadata = z.infer<typeof bsaEntryMetadataSchema>;
