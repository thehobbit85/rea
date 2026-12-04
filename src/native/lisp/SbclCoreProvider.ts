import { maxFileBytesReadBudget } from "../../domain/artifactReadBudget.js";
import {
  artifactFileCeilingConstraint,
  artifactFilePrimaryFacts,
  artifactReadBudgetConstraint,
  ArtifactResourceScope,
  closeArtifactResources,
  projectStableArtifactFailure,
  withStableArtifactHandle,
  yieldArtifactRead,
} from "../../resources/index.js";
import type { ExecutionOptions } from "../../ports/AnalysisProvider.js";
import { classifyProviderFailure } from "../../providers/classifyProviderFailure.js";
import { offlineArtifactFailureDialect } from "../../providers/offlineArtifactFailure.js";
import { SBCL_CORE_PROVIDER } from "../../domain/investigationProviders.js";
import {
  projectZstandardFrameAllowance,
  ZstandardFrameAllowanceError,
} from "../../domain/compression/zstandardFrameAllowance.js";
import {
  hasElfMagic,
  isNativeStructureFailure,
  type BinaryContainer,
} from "../../domain/binaryContainer.js";
import { hasDosMzMagic } from "../../domain/dosMz.js";
import { readMachoHeaderPrefixFacts } from "../../domain/apple/machoContainer.js";
import { nativeStructureConstraint } from "../../domain/native/nativeStructureBudget.js";
import { readBinaryContainerFromReader } from "../../domain/native/readBinaryContainer.js";
import {
  readPeImageFromReader,
  type PeImageSection,
} from "../../domain/native/peImage.js";
import { computePeOverlay } from "../../domain/native/peOverlay.js";
import { binaryMetadataArchitecture } from "../../domain/binaryMetadataArchitecture.js";
import { err, ok } from "../../domain/result.js";
import { keyedBy, uniqueKeyed } from "../../domain/keyedCollection.js";
import {
  classifySbclCore,
  hasSbclCoreMagic,
  hexWord,
  inferSbclPageBytes,
  MAX_INSPECT_SBCL_CORE_FILE_BYTES,
  parseSbclCoreHeader,
  readSbclTrailer,
  resolveSbclSpaces,
  SBCL_COMPRESSION_PROBE_BYTES,
  SBCL_CORE_HEADER_CEILING_BYTES,
  SBCL_CORE_WORD_BYTES,
  SBCL_ELF_CORE_SECTION,
  SBCL_TRAILER_BYTES,
  sbclCoreSchema,
  sbclSpaceCompression,
  type InspectSbclCoreInput,
  type SbclCore,
  type SbclCoreReport,
} from "../../domain/native/sbclCore.js";

const OPERATION = "inspect_sbcl_core";
const HEADER_PREFIX_BYTES = 4096;
const PE_OFFSET_CEILING = 0xffff_ffff;

const LIMITATIONS = [
  "Only 64-bit little-endian SBCL cores (x86-64 and ARM64) are decoded; 32-bit and big-endian cores are reported as not found.",
  "The Lisp heap is not walked: functions, symbols, packages and the SBCL version string inside the core are not recovered. The initial function is its tagged address.",
  "Compressed spaces are reported with the compression format observed at their data and are not decompressed.",
  "The core does not state its page size. It is inferred from the page-table entry and the core end; without it, space file offsets are null.",
  "The runtime image end is reported for PE only. The executable is not run.",
] as const;

type Source = {
  readonly size: number;
  readonly prefix: Buffer;
  readRange(offset: number, length: number): Promise<Buffer>;
};

type Artifact = SbclCoreReport["artifact"];

/** Portable reader for SBCL executables and cores, without executing them. */
export class SbclCoreProvider {
  readonly identity = SBCL_CORE_PROVIDER;
  readonly #resources = new ArtifactResourceScope();

  close(): Promise<void> {
    return closeArtifactResources(
      () => this.#resources.close(),
      SBCL_CORE_PROVIDER,
      OPERATION,
    );
  }

  async inspect(input: InspectSbclCoreInput, options?: ExecutionOptions) {
    let completed: SbclCoreReport | undefined;
    let observed:
      | { readonly sha256: string; readonly bytes: number }
      | undefined;
    try {
      return ok(
        await this.#resources.run(async () =>
          withStableArtifactHandle<SbclCoreReport>(
            input.path,
            MAX_INSPECT_SBCL_CORE_FILE_BYTES,
            {
              readBudget: maxFileBytesReadBudget(
                input.max_file_bytes,
                MAX_INSPECT_SBCL_CORE_FILE_BYTES,
              ),
              retainBytes: (size) => Math.min(size, HEADER_PREFIX_BYTES),
              signal: options?.signal,
              resourceScope: this.#resources,
              onIdentity: (identity) => {
                observed = identity;
              },
              onVerifiedResult: (value) => {
                completed = value;
              },
            },
            async (handle) =>
              sbclCoreSchema.parse(
                await inspectSource(
                  handle,
                  {
                    path: input.path,
                    sha256: handle.sha256,
                    bytes: handle.size,
                  },
                  input,
                  options?.signal,
                ),
              ),
          ),
        ),
      );
    } catch (cause) {
      return err(sbclCoreFailure(cause, input, observed, completed));
    }
  }
}

const inspectSource = async (
  source: Source,
  artifact: Artifact,
  input: InspectSbclCoreInput,
  signal: AbortSignal | undefined,
): Promise<SbclCoreReport> => {
  signal?.throwIfAborted();
  const startsWithCore = hasSbclCoreMagic(source.prefix);
  const runtime = startsWithCore
    ? undefined
    : await readRuntime(source, input, signal);

  const trailer = await readTrailer(source);
  let located:
    | { location: SbclCore["location"]; offset: number; end: number }
    | undefined;
  if (startsWithCore)
    located = {
      location: "file-start",
      offset: 0,
      end:
        trailer?.valid === true && trailer.start === 0
          ? trailer.offset
          : source.size,
    };
  else if (trailer?.valid === true)
    located = {
      location: "trailer",
      offset: trailer.start,
      end: trailer.offset,
    };
  else if (runtime?.container.format === "elf") {
    // search_for_elf_core asserts a single lisp.core section; a repeated
    // one names no core.
    const unique = uniqueKeyed(
      keyedBy(runtime.container.sections, (candidate) =>
        candidate.format === "elf" && candidate.file_backed
          ? candidate.name
          : null,
      ),
      SBCL_ELF_CORE_SECTION,
    );
    const section = unique.ok ? unique.value : undefined;
    if (
      section !== undefined &&
      section.size >= SBCL_CORE_WORD_BYTES &&
      hasSbclCoreMagic(
        await source.readRange(section.offset, SBCL_CORE_WORD_BYTES),
      )
    )
      located = {
        location: "elf-section",
        offset: section.offset,
        end: section.offset + section.size,
      };
  }

  const core =
    located === undefined ? undefined : await readCore(source, located, signal);
  const format: SbclCoreReport["format"] = startsWithCore
    ? "core"
    : (runtime?.format ?? "other");
  const partial = {
    artifact,
    format,
    architecture:
      runtime === undefined
        ? null
        : (binaryMetadataArchitecture(runtime.container.architecture) ?? null),
    image_end: runtime?.imageEnd ?? null,
    trailer:
      trailer === undefined
        ? null
        : {
            offset: trailer.offset,
            core_offset: hexWord(trailer.coreOffset),
            valid: trailer.valid,
          },
    core: core?.core ?? null,
  };
  return {
    ...partial,
    verdict: classifySbclCore(partial),
    coverage: core?.coverage ?? {
      header_bytes_examined: 0,
      header_complete: false,
      stop_reason: null,
    },
    limitations: [
      ...LIMITATIONS,
      ...(runtime?.container.section_names_limitation === undefined
        ? []
        : [runtime.container.section_names_limitation]),
    ],
  };
};

/** The runtime image's container, read only when the file has one. */
const readRuntime = async (
  source: Source,
  input: InspectSbclCoreInput,
  signal: AbortSignal | undefined,
): Promise<
  | {
      readonly format: "elf" | "pe" | "macho";
      readonly container: BinaryContainer;
      readonly imageEnd: number | null;
    }
  | undefined
> => {
  const pause = () => yieldArtifactRead(signal);
  if (hasDosMzMagic(source.prefix)) {
    const image = await readPeImageFromReader(source, "headers");
    const sections: readonly PeImageSection[] = image.sections;
    const imageEnd =
      source.size > PE_OFFSET_CEILING
        ? null
        : computePeOverlay(
            {
              sizeOfHeaders: image.pe_size_of_headers,
              sectionAlignment: image.pe_section_alignment,
              fileAlignment: image.pe_file_alignment,
              sections: sections.map((section, index) => ({
                index,
                name: section.name,
                pointerToRawData: section.raw_offset,
                sizeOfRawData: section.raw_size,
                characteristics: section.characteristics,
              })),
            },
            source.size,
            image.pe_data_directories[4],
          ).image_end;
    return { format: "pe", container: image, imageEnd };
  }
  const elf = hasElfMagic(source.prefix);
  // Universal Mach-O is not read: SBCL saves thin executables.
  if (!elf && readMachoHeaderPrefixFacts(source.prefix).format === null)
    return undefined;
  const container = await readBinaryContainerFromReader(
    source,
    OPERATION,
    pause,
    input.max_structure_bytes,
  );
  return {
    format: elf ? "elf" : "macho",
    container,
    imageEnd: null,
  };
};

/**
 * The trailer `save_to_filehandle` writes: the core start, then
 * `CORE_MAGIC`. The runtime accepts it only when the named offset also holds
 * `CORE_MAGIC`, since the last word could match by chance.
 */
const readTrailer = async (source: Source) => {
  if (source.size < SBCL_TRAILER_BYTES) return undefined;
  const offset = source.size - SBCL_TRAILER_BYTES;
  const coreOffset = readSbclTrailer(
    await source.readRange(offset, SBCL_TRAILER_BYTES),
  );
  if (coreOffset === undefined) return undefined;
  const start = Number(coreOffset);
  const valid =
    coreOffset <= BigInt(offset - SBCL_CORE_WORD_BYTES) &&
    hasSbclCoreMagic(await source.readRange(start, SBCL_CORE_WORD_BYTES));
  return { offset, coreOffset, start, valid };
};

const readCore = async (
  source: Source,
  located: { location: SbclCore["location"]; offset: number; end: number },
  signal: AbortSignal | undefined,
): Promise<{ core: SbclCore; coverage: SbclCoreReport["coverage"] }> => {
  const coreBytes = located.end - located.offset;
  const headerBytes =
    Math.floor(
      Math.min(coreBytes, SBCL_CORE_HEADER_CEILING_BYTES) /
        SBCL_CORE_WORD_BYTES,
    ) * SBCL_CORE_WORD_BYTES;
  const header = parseSbclCoreHeader(
    await source.readRange(located.offset, headerBytes),
    located.offset,
  );
  // Only the trailer bounds the core where the page table ends it.
  const pageBytes =
    located.location === "elf-section"
      ? null
      : inferSbclPageBytes(header, coreBytes);
  const spaces: SbclCore["spaces"][number][] = [];
  for (const space of resolveSbclSpaces(header, located.offset, pageBytes)) {
    signal?.throwIfAborted();
    const probe =
      space.file_offset === null ||
      !space.compressed ||
      space.file_offset + SBCL_COMPRESSION_PROBE_BYTES > located.end
        ? undefined
        : await source.readRange(
            space.file_offset,
            SBCL_COMPRESSION_PROBE_BYTES,
          );
    spaces.push({
      ...space,
      compression: !space.compressed
        ? "none"
        : probe === undefined
          ? null
          : sbclSpaceCompression(true, probe),
    });
  }
  const table = header.page_table;
  return {
    core: {
      location: located.location,
      offset: located.offset,
      bytes: coreBytes,
      word_bytes: SBCL_CORE_WORD_BYTES,
      byte_order: "little",
      build_id: header.build_id,
      build_id_hex: header.build_id_hex,
      gc_strategy: header.gc_strategy,
      runtime_options: header.runtime_options,
      page_bytes: pageBytes,
      spaces,
      initial_function: header.initial_function,
      page_table:
        table === null
          ? null
          : {
              entries: Number(table.entries),
              bytes: Number(table.bytes),
              file_offset:
                pageBytes === null
                  ? null
                  : located.offset + Number(table.data_page + 1n) * pageBytes,
            },
      entries: header.entries,
    },
    coverage: {
      header_bytes_examined: header.examined,
      header_complete: header.complete,
      stop_reason: header.stop_reason,
    },
  };
};

const sbclCoreFailure = (
  cause: unknown,
  input: InspectSbclCoreInput,
  observed?: { readonly sha256: string; readonly bytes: number },
  completed?: SbclCoreReport,
) => {
  const facts = artifactFilePrimaryFacts(cause);
  const reportedLimitContext = { max_file_bytes: input.max_file_bytes };
  const primary = classifyProviderFailure(
    facts.cause,
    offlineArtifactFailureDialect(facts, {
      providerId: SBCL_CORE_PROVIDER.id,
      operation: OPERATION,
      path: input.path,
      description: "SBCL executable, SBCL core, or ELF, PE or Mach-O image",
      fallbackMessage: "SBCL core inspection failed.",
      recognise: (failure) => {
        const readBudget = artifactReadBudgetConstraint(
          OPERATION,
          failure,
          reportedLimitContext,
        );
        if (readBudget !== undefined) return readBudget;
        if (failure instanceof ZstandardFrameAllowanceError)
          return projectZstandardFrameAllowance(OPERATION, failure);
        if (isNativeStructureFailure(failure))
          return nativeStructureConstraint(OPERATION, failure, input.path);
        return undefined;
      },
      fileSize: (failure) =>
        artifactFileCeilingConstraint(
          OPERATION,
          failure,
          {
            name: "The SBCL core whole-file ceiling",
            bytes: MAX_INSPECT_SBCL_CORE_FILE_BYTES,
          },
          reportedLimitContext,
        ),
    }),
  );
  // A report verified against the file identity survives finalization
  // failures (close errors, cancellation during close) as partial Evidence.
  if (completed !== undefined) primary.retainPartialObservation(completed);
  return projectStableArtifactFailure(
    cause,
    primary,
    input.path,
    SBCL_CORE_PROVIDER.id,
    OPERATION,
    observed,
  );
};
