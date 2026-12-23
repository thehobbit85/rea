import { appendToMapList } from "../domain/appendToMapList.js";

import { logicalPathNfc } from "../domain/artifactIdentity.js";
import { Budget } from "../domain/budget.js";
import { quotedExcerpt } from "../domain/excerpt.js";
import { compareUnicodeCodePoints } from "../domain/unicodeCodePointOrder.js";
import {
  ArtifactPathTree,
  countPathSegments,
  type ArtifactPathNode,
} from "./ArtifactPathTree.js";
import { ArtifactReaderFailure, type ArtifactEntry } from "./ArtifactReader.js";
import { artifactReaderLimitFailure } from "./ArtifactReaderLimits.js";

const ABSOLUTE_DRIVE_PATH = /^[A-Za-z]:[\\/]/u;

const NONCANONICAL_ARTIFACT_SEGMENT = /(?:^|\/)\.{0,2}(?:\/|$)/u;

const PATH_DIAGNOSTIC_CODE_UNITS = 128;
const pathDiagnostic = (path: string): string =>
  quotedExcerpt(path, PATH_DIAGNOSTIC_CODE_UNITS);

type DestinationEntryKind = Exclude<ArtifactEntry["kind"], "metadata">;

export const hasDestinationPath = (
  kind: ArtifactEntry["kind"],
): kind is DestinationEntryKind => kind !== "metadata";

const ENGLISH_UNICODE_CASE_NOTE =
  "This comparison is not a filesystem observation.";

export const ENGLISH_UNICODE_CASE_INVENTORY_LIMITATION = `Logical archive names collide under English (en-US) Unicode case folding; a case-insensitive destination cannot store both spellings. ${ENGLISH_UNICODE_CASE_NOTE}`;

export class DestinationCaseCollisionFailure extends ArtifactReaderFailure {
  constructor(
    readonly requestedPath: string,
    readonly existingPath: string,
    options?: ErrorOptions,
  ) {
    super(
      "path",
      `Destination filesystem cannot store both ${requestedPath} and ${existingPath}; inventory retains both logical names.`,
      options,
    );
    this.name = "DestinationCaseCollisionFailure";
  }
}

export class DestinationPathUnrepresentableFailure extends ArtifactReaderFailure {
  constructor(
    readonly requestedPath: string,
    options: ErrorOptions,
    explanation?: string,
  ) {
    super(
      "path",
      `Destination filesystem cannot represent ${pathDiagnostic(requestedPath)}.${explanation === undefined ? "" : ` ${explanation}`}`,
      options,
    );
    this.name = "DestinationPathUnrepresentableFailure";
  }
}

export const withoutCurrentDirectoryPrefix = (name: string): string =>
  name.replace(/^(?:\.\/)+/u, "");

export const currentDirectoryPrefixLimitation = (
  format: "ZIP" | "tar",
  members: number,
): string =>
  `${String(members)} ${format} member name(s) have a leading current-directory prefix (./) omitted from their logical paths; each occurrence's source_path keeps the recorded name.`;

export const absoluteArtifactPathBasename = (
  input: string,
): string | undefined => {
  if (ABSOLUTE_DRIVE_PATH.test(input)) return input.split(/[\\/]/u).at(-1);
  if (input.startsWith("/")) return input.slice(input.lastIndexOf("/") + 1);
  return undefined;
};

export const normalizeArtifactPath = (input: string): string => {
  if (input.includes("\0") || absoluteArtifactPathBasename(input) !== undefined)
    throw new ArtifactReaderFailure(
      "path",
      `Artifact path is absolute or unsafe: ${pathDiagnostic(input)}`,
    );
  const normalized = logicalPathNfc(input).replace(/\/+$/u, "");
  if (NONCANONICAL_ARTIFACT_SEGMENT.test(normalized))
    throw new ArtifactReaderFailure(
      "path",
      `Artifact path is not normalized: ${pathDiagnostic(input)}`,
    );
  return normalized;
};

export class ArtifactPathRegistry {
  readonly #tree = new ArtifactPathTree<RegisteredPath>();
  readonly #nodes: Budget | undefined;

  constructor(
    private readonly budget?: {
      readonly group: "bun" | "dotnet_bundle" | "deno";
      readonly maxParts: number;
      readonly maxNodes: number;
    },
  ) {
    this.#nodes = budget && new Budget(budget.maxNodes);
  }

  add(path: string, kind: ArtifactEntry["kind"]): void {
    if (!hasDestinationPath(kind)) return;
    this.#visit(path, kind);
  }

  reservePath(path: string): void {
    this.#visit(path);
  }

  conflicts(path: string): boolean {
    const { node, unmatchedFrom, ancestors } = this.#tree.match(path);
    return (
      ancestors.some(
        ({ value }) => value.occupied && value.kind !== "directory",
      ) ||
      node !== undefined ||
      unmatchedFrom > path.length
    );
  }

  #visit(path: string, kind?: DestinationEntryKind): void {
    const budget = this.budget;
    if (budget !== undefined && countPathSegments(path) > budget.maxParts)
      throw artifactReaderLimitFailure(
        `artifact_limits.${budget.group}.path_parts`,
        budget.maxParts,
        "count",
      );
    const { node, unmatchedFrom, ancestors } = this.#tree.match(path);
    const addedNodes =
      budget === undefined ? 0 : countPathSegments(path, unmatchedFrom);
    if (budget !== undefined && addedNodes > this.#nodes!.remaining)
      throw artifactReaderLimitFailure(
        `artifact_limits.${budget.group}.path_nodes`,
        budget.maxNodes,
        "count",
      );
    if (kind !== undefined) {
      if (
        ancestors.some(
          ({ value }) => value.kind !== undefined && value.kind !== "directory",
        )
      )
        throw new ArtifactReaderFailure(
          "path",
          `Artifact prefix conflict: ${pathDiagnostic(path)}`,
        );
      const existingKind = node?.value?.kind;
      if (existingKind !== undefined && existingKind !== kind)
        throw new ArtifactReaderFailure(
          "path",
          `Artifact path collision: ${pathDiagnostic(path)}`,
        );
      const hasMembers =
        node === undefined
          ? unmatchedFrom > path.length
          : node.children !== undefined;
      if (kind !== "directory" && hasMembers)
        throw new ArtifactReaderFailure(
          "path",
          `Artifact prefix conflict: ${pathDiagnostic(path)}`,
        );
    }
    const registered = node ?? this.#tree.insert(path);
    this.#nodes?.tryCharge(addedNodes);
    registered.value = {
      kind: kind ?? registered.value?.kind,
      occupied: kind !== "directory",
    };
  }
}

interface RegisteredPath {
  readonly kind: DestinationEntryKind | undefined;
  readonly occupied: boolean;
}

const englishCaseFold = (part: string): string =>
  part.toLocaleLowerCase("en-US");

export const annotateEnglishUnicodeCaseCollisions = (
  occurrences: readonly {
    readonly entry_kind: ArtifactEntry["kind"];
    readonly logical_path: string;
    limitations: string[];
  }[],
): string | undefined => {
  const destinations = occurrences.filter(({ entry_kind }) =>
    hasDestinationPath(entry_kind),
  );
  const collisions = englishUnicodeCaseCollisions(
    destinations.map(({ logical_path }) => logical_path),
  );
  if (collisions.size === 0) return undefined;
  for (const occurrence of destinations)
    for (const collision of collisions.get(occurrence.logical_path) ?? [])
      occurrence.limitations.push(
        caseCollisionLimitation(occurrence.logical_path, collision),
      );
  return ENGLISH_UNICODE_CASE_INVENTORY_LIMITATION;
};

interface CaseCollision {
  readonly prefix: string;
  readonly other: string;
  readonly additional: number;
}

const caseCollisionLimitation = (
  path: string,
  { prefix, other, additional }: CaseCollision,
): string => {
  const others =
    additional === 0
      ? other
      : `${other} and ${String(additional)} other spelling${additional === 1 ? "" : "s"}`;
  const subject =
    prefix === path
      ? `Logical path ${path} collides`
      : `Logical path ${path} is under ${prefix}, which collides`;
  return `${subject} under English (en-US) Unicode case folding with ${others}; a case-insensitive destination cannot store both. ${ENGLISH_UNICODE_CASE_NOTE}`;
};

export const destinationCaseCollision = (
  requestedPath: string,
  existingNames: readonly string[],
  options?: ErrorOptions,
): DestinationCaseCollisionFailure | undefined => {
  const slash = requestedPath.lastIndexOf("/");
  const segment = slash < 0 ? requestedPath : requestedPath.slice(slash + 1);
  if (existingNames.includes(segment)) return undefined;
  const folded = englishCaseFold(segment);
  const existing = existingNames
    .filter((name) => englishCaseFold(name) === folded)
    .sort(compareUnicodeCodePoints)[0];
  if (existing === undefined) return undefined;
  const parent = slash < 0 ? "" : requestedPath.slice(0, slash + 1);
  return new DestinationCaseCollisionFailure(
    requestedPath,
    `${parent}${existing}`,
    options,
  );
};

const englishUnicodeCaseCollisions = (
  paths: readonly string[],
): ReadonlyMap<string, readonly CaseCollision[]> => {
  const tree = new ArtifactPathTree<string>();
  for (const path of paths)
    if (path.length > 0 && path !== ".") tree.insert(path).value = path;
  const collisions = new Map<string, readonly CaseCollision[]>();
  const pending: {
    readonly node: ArtifactPathNode<string>;
    readonly prefix: string | undefined;
    readonly chain: CollisionChain | undefined;
  }[] = [{ node: tree.root, prefix: undefined, chain: undefined }];
  for (let item = pending.pop(); item !== undefined; item = pending.pop()) {
    const { node, prefix, chain } = item;
    if (chain !== undefined && node.value !== undefined)
      collisions.set(node.value, collisionsAlong(chain));
    const children = node.children;
    if (children === undefined) continue;
    const spellingsByFold = new Map<string, string[]>();
    for (const spelling of children.keys())
      appendToMapList(spellingsByFold, englishCaseFold(spelling), spelling);
    for (const spellings of spellingsByFold.values()) {
      if (spellings.length > 1) spellings.sort(compareUnicodeCodePoints);
      for (const [index, spelling] of spellings.entries()) {
        const child = children.get(spelling)!;
        const other = spellings[index === 0 ? 1 : 0];
        if (
          child.children === undefined &&
          chain === undefined &&
          other === undefined
        )
          continue;
        const inDirectory = (name: string): string =>
          prefix === undefined ? name : `${prefix}/${name}`;
        pending.push({
          node: child,
          prefix: inDirectory(child.name),
          chain:
            other === undefined
              ? chain
              : {
                  collision: {
                    prefix: inDirectory(spelling),
                    other: inDirectory(other),
                    additional: spellings.length - 2,
                  },
                  parent: chain,
                },
        });
      }
    }
  }
  return collisions;
};

interface CollisionChain {
  readonly collision: CaseCollision;
  readonly parent: CollisionChain | undefined;
}

const collisionsAlong = (chain: CollisionChain): CaseCollision[] => {
  const collisions: CaseCollision[] = [];
  let link: CollisionChain | undefined = chain;
  while (link !== undefined) {
    collisions.push(link.collision);
    link = link.parent;
  }
  return collisions.reverse();
};
