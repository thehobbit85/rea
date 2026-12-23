const SEPARATOR = "/".charCodeAt(0);

export interface ArtifactPathNode<Value> {
  name: string;
  value: Value | undefined;
  children: Map<string, ArtifactPathNode<Value>> | undefined;
}

export interface ArtifactPathMatch<Value> {
  readonly node: ArtifactPathNode<Value> | undefined;
  readonly unmatchedFrom: number;
  readonly ancestors: readonly {
    readonly value: Value;
    readonly end: number;
  }[];
}

export class ArtifactPathTree<Value> {
  readonly root: ArtifactPathNode<Value> = {
    name: "",
    value: undefined,
    children: undefined,
  };

  match(path: string): ArtifactPathMatch<Value> {
    const ancestors: { value: Value; end: number }[] = [];
    let node = this.root;
    let start = 0;
    while (start <= path.length) {
      const child = node.children?.get(firstSegment(path, start));
      if (child === undefined)
        return { node: undefined, unmatchedFrom: start, ancestors };
      const shared = sharedNameLength(child.name, path, start);
      start += shared + 1;
      if (shared < child.name.length)
        return { node: undefined, unmatchedFrom: start, ancestors };
      if (start <= path.length && child.value !== undefined)
        ancestors.push({ value: child.value, end: start - 1 });
      node = child;
    }
    return { node, unmatchedFrom: start, ancestors };
  }

  insert(path: string): ArtifactPathNode<Value> {
    let node = this.root;
    let start = 0;
    while (start <= path.length) {
      const segment = firstSegment(path, start);
      const children = (node.children ??= new Map<
        string,
        ArtifactPathNode<Value>
      >());
      const child = children.get(segment);
      if (child === undefined) {
        const added = {
          name: path.slice(start),
          value: undefined,
          children: undefined,
        };
        children.set(segment, added);
        return added;
      }
      const shared = sharedNameLength(child.name, path, start);
      node = child;
      if (shared < child.name.length) {
        const rest = child.name.slice(shared + 1);
        node = {
          name: child.name.slice(0, shared),
          value: undefined,
          children: new Map([[firstSegment(rest, 0), child]]),
        };
        child.name = rest;
        children.set(segment, node);
      }
      start += shared + 1;
    }
    return node;
  }
}

export const countPathSegments = (path: string, start = 0): number => {
  if (start > path.length) return 0;
  let segments = 1;
  for (
    let slash = path.indexOf("/", start);
    slash >= 0;
    slash = path.indexOf("/", slash + 1)
  )
    segments++;
  return segments;
};

const firstSegment = (path: string, start: number): string => {
  const slash = path.indexOf("/", start);
  return path.slice(start, slash < 0 ? path.length : slash);
};

const sharedNameLength = (
  name: string,
  path: string,
  start: number,
): number => {
  if (
    path.startsWith(name, start) &&
    isSegmentEnd(unitAt(path, start + name.length))
  )
    return name.length;
  let shared = 0;
  for (let index = 0; ; index++) {
    const nameUnit = unitAt(name, index);
    const pathUnit = unitAt(path, start + index);
    if (isSegmentEnd(nameUnit) && isSegmentEnd(pathUnit)) shared = index;
    if (nameUnit !== pathUnit) return shared;
  }
};

const unitAt = (text: string, index: number): number | undefined =>
  index < text.length ? text.charCodeAt(index) : undefined;

const isSegmentEnd = (unit: number | undefined): boolean =>
  unit === undefined || unit === SEPARATOR;
