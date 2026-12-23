import { describe, expect, it } from "vitest";

import { ArtifactPathTree, countPathSegments } from "./ArtifactPathTree.js";

const treeOf = (paths: readonly string[]): ArtifactPathTree<string> => {
  const tree = new ArtifactPathTree<string>();
  for (const path of paths) tree.insert(path).value = path;
  return tree;
};

const countNodes = (tree: ArtifactPathTree<string>): number => {
  let nodes = 0;
  const pending = [tree.root];
  for (let node = pending.pop(); node !== undefined; node = pending.pop()) {
    nodes++;
    pending.push(...(node.children?.values() ?? []));
  }
  return nodes;
};

describe("artifact path tree", () => {
  it("keeps node counts proportional to paths, not to their depth", () => {
    const nested = "a/".repeat(10_000);
    const tree = treeOf(
      Array.from({ length: 50 }, (_, index) => `${String(index)}/${nested}f`),
    );
    expect(countNodes(tree)).toBe(51);
  });

  it.each([
    ["shorter path last", ["a/b/c/d", "a/b"]],
    ["shorter path first", ["a/b", "a/b/c/d"]],
    ["diverging paths", ["a/b/c", "a/b/d", "a/x"]],
    ["names sharing a prefix", ["a/bc/d", "a/b/d", "a/bcd"]],
    ["empty segments", ["a//b", "a/", "/a", ""]],
  ])("finds every stored path after inserting %s", (_, paths) => {
    const tree = treeOf(paths);
    for (const path of paths) {
      const match = tree.match(path);
      expect(match.node?.value).toBe(path);
      expect(match.unmatchedFrom).toBe(path.length + 1);
      expect(match.ancestors).toEqual(
        paths
          .filter((other) => path.startsWith(`${other}/`))
          .sort((left, right) => left.length - right.length)
          .map((value) => ({ value, end: value.length })),
      );
    }
  });

  it("distinguishes a recorded directory prefix from an unknown path", () => {
    const tree = treeOf(["a/b/c"]);
    expect(tree.match("a/b")).toMatchObject({
      node: undefined,
      unmatchedFrom: 4,
    });
    expect(tree.match("a/x/y")).toMatchObject({
      node: undefined,
      unmatchedFrom: 2,
    });
    expect(tree.match("a/bb")).toMatchObject({
      node: undefined,
      unmatchedFrom: 2,
    });
    expect(tree.match("z")).toMatchObject({
      node: undefined,
      unmatchedFrom: 0,
    });
  });
});

it("counts the segments left after an offset", () => {
  expect(countPathSegments("a/b/c")).toBe(3);
  expect(countPathSegments("a/b/c", 2)).toBe(2);
  expect(countPathSegments("a/b/c", 6)).toBe(0);
  expect(countPathSegments("")).toBe(1);
});
