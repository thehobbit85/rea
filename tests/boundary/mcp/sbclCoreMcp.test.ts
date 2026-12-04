import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect } from "vitest";
import { contractNamed } from "../../../src/cli/contractCliDescription.js";
import { BINARY_DIAGNOSTICS_TOOL_CONTRACTS } from "../../../src/contracts/native/binaryDiagnosticsToolContracts.js";
import { sbclCoreFixture } from "../../../src/domain/native/sbclCore.fixture.js";
import { createTestTempDirectory } from "../../fixtures/temporaryDirectory.js";
import { fileInspectionTest } from "../../support/mcp/fileInspection.js";

const sbclCoreContract = contractNamed(
  BINARY_DIAGNOSTICS_TOOL_CONTRACTS,
  "inspect_sbcl_core",
);

fileInspectionTest(
  "advertises inspect_sbcl_core and reads a standalone core",
  async ({ client }) => {
    const advertised = (await client.listTools()).tools.find(
      (tool) => tool.name === "inspect_sbcl_core",
    );
    expect(advertised?.annotations).toMatchObject({
      readOnlyHint: false,
      idempotentHint: true,
    });
    const root = await createTestTempDirectory("rea-sbcl-core-mcp-");
    const path = join(root, "sbcl.core");
    const fixture = sbclCoreFixture({ pageBytes: 4096, trailerCoreOffset: 0 });
    await writeFile(path, fixture.bytes);
    const response = await client.callTool({
      name: "inspect_sbcl_core",
      arguments: { path },
    });
    expect(response.isError, JSON.stringify(response.content)).not.toBe(true);
    const evidence = sbclCoreContract.outputSchema.parse(
      response.structuredContent,
    );
    expect(evidence.normalized_result.verdict).toMatchObject({
      status: "identified",
      kind: "core",
    });
    expect(evidence.parameters).toEqual({ path });
    const coreBytes = fixture.bytes.length - 16;
    // Trailer, the whole core, then each uncompressed space's pages.
    expect(evidence.locations).toEqual([
      { kind: "artifact-path", path },
      {
        kind: "file-offset-range",
        start: coreBytes,
        end: fixture.bytes.length,
      },
      { kind: "file-offset-range", start: 0, end: coreBytes },
      { kind: "file-offset-range", start: 4096, end: 8192 },
      { kind: "file-offset-range", start: 8192, end: 8192 + 18 * 4096 },
      {
        kind: "file-offset-range",
        start: 8192 + 18 * 4096,
        end: 8192 + 19 * 4096,
      },
    ]);
  },
);
