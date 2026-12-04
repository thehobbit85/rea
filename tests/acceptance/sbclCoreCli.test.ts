import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect } from "vitest";
import { contractNamed } from "../../src/cli/contractCliDescription.js";
import { BINARY_DIAGNOSTICS_TOOL_CONTRACTS } from "../../src/contracts/native/binaryDiagnosticsToolContracts.js";
import { sbclExecutableFixture } from "../../src/domain/native/sbclCore.fixture.js";
import { elfImage } from "../../src/native/dwarf/DwarfUnits.fixture.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";
import { cliTest } from "../support/cli/cliFixture.js";

const sbclCoreContract = contractNamed(
  BINARY_DIAGNOSTICS_TOOL_CONTRACTS,
  "inspect_sbcl_core",
);

cliTest(
  "reads the core of an SBCL executable through the public CLI",
  async ({ cli }) => {
    const root = await createTestTempDirectory("rea-sbcl-core-cli-");
    const path = join(root, "program");
    const fixture = sbclExecutableFixture(elfImage({ type: 2, machine: 62 }), {
      buildId: "cli-host-build",
    });
    await writeFile(path, fixture.bytes);
    const result = await cli.run({
      arguments: ["inspect-sbcl-core", path, "--json"],
    });
    expect(result.exitCode, result.stderr).toBe(0);
    const evidence = sbclCoreContract.outputSchema.parse(result.json);
    expect(evidence.normalized_result).toMatchObject({
      format: "elf",
      verdict: { status: "identified", kind: "executable" },
      core: {
        location: "trailer",
        offset: fixture.coreOffset,
        build_id: "cli-host-build",
        page_bytes: 32_768,
      },
    });
    expect(evidence.parameters).toEqual({ path });
    expect(evidence.subject?.identity).toMatchObject({ format: "elf" });
  },
);

cliTest("reports not-found for an image without a core", async ({ cli }) => {
  const root = await createTestTempDirectory("rea-sbcl-core-cli-none-");
  await writeFile(join(root, "plain"), elfImage());
  const result = await cli.run({
    arguments: ["inspect-sbcl-core", "plain", "--json"],
    cwd: root,
  });
  expect(result.exitCode, result.stderr).toBe(0);
  const evidence = sbclCoreContract.outputSchema.parse(result.json);
  expect(evidence.normalized_result.verdict).toMatchObject({
    status: "not-found",
    kind: null,
  });
  expect(evidence.subject?.local_path).toBe(join(root, "plain"));
});
