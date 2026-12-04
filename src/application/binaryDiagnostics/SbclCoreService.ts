import { BinaryDiagnosticService } from "./BinaryDiagnosticService.js";
import type { ExecutionOptions } from "../../ports/AnalysisProvider.js";
import type { SbclCorePort } from "../../ports/binaryDiagnostics/SbclCorePort.js";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type { Evidence } from "../../domain/evidence.js";
import {
  inspectSbclCoreInputSchema,
  sbclCoreRanges,
  sbclCoreSchema,
  type SbclCoreReport,
} from "../../domain/native/sbclCore.js";
import { binaryMetadataArchitecture } from "../../domain/binaryMetadataArchitecture.js";
import type { Result } from "../../domain/result.js";
import { callerAnalysisParameters } from "../AnalysisInput.js";
import {
  executeArtifactInspection,
  reportAtPath,
} from "../ArtifactInspectionExecution.js";
import { observedFileEvidence } from "../observedFileEvidence.js";
import { artifactRangeLocation, insideArtifact } from "./artifactRange.js";

const OPERATION = "inspect_sbcl_core";

export class SbclCoreService extends BinaryDiagnosticService<SbclCorePort> {
  inspect(
    rawInput: unknown,
    options?: ExecutionOptions,
  ): Promise<Result<Evidence, AnalysisError>> {
    return executeArtifactInspection(
      {
        operation: OPERATION,
        inputSchema: inspectSbclCoreInputSchema,
        outputSchema: sbclCoreSchema,
        provider: this.provider,
        retainCompletedReport: true,
        invalidOutputMessage:
          "SBCL core provider returned malformed output or changed artifact identity.",
        validateReport: reportAtPath(validReport),
        buildEvidence: (value, identity, parameters) =>
          observedFileEvidence(
            value,
            identity,
            OPERATION,
            callerAnalysisParameters(rawInput)(parameters),
            sbclCoreRanges(value).map(artifactRangeLocation),
            subjectFacts(value),
          ),
      },
      rawInput,
      options,
    );
  }
}

const validReport = (report: SbclCoreReport): boolean =>
  sbclCoreRanges(report).every(insideArtifact(report.artifact.bytes));

const subjectFacts = (report: SbclCoreReport) => {
  const architecture =
    report.architecture === null
      ? undefined
      : binaryMetadataArchitecture(report.architecture);
  return {
    format:
      report.format === "macho"
        ? ("mach-o" as const)
        : report.format === "elf" || report.format === "pe"
          ? report.format
          : ("file" as const),
    ...(architecture === undefined ? {} : { architecture }),
  };
};
