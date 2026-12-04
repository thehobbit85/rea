import type {
  ExecutionOptions,
  ProviderIdentity,
} from "../AnalysisProvider.js";
import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import type {
  InspectSbclCoreInput,
  SbclCoreReport,
} from "../../domain/native/sbclCore.js";
import type { Result } from "../../domain/result.js";

export interface SbclCorePort {
  readonly identity: ProviderIdentity;
  close?(): Promise<void>;
  inspect(
    input: InspectSbclCoreInput,
    options?: ExecutionOptions,
  ): Promise<Result<SbclCoreReport, AnalysisError>>;
}
