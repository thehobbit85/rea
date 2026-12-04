import { SbclCoreService } from "../../application/binaryDiagnostics/SbclCoreService.js";
import { SbclCoreProvider } from "../../native/lisp/SbclCoreProvider.js";

/** Portable SBCL executable and core header reader with no engine or Lisp. */
export const createSbclCoreService = (): SbclCoreService =>
  new SbclCoreService(new SbclCoreProvider());
