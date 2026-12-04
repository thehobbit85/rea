import { SbclCoreService } from "../../application/binaryDiagnostics/SbclCoreService.js";
import { SbclCoreProvider } from "../../native/lisp/SbclCoreProvider.js";

export const createSbclCoreService = (): SbclCoreService =>
  new SbclCoreService(new SbclCoreProvider());
