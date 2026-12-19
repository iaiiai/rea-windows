import type { RetainedResourceScope } from "../ports/AnalysisProvider.js";
import { AnalysisError } from "../domain/analysisErrorBase.js";
import { AnalysisCancelledError } from "../domain/analysisErrorCore.js";
import { projectAnalysisError } from "../domain/analysisErrorProjection.js";
import { ArtifactResourceScope } from "../resources/index.js";
import { inspectWindowsGhidraProject } from "./GhidraProjectSnapshot.js";

export type WindowsGhidraProjectProbe =
  | { readonly ok: true; readonly path: string }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly remediation: string;
    };

export const probeWindowsGhidraProject = async (
  path: string,
  resourceOwner: RetainedResourceScope,
  signal?: AbortSignal,
): Promise<WindowsGhidraProjectProbe> => {
  const resources = new ArtifactResourceScope();
  try {
    await inspectWindowsGhidraProject(path, resources, signal);
    return { ok: true, path };
  } catch (cause: unknown) {
    if (
      !(cause instanceof AnalysisError) ||
      cause instanceof AnalysisCancelledError
    )
      throw cause;
    return {
      ok: false,
      reason: cause.message,
      remediation: projectAnalysisError(cause).remediation.action,
    };
  } finally {
    if (resources.hasPending)
      resourceOwner.retain(
        { close: () => resources.close(), cleanupResources: [path] },
        path,
      );
  }
};
