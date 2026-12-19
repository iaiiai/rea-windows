import { z } from "zod";

import { RuntimeControlUnavailableError } from "../domain/runtimeControlUnavailableError.js";
import {
  AnalysisCleanupLease,
  ArtifactReaderFailure,
  type ArtifactResourceScope,
} from "../resources/index.js";
import { errorMessage } from "../kernel/errorMessage.js";
import {
  requireWindowsNativeAuthority,
  windowsFileIdentitySchema,
  windowsHandleSchema,
} from "./WindowsNativeLoader.js";

const admittedFileSchema = windowsFileIdentitySchema.extend({
  handle: windowsHandleSchema,
});
const ownershipSchema = z.object({ owned: z.boolean() });
const nativeRefusalSchema = z.object({
  constraint: z.string().min(1),
  requestedPath: z.string(),
  win32Code: z.union([z.literal(32), z.literal(33), z.literal(50)]),
});

export interface WindowsSourceRefusal {
  readonly kind: "in_use" | "unsupported_path";
  readonly constraint: string;
  readonly path: string;
  readonly win32Code: number;
}

export const windowsSourceRefusal = (
  cause: unknown,
): WindowsSourceRefusal | undefined => {
  const parsed = nativeRefusalSchema.safeParse(cause);
  if (!(cause instanceof Error) || !parsed.success) return undefined;
  const { constraint, requestedPath, win32Code } = parsed.data;
  return {
    kind: win32Code === 50 ? "unsupported_path" : "in_use",
    constraint,
    path: requestedPath,
    win32Code,
  };
};

export class WindowsPathOwnershipUnavailableError extends RuntimeControlUnavailableError {
  readonly code = "windows-native-control-unavailable";
  readonly control = "config-path-ownership";

  constructor() {
    super(
      "The Windows native artifact cannot read file ownership, which this source checkout requires to admit an existing Ghidra project.",
      {
        remediationAction:
          "Matching package version alone is insufficient for a source checkout. Build the Windows native artifact from this exact source checkout using native/windows/README.md, or use the matching published release's source and artifact together. Repeating this request with the unchanged artifact will not succeed.",
      },
    );
    this.name = "WindowsPathOwnershipUnavailableError";
  }
}

export const windowsPathOwnedByCurrentUser = (path: string): boolean => {
  const authority = requireWindowsNativeAuthority();
  if (authority.inspection.configPathOwnership !== true)
    throw new WindowsPathOwnershipUnavailableError();
  return ownershipSchema.parse(
    authority.call("config_path_owner_is_current_user", [path]),
  ).owned;
};

export const withAdmittedWindowsFile = async <Value>(
  path: string,
  resources: ArtifactResourceScope,
  operation: () => Promise<Value>,
): Promise<Value> => {
  const authority = requireWindowsNativeAuthority();
  const { handle } = admittedFileSchema.parse(authority.call("open", [path]));
  const close = (): void => {
    authority.call("close", [handle]);
  };
  const outcome = await operation().then(
    (value) => ({ ok: true as const, value }),
    (cause: unknown) => ({ ok: false as const, cause }),
  );
  try {
    close();
  } catch (cause: unknown) {
    const lease = new AnalysisCleanupLease(async () => {
      close();
    }, [path]);
    resources.retain({ kind: "lease", resource: path, lease });
    throw ArtifactReaderFailure.withCleanup(
      outcome.ok ? cause : outcome.cause,
      { reason: errorMessage(cause), resources: [path] },
      undefined,
      [lease],
    );
  }
  if (!outcome.ok) throw outcome.cause;
  return outcome.value;
};
