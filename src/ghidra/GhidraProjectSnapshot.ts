import { AnalysisError } from "../domain/analysisErrorBase.js";
import { classifyProviderFailure } from "../providers/classifyProviderFailure.js";
import {
  copyGhidraRegularFile,
  updateGhidraRegularFileHash,
  ghidraFileDialect,
} from "./GhidraFileArtifacts.js";
import { HOST_PLATFORM } from "../platform/HostPlatform.js";
import type { BinaryTarget } from "../domain/binaryTargetTypes.js";
import { createHash } from "node:crypto";
import { lstat, mkdir, readdir, realpath } from "node:fs/promises";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
} from "node:path";
import { z } from "zod";
import {
  type ArtifactResourceScope,
  artifactFilePrimaryFacts,
  assertArtifactReadActive,
  bindArtifactFileCleanup,
  withArtifactRegularFile,
} from "../resources/index.js";
import { ConfigurationError } from "../domain/configurationErrors.js";
import { AnalysisArtifactChangedError } from "../domain/analysisErrorCore.js";
import { compareUnicodeCodePoints } from "../domain/unicodeCodePointOrder.js";
import type { JsonValue } from "../domain/jsonValue.js";
import type { GhidraProjectSelection } from "../config/ghidraExistingProject.js";
import {
  ghidraProgramNameSchema,
  ghidraProjectPathSchema,
} from "../config/ghidraExistingProject.js";
import { windowsPrivateRuntime } from "../windows/WindowsPrivateRuntime.js";
import {
  windowsPathOwnedByCurrentUser,
  windowsSourceRefusal,
  type WindowsSourceRefusal,
  withAdmittedWindowsFile,
} from "../windows/WindowsSourceAdmission.js";

const GHIDRA_PROJECT_PROFILE_MISMATCH =
  "Selected Ghidra project content no longer matches the profile committed by open_binary; when it changed is not established";

const projectFileOperation = async <Value>(
  path: string,
  operation: string,
  work: () => Promise<Value>,
): Promise<Value> => {
  try {
    return await work();
  } catch (cause: unknown) {
    if (cause instanceof AnalysisError) throw cause;
    const { cause: primary } = artifactFilePrimaryFacts(cause);
    const refusal = windowsSourceRefusal(primary);
    if (refusal !== undefined) {
      const failure = windowsProjectRefusal(refusal, cause);
      bindArtifactFileCleanup(cause, failure);
      throw failure;
    }
    throw classifyProviderFailure(
      cause,
      ghidraFileDialect(operation, { path }),
    );
  }
};

export const ghidraProjectCommitmentSchema = z.strictObject({
  configured_path: z.string().refine(isAbsolute),
  project_path: z.string().refine(isAbsolute),
  project_name: z
    .string()
    .min(1)
    .refine((name) => basename(name) === name),
  program_name: ghidraProgramNameSchema,
  sha256: z.string().regex(/^[a-f0-9]{64}$/u),
});
export type GhidraProjectCommitment = z.infer<
  typeof ghidraProjectCommitmentSchema
>;

const selectionFailure = (
  message: string,
  setting = "REA_GHIDRA_PROJECT_PATH",
  diagnostics?: Readonly<Record<string, JsonValue>>,
  details: {
    readonly cause?: unknown;
    readonly remediationAction?: string;
  } = {},
): ConfigurationError =>
  new ConfigurationError(message, {
    ...details,
    settings: [{ setting, constraint: message }],
    ...(diagnostics === undefined ? {} : { diagnostics }),
  });

const windowsProjectRefusal = (
  refusal: WindowsSourceRefusal,
  cause: unknown,
): ConfigurationError =>
  selectionFailure(
    refusal.kind === "in_use"
      ? `Existing Ghidra project is in use by another program: ${refusal.path}`
      : `Existing Ghidra project path is not admitted on Windows: ${refusal.constraint}: ${refusal.path}`,
    "REA_GHIDRA_PROJECT_PATH",
    { win32_code: refusal.win32Code, constraint: refusal.constraint },
    {
      cause,
      remediationAction:
        refusal.kind === "in_use"
          ? "Ask the person to close the project in Ghidra and any other program using its files, then open the target again. REA did not modify the project."
          : "Select a project on a local NTFS or ReFS drive whose full path and contents have no junctions, symbolic links or other reparse points, in the environment that starts REA, then restart REA. REA did not modify the project.",
    },
  );

const requireWindowsProjectOwner = (path: string): void => {
  if (windowsPathOwnedByCurrentUser(path)) return;
  throw selectionFailure(
    `Existing Ghidra project is not owned by the Windows user that runs REA: ${path}`,
    "REA_GHIDRA_PROJECT_PATH",
    undefined,
    {
      remediationAction:
        "Ask the person before changing the project. Run REA as the Windows user that owns the project, or have that owner archive it in Ghidra (File > Archive Current Project) and restore the archive as the user that runs REA (File > Restore Project). A project created from an elevated (administrator) window can belong to the Administrators group instead of the user; restoring it from an ordinary window gives the user ownership. Then set REA_GHIDRA_PROJECT_PATH to the restored .gpr and restart REA. REA did not modify the project.",
    },
  );
};

const admitProjectFile = <Value>(
  path: string,
  platform: NodeJS.Platform,
  resources: ArtifactResourceScope,
  operation: () => Promise<Value>,
): Promise<Value> =>
  platform === "win32"
    ? withAdmittedWindowsFile(path, resources, operation)
    : operation();
const entriesFor = (name: string) => [`${name}.gpr`, `${name}.rep`] as const;

const absentProjectEntry = (cause: unknown): undefined => {
  if (cause instanceof Error && "code" in cause && cause.code === "ENOENT")
    return undefined;
  throw cause;
};

const validateProject = async (
  root: string,
  name: string,
  platform: NodeJS.Platform,
): Promise<void> => {
  if (!(await lstat(root).catch(absentProjectEntry))?.isDirectory())
    throw selectionFailure(
      `Existing Ghidra project directory does not exist: ${root}`,
    );
  // Inspect both entries even when one is missing; a physical failure of the
  // other entry must not be mistaken for an invalid project selection.
  const [markerName, dataName] = entriesFor(name);
  const marker = await lstat(join(root, markerName)).catch(absentProjectEntry);
  const data = await lstat(join(root, dataName)).catch(absentProjectEntry);
  if (!marker?.isFile() || !data?.isDirectory())
    throw selectionFailure(
      `Existing Ghidra project requires a regular ${name}.gpr marker and ${name}.rep directory; restore saved .grez archives before selecting the project: ${root}`,
    );
  if (platform === "win32")
    for (const entry of entriesFor(name))
      requireWindowsProjectOwner(join(root, entry));
};

const visitProject = async (
  root: string,
  name: string,
  visit: (path: string, directory: boolean) => Promise<void>,
  signal?: AbortSignal,
): Promise<void> => {
  const walk = async (path: string): Promise<void> => {
    assertArtifactReadActive(signal);
    const metadata = await lstat(join(root, path));
    if (!metadata.isFile() && !metadata.isDirectory())
      throw selectionFailure(
        `Existing Ghidra project contains a symbolic link or non-regular entry: ${join(root, path)}`,
      );
    await visit(path, metadata.isDirectory());
    if (metadata.isDirectory())
      for (const child of (await readdir(join(root, path))).sort(
        compareUnicodeCodePoints,
      ))
        await walk(join(path, child));
  };
  for (const entry of entriesFor(name)) await walk(entry);
};

export const fingerprintGhidraProject = async (
  root: string,
  name: string,
  resources: ArtifactResourceScope,
  signal?: AbortSignal,
  platform: NodeJS.Platform = HOST_PLATFORM.platform,
): Promise<string> => {
  assertArtifactReadActive(signal);
  await validateProject(root, name, platform);
  const hash = createHash("sha256");
  const buffer = Buffer.allocUnsafe(64 * 1024);
  await visitProject(
    root,
    name,
    async (path, directory) => {
      hash.update(
        JSON.stringify([
          path.split(sep).join("/"),
          directory ? "directory" : "file",
        ]) + "\n",
      );
      if (directory) return;
      const file = join(root, path);
      await admitProjectFile(file, platform, resources, () =>
        withArtifactRegularFile(file, resources, signal, async (descriptor) => {
          hash.update(String(descriptor.initial.size) + "\n");
          await updateGhidraRegularFileHash(
            descriptor,
            file,
            hash,
            buffer,
            signal,
          );
        }),
      );
    },
    signal,
  );
  return hash.digest("hex");
};

const selectedProjectLocation = async (
  path: string,
  platform: NodeJS.Platform,
  resources: ArtifactResourceScope,
): Promise<{ readonly root: string; readonly name: string }> => {
  const marker = await lstat(path).catch(absentProjectEntry);
  if (marker === undefined)
    throw selectionFailure(
      `Existing Ghidra project marker does not exist: ${path}`,
      "REA_GHIDRA_PROJECT_PATH",
      { system_code: "ENOENT", syscall: "lstat" },
    );
  if (!marker.isFile())
    throw selectionFailure(
      `Existing Ghidra project marker must be a regular file: ${path}`,
    );
  return admitProjectFile(path, platform, resources, async () => ({
    root: await realpath(dirname(path)),
    name: basename(path, ".gpr"),
  }));
};

export const inspectWindowsGhidraProject = (
  path: string,
  resources: ArtifactResourceScope,
  signal?: AbortSignal,
): Promise<void> =>
  projectFileOperation(path, "doctor", async () => {
    const selected = ghidraProjectPathSchema.safeParse(path);
    if (!selected.success)
      throw selectionFailure(
        selected.error.issues.map(({ message }) => message).join("; "),
      );
    const { root, name } = await selectedProjectLocation(
      selected.data,
      "win32",
      resources,
    );
    await validateProject(root, name, "win32");
    await visitProject(
      root,
      name,
      async (entry, directory) => {
        if (!directory)
          await withAdmittedWindowsFile(join(root, entry), resources, () =>
            Promise.resolve(),
          );
      },
      signal,
    );
  });

export const resolveGhidraProject = async (
  selection: GhidraProjectSelection,
  target: Pick<BinaryTarget, "path">,
  resources: ArtifactResourceScope,
  signal?: AbortSignal,
  platform: NodeJS.Platform = HOST_PLATFORM.platform,
): Promise<GhidraProjectCommitment> => {
  return projectFileOperation(
    selection.path,
    "resolve_analysis_profile",
    async () => {
      assertArtifactReadActive(signal);
      const { root: projectPath, name: projectName } =
        await selectedProjectLocation(selection.path, platform, resources);
      const program = ghidraProgramNameSchema.safeParse(
        selection.programName ?? basename(target.path),
      );
      if (!program.success)
        throw selectionFailure(
          program.error.message,
          "REA_GHIDRA_PROGRAM_NAME",
        );
      const programName = program.data;
      return {
        configured_path: selection.path,
        project_path: projectPath,
        project_name: projectName,
        program_name: programName,
        sha256: await fingerprintGhidraProject(
          projectPath,
          projectName,
          resources,
          signal,
          platform,
        ),
      };
    },
  );
};

const pathsOverlap = (first: string, second: string): boolean => {
  const contains = (ancestor: string, descendant: string): boolean => {
    const rel = relative(ancestor, descendant);
    return (
      rel === "" ||
      (!isAbsolute(rel) &&
        rel !== ".." &&
        !rel.startsWith(`..${HOST_PLATFORM.platform === "win32" ? "\\" : "/"}`))
    );
  };
  return contains(first, second) || contains(second, first);
};

const COPY_BUFFER_BYTES = 256 * 1024;

export const copyExistingGhidraProject = async (
  sourcePath: string,
  destinationRoot: string,
  {
    signal,
    projectName,
    expectedSha256,
    resources,
    platform = HOST_PLATFORM.platform,
  }: {
    readonly signal?: AbortSignal | undefined;
    readonly projectName: string;
    readonly expectedSha256: string;
    readonly resources: ArtifactResourceScope;
    readonly platform?: NodeJS.Platform;
  },
): Promise<void> => {
  return projectFileOperation(sourcePath, "open_binary", async () => {
    assertArtifactReadActive(signal);
    const source = await realpath(sourcePath).catch(absentProjectEntry);
    const runtime =
      (await realpath(dirname(destinationRoot)).catch(absentProjectEntry)) ??
      resolve(dirname(destinationRoot));
    if (
      source !== undefined &&
      entriesFor(projectName).some((entry) =>
        pathsOverlap(join(source, entry), runtime),
      )
    )
      throw selectionFailure(
        `Existing Ghidra project directory overlaps the REA runtime directory; select a project outside the runtime: ${sourcePath}`,
      );
    if (source === undefined)
      throw selectionFailure(
        `Existing Ghidra project directory does not exist: ${sourcePath}`,
      );
    await validateProject(source, projectName, platform);
    const windowsRuntime =
      platform === "win32"
        ? windowsPrivateRuntime(dirname(destinationRoot))
        : undefined;
    const hash = createHash("sha256");
    const buffer = Buffer.allocUnsafe(COPY_BUFFER_BYTES);
    await visitProject(
      source,
      projectName,
      async (path, directory) => {
        hash.update(
          JSON.stringify([
            path.split(sep).join("/"),
            directory ? "directory" : "file",
          ]) + "\n",
        );
        const destination = join(destinationRoot, path);
        const runtimePath = join(basename(destinationRoot), path);
        if (directory) {
          if (windowsRuntime === undefined)
            await mkdir(destination, { mode: 0o700 });
          else windowsRuntime.mkdir(runtimePath);
        } else {
          const file = join(source, path);
          await admitProjectFile(file, platform, resources, () => {
            windowsRuntime?.writeTransientFile(runtimePath, "");
            return copyGhidraRegularFile(file, destination, resources, {
              signal,
              buffer,
              hash,
              destination: windowsRuntime === undefined ? "create" : "prepared",
              onOpenedSource: (initialSize) => {
                hash.update(`${String(initialSize)}\n`);
              },
            });
          });
        }
        assertArtifactReadActive(signal);
      },
      signal,
    );
    if (hash.digest("hex") !== expectedSha256)
      throw new AnalysisArtifactChangedError(
        "open_binary",
        sourcePath,
        GHIDRA_PROJECT_PROFILE_MISMATCH,
      );
  });
};
