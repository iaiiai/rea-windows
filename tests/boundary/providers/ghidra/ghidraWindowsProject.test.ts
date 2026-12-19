import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import {
  mkdir,
  readFile,
  readdir,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { projectAnalysisError } from "../../../../src/domain/analysisErrorProjection.js";
import { AnalysisError } from "../../../../src/domain/analysisErrorBase.js";
import {
  copyExistingGhidraProject,
  inspectWindowsGhidraProject,
  resolveGhidraProject,
} from "../../../../src/ghidra/GhidraProjectSnapshot.js";
import { ArtifactResourceScope } from "../../../../src/resources/ArtifactResourceScope.js";
import * as nativeLoader from "../../../../src/windows/WindowsNativeLoader.js";
import { WindowsPrivateRuntime } from "../../../../src/windows/WindowsPrivateRuntime.js";
import { createTestTempDirectory } from "../../../fixtures/temporaryDirectory.js";

let resources: ArtifactResourceScope;
beforeEach(() => {
  resources = new ArtifactResourceScope();
});
afterEach(async () => {
  vi.restoreAllMocks();
  await resources.close();
});

const CONTENTS = Buffer.alloc(256 * 1024 + 17, 0x41);
const fixture = async () => {
  const root = await createTestTempDirectory("rea-ghidra-windows-project-");
  const source = join(root, "source");
  await mkdir(join(source, "selected.rep", "idata"), { recursive: true });
  await writeFile(join(source, "selected.gpr"), "");
  await writeFile(join(source, "selected.rep", "project.prp"), "owner");
  await writeFile(join(source, "selected.rep", "idata", "db.gbf"), CONTENTS);
  return { root, source, marker: join(source, "selected.gpr") };
};
const resolveProject = (marker: string) =>
  resolveGhidraProject(
    { path: marker, programName: "target.exe" },
    { path: "target.exe" },
    resources,
    undefined,
    "win32",
  );
const copyProject = (
  project: Awaited<ReturnType<typeof resolveProject>>,
  runtimeRoot: string,
  signal?: AbortSignal,
) =>
  copyExistingGhidraProject(
    project.project_path,
    join(runtimeRoot, "project"),
    {
      projectName: project.project_name,
      expectedSha256: project.sha256,
      resources,
      platform: "win32",
      signal,
    },
  );
const sourceState = async (source: string) =>
  Promise.all(
    ["selected.gpr", "selected.rep/project.prp", "selected.rep/idata/db.gbf"]
      .map((path) => join(source, path))
      .map(async (path) => ({
        bytes: await readFile(path),
        mtimeMs: (await stat(path)).mtimeMs,
      })),
  );

const nativeRefusal = (constraint: string, path: string, win32Code: number) =>
  Object.assign(new Error(`${constraint}: ${path}`), {
    code: "ERR_REA_WINDOWS_NATIVE",
    constraint,
    requestedPath: path,
    win32Code,
  });

const simulatedAuthority = ({
  refuse = () => undefined,
  owned = () => true,
  ownershipControl = true,
}: {
  refuse?: (path: string) => Error | undefined;
  owned?: (path: string) => boolean;
  ownershipControl?: boolean;
} = {}) => {
  const open = new Set<object>();
  const calls: string[] = [];
  let runtimeRoot = "";
  const identity = (path: string, directory: boolean) => ({
    requestedPath: path,
    finalPath: path,
    filesystem: "NTFS",
    volumeSerial: "0123456789abcdef",
    fileId: "0123456789abcdef0123456789abcdef",
    size: 0,
    directory,
  });
  const call: nativeLoader.WindowsNativeAuthority["call"] = (
    operation,
    arguments_,
  ) => {
    calls.push(operation);
    const [first, second] = arguments_;
    switch (operation) {
      case "open": {
        const path = String(first);
        const refusal = refuse(path);
        if (refusal !== undefined) throw refusal;
        const handle = {};
        open.add(handle);
        return { ...identity(path, false), handle };
      }
      case "close":
        if (!open.delete(first as object)) throw new Error("unknown handle");
        return null;
      case "config_path_owner_is_current_user":
        return { owned: owned(String(first)) };
      case "runtime_create":
        runtimeRoot = join(String(first), `${String(second)}runtime`);
        mkdirSync(runtimeRoot);
        return {
          ...identity(runtimeRoot, true),
          path: runtimeRoot,
          handle: {},
          privateDacl: true,
        };
      case "runtime_mkdir":
        mkdirSync(join(runtimeRoot, String(second)));
        return null;
      case "runtime_write_transient":
        writeFileSync(
          join(runtimeRoot, String(second)),
          arguments_[2] as Buffer,
          { flag: "wx" },
        );
        return null;
      case "runtime_close":
        rmSync(runtimeRoot, { recursive: true });
        return null;
      default:
        throw new Error(`Unexpected native operation ${operation}`);
    }
  };
  vi.spyOn(nativeLoader, "requireWindowsNativeAuthority").mockReturnValue({
    call,
    inspection: {
      runtimeWriteTransient: true,
      ...(ownershipControl ? { configPathOwnership: true } : {}),
    } as nativeLoader.WindowsNativeAuthority["inspection"],
  });
  return { open, calls };
};

const createRuntime = (root: string): WindowsPrivateRuntime => {
  const runtime = WindowsPrivateRuntime.create(root, "rea-");
  runtime.mkdir("project");
  return runtime;
};

describe("Windows Ghidra project admission with simulated native controls", () => {
  it("creates every copied entry through the private runtime and releases every source", async () => {
    const native = simulatedAuthority();
    const { root, source, marker } = await fixture();
    const before = await sourceState(source);
    const project = await resolveProject(marker);
    const runtime = createRuntime(root);
    native.calls.length = 0;
    await copyProject(project, runtime.observation.path);
    expect(
      native.calls.filter((name) => name === "runtime_mkdir"),
    ).toHaveLength(2);
    expect(
      native.calls.filter((name) => name === "runtime_write_transient"),
    ).toHaveLength(3);
    expect(native.open.size).toBe(0);
    const copied = await readFile(
      join(
        runtime.observation.path,
        "project",
        "selected.rep",
        "idata",
        "db.gbf",
      ),
    );
    expect(copied.equals(CONTENTS)).toBe(true);
    expect(await sourceState(source)).toEqual(before);
    await runtime.close();
    expect(await readdir(root)).toEqual(["source"]);
  });

  it.each([
    {
      code: 50,
      constraint: "Reparse path component is unsupported (tag 1)",
      message: /not admitted on Windows.*Reparse path component/u,
      action: /junctions, symbolic links/u,
    },
    {
      code: 32,
      constraint: "Open Windows path component failed",
      message: /in use by another program/u,
      action: /close the project in Ghidra/u,
    },
  ])(
    "explains native refusal $code as a project selection problem",
    async ({ code, constraint, message, action }) => {
      const native = simulatedAuthority({
        refuse: (path) =>
          path.endsWith("db.gbf")
            ? nativeRefusal(constraint, path, code)
            : undefined,
      });
      const { marker } = await fixture();
      const failure = await resolveProject(marker).catch(
        (cause: unknown) => cause,
      );
      if (!(failure instanceof AnalysisError)) throw failure;
      expect(failure).toMatchObject({
        _tag: "ConfigurationError",
        message: expect.stringMatching(message),
        settings: [{ setting: "REA_GHIDRA_PROJECT_PATH" }],
        diagnostics: { win32_code: code },
      });
      expect(projectAnalysisError(failure).remediation.action).toMatch(action);
      expect(native.open.size).toBe(0);
    },
  );

  it.each(["selected.gpr", "selected.rep"])(
    "refuses a project whose %s belongs to another Windows user",
    async (entry) => {
      simulatedAuthority({ owned: (path) => !path.endsWith(entry) });
      const { marker } = await fixture();
      const refusal = {
        _tag: "ConfigurationError",
        message: expect.stringContaining(
          "not owned by the Windows user that runs REA",
        ),
        remediationAction: expect.stringContaining("Restore Project"),
      };
      await expect(resolveProject(marker)).rejects.toMatchObject(refusal);
      await expect(
        inspectWindowsGhidraProject(marker, resources),
      ).rejects.toMatchObject(refusal);
    },
  );

  it("refuses an addon that cannot report ownership", async () => {
    simulatedAuthority({ ownershipControl: false });
    const { marker } = await fixture();
    await expect(resolveProject(marker)).rejects.toMatchObject({
      cause: { name: "WindowsPathOwnershipUnavailableError" },
    });
  });

  it("refuses a project changed after its profile was committed and cleans the partial copy", async () => {
    const native = simulatedAuthority();
    const { root, source, marker } = await fixture();
    const project = await resolveProject(marker);
    await writeFile(join(source, "selected.rep", "project.prp"), "OWNER");
    const runtime = createRuntime(root);
    await expect(
      copyProject(project, runtime.observation.path),
    ).rejects.toMatchObject({ _tag: "AnalysisArtifactChangedError" });
    expect(native.open.size).toBe(0);
    await runtime.close();
    expect(await readdir(root)).toEqual(["source"]);
  });

  it("releases the admitted source when the copy is cancelled", async () => {
    const controller = new AbortController();
    const native = simulatedAuthority({
      refuse: (path) => {
        if (path.endsWith("db.gbf") && native.calls.includes("runtime_create"))
          controller.abort("stop");
        return undefined;
      },
    });
    const { root, marker } = await fixture();
    const project = await resolveProject(marker);
    const runtime = createRuntime(root);
    await expect(
      copyProject(project, runtime.observation.path, controller.signal),
    ).rejects.toMatchObject({ _tag: "AnalysisCancelledError", cause: "stop" });
    expect(native.open.size).toBe(0);
    await runtime.close();
    expect(await readdir(root)).toEqual(["source"]);
  });
});

const nativeAvailable =
  process.platform === "win32" &&
  nativeLoader.systemWindowsNativeAuthority().available;

describe.runIf(nativeAvailable)(
  "Windows Ghidra project admission with the packaged native addon",
  () => {
    it("copies into the protected runtime, keeps the source unchanged and removes the copy", async () => {
      const { root, source, marker } = await fixture();
      const before = await sourceState(source);
      await inspectWindowsGhidraProject(marker, resources);
      const project = await resolveProject(marker);
      const runtime = createRuntime(root);
      await copyProject(project, runtime.observation.path);
      expect(
        runtime.readFile("project\\selected.rep\\project.prp", 1_024),
      ).toBe("owner");
      expect(await sourceState(source)).toEqual(before);
      await writeFile(
        join(runtime.observation.path, "project", "selected.lock"),
        "engine file",
      );
      await runtime.close();
      expect(await readdir(root)).toEqual(["source"]);
    });

    it("refuses a junction inside the project and in its parent path", async () => {
      const { root, source, marker } = await fixture();
      await symlink(source, join(root, "alias"), "junction");
      await expect(
        resolveProject(join(root, "alias", "selected.gpr")),
      ).rejects.toMatchObject({
        _tag: "ConfigurationError",
        message: expect.stringContaining("Reparse path component"),
      });
      await symlink(
        dirname(source),
        join(source, "selected.rep", "escape"),
        "junction",
      );
      await expect(resolveProject(marker)).rejects.toMatchObject({
        _tag: "ConfigurationError",
        message: expect.stringContaining("symbolic link"),
      });
    });

    it("removes a partial copy after a changed project is refused", async () => {
      const { root, source, marker } = await fixture();
      const project = await resolveProject(marker);
      await writeFile(join(source, "selected.rep", "project.prp"), "OWNER");
      const runtime = createRuntime(root);
      await expect(
        copyProject(project, runtime.observation.path),
      ).rejects.toMatchObject({ _tag: "AnalysisArtifactChangedError" });
      await runtime.close();
      expect(await readdir(root)).toEqual(["source"]);
    });
  },
);
