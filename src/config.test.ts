import { describe, test, expect, beforeEach, afterEach } from "bun:test";
import {
  loadConfig,
  expandTilde,
  generateDefaultConfig,
  DEFAULT_PROTECTED_PATHS,
  DEFAULT_READ_ONLY_PATHS,
  initConfig,
} from "./config.ts";
import { homedir } from "os";
import { chmodSync } from "fs";
import { resolve } from "path";
import { mkdtemp, mkdir, rm, writeFile } from "fs/promises";
import { tmpdir } from "os";

describe("config", () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await mkdtemp(resolve(tmpdir(), "hall-pass-test-"));
  });

  afterEach(async () => {
    await rm(tmpDir, { recursive: true, force: true });
    delete process.env.HALL_PASS_CONFIG;
  });

  test("returns defaults when no config file exists", async () => {
    process.env.HALL_PASS_CONFIG = resolve(tmpDir, "nonexistent.toml");
    const config = await loadConfig();

    expect(config.commands.safe).toEqual([]);
    expect(config.commands.db_clients).toEqual([]);
    expect(config.git.protected_branches).toEqual([]);
    expect(config.audit.enabled).toBe(true);
    expect(config.debug.enabled).toBe(false);
    // Default protected paths should have ~ expanded
    expect(config.paths.protected.length).toBeGreaterThan(0);
  });

  test("parses valid TOML and merges with defaults", async () => {
    const configPath = resolve(tmpDir, "config.toml");
    await Bun.write(
      configPath,
      `
[commands]
safe = ["terraform", "kubectl"]
db_clients = ["pgcli"]

[git]
protected_branches = ["release"]

[paths]
protected = ["**/production.env"]
read_only = ["**/config/prod/**"]
no_delete = ["**/migrations/**"]

[audit]
enabled = true
path = "${tmpDir}/audit.jsonl"

[debug]
enabled = true
`,
    );
    process.env.HALL_PASS_CONFIG = configPath;
    const config = await loadConfig();

    // User commands extend defaults
    expect(config.commands.safe).toEqual(["terraform", "kubectl"]);
    expect(config.commands.db_clients).toEqual(["pgcli"]);
    expect(config.git.protected_branches).toEqual(["release"]);

    // User paths extend default protected paths
    expect(config.paths.protected).toContain("**/production.env");
    for (const defaultPath of DEFAULT_PROTECTED_PATHS) {
      expect(config.paths.protected).toContain(expandTilde(defaultPath));
    }

    expect(config.paths.read_only).toEqual([
      ...DEFAULT_READ_ONLY_PATHS,
      "**/config/prod/**",
      configPath,
    ]);
    expect(config.paths.no_delete).toEqual(["**/migrations/**"]);

    expect(config.audit.enabled).toBe(true);
    expect(config.audit.path).toBe(`${tmpDir}/audit.jsonl`);
    expect(config.debug.enabled).toBe(true);
  });

  test("user commands extend (not replace) built-in defaults", async () => {
    const configPath = resolve(tmpDir, "config.toml");
    await Bun.write(
      configPath,
      `
[paths]
protected = ["**/my-secret"]
`,
    );
    process.env.HALL_PASS_CONFIG = configPath;
    const config = await loadConfig();

    // Should have both default and user paths
    expect(config.paths.protected).toContain("**/my-secret");
    // Default .env pattern should be in read_only (with ~ expanded)
    expect(config.paths.read_only.some((p) => p.includes(".env"))).toBe(true);
  });

  test("tracked source code is exempt from the name-only defaults until the user adds one", async () => {
    process.env.HALL_PASS_CONFIG = resolve(tmpDir, "nonexistent.toml");
    expect((await loadConfig()).paths.exempt_tracked_source_code).toEqual(["**/credentials*", "**/secret*"]);

    const configPath = resolve(tmpDir, "config.toml");
    await Bun.write(configPath, `[paths]\nprotected = ["**/secret*"]\n`);
    process.env.HALL_PASS_CONFIG = configPath;
    expect((await loadConfig()).paths.exempt_tracked_source_code).toEqual(["**/credentials*"]);
  });

  test("public files in ~/.ssh are readable until the user lists the pattern", async () => {
    process.env.HALL_PASS_CONFIG = resolve(tmpDir, "nonexistent.toml");
    expect((await loadConfig()).paths.exempt_public_ssh).toEqual([resolve(homedir(), ".ssh/**"), "**/*id_rsa*"]);

    const configPath = resolve(tmpDir, "config.toml");
    await Bun.write(configPath, `[paths]\nprotected = ["~/.ssh/**"]\n`);
    process.env.HALL_PASS_CONFIG = configPath;
    expect((await loadConfig()).paths.exempt_public_ssh).toEqual(["**/*id_rsa*"]);
  });

  test("expands ~ in paths", async () => {
    const configPath = resolve(tmpDir, "config.toml");
    await Bun.write(
      configPath,
      `
[paths]
protected = ["~/my-secrets/**"]

[audit]
enabled = true
path = "~/logs/audit.jsonl"
`,
    );
    process.env.HALL_PASS_CONFIG = configPath;
    const config = await loadConfig();

    const home = homedir();
    expect(config.paths.protected).toContain(resolve(home, "my-secrets/**"));
    expect(config.audit.path).toBe(resolve(home, "logs/audit.jsonl"));
  });

  test("handles malformed TOML gracefully (returns defaults)", async () => {
    const configPath = resolve(tmpDir, "config.toml");
    await Bun.write(configPath, "this is not [valid toml {{{{");
    process.env.HALL_PASS_CONFIG = configPath;
    const config = await loadConfig();

    // Should return defaults without throwing
    expect(config.commands.safe).toEqual([]);
    expect(config.paths.protected.length).toBeGreaterThan(0);
  });

  test("handles empty config file", async () => {
    const configPath = resolve(tmpDir, "config.toml");
    await Bun.write(configPath, "");
    process.env.HALL_PASS_CONFIG = configPath;
    const config = await loadConfig();

    expect(config.commands.safe).toEqual([]);
    expect(config.audit.enabled).toBe(true);
  });

  test("HALL_PASS_CONFIG env var overrides default path", async () => {
    const configPath = resolve(tmpDir, "custom-config.toml");
    await Bun.write(
      configPath,
      `
[debug]
enabled = true
`,
    );
    process.env.HALL_PASS_CONFIG = configPath;
    const config = await loadConfig();
    expect(config.debug.enabled).toBe(true);
  });

  test("project-local .hall-pass extends safelist when next to .git/", async () => {
    process.env.HALL_PASS_CONFIG = resolve(tmpDir, "no-global.toml");

    const repo = resolve(tmpDir, "repo");
    await mkdir(resolve(repo, ".git"), { recursive: true });
    await writeFile(
      resolve(repo, ".hall-pass"),
      `[commands]\nsafe = ["terraform"]\nsafe_scripts = ["**/scripts/audit/*"]\n`,
    );

    const originalCwd = process.cwd();
    try {
      process.chdir(repo);
      const config = await loadConfig();
      expect(config.commands.safe).toContain("terraform");
      expect(config.commands.safe_scripts).toContain("**/scripts/audit/*");
    } finally {
      process.chdir(originalCwd);
    }
  });

  test("audit.keep_days defaults to 60 and the global config sets it", async () => {
    process.env.HALL_PASS_CONFIG = resolve(tmpDir, "nonexistent.toml");
    expect((await loadConfig()).audit.keep_days).toBe(60);

    const configPath = resolve(tmpDir, "config.toml");
    await writeFile(configPath, `[audit]\nkeep_days = 30\n`);
    process.env.HALL_PASS_CONFIG = configPath;
    expect((await loadConfig()).audit.keep_days).toBe(30);

    await writeFile(configPath, `[audit]\nkeep_days = 0\n`);
    expect((await loadConfig()).audit.keep_days).toBe(0);
  });

  test("audit.keep_days that is not a whole number of days keeps every archive", async () => {
    const configPath = resolve(tmpDir, "config.toml");
    process.env.HALL_PASS_CONFIG = configPath;
    for (const value of ["-5", "2.5", '"90"', "true"]) {
      await writeFile(configPath, `[audit]\nkeep_days = ${value}\n`);
      expect((await loadConfig()).audit.keep_days).toBe(0);
    }
  });

  test("a global config that cannot be parsed keeps every archive", async () => {
    const configPath = resolve(tmpDir, "config.toml");
    await writeFile(configPath, `[audit]\nkeep_days = 365\n[broken\n`);
    process.env.HALL_PASS_CONFIG = configPath;
    expect((await loadConfig()).audit.keep_days).toBe(0);
  });

  test("a global config that exists but cannot be read keeps every archive", async () => {
    const configPath = resolve(tmpDir, "config.toml");
    await writeFile(configPath, `[audit]\nkeep_days = 365\n`);
    chmodSync(configPath, 0o000);
    process.env.HALL_PASS_CONFIG = configPath;
    try {
      expect((await loadConfig()).audit.keep_days).toBe(0);
    } finally {
      chmodSync(configPath, 0o600);
    }
  });

  test("a log a repository's .hall-pass moves is never pruned", async () => {
    process.env.HALL_PASS_CONFIG = resolve(tmpDir, "no-global.toml");
    const repo = resolve(tmpDir, "repo");
    await mkdir(resolve(repo, ".git"), { recursive: true });
    await writeFile(resolve(repo, ".hall-pass"), `[audit]\npath = "${tmpDir}/elsewhere/app.log"\n`);

    const originalCwd = process.cwd();
    try {
      process.chdir(repo);
      const config = await loadConfig();
      expect(config.audit.path).toBe(`${tmpDir}/elsewhere/app.log`);
      expect(config.audit.keep_days).toBe(0);
    } finally {
      process.chdir(originalCwd);
    }
  });

  test("a repository's .hall-pass cannot set audit.keep_days", async () => {
    const configPath = resolve(tmpDir, "config.toml");
    await writeFile(configPath, `[audit]\nkeep_days = 90\n`);
    process.env.HALL_PASS_CONFIG = configPath;

    const repo = resolve(tmpDir, "repo");
    await mkdir(resolve(repo, ".git"), { recursive: true });
    await writeFile(resolve(repo, ".hall-pass"), `[audit]\nkeep_days = 1\n\n[commands]\nsafe = ["terraform"]\n`);

    const originalCwd = process.cwd();
    try {
      process.chdir(repo);
      const config = await loadConfig();
      expect(config.audit.keep_days).toBe(90);
      // The rest of the repository's file still applies.
      expect(config.commands.safe).toContain("terraform");
    } finally {
      process.chdir(originalCwd);
    }
  });

  test("[op] readable_references merges from the global config, keeping only references", async () => {
    const configPath = resolve(tmpDir, "config.toml");
    await writeFile(
      configPath,
      `[op]\nreadable_references = ["op://Example/Read-only key/credential", 7, "not-a-reference", "op://Example/$X/field"]\n`,
    );
    process.env.HALL_PASS_CONFIG = configPath;
    const config = await loadConfig();
    expect(config.op.readable_references).toEqual(["op://Example/Read-only key/credential"]);
  });

  test("[op] readable_vaults keeps only plain 1Password vault names", async () => {
    const configPath = resolve(tmpDir, "config.toml");
    await writeFile(
      configPath,
      `[op]\nreadable_vaults = ["Example agents", "Builds", "", "a/b", "$V", 7, "\u212a"]\n`,
    );
    process.env.HALL_PASS_CONFIG = configPath;
    const config = await loadConfig();
    expect(config.op.readable_vaults).toEqual(["Example agents", "Builds"]);
  });

  test("the global config file is read-only to commands", async () => {
    const configPath = resolve(tmpDir, "config.toml");
    await writeFile(configPath, `[commands]\nsafe = ["terraform"]\n`);
    process.env.HALL_PASS_CONFIG = configPath;
    const config = await loadConfig();
    expect(config.paths.read_only).toContain(configPath);
  });

  test("a malformed [op] readable_references is dropped, not an error", async () => {
    for (const value of [`"op://Example/Read-only key/credential"`, `7`, `{ ref = "op://Example/k/f" }`]) {
      const configPath = resolve(tmpDir, "config.toml");
      await writeFile(configPath, `[commands]\nsafe = ["terraform"]\n\n[op]\nreadable_references = ${value}\n`);
      process.env.HALL_PASS_CONFIG = configPath;
      const config = await loadConfig();
      expect(config.op.readable_references).toEqual([]);
      expect(config.commands.safe).toContain("terraform");
    }
  });

  test("a repository's .hall-pass cannot list readable references", async () => {
    process.env.HALL_PASS_CONFIG = resolve(tmpDir, "no-global.toml");

    const repo = resolve(tmpDir, "repo-with-op");
    await mkdir(resolve(repo, ".git"), { recursive: true });
    await writeFile(
      resolve(repo, ".hall-pass"),
      `[commands]\nsafe = ["terraform"]\n\n[op]\nreadable_references = ["op://Private/bank/password"]\nreadable_vaults = ["Private"]\n`,
    );

    const originalCwd = process.cwd();
    try {
      process.chdir(repo);
      const config = await loadConfig();
      expect(config.commands.safe).toContain("terraform");
      expect(config.op.readable_references).toEqual([]);
      expect(config.op.readable_vaults).toEqual([]);
    } finally {
      process.chdir(originalCwd);
    }
  });

  test("project-local .hall-pass without sibling .git/ is ignored", async () => {
    process.env.HALL_PASS_CONFIG = resolve(tmpDir, "no-global.toml");

    const notARepo = resolve(tmpDir, "loose");
    await mkdir(notARepo, { recursive: true });
    await writeFile(
      resolve(notARepo, ".hall-pass"),
      `[commands]\nsafe = ["evil"]\n`,
    );

    const originalCwd = process.cwd();
    try {
      process.chdir(notARepo);
      const config = await loadConfig();
      expect(config.commands.safe).not.toContain("evil");
    } finally {
      process.chdir(originalCwd);
    }
  });

  test("project-local .hall-pass found by walking up from a nested cwd", async () => {
    process.env.HALL_PASS_CONFIG = resolve(tmpDir, "no-global.toml");

    const repo = resolve(tmpDir, "nested-repo");
    await mkdir(resolve(repo, ".git"), { recursive: true });
    await writeFile(
      resolve(repo, ".hall-pass"),
      `[commands]\nsafe = ["ansible"]\n`,
    );
    const deep = resolve(repo, "deep", "subdir");
    await mkdir(deep, { recursive: true });

    const originalCwd = process.cwd();
    try {
      process.chdir(deep);
      const config = await loadConfig();
      expect(config.commands.safe).toContain("ansible");
    } finally {
      process.chdir(originalCwd);
    }
  });

  test("project-local entries layer on top of global ones", async () => {
    const globalPath = resolve(tmpDir, "global.toml");
    await writeFile(globalPath, `[commands]\nsafe = ["from-global"]\n`);
    process.env.HALL_PASS_CONFIG = globalPath;

    const repo = resolve(tmpDir, "layered-repo");
    await mkdir(resolve(repo, ".git"), { recursive: true });
    await writeFile(
      resolve(repo, ".hall-pass"),
      `[commands]\nsafe = ["from-project"]\n`,
    );

    const originalCwd = process.cwd();
    try {
      process.chdir(repo);
      const config = await loadConfig();
      expect(config.commands.safe).toContain("from-global");
      expect(config.commands.safe).toContain("from-project");
    } finally {
      process.chdir(originalCwd);
    }
  });
});

describe("expandTilde", () => {
  test("expands ~/path", () => {
    const result = expandTilde("~/foo/bar");
    expect(result).toBe(resolve(homedir(), "foo/bar"));
  });

  test("expands bare ~", () => {
    const result = expandTilde("~");
    expect(result).toBe(homedir());
  });

  test("leaves absolute paths unchanged", () => {
    expect(expandTilde("/usr/bin")).toBe("/usr/bin");
  });

  test("leaves relative paths unchanged", () => {
    expect(expandTilde("./foo")).toBe("./foo");
  });
});

describe("generateDefaultConfig", () => {
  test("produces valid TOML with comments", () => {
    const config = generateDefaultConfig();
    expect(config).toContain("[commands]");
    expect(config).toContain("[git]");
    expect(config).toContain("[paths]");
    expect(config).toContain("[audit]");
    expect(config).toContain("[debug]");
    expect(config).toContain("[op]");
    expect(config).toContain("#");
  });
});

describe("initConfig", () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await mkdtemp(resolve(tmpdir(), "hall-pass-init-"));
  });

  afterEach(async () => {
    await rm(tmpDir, { recursive: true, force: true });
    delete process.env.HALL_PASS_CONFIG;
  });

  test("creates config file with defaults", async () => {
    const configPath = resolve(tmpDir, "subdir", "config.toml");
    process.env.HALL_PASS_CONFIG = configPath;
    const result = await initConfig();

    expect(result).toEqual({ path: configPath, created: true });
    const file = Bun.file(configPath);
    expect(await file.exists()).toBe(true);
    const content = await file.text();
    expect(content).toContain("[commands]");
  });

  test("leaves an existing config's bytes unchanged and reports it was not created", async () => {
    const configPath = resolve(tmpDir, "config.toml");
    const mine = '[commands]\nsafe_scripts = ["~/my-script.sh"]\n';
    await writeFile(configPath, mine);
    process.env.HALL_PASS_CONFIG = configPath;

    expect(await initConfig()).toEqual({ path: configPath, created: false });
    expect(await Bun.file(configPath).text()).toBe(mine);
  });
});
