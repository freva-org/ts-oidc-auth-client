/**
 * Push the release tag `v<version>` for a version that is on npm.
 *
 * Every lookup distinguishes an authoritative answer from a failed lookup:
 * failures are retried and then fail the job, never read as "nothing to do".
 * The tag is pushed only at the commit npm records as published (`gitHead`).
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export class ReleaseTagError extends Error {}

/** Run a lookup, retrying failures; `undefined` from `run` means "failed". */
async function lookup(what, run, { attempts = 3, sleep }) {
  for (let i = 1; i <= attempts; i++) {
    const result = run();
    if (result !== undefined) return result;
    if (i < attempts) await sleep(1000 * 2 ** (i - 1));
  }
  throw new ReleaseTagError(`${what} failed ${attempts} times; the tag was not verified.`);
}

/**
 * @param {object} o
 * @param {string} o.name
 * @param {string} o.version
 * @param {(spec: string) => {status: number, stdout: string}} o.npmView
 * @param {(args: string[]) => {status: number, stdout: string}} o.git
 * @returns {Promise<"not-published" | "published-elsewhere" | "already-tagged" | "pushed">}
 */
export async function pushReleaseTag({ name, version, npmView, git, log = () => {}, sleep }) {
  sleep ??= (ms) => new Promise((r) => setTimeout(r, ms));
  const tag = `v${version}`;
  const spec = `${name}@${version}`;

  const published = await lookup(
    `npm view ${spec}`,
    () => {
      const r = npmView(spec);
      let json = null;
      try {
        json = JSON.parse(r.stdout || "null");
      } catch {
        return undefined;
      }
      if (r.status === 0 && json?.version === version) return { gitHead: json.gitHead ?? null };
      if (json?.error?.code === "E404") return { absent: true };
      return undefined;
    },
    { sleep },
  );
  if (published.absent) {
    log(`${spec} is not on npm; nothing to tag.`);
    return "not-published";
  }
  const head = published.gitHead;
  if (!head) {
    throw new ReleaseTagError(
      `npm does not record the commit ${spec} was published from. Tag it by hand once ` +
        `you know the commit: git tag ${tag} <commit> && git push origin ${tag}`,
    );
  }
  if (git(["cat-file", "-e", `${head}^{commit}`]).status !== 0) {
    log(`${spec} was published from ${head}, which is not in this repository; nothing to tag.`);
    return "published-elsewhere";
  }

  const remote = await lookup(
    "git ls-remote",
    () => {
      const r = git(["ls-remote", "origin", `refs/tags/${tag}`, `refs/tags/${tag}^{}`]);
      if (r.status !== 0) return undefined;
      const lines = r.stdout.split("\n").filter(Boolean);
      const peeled = lines.find((l) => l.endsWith("^{}")) ?? lines[0];
      return { target: peeled ? peeled.split(/\s+/)[0] : null };
    },
    { sleep },
  );
  if (remote.target) {
    if (remote.target !== head) {
      throw new ReleaseTagError(
        `${tag} points at ${remote.target}, but ${spec} was published from ${head}.`,
      );
    }
    log(`${tag} already points at ${head}.`);
    return "already-tagged";
  }

  git(["tag", tag, head]);
  const local = git(["rev-parse", `${tag}^{commit}`]);
  if (local.status !== 0 || local.stdout.trim() !== head) {
    throw new ReleaseTagError(`The local ${tag} does not point at the published commit ${head}.`);
  }
  await lookup(
    `git push ${tag}`,
    () => (git(["push", "origin", `refs/tags/${tag}`]).status === 0 ? true : undefined),
    { sleep },
  );
  log(`Pushed ${tag} at ${head}.`);
  return "pushed";
}

const run = (cmd, args) => {
  const r = spawnSync(cmd, args, { encoding: "utf8" });
  return { status: r.status ?? 1, stdout: r.stdout ?? "" };
};

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const pkg = JSON.parse(readFileSync("package.json", "utf8"));
  pushReleaseTag({
    name: pkg.name,
    version: pkg.version,
    npmView: (spec) => run("npm", ["view", spec, "version", "gitHead", "--json"]),
    git: (args) => run("git", args),
    log: (m) => console.log(m),
  }).catch((e) => {
    console.error(`::error::${e.message}`);
    process.exit(1);
  });
}
