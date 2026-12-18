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

/** Comparable form of a repository URL: `github.com/owner/repo`. */
export function repositoryKey(url) {
  if (typeof url !== "string" || url === "") return null;
  return url
    .trim()
    .replace(/^git\+/, "")
    .replace(/^git@([^:]+):/, "https://$1/")
    .replace(/^ssh:\/\/git@/, "https://")
    .replace(/^[a-z]+:\/\//, "")
    .replace(/\.git$/, "")
    .replace(/\/+$/, "")
    .toLowerCase();
}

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
export async function pushReleaseTag({
  name,
  version,
  repository,
  npmView,
  git,
  log = () => {},
  sleep,
  expectPublished = true,
}) {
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
      if (r.status === 0 && json?.version === version) {
        const repo = json.repository;
        return {
          gitHead: json.gitHead ?? null,
          repository: typeof repo === "string" ? repo : (repo?.url ?? null),
        };
      }
      // After a publish the registry can lag: keep asking, then fail.
      if (json?.error?.code === "E404") return expectPublished ? undefined : { absent: true };
      return undefined;
    },
    { sleep, attempts: expectPublished ? 6 : 3 },
  );
  if (published.absent) {
    log(`${spec} is not on npm; nothing to tag.`);
    return "not-published";
  }
  // Only npm's own record of another repository makes a release someone else's.
  const from = repositoryKey(published.repository);
  // MUTATION ANCHOR: published-elsewhere needs npm's record of another repository.
  if (from !== null && repositoryKey(repository) !== null && from !== repositoryKey(repository)) {
    log(`${spec} was published from ${published.repository}; nothing to tag here.`);
    return "published-elsewhere";
  }
  const head = published.gitHead;
  if (!head) {
    throw new ReleaseTagError(
      `npm does not record the commit ${spec} was published from. Tag it by hand once ` +
        `you know the commit: git tag ${tag} <commit> && git push origin ${tag}`,
    );
  }
  if (git(["cat-file", "-e", `${head}^{commit}`]).status !== 0) {
    throw new ReleaseTagError(
      `${spec} was published from ${head}, which cannot be found in this checkout. ` +
        "Fetch the full history (fetch-depth: 0) and run the release again.",
    );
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
    repository: typeof pkg.repository === "string" ? pkg.repository : pkg.repository?.url,
    expectPublished: !process.argv.includes("--allow-unpublished"),
    npmView: (spec) => run("npm", ["view", spec, "version", "gitHead", "repository", "--json"]),
    git: (args) => run("git", args),
    log: (m) => console.log(m),
  }).catch((e) => {
    console.error(`::error::${e.message}`);
    process.exit(1);
  });
}
