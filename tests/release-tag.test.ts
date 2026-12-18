// @vitest-environment node
import { describe, expect, it } from "vitest";
import { pushReleaseTag, ReleaseTagError } from "../scripts/push-release-tag.mjs";

const HEAD = "1111111111111111111111111111111111111111";
const OTHER = "2222222222222222222222222222222222222222";
const THIS_REPO = "git+https://github.com/freva-org/ts-oidc-auth-client.git";
const found = (gitHead: string | null = HEAD, repository: string = THIS_REPO) => ({
  status: 0,
  stdout: JSON.stringify({
    version: "1.2.3",
    repository: { type: "git", url: repository },
    ...(gitHead ? { gitHead } : {}),
  }),
});
const absent = { status: 1, stdout: JSON.stringify({ error: { code: "E404" } }) };
const offline = { status: 1, stdout: JSON.stringify({ error: { code: "ECONNREFUSED" } }) };

function fakeGit(
  o: { remoteTarget?: string | null; lsRemoteFails?: number; known?: string[] } = {},
) {
  const calls: string[][] = [];
  let lsFailures = o.lsRemoteFails ?? 0;
  let localTag: string | null = null;
  const git = (args: string[]) => {
    calls.push(args);
    const [cmd] = args;
    if (cmd === "cat-file")
      return { status: (o.known ?? [HEAD]).includes(args[2]!.split("^")[0]!) ? 0 : 1, stdout: "" };
    if (cmd === "ls-remote") {
      if (lsFailures-- > 0) return { status: 128, stdout: "" };
      return {
        status: 0,
        stdout: o.remoteTarget ? `${o.remoteTarget}\trefs/tags/v1.2.3^{}\n` : "",
      };
    }
    if (cmd === "tag") {
      localTag = args[2]!;
      return { status: 0, stdout: "" };
    }
    if (cmd === "rev-parse") return { status: 0, stdout: `${localTag}\n` };
    if (cmd === "push") return { status: 0, stdout: "" };
    return { status: 1, stdout: "" };
  };
  return { git, calls };
}

const run = (
  npm: Array<{ status: number; stdout: string }>,
  git = fakeGit().git,
  expectPublished = true,
) => {
  let i = 0;
  return pushReleaseTag({
    name: "@x/p",
    version: "1.2.3",
    repository: "https://github.com/freva-org/ts-oidc-auth-client",
    expectPublished,
    npmView: () => npm[Math.min(i++, npm.length - 1)]!,
    git,
    sleep: async () => undefined,
  });
};

describe("release tag", () => {
  it("pushes a missing tag at the published commit", async () => {
    const g = fakeGit();
    expect(await run([found()], g.git)).toBe("pushed");
    expect(g.calls).toContainEqual(["tag", "v1.2.3", HEAD]);
    expect(g.calls).toContainEqual(["push", "origin", "refs/tags/v1.2.3"]);
  });

  it("is done when the tag already points at the published commit", async () => {
    expect(await run([found()], fakeGit({ remoteTarget: HEAD }).git)).toBe("already-tagged");
  });

  it("fails when the existing tag points elsewhere", async () => {
    await expect(run([found()], fakeGit({ remoteTarget: OTHER }).git)).rejects.toBeInstanceOf(
      ReleaseTagError,
    );
  });

  it("treats a 404 as not published only when no release was expected", async () => {
    expect(await run([absent], fakeGit().git, false)).toBe("not-published");
  });

  it("waits for a fresh release to appear, then fails if it never does", async () => {
    expect(await run([absent, absent, found()])).toBe("pushed");
    await expect(run([absent])).rejects.toBeInstanceOf(ReleaseTagError);
  });

  it("fails, never skips, when npm cannot be reached", async () => {
    await expect(run([offline])).rejects.toBeInstanceOf(ReleaseTagError);
  });

  it("retries a temporary npm failure", async () => {
    expect(await run([offline, found()])).toBe("pushed");
  });

  it("fails when the remote tag lookup keeps failing", async () => {
    await expect(run([found()], fakeGit({ lsRemoteFails: 9 }).git)).rejects.toBeInstanceOf(
      ReleaseTagError,
    );
  });

  it("fails with instructions when npm records no commit", async () => {
    await expect(run([found(null)])).rejects.toThrow(/git tag v1\.2\.3/);
  });

  it("leaves a version npm records from another repository untagged", async () => {
    const g = fakeGit({ known: [] });
    const legacy = "git+https://github.com/freva-org/freva-web-nextgen.git";
    expect(await run([found(OTHER, legacy)], g.git)).toBe("published-elsewhere");
    expect(g.calls.some((c) => c[0] === "push")).toBe(false);
  });

  it("fails when this repository's release commit is not in the checkout", async () => {
    await expect(run([found(OTHER)], fakeGit({ known: [] }).git)).rejects.toThrow(/fetch-depth/);
  });
});

describe("verification after a successful publication of a new version", () => {
  const version = "2608.0.3";
  const head = "1".repeat(40);
  const found = { status: 0, stdout: JSON.stringify({ version, gitHead: head }) };
  const missing = { status: 1, stdout: JSON.stringify({ error: { code: "E404" } }) };
  function verify(reads: (typeof found)[], catFileStatus = 0) {
    let index = 0;
    return pushReleaseTag({
      name: "@freva-org/ts-oidc-auth-client",
      version,
      npmView: () => reads[Math.min(index++, reads.length - 1)]!,
      git: ([cmd]) => {
        if (cmd === "cat-file") return { status: catFileStatus, stdout: "" };
        if (cmd === "ls-remote")
          return { status: 0, stdout: head + "\trefs/tags/v" + version + "\n" };
        throw new Error("Unexpected command in read-only test: " + cmd);
      },
      sleep: async () => {},
    });
  }

  it("accepts a known commit with the right tag", async () => {
    await expect(verify([found])).resolves.toBe("already-tagged");
  });
  it("allows registry metadata to catch up", async () => {
    await expect(verify([missing, found])).resolves.toBe("already-tagged");
  });
  it("fails when the current release commit cannot be verified locally", async () => {
    await expect(verify([found], 128)).rejects.toBeInstanceOf(ReleaseTagError);
  });
});
