// @vitest-environment node
// Synthetic post-publication metadata. This test never talks to Git or npm.
import { describe, it, expect } from "vitest";
import { pushReleaseTag, ReleaseTagError } from "../scripts/push-release-tag.mjs";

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
describe("verification after a successful publication of a new version", () => {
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
