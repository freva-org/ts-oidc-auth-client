// Drop into tests/ and run npm test -- tests/round-four.test.ts.
// All HTTP responses and cross-tab messages are local fixtures.
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  MemoryStorage,
  PyOidcAuthClient,
  ServerManagedStorage,
  fingerprint,
  type AuthEvent,
  type TokenStorage,
  type StoredToken,
} from "../src/index.js";
import { fetchView, installFakeBroadcastChannel, stored } from "./helpers.js";

const origin = "https://api.test";
const logoutEndpoint = origin + "/logout";
const csrf = { headerName: "X-CSRF", token: "fixture" };
const end = { localOnly: true };
const created: PyOidcAuthClient[] = [];
let restore: () => void;
beforeEach(() => {
  restore = installFakeBroadcastChannel();
});
afterEach(() => {
  for (const c of created.splice(0)) c.destroy();
  restore();
  sessionStorage.clear();
});

const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 0));
function latch() {
  let open!: () => void;
  const wait = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { wait, open };
}

function memory(label: string) {
  const storage = new MemoryStorage();
  storage.save(stored(label, Math.floor(Date.now() / 1000) + 3600));
  return storage;
}

function bearer(label: string): StoredToken {
  return {
    accessToken: label,
    expiresAt: Math.floor(Date.now() / 1000) + 600,
    tokenType: "Bearer",
    sessionVersion: fingerprint(label),
  };
}

function setup(
  storage: TokenStorage,
  reply: (url: string, init: RequestInit) => number | Promise<number>,
  crossTab = false,
) {
  const events: AuthEvent["type"][] = [];
  const client = new PyOidcAuthClient({
    storage,
    authBaseUrl: origin + "/auth",
    redirectUri: "https://app.test/cb",
    crossTab,
    navigate() {},
    onEvent(e) {
      events.push(e.type);
    },
    fetchImpl: (async (input: RequestInfo | URL, init?: RequestInit) => {
      const view = fetchView(input, init);
      return new Response(null, { status: await reply(view.url, view.init) });
    }) as typeof fetch,
  });
  created.push(client);
  return { client, events };
}

describe("recovering after a backend logout failure", () => {
  it.each(["bff", "cold bearer", "cached bearer"] as const)(
    "accepts a confirmed retry with %s",
    async (mode) => {
      const storage = new ServerManagedStorage(
        mode === "bff"
          ? { transport: "bff", csrf, logoutEndpoint }
          : { transport: "bearer-from-endpoint", csrf, logoutEndpoint, tokenProvider: () => null },
      );
      if (mode === "cached bearer") storage.save(bearer("cached"));
      let calls = 0;
      const { client, events } = setup(storage, (url) =>
        url === logoutEndpoint && ++calls === 1 ? 503 : 204,
      );
      await expect(client.logout(end)).rejects.toThrow();
      expect(events).not.toContain("logout");
      await expect(client.logout(end)).resolves.toBeUndefined();
      expect(calls).toBe(2);
      expect(events.filter((e) => e === "logout")).toHaveLength(1);
      await expect(client.getToken()).resolves.toBeNull();
    },
  );
});

describe("per-tab logout completion", () => {
  it.each([204, 503])(
    "waits for the other tab's own revocation before signaling completion (%i)",
    async (status) => {
      const started = latch(),
        finish = latch();
      const a = setup(memory("tab-a"), () => 204, true);
      const b = setup(
        memory("tab-b"),
        async () => {
          started.open();
          await finish.wait;
          return status;
        },
        true,
      );
      await Promise.all([a.client.getToken(), b.client.getToken()]);
      const logout = a.client.logout(end);
      await started.wait;
      await tick();
      const early = b.events.slice();
      finish.open();
      await logout;
      await tick();
      expect.soft(early).not.toContain("logout");
      expect(b.events).toContain("session-cleared");
      if (status === 503) {
        expect(b.events).toContain("revocation-failed");
        expect(b.events).not.toContain("logout");
      } else {
        expect(b.events.indexOf("logout")).toBeGreaterThan(b.events.indexOf("session-cleared"));
      }
    },
  );

  it("releases a tab once the only remaining revocation succeeds on retry", async () => {
    let down = true;
    const a = setup(memory("tab-a"), () => 204, true);
    const b = setup(memory("tab-b"), () => (down ? 503 : 204), true);
    await Promise.all([a.client.getToken(), b.client.getToken()]);
    await a.client.logout(end);
    await tick();
    expect(b.events).toContain("revocation-failed");
    await expect(b.client.logout(end)).rejects.toThrow();
    down = false;
    await expect(b.client.logout(end)).resolves.toBeUndefined();
    await expect(b.client.getToken()).resolves.toBeNull();
  });
});

describe("managed bearer lifetime", () => {
  it("a late initial pull does not dispatch a superseded bearer", async () => {
    const started = latch(),
      finish = latch();
    let calls = 0;
    const storage = new ServerManagedStorage({
      transport: "bearer-from-endpoint",
      logoutEndpoint,
      csrf,
      tokenProvider: async () => {
        if (++calls === 1) {
          started.open();
          await finish.wait;
          return bearer("first");
        }
        return bearer("second");
      },
    });
    const sent: (string | null)[] = [];
    const { client } = setup(storage, (url, init) => {
      if (url === origin + "/profile") sent.push(new Headers(init.headers).get("Authorization"));
      return 204;
    });
    const request = client.fetch(origin + "/profile").catch(() => null);
    await started.wait;
    const refresh = client.refresh({ force: true });
    await tick();
    const committed = storage.peek()?.accessToken;
    finish.open();
    await refresh;
    await request;
    // A client may coalesce the two pulls or cancel a superseded operation.
    if (committed === "second") expect(sent).not.toContain("Bearer first");
    expect(storage.peek()?.accessToken).toBe(calls === 1 ? "first" : "second");
  });

  it("accounts for the peer's distinct cached bearer before reporting logout", async () => {
    function tab(name: string) {
      const storage = new ServerManagedStorage({
        transport: "bearer-from-endpoint",
        csrf,
        logoutEndpoint,
        tokenProvider: () => null,
      });
      storage.save(bearer(name));
      const revoked: (string | null)[] = [];
      const { client, events } = setup(
        storage,
        (url, init) => {
          if (url === origin + "/auth/revoke")
            revoked.push(new URLSearchParams(String(init.body)).get("token"));
          return 204;
        },
        true,
      );
      return { client, events, revoked };
    }
    const a = tab("one"),
      b = tab("two");
    await Promise.all([a.client.getToken(), b.client.getToken()]);
    await a.client.logout(end);
    await tick();
    expect(a.revoked).toContain("one");
    expect(b.events).toContain("logout");
    expect(b.revoked).toContain("two");
  });
});

// This optional compatibility mode is independent of the per-tab cases above.
describe("shared storage after an unreadable snapshot", () => {
  it.each([204, 503])(
    "uses the peer's confirmed outcome when revocation returns %i",
    async (status) => {
      let current: StoredToken | null = stored("shared", Math.floor(Date.now() / 1000) + 3600);
      let failRead = false;
      const adapter = (): TokenStorage => ({
        kind: "custom",
        persistent: true,
        lifecycleIdentity: "shared-credential",
        load() {
          if (failRead) {
            failRead = false;
            throw new Error("temporary read failure");
          }
          return current;
        },
        clear() {
          current = null;
        },
        save(t) {
          current = t;
        },
      });
      const a = setup(adapter(), () => status, true);
      const b = setup(adapter(), () => status, true);
      await Promise.all([a.client.getToken(), b.client.getToken()]);
      failRead = true;
      await expect(a.client.logout(end)).rejects.toThrow();
      const peer = await b.client.logout(end).then(
        () => true,
        () => false,
      );
      expect(peer).toBe(status === 204);
      await tick();
      const retried = await a.client.logout(end).then(
        () => true,
        () => false,
      );
      await tick();
      expect(retried).toBe(status === 204);
      if (status === 503) expect(a.events).not.toContain("logout");
    },
  );
});
