// Run npm test -- tests/round-five.test.ts. All network and channel I/O is simulated.
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  MemoryStorage,
  PyOidcAuthClient,
  ServerManagedStorage,
  type AuthEvent,
  type StoredToken,
  fingerprint,
} from "../src/index.js";
import { fetchView, installFakeBroadcastChannel, stored } from "./helpers.js";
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

function tab(mode: "memory" | "managed", id: string, revoke: () => Promise<number>) {
  const events: AuthEvent["type"][] = [];
  const token = stored(id, Math.floor(Date.now() / 1000) + 600);
  const storage =
    mode === "memory"
      ? new MemoryStorage()
      : new ServerManagedStorage({
          transport: "bearer-from-endpoint",
          logoutEndpoint: "https://api.test/logout",
          csrf: { headerName: "X-CSRF", token: "fixture" },
          tokenProvider: () => null,
        });
  storage.save(mode === "memory" ? token : { ...token, refreshToken: undefined });
  const client = new PyOidcAuthClient({
    authBaseUrl: "https://api.test/auth",
    redirectUri: "https://app.test/cb",
    storage,
    crossTab: true,
    navigate() {},
    onEvent(e) {
      events.push(e.type);
    },
    fetchImpl: (async (input: RequestInfo | URL, init?: RequestInit) => {
      const { url } = fetchView(input, init);
      const status = url.endsWith("/revoke") ? await revoke() : 204;
      return new Response(null, { status });
    }) as typeof fetch,
  });
  created.push(client);
  return { client, events };
}

describe.each(["memory", "managed"] as const)("%s peer logout", (mode) => {
  it.each(["none", "initiating tab", "receiving tab"] as const)(
    "withholds completion until revocation succeeds (second logout in %s)",
    async (second) => {
      const started = latch(),
        finish = latch();
      const a = tab(mode, "a", async () => 204);
      const b = tab(mode, "b", async () => {
        started.open();
        await finish.wait;
        return 503;
      });
      await Promise.all([a.client.getToken(), b.client.getToken()]);
      const initial = a.client.logout(end);
      await started.wait;
      await tick();
      // A initiated logout. B is still waiting for its own revocation.
      const another =
        second === "none"
          ? null
          : (second === "initiating tab" ? a : b).client.logout(end).then(
              () => true,
              () => false,
            );
      await tick();
      const early = b.events.slice();
      finish.open();
      await initial;
      const completed = await another;
      await tick();
      expect.soft(early).not.toContain("logout");
      expect(b.events).toContain("revocation-failed");
      expect.soft(b.events).not.toContain("logout");
      if (second === "receiving tab") expect(completed).toBe(false);
    },
  );
});

const origin = "https://api.test";
const logoutEndpoint = origin + "/logout";
const csrf = { headerName: "X-CSRF", token: "fixture" };
function bearer(label: string): StoredToken {
  return {
    accessToken: label,
    expiresAt: Math.floor(Date.now() / 1000) + 600,
    tokenType: "Bearer",
    sessionVersion: fingerprint(label),
  };
}

describe("a newer successful managed refresh while an initial read is pending", () => {
  it.each(["success", "503", "network error", "provider error"] as const)(
    "uses the committed result when the earlier pull finishes with %s",
    async (outcome) => {
      const started = latch(),
        finish = latch();
      let calls = 0;
      const provide = async () => {
        if (++calls !== 1) return bearer("second");
        started.open();
        await finish.wait;
        if (outcome === "provider error" || outcome === "network error")
          throw new Error("temporarily unavailable");
        return bearer("first");
      };
      const storage = new ServerManagedStorage({
        transport: "bearer-from-endpoint",
        logoutEndpoint,
        csrf,
        ...(outcome === "provider error"
          ? { tokenProvider: provide }
          : {
              tokenEndpoint: origin + "/mint",
              fetchImpl: (async () => {
                const grant = await provide();
                if (outcome === "503" && grant.accessToken === "first")
                  return new Response(null, { status: 503 });
                return new Response(
                  JSON.stringify({ access_token: grant.accessToken, expires: grant.expiresAt }),
                );
              }) as typeof fetch,
            }),
      });
      const client = new PyOidcAuthClient({
        storage,
        authBaseUrl: origin + "/auth",
        redirectUri: "https://app.test/cb",
        crossTab: false,
        navigate() {},
        onEvent() {},
        fetchImpl: async () => new Response(null, { status: 204 }),
      });
      created.push(client);
      const first = client.getToken();
      await started.wait;
      const refresh = client.refresh({ force: true });
      await tick();
      const committed = storage.peek()?.accessToken;
      finish.open();
      const [initial, refreshed] = await Promise.all([first, refresh]);
      // Coalescing or serializing the calls is also valid. A result already
      // committed before the older response arrived must be honored.
      if (committed === "second") expect(initial?.accessToken).toBe(refreshed.accessToken);
      expect(storage.peek()?.accessToken).toBe(refreshed.accessToken);
    },
  );
});
