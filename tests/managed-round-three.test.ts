// Drop into tests/ and run npm test -- tests/managed-round-three.test.ts.
// All responses are local. Vitest also reports unhandled rejections separately.
import { afterEach, describe, expect, it } from "vitest";
import {
  CsrfUnavailableError,
  PyOidcAuthClient,
  ServerManagedStorage,
  StorageContractError,
  fingerprint,
  type StoredToken,
  type TokenStorage,
} from "../src/index.js";
import { fetchView } from "./helpers.js";

const origin = "https://api.test";
const api = origin + "/data";
const clients: PyOidcAuthClient[] = [];
const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 0));
const ok = async () => new Response(null, { status: 204 });
afterEach(() => {
  for (const client of clients.splice(0)) client.destroy();
});

function grant(id: string, life = 600): StoredToken {
  return {
    accessToken: id,
    expiresAt: Math.floor(Date.now() / 1000) + life,
    tokenType: "Bearer",
    sessionVersion: fingerprint(id),
  };
}

function setup(storage: TokenStorage) {
  const calls: string[] = [];
  const client = new PyOidcAuthClient({
    authBaseUrl: origin + "/auth",
    redirectUri: "https://app.test/cb",
    crossTab: false,
    storage,
    navigate() {},
    onEvent() {},
    fetchImpl: (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push(fetchView(input, init).url);
      return ok();
    }) as typeof fetch,
  });
  clients.push(client);
  return { client, calls };
}

describe("managed refresh ownership", () => {
  it("keeps the refresh result when a cold load finishes last", async () => {
    let release!: () => void;
    const pending = new Promise<void>((resolve) => {
      release = resolve;
    });
    let count = 0;
    const storage = new ServerManagedStorage({
      transport: "bearer-from-endpoint",
      tokenProvider: async () => {
        if (++count === 1) {
          await pending;
          return grant("first", 300);
        }
        return grant("second", 600);
      },
    });
    const { client } = setup(storage);
    const cold = client.getToken().catch(() => null);
    await tick();
    const refreshing = client.refresh({ force: true });
    // An independent second mint can finish now. A coalesced request may wait.
    await tick();
    release();
    const refreshed = await refreshing;
    await cold;
    expect(storage.peek()?.accessToken).toBe(refreshed.accessToken);
    expect((await client.getToken())?.accessToken).toBe(refreshed.accessToken);
  });

  it("still refreshes existing managed adapters using the public TokenStorage interface", async () => {
    let current: StoredToken | null = grant("before");
    const storage = {
      kind: "server-managed" as const,
      persistent: true,
      lifecycleIdentity: "managed-bearer" as const,
      transport: "bearer-from-endpoint" as const,
      load: () => (current ??= grant("after")),
      save(t: StoredToken) {
        current = t;
      },
      clear() {
        current = null;
      },
    };
    const { client } = setup(storage);
    expect((await client.getToken())?.accessToken).toBe("before");
    await expect(client.refresh({ force: true })).resolves.toMatchObject({ accessToken: "after" });
  });
});

describe("managed refusal and fallback while 90 seconds of lifetime remain", () => {
  it("keeps serving an unexpired token through a 503", async () => {
    const storage = new ServerManagedStorage({
      transport: "bearer-from-endpoint",
      tokenEndpoint: origin + "/mint",
      csrf: { headerName: "X-CSRF", token: "fixture" },
      fetchImpl: async () => new Response(null, { status: 503 }),
    });
    storage.save(grant("cached", 90));
    const { client, calls } = setup(storage);
    expect((await client.fetch(api)).status).toBe(204);
    expect(calls).toEqual([api]);
    expect(storage.peek()?.accessToken).toBe("cached");
  });
  it("discards the refused token on 401", async () => {
    const storage = new ServerManagedStorage({
      transport: "bearer-from-endpoint",
      tokenEndpoint: origin + "/mint",
      csrf: { headerName: "X-CSRF", token: "fixture" },
      fetchImpl: async () => new Response(null, { status: 401 }),
    });
    storage.save(grant("cached", 90));
    const { client, calls } = setup(storage);
    await expect(client.fetch(api)).rejects.toThrow();
    expect(calls).toEqual([]);
    expect(storage.peek()).toBeNull();
  });
});

describe("handled refresh errors leave no secondary unhandled rejection", () => {
  // The assertions consume the expected error. Wait one turn so Vitest can detect
  // a rejection from an unobserved, derived promise in the storage layer.
  it("handles a failed CSRF getter", async () => {
    const storage = new ServerManagedStorage({
      transport: "bearer-from-endpoint",
      tokenEndpoint: origin + "/mint",
      fetchImpl: ok,
      csrf: {
        headerName: "X-CSRF",
        token: () => {
          throw new Error("unavailable");
        },
      },
    });
    const { client } = setup(storage);
    await expect(client.refresh({ force: true })).rejects.toBeInstanceOf(CsrfUnavailableError);
    await tick();
  });
  it("handles a rejected provider contract", async () => {
    const storage = new ServerManagedStorage({
      transport: "bearer-from-endpoint",
      tokenProvider: () => ({ ...grant("access"), refreshToken: "fixture" }),
    });
    const { client } = setup(storage);
    await expect(client.refresh({ force: true })).rejects.toBeInstanceOf(StorageContractError);
    await tick();
  });
});
