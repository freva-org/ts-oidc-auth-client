// Drop into tests/ and run npm test -- tests/round-two.test.ts.
// Synthetic responses only. No account or running broker is required.
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  MemoryStorage,
  PyOidcAuthClient,
  type AuthEvent,
  type StoredToken,
  type TokenStorage,
} from "../src/index.js";
import {
  fetchView,
  installFakeBroadcastChannel,
  jsonRes,
  makeJwt,
  stored,
  tokenResponse,
} from "./helpers.js";

const now = 1700000000;
const base = "https://api.test/auth";
const resource = "https://api.test/profile";
const clients: PyOidcAuthClient[] = [];
let restore: () => void;

beforeEach(() => {
  restore = installFakeBroadcastChannel();
});
afterEach(() => {
  for (const client of clients.splice(0)) client.destroy();
  restore();
});

function grant(sub: string, remaining: number) {
  const exp = now + remaining;
  return stored(makeJwt({ sub, exp }), exp);
}
const first = grant("first", 3600);
const rotated = grant("first", 5400);
const second = grant("second", 7200);

function shared() {
  let current: StoredToken | null = first;
  let unreadable = false;
  function adapter(): TokenStorage {
    return {
      kind: "custom",
      lifecycleIdentity: "shared-credential",
      persistent: true,
      load() {
        if (unreadable) {
          unreadable = false;
          throw new Error("temporary read failure");
        }
        return current;
      },
      save(t) {
        current = t;
      },
      clear() {
        current = null;
      },
    };
  }
  return {
    adapter,
    read: () => current,
    failNextRead() {
      unreadable = true;
    },
  };
}

function setup(storage: TokenStorage, reply: (url: string, init: RequestInit) => Response) {
  const events: AuthEvent["type"][] = [];
  const calls: string[] = [];
  const client = new PyOidcAuthClient({
    authBaseUrl: base,
    redirectUri: "https://app.test/cb",
    now: () => now,
    crossTab: true,
    storage,
    navigate() {},
    onEvent: (e) => events.push(e.type),
    fetchImpl: (async (input: RequestInfo | URL, init?: RequestInit) => {
      const view = fetchView(input, init);
      calls.push(view.url);
      return reply(view.url, view.init);
    }) as typeof fetch,
  });
  clients.push(client);
  return { client, events, calls };
}

// The fake channel delivers synchronously. Finish the storage queue's microtasks.
const settle = () => new Promise<void>((resolve) => setTimeout(resolve, 0));
const end = { localOnly: true };
const ok = () => new Response(null, { status: 204 });
const denied = () => jsonRes({}, 401, { "WWW-Authenticate": 'Bearer error="invalid_token"' });
const mint = (t: StoredToken) => jsonRes(tokenResponse(t.accessToken, t.expiresAt));

describe("shared storage while an operation is pending", () => {
  it("allows an ordinary retry after a successful rotation for the same login", async () => {
    const store = shared();
    const { client, calls } = setup(store.adapter(), (url, init) => {
      if (url === base + "/token") return mint(rotated);
      return new Headers(init.headers).get("Authorization") === "Bearer " + rotated.accessToken
        ? ok()
        : denied();
    });
    expect((await client.fetch(resource)).status).toBe(204);
    expect(calls).toEqual([resource, base + "/token", resource]);
  });

  it("stops a retry when a different login replaced the original during the request", async () => {
    const store = shared();
    const peer = store.adapter();
    const { client, calls } = setup(store.adapter(), (url) => {
      if (url === base + "/token") return mint(grant("second", 9000));
      if (url !== resource) return ok();
      if (store.read() === first) {
        peer.save(second);
        return denied();
      }
      return ok();
    });
    const status = await client.fetch(resource).then(
      (r) => r.status,
      () => "cancelled",
    );
    expect(calls.filter((url) => url === resource || url === base + "/token")).toEqual([resource]);
    expect([401, "cancelled"]).toContain(status);
    expect(store.read()?.accessToken).toBe(second.accessToken);
  });

  it.each([200, 401])("keeps a different login after a late refresh returns %i", async (status) => {
    const store = shared();
    const peer = store.adapter();
    const { client, calls } = setup(store.adapter(), (url) => {
      if (url !== base + "/token") return ok();
      peer.save(second);
      return status === 200 ? mint(rotated) : denied();
    });
    const result = await client.refresh({ force: true }).then(
      (t) => t.accessToken,
      () => null,
    );
    expect(calls).toContain(base + "/token");
    expect(store.read()?.accessToken).toBe(second.accessToken);
    expect(result).toBeNull();
  });
});

describe("logout in two clients", () => {
  it("still revokes on retry if the first shared snapshot failed", async () => {
    const store = shared();
    const a = setup(store.adapter(), ok);
    const b = setup(store.adapter(), ok);
    await Promise.all([a.client.getToken(), b.client.getToken()]);
    store.failNextRead();
    await expect(a.client.logout(end)).rejects.toThrow();
    await settle();
    await a.client.logout(end);
    await settle();
    expect([...a.calls, ...b.calls].filter((url) => url === base + "/revoke")).toHaveLength(1);
    expect(store.read()).toBeNull();
  });

  it.each([204, 503])(
    "reports completion only after this tab's revocation succeeds (%i)",
    async (status) => {
      const mine = new MemoryStorage();
      const theirs = new MemoryStorage();
      mine.save(first);
      theirs.save(second);
      const a = setup(mine, ok);
      const b = setup(theirs, () => new Response(null, { status }));
      await Promise.all([a.client.getToken(), b.client.getToken()]);
      await a.client.logout(end);
      await settle();
      expect(b.calls).toContain(base + "/revoke");
      expect(b.events.includes("revocation-failed")).toBe(status === 503);
      expect(b.events.includes("logout")).toBe(status === 204);
    },
  );
});
