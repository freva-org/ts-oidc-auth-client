// Drop into tests/ and run npm test -- tests/ownership-round-three.test.ts.
// Synthetic responses only. No account or running broker is required.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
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

const clients: PyOidcAuthClient[] = [];
let restore: () => void;

beforeEach(() => {
  restore = installFakeBroadcastChannel();
});
afterEach(() => {
  for (const client of clients.splice(0)) client.destroy();
  restore();
  vi.unstubAllGlobals();
  sessionStorage.clear();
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
  let unwritable = false;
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
        if (unwritable) {
          unwritable = false;
          throw new Error("temporary write failure");
        }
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
    failNextWrite() {
      unwritable = true;
    },
    failNextRead() {
      unreadable = true;
    },
  };
}

function setup(storage: TokenStorage, reply: (url: string, init: RequestInit) => Response) {
  const events: AuthEvent["type"][] = [];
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
      return reply(view.url, view.init);
    }) as typeof fetch,
  });
  clients.push(client);
  return { client, events };
}

// The fake channel delivers synchronously. Finish the storage queue's microtasks.
const settle = () => new Promise<void>((resolve) => setTimeout(resolve, 0));
const end = { localOnly: true };
const ok = () => new Response(null, { status: 204 });

const mint = (t: StoredToken) => jsonRes(tokenResponse(t.accessToken, t.expiresAt));

function listener() {
  let signal!: () => void;
  const wait = new Promise<void>((resolve) => {
    signal = resolve;
  });
  return { signal, wait };
}

function revokedValue(init: RequestInit) {
  return new URLSearchParams(String(init.body)).get("token");
}

describe("shared storage after a temporary failure", () => {
  it("retires the memory copy when a peer logs out the original shared login", async () => {
    const store = shared();
    const revoked: (string | null)[] = [];
    const reply = (url: string, init: RequestInit) => {
      if (url === base + "/token") return mint(rotated);
      if (url === base + "/revoke") revoked.push(revokedValue(init));
      return ok();
    };
    const a = setup(store.adapter(), reply);
    const b = setup(store.adapter(), reply);
    await Promise.all([a.client.getToken(), b.client.getToken()]);
    store.failNextWrite();
    await a.client.refresh({ force: true });
    await settle();
    expect((await a.client.getToken())?.accessToken).toBe(rotated.accessToken);
    await b.client.logout(end);
    await settle();
    expect.soft(await a.client.getToken().catch(() => null)).toBeNull();
    expect(revoked).toContain(rotated.accessToken);
  });

  it.each([false, true])(
    "keeps the right login when writes recover (replacement = %s)",
    async (replacement) => {
      const store = shared();
      const recovered = grant("first", 9000);
      let rotations = 0;
      const a = setup(store.adapter(), (url) =>
        url === base + "/token" ? mint(++rotations === 1 ? rotated : recovered) : ok(),
      );
      store.failNextWrite();
      await a.client.refresh({ force: true });
      expect(a.events).toContain("storage-write-failed");
      if (replacement) await store.adapter().save(second);
      // A changed login may abort refresh. Either way the peer's value must survive.
      const result = await a.client.refresh({ force: true }).catch(() => null);
      if (!replacement) expect(result?.accessToken).toBe(recovered.accessToken);
      expect(store.read()?.accessToken).toBe((replacement ? second : recovered).accessToken);
    },
  );

  it.each(["read", "revoke"])(
    "a retry after a failed %s does not remove a later login",
    async (failure) => {
      const store = shared();
      const revoked: (string | null)[] = [];
      const a = setup(store.adapter(), (url, init) => {
        if (url === base + "/revoke") {
          revoked.push(revokedValue(init));
          if (failure === "revoke" && revoked.length === 1)
            return new Response(null, { status: 503 });
        }
        return ok();
      });
      await a.client.getToken();
      if (failure === "read") store.failNextRead();
      await expect(a.client.logout(end)).rejects.toThrow();
      await store.adapter().save(second);
      const completed = await a.client.logout(end).then(
        () => true,
        () => false,
      );
      expect.soft(revoked).not.toContain(second.accessToken);
      expect.soft(store.read()?.accessToken).toBe(second.accessToken);
      if (completed) expect(revoked).toContain(first.accessToken);
      if (failure === "revoke")
        expect(revoked.filter((t) => t === first.accessToken)).toHaveLength(2);
    },
  );

  it("preserves a replacement written during an asynchronous logout snapshot", async () => {
    const store = shared();
    const storage = store.adapter();
    const pending = listener(),
      resume = listener();
    const load = storage.load;
    let pause = true;
    storage.load = async () => {
      const snapshot = await load();
      if (pause) {
        pause = false;
        pending.signal();
        await resume.wait;
      }
      return snapshot;
    };
    const a = setup(storage, ok);
    const logout = a.client.logout(end).catch(() => undefined);
    await pending.wait;
    await store.adapter().save(second);
    resume.signal();
    await logout;
    expect(store.read()?.accessToken).toBe(second.accessToken);
  });

  it("a peer logout accounts for a callback result queued for the write lock", async () => {
    const store = shared();
    const locked = listener(),
      resume = listener();
    const revoked: (string | null)[] = [];
    const reply = (url: string, init: RequestInit) => {
      if (url.startsWith(base + "/callback?")) return mint(second);
      if (url === base + "/revoke") revoked.push(revokedValue(init));
      return ok();
    };
    const a = setup(store.adapter(), reply);
    const b = setup(store.adapter(), reply);
    // Only the callback has to wait. This simulates another page holding Web Locks.
    let queued = false;
    vi.stubGlobal("navigator", {
      locks: {
        async request(_name: string, run: () => Promise<unknown>) {
          if (!queued) {
            queued = true;
            locked.signal();
            await resume.wait;
          }
          return run();
        },
      },
    });
    b.client.beginLogin();
    const callback = b.client
      .handleCallback("https://app.test/cb?code=test&state=test")
      .catch(() => null);
    await locked.wait;
    const logout = a.client.logout(end);
    await settle();
    resume.signal();
    await logout;
    const result = await callback;
    await settle();
    expect(result).toBeNull();
    expect(store.read()).toBeNull();
    expect(revoked.filter((t) => t === second.accessToken)).toHaveLength(1);
  });
});
