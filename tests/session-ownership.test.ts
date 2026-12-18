import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { PyOidcAuthClient, type StoredToken, type TokenStorage } from "../src/index.js";
import {
  fetchView,
  installFakeBroadcastChannel,
  jsonRes,
  makeJwt,
  stored,
  tokenResponse,
} from "./helpers.js";

const NOW = 1_700_000_000;
const BASE = "https://api.test/auth";
const API = "https://api.test/data";
const clients: PyOidcAuthClient[] = [];
let restore: () => void;

beforeEach(() => {
  restore = installFakeBroadcastChannel();
  sessionStorage.clear();
});
afterEach(() => {
  for (const c of clients.splice(0)) c.destroy();
  restore();
  sessionStorage.clear();
});

const grant = (sub: string, remaining: number, extra: Record<string, unknown> = {}) =>
  stored(makeJwt({ sub, exp: NOW + remaining, ...extra }), NOW + remaining);
const settle = () => new Promise<void>((r) => setTimeout(r, 0));
const denied = () =>
  new Response(null, {
    status: 401,
    headers: { "WWW-Authenticate": 'Bearer error="invalid_token"' },
  });

function sharedStore(initial: StoredToken | null) {
  let cur = initial;
  const loads: Array<() => StoredToken | null> = [];
  const adapter = (): TokenStorage => ({
    kind: "custom",
    lifecycleIdentity: "shared-credential",
    persistent: true,
    load: () => (loads.length ? loads.shift()!() : cur),
    save: (t) => {
      cur = t;
    },
    clear: () => {
      cur = null;
    },
  });
  return {
    adapter,
    read: () => cur,
    write: (t: StoredToken | null) => {
      cur = t;
    },
    scriptLoads: (...fns: Array<() => StoredToken | null>) => loads.push(...fns),
  };
}

function client(
  storage: TokenStorage,
  reply: (url: string) => Response | Promise<Response>,
  crossTab = false,
) {
  const calls: string[] = [];
  const c = new PyOidcAuthClient({
    authBaseUrl: BASE,
    redirectUri: "https://app.test/cb",
    now: () => NOW,
    crossTab,
    storage,
    navigate: () => undefined,
    security: { warnOnBrowserReadableRefresh: false },
    fetchImpl: (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = fetchView(input, init).url;
      calls.push(url);
      return reply(url);
    }) as typeof fetch,
  });
  clients.push(c);
  return { c, calls };
}

describe("a retry stays with the login that sent the request", () => {
  it("does not refresh or resend when another login appears while waiting for the lock", async () => {
    const first = grant("first", 3600);
    const second = grant("second", 7200);
    const store = sharedStore(first);
    // getToken, refresh start, read under the lock
    store.scriptLoads(
      () => first,
      () => first,
      () => second,
    );
    const { c, calls } = client(store.adapter(), (url) =>
      url === `${BASE}/token` ? jsonRes(tokenResponse(second.accessToken, NOW + 7200)) : denied(),
    );
    const res = await c.fetch(API);
    expect(res.status).toBe(401);
    expect(calls).toEqual([API]);
  });

  it("treats tokens without readable claims as unknown, not as the same login", async () => {
    const mine = stored("opaque-a", NOW + 60);
    const other = stored("opaque-b", NOW + 7200);
    const store = sharedStore(mine);
    store.scriptLoads(
      () => mine,
      () => mine,
      () => other,
    );
    const { c } = client(store.adapter(), () => jsonRes({ detail: "invalid" }, 401));
    await expect(c.refresh({ force: true })).rejects.toThrow();
  });

  it("still retries after an ordinary rotation of an opaque token", async () => {
    const mine = stored("opaque-a", NOW + 3600);
    const store = sharedStore(mine);
    const { c, calls } = client(store.adapter(), (url) => {
      if (url === `${BASE}/token`)
        return jsonRes({
          access_token: "opaque-b",
          refresh_token: "opaque-b",
          token_type: "Bearer",
          expires: NOW + 3600,
        });
      return calls.filter((u) => u === API).length === 1
        ? denied()
        : new Response(null, { status: 204 });
    });
    expect((await c.fetch(API)).status).toBe(204);
  });
});

describe("clears only remove the session they are about", () => {
  it("a rejected refresh does not clear a login written between its read and its clear", async () => {
    const first = grant("first", 3600);
    const predecessor = grant("first", 30);
    const second = grant("second", 7200);
    const store = sharedStore(first);
    // refresh start, under the lock, 401 re-read; the clear then sees the new login
    store.scriptLoads(
      () => first,
      () => first,
      () => predecessor,
      () => {
        store.write(second);
        return second;
      },
    );
    const { c } = client(store.adapter(), () => jsonRes({ detail: "invalid" }, 401));
    await expect(c.refresh({ force: true })).rejects.toThrow();
    expect(store.read()?.accessToken).toBe(second.accessToken);
  });

  it("a delayed terminal logout does not clear a login completed after the first clear", async () => {
    const first = grant("first", 3600);
    const third = grant("third", 7200);
    const store = sharedStore(first);
    let releaseRevoke!: () => void;
    const revokeGate = new Promise<void>((r) => (releaseRevoke = r));
    const a = client(
      store.adapter(),
      async (url) => {
        if (url === `${BASE}/revoke`) await revokeGate;
        return jsonRes({});
      },
      true,
    );
    const b = client(store.adapter(), () => jsonRes({}), true);
    await Promise.all([a.c.getToken(), b.c.getToken()]);

    const logout = a.c.logout({ localOnly: true });
    await settle();
    expect(store.read()).toBeNull();
    store.write(third); // a third tab completes a new login
    releaseRevoke();
    await logout;
    await settle();
    expect(store.read()?.accessToken).toBe(third.accessToken);
  });
});

describe("logout retries", () => {
  it("a successful retry releases what the failed attempt blocked in other tabs", async () => {
    const { MemoryStorage } = await import("../src/index.js");
    const mine = new MemoryStorage();
    const theirs = new MemoryStorage();
    mine.save(grant("a", 3600));
    theirs.save(grant("b", 3600));
    let revokes = 0;
    const a = client(
      mine,
      (url) =>
        url === `${BASE}/revoke` && revokes++ === 0
          ? new Response(null, { status: 503 })
          : jsonRes({}),
      true,
    );
    const b = client(theirs, () => jsonRes({}), true);
    await Promise.all([a.c.getToken(), b.c.getToken()]);

    await expect(a.c.logout({ localOnly: true })).rejects.toThrow();
    await settle();
    await a.c.logout({ localOnly: true });
    await settle();
    await expect(b.c.getToken()).resolves.toBeNull();
  });
});

describe("a peer's logout and this tab's pending login", () => {
  const peerMessage = (type: "session-cleared" | "logout", startedAt: number) => ({
    type,
    tabId: "peer",
    reason: "user-logout",
    operationId: type === "logout" ? "aaaa1111bbbb2222" : "cccc3333dddd4444",
    at: Date.now(),
    startedAt,
  });
  const callbackOk = (url: string) =>
    url.startsWith(`${BASE}/callback`)
      ? jsonRes(tokenResponse(grant("u", 3600).accessToken, NOW + 3600))
      : jsonRes({});

  async function pendingLogin() {
    const { MemoryStorage } = await import("../src/index.js");
    const b = client(new MemoryStorage(), callbackOk, true);
    const raw = new (
      globalThis as unknown as { BroadcastChannel: new (n: string) => BroadcastChannel }
    ).BroadcastChannel(b.c.channelName);
    return { b, raw };
  }

  for (const type of ["session-cleared", "logout"] as const) {
    it(`cancels a login started before the peer's logout (${type} only)`, async () => {
      const { b, raw } = await pendingLogin();
      b.c.beginLogin({ next: "/earlier" });
      raw.postMessage(peerMessage(type, Date.now()));
      await settle();
      await expect(b.c.handleCallback("https://app.test/cb?code=c&state=s")).rejects.toThrow();
      expect(b.c.consumeReturnPath()).toBeNull();
      raw.close();
    });
  }

  it("keeps a login started after the peer's logout began", async () => {
    const { b, raw } = await pendingLogin();
    b.c.beginLogin({ next: "/later" });
    raw.postMessage(peerMessage("logout", Date.now() - 60_000));
    await settle();
    await b.c.handleCallback("https://app.test/cb?code=c&state=s");
    expect(b.c.consumeReturnPath()).toBe("/later");
    raw.close();
  });
});

describe("refresh results belong to the login they started from", () => {
  it("refresh() does not hand back another login found under the lock", async () => {
    const first = grant("first", 60);
    const second = grant("second", 7200);
    const store = sharedStore(first);
    store.scriptLoads(
      () => first,
      () => second,
    );
    const { c, calls } = client(store.adapter(), () => jsonRes({}));
    await expect(c.refresh({ force: true })).rejects.toThrow();
    expect(calls).toEqual([]);
  });

  it("a retry that joins a refresh for another login does not resend with it", async () => {
    const first = grant("first", 3600);
    const second = grant("second", 3600);
    const secondNext = grant("second", 7200);
    const store = sharedStore(first);
    let releaseToken!: () => void;
    const tokenGate = new Promise<void>((r) => (releaseToken = r));
    let other: Promise<unknown> = Promise.resolve();
    const sent: string[] = [];
    const { c } = client(store.adapter(), async (url) => {
      if (url === `${BASE}/token`) {
        await tokenGate;
        return jsonRes(tokenResponse(secondNext.accessToken, NOW + 7200));
      }
      sent.push(url);
      if (sent.length === 1) {
        store.write(second);
        other = c.refresh({ force: true }).catch(() => undefined);
        await settle();
        setTimeout(releaseToken, 5);
        return denied();
      }
      return new Response(null, { status: 204 });
    });
    const res = await c.fetch(API);
    await other;
    expect(res.status).toBe(401);
    expect(sent).toEqual([API]);
  });
});

describe("logout recovery across tabs", () => {
  function withEvents(storage: TokenStorage, reply: (url: string, init: RequestInit) => Response) {
    const events: string[] = [];
    const revoked: string[] = [];
    const c = new PyOidcAuthClient({
      authBaseUrl: BASE,
      redirectUri: "https://app.test/cb",
      now: () => NOW,
      crossTab: true,
      storage,
      navigate: () => undefined,
      onEvent: (e) => events.push(e.type),
      security: { warnOnBrowserReadableRefresh: false },
      fetchImpl: (async (input: RequestInfo | URL, init?: RequestInit) => {
        const view = fetchView(input, init);
        if (view.url === `${BASE}/revoke`) {
          revoked.push(new URLSearchParams(String(view.init.body)).get("token") ?? "");
          events.push("revoke-request");
        }
        return reply(view.url, view.init);
      }) as typeof fetch,
    });
    clients.push(c);
    return { c, events, revoked };
  }

  it("a peer revokes a queued callback credential before it reports logout", async () => {
    const first = grant("first", 3600);
    const second = grant("second", 7200);
    const store = sharedStore(first);
    const reply = (url: string) =>
      url.startsWith(`${BASE}/callback`)
        ? jsonRes(tokenResponse(second.accessToken, NOW + 7200))
        : jsonRes({});
    const a = withEvents(store.adapter(), reply);
    const b = withEvents(store.adapter(), reply);
    let release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    let queued = false;
    const original = (globalThis as { navigator?: unknown }).navigator;
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: {
        locks: {
          async request(_n: string, run: () => Promise<unknown>) {
            if (!queued) {
              queued = true;
              await held;
            }
            return run();
          },
        },
      },
    });
    try {
      b.c.beginLogin();
      const callback = b.c.handleCallback("https://app.test/cb?code=c&state=s").catch(() => null);
      await settle();
      await a.c.logout({ localOnly: true });
      await settle();
      const logoutAt = b.events.indexOf("logout");
      expect(logoutAt).toBeGreaterThan(-1);
      expect(b.events.slice(0, logoutAt)).toContain("revoke-request");
      release();
      await callback;
      await settle();
      expect([...a.revoked, ...b.revoked].filter((v) => v === second.accessToken)).toHaveLength(1);
    } finally {
      Object.defineProperty(globalThis, "navigator", { configurable: true, value: original });
    }
  });

  it("a logout that could not read completes once a peer logged out the same session", async () => {
    const first = grant("first", 3600);
    const store = sharedStore(first);
    const a = withEvents(store.adapter(), () => jsonRes({}));
    const b = withEvents(store.adapter(), () => jsonRes({}));
    await Promise.all([a.c.getToken(), b.c.getToken()]);
    store.scriptLoads(() => {
      throw new Error("io");
    });
    await expect(a.c.logout({ localOnly: true })).rejects.toThrow();
    await b.c.logout({ localOnly: true });
    await settle();
    await a.c.logout({ localOnly: true });
    expect(b.revoked).toContain(first.accessToken);
  });
});

describe("peer clears and callback writes", () => {
  it("a peer's clear does not remove a login another tab is storing", async () => {
    const chains = new Map<string, Promise<unknown>>();
    const original = (globalThis as { navigator?: unknown }).navigator;
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: {
        locks: {
          request(name: string, run: () => Promise<unknown>) {
            const prev = chains.get(name) ?? Promise.resolve();
            const next = prev.then(run, run);
            chains.set(
              name,
              next.then(
                () => undefined,
                () => undefined,
              ),
            );
            return next;
          },
        },
      },
    });
    try {
      const first = grant("first", 3600);
      const second = grant("second", 7200);
      const store = sharedStore(first);
      let revokeRelease!: () => void;
      const revokeHeld = new Promise<void>((r) => (revokeRelease = r));
      const a = client(
        store.adapter(),
        async (url) => {
          if (url === `${BASE}/revoke`) await revokeHeld;
          return jsonRes({});
        },
        true,
      );
      const b = client(store.adapter(), () => jsonRes({}), true);
      await Promise.all([a.c.getToken(), b.c.getToken()]);

      let paused!: () => void;
      const reachedPause = new Promise<void>((r) => (paused = r));
      let resume!: () => void;
      const resumed = new Promise<void>((r) => (resume = r));
      // A's snapshot and re-read, then B's comparison pauses on a stale read.
      store.scriptLoads(
        () => first,
        () => first,
        () =>
          (async () => {
            paused();
            await resumed;
            return first;
          })() as unknown as StoredToken,
      );
      const logout = a.c.logout({ localOnly: true });
      await reachedPause;

      const c = client(
        store.adapter(),
        (url) =>
          url.startsWith(`${BASE}/callback`)
            ? jsonRes(tokenResponse(second.accessToken, NOW + 7200))
            : jsonRes({}),
        true,
      );
      c.c.beginLogin();
      const callback = c.c.handleCallback("https://app.test/cb?code=c&state=s").catch(() => null);
      for (let i = 0; i < 5; i++) await settle();
      resume();
      await callback;
      for (let i = 0; i < 5; i++) await settle();
      expect(store.read()?.accessToken).toBe(second.accessToken);
      revokeRelease();
      await logout;
    } finally {
      Object.defineProperty(globalThis, "navigator", { configurable: true, value: original });
    }
  });
});
