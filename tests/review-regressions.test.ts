import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  AuthError,
  MemoryStorage,
  PyOidcAuthClient,
  ServerManagedStorage,
  type AuthConfig,
  type AuthEvent,
  type StoredToken,
  type TokenStorage,
} from "../src/index.js";
import {
  accessOnlyResponse,
  fetchView,
  installFakeBroadcastChannel,
  jsonRes,
  makeJwt,
  stored,
  tokenResponse,
} from "./helpers.js";

const NOW = 1_700_000_000;
const BASE = "https://api.test/auth/v2";
const API = "https://api.test/data";

interface Sent {
  url: string;
  method: string;
  authorization: string | null;
}

const created: PyOidcAuthClient[] = [];

function mk(
  storage: TokenStorage,
  handler: (url: string, req: Sent, init: RequestInit) => Response | Promise<Response>,
  extra: Partial<AuthConfig> = {},
) {
  const sent: Sent[] = [];
  const events: AuthEvent[] = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const view = fetchView(input, init);
    const s: Sent = {
      url: view.url,
      method: view.init.method ?? "GET",
      authorization: new Headers(view.init.headers).get("Authorization"),
    };
    sent.push(s);
    return handler(view.url, s, view.init);
  }) as typeof fetch;
  const client = new PyOidcAuthClient({
    authBaseUrl: BASE,
    redirectUri: "https://app.test/cb",
    crossTab: false,
    now: () => NOW,
    navigate: () => undefined,
    onEvent: (e) => events.push(e),
    storage,
    fetchImpl,
    ...extra,
    security: { warnOnBrowserReadableRefresh: false, ...extra.security },
  });
  created.push(client);
  return { client, sent, events };
}

function seedLogin(client: PyOidcAuthClient) {
  sessionStorage.setItem(`${client.channelName}:txn`, JSON.stringify({ id: "t", at: NOW }));
}

function gate() {
  let release!: () => void;
  const promise = new Promise<void>((r) => (release = r));
  return { promise, release };
}

const settle = () => new Promise<void>((r) => setTimeout(r, 0));

beforeEach(() => sessionStorage.clear());
afterEach(() => {
  for (const c of created.splice(0)) c.destroy();
  sessionStorage.clear();
});

describe("a failed write never lets a retry use another account", () => {
  it("does not adopt the previous account still in storage", async () => {
    const jwtA = makeJwt({ sub: "alice", jti: "a", exp: NOW + 7200 });
    const jwtB = makeJwt({ sub: "bob", jti: "b", exp: NOW + 3600 });
    const storage: TokenStorage = {
      kind: "custom",
      persistent: true,
      load: () => stored(jwtA, NOW + 7200),
      save: () => {
        throw new Error("quota");
      },
      clear: () => undefined,
    };
    const { client, sent } = mk(storage, (url) => {
      if (url.startsWith(`${BASE}/callback`)) return jsonRes(tokenResponse(jwtB, NOW + 3600));
      if (url === `${BASE}/token`) return jsonRes({ detail: "invalid" }, 401);
      return new Response(null, {
        status: 401,
        headers: { "WWW-Authenticate": 'Bearer error="invalid_token"' },
      });
    });
    seedLogin(client);
    await client.handleCallback("https://app.test/cb?code=c&state=s");

    const res = await client.fetch(API).catch((e: unknown) => e);
    expect(res instanceof Response ? res.status : res).not.toBe(200);
    expect(sent.filter((s) => s.authorization === `Bearer ${jwtA}`)).toEqual([]);
  });

  it("still adopts a newer token of the same subject from shared storage", async () => {
    const mine = stored(makeJwt({ sub: "u", jti: "old", exp: NOW + 60 }), NOW + 60);
    const peer = stored(makeJwt({ sub: "u", jti: "new", exp: NOW + 7200 }), NOW + 7200);
    const loads = [mine, mine, peer];
    const storage: TokenStorage = {
      kind: "custom",
      lifecycleIdentity: "shared-credential",
      persistent: true,
      load: () => loads.shift() ?? peer,
      save: () => undefined,
      clear: () => undefined,
    };
    const { client } = mk(storage, () => jsonRes({ detail: "invalid" }, 401));
    const token = await client.refresh({ force: true });
    expect(token.sessionVersion).toBe(peer.sessionVersion);
  });

  it("does not adopt a newer token of the same subject from per-tab storage", async () => {
    const mine = stored(makeJwt({ sub: "u", jti: "old", exp: NOW + 60 }), NOW + 60);
    const other = stored(makeJwt({ sub: "u", jti: "new", exp: NOW + 7200 }), NOW + 7200);
    const loads = [mine, mine, other];
    const storage: TokenStorage = {
      kind: "custom",
      lifecycleIdentity: "per-tab",
      persistent: true,
      load: () => loads.shift() ?? other,
      save: () => undefined,
      clear: () => undefined,
    };
    const { client } = mk(storage, () => jsonRes({ detail: "invalid" }, 401));
    await expect(client.refresh({ force: true })).rejects.toThrow();
  });

  it("does not adopt an older token or another subject from shared storage", async () => {
    for (const other of [
      stored(makeJwt({ sub: "u", jti: "pred", exp: NOW + 30 }), NOW + 30),
      stored(makeJwt({ sub: "someone-else", jti: "x", exp: NOW + 7200 }), NOW + 7200),
    ]) {
      const mine = stored(makeJwt({ sub: "u", jti: "cur", exp: NOW + 60 }), NOW + 60);
      const loads = [mine, mine, other];
      const storage: TokenStorage = {
        kind: "custom",
        lifecycleIdentity: "shared-credential",
        persistent: true,
        load: () => loads.shift() ?? other,
        save: () => undefined,
        clear: () => undefined,
      };
      const { client } = mk(storage, () => jsonRes({ detail: "invalid" }, 401));
      await expect(client.refresh({ force: true })).rejects.toThrow();
    }
  });
});

describe("a refresh from an ended session cannot end the new one", () => {
  it("leaves the new login alone when its delayed re-read comes back empty", async () => {
    const oldJwt = makeJwt({ sub: "u", jti: "old", exp: NOW + 30 });
    const newJwt = makeJwt({ sub: "u", jti: "new", exp: NOW + 7200 });
    let cur: StoredToken | null = stored(oldJwt, NOW + 30);
    const g = gate();
    let loads = 0;
    const storage: TokenStorage = {
      kind: "custom",
      persistent: true,
      load: async () => {
        if (++loads === 2) {
          await g.promise;
          return null;
        }
        return cur;
      },
      save: (t) => {
        cur = t;
      },
      clear: () => {
        cur = null;
      },
    };
    const { client } = mk(storage, (url) =>
      url.startsWith(`${BASE}/callback`) ? jsonRes(tokenResponse(newJwt, NOW + 7200)) : jsonRes({}),
    );
    const pending = client.refresh({ force: true }).then(
      () => "resolved",
      (e: Error) => e.constructor.name,
    );
    await settle();
    await client.logout({ localOnly: true }).catch(() => undefined);
    client.login();
    await client.handleCallback("https://app.test/cb?code=c&state=s");
    g.release();

    expect(await pending).toBe("NotAuthenticatedError");
    expect(cur?.accessToken).toBe(newJwt);
  });
});

describe("auth.fetch request rules", () => {
  const withToken = () => {
    const s = new MemoryStorage();
    s.save(stored(makeJwt({ sub: "u", exp: NOW + 3600 }), NOW + 3600));
    return s;
  };

  it("refuses no-cors before sending anything", async () => {
    const { client, sent } = mk(withToken(), () => jsonRes({}));
    await expect(client.fetch(API, { method: "POST", mode: "no-cors" })).rejects.toBeInstanceOf(
      AuthError,
    );
    expect(sent).toEqual([]);
  });

  it("does not rotate its own token for a 401 on the caller's Authorization", async () => {
    const { client, sent } = mk(withToken(), (url) =>
      url === `${BASE}/token`
        ? jsonRes(tokenResponse(makeJwt({ sub: "u", jti: "n", exp: NOW + 7200 }), NOW + 7200))
        : new Response(null, {
            status: 401,
            headers: { "WWW-Authenticate": 'Bearer error="invalid_token"' },
          }),
    );
    const res = await client.fetch(API, { headers: { Authorization: "Bearer caller-owned" } });
    expect(res.status).toBe(401);
    expect(sent.map((s) => s.url)).toEqual([API]);
  });
});

describe("logout after a failed storage read", () => {
  it("reports an incomplete logout, keeps the credential and revokes it on retry", async () => {
    const jwt = makeJwt({ sub: "u", jti: "only", exp: NOW + 3600 });
    let cur: StoredToken | null = stored(jwt, NOW + 3600);
    let failNextLoad = false;
    const storage: TokenStorage = {
      kind: "custom",
      persistent: true,
      load: () => {
        if (failNextLoad) {
          failNextLoad = false;
          throw new Error("io");
        }
        return cur;
      },
      save: (t) => {
        cur = t;
      },
      clear: () => {
        cur = null;
      },
    };
    const { client, sent, events } = mk(storage, () => jsonRes({}));
    await client.getToken();

    failNextLoad = true;
    await expect(client.logout({ localOnly: true })).rejects.toThrow(/could not be read/);
    expect(sent.filter((s) => s.url === `${BASE}/revoke`)).toEqual([]);
    expect(cur?.accessToken).toBe(jwt);
    expect(events.some((e) => e.type === "logout")).toBe(false);
    await expect(client.fetch(API)).rejects.toThrow();

    await client.logout({ localOnly: true });
    expect(sent.filter((s) => s.url === `${BASE}/revoke`).length).toBeGreaterThan(0);
    expect(cur).toBeNull();
    expect(events.some((e) => e.type === "logout")).toBe(true);
  });
});

describe("pending logins and return paths", () => {
  it("a login started before logout cannot complete after it", async () => {
    const jwt = makeJwt({ sub: "u", jti: "late", exp: NOW + 3600 });
    const { client, sent } = mk(new MemoryStorage(), (url) =>
      url.startsWith(`${BASE}/callback`) ? jsonRes(tokenResponse(jwt, NOW + 3600)) : jsonRes({}),
    );
    client.beginLogin({ next: "/old/route" });
    await client.logout({ localOnly: true });
    await expect(client.handleCallback("https://app.test/cb?code=c&state=s")).rejects.toThrow();
    expect(sent.filter((s) => s.url.startsWith(`${BASE}/callback`))).toEqual([]);
    expect(client.consumeReturnPath()).toBeNull();
  });

  it("a login without next drops an earlier return path", async () => {
    const jwt = makeJwt({ sub: "u", jti: "j", exp: NOW + 3600 });
    const { client } = mk(new MemoryStorage(), () => jsonRes(tokenResponse(jwt, NOW + 3600)));
    client.beginLogin({ next: "/old/route" });
    client.beginLogin();
    await client.handleCallback("https://app.test/cb?code=c&state=s");
    expect(client.consumeReturnPath()).toBeNull();
  });
});

describe("responses that finish after logout", () => {
  it("userinfo does not return a profile decoded after logout", async () => {
    const s = new MemoryStorage();
    s.save(stored(makeJwt({ sub: "u", exp: NOW + 3600 }), NOW + 3600));
    const body = gate();
    const { client } = mk(s, (url) => {
      if (!url.endsWith("/userinfo")) return jsonRes({});
      const stream = new ReadableStream<Uint8Array>({
        async start(c) {
          await body.promise;
          c.enqueue(new TextEncoder().encode('{"sub":"u","email":"u@example.org"}'));
          c.close();
        },
      });
      return new Response(stream, { headers: { "Content-Type": "application/json" } });
    });
    const pending = client.userinfo().then(
      () => "profile",
      (e: Error) => e.constructor.name,
    );
    await settle();
    await client.logout({ localOnly: true });
    body.release();
    expect(await pending).toBe("NotAuthenticatedError");
  });
});

const stalledBody = (init: RequestInit | undefined) =>
  new Response(
    new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new TextEncoder().encode("{"));
        init?.signal?.addEventListener("abort", () =>
          c.error(new DOMException("aborted", "AbortError")),
        );
      },
    }),
    { headers: { "Content-Type": "application/json" } },
  );

describe("server-managed token pulls", () => {
  it("sends no token request once a clear happened during the CSRF lookup", async () => {
    const csrf = gate();
    let mints = 0;
    const sm = new ServerManagedStorage({
      transport: "bearer-from-endpoint",
      tokenEndpoint: "https://app.test/api/token",
      csrf: {
        headerName: "X-CSRFToken",
        token: async () => {
          await csrf.promise;
          return "c";
        },
      },
      fetchImpl: (async () => {
        mints++;
        return jsonRes(accessOnlyResponse(makeJwt({ sub: "u", exp: NOW + 300 }), NOW + 300));
      }) as typeof fetch,
    });
    const pending = sm.load();
    await settle();
    await sm.clear("logout");
    csrf.release();
    expect(await pending).toBeNull();
    expect(mints).toBe(0);
  });

  it("gives up on a body that stalls past the timeout", async () => {
    const sm = new ServerManagedStorage({
      transport: "bearer-from-endpoint",
      tokenEndpoint: "https://app.test/api/token",
      acknowledgeNoCsrf: true,
      timeoutMs: 20,
      fetchImpl: (async (_: RequestInfo | URL, init?: RequestInit) =>
        stalledBody(init)) as typeof fetch,
    });
    expect(await sm.load()).toBeNull();
  });
});

describe("broker refresh timeout", () => {
  it("covers the response body, not just the headers", async () => {
    const s = new MemoryStorage();
    s.save(stored(makeJwt({ sub: "u", exp: NOW + 3600 }), NOW + 3600));
    const { client } = mk(s, (_url, _req, init) => stalledBody(init), { refreshTimeoutMs: 20 });
    await expect(client.refresh({ force: true })).rejects.toMatchObject({
      kind: "transient_network",
    });
  });
});

describe("callback cleanup", () => {
  it("replaces the address with an absolute same-origin URL", async () => {
    const origin = location.origin;
    history.replaceState(null, "", `${origin}/app/cb?code=c&state=s#/plots/42`);
    const jwt = makeJwt({ sub: "u", exp: NOW + 3600 });
    const { client } = mk(new MemoryStorage(), () => jsonRes(tokenResponse(jwt, NOW + 3600)), {
      redirectUri: `${origin}/app/cb`,
      security: { allowInsecureTransport: true },
    });
    seedLogin(client);
    const spy = vi.spyOn(history, "replaceState");
    await client.handleCallback();
    expect(spy.mock.calls[spy.mock.calls.length - 1]?.[2]).toBe(`${origin}/app/cb#/plots/42`);
    spy.mockRestore();
  });
});

describe("cross-tab lifecycle with independent credentials", () => {
  const perTab = (token: StoredToken) => {
    let cur: StoredToken | null = token;
    const s: TokenStorage & { current: () => StoredToken | null } = {
      kind: "custom",
      lifecycleIdentity: "per-tab",
      persistent: true,
      load: () => cur,
      save: (t) => {
        cur = t;
      },
      clear: () => {
        cur = null;
      },
      current: () => cur,
    };
    return s;
  };

  it("a peer's logout makes this tab revoke its own credential", async () => {
    const restore = installFakeBroadcastChannel();
    try {
      const a = mk(
        perTab(stored(makeJwt({ sub: "u", jti: "a", exp: NOW + 3600 }), NOW + 3600)),
        () => jsonRes({}),
        { crossTab: true },
      );
      const bStorage = perTab(stored(makeJwt({ sub: "u", jti: "b", exp: NOW + 3600 }), NOW + 3600));
      const b = mk(bStorage, () => jsonRes({}), { crossTab: true });
      await a.client.logout({ localOnly: true });
      await settle();
      await settle();
      expect(b.sent.filter((s) => s.url === `${BASE}/revoke`).length).toBeGreaterThan(0);
      expect(bStorage.current()).toBeNull();
    } finally {
      restore();
    }
  });

  it("a peer's rejected refresh leaves this tab's own credential alone", async () => {
    const restore = installFakeBroadcastChannel();
    try {
      // Even an identical value in another per-tab store is that tab's own.
      const bJwt = makeJwt({ sub: "u", jti: "same", exp: NOW + 3600 });
      const a = mk(perTab(stored(bJwt, NOW + 3600)), () => jsonRes({ detail: "invalid" }, 401), {
        crossTab: true,
      });
      const bStorage = perTab(stored(bJwt, NOW + 3600));
      mk(bStorage, () => jsonRes({}), { crossTab: true });
      await expect(a.client.refresh({ force: true })).rejects.toThrow();
      await settle();
      await settle();
      expect(bStorage.current()?.accessToken).toBe(bJwt);
    } finally {
      restore();
    }
  });
});

describe("diagnostics", () => {
  it("probes JWKS without cookies", async () => {
    const seen: (RequestCredentials | undefined)[] = [];
    const { client } = mk(new MemoryStorage(), (url, _req, init) => {
      if (url.endsWith("/.well-known/jwks.json")) seen.push(init.credentials);
      return jsonRes({ keys: [] });
    });
    await client.diagnose();
    expect(seen).toEqual(["omit"]);
  });
});
