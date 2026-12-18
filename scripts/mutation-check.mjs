/**
 * Mutation gate.
 *
 * Removing a security control must make its test fail. A regression test that
 * still passes with the control deleted is proving nothing - this catches the
 * "every test green while adversarial probes still reproduce" failure mode.
 *
 * Each mutation edits a source file in place, runs ONE named test, and requires
 * a FAILURE. The file is always restored.
 *
 * Every lease check that guards a distinct continuation is mutated separately,
 * each pinned to the one test that ends the session at exactly that boundary.
 * A single global `assertLease()` mutation would prove only that *some* lease
 * check matters somewhere; it says nothing about the individual call sites, and
 * a boundary with no call site at all would still look covered.
 *
 * ANCHORING: a `find` literal is the `// MUTATION ANCHOR: <label>.` comment line
 * plus the code line(s) it guards, and nothing else. The anchor line is what
 * makes the target unique, so the explanatory prose above it in the source can
 * be rewritten freely without touching this file.
 */
import fs from "node:fs";
import { runTest } from "./mutation-runner.mjs";

const MUTATIONS = [
  // ------------------------------- validation, blocking and storage ordering
  {
    name: "runtime boolean validation removed",
    file: "src/validate.ts",
    find: 'if (typeof value !== "boolean") {',
    replace: "if (false) {",
    test: "tests/config-coercion-and-request-integrity.test.ts",
  },
  {
    name: "logout blocking removed",
    file: "src/client.ts",
    find: "    if (this.gate.blocked()) {",
    replace: "    if (false) {",
    test: "tests/config-coercion-and-request-integrity.test.ts",
  },
  {
    // The control is re-anchoring the owned Request to the VALIDATED absolute
    // href. Passing the caller's original input through instead reintroduces
    // the mutable-URL bug: the caller can change the destination after
    // validation.
    name: "destination re-anchoring removed",
    file: "src/client.ts",
    find: "      request = new Request(dest.href, init);",
    replace: "      request = new Request(input as RequestInfo, init);",
    test: "tests/destination-binding-and-telemetry.test.ts",
  },
  {
    // Erasing an explicitly declared refresh-capable flag lets
    // bearer-from-endpoint accept the credential it exists to exclude.
    name: "refresh-capability preservation removed",
    file: "src/token.ts",
    find: "    t.accessTokenIsRefreshCredential === true || equalTokens ? true : undefined;",
    replace: "    equalTokens ? true : undefined;",
    test: "tests/post-logout-arrivals.test.ts",
  },
  {
    name: "storage serialization removed",
    file: "src/client.ts",
    find: "    const next = this.storageMutation.then(fn, fn);",
    replace: "    const next = Promise.resolve().then(fn);",
    test: "tests/storage-serialization-and-single-flight.test.ts",
  },
  {
    // Paired edit: the `login-started` re-entrancy recheck also refuses to
    // navigate while a lifecycle operation is running, so it covers `login()`
    // even with the admission check gone. Both are removed, which is the only
    // way the admission check itself becomes observable to the pinned test.
    name: "local-logout ownership removed",
    file: "src/client.ts",
    edits: [
      {
        // The admission check itself.
        find:
          "    if (this.gate.lifecycleBusy() || this.gate.blocked()) {\n" +
          "      throw new NotAuthenticatedError(\n" +
          "        `${what} is not available while this client is fail-closed",
        replace:
          "    if (false) {\n" +
          "      throw new NotAuthenticatedError(\n" +
          "        `${what} is not available while this client is fail-closed",
      },
      {
        // ...and the `login-started` re-entrancy recheck, which covers login()
        // even with the admission check gone.
        find:
          "    if (this.gate.lifecycleBusy() || this.gate.blocked()) {\n" +
          "      this.removeSession(this.txnKey());",
        replace: "    if (false) {\n" + "      this.removeSession(this.txnKey());",
      },
    ],
    test: "tests/logout-ownership-under-concurrency.test.ts",
    only: "login() cannot clear a locally owned logout block",
  },
  {
    name: "refresh failure-branch validation removed",
    file: "src/client.ts",
    find:
      "      // MUTATION ANCHOR: refresh failure-branch lease validation.\n" +
      "      this.assertLease(lease);",
    replace: "      // mutated",
    test: "tests/lease-propagation.test.ts",
    only: "a transient NETWORK refresh failure after a peer clear returns no stale token",
  },
  {
    name: "identity-checked single-flight cleanup removed",
    file: "src/storage/serverManaged.ts",
    find: "      if (this.inflight === mine) this.inflight = null;",
    replace: "      this.inflight = null;",
    test: "tests/storage-serialization-and-single-flight.test.ts",
  },
  {
    name: "fragment scrubbing removed",
    file: "src/url.ts",
    find: "  if (!sawProtocol) return hash;",
    replace: "  return hash; // mutated",
    test: "tests/config-coercion-and-request-integrity.test.ts",
  },

  // ------------------------------------------------------- lease call sites
  {
    name: "lease call site 1/10: initial refresh load validation",
    file: "src/client.ts",
    find:
      "    // MUTATION ANCHOR: initial refresh load validation.\n" + "    this.assertLease(lease);",
    replace: "    // mutated",
    test: "tests/lease-propagation.test.ts",
    only: "a refresh whose first storage load resolves after logout fails as session-ended",
  },
  {
    name: "lease call site 2/10: cross-tab-lock validation",
    file: "src/client.ts",
    find:
      "        // MUTATION ANCHOR: cross-tab-lock validation.\n" +
      "        this.assertLease(lease);",
    replace: "        // mutated",
    test: "tests/lease-propagation.test.ts",
    only: "a refresh that acquires the cross-tab lock after logout reads no storage",
  },
  {
    // Paired edit: the public `refresh()` completion check revalidates the same
    // lease on the way out, so it hides every deeper control on this path. The
    // mutation removes both, which is exactly the code shape being guarded
    // against.
    name: "lease call site 3/10: peer-rotation early return",
    file: "src/client.ts",
    edits: [
      {
        find:
          "          // MUTATION ANCHOR: peer-rotation early return.\n" +
          "          this.assertLease(lease);",
        replace: "          // mutated",
      },
      {
        find:
          "    // MUTATION ANCHOR: public refresh() completion lease validation.\n" +
          "    return this.refreshWithOutcome(options.force === true, lease).then((r) => {\n" +
          "      this.assertLease(lease);\n" +
          "      return r.token;\n" +
          "    });",
        replace:
          "    return this.refreshWithOutcome(options.force === true, lease).then((r) => r.token);",
      },
    ],
    test: "tests/lease-propagation.test.ts",
    only: "a peer-rotation early return does not hand back a token read after logout",
  },
  {
    // Paired edit: the public `refresh()` completion check revalidates the same
    // lease on the way out, so it hides every deeper control on this path. The
    // mutation removes both, which is exactly the code shape being guarded
    // against.
    name: "lease call site 4/10: refresh 401 branch validation",
    file: "src/client.ts",
    edits: [
      {
        find:
          "        // MUTATION ANCHOR: refresh 401 branch validation.\n" +
          "        this.assertLease(lease);",
        replace: "        // mutated",
      },
      {
        // Same branch, post-emit half.
        find:
          "          // MUTATION ANCHOR: refresh 401 branch post-emit validation.\n" +
          "          this.assertLease(lease);",
        replace: "          // mutated",
      },
      {
        find:
          "    // MUTATION ANCHOR: public refresh() completion lease validation.\n" +
          "    return this.refreshWithOutcome(options.force === true, lease).then((r) => {\n" +
          "      this.assertLease(lease);\n" +
          "      return r.token;\n" +
          "    });",
        replace:
          "    return this.refreshWithOutcome(options.force === true, lease).then((r) => r.token);",
      },
    ],
    test: "tests/lease-propagation.test.ts",
    only: "a refresh receiving 401 after logout+login does not return the new token",
  },
  {
    name: "lease call site 5/10: fetch response validation",
    file: "src/client.ts",
    find: "    // MUTATION ANCHOR: fetch response validation.\n" + "    this.assertLease(lease);",
    replace: "    // mutated",
    test: "tests/lease-propagation.test.ts",
    only: "an authenticated response arriving after logout is not returned",
  },
  {
    // Two edits, deliberately: reverting the retry to the PUBLIC refresh() is
    // only observable once the post-response check is also gone, because that
    // check would otherwise stop the operation before the retry begins.
    // Together they reconstruct the code shape this control guards against: a
    // retry that abandons the original lease and adopts a fresh one.
    name: "lease call site 6/10: fetch retry lease propagation",
    file: "src/client.ts",
    edits: [
      {
        find: "          token = await this.forcedRefresh(lease, token);",
        replace: "          token = await this.refresh({ force: true });",
      },
      {
        find:
          "    // MUTATION ANCHOR: fetch response validation.\n" + "    this.assertLease(lease);",
        replace: "    // mutated",
      },
    ],
    test: "tests/lease-propagation.test.ts",
    only: "an eligible 401 arriving after a new login does not refresh or retry",
  },
  {
    name: "lease call site 7/10: server-managed post-CSRF validation",
    file: "src/client.ts",
    find:
      "      // MUTATION ANCHOR: server-managed post-CSRF validation.\n" +
      "      this.assertLease(lease);",
    replace: "      // mutated",
    test: "tests/lease-propagation.test.ts",
    only: "a refresh waiting on CSRF after logout sends no health request and returns no token",
  },
  {
    name: "lease call site 8/10: retained failed-logout block",
    file: "src/client.ts",
    find: "            this.retainLogoutFailureBlock();",
    replace: "            void 0; // mutated",
    test: "tests/lease-propagation.test.ts",
    only: "after a rejected local clear, getToken() remains blocked",
  },
  {
    name: "lease call site 9/10: queued token snapshot",
    file: "src/client.ts",
    find:
      "        invalidate.push(...this.credentials.drainForInvalidation());\n" +
      "        if (sm) {",
    replace: "        if (sm) { // mutated",
    test: "tests/lease-propagation.test.ts",
    only: "a token still inside storage.save() when logout begins is revoked",
  },
  {
    name: "lease call site 10/10: retired peer-operation handling",
    file: "src/client.ts",
    find:
      "      if (this.isRetiredPeerOperation(key)) return;\n" +
      "      const tracked = this.peerOperations.get(key);",
    replace: "      const tracked = this.peerOperations.get(key);",
    test: "tests/lease-propagation.test.ts",
    only: "a retired peer operation's terminal message does not kill the new session",
  },

  // ----------------------------------------------------- recovery lifecycle
  {
    // The registry is the ONLY thing that remembers a credential whose
    // revocation failed. Dropping the retention makes the second logout send
    // nothing and report success.
    name: "recovery 1/9: failed revocation removed from retry registry",
    file: "src/client.ts",
    find: "      if (anyFailed) this.credentials.retain(current);",
    replace: "      if (false) this.credentials.retain(current);",
    test: "tests/recovery-lifecycle.test.ts",
    only: "a retained credential is resent to /revoke",
  },
  {
    name: "recovery 2/9: successful local recovery no longer releases peer blocks",
    file: "src/client.ts",
    find: "          this.resolveAllRecoveryBlocks();",
    replace: "          this.releaseLogoutFailureBlock();",
    test: "tests/recovery-lifecycle.test.ts",
    only: "a completed logout releases a peer-owned block",
  },
  {
    name: "recovery 3/9: pending peer clear no longer refuses login",
    file: "src/client.ts",
    edits: [
      {
        find:
          "      // MUTATION ANCHOR: pending peer clear blocks login.\n" +
          "      this.gate.beginPendingOp();",
        replace: "      // mutated",
      },
      {
        // Paired: "refuse login in every fail-closed state" also refuses while
        // this block is held, so it shadows the control under test. Both are
        // removed to make that control observable again.
        find: "    if (this.gate.lifecycleBusy() || this.gate.blocked()) {\n      throw new NotAuthenticatedError(\n        `${what} is not available while this client is fail-closed",
        replace:
          "    if (false) {\n      throw new NotAuthenticatedError(\n        `${what} is not available while this client is fail-closed",
      },
    ],
    test: "tests/recovery-lifecycle.test.ts",
    only: "an unsettled peer clear refuses login",
  },
  {
    name: "recovery 4/9: terminal refresh generation invalidation removed",
    file: "src/client.ts",
    find:
      "    const held = this.gate.blockLocal();\n" +
      "    this.gate.terminate();\n" +
      "    this.gate.beginPendingOp();",
    replace: "    const held = this.gate.block();\n    this.gate.beginPendingOp();",
    test: "tests/recovery-lifecycle.test.ts",
    only: "a terminal refresh invalidates an unrelated in-flight lease",
  },
  {
    name: "recovery 5/9: terminal clear-failure retention removed",
    file: "src/client.ts",
    find:
      "        // MUTATION ANCHOR: terminal clear-failure retention.\n" +
      "        this.retainTerminalFailureBlock();",
    replace: "        void 0; // mutated",
    test: "tests/recovery-lifecycle.test.ts",
    only: "a terminal transition whose clear fails stays blocked",
  },
  {
    // This IS the ordering: moving the scrub back after the blocked-state
    // assertion is the leak - a callback refused because the session is blocked
    // keeps `code` and `state` in the address bar and browser history.
    name: "recovery 6/9: callback scrub moved after the blocked-state assertion",
    file: "src/client.ts",
    edits: [
      {
        find:
          "    // MUTATION ANCHOR: callback scrub precedes lifecycle rejection.\n" +
          "    this.scrubCallbackParams(u, isCurrentLocation);\n" +
          '    this.assertBrowserCodeFlowAllowed("handleCallback()");\n' +
          "    this.assertNotLoggingOut();",
        replace:
          '    this.assertBrowserCodeFlowAllowed("handleCallback()");\n' +
          "    this.assertNotLoggingOut();\n" +
          "    this.scrubCallbackParams(u, isCurrentLocation);",
      },
    ],
    test: "tests/recovery-lifecycle.test.ts",
    only: "a callback refused by the blocked-session check is already scrubbed",
  },
  {
    // Both halves of the same control: the check that runs immediately after
    // the `token-refreshed` listeners, and the one in the public `refresh()`
    // completion handler. Removing either alone leaves the other covering the
    // path, so the pair is what makes the re-entrancy guard observable.
    name: "recovery 7/9: post-event lease validation removed",
    file: "src/client.ts",
    edits: [
      {
        find:
          "    // MUTATION ANCHOR: post-event lease validation.\n" + "    this.assertLease(lease);",
        replace: "    // mutated",
      },
      {
        find:
          "    // MUTATION ANCHOR: public refresh() completion lease validation.\n" +
          "    return this.refreshWithOutcome(options.force === true, lease).then((r) => {\n" +
          "      this.assertLease(lease);\n" +
          "      return r.token;\n" +
          "    });",
        replace:
          "    return this.refreshWithOutcome(options.force === true, lease).then((r) => r.token);",
      },
    ],
    test: "tests/recovery-lifecycle.test.ts",
    only: "a logout started by a token-refreshed listener wins",
  },
  {
    name: "recovery 8/9: orphan revocation result ignored",
    file: "src/client.ts",
    find:
      "    // MUTATION ANCHOR: orphan revocation result inspected.\n" +
      "    if (outcome.some((o) => o.error !== null)) this.noteOrphanRetained();",
    replace: "    void outcome; // mutated: revokeAll RETURNS its error, it does not throw",
    test: "tests/recovery-lifecycle.test.ts",
    only: "a failed orphan revocation is not reported as clean",
  },
  {
    // Two edits: both mechanisms that made a new generation wait on an old
    // one - the `settled` chain and the page-local lock chain key.
    name: "recovery 9/9: cross-generation refresh waiting restored",
    file: "src/client.ts",
    edits: [
      {
        find:
          "    const settled: Promise<RefreshOutcome | null> =\n" +
          "      current && current.generation === lease.generation\n" +
          "        ? current.promise.then(",
        replace:
          "    const settled: Promise<RefreshOutcome | null> =\n" +
          "      current\n" +
          "        ? current.promise.then(",
      },
      {
        find: "      `${this.channelName}:refresh:${lease.generation}`,",
        replace: "      `${this.channelName}:refresh`,",
      },
    ],
    test: "tests/recovery-lifecycle.test.ts",
    only: "a new generation's refresh starts without the old one settling",
  },
  {
    name: "recovery: diagnose() hides the recovery state",
    file: "src/client.ts",
    find: "    if (this.gate.hasRetained() || this.credentials.hasPending()) {",
    replace: "    if (false) {",
    test: "tests/recovery-lifecycle.test.ts",
    only: "diagnose() fails while a recovery state is held",
  },

  // --------------------------------------------------- recovery bookkeeping
  {
    // Comparing the sizes and returning a handle recorded nowhere makes the
    // capacity limit unenforceable: no caller can ever occupy a slot.
    name: "recovery bookkeeping 1/9: reservations do not occupy a slot",
    file: "src/recovery.ts",
    find: '    const handle = Symbol("credential-operation");\n    this.reserved.add(handle);',
    replace: '    const handle = Symbol("credential-operation");',
    test: "tests/credential-registry-accounting.test.ts",
    only: "with capacity 1, a second reservation is refused",
  },
  {
    name: "recovery bookkeeping 2/9: failed operations never give their slot back",
    file: "src/recovery.ts",
    find: "  releaseReservation(handle: CredentialHandle): void {\n    this.reserved.delete(handle);",
    replace:
      "  releaseReservation(handle: CredentialHandle): void {\n    if (false) this.reserved.delete(handle);",
    test: "tests/credential-registry-accounting.test.ts",
    only: "a failed callback exchange does not leak its reservation",
  },
  {
    name: "recovery bookkeeping 3/9: drained reservations are not marked cancelled",
    file: "src/recovery.ts",
    find: "    for (const handle of this.reserved) this.cancelled.add(handle);",
    replace: "    // mutated",
    test: "tests/credential-registry-accounting.test.ts",
    only: "a drained reservation classifies its late mint as an orphan",
  },
  {
    name: "recovery bookkeeping 4/9: discarded server-managed mints are dropped",
    file: "src/storage/serverManaged.ts",
    find: "        if (token) this.reportDiscardedMint(token);",
    replace: "        // mutated",
    test: "tests/credential-registry-accounting.test.ts",
    only: "a token minted after logout is revoked, not silently dropped",
  },
  {
    name: "recovery bookkeeping 5/9: terminal transition forgets the known credential",
    file: "src/client.ts",
    find: "    if (options.known) invalidate.push(options.known);",
    replace: "    void options.known; // mutated",
    test: "tests/credential-registry-accounting.test.ts",
    only: "a split-token terminal 401 still revokes the access token",
  },
  {
    name: "recovery bookkeeping 6/9: peer operations collapse to one",
    file: "src/client.ts",
    find: "  private peerKey(message: { tabId: string; operationId: string }): string {\n    return `${message.tabId}\\u0000${message.operationId}`;",
    replace:
      '  private peerKey(message: { tabId: string; operationId: string }): string {\n    void message; return "the-one-and-only-peer-operation";',
    test: "tests/credential-registry-accounting.test.ts",
    only: "one peer's terminal message does not unblock while another is outstanding",
  },
  {
    name: "recovery bookkeeping 7/9: terminal messages are not bound to a session",
    file: "src/client.ts",
    find: "      if (!tracked && !this.messageTargetsThisSession(message)) return;",
    replace: "      // mutated",
    test: "tests/credential-registry-accounting.test.ts",
    only: "a terminal message for an operation never seen cannot clear a new session",
  },
  {
    name: "recovery bookkeeping 8/9: login admitted in a retained fail-closed state",
    file: "src/client.ts",
    find: "    if (this.gate.lifecycleBusy() || this.gate.blocked()) {\n      throw new NotAuthenticatedError(\n        `${what} is not available while this client is fail-closed",
    replace:
      "    if (this.gate.lifecycleBusy()) {\n      throw new NotAuthenticatedError(\n        `${what} is not available while this client is fail-closed",
    test: "tests/credential-registry-accounting.test.ts",
    only: "after a failed peer clear, beginLogin() and login() throw and write nothing",
  },
  {
    name: "recovery bookkeeping 9/9: clear failures reported as a memory mirror",
    file: "src/client.ts",
    find:
      "    this.emit({\n" +
      '      type: "session-clear-failed",\n' +
      "      scope,\n" +
      '      reasonCode: "storage-threw",\n' +
      "      blocked: true,\n" +
      "    });",
    replace:
      "    this.emit({\n" +
      '      type: "storage-write-failed",\n' +
      '      phase: "refresh",\n' +
      '      reasonCode: "storage-threw",\n' +
      '      token: { tokenType: "Bearer", expiresAt: 0, sessionVersion: "unavailable" },\n' +
      "      degradedToMemory: false,\n" +
      "    });",
    test: "tests/credential-registry-accounting.test.ts",
    only: "a peer clear failure reports a clear failure, not a memory mirror",
  },
  {
    // Beyond the nine: the duplicate-suppression and the try/finally cleanup.
    name: "recovery bookkeeping: duplicate peer messages take a second block",
    file: "src/client.ts",
    find: "      if (this.peerOperations.has(key)) return;",
    replace: "      // mutated",
    test: "tests/credential-registry-accounting.test.ts",
    only: "a duplicate peer session-cleared does not take a second block",
  },

  // -------------------------------------------------------- session binding
  {
    name: "session binding 1/4: logout binds from stale state, not the snapshot",
    file: "src/client.ts",
    find:
      "    const endingSessionVersion =\n" +
      "      activeToken?.sessionVersion ?? retry?.owned[0] ?? this.currentSessionVersion ?? undefined;",
    replace: "    const endingSessionVersion = this.currentSessionVersion ?? undefined;",
    test: "tests/session-binding.test.ts",
    only: "a logout from an unobserved stored token still carries the fingerprint",
  },
  {
    name: "session binding 2/4: a verified token update is not adopted",
    file: "src/client.ts",
    find:
      "          // MUTATION ANCHOR: adoption of a verified token update.\n" +
      "          this.adoptObservedSession(token);",
    replace: "          // mutated",
    test: "tests/session-binding.test.ts",
    only: "after token-updated for B, a session-cleared bound to B is honoured",
  },
  {
    name: "session binding 3/4: session-cleared skips the targeting decision",
    file: "src/client.ts",
    find:
      "      // MUTATION ANCHOR: stale session-cleared rejection.\n" +
      "      if (!this.messageTargetsThisSession(message)) return;",
    replace:
      "      if (\n" +
      "        message.sessionVersion !== undefined &&\n" +
      "        this.currentSessionVersion !== null &&\n" +
      "        message.sessionVersion !== this.currentSessionVersion\n" +
      "      ) {\n" +
      "        return;\n" +
      "      }",
    test: "tests/session-binding.test.ts",
    only: "a versionless clear that predates the session is refused",
  },
  {
    // Both checks guard the same continuation: the read, and the window
    // between verifying the fingerprint and acting on it. Either alone still
    // covers the path, so the pair is what makes the control observable.
    name: "session binding 4/4: token-updated has no post-await lifecycle check",
    file: "src/client.ts",
    edits: [
      {
        find:
          "          // MUTATION ANCHOR: post-await lifecycle validation in token-updated.\n" +
          "          if (!lease.valid()) return;\n" +
          "          if (!raw) return;",
        replace: "          if (!raw) return;",
      },
      {
        find:
          "          if (summary.sessionVersion !== message.sessionVersion) return;\n" +
          "          if (!lease.valid()) return;",
        replace: "          if (summary.sessionVersion !== message.sessionVersion) return;",
      },
    ],
    test: "tests/session-binding.test.ts",
    only: "a read that resolves after logout and a replacement login does nothing",
  },

  // ------------------------------------------------------ topology identity
  {
    // The architectural control: an access-token fingerprint is NOT a universal
    // session identifier. Forcing every deployment back to
    // "shared-credential" is the bug this exists to prevent.
    name: "topology 1/2: every storage treated as a shared credential",
    file: "src/client.ts",
    find:
      "  const declared = (storage as { lifecycleIdentity?: unknown }).lifecycleIdentity;\n" +
      "  const claimed = claimedLifecycleIdentity(storage);",
    replace:
      '  if (storage) return "shared-credential"; // mutated\n' +
      "  const declared = (storage as { lifecycleIdentity?: unknown }).lifecycleIdentity;\n" +
      "  const claimed = claimedLifecycleIdentity(storage);",
    test: "tests/lifecycle-topology.test.ts",
    only: "a completed logout in one tab clears another tab's own token",
  },
  {
    name: "topology 2/2: peer lifecycle does not invalidate the managed cache",
    file: "src/client.ts",
    find: "    (this.storage as { invalidateCache?: () => void }).invalidateCache?.();\n    if (!this.acknowledgeNoRevocation) {",
    replace: "    if (!this.acknowledgeNoRevocation) {",
    test: "tests/lifecycle-topology.test.ts",
    only: "a server-managed storage whose clear() spares its cache is still invalidated",
  },

  // ------------------------------------------ establishment and declaration
  {
    name: "establishment 1/6: first observation establishes a session again",
    file: "src/client.ts",
    find:
      "    if (options.established) {\n" +
      "      this.sessionEstablishedAt = wallClockMs();\n" +
      "    }",
    replace:
      "    if (options.established || this.currentSessionVersion === null) {\n" +
      "      this.sessionEstablishedAt = wallClockMs();\n" +
      "    }",
    test: "tests/session-establishment-and-declaration.test.ts",
    only: "a managed-bearer late listener honours the terminal logout",
  },
  {
    name: "establishment 2/6: the terminal message skips invalidation",
    file: "src/client.ts",
    find: "  ): Promise<void> {\n    return this.peerClear(mirror, ending, issuedBefore);",
    replace: "  ): Promise<void> {\n    return Promise.resolve();",
    test: "tests/session-establishment-and-declaration.test.ts",
    only: "a preloaded per-tab credential is not a newer session",
  },
  {
    name: "declaration 3/6: topology inferred from persistence again",
    file: "src/client.ts",
    find: '  if (crossTabEnabled) {\n    throw new AuthError(\n      "AuthConfig.storage.lifecycleIdentity is required when cross-tab " +',
    replace:
      '  if (storage.persistent === true) return "shared-credential";\n' +
      '  if (crossTabEnabled) {\n    throw new AuthError(\n      "AuthConfig.storage.lifecycleIdentity is required when cross-tab " +',
    test: "tests/session-establishment-and-declaration.test.ts",
    only: "a custom storage with cross-tab enabled must declare its topology",
  },
  {
    name: "declaration 4/6: the custom declaration is ignored",
    file: "src/client.ts",
    find: "  const declared = (storage as { lifecycleIdentity?: unknown }).lifecycleIdentity;",
    replace: "  const declared = undefined as unknown;",
    test: "tests/session-establishment-and-declaration.test.ts",
    only: "a persistent shared custom storage is shared-credential",
  },
  {
    name: "declaration 5/6: a missing or invalid declaration is accepted",
    file: "src/client.ts",
    find:
      "  if (crossTabEnabled) {\n" +
      "    throw new AuthError(\n" +
      '      "AuthConfig.storage.lifecycleIdentity is required when cross-tab " +\n' +
      '        "coordination is enabled',
    replace:
      "  if (false) {\n" +
      "    throw new AuthError(\n" +
      '      "AuthConfig.storage.lifecycleIdentity is required when cross-tab " +\n' +
      '        "coordination is enabled',
    test: "tests/session-establishment-and-declaration.test.ts",
    only: "a non-persistent custom storage must declare its topology too",
  },
  {
    name: "establishment 6/6: newer-callback-session protection removed",
    file: "src/client.ts",
    find:
      "  private startedAfterOurSession(message: { startedAt: number }): boolean {\n" +
      "    if (this.sessionEstablishedAt === 0) return true;\n" +
      "    return message.startedAt >= this.sessionEstablishedAt;",
    replace:
      "  private startedAfterOurSession(message: { startedAt: number }): boolean {\n" +
      "    void message;\n" +
      "    return true;",
    test: "tests/lifecycle-topology.test.ts",
    only: "a stale operation cannot clear a genuinely newer per-tab session",
  },

  // --------------------------------------------- the declaration is universal
  {
    // Reinstates the shortcut the declaration requirement removes: recognise a
    // `kind` string and return an identity before the requirement is reached.
    // Pinned to the impersonation test, so the kill is the bypass reappearing -
    // not some unrelated constructor failure.
    name: "declaration: a `kind` claim waives the requirement again",
    file: "src/client.ts",
    find: "    return declared as LifecycleIdentity;\n" + "  }\n\n" + "  if (crossTabEnabled) {",
    replace:
      "    return declared as LifecycleIdentity;\n" +
      "  }\n\n" +
      "  if (claimed) return claimed; // mutated\n\n" +
      "  if (crossTabEnabled) {",
    test: "tests/topology-declaration-integrity.test.ts",
    only: 'an undeclared storage claiming kind="cookie" is refused (cookie)',
  },

  // ---- beyond the ten lease call sites: the peer-side counterpart of site 8.
  {
    name: "peer clear-failure block retention removed",
    file: "src/client.ts",
    edits: [
      {
        find: "          this.gate.retain(owned);\n          this.recoveryBlocks.add(owned);",
        replace: "          this.gate.release(owned); // mutated",
      },
      {
        // Paired: "refuse login in every fail-closed state" also refuses while
        // this block is held, so it shadows the control under test. Both are
        // removed to make that control observable again.
        find: "    if (this.gate.lifecycleBusy() || this.gate.blocked()) {\n      throw new NotAuthenticatedError(\n        `${what} is not available while this client is fail-closed",
        replace:
          "    if (false) {\n      throw new NotAuthenticatedError(\n        `${what} is not available while this client is fail-closed",
      },
    ],
    test: "tests/lease-propagation.test.ts",
    only: "beginLogin() does not expose a token a failed peer clear left behind",
  },
  // ---- review regressions
  {
    name: "empty re-load lease check removed",
    file: "src/client.ts",
    find: "          // MUTATION ANCHOR: empty re-load validation.\n          this.assertLease(lease);",
    replace: "          // MUTATION ANCHOR: empty re-load validation.",
    test: "tests/review-regressions.test.ts",
    only: "leaves the new login alone when its delayed re-read comes back empty",
  },
  {
    name: "peer adoption from per-tab storage",
    file: "src/client.ts",
    find: '    if (this.lifecycleIdentity !== "shared-credential") return false;',
    replace: "",
    test: "tests/review-regressions.test.ts",
    only: "does not adopt a newer token of the same subject from per-tab storage",
  },
  {
    name: "peer adoption of an older token",
    file: "src/client.ts",
    find: "    if (latest.expiresAt <= current.expiresAt) return false;",
    replace: "",
    test: "tests/review-regressions.test.ts",
    only: "does not adopt an older token or another subject from shared storage",
  },
  {
    name: "peer adoption across subjects",
    file: "src/client.ts",
    find: "    return sameLogin(current, latest);",
    replace: "    return true;",
    test: "tests/review-regressions.test.ts",
    only: "does not adopt an older token or another subject from shared storage",
  },
  {
    name: "no-cors refusal removed",
    file: "src/client.ts",
    find: '    if (request.mode === "no-cors") {',
    replace: "    if (false) {",
    test: "tests/review-regressions.test.ts",
    only: "refuses no-cors before sending anything",
  },
  {
    name: "retry on a caller-owned Authorization",
    file: "src/client.ts",
    find: "      !callerOwnsAuthorization &&\n",
    replace: "",
    test: "tests/review-regressions.test.ts",
    only: "does not rotate its own token for a 401 on the caller's Authorization",
  },
  {
    name: "failed logout snapshot treated as empty",
    file: "src/client.ts",
    find: "            // MUTATION ANCHOR: failed logout snapshot.\n            snapshotFailed = true;",
    replace: "            // MUTATION ANCHOR: failed logout snapshot.",
    test: "tests/review-regressions.test.ts",
    only: "reports an incomplete logout, keeps the credential and revokes it on retry",
  },
  {
    name: "logout leaves the pending login",
    file: "src/client.ts",
    find: "    // MUTATION ANCHOR: logout ends the pending login.\n    this.removeSession(this.txnKey());\n    this.removeSession(this.nextKey());",
    replace: "    // MUTATION ANCHOR: logout ends the pending login.",
    test: "tests/review-regressions.test.ts",
    only: "a login started before logout cannot complete after it",
  },
  {
    name: "stale return path kept on login",
    file: "src/client.ts",
    find: "      // MUTATION ANCHOR: stale return path cleared on login.\n      this.removeSession(this.nextKey());",
    replace: "      // MUTATION ANCHOR: stale return path cleared on login.",
    test: "tests/review-regressions.test.ts",
    only: "a login without next drops an earlier return path",
  },
  {
    name: "userinfo returned after logout",
    file: "src/client.ts",
    find: "    // MUTATION ANCHOR: userinfo decoded after logout.\n    this.assertLease(lease);",
    replace: "    // MUTATION ANCHOR: userinfo decoded after logout.",
    test: "tests/review-regressions.test.ts",
    only: "userinfo does not return a profile decoded after logout",
  },
  {
    name: "token pull sent after a clear",
    file: "src/storage/serverManaged.ts",
    find: "      // MUTATION ANCHOR: no token pull after a clear.\n      if (this.epoch !== startedAt) return { token: null };",
    replace: "      // MUTATION ANCHOR: no token pull after a clear.",
    test: "tests/review-regressions.test.ts",
    only: "sends no token request once a clear happened during the CSRF lookup",
  },
  {
    name: "relative callback cleanup URL",
    file: "src/client.ts",
    find: '    // MUTATION ANCHOR: absolute callback cleanup URL.\n    history.replaceState(history.state, "", u.href);',
    replace:
      '    // MUTATION ANCHOR: absolute callback cleanup URL.\n    history.replaceState(history.state, "", u.pathname + u.search + u.hash);',
    test: "tests/review-regressions.test.ts",
    only: "replaces the address with an absolute same-origin URL",
  },
  {
    name: "peer logout leaves per-tab credentials unrevoked",
    file: "src/client.ts",
    find: '    // MUTATION ANCHOR: peer logout revokes per-tab credentials.\n    if (this.lifecycleIdentity === "per-tab" && !this.acknowledgeNoRevocation) {',
    replace: "    // MUTATION ANCHOR: peer logout revokes per-tab credentials.\n    if (false) {",
    test: "tests/review-regressions.test.ts",
    only: "a peer's logout makes this tab revoke its own credential",
  },
  {
    name: "expiry broadcast ignores the sharing model",
    file: "src/client.ts",
    edits: [
      {
        find: '    // MUTATION ANCHOR: expiry broadcast follows the sharing model.\n    return this.lifecycleIdentity === "shared-credential";',
        replace:
          "    // MUTATION ANCHOR: expiry broadcast follows the sharing model.\n    return true;",
      },
    ],
    test: "tests/review-regressions.test.ts",
    only: "a peer's rejected refresh leaves this tab's own credential alone",
  },
  {
    name: "JWKS probe sends cookies",
    file: "src/client.ts",
    find: '        // MUTATION ANCHOR: unauthenticated JWKS probe.\n        credentials: "omit",',
    replace: "        // MUTATION ANCHOR: unauthenticated JWKS probe.",
    test: "tests/review-regressions.test.ts",
    only: "probes JWKS without cookies",
  },
  {
    name: "refresh continues a different login under the lock",
    file: "src/client.ts",
    find: "        // MUTATION ANCHOR: refresh refuses a different login under the lock.\n        if (!sameLogin(expected ?? start, latest)) throw new LoginChangedError();",
    replace: "        // MUTATION ANCHOR: refresh refuses a different login under the lock.",
    test: "tests/session-ownership.test.ts",
    only: "refresh() does not hand back another login found under the lock",
  },
  {
    name: "opaque tokens count as the same login",
    file: "src/client.ts",
    find: "  if (!x || !y) return false;",
    replace: "  if (!x || !y) return true;",
    test: "tests/session-ownership.test.ts",
    only: "treats tokens without readable claims as unknown, not as the same login",
  },
  {
    name: "rejected refresh clears another login",
    file: "src/client.ts",
    find: "        // MUTATION ANCHOR: rejected refresh keeps another login.\n        if (latest && this.sharesCredential() && !sameLogin(current, latest)) {",
    replace:
      "        // MUTATION ANCHOR: rejected refresh keeps another login.\n        if (false) {",
    test: "tests/round-two.test.ts",
    only: "keeps a different login after a late refresh returns 401",
  },
  {
    name: "refresh result saved over another login",
    file: "src/client.ts",
    find: "          // MUTATION ANCHOR: refresh result saved only over its own source.\n          if (expectStored !== undefined && base !== expectStored) {",
    replace:
      "          // MUTATION ANCHOR: refresh result saved only over its own source.\n          if (false) {",
    test: "tests/round-two.test.ts",
    only: "keeps a different login after a late refresh returns 200",
  },
  {
    name: "terminal clear removes an unexpected value",
    file: "src/client.ts",
    find: "            // MUTATION ANCHOR: terminal clear only of the expected value.\n            if (stored !== options.expectStored) return;",
    replace: "            // MUTATION ANCHOR: terminal clear only of the expected value.",
    test: "tests/session-ownership.test.ts",
    only: "a rejected refresh does not clear a login written between its read and its clear",
  },
  {
    name: "peer clear removes another session",
    file: "src/client.ts",
    find: '      // MUTATION ANCHOR: peer clear only of the session it names.\n      if (raw && canonicalizeStoredToken(raw, "storage").sessionVersion !== ending) return own;',
    replace: "      // MUTATION ANCHOR: peer clear only of the session it names.",
    test: "tests/session-ownership.test.ts",
    only: "a delayed terminal logout does not clear a login completed after the first clear",
  },
  {
    name: "retry with a token that does not continue the sent login",
    file: "src/client.ts",
    find: "      // MUTATION ANCHOR: retry only with a continuation of the sent login.\n      if (r.from !== sent.sessionVersion && !sameLogin(sent, r.token)) {",
    replace:
      "      // MUTATION ANCHOR: retry only with a continuation of the sent login.\n      if (false) {",
    test: "tests/session-ownership.test.ts",
    only: "a retry that joins a refresh for another login does not resend with it",
  },
  {
    name: "failed logout snapshot announced to peers",
    file: "src/client.ts",
    find: "    // MUTATION ANCHOR: failed snapshot is not announced.\n    if (!snapshotFailed) {",
    replace: "    // MUTATION ANCHOR: failed snapshot is not announced.\n    if (true) {",
    test: "tests/round-two.test.ts",
    only: "still revokes on retry if the first shared snapshot failed",
  },
  {
    name: "peer reports logout with revocations pending",
    file: "src/client.ts",
    find: '          if (!this.credentials.hasPending()) this.emit({ type: "logout", localOnly: true });',
    replace: '          this.emit({ type: "logout", localOnly: true });',
    test: "tests/round-two.test.ts",
    only: "reports completion only after this tab's revocation succeeds (503)",
  },
  {
    name: "logout retry gets a new operation",
    file: "src/client.ts",
    find: "    const { operationId, startedAt } = retry ?? {",
    replace: "    const { operationId, startedAt } = null ?? {",
    test: "tests/session-ownership.test.ts",
    only: "a successful retry releases what the failed attempt blocked in other tabs",
  },
  {
    name: "peer session-cleared keeps an earlier login",
    file: "src/client.ts",
    find: '      // MUTATION ANCHOR: peer logout cancels earlier logins.\n      if (message.reason === "user-logout") this.cancelLoginsBefore(message.startedAt);',
    replace: "      // MUTATION ANCHOR: peer logout cancels earlier logins.",
    test: "tests/session-ownership.test.ts",
    only: "cancels a login started before the peer's logout (session-cleared only)",
  },
  {
    name: "terminal logout keeps an earlier login",
    file: "src/client.ts",
    find: '      // MUTATION ANCHOR: terminal logout cancels earlier logins.\n      if (message.reason === "user-logout") this.cancelLoginsBefore(message.startedAt);',
    replace: "      // MUTATION ANCHOR: terminal logout cancels earlier logins.",
    test: "tests/session-ownership.test.ts",
    only: "cancels a login started before the peer's logout (logout only)",
  },
  {
    name: "peer logout cancels a later login",
    file: "src/client.ts",
    find: '    // MUTATION ANCHOR: a later login survives a peer logout.\n    if (typeof began === "number" && began > startedAt) return;',
    replace: "    // MUTATION ANCHOR: a later login survives a peer logout.",
    test: "tests/session-ownership.test.ts",
    only: "keeps a login started after the peer's logout began",
  },
  {
    name: "expired broker refresh result accepted",
    file: "src/client.ts",
    find: "    // MUTATION ANCHOR: expired broker refresh result refused.\n    if (isExpired(token.expiresAt, this.now(), 0)) {",
    replace: "    // MUTATION ANCHOR: expired broker refresh result refused.\n    if (false) {",
    test: "tests/refresh-results.test.ts",
    only: "broker: no token-refreshed event and no request with the expired token",
  },
  {
    name: "expired managed refresh result accepted",
    file: "src/client.ts",
    find: "    // MUTATION ANCHOR: expired managed refresh result refused.\n    if (token && isExpired(token.expiresAt, this.now(), 0)) {",
    replace: "    // MUTATION ANCHOR: expired managed refresh result refused.\n    if (false) {",
    test: "tests/refresh-results.test.ts",
    only: "managed: an expired provider token is not reported as a refresh",
  },
  {
    name: "refused managed refresh keeps the cache",
    file: "src/client.ts",
    find: '      // MUTATION ANCHOR: a refused managed refresh drops the cache.\n      if (kind === "terminal_invalid_session") {',
    replace:
      "      // MUTATION ANCHOR: a refused managed refresh drops the cache.\n      if (false) {",
    test: "tests/refresh-results.test.ts",
    only: "drops the cached token when the backend refuses the session",
  },
  {
    name: "older managed pull replaces a newer result",
    file: "src/storage/serverManaged.ts",
    find: "      // MUTATION ANCHOR: an older pull never replaces a newer result.\n      if (seq < this.committedSeq) return this.cache;",
    replace: "      // MUTATION ANCHOR: an older pull never replaces a newer result.",
    test: "tests/managed-round-three.test.ts",
    only: "keeps the refresh result when a cold load finishes last",
  },
  {
    name: "custom managed adapters lose refresh",
    file: "src/client.ts",
    find: '        // MUTATION ANCHOR: custom managed adapters refresh by clear and load.\n        await this.runStorageMutation(() => this.storage.clear("manual"));',
    replace: "        // MUTATION ANCHOR: custom managed adapters refresh by clear and load.",
    test: "tests/managed-round-three.test.ts",
    only: "still refreshes existing managed adapters using the public TokenStorage interface",
  },
  {
    name: "memory recovery skips its divergence point",
    file: "src/client.ts",
    find: "        // MUTATION ANCHOR: memory recovery compares against its divergence point.\n        this.degraded\n          ? this.sharesCredential()\n            ? this.degradedFrom\n            : undefined\n          : current.sessionVersion,",
    replace:
      "        // MUTATION ANCHOR: memory recovery compares against its divergence point.\n        this.degraded ? undefined : current.sessionVersion,",
    test: "tests/ownership-round-three.test.ts",
    only: "keeps the right login when writes recover (replacement = true)",
  },
  {
    name: "memory copy ignores a logout of its shared login",
    file: "src/client.ts",
    find: "          // MUTATION ANCHOR: a memory copy follows the shared login it came from.\n          (this.degraded !== null && message.sessionVersion === this.degradedFrom)",
    replace:
      "          // MUTATION ANCHOR: a memory copy follows the shared login it came from.\n          false",
    test: "tests/ownership-round-three.test.ts",
    only: "retires the memory copy when a peer logs out the original shared login",
  },
  {
    name: "peer logout leaves the memory copy unrevoked",
    file: "src/client.ts",
    find: "      // MUTATION ANCHOR: peer logout revokes the memory copy.\n      if (mirror) own.push(mirror);",
    replace: "      // MUTATION ANCHOR: peer logout revokes the memory copy.",
    test: "tests/ownership-round-three.test.ts",
    only: "retires the memory copy when a peer logs out the original shared login",
  },
  {
    name: "peer logout leaves issued credentials to their operations",
    file: "src/client.ts",
    find: "      // MUTATION ANCHOR: peer logout takes earlier issued credentials.\n      if (issuedBefore !== undefined)\n        own.push(...this.credentials.drainForInvalidation(issuedBefore));",
    replace: "      // MUTATION ANCHOR: peer logout takes earlier issued credentials.",
    test: "tests/session-ownership.test.ts",
    only: "a peer revokes a queued callback credential before it reports logout",
  },
  {
    name: "callback revokes a credential a logout already took",
    file: "src/client.ts",
    find: "        // MUTATION ANCHOR: an unstored callback credential is accounted for.\n        if (this.credentials.wasDrained(handle)) this.credentials.release(handle);\n        else await this.disownOrphanCredential(handle, token);",
    replace:
      "        // MUTATION ANCHOR: an unstored callback credential is accounted for.\n        await this.disownOrphanCredential(handle, token);",
    test: "tests/ownership-round-three.test.ts",
    only: "a peer logout accounts for a callback result queued for the write lock",
  },
  {
    name: "logout retry takes a later login",
    file: "src/client.ts",
    find: "            // MUTATION ANCHOR: a logout retry only takes the login it started for.\n            if (active && retry && !owned.has(active.sessionVersion)) {",
    replace:
      "            // MUTATION ANCHOR: a logout retry only takes the login it started for.\n            if (false) {",
    test: "tests/ownership-round-three.test.ts",
    only: "a retry after a failed revoke does not remove a later login",
  },
  {
    name: "logout clears a login written during its snapshot",
    file: "src/client.ts",
    find: "                // MUTATION ANCHOR: logout keeps a login written during its snapshot.\n                if (now !== active.sessionVersion) foreign = true;",
    replace:
      "                // MUTATION ANCHOR: logout keeps a login written during its snapshot.",
    test: "tests/ownership-round-three.test.ts",
    only: "preserves a replacement written during an asynchronous logout snapshot",
  },
  {
    name: "unrecoverable logout reported as complete",
    file: "src/client.ts",
    find: "    // MUTATION ANCHOR: an unrecoverable credential is not a completed logout.\n    if (unrecoverable) {",
    replace:
      "    // MUTATION ANCHOR: an unrecoverable credential is not a completed logout.\n    if (false) {",
    test: "tests/ownership-round-three.test.ts",
    only: "a retry after a failed read does not remove a later login",
  },
  {
    name: "a stuck logout ignores a peer logout of its session",
    file: "src/client.ts",
    find: '      // MUTATION ANCHOR: a peer\'s completed logout of the same session resolves a stuck one.\n      if (this.pendingLogout?.owned.includes(message.sessionVersion ?? "")) {',
    replace:
      "      // MUTATION ANCHOR: a peer's completed logout of the same session resolves a stuck one.\n      if (false) {",
    test: "tests/session-ownership.test.ts",
    only: "a logout that could not read completes once a peer logged out the same session",
  },
  {
    name: "peer clears run without the write lock",
    file: "src/client.ts",
    find: "    // MUTATION ANCHOR: peer clears hold the write lock.\n    const cleared = this.sharesCredential()\n      ? withCrossTabLock(\n          `${this.channelName}:refresh`,\n          this.useNavLocks,\n          step,\n          `${this.channelName}:peer`,\n        )\n      : step();",
    replace:
      "    // MUTATION ANCHOR: peer clears hold the write lock.\n    const cleared = step();",
    test: "tests/session-ownership.test.ts",
    only: "a peer's clear does not remove a login another tab is storing",
  },
  {
    name: "an empty snapshot makes a retry unrecoverable",
    file: "src/client.ts",
    find: "    // MUTATION ANCHOR: only an unresolved failed read is unrecoverable.\n    const unrecoverable = earlierReadFailed && !capturedNow && !peerConfirmed && !snapshotFailed;",
    replace:
      "    // MUTATION ANCHOR: only an unresolved failed read is unrecoverable.\n    const unrecoverable = retry !== null && !capturedNow && !peerConfirmed && !snapshotFailed;",
    test: "tests/round-four.test.ts",
    only: "accepts a confirmed retry with bff",
  },
  {
    name: "superseded managed pull hands back its older token",
    file: "src/storage/serverManaged.ts",
    find: "      if (seq < this.committedSeq) return this.cache;",
    replace: "      if (seq < this.committedSeq) return token;",
    test: "tests/round-four.test.ts",
    only: "a late initial pull does not dispatch a superseded bearer",
  },
  {
    name: "peer logout leaves this tab's managed bearer",
    file: "src/client.ts",
    find: "    if (cached && !this.acknowledgeNoRevocation) own.push(cached);",
    replace: "",
    test: "tests/round-four.test.ts",
    only: "accounts for the peer's distinct cached bearer before reporting logout",
  },
  {
    name: "any missing commit counts as published elsewhere",
    file: "scripts/push-release-tag.mjs",
    find: "  if (from !== null && repositoryKey(repository) !== null && from !== repositoryKey(repository)) {",
    replace: "  if (true) {",
    test: "tests/release-tag.test.ts",
    only: "fails when this repository's release commit is not in the checkout",
  },
  {
    name: "first 404 after publishing ends verification",
    file: "scripts/push-release-tag.mjs",
    find: '      if (json?.error?.code === "E404") return expectPublished ? undefined : { absent: true };',
    replace: '      if (json?.error?.code === "E404") return { absent: true };',
    test: "tests/verification-round-four.test.ts",
    only: "allows registry metadata to catch up",
  },
  {
    name: "peer completion ignores other peer work",
    file: "src/client.ts",
    find: "        // MUTATION ANCHOR: peer completion waits for all peer work.\n        .then(() => this.settlePeerWork())",
    replace: "        // MUTATION ANCHOR: peer completion waits for all peer work.",
    test: "tests/round-five.test.ts",
    only: "withholds completion until revocation succeeds (second logout in initiating tab)",
  },
  {
    name: "local logout ignores peer work",
    file: "src/client.ts",
    find: "    // MUTATION ANCHOR: local logout waits for peer work.\n    await this.settlePeerWork();",
    replace: "    // MUTATION ANCHOR: local logout waits for peer work.",
    test: "tests/round-five.test.ts",
    only: "withholds completion until revocation succeeds (second logout in receiving tab)",
  },
  {
    name: "late transient failure drops the newer result",
    file: "src/storage/serverManaged.ts",
    find: "      if (transient && this.epoch === startedAt && seq < this.committedSeq && this.cache) {",
    replace: "      if (false) {",
    test: "tests/round-five.test.ts",
    only: "uses the committed result when the earlier pull finishes with 503",
  },
];

let failures = 0;
for (const m of MUTATIONS) {
  // A mutation is one or more edits to ONE file. Most are a single edit; a
  // couple remove two lines that guard the same continuation (see mutation
  // 6/10), because a control that is shadowed by a later check is only
  // observable once that later check is out of the way too.
  const edits = m.edits ?? [{ find: m.find, replace: m.replace }];
  const original = fs.readFileSync(m.file, "utf8");
  let mutated = original;
  let anchorProblem = null;
  for (const edit of edits) {
    const occurrences = mutated.split(edit.find).length - 1;
    if (occurrences === 0) {
      anchorProblem = `ANCHOR NOT FOUND in ${m.file} - gate is stale`;
      break;
    }
    if (occurrences !== 1) {
      anchorProblem = `anchor matches ${occurrences}x in ${m.file} - not targeted`;
      break;
    }
    mutated = mutated.replace(edit.find, edit.replace);
  }
  if (anchorProblem) {
    console.error(`  ${m.name}: ${anchorProblem}`);
    failures++;
    continue;
  }
  fs.writeFileSync(m.file, mutated);
  let outcome;
  try {
    // The verdict comes from what Vitest REPORTED, never from the exit code
    // alone: a toolchain failure exits non-zero too, and counting that as a
    // kill reports every control as verified when no test ever ran.
    outcome = runTest({ file: m.test, only: m.only });
  } finally {
    fs.writeFileSync(m.file, original);
  }
  if (outcome.verdict === "infrastructure") {
    console.error(`  ${m.name}: GATE ERROR - ${outcome.detail}`);
    failures++;
  } else if (outcome.verdict === "survived") {
    console.error(`  ${m.name}: SURVIVED - ${outcome.detail}`);
    failures++;
  } else {
    console.log(`  ${m.name}: killed (${outcome.detail})`);
  }
}

if (failures) {
  console.error(`mutation gate FAILED: ${failures} surviving mutation(s)`);
  process.exit(1);
}
console.log(`mutation gate: PASS (${MUTATIONS.length} controls, each detected when removed)`);
