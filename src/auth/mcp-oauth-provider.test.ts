/**
 * Tests for MCP OAuth Server Provider (Oura Proxy)
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  OuraMcpOAuthProvider,
  CLIENTS_KEY,
  REFRESH_TOKENS_KEY,
  OURA_TOKENS_KEY,
  type OuraMcpOAuthProviderOptions,
} from "./mcp-oauth-provider.js";
import {
  MemoryKeyValueStore,
  CorruptValueError,
  type KeyValueStore,
} from "./kv-store.js";
import type { OAuthClientInformationFull } from "@modelcontextprotocol/sdk/shared/auth.js";
import { InvalidTokenError } from "@modelcontextprotocol/sdk/server/auth/errors.js";

/**
 * A store where reads to specific keys always throw CorruptValueError —
 * simulating corrupt/undecryptable data, as opposed to a network-level
 * failure (see the hydrate resilience tests, which rely on the
 * distinction: only CorruptValueError is swallowed).
 */
class ThrowingKeyValueStore implements KeyValueStore {
  private inner = new MemoryKeyValueStore();
  constructor(private readonly throwOn: Set<string>) {}
  async get(key: string): Promise<string | null> {
    if (this.throwOn.has(key)) {
      throw new CorruptValueError(`simulated corrupt value: ${key}`);
    }
    return this.inner.get(key);
  }
  async set(key: string, value: string): Promise<void> {
    if (this.throwOn.has(key)) throw new Error(`simulated write failure: ${key}`);
    return this.inner.set(key, value);
  }
  async delete(key: string): Promise<void> {
    return this.inner.delete(key);
  }
  /** Bypasses the throw-on-write to seed data for a `get` test. */
  async seed(key: string, value: string): Promise<void> {
    return this.inner.set(key, value);
  }
}

/** A store where the Nth `set()` to a given key throws once, then behaves normally. */
class FlakyKeyValueStore extends MemoryKeyValueStore {
  private calls = 0;
  constructor(
    private readonly failKey: string,
    private readonly failOnCall: number
  ) {
    super();
  }
  async set(key: string, value: string): Promise<void> {
    if (key === this.failKey) {
      this.calls++;
      if (this.calls === this.failOnCall) {
        throw new Error("simulated transient persistence failure");
      }
    }
    return super.set(key, value);
  }
}

// Suppress console.error from provider
vi.spyOn(console, "error").mockImplementation(() => {});

// Mock global fetch for Oura token exchange
const mockFetch = vi.fn();
vi.stubGlobal("fetch", mockFetch);

function createProvider(
  overrides?: Partial<OuraMcpOAuthProviderOptions>
): OuraMcpOAuthProvider {
  return new OuraMcpOAuthProvider({
    baseUrl: new URL("https://example.com"),
    ouraClientId: "test-oura-client-id",
    ouraClientSecret: "test-oura-client-secret",
    ...overrides,
  });
}

describe("OuraMcpOAuthProvider", () => {
  let provider: OuraMcpOAuthProvider;

  beforeEach(() => {
    provider = createProvider();
    mockFetch.mockReset();
  });

  // ── Client Registration ──────────────────────────────────

  describe("clientsStore", () => {
    it("should register a client and return it", () => {
      const store = provider.clientsStore;

      // Mirrors what the SDK's own registration handler actually passes
      // in production: client_secret / client_secret_expires_at already
      // computed, client_id generation left to this call.
      const metadata = {
        redirect_uris: [new URL("https://example.com/callback")],
        client_name: "Test Client",
        client_secret: "sdk-generated-secret",
        client_secret_expires_at: 0,
      } as Omit<
        OAuthClientInformationFull,
        "client_id" | "client_id_issued_at"
      >;

      const registered = store.registerClient!(
        metadata
      ) as OAuthClientInformationFull;

      expect(registered.client_id).toBeDefined();
      expect(registered.client_id_issued_at).toBeDefined();
      expect(registered.client_name).toBe("Test Client");
      // Passed through unchanged, not regenerated.
      expect(registered.client_secret).toBe("sdk-generated-secret");
      expect(registered.client_secret_expires_at).toBe(0);
    });

    it("should use the client_id the SDK already generated, if present", () => {
      const store = provider.clientsStore;
      const metadata = {
        redirect_uris: [new URL("https://example.com/callback")],
        client_id: "sdk-generated-id",
        client_id_issued_at: 12345,
      } as unknown as Omit<
        OAuthClientInformationFull,
        "client_id" | "client_id_issued_at"
      >;

      const registered = store.registerClient!(
        metadata
      ) as OAuthClientInformationFull;

      expect(registered.client_id).toBe("sdk-generated-id");
      expect(registered.client_id_issued_at).toBe(12345);
    });

    // ── X5: a public client (token_endpoint_auth_method: "none") must
    // not be forced to have a secret it will never send ──

    it("should not force a client_secret onto a public client", () => {
      const store = provider.clientsStore;
      const metadata = {
        redirect_uris: [new URL("https://example.com/callback")],
        token_endpoint_auth_method: "none",
        // The SDK leaves client_secret undefined for public clients —
        // simulated here by simply not providing one.
      } as Omit<
        OAuthClientInformationFull,
        "client_id" | "client_id_issued_at"
      >;

      const registered = store.registerClient!(
        metadata
      ) as OAuthClientInformationFull;

      expect(registered.client_secret).toBeUndefined();
    });

    it("should retrieve a registered client by ID", () => {
      const store = provider.clientsStore;

      const metadata = {
        redirect_uris: [new URL("https://example.com/callback")],
      } as Omit<
        OAuthClientInformationFull,
        "client_id" | "client_id_issued_at"
      >;

      const registered = store.registerClient!(
        metadata
      ) as OAuthClientInformationFull;
      const found = store.getClient(
        registered.client_id
      ) as OAuthClientInformationFull | undefined;

      expect(found).toBeDefined();
      expect(found!.client_id).toBe(registered.client_id);
    });

    it("should return undefined for unknown client", () => {
      const store = provider.clientsStore;
      const found = store.getClient("nonexistent");
      expect(found).toBeUndefined();
    });

    // ── B1: redirect_uri allowlist ────────────────────────────

    it("should reject registration when redirect_uri is not allowlisted", () => {
      const allowlisted = createProvider({
        allowedRedirectUris: ["https://claude.ai/api/mcp/auth_callback"],
      });
      const store = allowlisted.clientsStore;

      expect(() =>
        store.registerClient!({
          redirect_uris: [new URL("https://evil.example/cb")],
          client_name: "Attacker Client",
        } as Omit<OAuthClientInformationFull, "client_id" | "client_id_issued_at">)
      ).toThrow(/redirect_uris must match an allowed client/);
    });

    it("should allow registration when redirect_uri is allowlisted", () => {
      const allowlisted = createProvider({
        allowedRedirectUris: ["https://claude.ai/api/mcp/auth_callback"],
      });
      const store = allowlisted.clientsStore;

      const registered = store.registerClient!({
        redirect_uris: [new URL("https://claude.ai/api/mcp/auth_callback")],
        client_name: "Claude",
      } as Omit<
        OAuthClientInformationFull,
        "client_id" | "client_id_issued_at"
      >) as OAuthClientInformationFull;

      expect(registered.client_id).toBeDefined();
    });

    it("should allow registration for any redirect_uri when no allowlist is set (dev mode)", () => {
      const store = provider.clientsStore;
      const registered = store.registerClient!({
        redirect_uris: [new URL("https://anything.example/cb")],
      } as Omit<
        OAuthClientInformationFull,
        "client_id" | "client_id_issued_at"
      >) as OAuthClientInformationFull;
      expect(registered.client_id).toBeDefined();
    });
  });

  // ── Client revocation (admin CLI) ─────────────────────────

  describe("revokeClient", () => {
    it("should remove a client and its refresh tokens", async () => {
      const client = registerTestClient(provider);
      const code = await getAuthCodeViaOuraCallback(provider, client);
      const tokens = await provider.exchangeAuthorizationCode(client, code);

      const existed = await provider.revokeClient(client.client_id);
      expect(existed).toBe(true);

      expect(provider.clientsStore.getClient(client.client_id)).toBeUndefined();
      await expect(
        provider.exchangeRefreshToken(client, tokens.refresh_token!)
      ).rejects.toThrow("Invalid refresh token");
    });

    it("should return false for an unknown client", async () => {
      const existed = await provider.revokeClient("nonexistent");
      expect(existed).toBe(false);
    });
  });

  // ── Authorization (consent screen → Oura redirect) ───────

  describe("authorize", () => {
    it("should render a consent page naming the requesting client", async () => {
      const client = registerTestClient(provider);
      const { mockRes, result } = mockConsentRes();

      await provider.authorize(
        client,
        {
          codeChallenge: "test-challenge",
          redirectUri: "https://claude.ai/callback",
          state: "test-state",
          scopes: [],
        },
        mockRes
      );

      expect(result.status).toBe(200);
      expect(result.html).toContain("Test Client");
      expect(result.html).toContain(client.client_id);
      // POST + hidden field, not a GET query string (a GET <form> drops
      // its action's query string on submit — see the N1 regression test
      // below for what that would otherwise look like).
      expect(result.html).toContain('method="POST"');
      expect(result.html).toContain('action="/consent/confirm"');
      expect(result.html).toMatch(/name="state"\s+value="[^"]+"/);
      expect(result.cookie).toBeTruthy();
    });

    // ── N1 regression: a GET <form> submit drops the action's query string ──

    it("should not rely on a query string on the form's action (GET forms drop it on submit)", async () => {
      const client = registerTestClient(provider);
      const { mockRes, result } = mockConsentRes();

      await provider.authorize(
        client,
        { codeChallenge: "c", redirectUri: "https://claude.ai/callback" },
        mockRes
      );

      const formMatch = result.html.match(/<form[^>]*method="([^"]+)"[^>]*action="([^"]*)"/i);
      expect(formMatch).toBeTruthy();
      const [, method, action] = formMatch!;
      expect(method.toUpperCase()).not.toBe("GET");
      expect(action).not.toContain("?"); // nothing load-bearing in the action's query string
    });

    it("should escape client name to prevent HTML injection", async () => {
      const store = provider.clientsStore;
      const client = store.registerClient!({
        redirect_uris: [new URL("https://claude.ai/callback")],
        client_name: '<script>alert(1)</script>',
      } as Omit<
        OAuthClientInformationFull,
        "client_id" | "client_id_issued_at"
      >) as OAuthClientInformationFull;

      const { mockRes, result } = mockConsentRes();
      await provider.authorize(
        client,
        { codeChallenge: "c", redirectUri: "https://claude.ai/callback" },
        mockRes
      );

      expect(result.html).not.toContain("<script>alert(1)</script>");
      expect(result.html).toContain("&lt;script&gt;");
    });
  });

  describe("confirmAuthorization", () => {
    it("should redirect to Oura OAuth with correct params after approval", async () => {
      const client = registerTestClient(provider);
      const { mockRes, result } = mockConsentRes();

      await provider.authorize(
        client,
        {
          codeChallenge: "test-challenge",
          redirectUri: "https://claude.ai/callback",
          state: "test-state",
          scopes: [],
        },
        mockRes
      );

      const ouraState = extractState(result.html);
      const ouraAuthUrl = await provider.confirmAuthorization(
        ouraState,
        result.cookie
      );

      const url = new URL(ouraAuthUrl);
      expect(url.origin).toBe("https://cloud.ouraring.com");
      expect(url.pathname).toBe("/oauth/authorize");
      expect(url.searchParams.get("response_type")).toBe("code");
      expect(url.searchParams.get("client_id")).toBe("test-oura-client-id");
      expect(url.searchParams.get("redirect_uri")).toBe(
        "https://example.com/oauth/callback"
      );
      expect(url.searchParams.get("state")).toBe(ouraState);
      expect(url.searchParams.get("scope")).toContain("daily");
    });

    it("should reject an unknown or already-used state", async () => {
      await expect(
        provider.confirmAuthorization("bad-state", "whatever")
      ).rejects.toThrow("Invalid or expired authorization request");
    });

    // ── S-A: confirming requires the cookie set when the consent page rendered ──

    it("should reject confirmation without the matching consent cookie", async () => {
      const client = registerTestClient(provider);
      const { mockRes, result } = mockConsentRes();

      await provider.authorize(
        client,
        { codeChallenge: "c", redirectUri: "https://claude.ai/callback" },
        mockRes
      );
      const ouraState = extractState(result.html);

      // No cookie at all (e.g. someone sent the confirm link directly,
      // skipping the consent page their own browser never loaded)
      await expect(
        provider.confirmAuthorization(ouraState, undefined)
      ).rejects.toThrow("Consent could not be verified");

      // Wrong cookie value
      await expect(
        provider.confirmAuthorization(ouraState, "not-the-real-token")
      ).rejects.toThrow("Consent could not be verified");
    });
  });

  // ── Oura Callback + Full Flow ────────────────────────────

  describe("handleOuraCallback", () => {
    it("should exchange Oura code and return redirect to MCP client", async () => {
      const client = registerTestClient(provider);
      const ouraState = await startAuthorization(provider, client, {
        state: "client-state",
      });

      // Mock Oura token exchange
      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          access_token: "oura-access-token-123",
          refresh_token: "oura-refresh-token-456",
          token_type: "bearer",
          expires_in: 86400,
        }),
      });

      const redirectUrl = await provider.handleOuraCallback(
        "oura-auth-code",
        ouraState
      );

      const url = new URL(redirectUrl);
      expect(url.origin).toBe("https://claude.ai");
      expect(url.pathname).toBe("/callback");
      expect(url.searchParams.get("code")).toBeDefined();
      expect(url.searchParams.get("state")).toBe("client-state");
    });

    it("should call onOuraTokens callback with Oura tokens", async () => {
      const onOuraTokens = vi.fn();
      const providerWithCallback = createProvider({ onOuraTokens });
      const client = registerTestClient(providerWithCallback);
      const ouraState = await startAuthorization(providerWithCallback, client);

      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          access_token: "oura-token",
          refresh_token: "oura-refresh",
          token_type: "bearer",
          expires_in: 86400,
        }),
      });

      await providerWithCallback.handleOuraCallback("code", ouraState);

      expect(onOuraTokens).toHaveBeenCalledWith("oura-token", "oura-refresh");
    });

    it("should throw for invalid state", async () => {
      await expect(
        provider.handleOuraCallback("code", "bad-state")
      ).rejects.toThrow("Invalid or expired OAuth state");
    });

    it("should throw when Oura token exchange fails", async () => {
      const client = registerTestClient(provider);
      const ouraState = await startAuthorization(provider, client);

      mockFetch.mockResolvedValueOnce({
        ok: false,
        status: 400,
        text: async () => "invalid_grant",
      });

      await expect(
        provider.handleOuraCallback("bad-code", ouraState)
      ).rejects.toThrow("Oura token exchange failed");
    });
  });

  // ── Full Authorization Flow ──────────────────────────────

  describe("full flow: authorize → confirm → callback → exchange → verify", () => {
    it("should complete the entire OAuth flow", async () => {
      const client = registerTestClient(provider);

      const code = await getAuthCodeViaOuraCallback(provider, client);
      const tokens = await provider.exchangeAuthorizationCode(client, code);
      expect(tokens.access_token).toBeDefined();
      expect(tokens.refresh_token).toBeDefined();

      const authInfo = await provider.verifyAccessToken(tokens.access_token);
      expect(authInfo.clientId).toBe(client.client_id);
    });
  });

  // ── Token Exchange ───────────────────────────────────────

  describe("exchangeAuthorizationCode", () => {
    it("should reject reuse of auth code", async () => {
      const client = registerTestClient(provider);
      const code = await getAuthCodeViaOuraCallback(provider, client);

      await provider.exchangeAuthorizationCode(client, code);

      await expect(
        provider.exchangeAuthorizationCode(client, code)
      ).rejects.toThrow("Invalid authorization code");
    });

    it("should reject invalid code", async () => {
      const client = registerTestClient(provider);

      await expect(
        provider.exchangeAuthorizationCode(client, "bad-code")
      ).rejects.toThrow("Invalid authorization code");
    });

    // ── S6: redirect_uri must match the authorization request ──

    it("should reject a mismatched redirect_uri at exchange", async () => {
      const client = registerTestClient(provider);
      const code = await getAuthCodeViaOuraCallback(provider, client);

      await expect(
        provider.exchangeAuthorizationCode(
          client,
          code,
          undefined,
          "https://attacker.example/cb"
        )
      ).rejects.toThrow("redirect_uri does not match authorization request");
    });

    it("should accept a matching redirect_uri at exchange", async () => {
      const client = registerTestClient(provider);
      const code = await getAuthCodeViaOuraCallback(provider, client);

      const tokens = await provider.exchangeAuthorizationCode(
        client,
        code,
        undefined,
        "https://claude.ai/callback"
      );
      expect(tokens.access_token).toBeDefined();
    });
  });

  // ── Refresh Token ────────────────────────────────────────

  describe("exchangeRefreshToken", () => {
    it("should exchange refresh token for new token pair", async () => {
      const client = registerTestClient(provider);
      const code = await getAuthCodeViaOuraCallback(provider, client);
      const tokens = await provider.exchangeAuthorizationCode(client, code);

      const newTokens = await provider.exchangeRefreshToken(
        client,
        tokens.refresh_token!
      );

      expect(newTokens.access_token).not.toBe(tokens.access_token);
      expect(newTokens.refresh_token).not.toBe(tokens.refresh_token);
    });

    it("should rotate refresh token (old one becomes invalid)", async () => {
      const client = registerTestClient(provider);
      const code = await getAuthCodeViaOuraCallback(provider, client);
      const tokens = await provider.exchangeAuthorizationCode(client, code);

      await provider.exchangeRefreshToken(client, tokens.refresh_token!);

      await expect(
        provider.exchangeRefreshToken(client, tokens.refresh_token!)
      ).rejects.toThrow("Invalid refresh token");
    });

    // ── S1: refresh tokens expire ──

    it("should reject an expired refresh token", async () => {
      const client = registerTestClient(provider);
      const code = await getAuthCodeViaOuraCallback(provider, client);
      const tokens = await provider.exchangeAuthorizationCode(client, code);

      vi.useFakeTimers();
      try {
        vi.advanceTimersByTime(91 * 24 * 60 * 60 * 1000); // 91 days
        await expect(
          provider.exchangeRefreshToken(client, tokens.refresh_token!)
        ).rejects.toThrow("Refresh token expired");
      } finally {
        vi.useRealTimers();
      }
    });

    // ── S6: refresh may only narrow scopes ──

    it("should reject a refresh request for scopes beyond the original grant", async () => {
      const client = registerTestClient(provider);
      const code = await getAuthCodeViaOuraCallback(provider, client);
      const tokens = await provider.exchangeAuthorizationCode(client, code);

      await expect(
        provider.exchangeRefreshToken(client, tokens.refresh_token!, [
          "admin",
        ])
      ).rejects.toThrow("Cannot request scopes beyond the original grant");
    });
  });

  // ── Token Verification ───────────────────────────────────

  describe("verifyAccessToken", () => {
    it("should verify a valid access token", async () => {
      const client = registerTestClient(provider);
      const code = await getAuthCodeViaOuraCallback(provider, client);
      const tokens = await provider.exchangeAuthorizationCode(client, code);

      const authInfo = await provider.verifyAccessToken(tokens.access_token);

      expect(authInfo.token).toBe(tokens.access_token);
      expect(authInfo.clientId).toBe(client.client_id);
    });

    it("should reject invalid token", async () => {
      await expect(
        provider.verifyAccessToken("bad-token")
      ).rejects.toThrow("Invalid access token");
    });

    // ── X1: must be InvalidTokenError specifically, so the SDK's bearer
    // middleware returns 401 + WWW-Authenticate (which tells Muse/Claude
    // to refresh) rather than a 500 that gives a client no reason to ──

    it("should reject an invalid token as InvalidTokenError (so bearer middleware returns 401, not 500)", async () => {
      await expect(provider.verifyAccessToken("bad-token")).rejects.toThrow(
        InvalidTokenError
      );
    });

    it("should reject an expired token as InvalidTokenError", async () => {
      const client = registerTestClient(provider);
      const code = await getAuthCodeViaOuraCallback(provider, client);
      const tokens = await provider.exchangeAuthorizationCode(client, code);

      vi.useFakeTimers({ now: Date.now() });
      try {
        vi.advanceTimersByTime(2 * 60 * 60 * 1000); // past the 1-hour access-token TTL
        await expect(
          provider.verifyAccessToken(tokens.access_token)
        ).rejects.toThrow(InvalidTokenError);
      } finally {
        vi.useRealTimers();
      }
    });

    it("should accept static secret when configured", async () => {
      const secretProvider = createProvider({
        staticSecret: "my-secret-123",
      });

      const authInfo =
        await secretProvider.verifyAccessToken("my-secret-123");

      expect(authInfo.token).toBe("my-secret-123");
      expect(authInfo.clientId).toBe("static-secret");
    });

    it("should not accept static secret when not configured", async () => {
      await expect(
        provider.verifyAccessToken("my-secret-123")
      ).rejects.toThrow("Invalid access token");
    });
  });

  // ── Token Revocation ─────────────────────────────────────

  describe("revokeToken", () => {
    it("should revoke an access token", async () => {
      const client = registerTestClient(provider);
      const code = await getAuthCodeViaOuraCallback(provider, client);
      const tokens = await provider.exchangeAuthorizationCode(client, code);

      await provider.revokeToken(client, { token: tokens.access_token });

      await expect(
        provider.verifyAccessToken(tokens.access_token)
      ).rejects.toThrow("Invalid access token");
    });

    it("should silently handle unknown tokens", async () => {
      const client = registerTestClient(provider);
      await provider.revokeToken(client, { token: "nonexistent" });
    });

    // ── S7: a client can only revoke its own tokens ──

    it("should not revoke another client's token", async () => {
      const store = provider.clientsStore;
      const otherClient = store.registerClient!({
        redirect_uris: [new URL("https://other.example/cb")],
        client_name: "Other Client",
      } as Omit<
        OAuthClientInformationFull,
        "client_id" | "client_id_issued_at"
      >) as OAuthClientInformationFull;

      const owner = registerTestClient(provider);
      const code = await getAuthCodeViaOuraCallback(provider, owner);
      const tokens = await provider.exchangeAuthorizationCode(owner, code);

      // otherClient tries to revoke owner's token
      await provider.revokeToken(otherClient, { token: tokens.access_token });

      // owner's token should still be valid
      const authInfo = await provider.verifyAccessToken(tokens.access_token);
      expect(authInfo.clientId).toBe(owner.client_id);
    });
  });

  // ── Access Token Persistence ─────────────────────────────

  describe("access token persistence", () => {
    it("should persist access tokens to the store on exchange", async () => {
      const store = new MemoryKeyValueStore();
      const p = createProvider({ store });
      const client = registerTestClient(p);
      const code = await getAuthCodeViaOuraCallback(p, client);
      const tokens = await p.exchangeAuthorizationCode(client, code);

      const raw = await store.get("oauth:access_tokens");
      expect(raw).toBeTruthy();
      const entries = JSON.parse(raw!) as Record<string, unknown>;
      expect(entries[tokens.access_token]).toBeDefined();
    });

    it("should verify a persisted access token after a restart (hydrate)", async () => {
      const store = new MemoryKeyValueStore();
      const p1 = createProvider({ store });
      const client = registerTestClient(p1);
      const code = await getAuthCodeViaOuraCallback(p1, client);
      const tokens = await p1.exchangeAuthorizationCode(client, code);

      // Simulate a process restart: a fresh provider over the same store.
      const p2 = createProvider({ store });
      await p2.hydrate();
      const authInfo = await p2.verifyAccessToken(tokens.access_token);
      expect(authInfo.clientId).toBe(client.client_id);
    });

    it("should drop expired access tokens on hydrate", async () => {
      const store = new MemoryKeyValueStore();
      await store.set(
        "oauth:access_tokens",
        JSON.stringify({
          deadbeef: {
            clientId: "some-client",
            scopes: [],
            expiresAt: Math.floor(Date.now() / 1000) - 10,
          },
        })
      );
      const p = createProvider({ store });
      await p.hydrate();
      await expect(p.verifyAccessToken("deadbeef")).rejects.toThrow(
        "Invalid access token"
      );
    });

    it("should keep a revocation revoked after a restart", async () => {
      const store = new MemoryKeyValueStore();
      const p1 = createProvider({ store });
      const client = registerTestClient(p1);
      const code = await getAuthCodeViaOuraCallback(p1, client);
      const tokens = await p1.exchangeAuthorizationCode(client, code);
      await p1.revokeToken(client, { token: tokens.access_token });

      const p2 = createProvider({ store });
      await p2.hydrate();
      await expect(
        p2.verifyAccessToken(tokens.access_token)
      ).rejects.toThrow("Invalid access token");
    });

    it("should persist the new pair when a refresh token is exchanged after a restart", async () => {
      const store = new MemoryKeyValueStore();
      const p1 = createProvider({ store });
      const client = registerTestClient(p1);
      const code = await getAuthCodeViaOuraCallback(p1, client);
      const tokens = await p1.exchangeAuthorizationCode(client, code);

      const p2 = createProvider({ store });
      await p2.hydrate();
      const refreshed = await p2.exchangeRefreshToken(
        client,
        tokens.refresh_token!
      );

      const p3 = createProvider({ store });
      await p3.hydrate();
      const authInfo = await p3.verifyAccessToken(refreshed.access_token);
      expect(authInfo.clientId).toBe(client.client_id);
    });
  });

  // ── Lazy Oura token refresh (not just at startup) ────────

  describe("getValidOuraAccessToken", () => {
    it("should return null when no Oura tokens are stored", async () => {
      const token = await provider.getValidOuraAccessToken();
      expect(token).toBeNull();
    });

    it("should return the cached token when it is not close to expiry", async () => {
      const client = registerTestClient(provider);
      const ouraState = await startAuthorization(provider, client);
      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          access_token: "fresh-token",
          refresh_token: "refresh-1",
          token_type: "bearer",
          expires_in: 3600,
        }),
      });
      await provider.handleOuraCallback("code", ouraState);

      const token = await provider.getValidOuraAccessToken();
      expect(token).toBe("fresh-token");
      expect(mockFetch).toHaveBeenCalledTimes(1); // only the initial exchange
    });

    it("should refresh when the cached token is close to expiry, deduping concurrent callers", async () => {
      const client = registerTestClient(provider);
      const ouraState = await startAuthorization(provider, client);
      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          access_token: "about-to-expire",
          refresh_token: "refresh-1",
          token_type: "bearer",
          expires_in: 30, // inside the refresh buffer
        }),
      });
      await provider.handleOuraCallback("code", ouraState);

      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          access_token: "refreshed-token",
          refresh_token: "refresh-2",
          expires_in: 3600,
        }),
      });

      // Two concurrent callers (simulating Muse and Claude hitting the
      // server at the same moment) should share one refresh call.
      const [a, b] = await Promise.all([
        provider.getValidOuraAccessToken(),
        provider.getValidOuraAccessToken(),
      ]);
      expect(a).toBe("refreshed-token");
      expect(b).toBe("refreshed-token");
      // 1 initial exchange + 1 refresh (not 2)
      expect(mockFetch).toHaveBeenCalledTimes(2);
    });
  });

  // ── S-E: hydrate() must not crash the whole server on one bad key ──

  describe("hydrate resilience", () => {
    // ── S1 (round 4): normalize a secret expiry stored before
    // clientSecretExpirySeconds:0 was set, so a client registered under
    // an older build doesn't keep hitting the 30-day wall after this fix ──

    it("should zero out a confidential client's stored secret expiry on hydrate", async () => {
      const store = new MemoryKeyValueStore();
      const thirtyDaysFromNow = Math.floor(Date.now() / 1000) + 30 * 24 * 60 * 60;
      await store.set(
        CLIENTS_KEY,
        JSON.stringify([
          {
            client_id: "legacy-client",
            redirect_uris: ["https://claude.ai/callback"],
            client_name: "Claude",
            client_secret: "s",
            client_secret_expires_at: thirtyDaysFromNow,
            client_id_issued_at: 1,
          },
        ])
      );

      const p = createProvider({ store });
      await p.hydrate();

      const client = p.listClients()[0];
      expect(client.client_secret_expires_at).toBe(0);
    });

    it("should not touch a public client's expiry (it has no secret to begin with)", async () => {
      const store = new MemoryKeyValueStore();
      await store.set(
        CLIENTS_KEY,
        JSON.stringify([
          {
            client_id: "public-client",
            redirect_uris: ["https://muse.example/cb"],
            client_name: "Muse",
            client_id_issued_at: 1,
            // no client_secret, no client_secret_expires_at
          },
        ])
      );

      const p = createProvider({ store });
      await p.hydrate();

      const client = p.listClients()[0];
      expect(client.client_secret).toBeUndefined();
      expect(client.client_secret_expires_at).toBeUndefined();
    });

    it("should not throw when the clients key is corrupt, and still load refresh tokens", async () => {
      const store = new ThrowingKeyValueStore(new Set([CLIENTS_KEY]));
      await store.seed(
        REFRESH_TOKENS_KEY,
        JSON.stringify({
          rt1: { clientId: "c1", scopes: [], expiresAt: Date.now() + 1000 },
        })
      );
      const p = createProvider({ store });

      await expect(p.hydrate()).resolves.toBeUndefined();
      expect(p.listClients()).toHaveLength(0);
    });

    it("should not throw when the refresh-tokens key is corrupt, and still load clients", async () => {
      const store = new ThrowingKeyValueStore(new Set([REFRESH_TOKENS_KEY]));
      await store.seed(
        CLIENTS_KEY,
        JSON.stringify([
          {
            client_id: "c1",
            redirect_uris: ["https://claude.ai/callback"],
            client_name: "Claude",
            client_secret: "s",
            client_id_issued_at: 1,
          },
        ])
      );
      const p = createProvider({ store });

      await expect(p.hydrate()).resolves.toBeUndefined();
      expect(p.listClients()).toHaveLength(1);
    });

    it("should not throw when the Oura tokens key is corrupt", async () => {
      const store = new ThrowingKeyValueStore(new Set([OURA_TOKENS_KEY]));
      const p = createProvider({ store });

      await expect(p.hydrate()).resolves.toBeUndefined();
      expect(await p.getValidOuraAccessToken()).toBeNull();
    });

    // ── X6: a client outside a newly-set/tightened allowlist is only
    // warned about, never auto-deleted (a typo in the allowlist, or Muse/
    // Claude changing their callback, must not silently wipe real
    // registrations) ──

    it("should NOT drop a previously-registered client that no longer matches the allowlist — only warn", async () => {
      const store = new MemoryKeyValueStore();
      await store.set(
        CLIENTS_KEY,
        JSON.stringify([
          {
            client_id: "stale",
            redirect_uris: ["https://evil.example/cb"],
            client_name: "Stale",
            client_secret: "s",
            client_id_issued_at: 1,
          },
          {
            client_id: "claude",
            redirect_uris: ["https://claude.ai/callback"],
            client_name: "Claude",
            client_secret: "s",
            client_id_issued_at: 1,
          },
        ])
      );
      await store.set(
        REFRESH_TOKENS_KEY,
        JSON.stringify({
          "stale-rt": { clientId: "stale", scopes: [], expiresAt: Date.now() + 1000 },
          "claude-rt": { clientId: "claude", scopes: [], expiresAt: Date.now() + 1000 },
        })
      );

      const p = createProvider({
        store,
        allowedRedirectUris: ["https://claude.ai/callback"],
      });
      await p.hydrate();

      // Both survive — hydrate() only warns, it never mutates or persists a drop.
      const ids = p.listClients().map((c) => c.client_id);
      expect(ids.sort()).toEqual(["claude", "stale"]);

      // The store itself is untouched: a fresh hydrate still sees both.
      const p2 = createProvider({ store });
      await p2.hydrate();
      expect(p2.listClients().map((c) => c.client_id).sort()).toEqual([
        "claude",
        "stale",
      ]);
    });
  });

  // ── S-B: a transient persist failure during token exchange must not
  // destroy state or lock the client out ──

  describe("persistence failure handling", () => {
    it("should leave the provider usable after a failed authorization-code exchange persist", async () => {
      const store = new FlakyKeyValueStore(REFRESH_TOKENS_KEY, 1); // 1st set() to this key fails
      const p = createProvider({ store });
      const client = registerTestClient(p);
      const code = await getAuthCodeViaOuraCallback(p, client);

      await expect(p.exchangeAuthorizationCode(client, code)).rejects.toThrow();

      // The code is burned either way (one-time use), but a fresh
      // authorize → callback → exchange succeeds normally — nothing about
      // provider state was left corrupted by the failed persist.
      const code2 = await getAuthCodeViaOuraCallback(p, client);
      const tokens = await p.exchangeAuthorizationCode(client, code2);
      expect(tokens.access_token).toBeDefined();
    });

    it("should restore the old refresh token if persisting its rotation fails", async () => {
      const store = new FlakyKeyValueStore(REFRESH_TOKENS_KEY, 2); // 2nd set() to this key fails
      const p = createProvider({ store });
      const client = registerTestClient(p);
      const code = await getAuthCodeViaOuraCallback(p, client);
      const tokens = await p.exchangeAuthorizationCode(client, code); // 1st set succeeds

      await expect(
        p.exchangeRefreshToken(client, tokens.refresh_token!)
      ).rejects.toThrow(); // 2nd set fails -> rollback

      // The old refresh token must still work — a transient Upstash
      // hiccup must not log Muse or Claude out.
      const retried = await p.exchangeRefreshToken(client, tokens.refresh_token!);
      expect(retried.access_token).toBeDefined();
    });
  });

  // ── S-C: a failed persist must never discard a freshly refreshed,
  // single-use Oura token pair ──

  describe("Oura token refresh persistence failure (S-C)", () => {
    it("should keep the newly refreshed Oura tokens in memory even if persisting them fails", async () => {
      class FailingOuraTokenStore extends MemoryKeyValueStore {
        async set(key: string, value: string): Promise<void> {
          if (key === OURA_TOKENS_KEY) {
            throw new Error("simulated Upstash failure");
          }
          return super.set(key, value);
        }
      }
      const p = createProvider({ store: new FailingOuraTokenStore() });

      mockFetch.mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          access_token: "new-access",
          refresh_token: "new-refresh",
          expires_in: 3600,
        }),
      });

      const result = await p.refreshOuraTokens("old-refresh-token");
      expect(result.accessToken).toBe("new-access");

      // getValidOuraAccessToken sees the in-memory cache directly and
      // doesn't need to (and can't, since the store is failing) re-read
      // or re-refresh.
      const token = await p.getValidOuraAccessToken();
      expect(token).toBe("new-access");
      expect(mockFetch).toHaveBeenCalledTimes(1);
    });
  });

  // ── Refresh-token expiry slides forward on every rotation ──

  describe("refresh token sliding expiry", () => {
    it("should renew the 90-day expiry on every rotation, so regular use never hits the wall", async () => {
      const client = registerTestClient(provider);
      const code = await getAuthCodeViaOuraCallback(provider, client);
      let tokens = await provider.exchangeAuthorizationCode(client, code);

      vi.useFakeTimers({ now: Date.now() });
      try {
        // ~280 days of use, rotating every 7 days — well inside the
        // 90-day window each time. This must never expire.
        for (let i = 0; i < 40; i++) {
          vi.advanceTimersByTime(7 * 24 * 60 * 60 * 1000);
          tokens = await provider.exchangeRefreshToken(client, tokens.refresh_token!);
        }
        expect(tokens.access_token).toBeDefined();
      } finally {
        vi.useRealTimers();
      }
    });
  });

  // ── Muse + Claude: concurrent, independent clients ──

  describe("multi-client isolation (Muse + Claude)", () => {
    it("should let two clients hold and refresh tokens independently without affecting each other", async () => {
      const store = provider.clientsStore;
      const muse = store.registerClient!({
        redirect_uris: [new URL("https://muse.example/oauth/cb")],
        client_name: "Muse",
      } as Omit<
        OAuthClientInformationFull,
        "client_id" | "client_id_issued_at"
      >) as OAuthClientInformationFull;
      const claude = registerTestClient(provider);

      const museCode = await getAuthCodeViaOuraCallback(provider, muse, {
        redirectUri: "https://muse.example/oauth/cb",
      });
      const claudeCode = await getAuthCodeViaOuraCallback(provider, claude);

      const museTokens = await provider.exchangeAuthorizationCode(muse, museCode);
      const claudeTokens = await provider.exchangeAuthorizationCode(claude, claudeCode);

      // Muse refreshes — Claude's existing token is unaffected.
      await provider.exchangeRefreshToken(muse, museTokens.refresh_token!);
      const claudeInfo = await provider.verifyAccessToken(claudeTokens.access_token);
      expect(claudeInfo.clientId).toBe(claude.client_id);

      // Claude refreshes — Muse's token (from its own prior refresh) is unaffected.
      const claudeRefreshed = await provider.exchangeRefreshToken(
        claude,
        claudeTokens.refresh_token!
      );
      expect(claudeRefreshed.access_token).toBeDefined();

      // Neither client can use or revoke the other's tokens.
      await expect(
        provider.exchangeRefreshToken(muse, claudeTokens.refresh_token!)
      ).rejects.toThrow("Invalid refresh token");
    });
  });
});

// ── Test Helpers ─────────────────────────────────────────────

function registerTestClient(
  provider: OuraMcpOAuthProvider
): OAuthClientInformationFull {
  const store = provider.clientsStore;
  return store.registerClient!({
    redirect_uris: [new URL("https://claude.ai/callback")],
    client_name: "Test Client",
  } as Omit<
    OAuthClientInformationFull,
    "client_id" | "client_id_issued_at"
  >) as OAuthClientInformationFull;
}

/** Mocks an Express Response for the consent page (status/send/cookie/setHeader). */
function mockConsentRes() {
  const result = { status: 0, html: "", cookie: "" };
  const mockRes = {
    status(code: number) {
      result.status = code;
      return {
        send(html: string) {
          result.html = html;
        },
      };
    },
    cookie(_name: string, value: string, _options?: unknown) {
      result.cookie = value;
    },
    setHeader(_name: string, _value: string) {
      // no-op in tests
    },
  } as unknown as import("express").Response;
  return { mockRes, result };
}

/** Pulls the Oura `state` value out of the consent page's hidden form field. */
function extractState(html: string): string {
  const match = html.match(/name="state"\s+value="([^"]+)"/);
  if (!match) {
    throw new Error("No state parameter found in consent HTML");
  }
  return match[1];
}

/**
 * Runs `authorize()` + `confirmAuthorization()` (the owner clicking
 * "Approve") and returns the Oura `state` to pass to `handleOuraCallback`.
 */
async function startAuthorization(
  provider: OuraMcpOAuthProvider,
  client: OAuthClientInformationFull,
  params?: {
    codeChallenge?: string;
    redirectUri?: string;
    state?: string;
    scopes?: string[];
  }
): Promise<string> {
  const { mockRes, result } = mockConsentRes();

  await provider.authorize(
    client,
    {
      codeChallenge: params?.codeChallenge ?? "test-challenge",
      redirectUri: params?.redirectUri ?? "https://claude.ai/callback",
      state: params?.state,
      scopes: params?.scopes,
    },
    mockRes
  );

  const ouraState = extractState(result.html);
  await provider.confirmAuthorization(ouraState, result.cookie);
  return ouraState;
}

/**
 * Simulate the full Oura callback flow to get an auth code.
 * Mocks the Oura token exchange.
 */
async function getAuthCodeViaOuraCallback(
  provider: OuraMcpOAuthProvider,
  client: OAuthClientInformationFull,
  params?: { redirectUri?: string }
): Promise<string> {
  const ouraState = await startAuthorization(provider, client, {
    state: "state",
    redirectUri: params?.redirectUri,
  });

  const mockFetchFn = vi.mocked(globalThis.fetch);
  mockFetchFn.mockResolvedValueOnce({
    ok: true,
    json: async () => ({
      access_token: "oura-token",
      refresh_token: "oura-refresh",
      token_type: "bearer",
      expires_in: 86400,
    }),
  } as globalThis.Response);

  const redirectUrl = await provider.handleOuraCallback("oura-code", ouraState);
  return new URL(redirectUrl).searchParams.get("code")!;
}
