/**
 * MCP OAuth Server Provider — Oura Proxy
 *
 * Proxies the MCP OAuth flow through Oura's OAuth2 authorization.
 * When Claude.ai (or any MCP client) connects:
 *
 *   1. Client discovers OAuth metadata → /.well-known/oauth-authorization-server
 *   2. Client registers dynamically    → POST /register
 *   3. Client redirects user to        → GET /authorize
 *   4. Server redirects to Oura OAuth  → cloud.ouraring.com/oauth/authorize
 *   5. User authorizes with Oura       → Oura redirects to /oauth/callback
 *   6. Server exchanges Oura code      → api.ouraring.com/oauth/token
 *   7. Server redirects to client      → redirect_uri?code=OUR_CODE
 *   8. Client exchanges our code       → POST /token
 *   9. Client uses our access token    → POST /mcp (Bearer token)
 *
 * The server stores the Oura token obtained in step 6 and uses it for
 * all Oura API calls. This eliminates the need for a PAT.
 *
 * For backward compatibility, MCP_SECRET is still accepted as a static
 * bearer token (requires OURA_ACCESS_TOKEN env var for API calls).
 */
import { randomUUID, randomBytes } from "node:crypto";
import { Response } from "express";
import type {
  OAuthServerProvider,
  AuthorizationParams,
} from "@modelcontextprotocol/sdk/server/auth/provider.js";
import type { OAuthRegisteredClientsStore } from "@modelcontextprotocol/sdk/server/auth/clients.js";
import { InvalidGrantError } from "@modelcontextprotocol/sdk/server/auth/errors.js";
import type { AuthInfo } from "@modelcontextprotocol/sdk/server/auth/types.js";
import type {
  OAuthClientInformationFull,
  OAuthTokens,
  OAuthTokenRevocationRequest,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import {
  MemoryKeyValueStore,
  type KeyValueStore,
} from "./kv-store.js";

// ─────────────────────────────────────────────────────────────
// Oura OAuth Constants
// ─────────────────────────────────────────────────────────────

const OURA_AUTHORIZE_URL = "https://cloud.ouraring.com/oauth/authorize";
// Overridable for testing against mock OAuth servers.
const OURA_TOKEN_URL =
  process.env.OURA_TOKEN_URL ?? "https://api.ouraring.com/oauth/token";
const OURA_API_BASE_URL =
  process.env.OURA_API_BASE_URL ??
  "https://api.ouraring.com/v2/usercollection";
const OURA_SCOPES = [
  "email",
  "personal",
  "daily",
  "heartrate",
  "workout",
  "tag",
  "session",
  "spo2",
  "ring_configuration",
  "stress",
  "heart_health",
];

// ─────────────────────────────────────────────────────────────
// In-Memory Stores
// ─────────────────────────────────────────────────────────────

interface PendingAuth {
  clientId: string;
  codeChallenge: string;
  redirectUri: string;
  state?: string;
  scopes: string[];
  createdAt: number;
}

interface AuthCodeEntry {
  clientId: string;
  codeChallenge: string;
  redirectUri: string;
  scopes: string[];
  createdAt: number;
}

interface TokenEntry {
  clientId: string;
  scopes: string[];
  expiresAt: number;
}

interface RefreshTokenEntry {
  clientId: string;
  scopes: string[];
}

const AUTH_CODE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const ACCESS_TOKEN_TTL_S = 3600; // 1 hour

// Keys for the durable collections mirrored into the key-value store.
// Persisted: registered clients, refresh tokens, access tokens, and the
// owner's Oura tokens. Access tokens are persisted (unlike auth codes and
// pending authorizations, which stay memory-only) because hosting tiers
// that sleep on idle restart the process far more often than the 1-hour
// token TTL, and a restart must not invalidate live client sessions —
// clients only refresh against their stored expiry, not on a 401.
const CLIENTS_KEY = "oauth:clients";
const REFRESH_TOKENS_KEY = "oauth:refresh_tokens";
const ACCESS_TOKENS_KEY = "oauth:access_tokens";
const OURA_TOKENS_KEY = "oura:tokens";

/** The owner's Oura tokens as persisted across restarts */
export interface StoredOuraTokens {
  accessToken: string;
  refreshToken: string;
  /** Epoch seconds when the access token expires (0 = unknown) */
  expiresAt: number;
}

// ─────────────────────────────────────────────────────────────
// Provider Options
// ─────────────────────────────────────────────────────────────

export interface OuraMcpOAuthProviderOptions {
  /** Public base URL of this server (e.g., https://your-app.railway.app) */
  baseUrl: URL;
  /** Oura OAuth client ID */
  ouraClientId: string;
  /** Oura OAuth client secret */
  ouraClientSecret: string;
  /** Optional static secret for backward compat (MCP_SECRET) */
  staticSecret?: string;
  /**
   * Optional owner email for single-user deployments: when set, only the
   * Oura account with this email may complete authorization.
   */
  ownerEmail?: string;
  /**
   * Optional durable store for OAuth state (clients, refresh tokens,
   * access tokens, Oura tokens). Defaults to in-memory, which loses
   * state on restart.
   */
  store?: KeyValueStore;
  /** Called when new Oura tokens are obtained via OAuth */
  onOuraTokens?: (accessToken: string, refreshToken: string) => void;
}

// ─────────────────────────────────────────────────────────────
// OAuth Provider
// ─────────────────────────────────────────────────────────────

export class OuraMcpOAuthProvider implements OAuthServerProvider {
  private clients = new Map<string, OAuthClientInformationFull>();
  private pendingAuths = new Map<string, PendingAuth>();
  private authCodes = new Map<string, AuthCodeEntry>();
  private accessTokens = new Map<string, TokenEntry>();
  private refreshTokens = new Map<string, RefreshTokenEntry>();

  private ouraClientId: string;
  private ouraClientSecret: string;
  private callbackUrl: string;
  private staticSecret: string | undefined;
  private ownerEmail: string | undefined;
  private store: KeyValueStore;
  private onOuraTokens?: (accessToken: string, refreshToken: string) => void;

  constructor(options: OuraMcpOAuthProviderOptions) {
    this.ouraClientId = options.ouraClientId;
    this.ouraClientSecret = options.ouraClientSecret;
    this.callbackUrl = new URL("/oauth/callback", options.baseUrl).toString();
    this.staticSecret = options.staticSecret;
    this.ownerEmail = options.ownerEmail;
    this.store = options.store ?? new MemoryKeyValueStore();
    this.onOuraTokens = options.onOuraTokens;
  }

  // ── Persistence ────────────────────────────────────────────

  /**
   * Load durable state (registered clients, refresh tokens) from the store
   * into memory. Call once at startup; failures are logged, not fatal.
   */
  async hydrate(): Promise<void> {
    try {
      const clientsJson = await this.store.get(CLIENTS_KEY);
      if (clientsJson) {
        const clients = JSON.parse(clientsJson) as OAuthClientInformationFull[];
        for (const client of clients) {
          this.clients.set(client.client_id, client);
        }
      }
      const refreshJson = await this.store.get(REFRESH_TOKENS_KEY);
      if (refreshJson) {
        const entries = JSON.parse(refreshJson) as Record<
          string,
          RefreshTokenEntry
        >;
        for (const [token, entry] of Object.entries(entries)) {
          this.refreshTokens.set(token, entry);
        }
      }
      const accessJson = await this.store.get(ACCESS_TOKENS_KEY);
      if (accessJson) {
        const entries = JSON.parse(accessJson) as Record<string, TokenEntry>;
        const now = Math.floor(Date.now() / 1000);
        for (const [token, entry] of Object.entries(entries)) {
          // Drop tokens that expired while the process was down; keep
          // the rest so live client sessions survive the restart.
          if (entry.expiresAt > now) {
            this.accessTokens.set(token, entry);
          }
        }
      }
      if (this.clients.size || this.refreshTokens.size) {
        console.error(
          `OAuth state restored: ${this.clients.size} client(s), ` +
            `${this.refreshTokens.size} refresh token(s), ` +
            `${this.accessTokens.size} access token(s)`
        );
      }
    } catch (error) {
      console.error("Failed to restore OAuth state from store:", error);
    }
  }

  private async persistClients(): Promise<void> {
    try {
      await this.store.set(
        CLIENTS_KEY,
        JSON.stringify([...this.clients.values()])
      );
    } catch (error) {
      console.error("Failed to persist OAuth clients:", error);
    }
  }

  private async persistRefreshTokens(): Promise<void> {
    try {
      await this.store.set(
        REFRESH_TOKENS_KEY,
        JSON.stringify(Object.fromEntries(this.refreshTokens))
      );
    } catch (error) {
      console.error("Failed to persist refresh tokens:", error);
    }
  }

  private async persistAccessTokens(): Promise<void> {
    try {
      await this.store.set(
        ACCESS_TOKENS_KEY,
        JSON.stringify(Object.fromEntries(this.accessTokens))
      );
    } catch (error) {
      console.error("Failed to persist access tokens:", error);
    }
  }

  private async persistOuraTokens(tokens: StoredOuraTokens): Promise<void> {
    try {
      await this.store.set(OURA_TOKENS_KEY, JSON.stringify(tokens));
    } catch (error) {
      console.error("Failed to persist Oura tokens:", error);
    }
  }

  /** Read the owner's persisted Oura tokens, if any. */
  async getPersistedOuraTokens(): Promise<StoredOuraTokens | null> {
    try {
      const json = await this.store.get(OURA_TOKENS_KEY);
      return json ? (JSON.parse(json) as StoredOuraTokens) : null;
    } catch (error) {
      console.error("Failed to read persisted Oura tokens:", error);
      return null;
    }
  }

  /**
   * Refresh the owner's Oura tokens with Oura's token endpoint and persist
   * the rotated pair. Used at startup when the stored access token expired
   * while the server was asleep.
   */
  async refreshOuraTokens(refreshToken: string): Promise<StoredOuraTokens> {
    const response = await fetch(OURA_TOKEN_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: refreshToken,
        client_id: this.ouraClientId,
        client_secret: this.ouraClientSecret,
      }),
    });

    if (!response.ok) {
      const body = await response.text();
      throw new Error(`Oura token refresh failed: ${response.status} ${body}`);
    }

    const data = (await response.json()) as {
      access_token: string;
      refresh_token: string;
      expires_in?: number;
    };

    const tokens: StoredOuraTokens = {
      accessToken: data.access_token,
      refreshToken: data.refresh_token,
      expiresAt: data.expires_in
        ? Math.floor(Date.now() / 1000) + data.expires_in
        : 0,
    };
    await this.persistOuraTokens(tokens);
    console.error("Oura tokens refreshed and persisted");
    return tokens;
  }

  // ── Client Registration Store ──────────────────────────────

  get clientsStore(): OAuthRegisteredClientsStore {
    const self = this;
    return {
      getClient(clientId: string) {
        return self.clients.get(clientId);
      },
      registerClient(
        clientMetadata: Omit<
          OAuthClientInformationFull,
          "client_id" | "client_id_issued_at"
        >
      ): OAuthClientInformationFull {
        const clientId = randomUUID();
        const clientSecret = randomBytes(32).toString("hex");
        const client: OAuthClientInformationFull = {
          ...clientMetadata,
          client_id: clientId,
          client_secret: clientSecret,
          client_id_issued_at: Math.floor(Date.now() / 1000),
        };
        self.clients.set(clientId, client);
        console.error(`OAuth client registered: ${clientId}`);
        // Registration is synchronous in the SDK store interface; persist
        // in the background. The record is also persisted (awaited) when
        // the client completes its first token exchange.
        void self.persistClients();
        return client;
      },
    };
  }

  // ── Authorization (redirects to Oura) ──────────────────────

  async authorize(
    client: OAuthClientInformationFull,
    params: AuthorizationParams,
    res: Response
  ): Promise<void> {
    // Generate a state token to track this pending authorization
    const ouraState = randomUUID();

    // Store the pending auth so we can complete it after Oura callback
    this.pendingAuths.set(ouraState, {
      clientId: client.client_id,
      codeChallenge: params.codeChallenge,
      redirectUri: params.redirectUri,
      state: params.state,
      scopes: params.scopes || [],
      createdAt: Date.now(),
    });

    // Redirect user to Oura's OAuth authorization page
    const ouraAuthUrl = new URL(OURA_AUTHORIZE_URL);
    ouraAuthUrl.searchParams.set("response_type", "code");
    ouraAuthUrl.searchParams.set("client_id", this.ouraClientId);
    ouraAuthUrl.searchParams.set("redirect_uri", this.callbackUrl);
    ouraAuthUrl.searchParams.set("scope", OURA_SCOPES.join(" "));
    ouraAuthUrl.searchParams.set("state", ouraState);

    res.redirect(302, ouraAuthUrl.toString());
  }

  // ── Oura Callback Handler ─────────────────────────────────
  // Called by the /oauth/callback route when Oura redirects back

  async handleOuraCallback(
    ouraCode: string,
    ouraState: string
  ): Promise<string> {
    // Look up the pending authorization
    const pending = this.pendingAuths.get(ouraState);
    if (!pending) {
      throw new Error("Invalid or expired OAuth state");
    }

    // Check expiry
    if (Date.now() - pending.createdAt > AUTH_CODE_TTL_MS) {
      this.pendingAuths.delete(ouraState);
      throw new Error("Authorization request expired");
    }

    this.pendingAuths.delete(ouraState);

    // Exchange Oura's auth code for Oura tokens
    const ouraTokens = await this.exchangeOuraCode(ouraCode);

    // Single-user enforcement: when an owner email is configured, only that
    // Oura account may complete authorization on this server.
    if (this.ownerEmail) {
      const email = await this.fetchOuraEmail(ouraTokens.access_token);
      if (!email || email.toLowerCase() !== this.ownerEmail.toLowerCase()) {
        throw new Error(
          "This server is restricted to its owner's Oura account"
        );
      }
    }

    // Persist the owner's Oura tokens (survive restarts) and the client
    // record of the client that completed this flow.
    await this.persistOuraTokens({
      accessToken: ouraTokens.access_token,
      refreshToken: ouraTokens.refresh_token,
      expiresAt: ouraTokens.expires_in
        ? Math.floor(Date.now() / 1000) + ouraTokens.expires_in
        : 0,
    });
    await this.persistClients();

    // Notify the server to update the OuraClient with the new token
    if (this.onOuraTokens) {
      this.onOuraTokens(ouraTokens.access_token, ouraTokens.refresh_token);
    }

    // Generate our own auth code for the MCP client (Claude.ai)
    const ourCode = randomUUID();
    this.authCodes.set(ourCode, {
      clientId: pending.clientId,
      codeChallenge: pending.codeChallenge,
      redirectUri: pending.redirectUri,
      scopes: pending.scopes,
      createdAt: Date.now(),
    });

    // Build redirect URL back to the MCP client
    const redirectUrl = new URL(pending.redirectUri);
    redirectUrl.searchParams.set("code", ourCode);
    if (pending.state) {
      redirectUrl.searchParams.set("state", pending.state);
    }

    return redirectUrl.toString();
  }

  // ── Code Challenge Retrieval ───────────────────────────────

  async challengeForAuthorizationCode(
    client: OAuthClientInformationFull,
    authorizationCode: string
  ): Promise<string> {
    const entry = this.authCodes.get(authorizationCode);
    if (!entry || entry.clientId !== client.client_id) {
      throw new InvalidGrantError("Invalid authorization code");
    }

    if (Date.now() - entry.createdAt > AUTH_CODE_TTL_MS) {
      this.authCodes.delete(authorizationCode);
      throw new InvalidGrantError("Authorization code expired");
    }

    return entry.codeChallenge;
  }

  // ── Token Exchange ─────────────────────────────────────────

  async exchangeAuthorizationCode(
    client: OAuthClientInformationFull,
    authorizationCode: string,
    _codeVerifier?: string,
    _redirectUri?: string,
    _resource?: URL
  ): Promise<OAuthTokens> {
    const entry = this.authCodes.get(authorizationCode);
    if (!entry || entry.clientId !== client.client_id) {
      throw new InvalidGrantError("Invalid authorization code");
    }

    if (Date.now() - entry.createdAt > AUTH_CODE_TTL_MS) {
      this.authCodes.delete(authorizationCode);
      throw new InvalidGrantError("Authorization code expired");
    }

    // Delete used code (one-time use per OAuth spec)
    this.authCodes.delete(authorizationCode);

    const tokens = this.issueTokenPair(client.client_id, entry.scopes);
    await this.persistRefreshTokens();
    await this.persistAccessTokens();
    return tokens;
  }

  async exchangeRefreshToken(
    client: OAuthClientInformationFull,
    refreshToken: string,
    scopes?: string[],
    _resource?: URL
  ): Promise<OAuthTokens> {
    const entry = this.refreshTokens.get(refreshToken);
    if (!entry || entry.clientId !== client.client_id) {
      throw new InvalidGrantError("Invalid refresh token");
    }

    // Rotate refresh token
    this.refreshTokens.delete(refreshToken);

    const tokens = this.issueTokenPair(client.client_id, scopes || entry.scopes);
    await this.persistRefreshTokens();
    await this.persistAccessTokens();
    return tokens;
  }

  // ── Token Verification ─────────────────────────────────────

  async verifyAccessToken(token: string): Promise<AuthInfo> {
    // Check static secret first (backward compat with MCP_SECRET)
    if (this.staticSecret && token === this.staticSecret) {
      return {
        token,
        clientId: "static-secret",
        scopes: [],
        // The bearer-auth middleware rejects tokens without an expiry.
        expiresAt: Math.floor(Date.now() / 1000) + ACCESS_TOKEN_TTL_S,
      };
    }

    const entry = this.accessTokens.get(token);
    if (!entry) {
      throw new Error("Invalid access token");
    }

    if (entry.expiresAt < Math.floor(Date.now() / 1000)) {
      this.accessTokens.delete(token);
      void this.persistAccessTokens();
      throw new Error("Access token expired");
    }

    return {
      token,
      clientId: entry.clientId,
      scopes: entry.scopes,
      expiresAt: entry.expiresAt,
    };
  }

  // ── Token Revocation ───────────────────────────────────────

  async revokeToken(
    _client: OAuthClientInformationFull,
    request: OAuthTokenRevocationRequest
  ): Promise<void> {
    this.accessTokens.delete(request.token);
    this.refreshTokens.delete(request.token);
    await this.persistRefreshTokens();
    await this.persistAccessTokens();
  }

  // ── Private Helpers ────────────────────────────────────────

  private issueTokenPair(clientId: string, scopes: string[]): OAuthTokens {
    const accessToken = randomBytes(32).toString("hex");
    const refreshToken = randomBytes(32).toString("hex");

    this.accessTokens.set(accessToken, {
      clientId,
      scopes,
      expiresAt: Math.floor(Date.now() / 1000) + ACCESS_TOKEN_TTL_S,
    });

    this.refreshTokens.set(refreshToken, {
      clientId,
      scopes,
    });

    return {
      access_token: accessToken,
      token_type: "bearer",
      expires_in: ACCESS_TOKEN_TTL_S,
      refresh_token: refreshToken,
    };
  }

  /**
   * Look up the email of the Oura account behind an access token
   * (used for the single-user owner check).
   */
  private async fetchOuraEmail(accessToken: string): Promise<string | null> {
    try {
      const response = await fetch(`${OURA_API_BASE_URL}/personal_info`, {
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "User-Agent": "oura-ring-mcp/1.0",
        },
      });
      if (!response.ok) {
        return null;
      }
      const data = (await response.json()) as { email?: string };
      return data.email ?? null;
    } catch {
      return null;
    }
  }

  /**
   * Exchange an Oura authorization code for Oura access/refresh tokens
   */
  private async exchangeOuraCode(code: string): Promise<{
    access_token: string;
    refresh_token: string;
    expires_in?: number;
  }> {
    const response = await fetch(OURA_TOKEN_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id: this.ouraClientId,
        client_secret: this.ouraClientSecret,
        redirect_uri: this.callbackUrl,
      }),
    });

    if (!response.ok) {
      const body = await response.text();
      throw new Error(
        `Oura token exchange failed: ${response.status} ${body}`
      );
    }

    const data = (await response.json()) as {
      access_token: string;
      refresh_token: string;
      token_type: string;
      expires_in: number;
    };

    console.error("Oura OAuth tokens obtained successfully");
    return {
      access_token: data.access_token,
      refresh_token: data.refresh_token,
      expires_in: data.expires_in,
    };
  }
}
