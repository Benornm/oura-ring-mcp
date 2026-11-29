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
import {
  InvalidClientMetadataError,
  InvalidGrantError,
  InvalidTokenError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import type { AuthInfo } from "@modelcontextprotocol/sdk/server/auth/types.js";
import type {
  OAuthClientInformationFull,
  OAuthTokens,
  OAuthTokenRevocationRequest,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import {
  MemoryKeyValueStore,
  CorruptValueError,
  type KeyValueStore,
} from "./kv-store.js";
import { fetchWithRetry, safeEqual } from "../utils/net.js";

/**
 * Cookie name for a pending authorization's consent token, keyed by the
 * Oura state so concurrent flows (e.g. approving Muse and Claude in the
 * same browser around the same time) don't collide on one shared cookie.
 */
export function consentCookieName(ouraState: string): string {
  return `oura_consent_${ouraState}`;
}

function escapeHtml(input: string): string {
  return input.replace(
    /[&<>"']/g,
    (c) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      })[c]!
  );
}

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
  /**
   * Bound to an HttpOnly cookie set when the consent page was rendered.
   * Confirming requires the same browser that saw the consent page, so
   * sending someone the confirm link directly (skipping the page that
   * names the client) doesn't work.
   */
  consentToken: string;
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
  /** Epoch ms after which this refresh token is no longer accepted. */
  expiresAt: number;
}

const AUTH_CODE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const ACCESS_TOKEN_TTL_S = 3600; // 1 hour
const REFRESH_TOKEN_TTL_MS = 90 * 24 * 60 * 60 * 1000; // 90 days
const OURA_REFRESH_BUFFER_S = 60; // refresh this long before actual expiry

// Keys for the durable collections mirrored into the key-value store.
// Persisted: registered clients, refresh tokens, access tokens, and the
// owner's Oura tokens. Auth codes and pending authorizations stay
// memory-only. Access tokens are persisted even though they are
// short-lived (1h): free hosting tiers restart the process (sleep,
// redeploys) far more often than that, and a restart must not strand a
// connected client — clients refresh against their stored expiry and
// cannot be relied on to recover from an unexpected rejection.
export const CLIENTS_KEY = "oauth:clients";
export const REFRESH_TOKENS_KEY = "oauth:refresh_tokens";
export const ACCESS_TOKENS_KEY = "oauth:access_tokens";
export const OURA_TOKENS_KEY = "oura:tokens";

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
  /**
   * Exact redirect URIs allowed to register as an MCP client (e.g. Claude's
   * and Muse's callback URLs). When set, dynamic client registration
   * rejects any client whose redirect_uris aren't all in this list, which
   * is what stops a stranger from registering their own client and getting
   * the owner to approve it. Leave unset only for local/dev use.
   */
  allowedRedirectUris?: string[];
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
  private allowedRedirectUris: string[] | undefined;
  private onOuraTokens?: (accessToken: string, refreshToken: string) => void;

  // In-memory cache of the owner's Oura tokens, kept fresh across requests
  // from both MCP clients (Muse and Claude) without re-reading the store
  // on every call. A single in-flight refresh is shared so concurrent
  // requests never race to rotate the same Oura refresh token.
  private ouraTokens: StoredOuraTokens | null = null;
  private ouraRefreshInFlight: Promise<StoredOuraTokens> | null = null;

  // Serializes writes to the durable store so two concurrent persists (e.g.
  // Muse and Claude refreshing at the same moment) can't race and have the
  // earlier snapshot overwrite the later one.
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(options: OuraMcpOAuthProviderOptions) {
    this.ouraClientId = options.ouraClientId;
    this.ouraClientSecret = options.ouraClientSecret;
    this.callbackUrl = new URL("/oauth/callback", options.baseUrl).toString();
    this.staticSecret = options.staticSecret;
    this.ownerEmail = options.ownerEmail;
    this.store = options.store ?? new MemoryKeyValueStore();
    this.allowedRedirectUris = options.allowedRedirectUris;
    this.onOuraTokens = options.onOuraTokens;
  }

  /** Runs `fn` after any writes already queued, so persists never race. */
  private enqueueWrite(fn: () => Promise<void>): Promise<void> {
    const run = this.writeQueue.then(fn);
    // Keep the chain alive even if this write fails, so later writes still
    // run; the caller still sees (and can act on) this write's rejection.
    this.writeQueue = run.catch(() => undefined);
    return run;
  }

  // ── Persistence ────────────────────────────────────────────

  /**
   * Reads one durable key, distinguishing a transport failure (can't
   * reach the store at all) from a corrupt/undecryptable value. Only the
   * latter is swallowed: restarting doesn't fix corrupt data, so hiding
   * it is what stops a permanent crash-restart loop. A transport failure
   * is different — it's usually transient, fetchWithRetry already tried
   * once more, and letting it propagate (crashing startup, Render
   * restarts the container) is the correct recovery, not a problem to
   * paper over. Silently starting "empty" instead would be worse: the
   * server would look fine (/health still says ok) while quietly missing
   * real state, and the next write would overwrite the good data in the
   * store with that emptiness.
   */
  private async readHydrateKey(key: string): Promise<string | null> {
    try {
      return await this.store.get(key);
    } catch (error) {
      if (error instanceof CorruptValueError) {
        console.error(`Corrupt data for "${key}" (starting with none):`, error);
        return null;
      }
      throw error;
    }
  }

  async hydrate(): Promise<void> {
    const [clientsJson, refreshJson, accessJson, ouraJson] = await Promise.all([
      this.readHydrateKey(CLIENTS_KEY),
      this.readHydrateKey(REFRESH_TOKENS_KEY),
      this.readHydrateKey(ACCESS_TOKENS_KEY),
      this.readHydrateKey(OURA_TOKENS_KEY),
    ]);

    if (clientsJson) {
      try {
        const clients = JSON.parse(clientsJson) as OAuthClientInformationFull[];
        for (const client of clients) {
          // Normalize any secret expiry stored before clientSecretExpirySeconds
          // was set to 0 (http.ts) — otherwise a client registered under an
          // older build keeps its original 30-day wall even after this fix.
          if (client.client_secret && client.client_secret_expires_at) {
            client.client_secret_expires_at = 0;
          }
          this.clients.set(client.client_id, client);
        }
      } catch (error) {
        console.error(`Corrupt JSON for "${CLIENTS_KEY}" (starting with none):`, error);
      }
    }

    if (refreshJson) {
      try {
        const entries = JSON.parse(refreshJson) as Record<string, RefreshTokenEntry>;
        for (const [token, entry] of Object.entries(entries)) {
          this.refreshTokens.set(token, entry);
        }
      } catch (error) {
        console.error(`Corrupt JSON for "${REFRESH_TOKENS_KEY}" (starting with none):`, error);
      }
    }

    if (accessJson) {
      try {
        const entries = JSON.parse(accessJson) as Record<string, TokenEntry>;
        const nowS = Math.floor(Date.now() / 1000);
        for (const [token, entry] of Object.entries(entries)) {
          // Drop tokens that expired while the process was down; keep
          // the rest so live client sessions survive the restart.
          if (entry.expiresAt > nowS) {
            this.accessTokens.set(token, entry);
          }
        }
      } catch (error) {
        console.error(`Corrupt JSON for "${ACCESS_TOKENS_KEY}" (starting with none):`, error);
      }
    }

    if (ouraJson) {
      try {
        this.ouraTokens = JSON.parse(ouraJson) as StoredOuraTokens;
      } catch (error) {
        console.error(`Corrupt JSON for "${OURA_TOKENS_KEY}" (starting with none):`, error);
      }
    }

    // Warn (but don't touch) any already-registered client whose
    // redirect_uris no longer match the current allowlist — e.g. it
    // registered before the allowlist was set or tightened. This used to
    // auto-delete such clients on every startup, which is destructive in
    // exactly the case that matters most: a typo in
    // MCP_ALLOWED_REDIRECT_URIS (or Muse/Claude changing their callback
    // path) would silently wipe real, legitimate registrations from the
    // store. Registration-time enforcement (registerClient, above) plus
    // `oauth:revoke` already cover the actual threat (a stray client
    // registered during a mistakenly-open window); a mismatch found here
    // is just surfaced for the owner to act on deliberately.
    if (this.allowedRedirectUris) {
      for (const [id, client] of this.clients) {
        const uris = (client.redirect_uris ?? []).map((u) => String(u));
        if (!uris.every((u) => this.allowedRedirectUris!.includes(u))) {
          console.error(
            `WARNING: registered client ${id} (${client.client_name || "unnamed"}) has ` +
              "redirect_uris outside the current MCP_ALLOWED_REDIRECT_URIS. It still " +
              `works. If it shouldn't: npx oura-ring-mcp oauth:revoke ${id}`
          );
        }
      }
    }

    if (this.clients.size || this.refreshTokens.size || this.ouraTokens) {
      console.error(
        `OAuth state restored: ${this.clients.size} client(s), ` +
          `${this.refreshTokens.size} refresh token(s), ` +
          `${this.accessTokens.size} access token(s), ` +
          `Oura tokens ${this.ouraTokens ? "present" : "absent"}`
      );
    }
  }

  private persistClients(): Promise<void> {
    return this.enqueueWrite(async () => {
      try {
        await this.store.set(
          CLIENTS_KEY,
          JSON.stringify([...this.clients.values()])
        );
      } catch (error) {
        console.error("Failed to persist OAuth clients:", error);
        throw error;
      }
    });
  }

  private persistRefreshTokens(): Promise<void> {
    return this.enqueueWrite(async () => {
      try {
        await this.store.set(
          REFRESH_TOKENS_KEY,
          JSON.stringify(Object.fromEntries(this.refreshTokens))
        );
      } catch (error) {
        console.error("Failed to persist refresh tokens:", error);
        throw error;
      }
    });
  }

  private persistAccessTokens(): Promise<void> {
    return this.enqueueWrite(async () => {
      try {
        await this.store.set(
          ACCESS_TOKENS_KEY,
          JSON.stringify(Object.fromEntries(this.accessTokens))
        );
      } catch (error) {
        console.error("Failed to persist access tokens:", error);
        throw error;
      }
    });
  }

  private persistOuraTokens(tokens: StoredOuraTokens): Promise<void> {
    return this.enqueueWrite(async () => {
      try {
        await this.store.set(OURA_TOKENS_KEY, JSON.stringify(tokens));
        this.ouraTokens = tokens;
      } catch (error) {
        console.error("Failed to persist Oura tokens:", error);
        throw error;
      }
    });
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
   * Return an Oura access token that is valid right now, refreshing it
   * first if it's missing or close to expiry. Concurrent callers (Muse and
   * Claude can both hit this from separate requests at once) share a
   * single in-flight refresh so the rotating Oura refresh token is only
   * ever used once per rotation.
   */
  async getValidOuraAccessToken(): Promise<string | null> {
    if (!this.ouraTokens) {
      this.ouraTokens = await this.getPersistedOuraTokens();
    }
    if (!this.ouraTokens) {
      return null;
    }

    const nowS = Math.floor(Date.now() / 1000);
    const freshEnough =
      !this.ouraTokens.expiresAt ||
      this.ouraTokens.expiresAt > nowS + OURA_REFRESH_BUFFER_S;
    if (freshEnough) {
      return this.ouraTokens.accessToken;
    }

    if (!this.ouraRefreshInFlight) {
      this.ouraRefreshInFlight = this.refreshOuraTokens(
        this.ouraTokens.refreshToken
      ).finally(() => {
        this.ouraRefreshInFlight = null;
      });
    }
    const refreshed = await this.ouraRefreshInFlight;
    return refreshed.accessToken;
  }

  /**
   * Refresh the owner's Oura tokens with Oura's token endpoint and persist
   * the rotated pair. Called lazily whenever the cached access token is
   * close to expiry (see `getValidOuraAccessToken`), not just at startup.
   */
  async refreshOuraTokens(refreshToken: string): Promise<StoredOuraTokens> {
    const response = await fetchWithRetry(
      OURA_TOKEN_URL,
      {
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
      },
      { timeoutMs: 15_000, retries: 1 }
    );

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

    // Oura's refresh token is single-use, so the pair above is already
    // the only valid one in existence the moment this call succeeds.
    // Update memory and notify the caller (OuraClient) FIRST, so a
    // transient Upstash hiccup on the persist below can't throw this
    // pair away — that would be strictly worse than the bug this method
    // exists to fix (S2). The write queue still tries to persist it, and
    // logs loudly rather than silently if that fails.
    this.ouraTokens = tokens;
    if (this.onOuraTokens) {
      this.onOuraTokens(tokens.accessToken, tokens.refreshToken);
    }
    try {
      // Still serialized through the write queue (consistent ordering
      // with any concurrent handleOuraCallback persist), just not via
      // persistOuraTokens() since this.ouraTokens is already set above.
      await this.enqueueWrite(() =>
        this.store.set(OURA_TOKENS_KEY, JSON.stringify(tokens))
      );
      console.error("Oura tokens refreshed and persisted");
    } catch (error) {
      console.error(
        "Oura tokens refreshed but failed to persist (continuing with the " +
          "new token in memory; will retry on the next write; a restart " +
          "before a successful persist will require re-authorization):",
        error
      );
    }
    return tokens;
  }

  /** Remove auth material older than its TTL so maps don't grow forever. */
  private sweepExpired(): void {
    const now = Date.now();
    for (const [state, pending] of this.pendingAuths) {
      if (now - pending.createdAt > AUTH_CODE_TTL_MS) {
        this.pendingAuths.delete(state);
      }
    }
    for (const [code, entry] of this.authCodes) {
      if (now - entry.createdAt > AUTH_CODE_TTL_MS) {
        this.authCodes.delete(code);
      }
    }
    const nowS = Math.floor(now / 1000);
    for (const [token, entry] of this.accessTokens) {
      if (entry.expiresAt < nowS) {
        this.accessTokens.delete(token);
      }
    }
  }

  // ── Client Registration Store ──────────────────────────────

  get clientsStore(): OAuthRegisteredClientsStore {
    const self = this;
    return {
      getClient(clientId: string) {
        return self.clients.get(clientId);
      },
      registerClient(
        // The type says client_id/client_id_issued_at are absent, but the
        // SDK's registration handler actually sets them (and client_secret,
        // and client_secret_expires_at) before calling this — the ?? below
        // only covers the documented contract if that ever changes.
        clientMetadata: Omit<
          OAuthClientInformationFull,
          "client_id" | "client_id_issued_at"
        > &
          Partial<Pick<OAuthClientInformationFull, "client_id" | "client_id_issued_at">>
      ): OAuthClientInformationFull {
        // Closing this down is the actual fix for the confused-deputy
        // takeover: without an allowlist, anyone can register a client,
        // send the (already-authenticated) owner an /authorize link, and
        // walk away with a durable token to the owner's health data. Only
        // the exact redirect URIs of the owner's own clients (Muse,
        // Claude) may register.
        if (self.allowedRedirectUris) {
          const requested = (clientMetadata.redirect_uris ?? []).map((u) =>
            String(u)
          );
          const allAllowed =
            requested.length > 0 &&
            requested.every((u) => self.allowedRedirectUris!.includes(u));
          if (!allAllowed) {
            throw new InvalidClientMetadataError(
              "redirect_uris must match an allowed client (set " +
                "MCP_ALLOWED_REDIRECT_URIS to authorize a new one)"
            );
          }
        } else {
          console.error(
            "WARNING: MCP_ALLOWED_REDIRECT_URIS is not set — registration " +
              "is open to any redirect_uri. Set it before exposing this " +
              "server beyond local testing."
          );
        }

        // Use the SDK's own client_id/client_secret (and
        // client_secret_expires_at, zeroed out via clientRegistrationOptions
        // in http.ts so it never expires) rather than regenerating them:
        // regenerating a secret here used to unconditionally overwrite the
        // SDK's deliberate `undefined` for a public
        // (token_endpoint_auth_method: "none") client, which then required
        // a secret such a client would never send.
        const clientId = clientMetadata.client_id ?? randomUUID();
        const client: OAuthClientInformationFull = {
          ...clientMetadata,
          client_id: clientId,
          client_id_issued_at:
            clientMetadata.client_id_issued_at ?? Math.floor(Date.now() / 1000),
        };
        self.clients.set(clientId, client);
        console.error(`OAuth client registered: ${clientId}`);
        // Registration is synchronous in the SDK store interface, so this
        // persist runs in the background — but still with a .catch, since
        // an unhandled rejection here would crash the whole process on a
        // transient Upstash hiccup. The record is also persisted (awaited)
        // when the client completes its first token exchange.
        self.persistClients().catch((error) => {
          console.error(
            `Failed to persist newly registered client ${clientId} (will retry on next write):`,
            error
          );
        });
        return client;
      },
    };
  }

  /** List registered clients (for an owner-run admin CLI, never exposed over HTTP). */
  listClients(): OAuthClientInformationFull[] {
    return [...this.clients.values()];
  }

  /**
   * Revoke a registered client: removes its registration and any refresh
   * tokens it holds, so it can no longer obtain or refresh access tokens.
   * Existing access tokens expire naturally within the hour. Intended for
   * an owner-run admin CLI, not an HTTP endpoint.
   */
  async revokeClient(clientId: string): Promise<boolean> {
    const existed = this.clients.delete(clientId);
    for (const [token, entry] of this.refreshTokens) {
      if (entry.clientId === clientId) {
        this.refreshTokens.delete(token);
      }
    }
    for (const [token, entry] of this.accessTokens) {
      if (entry.clientId === clientId) {
        this.accessTokens.delete(token);
      }
    }
    await Promise.all([
      this.persistClients(),
      this.persistRefreshTokens(),
      this.persistAccessTokens(),
    ]);
    return existed;
  }

  // ── Authorization (redirects to Oura) ──────────────────────

  async authorize(
    client: OAuthClientInformationFull,
    params: AuthorizationParams,
    res: Response
  ): Promise<void> {
    this.sweepExpired();

    // Generate a state token to track this pending authorization, and a
    // separate consent token bound to an HttpOnly cookie. The cookie is
    // what stops someone from skipping the consent page entirely: they
    // could load /authorize themselves to read the ouraState out of the
    // page and send the owner a direct link to /consent/confirm, but
    // without the cookie (set in whichever browser actually loaded the
    // consent page) that confirm call is rejected.
    const ouraState = randomUUID();
    const consentToken = randomBytes(24).toString("base64url");

    this.pendingAuths.set(ouraState, {
      clientId: client.client_id,
      codeChallenge: params.codeChallenge,
      redirectUri: params.redirectUri,
      state: params.state,
      scopes: params.scopes || [],
      createdAt: Date.now(),
      consentToken,
    });

    const isHttps = this.callbackUrl.startsWith("https:");
    // Named per-state (not one fixed cookie name) so approving Muse and
    // Claude's connector flows in the same browser around the same time
    // — e.g. adding both right after deploying — doesn't have the second
    // one overwrite the first's cookie before it's confirmed.
    res.cookie(consentCookieName(ouraState), consentToken, {
      httpOnly: true,
      sameSite: "lax",
      secure: isHttps,
      maxAge: AUTH_CODE_TTL_MS,
      path: "/consent/confirm",
    });
    // Defense in depth against clickjacking the Approve button.
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Content-Security-Policy", "frame-ancestors 'none'");

    // Explicit consent screen: this is what lets the owner actually see
    // and knowingly approve which client (Muse vs Claude, or anything
    // else registered) is about to get access, instead of a single click
    // on a link silently granting access to whichever client sent it. The
    // client ID is shown too, since a client's display name is whatever
    // it chose at registration and isn't proof of identity on its own.
    const clientName = escapeHtml(client.client_name || "(unnamed client)");
    const clientIdLabel = escapeHtml(client.client_id);
    const redirectHost = escapeHtml(
      (() => {
        try {
          return new URL(params.redirectUri).host;
        } catch {
          return params.redirectUri;
        }
      })()
    );
    res.status(200).send(`<!DOCTYPE html>
<html><head><title>Authorize access</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 480px; margin: 48px auto; line-height: 1.5;">
  <h2>Authorize "${clientName}"?</h2>
  <p>Client ID: <code>${clientIdLabel}</code></p>
  <p>This application (redirecting to <strong>${redirectHost}</strong>) is asking
  to connect to your Oura health data through this server.</p>
  <p>Only approve this if you recognize it as one of your own MCP clients.</p>
  <form method="POST" action="/consent/confirm">
    <input type="hidden" name="state" value="${escapeHtml(ouraState)}">
    <button type="submit" style="font-size: 1rem; padding: 0.5em 1.5em;">Approve</button>
  </form>
</body></html>`);
  }

  /**
   * Called when the owner clicks "Approve" on the consent screen. Looks up
   * the pending authorization by its (unguessable, server-generated) state
   * token, checks the consent cookie matches, and returns the Oura
   * authorization URL to redirect to.
   */
  async confirmAuthorization(
    ouraState: string,
    consentToken: string | undefined
  ): Promise<string> {
    this.sweepExpired();
    const pending = this.pendingAuths.get(ouraState);
    if (!pending) {
      throw new Error("Invalid or expired authorization request");
    }
    if (Date.now() - pending.createdAt > AUTH_CODE_TTL_MS) {
      this.pendingAuths.delete(ouraState);
      throw new Error("Authorization request expired");
    }
    if (!consentToken || !safeEqual(consentToken, pending.consentToken)) {
      throw new Error(
        "Consent could not be verified in this browser session — open the authorization link again"
      );
    }

    const ouraAuthUrl = new URL(OURA_AUTHORIZE_URL);
    ouraAuthUrl.searchParams.set("response_type", "code");
    ouraAuthUrl.searchParams.set("client_id", this.ouraClientId);
    ouraAuthUrl.searchParams.set("redirect_uri", this.callbackUrl);
    ouraAuthUrl.searchParams.set("scope", OURA_SCOPES.join(" "));
    ouraAuthUrl.searchParams.set("state", ouraState);
    return ouraAuthUrl.toString();
  }

  // ── Oura Callback Handler ─────────────────────────────────
  // Called by the /oauth/callback route when Oura redirects back

  async handleOuraCallback(
    ouraCode: string,
    ouraState: string
  ): Promise<string> {
    this.sweepExpired();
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
    redirectUri?: string,
    _resource?: URL
  ): Promise<OAuthTokens> {
    this.sweepExpired();
    const entry = this.authCodes.get(authorizationCode);
    if (!entry || entry.clientId !== client.client_id) {
      throw new InvalidGrantError("Invalid authorization code");
    }

    if (Date.now() - entry.createdAt > AUTH_CODE_TTL_MS) {
      this.authCodes.delete(authorizationCode);
      throw new InvalidGrantError("Authorization code expired");
    }

    // OAuth 2.1 requires the redirect_uri at exchange to match the one
    // used at /authorize; PKCE covers most of the same risk, but this is
    // a one-line check against a code-interception attack.
    if (redirectUri && redirectUri !== entry.redirectUri) {
      throw new InvalidGrantError("redirect_uri does not match authorization request");
    }

    // Delete used code (one-time use per OAuth spec)
    this.authCodes.delete(authorizationCode);

    const tokens = this.issueTokenPair(client.client_id, entry.scopes);
    try {
      await this.persistRefreshTokens();
      await this.persistAccessTokens();
    } catch (error) {
      // Don't hand out tokens we couldn't durably save — the client gets
      // server_error and should retry /authorize from scratch (the auth
      // code is already consumed either way, per spec).
      this.accessTokens.delete(tokens.access_token);
      this.refreshTokens.delete(tokens.refresh_token!);
      throw error;
    }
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

    if (Date.now() > entry.expiresAt) {
      this.refreshTokens.delete(refreshToken);
      try {
        await this.persistRefreshTokens();
      } catch {
        // The token is dead either way (expired) — a transient persist
        // failure here shouldn't turn a clean "please re-authorize" into
        // a confusing server_error. The dangling entry in the durable
        // store gets cleaned up on the next successful write regardless.
      }
      throw new InvalidGrantError("Refresh token expired");
    }

    // A refresh may only narrow scopes, never widen them beyond what was
    // originally granted.
    if (scopes && !scopes.every((s) => entry.scopes.includes(s))) {
      throw new InvalidGrantError("Cannot request scopes beyond the original grant");
    }

    // Rotate refresh token
    this.refreshTokens.delete(refreshToken);

    const tokens = this.issueTokenPair(client.client_id, scopes || entry.scopes);
    try {
      await this.persistRefreshTokens();
      await this.persistAccessTokens();
    } catch (error) {
      // Roll back so the client's retry (it still has its old refresh
      // token) succeeds instead of getting invalid_grant — a transient
      // Upstash hiccup here shouldn't log Muse or Claude out. Safe against
      // a concurrently-queued write too: enqueueWrite's rejection (this
      // catch) only runs after that write already read the pre-rollback
      // map, so there's no window where a different write could persist
      // the rolled-back (soon to be wrong) state in between.
      this.accessTokens.delete(tokens.access_token);
      this.refreshTokens.delete(tokens.refresh_token!);
      this.refreshTokens.set(refreshToken, entry);
      throw error;
    }
    return tokens;
  }

  // ── Token Verification ─────────────────────────────────────

  async verifyAccessToken(token: string): Promise<AuthInfo> {
    // Check static secret first (backward compat with MCP_SECRET)
    if (this.staticSecret && safeEqual(token, this.staticSecret)) {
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
      // Must be InvalidTokenError, not a plain Error: the SDK's bearer-auth
      // middleware only maps that type to 401 + WWW-Authenticate, which is
      // what tells Muse/Claude to refresh. A plain Error becomes a 500,
      // and an MCP client has no reason to refresh on a 500 — exactly
      // what breaks reconnection after every Render free-tier spin-down,
      // once in-memory access tokens are gone but the client still has
      // its old one cached.
      throw new InvalidTokenError("Invalid access token");
    }

    if (entry.expiresAt < Math.floor(Date.now() / 1000)) {
      this.accessTokens.delete(token);
      void this.persistAccessTokens().catch(() => {});
      throw new InvalidTokenError("Access token expired");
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
    client: OAuthClientInformationFull,
    request: OAuthTokenRevocationRequest
  ): Promise<void> {
    // A client may only revoke its own tokens. Per RFC 7009 this still
    // returns success either way (no error to the caller) — we just skip
    // the delete when the token belongs to someone else or doesn't exist,
    // rather than letting one client revoke another's token by value.
    const accessEntry = this.accessTokens.get(request.token);
    if (accessEntry && accessEntry.clientId === client.client_id) {
      this.accessTokens.delete(request.token);
      await this.persistAccessTokens();
    }
    const refreshEntry = this.refreshTokens.get(request.token);
    if (refreshEntry && refreshEntry.clientId === client.client_id) {
      this.refreshTokens.delete(request.token);
      await this.persistRefreshTokens();
    }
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
      expiresAt: Date.now() + REFRESH_TOKEN_TTL_MS,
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
      const response = await fetchWithRetry(
        `${OURA_API_BASE_URL}/personal_info`,
        {
          headers: {
            Authorization: `Bearer ${accessToken}`,
            "User-Agent": "oura-ring-mcp/1.0",
          },
        },
        { timeoutMs: 15_000, retries: 1 }
      );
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
    const response = await fetchWithRetry(
      OURA_TOKEN_URL,
      {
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
      },
      { timeoutMs: 15_000, retries: 1 }
    );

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
