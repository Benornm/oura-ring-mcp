/**
 * HTTP Transport for Oura MCP Server
 *
 * Enables remote deployment via Streamable HTTP transport.
 * Authentication flow:
 *   1. OAuth 2.1 proxied through Oura (for Claude.ai connector)
 *   2. Static bearer token via MCP_SECRET (backward compat for Claude Desktop)
 *
 * OAuth endpoints (handled by MCP SDK's mcpAuthRouter):
 *   GET  /.well-known/oauth-authorization-server   — OAuth metadata discovery
 *   GET  /.well-known/oauth-protected-resource/mcp — Protected resource metadata
 *   POST /register                                  — Dynamic client registration
 *   GET  /authorize                                 — Renders a consent page naming the client
 *   POST /token                                     — Token exchange
 *   POST /revoke                                    — Token revocation
 *
 * Custom routes:
 *   POST /consent/confirm — Owner clicks "Approve"; redirects on to Oura OAuth
 *   GET  /oauth/callback  — Handles Oura's redirect after user authorizes
 *
 * A fresh McpServer and transport are created per request (stateless mode):
 * the MCP SDK binds a server to a single transport, so sharing one instance
 * across requests fails with "Already connected to a transport". Stateless
 * mode also means Muse and Claude connecting at the same time never share
 * any per-session server state — each request is fully independent.
 */
import express, { Request, Response, NextFunction } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";
import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
import {
  OuraMcpOAuthProvider,
  consentCookieName,
  type OuraMcpOAuthProviderOptions,
} from "../auth/mcp-oauth-provider.js";
import { createStoreFromEnv } from "../auth/kv-store.js";
import { safeEqual } from "../utils/net.js";
import type { OuraClient } from "../client.js";

/** Reads one cookie from the raw Cookie header (no cookie-parser dependency needed). */
function readCookie(req: Request, name: string): string | undefined {
  const header = req.headers.cookie;
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    if (part.slice(0, eq).trim() === name) {
      return decodeURIComponent(part.slice(eq + 1).trim());
    }
  }
  return undefined;
}

// ─────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────

export interface HttpTransportOptions {
  /** Port to listen on (default: process.env.PORT || 3000) */
  port?: number;
  /** Secret for bearer token auth (backward compat with MCP_SECRET) */
  secret?: string;
  /** OuraClient instance to update when OAuth tokens are obtained */
  ouraClient?: OuraClient;
}

/** Factory that builds a fresh McpServer (tools/resources/prompts registered) */
export type McpServerFactory = () => McpServer;

// ─────────────────────────────────────────────────────────────
// Base URL Resolution
// ─────────────────────────────────────────────────────────────

function resolveBaseUrl(port: number): URL {
  if (process.env.BASE_URL) {
    return new URL(process.env.BASE_URL);
  }
  if (process.env.RENDER_EXTERNAL_URL) {
    return new URL(process.env.RENDER_EXTERNAL_URL);
  }
  if (process.env.RAILWAY_PUBLIC_DOMAIN) {
    return new URL(`https://${process.env.RAILWAY_PUBLIC_DOMAIN}`);
  }
  return new URL(`http://localhost:${port}`);
}

// ─────────────────────────────────────────────────────────────
// MCP Request Handlers
// ─────────────────────────────────────────────────────────────

function createMcpHandlers(createServer: McpServerFactory) {
  const mcpHandler = async (req: Request, res: Response) => {
    console.error(`[MCP] ${req.method} ${req.path} request received`);
    try {
      // One server + transport per request; release both when the
      // response closes so the next request starts clean. This is also
      // what keeps Muse and Claude isolated from each other: neither can
      // see or affect a server instance the other request is using.
      const server = createServer();
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      });
      res.on("close", () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (error) {
      // Full detail stays server-side: it can include upstream Oura error
      // bodies or internal state that shouldn't reach the client.
      console.error("MCP request error:", error);
      if (!res.headersSent) {
        res.status(500).json({ error: "Internal server error" });
      }
    }
  };

  // No server-side sessions exist in stateless mode, so DELETE (which
  // exists to close a session) isn't a supported method here — 405, not
  // 404, since the resource exists but doesn't support this operation.
  const mcpDeleteHandler = async (_req: Request, res: Response) => {
    res.status(405).json({ error: "Sessions are not supported (stateless mode)" });
  };

  return { mcpHandler, mcpDeleteHandler };
}

// ─────────────────────────────────────────────────────────────
// HTTP Server
// ─────────────────────────────────────────────────────────────

export async function startHttpServer(
  createServer: McpServerFactory,
  options: HttpTransportOptions = {}
): Promise<void> {
  const port = options.port ?? parseInt(process.env.PORT || "3000", 10);
  const secret = options.secret ?? process.env.MCP_SECRET;
  const ouraClient = options.ouraClient;
  const isProduction = process.env.NODE_ENV === "production";

  const baseUrl = resolveBaseUrl(port);

  // Check for Oura OAuth credentials
  const ouraClientId = process.env.OURA_CLIENT_ID;
  const ouraClientSecret = process.env.OURA_CLIENT_SECRET;
  const hasOuraOAuth = !!(ouraClientId && ouraClientSecret);

  if (!hasOuraOAuth && !secret) {
    console.error(
      "WARNING: No authentication configured!\n" +
        "Set OURA_CLIENT_ID + OURA_CLIENT_SECRET for OAuth, or MCP_SECRET for static auth."
    );
  }

  // Production is this server's single real-world deployment target
  // (Render). None of these can safely fall back silently: without an
  // owner check, anyone who completes Oura's consent screen becomes "the
  // owner"; without a redirect allowlist, anyone can register a client.
  if (isProduction && hasOuraOAuth) {
    if (!process.env.MCP_OWNER_EMAIL) {
      throw new Error(
        "MCP_OWNER_EMAIL is required when NODE_ENV=production and Oura " +
          "OAuth is configured — without it, anyone who completes the " +
          "Oura consent screen becomes this server's authorized user."
      );
    }
    if (!process.env.MCP_ALLOWED_REDIRECT_URIS) {
      throw new Error(
        "MCP_ALLOWED_REDIRECT_URIS is required when NODE_ENV=production " +
          "and Oura OAuth is configured — set it to the exact callback " +
          "URL(s) of your own MCP clients (Muse, Claude), comma-separated."
      );
    }
  }

  const app = express();

  // Trust Railway's load balancer (fixes X-Forwarded-For rate limit errors)
  app.set("trust proxy", 1);

  // Parse JSON bodies
  app.use(express.json());

  // CORS for remote clients
  app.use((req, res, next) => {
    res.header("Access-Control-Allow-Origin", "*");
    res.header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
    res.header(
      "Access-Control-Allow-Headers",
      "Content-Type, Authorization, Mcp-Session-Id"
    );
    if (req.method === "OPTIONS") {
      res.sendStatus(204);
      return;
    }
    next();
  });

  // Health check endpoint (no auth required)
  app.get("/health", (_req, res) => {
    res.json({ status: "ok", service: "oura-mcp" });
  });

  const { mcpHandler, mcpDeleteHandler } = createMcpHandlers(createServer);

  // ── OAuth Setup ──────────────────────────────────────────

  if (!hasOuraOAuth) {
    // No Oura OAuth credentials — fall back to static MCP_SECRET only
    console.error(
      "Oura OAuth not configured (missing OURA_CLIENT_ID/OURA_CLIENT_SECRET).\n" +
        "Claude.ai connector will not work. Use MCP_SECRET for Claude Desktop."
    );

    if (secret) {
      // Simple bearer token auth (legacy)
      app.use((req, res, next) => {
        if (req.path === "/health") return next();
        const authHeader = req.headers.authorization;
        if (!authHeader) {
          res.status(401).json({ error: "Missing Authorization header" });
          return;
        }
        const [scheme, token] = authHeader.split(" ");
        if (scheme !== "Bearer" || !token || !safeEqual(token, secret)) {
          res.status(401).json({ error: "Invalid credentials" });
          return;
        }
        next();
      });
      console.error("Static bearer token authentication enabled");
    }

    // Mount MCP handlers at both / and /mcp for compatibility
    app.post("/", mcpHandler);
    app.get("/", mcpHandler);
    app.delete("/", mcpDeleteHandler);
    app.post("/mcp", mcpHandler);
    app.get("/mcp", mcpHandler);
    app.delete("/mcp", mcpDeleteHandler);
  } else {
    // Oura OAuth configured — set up full OAuth 2.1 flow
    const allowedRedirectUris = process.env.MCP_ALLOWED_REDIRECT_URIS
      ? process.env.MCP_ALLOWED_REDIRECT_URIS.split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;

    const providerOptions: OuraMcpOAuthProviderOptions = {
      baseUrl,
      ouraClientId: ouraClientId!,
      ouraClientSecret: ouraClientSecret!,
      staticSecret: secret,
      ownerEmail: process.env.MCP_OWNER_EMAIL,
      store: createStoreFromEnv(),
      allowedRedirectUris,
      onOuraTokens: (accessToken, _refreshToken) => {
        if (ouraClient) {
          ouraClient.setAccessToken(accessToken);
          console.error("OuraClient updated with new OAuth token");
        }
      },
    };

    const oauthProvider = new OuraMcpOAuthProvider(providerOptions);

    // Restore durable OAuth state (clients, refresh tokens) and the
    // owner's Oura tokens, so restarts and free-tier spin-downs don't
    // force the owner through the authorization flow again.
    //
    // hydrate() itself already swallows corrupt/undecryptable data (not
    // worth crash-looping over — a restart won't fix it) but deliberately
    // lets a real transport failure (Upstash unreachable) propagate: that
    // IS worth crashing startup for, since Render then restarts the
    // container and a transient hiccup clears on its own. The alternative
    // — starting up "successfully" with silently empty state — looks
    // healthy (/health still says ok) while quietly missing real data,
    // and the next write would overwrite the good data in the store with
    // that emptiness. So this call is intentionally NOT wrapped in
    // try/catch; letting it throw up through main() is the fix.
    await oauthProvider.hydrate();

    // A dead Oura refresh token (revoked, or Oura down) is different: a
    // restart won't fix that either, but unlike a store outage, the
    // owner's only way to fix it is reaching /authorize — which needs
    // the server to actually be up. So this one stays resilient.
    if (ouraClient) {
      try {
        const accessToken = await oauthProvider.getValidOuraAccessToken();
        if (accessToken) {
          ouraClient.setAccessToken(accessToken);
          console.error("OuraClient restored from persisted OAuth tokens");
        }
      } catch (error) {
        console.error(
          "Failed to restore/refresh the Oura token at startup; starting " +
            "without one (re-authorization will be required):",
          error
        );
      }
    }

    // This server keeps its write-serialization (and the OuraClient's
    // in-memory token) scoped to a single process. Render's free plan
    // can't autoscale, so this holds automatically — but don't run more
    // than one instance of this service against the same Upstash store.
    console.error(
      "Single-instance assumption: concurrent-write protection and the " +
        "cached Oura token are per-process, not coordinated across instances."
    );

    // Registration defaults to CLOSED: open dynamic client registration is
    // what let a stranger's client register at all (see the redirect-uri
    // allowlist above, which is the primary guard). Set
    // MCP_ALLOW_REGISTRATION=true only while adding a new client, then
    // unset it again.
    if (process.env.MCP_ALLOW_REGISTRATION !== "true") {
      app.post("/register", (_req, res) => {
        res.status(403).json({ error: "registration_closed" });
      });
      console.error(
        "Dynamic client registration disabled (set MCP_ALLOW_REGISTRATION=true temporarily to add a client)"
      );
    }

    // Mount OAuth endpoints (metadata, authorize, token, register, revoke)
    // resourceServerUrl is set to baseUrl (root) so Claude.ai can find
    // protected resource metadata at /.well-known/oauth-protected-resource
    app.use(
      mcpAuthRouter({
        provider: oauthProvider,
        issuerUrl: baseUrl,
        baseUrl: baseUrl,
        resourceServerUrl: baseUrl,
        resourceName: "Oura MCP Server",
        scopesSupported: [],
        // The SDK defaults every confidential client's secret to expire
        // 30 days after registration, which is a hard wall that ignores
        // activity — it would force Muse/Claude to fully re-register
        // every month even though their MCP refresh tokens keep sliding
        // forward on daily use. 0 means "never expires" (same convention
        // this codebase already uses for StoredOuraTokens.expiresAt).
        clientRegistrationOptions: { clientSecretExpirySeconds: 0 },
      })
    );

    // Consent confirmation: the owner lands on the page `authorize()`
    // rendered (naming the requesting client) and clicks "Approve" here
    // before we redirect on to Oura's own consent screen. POST (not GET)
    // because a GET <form> drops its action's query string on submit —
    // the state travels as a hidden field instead. The route lives at
    // /consent/confirm (not under /authorize) so it doesn't depend on
    // where the SDK's own router happens to stop matching /authorize/*.
    app.post(
      "/consent/confirm",
      express.urlencoded({ extended: false }),
      async (req: Request, res: Response) => {
        try {
          const state = req.body?.state as string;
          const cookieName = consentCookieName(state ?? "");
          const consentToken = readCookie(req, cookieName);
          const ouraAuthUrl = await oauthProvider.confirmAuthorization(
            state,
            consentToken
          );
          res.clearCookie(cookieName, { path: "/consent/confirm" });
          res.redirect(302, ouraAuthUrl);
        } catch (err) {
          console.error("Authorization confirmation error:", err);
          res.status(400).send(
            `<html><body><h2>Authorization request expired or invalid.</h2>
          <p>Please try connecting again from your MCP client.</p></body></html>`
          );
        }
      }
    );

    // Oura OAuth callback — handles redirect from Oura after user authorizes
    app.get("/oauth/callback", async (req: Request, res: Response) => {
      try {
        const code = req.query.code as string;
        const state = req.query.state as string;
        const error = req.query.error as string;

        if (error) {
          console.error("Oura authorization failed:", error, req.query.error_description);
          res.status(400).send(
            `<html><body>
              <h2>Authorization failed</h2>
              <p>Oura declined this authorization request.</p>
              <p>You can close this window.</p>
            </body></html>`
          );
          return;
        }

        if (!code || !state) {
          res.status(400).json({ error: "Missing code or state parameter" });
          return;
        }

        // Exchange Oura code and redirect to MCP client
        const redirectUrl = await oauthProvider.handleOuraCallback(code, state);
        res.redirect(302, redirectUrl);
      } catch (err) {
        // Log the detail server-side only — Oura's raw error body or our
        // own messages may describe internal state and shouldn't reach an
        // unauthenticated browser (this endpoint has no bearer auth yet).
        console.error("OAuth callback error:", err);
        res.status(500).send(
          `<html><body>
            <h2>Authorization error</h2>
            <p>Something went wrong completing authorization. Please try again.</p>
            <p>You can close this window.</p>
          </body></html>`
        );
      }
    });

    // Protect MCP endpoint with bearer auth
    const bearerAuth = requireBearerAuth({ verifier: oauthProvider });

    // Refresh the owner's Oura access token on demand (not just at
    // startup) before each MCP call, whichever client — Muse or Claude —
    // happens to make it. Concurrent requests share one in-flight refresh
    // (see getValidOuraAccessToken), so this is safe to run on every call.
    const ensureFreshOuraToken = async (
      _req: Request,
      _res: Response,
      next: NextFunction
    ) => {
      if (ouraClient) {
        try {
          const token = await oauthProvider.getValidOuraAccessToken();
          if (token) {
            ouraClient.setAccessToken(token);
          }
        } catch (error) {
          console.error("Failed to refresh Oura access token:", error);
        }
      }
      next();
    };

    // Mount MCP handlers at both / and /mcp for compatibility
    app.post("/", bearerAuth, ensureFreshOuraToken, mcpHandler);
    app.get("/", bearerAuth, ensureFreshOuraToken, mcpHandler);
    app.delete("/", bearerAuth, mcpDeleteHandler);
    app.post("/mcp", bearerAuth, ensureFreshOuraToken, mcpHandler);
    app.get("/mcp", bearerAuth, ensureFreshOuraToken, mcpHandler);
    app.delete("/mcp", bearerAuth, mcpDeleteHandler);

    console.error("OAuth 2.1 authentication enabled (Oura proxy)");
    if (secret) {
      console.error("Static MCP_SECRET also accepted as bearer token");
    }
  }

  // Start listening
  app.listen(port, "0.0.0.0", () => {
    console.error(`Oura MCP server running on http://0.0.0.0:${port}`);
    console.error(`Public URL: ${baseUrl.href}`);
    console.error(`MCP endpoint: POST ${baseUrl.href} (or ${baseUrl.href}mcp)`);
    console.error(`Health check: GET /health`);
    if (hasOuraOAuth) {
      console.error(
        `OAuth metadata: GET /.well-known/oauth-authorization-server`
      );
      console.error(`Oura callback: GET /oauth/callback`);
    }
  });
}
