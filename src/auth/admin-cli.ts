/**
 * Owner-only OAuth client management (`npx oura-ring-mcp oauth:clients` /
 * `oauth:revoke`). Talks to the same durable store the running server
 * uses, so it works whether or not the server is currently up. There is
 * deliberately no HTTP endpoint for this — only someone with shell/
 * dashboard access to the deployment can list or revoke clients.
 *
 * IMPORTANT: this CLI edits the store directly, not a running server
 * process. Run `oauth:revoke` in this order:
 *   1. Suspend the Render service (dashboard: Suspend Web Service) —
 *      NOT just "Restart". The running process keeps serving the
 *      revoked client from memory (getClient, its tokens) no matter
 *      what this CLI does to the store, and a refresh/register/callback
 *      it's still mid-handling can persist that in-memory state (the
 *      revoked client included) right back over your revoke. Suspending
 *      is what actually stops both.
 *   2. Run `oauth:revoke <clientId>`.
 *   3. Resume the service.
 * Until step 1, an already-connected client keeps working regardless of
 * what this CLI does to the store.
 */
import { createStoreFromEnv } from "./kv-store.js";
import { OuraMcpOAuthProvider } from "./mcp-oauth-provider.js";

function upstashConfigured(): boolean {
  if (process.env.UPSTASH_REDIS_REST_URL && process.env.UPSTASH_REDIS_REST_TOKEN) {
    return true;
  }
  console.error(
    "UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN are not set.\n" +
      "This command only makes sense against the persistent store your " +
      "deployed server uses — set these (and MCP_STORE_ENCRYPTION_KEY, " +
      "if your deployment uses one) to the same values configured on " +
      "Render, not run bare, where it would silently see an empty " +
      "in-memory store instead of your real client list."
  );
  process.exitCode = 1;
  return false;
}

function buildAdminProvider(): OuraMcpOAuthProvider {
  return new OuraMcpOAuthProvider({
    baseUrl: new URL(process.env.BASE_URL || "http://localhost:3000"),
    ouraClientId: process.env.OURA_CLIENT_ID || "admin-cli",
    ouraClientSecret: process.env.OURA_CLIENT_SECRET || "admin-cli",
    store: createStoreFromEnv(),
  });
}

export async function listOAuthClients(): Promise<void> {
  if (!upstashConfigured()) return;
  const provider = buildAdminProvider();
  await provider.hydrate();
  const clients = provider.listClients();

  if (clients.length === 0) {
    console.log("No registered OAuth clients.");
    return;
  }

  for (const client of clients) {
    console.log(`\n${client.client_name || "(unnamed)"}  [${client.client_id}]`);
    console.log(`  redirect_uris: ${client.redirect_uris.join(", ")}`);
    if (client.client_id_issued_at) {
      console.log(
        `  registered:    ${new Date(client.client_id_issued_at * 1000).toISOString()}`
      );
    }
    if (client.client_secret) {
      console.log(
        `  secret expiry: ${client.client_secret_expires_at ? new Date(client.client_secret_expires_at * 1000).toISOString() : "never"}`
      );
    }
  }
}

export async function revokeOAuthClient(clientId: string): Promise<void> {
  if (!clientId) {
    console.error("Usage: npx oura-ring-mcp oauth:revoke <clientId>");
    process.exitCode = 1;
    return;
  }
  if (!upstashConfigured()) return;

  const provider = buildAdminProvider();
  await provider.hydrate();
  const existed = await provider.revokeClient(clientId);

  if (existed) {
    console.log(`Revoked client ${clientId} (registration and refresh tokens removed from the store).`);
    console.log(
      "If the Render service wasn't already SUSPENDED before this ran: " +
        "it's still serving this client from memory regardless of this " +
        "edit. Suspend it now, then resume it, rather than just restarting."
    );
  } else {
    console.log(`No registered client with id ${clientId}.`);
    process.exitCode = 1;
  }
}
