# Terms of Service — Oura MCP (Personal Integration)

Effective date: November 29, 2026

## 1. The Service

This application ("the Service") is a private, self-hosted Model Context Protocol (MCP) server that connects a single Oura Ring account to its owner's AI assistants. It runs on Render at `https://oura-mcp-k50a.onrender.com`, with encrypted token storage in Upstash Redis. The source code is maintained at https://github.com/Benornm/oura-ring-mcp.

## 2. Personal Use Only

The Service is operated by one individual for personal, non-commercial purposes only. It is not a public product or service: no accounts are offered to anyone else, access is technically locked to the owner's Oura account, dynamic client registration is restricted to the owner's own clients, and redirect URIs are limited to an allowlist. Any other use is prohibited.

## 3. Relationship with Oura

The Service is an independent personal integration. It is not affiliated with, endorsed by, or sponsored by Oura. Use of Oura data through the Service is subject to Oura's API and MCP terms of use, and Oura data is accessed, used, and provided to AI assistants only as those terms permit. "Oura" and "Oura Ring" are trademarks of Oura Health Oy and its affiliates.

## 4. AI Assistants

At the owner's direction, the Service serves Oura data to the owner's AI assistants — Muse (Meta) and Claude (Anthropic) — acting as MCP clients on the owner's behalf. The owner is responsible for directing those assistants and for their use under their own terms of service.

## 5. Not Medical Advice

The Service presents the owner's own Oura data for personal information only. It is not a medical device, and nothing it returns — including AI-generated summaries or insights — is medical advice, diagnosis, or treatment. Health decisions should be made with a qualified healthcare professional.

## 6. Availability and Disclaimer

The Service is provided "as is", without warranties of any kind. It runs on free-tier infrastructure and may be unavailable at times (including while the hosting service is asleep or restarting). The operator accepts no liability arising from use of the Service, to the maximum extent permitted by law.

## 7. Security and Credentials

Access requires OAuth 2.0 authorization with PKCE. OAuth tokens are encrypted at rest (AES-256-GCM) in Upstash Redis. The owner is responsible for safeguarding their Oura, Render, Upstash, and GitHub credentials.

## 8. Termination

The owner may terminate the Service at any time by revoking the application's access in their Oura account, deleting the token store, or shutting down the server.

## 9. Changes

These terms may be updated by publishing a new version at the same location as this document, with a new effective date.
