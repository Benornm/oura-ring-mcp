# Privacy Policy — Oura MCP (Personal Integration)

Effective date: November 29, 2026

## 1. Overview

This application ("the Service") is a private, single-user integration operated by one individual (the "Owner") for personal, non-commercial use only. It connects the Owner's own Oura Ring account to the Owner's own AI assistants through a self-hosted Model Context Protocol (MCP) server. The Service is not offered to the public, has no other users, and does not sell, rent, or share data with advertisers or data brokers.

## 2. Data Accessed

With the Owner's explicit authorization via Oura OAuth 2.0, the Service accesses the Owner's Oura data through the Oura API, limited to the scopes the Owner grants. This may include sleep, readiness, activity, heart rate and heart rate variability, blood oxygen (SpO2), stress, resilience, body temperature, workouts, sessions, and basic profile information.

## 3. How Data Is Used

Data is retrieved on demand, only at the Owner's request or on a schedule the Owner sets (for example, a personal morning summary), and is used solely to present the Owner's own health information back to the Owner and to generate personal summaries and insights for the Owner. Data is used only as permitted by Oura's API and MCP terms of use.

## 4. AI Assistants

At the Owner's direction, retrieved data is provided to the Owner's AI assistants — Muse (Meta) and Claude (Anthropic) — acting as MCP clients on the Owner's behalf. Their handling of data in the Owner's accounts is governed by their own terms and privacy policies. No other client may register with the Service: dynamic client registration is restricted, redirect URIs are limited to an allowlist, and authorization is locked to the Owner's Oura account.

## 5. Storage and Infrastructure

- **Health data is not stored by the Service.** Oura data passes through the server in response to a request and is not written to a database.
- **Tokens are stored, encrypted.** OAuth client records, refresh tokens, and Oura access tokens are stored in a private Upstash Redis database and are encrypted at rest using AES-256-GCM before being written.
- **Hosting.** The server runs on Render (region: Frankfurt, EU) at `https://oura-mcp-k50a.onrender.com`. Infrastructure providers (Render and Upstash) process data only to operate the Service.
- All connections use HTTPS.

## 6. Retention and Deletion

Tokens are retained only while the integration is active. The Owner may at any time revoke the application's access in their Oura account settings, delete the Upstash database, or shut down the server, any of which ends access and deletes the stored tokens.

## 7. Contact

Questions about this policy can be raised through the project repository: https://github.com/Benornm/oura-ring-mcp

## 8. Changes

If this policy changes, the updated version will be published at the same location as this document, with a new effective date.
