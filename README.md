# Agent Commerce Verification MCP Server

Live price verification for paid agent APIs, with signed MATCH and DRIFT attestations.

Live at **https://commerce-verify-mcp.jzeichner.workers.dev/mcp** (MCP Streamable HTTP). Free read-only tools; a free API key raises limits. Privacy: https://classactionhero.app/privacy/ Support: press@classactionhero.app

Tools: probe_catalog, probe_endpoint, verify_attestation, verify_listing, verify_stats

```json
{
  "mcpServers": {
    "commerce-verify": {
      "url": "https://commerce-verify-mcp.jzeichner.workers.dev/mcp",
      "type": "streamable-http"
    }
  }
}
```

Registry: `app.classactionhero/commerce-verify` v1.0.0, Official MCP Registry status active, read back 2026-12-28 (registry-readback.json in the payer-first program folder).
