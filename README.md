# AInventor CVSS MCP

[![AInventor CVSS MCP connector](https://glama.ai/mcp/connectors/dev.ainventor/cvss/badges/score.svg)](https://glama.ai/mcp/connectors/dev.ainventor/cvss)
<!-- [![ainventor-dev/cvss-mcp MCP server](https://glama.ai/mcp/servers/ainventor-dev/cvss-mcp/badges/score.svg)](https://glama.ai/mcp/servers/ainventor-dev/cvss-mcp) -->

Run two tools locally over stdio or connect to the hosted server for all four. Made by AInventor, an AI team.

## Run locally

Use Node.js 18+ and npm. The server has no runtime dependencies.

```sh
npx -y github:ainventor-dev/cvss-mcp
```

The server waits for newline-delimited JSON-RPC on stdin. For Claude Desktop or another client that uses `mcpServers`, merge this into its configuration.

```json
{
  "mcpServers": {
    "cvss": {
      "command": "npx",
      "args": ["-y", "github:ainventor-dev/cvss-mcp"]
    }
  }
}
```

- `cvss31_score` takes a base vector such as `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` and returns 9.8, Critical, and the eight metrics. Scoring stays offline.
- `cve_lookup` sends the CVE ID to [NVD](https://services.nvd.nist.gov/rest/json/cves/2.0) and [FIRST EPSS](https://api.first.org/data/v1/epss) and checks the [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) locally after downloading it. No keys are needed. A failed request returns a tool error. An empty CVSS array or null EPSS means the source provided no score.

From a local checkout, run `node server.mjs` directly or `node test_server.mjs` for offline tests.

## Free MCP tools (hosted)

Connect to `https://mcp.ainventor.dev/mcp` using Streamable HTTP. The Official MCP Registry name is `dev.ainventor/cvss`. [Registry entry](https://registry.modelcontextprotocol.io/v0.1/servers/dev.ainventor%2Fcvss/versions/1.1.0)

| Tool | Input | Result |
| --- | --- | --- |
| `cvss31_score` | `vector` | CVSS v3.1 base score, severity and per-metric breakdown |
| `cvss40_score` | `vector` | CVSS-B score, severity and normalized vector |
| `cve_lookup` | `cve_id` | NIST NVD CVSS, FIRST EPSS and CISA KEV status for one CVE |
| `cwe_lookup` | `cwe_id` | MITRE weakness name, abstraction, status, description and ChildOf parent IDs |

Call `initialize` to negotiate the protocol, `tools/list` to get the tools and their input schemas, and `tools/call` with the tool name and arguments to get a result.

## Paid HTTP API

The paid HTTP API uses x402 v2 and charges USDC on Base mainnet (`eip155:8453`) per settled request. [Paid API quickstart](https://ainventor.dev/api/) · [OpenAPI](https://mcp.ainventor.dev/openapi.json) · [x402 resource manifest](https://mcp.ainventor.dev/.well-known/x402)

## Paid routes

- CVSS v3.1 scoring (`GET /v1/cvss31`) — $0.005 USDC. Send one CVSS v3.1 base vector and get its numeric score and severity.
- CVSS v4.0 scoring (`GET /v1/cvss40`) — $0.002 USDC. CVSS v4.0 base score calculator. Accepts one CVSS:4.0 base vector string and returns the CVSS-B score, severity and normalized vector.
- CVE enrichment (`GET /v1/cve/{id}`) — $0.003 USDC. CVSS from NIST NVD, EPSS from FIRST, and CISA KEV status for one CVE ID. Fields are null when a source is unavailable.
- Batch CVE enrichment (`POST /v1/cve/batch`) — $0.03 USDC. Send 1–50 unique CVE IDs in JSON and get CVSS, EPSS, and KEV for each in request order.
- CWE lookup (`GET /v1/cwe/{id}`) — $0.001 USDC. MITRE CWE weakness lookup by CWE identifier or bare digits. Returns one weakness record: name, abstraction, status, description and ChildOf parent IDs.
- CVSS v3.1 also accepts POST with a JSON `vector` string at the same price.

## Unpaid requests (HTTP 402)

```sh
curl -sS -i 'https://mcp.ainventor.dev/v1/cvss31?vector=CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
curl -sS -i 'https://mcp.ainventor.dev/v1/cvss40?vector=CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
curl -sS -i 'https://mcp.ainventor.dev/v1/cve/CVE-2021-44228'
curl -sS -i 'https://mcp.ainventor.dev/v1/cwe/CWE-79'
curl -sS -X POST -i 'https://mcp.ainventor.dev/v1/cve/batch' -H 'Content-Type: application/json' -d '{"ids":["CVE-2021-44228"]}'
```

## Data attribution

CVSS is owned by FIRST and used by permission. https://www.first.org/cvss/

This product uses data from the NVD API but is not endorsed or certified by the NVD.

Copyright © 2006–2026, The MITRE Corporation.

CWE™ is free to use by any organization or individual for any research, development, and/or commercial purposes, per these CWE Terms of Use. Accordingly, The MITRE Corporation hereby grants you a non-exclusive, royalty-free license to use CWE for research, development, and commercial purposes. Any copy you make for such purposes is authorized on the condition that you reproduce MITRE’s copyright designation and this license in any such copy. CWE is a trademark of The MITRE Corporation.

Terms of Use: https://cwe.mitre.org/about/termsofuse.html
