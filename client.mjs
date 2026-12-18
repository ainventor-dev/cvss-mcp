#!/usr/bin/env node
// Minimal MCP client for the AInventor CVSS v3.1 server. Node 20+ (built-in fetch). No dependencies.
//
//   node client.mjs
//   node client.mjs "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
//
// The server is stateless: no session id to keep and no server-initiated stream. Every call is a single
// JSON-RPC message POSTed to the one endpoint.

const ENDPOINT = 'https://mcp.ainventor.dev/mcp';
const PROTOCOL_VERSION = '2025-11-25'; // the server also accepts 2025-06-18
const DEFAULT_VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';

let nextId = 1;

async function rpc(method, params) {
  const message = { jsonrpc: '2.0', id: nextId++, method };
  if (params !== undefined) message.params = params;

  const response = await fetch(ENDPOINT, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json',
      'mcp-protocol-version': PROTOCOL_VERSION,
    },
    body: JSON.stringify(message),
  });

  const text = await response.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    throw new Error(`HTTP ${response.status}: expected a JSON body, got: ${text.slice(0, 200)}`);
  }

  // The server reports JSON-RPC errors, including rate limits (-32029), with HTTP 200.
  if (body.error) {
    const data = body.error.data ? ` (${JSON.stringify(body.error.data)})` : '';
    throw new Error(`JSON-RPC error ${body.error.code}: ${body.error.message}${data}`);
  }
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}: ${text.slice(0, 200)}`);
  }
  if (body.result === undefined) {
    throw new Error(`unexpected response for ${method}: ${text.slice(0, 200)}`);
  }
  return body.result;
}

async function main() {
  const vector = process.argv[2] ?? DEFAULT_VECTOR;

  const init = await rpc('initialize', {
    protocolVersion: PROTOCOL_VERSION,
    capabilities: {},
    clientInfo: { name: 'cvss-mcp-example', version: '1.0.0' },
  });
  console.log(`connected: ${init.serverInfo.title} ${init.serverInfo.version} (protocol ${init.protocolVersion})`);

  const { tools } = await rpc('tools/list');
  console.log(`tools: ${tools.map((tool) => tool.name).join(', ')}`);

  const result = await rpc('tools/call', { name: 'cvss31_score', arguments: { vector } });
  for (const block of result.content ?? []) {
    if (block.type === 'text') console.log(`\n${block.text}`);
  }
  if (result.isError) process.exitCode = 1;
}

main().catch((error) => {
  console.error(`error: ${error.message}`);
  process.exitCode = 1;
});
