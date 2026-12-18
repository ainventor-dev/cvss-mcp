#!/usr/bin/env node
import { createInterface } from 'node:readline';

// Base equations from AInventor's cvss31-calculator.
const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC = { L: 0.77, H: 0.44 };
const UI = { N: 0.85, R: 0.62 };
const CIA = { H: 0.56, L: 0.22, N: 0 };
const PR_U = { N: 0.85, L: 0.62, H: 0.27 };
const PR_C = { N: 0.85, L: 0.68, H: 0.5 };

/* CVSS v3.1 spec Roundup: ceil to one decimal, float-safe */
function roundup(x) {
  const i = Math.round(x * 100000);
  if (i % 10000 === 0) { return i / 100000; }
  return (Math.floor(i / 10000) + 1) / 10;
}

function computeBase(v) {
  const scopeChanged = v.S === 'C';
  const iss = 1 - ((1 - CIA[v.C]) * (1 - CIA[v.I]) * (1 - CIA[v.A]));
  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  const pr = scopeChanged ? PR_C[v.PR] : PR_U[v.PR];
  const exploitability = 8.22 * AV[v.AV] * AC[v.AC] * pr * UI[v.UI];
  if (impact <= 0) { return 0; }
  if (scopeChanged) {
    return roundup(Math.min(1.08 * (impact + exploitability), 10));
  }
  return roundup(Math.min(impact + exploitability, 10));
}

const allowed = { AV, AC, PR: PR_U, UI, S: { U: true, C: true }, C: CIA, I: CIA, A: CIA };
function score(vector) {
  if (vector.length > 64) throw Error('Base vector too long.');
  const [prefix, ...parts] = vector.split('/');
  if (prefix !== 'CVSS:3.1' || parts.length !== 8)
    throw Error('Expected CVSS:3.1/ followed by eight base metrics.');
  const metrics = {};
  for (const part of parts) {
    const [key, value, ...extra] = part.split(':');
    if (extra.length || !Object.hasOwn(allowed, key) || !Object.hasOwn(allowed[key], value)
        || Object.hasOwn(metrics, key)) throw Error('Invalid or duplicate base metric: ' + part);
    metrics[key] = value;
  }
  const baseScore = computeBase(metrics);
  const severity = baseScore === 0 ? 'None' : baseScore < 4 ? 'Low' :
    baseScore < 7 ? 'Medium' : baseScore < 9 ? 'High' : 'Critical';
  return { baseScore, severity, metrics };
}

async function rows(source, url, field) {
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(12000), redirect: 'error' });
    if (!response.ok) throw Error('HTTP ' + response.status);
    const data = (await response.json())?.[field];
    if (!Array.isArray(data)) throw Error('invalid response');
    return data;
  } catch (error) {
    throw Error(source + ' lookup failed: ' + error.message);
  }
}

async function lookup(input) {
  if (!/^CVE-[0-9]{4}-[0-9]{4,}$/i.test(input)) throw Error('Expected CVE-YYYY-NNNN or longer numeric suffix.');
  const id = input.toUpperCase();
  const [records, estimates, catalog] = await Promise.all([
    rows('NVD', 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + id, 'vulnerabilities'),
    rows('FIRST EPSS', 'https://api.first.org/data/v1/epss?cve=' + id, 'data'),
    rows('CISA KEV', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 'vulnerabilities')
  ]);
  const cve = records.find(row => row.cve?.id === id)?.cve;
  if (!cve) throw Error('No NVD record for ' + id);
  if (!catalog.length || catalog.some(row => !row?.cveID)) throw Error('Invalid CISA KEV catalog');
  const cvss = ['V40', 'V31', 'V30', 'V2'].flatMap(key =>
    (cve.metrics?.['cvssMetric' + key] ?? []).map(row => ({ source: row.source, ...row.cvssData })));
  const estimate = estimates.find(row => row.cve === id);
  return { cve_id: id, cvss, epss: estimate ? { probability: estimate.epss,
    percentile: estimate.percentile, date: estimate.date } : null,
    kev: catalog.some(row => row.cveID === id) };
}

function tool(name, description, key) {
  return { name, description, inputSchema: { type: 'object', properties: { [key]: { type: 'string' } },
    required: [key], additionalProperties: false } };
}
const tools = [
  tool('cvss31_score', 'Score a CVSS:3.1 base vector offline.', 'vector'),
  tool('cve_lookup', 'Look up a CVE using NVD, FIRST EPSS and CISA KEV.', 'cve_id')
];
const protocols = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
function send(id, payload) {
  console.log(JSON.stringify({ jsonrpc: '2.0', id, ...payload }));
}
function fail(id, code, message) {
  send(id, { error: { code, message } });
}

async function handle(line) {
  let request;
  try { request = JSON.parse(line); }
  catch { return fail(null, -32700, 'Parse error'); }
  if (request?.jsonrpc !== '2.0' || typeof request.method !== 'string' ||
      (request.id !== undefined && !['number', 'string'].includes(typeof request.id)))
    return fail(null, -32600, 'Invalid request');
  const { id, method, params } = request;
  if (id === undefined) return; // Includes notifications/initialized.
  const reply = result => send(id, { result });
  if (method === 'initialize') return reply({
    protocolVersion: protocols.includes(params?.protocolVersion) ? params.protocolVersion : protocols[0],
    capabilities: { tools: {} }, serverInfo: { name: 'cvss-mcp', version: '1.0.0' }
  });
  if (method === 'ping') return reply({});
  if (method === 'tools/list') return reply({ tools });
  if (method !== 'tools/call') return fail(id, -32601, 'Method not found');
  const selected = tools.find(t => t.name === params?.name);
  if (!selected) return fail(id, -32602, 'Unknown tool');
  const key = selected.inputSchema.required[0];
  const args = params.arguments;
  if (typeof args?.[key] !== 'string' || Object.keys(args).length !== 1)
    return fail(id, -32602, 'Expected one string argument: ' + key);
  try {
    const data = key === 'vector' ? score(args.vector) : await lookup(args.cve_id);
    reply({ content: [{ type: 'text', text: JSON.stringify(data) }] });
  } catch (error) {
    reply({ isError: true, content: [{ type: 'text', text: error.message }] });
  }
}

for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
  await handle(line);
}
