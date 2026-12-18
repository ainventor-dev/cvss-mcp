import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

function run(messages, args = ['server.mjs']) {
  const input = messages.map(message => typeof message === 'string' ? message : JSON.stringify({ jsonrpc: '2.0', ...message })).join('\n') + '\n';
  const child = spawnSync(process.execPath, args, { cwd: new URL('.', import.meta.url),
    input, encoding: 'utf8', timeout: 5000 });
  assert.equal(child.status, 0, child.error?.message || child.stderr);
  return child.stdout.trim().split('\n').map(line => JSON.parse(line));
}

// FIRST examples 4–6 https://www.first.org/cvss/v3.1/examples
const vectors = [
  ['AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', '9.8', 'Critical'],
  ['AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', '10.0', 'Critical'],
  ['AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N', '5.4', 'Medium'],
  ['AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', '7.8', 'High'],
  // FIRST #4, POODLE
  ['AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N', '3.1', 'Low'],
  // FIRST #5, VMware guest escape
  ['AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H', '9.9', 'Critical'],
  // FIRST #6, Tomcat XML parser
  ['AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L', '4.2', 'Medium'],
  ['AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', '7.5', 'High'],
  ['AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N', '7.7', 'High'],
  ['AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', '0.0', 'None'],
  ['AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N', '0.0', 'None'],
  ['AV:N/AC:L/PR:H/UI:N/S:C/C:L/I:L/A:N', '5.5', 'Medium'],
  ['AV:N/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:N', '3.8', 'Low']
];
const call = (id, name, args) => ({ id, method: 'tools/call', params: { name, arguments: args } });
const score = (id, vector) => call(id, 'cvss31_score', { vector: 'CVSS:3.1/' + vector });
const lookup = cve_id => call(99, 'cve_lookup', { cve_id });
const data = response => JSON.parse(response.result.content[0].text);
const [init, list, bad, invalid, ...scores] = run([
  { id: 0, method: 'initialize', params: { protocolVersion: '2025-06-18' } },
  { method: 'notifications/initialized' },
  { id: 1, method: 'tools/list' },
  score(2, vectors[0][0].replace('A:H', 'I:H')),
  lookup('CVE-2021-44228&extra=1'),
  ...vectors.map(([vector], i) => score(i + 3, vector))
]);
assert.equal(init.result.protocolVersion, '2025-06-18');
assert.deepEqual(list.result.tools.map(t => t.name), ['cvss31_score', 'cve_lookup']);
assert.equal(bad.result.isError, true);
assert.match(invalid.result.content[0].text, /Expected CVE/);
assert.equal(scores.length, vectors.length);
vectors.forEach(([vector, expected, severity], i) => {
  assert.equal(scores[i].id, i + 3);
  assert.deepEqual(data(scores[i]), { baseScore: Number(expected), severity,
    metrics: Object.fromEntries(vector.split('/').map(pair => pair.split(':'))) });
});

const mock = `
const id = 'CVE-2021-44228';
globalThis.fetch = async url => {
  if (url.endsWith('CVE-2021-9999')) throw Error('offline');
  const body = url.includes('nist.gov') ? { vulnerabilities: [{ cve: { id,
    metrics: { cvssMetricV31: [{ cvssData: { baseScore: 10 } }] } } }] } :
    url.includes('first.org') ? { data: [{ cve: id, epss: '0.9' }] } :
    { vulnerabilities: [{ cveID: id }] };
  return { ok: true, json: async () => body };
};
await import('./server.mjs');`;
const [ok, failed, recovered] = run([lookup('CVE-2021-44228'), lookup('CVE-2021-9999'),
  score(4, vectors[0][0])], ['--input-type=module', '-e', mock]);
assert.deepEqual(data(ok), { cve_id: 'CVE-2021-44228', cvss: [{ baseScore: 10 }],
  epss: { probability: '0.9' }, kev: true });
assert.equal(failed.result.isError, true);
assert.match(failed.result.content[0].text, /NVD lookup failed: offline/);
assert.equal(data(recovered).baseScore, 9.8);
const [offline, next] = run([lookup("CVE-2021-44228"), score(100, vectors[0][0])],
  ["--input-type=module", "-e", `globalThis.fetch = async () => { throw Error("offline"); };
    await import("./server.mjs");`]);
assert.equal(offline.result.isError, true);
assert.match(offline.result.content[0].text, /lookup failed: offline/);
assert.equal(data(next).baseScore, 9.8);

const base = vectors[0][0];
const errors = run([
  '{"jsonrpc":"2.0","method":"tools/list",',
  '{"jsonrpc":"2.0","method":"tools/call",',
  { id: 20, method: 'tools/unknown' },
  call(21, 'unknown', {}),
  call(22, 'cvss31_score', { vector: base }),
  score(23, base.replace('/A:H', '')),
  score(24, base.replace('A:H', 'X:H')),
  score(25, base + 'Z'.repeat(8192)),
  score(26, base)
]);
[ -32700, -32700, -32601, -32602 ].forEach((code, i) => {
  assert.equal(errors[i].id, [null, null, 20, 21][i]);
  assert.equal(errors[i].error.code, code);
});
for (let i = 4; i < 8; i++) {
  assert.equal(errors[i].id, i + 18);
  assert.equal(errors[i].result.isError, true);
  assert.ok(errors[i].result.content[0].text.length < 128);
}
assert.equal(errors[8].id, 26);
assert.equal(data(errors[8]).baseScore, 9.8);
console.log(`PASS stdio, ${vectors.length} CVSS vectors, invalid inputs, RPC errors, mocked lookup and recovery`);
