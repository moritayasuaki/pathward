// Check the complete per-path datagram traces emitted by the loopback test.
// Only bounded integers are interpolated into the Lean input.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const result = execFileSync('cargo', [
    '+1.99.1', 'test', '--offline', '--locked', '--manifest-path', 'server/Cargo.toml',
    '--lib', 'unvalidated_retry_prefixes_are_bounded_per_udp_path', '--', '--nocapture',
], {cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit']});
const traces = [...result.matchAll(/RETRY_TRACE (\[[^\n\]]*\])/g)].map(m => JSON.parse(m[1]));
assert.equal(traces.length, 4, 'expected four loopback paths');
const checks = ['import RetryProofs'];
for (const trace of traces) {
    assert(trace.every(n => Number.isSafeInteger(n) && n !== 0 && Math.abs(n) <= 65535));
    assert.equal(trace.filter(n => n >= 1200).length, 7);
    assert.equal(trace.filter(n => n < 0).length, 5);
    assert.equal(trace.length, 12);
    const events = trace.map(n => `(${n > 0}, ${Math.abs(n)})`).join(', ');
    checks.push(`example : RetryProofs.accounts [${events}] = true := by decide`);
}
execFileSync('lake', ['env', 'lean', '--stdin'], {
    cwd: new URL('../proofs/', import.meta.url),
    input: checks.join('\n') + '\n', stdio: ['pipe', 'inherit', 'inherit'],
});
console.log('Lean checked all 48 receive/send events on four unvalidated loopback paths.');
