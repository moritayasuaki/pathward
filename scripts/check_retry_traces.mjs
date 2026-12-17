// Only checked numbers from two loopback-only tests enter the Lean input.
// --log rechecks the very same records collected in the isolated Linux guest.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const args = process.argv.slice(2);
assert(args.length === 0 || (args.length === 2 && args[0] === '--log'));
const result = args.length ? readFileSync(args[1], 'utf8') : execFileSync('cargo', [
    '+1.99.1', 'test', '--offline', '--locked', '--manifest-path', 'server/Cargo.toml',
    '--lib', '--', 'unvalidated_retry_prefixes_are_bounded_per_udp_path',
    'port_change_during_retry_stays_unvalidated', '--nocapture', '--test-threads=1',
], {cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit']});
if (args.length) {
    assert.match(result, /^PATHWARD_VM_PASS\r?$/m, 'expected a completed guest run');
    assert.doesNotMatch(result, /^PATHWARD_VM_FAIL/m);
}
const checks = ['import AmplificationProofs', 'import RetryProofs', 'set_option maxRecDepth 4096'];
// Exercise segmented boundaries even when the test kernel does not batch.
// An extra offer cannot be repaired by later credit, or charged to a fresh key.
checks.push(`
open AmplificationProofs
example : check [⟨0,0,0,true,1200,[1200]⟩, ⟨0,0,0,false,3600,[1400,1400,800]⟩] = true := by decide
example : check [⟨0,0,0,true,1200,[1200]⟩, ⟨0,0,0,false,3600,[1400,1400,800]⟩,
                 ⟨0,0,0,false,1,[1]⟩, ⟨0,0,0,true,1200,[1200]⟩] = false := by decide
example : check [⟨0,0,0,true,1200,[1200]⟩, ⟨0,0,0,false,1,[1,1]⟩] = false := by decide
example : check [⟨0,0,0,true,1200,[1200]⟩, ⟨0,1,0,false,1,[1]⟩] = false := by decide
example : check [⟨0,0,0,true,1200,[1200]⟩, ⟨1,0,0,false,1,[1]⟩] = false := by decide
example : check [⟨0,0,0,true,1200,[1200]⟩, ⟨0,0,1,false,1,[1]⟩] = false := by decide
`);
const records = [...result.matchAll(/QUIC_TRACE (\w+) ([^\n\r]+)/g)];
assert.deepEqual(records.map(m => m[1]).sort(), ['rebind', 'retry']);
let total = 0;
for (const [, fixture, json] of records) {
    const trace = JSON.parse(json);
    assert(Array.isArray(trace) && trace.length <= 64);
    const paths = Array.from({length: fixture === 'retry' ? 4 : 2}, () => []);
    const batches = [];
    for (const row of trace) {
        assert(Array.isArray(row) && row.length === 4 && row.every(Number.isSafeInteger));
        const [port, direction, bytes, stride] = row;
        assert(port >= 0 && port < paths.length && [0, 1].includes(direction));
        assert(bytes > 0 && bytes <= 65535 && stride > 0 && stride <= 65535);
        assert(Math.ceil(bytes / stride) <= 64);
        const incoming = direction === 1;
        const segments = [];
        for (let i = 0; i < bytes; i += stride) {
            const size = Math.min(bytes - i, stride);
            if (incoming) assert(size >= 1200);
            segments.push(size);
        }
        // Paths share one IP in each fixture. Neither endpoint ever admits a connection.
        batches.push(`⟨0, ${port}, 0, ${incoming}, ${bytes}, [${segments.join(', ')}]⟩`);
        paths[port].push({incoming, bytes});
    }
    checks.push(`example : AmplificationProofs.check [${batches.join(', ')}] = true := by decide`);
    for (const path of paths) {
        const rx = path.filter(e => e.incoming).length;
        const tx = path.length - rx;
        if (fixture === 'retry') assert.deepEqual([rx, tx], [7, 5]);
        else assert(rx > 0 && tx > 0);
        const events = path.map(e => `(${e.incoming}, ${e.bytes})`).join(', ');
        checks.push(`example : RetryProofs.accounts [${events}] = true := by decide`);
    }
    total += trace.length;
}
execFileSync('lake', ['env', 'lean', '--stdin'], {
    cwd: new URL('../proofs/', import.meta.url),
    input: checks.join('\n') + '\n', stdio: ['pipe', 'inherit', 'inherit'],
});
console.log(`Lean checked ${total} UDP batches on six unvalidated paths including the rebinding error response.`);
