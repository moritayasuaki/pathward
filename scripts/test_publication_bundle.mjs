import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {appendFileSync, existsSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {publicationBundle} from './publication-bundle.mjs';

const candidate = 'a'.repeat(40);
const retained = 'b'.repeat(40);
const tools = ['admin', 'hosting', 'publish'];
const common = ['pathward-admin', 'pathward-hosting', 'pathward-server', 'pathward-recovery',
    'role_vm_guest', 'role_fixture'];
const bootstrap = [...common, 'pathward-publish', 'bootstrap_vm_guest'];
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const elf = (commit, name) => Buffer.from(`\x7fELF${commit}/${name}`);

function fixture(t, commit = candidate, names = bootstrap, overrides = {}) {
    const dir = mkdtempSync(join(tmpdir(), 'publication-test-'));
    t.after(() => rmSync(dir, {recursive: true, force: true}));
    const entries = {SOURCE_COMMIT: commit + '\n', ...Object.fromEntries(
        names.map(name => [name, elf(commit, name)])), ...overrides};
    const sums = [];
    for (const [name, bytes] of Object.entries(entries)) {
        if (bytes === undefined) continue;
        writeFileSync(join(dir, name), bytes);
        sums.push(`${hash(bytes)}  ${name}\n`);
    }
    writeFileSync(join(dir, 'SHA256SUMS'), sums.join(''));
    return dir;
}

test('publication and bootstrap select only their required files', t => {
    for (const [scenario, names] of [['publication', common], ['bootstrap', bootstrap], ['bridge', bootstrap]]) {
        const result = publicationBundle(fixture(t, candidate, names), scenario);
        assert.equal(result.source, candidate);
        assert.equal(result.retainedSource, undefined);
        assert.deepEqual(result.files.map(file => file.name), names);
        for (const file of result.files) assert.deepEqual(file.content, elf(candidate, file.name));
    }
});

for (const prefix of ['pathward', 'omakase']) {
    test(`retained ${prefix} runtime uses its own manifest and preserves the candidate publisher`, t => {
        const old = fixture(t, retained, tools.map(tool => prefix + '-' + tool));
        const result = publicationBundle(fixture(t), 'bridge', old);
        assert.equal(result.source, candidate);
        assert.equal(result.retainedSource, retained);
        const files = new Map(result.files.map(file => [file.name, file.content]));
        for (const tool of tools) {
            const bytes = elf(retained, prefix + '-' + tool);
            assert.deepEqual(files.get('pathward-' + tool), bytes);
            assert.equal(result.inputs['retained-pathward-' + tool], hash(bytes));
        }
        assert.deepEqual(files.get('candidate-publisher'), elf(candidate, 'pathward-publish'));
        assert.equal(result.inputs['candidate-publisher'], hash(files.get('candidate-publisher')));
        assert.deepEqual(files.get('pathward-server'), elf(candidate, 'pathward-server'));
    });
}

test('a valid-looking replacement or changed line ending invalidates the original digest', t => {
    const dir = fixture(t);
    for (const replacement of [retained + '\n', candidate, candidate + '\r\n']) {
        writeFileSync(join(dir, 'SOURCE_COMMIT'), replacement);
        assert.throws(() => publicationBundle(dir, 'publication'), /Checksum mismatch for SOURCE_COMMIT/);
    }
});

test('a commit needs both a checksum and a single full identifier', t => {
    const dir = fixture(t, candidate, common, {SOURCE_COMMIT: undefined});
    writeFileSync(join(dir, 'SOURCE_COMMIT'), candidate);
    assert.throws(() => publicationBundle(dir, 'publication'), /Missing checksum for SOURCE_COMMIT/);
    for (const invalid of ['bad', ' ' + candidate, candidate + '\n' + retained]) {
        const bad = fixture(t, candidate, common, {SOURCE_COMMIT: invalid});
        assert.throws(() => publicationBundle(bad, 'publication'), /Invalid source commit/);
    }
});

test('malformed and duplicate manifest entries fail even if the first checksum matches', t => {
    for (const line of [hash(candidate + '\n') + '  SOURCE_COMMIT', '0'.repeat(64) + '  pathward-admin',
        hash('file') + '  ../file', 'bad']) {
        const dir = fixture(t);
        appendFileSync(join(dir, 'SHA256SUMS'), line + '\n');
        assert.throws(() => publicationBundle(dir, 'bootstrap'), /(?:Invalid|Duplicate) SHA256SUMS entry/);
    }
});

test('matching file type and matching digest are both required', t => {
    const dir = fixture(t);
    writeFileSync(join(dir, 'pathward-admin'), elf(retained, 'pathward-admin'));
    assert.throws(() => publicationBundle(dir, 'publication'), /Checksum mismatch for pathward-admin/);
    const bad = fixture(t, candidate, common, {'pathward-admin': 'no magic'});
    assert.throws(() => publicationBundle(bad, 'publication'), /Expected an ELF executable/);
});

test('retained tools must be complete, unambiguous and verified', t => {
    const dir = fixture(t);
    const load = old => publicationBundle(dir, 'bridge', old);
    assert.throws(() => load(fixture(t, retained, [...bootstrap, 'omakase-hosting'])), /single tool naming/);
    assert.throws(() => load(fixture(t, retained, common)), /Missing checksum for pathward-publish/);
    const old = fixture(t, retained);
    writeFileSync(join(old, 'pathward-hosting'), elf(candidate, 'pathward-hosting'));
    assert.throws(() => load(old), /Checksum mismatch for pathward-hosting/);
    assert.throws(() => publicationBundle(dir, 'bootstrap', old), /requires bridge scenario/);
});

test('runner rejects ambiguous options or a stale retained commit before reading the VM image', t => {
    const dir = fixture(t), old = fixture(t, retained);
    writeFileSync(join(old, 'SOURCE_COMMIT'), candidate + '\n');
    const out = join(dir, 'output');
    const runner = fileURLToPath(new URL('./native-publication-vm.mjs', import.meta.url));
    for (const [extra, error] of [
        [['--retained-bundle'], /missing value/],
        [['--retained-bundle', old, '--retained-bundle', dir], /repeated option/],
        [['--retained-bundle', old], /Checksum mismatch for SOURCE_COMMIT/],
    ]) {
        const result = spawnSync(process.execPath, [runner,
            '--base-image', join(dir, 'missing'), '--bundle', dir, '--output', out,
            '--scenario', 'bridge', ...extra], {encoding: 'utf8'});
        assert.equal(result.status, 1);
        assert.match(result.stderr, error);
        assert.equal(existsSync(out), false);
    }
});
