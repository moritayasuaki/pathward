import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';

export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

function openBundle(directory) {
    const lines = readFileSync(join(directory, 'SHA256SUMS'), 'utf8').split(/\r?\n/);
    if (lines.at(-1) === '') lines.pop();
    const sums = new Map();
    for (const line of lines) {
        const entry = /^([0-9a-f]{64})  ([A-Za-z0-9_-]+)$/.exec(line);
        if (!entry) throw Error('Invalid SHA256SUMS entry');
        const [, digest, name] = entry;
        if (sums.has(name)) throw Error(`Duplicate SHA256SUMS entry for ${name}`);
        sums.set(name, digest);
    }

    function verified(name) {
        if (!sums.has(name)) throw Error(`Missing checksum for ${name}`);
        const bytes = readFileSync(join(directory, name));
        if (sha256(bytes) !== sums.get(name)) throw Error(`Checksum mismatch for ${name}`);
        return bytes;
    }

    // Hash the exact bytes produced by git rev-parse, including its line ending.
    const commit = verified('SOURCE_COMMIT').toString('utf8');
    if (!/^[0-9a-f]{40}(?:\r?\n)?$/.test(commit)) throw Error('Invalid source commit');
    function executable(name) {
        const bytes = verified(name);
        if (bytes.subarray(0, 4).toString('hex') !== '7f454c46') {
            throw Error(`Expected an ELF executable for ${name}`);
        }
        return bytes;
    }
    return {source: commit.trimEnd(), sums, executable};
}

export function publicationBundle(directory, scenario, retainedDirectory) {
    const bundle = openBundle(directory);
    const names = [
        'pathward-admin', 'pathward-hosting', 'pathward-server', 'pathward-recovery',
        'role_vm_guest', 'role_fixture',
    ];
    if (scenario !== 'publication') names.push('pathward-publish', 'bootstrap_vm_guest');
    const files = names.map(name => ({name, mode: '0755', content: bundle.executable(name)}));
    const inputs = {};
    if (!retainedDirectory) return {files, inputs, source: bundle.source};
    if (scenario !== 'bridge') throw Error('Retained runtime requires bridge scenario');

    const retained = openBundle(retainedDirectory);
    const tools = ['admin', 'hosting', 'publish'];
    const families = ['pathward', 'omakase'].filter(prefix =>
        tools.some(tool => retained.sums.has(`${prefix}-${tool}`)));
    if (families.length !== 1) throw Error('Retained runtime requires a single tool naming scheme');
    // Preserve the candidate publisher before installing the retained runtime in the VM.
    const publisher = files.find(file => file.name === 'pathward-publish');
    files.push({...publisher, name: 'candidate-publisher'});
    inputs['candidate-publisher'] = sha256(publisher.content);
    for (const tool of tools) {
        const name = 'pathward-' + tool;
        const bytes = retained.executable(`${families[0]}-${tool}`);
        files.find(file => file.name === name).content = bytes;
        inputs['retained-' + name] = sha256(bytes);
    }
    return {files, inputs, source: bundle.source, retainedSource: retained.source};
}
