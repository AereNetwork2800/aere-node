#!/usr/bin/env node
// verify-release.mjs: checks that the working copy you are about to build is a signed Aere Network node release. No package to install, no network.
//
//   node verify-release.mjs [--dir <checkout>] [--release <release.json>] [--keys <release-keys.json>] --fingerprint <sha256 of release-keys.json>
//
// Needs git, and Node 24.6 or later (ML-DSA is part of its crypto module from that version). A release is one file, release.json, that names the
// source revision and the SHA-256 digest of every file in it, plus two signatures over its exact bytes: Ed25519 and ML-DSA-65 (FIPS 204). Both must verify.
//
// The fingerprint is the part you must get from somewhere else than this repository (it is published on aere.network and with every
// announcement): whoever could replace the files could replace the keys next to them.
//
// Exit codes: 0 the checkout is the signed release; 1 it is not, with the reason; 2 nothing could be judged (arguments, git, an old Node).
import { createHash, createPublicKey, verify } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const arg = (n, d) => { const i = process.argv.indexOf('--' + n); return i < 0 ? d : process.argv[i + 1]; };
const stop = (code, text) => { console.log(text); process.exit(code); };
const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const dir = resolve(arg('dir', '.')), fp = (arg('fingerprint', '') || '').toLowerCase();
if (!/^[0-9a-f]{64}$/.test(fp)) stop(2, 'usage: node verify-release.mjs --fingerprint <64 hex digits, from aere.network> [--dir <checkout>] [--release <file>] [--keys <file>]');

const read = (p, what) => { try { return readFileSync(p); } catch { return stop(2, `cannot read ${what}: ${p}`); } };
const relPath = arg('release', join(dir, 'release', 'release.json'));
const relBytes = read(relPath, 'the release statement'), sigBytes = read(relPath + '.sig', 'its signatures'), keyBytes = read(arg('keys', join(dir, 'release', 'release-keys.json')), 'the release keys');
if (sha256(keyBytes) !== fp) stop(1, `NOT THE SIGNED RELEASE: the key file has the fingerprint ${sha256(keyBytes)}, not the one you gave`);

let keys, sig, rel;
try { keys = JSON.parse(keyBytes); sig = JSON.parse(sigBytes); rel = JSON.parse(relBytes); } catch { stop(1, 'NOT THE SIGNED RELEASE: a file is not valid JSON'); }
for (const [name, type] of [['ed25519', 'ed25519'], ['ml-dsa-65', 'ml-dsa-65']]) {
  let k; try { k = createPublicKey(keys[name]); } catch (e) { stop(2, `cannot load the ${name} key (${e.code || e.message}). ML-DSA needs Node 24.6 or later; this is ${process.version}`); }
  if (k.asymmetricKeyType !== type) stop(1, `NOT THE SIGNED RELEASE: the key listed as ${name} is of type ${k.asymmetricKeyType}`);
  let ok = false; try { ok = verify(null, relBytes, k, Buffer.from(String(sig[name] || ''), 'base64')); } catch { ok = false; }
  if (!ok) stop(1, `NOT THE SIGNED RELEASE: the ${name} signature does not verify`);
}
if (rel.type !== 'aere-node-release' || !/^[0-9a-f]{40}$/.test(rel.revision || '') || !rel.files || Object.keys(rel.files).length < 10) stop(1, 'NOT THE SIGNED RELEASE: the statement does not describe a node release');

const git = (...a) => { try { return execFileSync('git', ['-C', dir, ...a], { maxBuffer: 256 << 20, stdio: ['ignore', 'pipe', 'ignore'] }); } catch { return stop(2, 'git did not answer in ' + dir); } };
const gitTry = (...a) => { try { return execFileSync('git', ['-C', dir, ...a], { maxBuffer: 256 << 20, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim(); } catch { return null; } };
const head = git('rev-parse', 'HEAD').toString().trim();
const outside = (p) => p.startsWith('release/');
if (head !== rel.revision) {
  if (gitTry('cat-file', '-e', rel.revision + '^{commit}') === null) {
    // a shallow clone holds the commit of the statement and not the revision it signs, which is the commit before it
    if (gitTry('rev-parse', '--is-shallow-repository') === 'true') stop(2, `this checkout is shallow and does not hold the signed revision ${rel.revision}: fetch the full history (git fetch --unshallow) and run again`);
    stop(1, `NOT THE SIGNED RELEASE: the signed revision ${rel.revision} is not in this repository`);
  }
  // the statement is committed after the revision it signs: later commits may add files under release/ and nothing else
  const changed = git('diff', '--name-only', '-z', rel.revision, 'HEAD').toString().split('\0').filter(Boolean).filter((p) => !outside(p));
  if (changed.length) stop(1, `NOT THE SIGNED RELEASE: the checkout is at ${head}, which differs from the signed revision ${rel.revision} in ${changed.length} file(s), first ${changed[0]}`);
}
const tracked = git('ls-files', '-z').toString().split('\0').filter(Boolean).filter((p) => !outside(p));
const wrong = [];
for (const p of tracked) {
  if (!Object.hasOwn(rel.files, p)) { wrong.push('not in the release: ' + p); continue; }
  let b; try { b = readFileSync(join(dir, p)); } catch { wrong.push('missing: ' + p); continue; }
  if (sha256(b) !== rel.files[p]) wrong.push('changed: ' + p);
}
for (const p of Object.keys(rel.files)) if (!tracked.includes(p)) wrong.push('missing: ' + p);
if (wrong.length) {
  // a checkout made before this repository pinned its line endings can hold the same files with CRLF: not the signed bytes, and the cure is a different one
  const lf = (b) => Buffer.from(b.toString('latin1').replace(/\r\n/g, '\n'), 'latin1');
  const onlyEol = wrong.every((w) => { if (!w.startsWith('changed: ')) return false; try { return sha256(lf(readFileSync(join(dir, w.slice(9))))) === rel.files[w.slice(9)]; } catch { return false; } });
  if (onlyEol) stop(1, 'NOT THE SIGNED RELEASE AS IT STANDS: ' + wrong.length + ' file(s) differ from it only in line endings (CRLF here, LF in the release), first ' + wrong[0].slice(9)
    + '\n  This checkout predates the line-ending rule of the repository. Make a fresh clone, or rewrite this one (local changes are discarded):\n  git rm -r -q --cached . && git reset -q --hard');
  stop(1, 'NOT THE SIGNED RELEASE: ' + wrong.length + ' file(s) differ\n  ' + wrong.slice(0, 10).join('\n  '));
}
// untracked files do not come from the release: they are listed, because a build can pick them up
const extra = git('ls-files', '-z', '--others', '--exclude-standard').toString().split('\0').filter(Boolean).filter((p) => !outside(p));
if (extra.length) console.log(`note: ${extra.length} file(s) here are not part of the release, first ${extra[0]}`);
console.log(`SIGNED RELEASE ${rel.name}: revision ${rel.revision}, ${tracked.length} files, both signatures verify (Ed25519 and ML-DSA-65)`);
console.log(`  built on ${rel.upstream.project} ${rel.upstream.commit}; mainnet genesis sha256 ${rel.genesis}`);
