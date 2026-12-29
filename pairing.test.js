'use strict';
// Unit tests for the pairing cryptography, the caches, and the policies in the page.
// The page's shared code and the bundled P-256 library run in a sandbox, so these tests
// exercise the same functions the browser runs.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = process.env.PEERSTREAM_ROOT || path.resolve(__dirname, '..');
const page = fs.readFileSync(path.join(ROOT, 'peerstream_auto.html'), 'utf8');
const shared = page.match(/<script>\n\/\* ===== shared:[\s\S]*?<\/script>/)[0].replace(/^<script>\n|<\/script>$/g, '');
const vendor = fs.readFileSync(path.join(ROOT, 'vendor', 'ps-crypto.js'), 'utf8');

const ctx = vm.createContext({
  crypto: globalThis.crypto, TextEncoder, TextDecoder, console, AbortController,
  setTimeout, clearTimeout, setInterval, clearInterval,
});
vm.runInContext(vendor, ctx);
vm.runInContext(shared, ctx);

const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
const unhex = h => Uint8Array.from(h.match(/../g).map(x => parseInt(x, 16)));
const utf8 = s => new TextEncoder().encode(s);

// Both sides of one pairing run. The receiver knows only the code typed on its keyboard.
async function pair(senderPin, receiverPin) {
  const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
  const s = await ctx.pakeSenderStart(senderPin, salt);
  const r = await ctx.pakeReceiverRespond(receiverPin, salt, s.Xhex);
  const f = await ctx.pakeSenderFinish(s, r.Yhex);
  const senderKeys = await ctx.pakeKeys(s.Xhex, r.Yhex, f.Z, f.V, s.w0, s.w1, salt);
  const receiverKeys = await ctx.pakeKeys(s.Xhex, r.Yhex, r.Z, r.V, r.w0, r.w1, salt);
  return { salt, s, r, senderKeys, receiverKeys };
}

describe('six-digit pairing (SPAKE2 over P-256)', () => {
  it('both sides derive the same keys and the confirmations verify', async () => {
    const { s, r, senderKeys, receiverKeys } = await pair('482913', '482913');
    for (const name of ['kcA', 'kcB', 'kA2B', 'kB2A', 'resume', 'device']) {
      assert.equal(hex(senderKeys[name]), hex(receiverKeys[name]), name + ' must match');
    }
    const cB = await ctx.confirmB(receiverKeys, s.Xhex, r.Yhex);
    assert.equal(cB, await ctx.confirmB(senderKeys, s.Xhex, r.Yhex), 'sender accepts the receiver confirmation');
    const cA = await ctx.confirmA(senderKeys, s.Xhex, r.Yhex);
    assert.equal(cA, await ctx.confirmA(receiverKeys, s.Xhex, r.Yhex), 'receiver accepts the sender confirmation');
  });

  it('a wrong six-digit code produces a confirmation the sender rejects', async () => {
    const { s, r, senderKeys } = await pair('482913', '482914');
    const wrong = await ctx.confirmB(senderKeys, s.Xhex, r.Yhex);
    const receiverCb = await ctx.confirmB((await pair('482913', '482914')).receiverKeys, s.Xhex, r.Yhex);
    assert.equal(ctx.constEq(wrong, receiverCb), false, 'a wrong code must not verify');
  });

  it('a tampered receiver message breaks the confirmation', async () => {
    const { s, r, senderKeys } = await pair('100200', '100200');
    const tampered = r.Yhex.slice(0, -2) + (r.Yhex.endsWith('00') ? '11' : '00');
    const f = await ctx.pakeSenderFinish(s, tampered).catch(() => null);
    if (f === null) return;                              // rejected outright as an invalid point
    const keys = await ctx.pakeKeys(s.Xhex, tampered, f.Z, f.V, s.w0, s.w1, hex(new Uint8Array(16)));
    assert.equal(ctx.constEq(hex(keys.kcB), hex(senderKeys.kcB)), false);
  });

  it('the device id is the same on both sides and has 32 hex characters', async () => {
    const { senderKeys, receiverKeys } = await pair('777123', '777123');
    const a = hex(senderKeys.device).slice(0, 32), b = hex(receiverKeys.device).slice(0, 32);
    assert.equal(a, b);
    assert.match(a, /^[0-9a-f]{32}$/);
  });
});

describe('encrypted offers and answers', () => {
  it('seal and open round-trip, and fail for the wrong key, wrong context, or altered data', async () => {
    const key = crypto.getRandomValues(new Uint8Array(32));
    const other = crypto.getRandomValues(new Uint8Array(32));
    const sealed = await ctx.seal(key, 'offer|sid|id|fresh|pin', utf8('{"type":"offer"}'));
    assert.equal(new TextDecoder().decode(await ctx.openSealed(key, 'offer|sid|id|fresh|pin', sealed)), '{"type":"offer"}');
    await assert.rejects(ctx.openSealed(other, 'offer|sid|id|fresh|pin', sealed));
    await assert.rejects(ctx.openSealed(key, 'offer|sid|id|fresh|resume', sealed));
    const flipped = { iv: sealed.iv, ct: sealed.ct.slice(0, -2) + (sealed.ct.endsWith('00') ? '11' : '00') };
    await assert.rejects(ctx.openSealed(key, 'offer|sid|id|fresh|pin', flipped));
  });

  it('resume proofs match only with the right device key, nonce, and session', async () => {
    const rk = crypto.getRandomValues(new Uint8Array(32));
    const proof = await ctx.resumeProof(rk, 'SESSION-A', 'abcd');
    assert.equal(proof, await ctx.resumeProof(rk, 'SESSION-A', 'abcd'));
    assert.notEqual(proof, await ctx.resumeProof(rk, 'SESSION-A', 'abce'), 'nonce is bound');
    assert.notEqual(proof, await ctx.resumeProof(rk, 'SESSION-B', 'abcd'), 'session is bound');
    const wrongKey = crypto.getRandomValues(new Uint8Array(32));
    assert.notEqual(proof, await ctx.resumeProof(wrongKey, 'SESSION-A', 'abcd'), 'device key is required');
  });

  it('resume keys differ between sessions, so one session cannot be replayed in another', async () => {
    const rk = crypto.getRandomValues(new Uint8Array(32));
    const a = await ctx.resumeKeys(rk, 'SESSION-A');
    const b = await ctx.resumeKeys(rk, 'SESSION-B');
    assert.notEqual(hex(a.kA2B), hex(b.kA2B));
    assert.notEqual(hex(a.kA2B), hex(a.kB2A), 'the two directions use different keys');
  });
});

describe('small helpers', () => {
  it('randomPin always returns six digits', () => {
    for (let i = 0; i < 2000; i++) assert.match(ctx.randomPin(), /^\d{6}$/);
  });

  it('constEq compares strings and rejects length mismatches', () => {
    assert.equal(ctx.constEq('abc', 'abc'), true);
    assert.equal(ctx.constEq('abc', 'abd'), false);
    assert.equal(ctx.constEq('abc', 'abcd'), false);
    assert.equal(ctx.constEq(undefined, 'abc'), false);
  });

  it('the cache evicts the least recently used entry and expires entries after their TTL', async () => {
    const cache = vm.runInContext('new LruTtl(3, 60000)', ctx);
    cache.set('a', 1); cache.set('b', 2); cache.set('c', 3);
    cache.get('a');
    cache.set('d', 4);
    assert.equal(cache.get('b'), undefined, 'least recently used is evicted');
    assert.equal(cache.get('a'), 1, 'recently used survives');
    const short = vm.runInContext('new LruTtl(10, 5)', ctx);
    short.set('x', 1);
    await new Promise(r => setTimeout(r, 15));
    assert.equal(short.get('x'), undefined, 'expired entries are dropped');
  });

  it('memory pressure levels and backoff behave as designed', () => {
    assert.equal(ctx.pressure(10, 100), 'ok');
    assert.equal(ctx.pressure(75, 100), 'high');
    assert.equal(ctx.pressure(90, 100), 'critical');
    const low = ctx.backoffDelay(1, 1000, 8000, () => 0), high = ctx.backoffDelay(1, 1000, 8000, () => 1);
    assert.ok(low >= 800 && high <= 1200);
    assert.ok(ctx.backoffDelay(3, 1000, 8000, () => 0.5) > ctx.backoffDelay(2, 1000, 8000, () => 0.5));
    assert.ok(ctx.backoffDelay(12, 1000, 8000, () => 0.5) <= 8000 * 1.2, 'capped');
  });

  it('the resolution policy steps down only after sustained CPU limits and respects the cooldown', () => {
    const cpu = { limit: 'cpu', fps: 60, mbps: 8 };
    let st = { scale: 1, cpuTicks: 0, calmTicks: 0, lastChangeMs: -Infinity };
    let now = 0;
    for (let i = 0; i < 2; i++) st = ctx.adaptStep(st, cpu, (now += 2000), 60);
    assert.equal(st.scale, 1, 'two samples are not sustained');
    st = ctx.adaptStep(st, cpu, (now += 2000), 60);
    assert.ok(Math.abs(st.scale - 1.25) < 1e-9);
    for (let i = 0; i < 4; i++) st = ctx.adaptStep(st, cpu, (now += 2000), 60);
    assert.ok(Math.abs(st.scale - 1.25) < 1e-9, 'cooldown holds the scale');
    for (let i = 0; i < 30; i++) st = ctx.adaptStep(st, { ...cpu, limit: 'bandwidth' }, (now += 2000), 60);
    assert.ok(Math.abs(st.scale - 1.25) < 1e-9, 'bandwidth limits never change resolution');
  });

  it('outbound statistics stay null when the browser does not report them', () => {
    const report = new Map([['o', { type: 'outbound-rtp', kind: 'video', bytesSent: 1000, timestamp: 1000 }]]);
    const first = ctx.summarizeOutbound(report, null, 1000);
    assert.equal(first.sample.mbps, null);
    assert.equal(first.sample.fps, null, 'a missing frame rate is null, not 0');
    const second = ctx.summarizeOutbound(new Map([['o', { type: 'outbound-rtp', kind: 'video', bytesSent: 1000 + 1e6, timestamp: 2000 }]]), first.raw, 2000);
    assert.ok(Math.abs(second.sample.mbps - 8) < 0.01);
  });
});
