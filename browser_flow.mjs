// Real-browser flow test: two headless Chromium pages, the real relay, and the real page scripts.
// Setup (once):  cd tests && npm install
// Run:           node browser_flow.mjs
import chromium from '@sparticuz/chromium';
import puppeteer from 'puppeteer-core';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const ROOT = process.env.PEERSTREAM_ROOT || path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PORT = Number(process.env.PORT || 8820);
const results = [];
const check = (name, ok, detail = '') => { results.push(ok); console.log((ok ? 'PASS ' : 'FAIL ') + name + (detail ? '  (' + detail + ')' : '')); };

function startRelay() {
  const proc = spawn('python3', ['peerstream_relay.py', '--port', String(PORT)], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
  proc.log = '';
  proc.stdout.on('data', d => proc.log += d);
  proc.stderr.on('data', d => proc.log += d);
  return proc;
}
async function waitRelay() {
  for (let i = 0; i < 100; i++) { try { if ((await fetch(`http://127.0.0.1:${PORT}/api/health`)).ok) return; } catch {} await sleep(100); }
  throw new Error('relay did not start');
}
async function stopRelay(proc) {
  if (proc.exitCode !== null || proc.signalCode !== null) return;
  proc.kill('SIGTERM');
  await new Promise(r => proc.once('exit', r));
}

const SENDER_INJECT = () => {
  window.__pcs = [];
  const Orig = window.RTCPeerConnection;
  window.RTCPeerConnection = function (...a) { const pc = new Orig(...a); window.__pcs.push(pc); return pc; };
  window.RTCPeerConnection.prototype = Orig.prototype;
  navigator.mediaDevices.getDisplayMedia = async (opts) => {
    const c = document.createElement('canvas'); c.width = 1280; c.height = 720;
    const ctx = c.getContext('2d'); let n = 0;
    setInterval(() => { n++; ctx.fillStyle = `hsl(${(n * 4) % 360},80%,45%)`; ctx.fillRect(0, 0, 1280, 720);
      ctx.fillStyle = '#fff'; ctx.font = '64px sans-serif'; ctx.fillText('frame ' + n, 40, 120); }, 33);
    const stream = c.captureStream(30);
    if (opts && opts.audio) { const ac = new AudioContext(); const osc = ac.createOscillator(); const d = ac.createMediaStreamDestination(); osc.connect(d); osc.start(); stream.addTrack(d.stream.getAudioTracks()[0]); }
    return stream;
  };
};
const RECEIVER_INJECT = () => {
  window.__pcs = [];
  const Orig = window.RTCPeerConnection;
  window.RTCPeerConnection = function (...a) { const pc = new Orig(...a); window.__pcs.push(pc); return pc; };
  window.RTCPeerConnection.prototype = Orig.prototype;
};

const launchOpts = () => ({
  executablePath: undefined, headless: 'shell',
  args: [...chromium.args.filter(a => !/single-process|zygote/.test(a)), '--no-sandbox', '--autoplay-policy=no-user-gesture-required'],
});
async function newBrowser() {
  return puppeteer.launch({ ...launchOpts(), executablePath: await chromium.executablePath() });
}
async function snap(page) {
  return page.evaluate(() => {
    const pc = (window.__pcs || []).at(-1);
    const txt = id => (document.getElementById(id) || {}).textContent || '';
    const box = document.getElementById('rx-pin-box');
    return { pc: pc ? pc.connectionState : 'none', pin: txt('pin-code'), tx: txt('tx-status'), rx: txt('rx-status'),
             pinBox: !!box && !box.classList.contains('hidden') };
  });
}
async function waitFor(page, pred, seconds) {
  for (let s = 0; s < seconds; s++) { const st = await snap(page); if (pred(st)) return st; await sleep(1000); }
  return null;
}

const relay = startRelay();
await waitRelay();
const browser = await newBrowser();
try {
  // ----- sender ---------------------------------------------------------------------
  const sender = await browser.newPage();
  await sender.evaluateOnNewDocument(SENDER_INJECT);
  await sender.goto(`http://localhost:${PORT}/share`);
  await sleep(1500);
  await sender.click('#start-share');
  const shown = await waitFor(sender, st => /^\d \d \d \d \d \d$/.test(st.pin), 20);
  check('sender shows a six-digit code', !!shown, shown && shown.pin);
  const code = shown.pin.replace(/ /g, '');

  // ----- first receiver: types the code ----------------------------------------------
  const rx = await browser.newPage();
  rx.on('pageerror', e => console.log('RX PAGEERROR', e.message));
  rx.on('console', m => { if (m.type() === 'error') console.log('RX CONSOLE', m.text().slice(0, 160)); });
  rx.on('error', e => console.log('RX CRASH', e.message));
  browser.on('disconnected', () => console.log('BROWSER DISCONNECTED'));
  rx.on('error', e => console.log('RECEIVER PAGE CRASHED:', e.message));
  rx.on('pageerror', e => console.log('RECEIVER PAGE ERROR:', e.message));
  rx.on('console', m => { if (m.type() === 'error') console.log('RECEIVER CONSOLE ERROR:', m.text().slice(0, 160)); });
  await rx.evaluateOnNewDocument(RECEIVER_INJECT);
  await rx.goto(`http://127.0.0.1:${PORT}/`);
  const asked = await waitFor(rx, st => st.pinBox, 20);
  check('receiver asks for the six-digit code', !!asked);
  await rx.type('#rx-pin', code);
  await rx.evaluate(() => submitPin());
  const paired = await waitFor(rx, st => st.pc === 'connected', 60);
  check('pairing with the code connects the stream', !!paired);
  const newCode = await waitFor(sender, st => st.pin && st.pin !== shown.pin && /^\d \d \d \d \d \d$/.test(st.pin), 10);
  check('the code is single use: the sender makes a new one after pairing', !!newCode);

  // ----- real media: decoded video frames and received audio packets -----------------------
  const media = await rx.evaluate(async () => {
    const v = document.getElementById('remote');
    await new Promise(r => setTimeout(r, 4000));
    const pc = window.__pcs.at(-1);
    const stats = await pc.getStats();
    let framesDecoded = 0, audioPackets = 0;
    stats.forEach(s => {
      if (s.type === 'inbound-rtp' && s.kind === 'video') framesDecoded = s.framesDecoded || 0;
      if (s.type === 'inbound-rtp' && s.kind === 'audio') audioPackets = s.packetsReceived || 0;
    });
    return { width: v.videoWidth, height: v.videoHeight, time: v.currentTime, framesDecoded, audioPackets, paused: v.paused };
  });
  check('receiver decodes real video frames', media.width > 0 && media.framesDecoded > 10, JSON.stringify(media));
  check('receiver receives audio packets', media.audioPackets > 0, 'packets=' + media.audioPackets);
  check('video is playing (not paused, time advancing)', !media.paused && media.time > 0, 't=' + media.time);

  // ----- refresh: no code needed --------------------------------------------------------
  await rx.reload();
  const resumed = await waitFor(rx, st => st.pc === 'connected', 60);
  check('refreshed receiver reconnects without the code', !!resumed);
  check('refreshed receiver does not ask for the code again', resumed && !resumed.pinBox);

  // ----- Disconnect and Connect on the receiver ----------------------------------------------
  await rx.evaluate(() => rxDisconnect());
  await sleep(1500);
  const off = await snap(rx);
  check('Disconnect stops the stream', off.pc !== 'connected', off.pc);
  await rx.evaluate(() => rxConnectNow());
  const back = await waitFor(rx, st => st.pc === 'connected', 60);
  check('Connect rejoins the paired sender without the code', !!back && !back.pinBox);
  const diag = await rx.evaluate(() => document.getElementById('rx-diag').textContent);
  check('diagnostics show connection states and no six-digit code', /ICE: /.test(diag) && /Peer: /.test(diag) && !/\b\d{6}\b/.test(diag), diag.slice(0, 110));

  // ----- wrong code from another device -------------------------------------------------
  const intruderBrowser = await newBrowser();
  const intruder = await intruderBrowser.newPage();
  await intruder.evaluateOnNewDocument(RECEIVER_INJECT);
  await intruder.goto(`http://localhost:${PORT}/`);
  await waitFor(intruder, st => st.pinBox, 20);
  const current = (await snap(sender)).pin.replace(/ /g, '');
  const wrong = current.split('').map((d, i) => i === 5 ? String((Number(d) + 1) % 10) : d).join('');
  await intruder.type('#rx-pin', wrong);
  await intruder.evaluate(() => submitPin());
  await sleep(25000);
  const bad = await snap(intruder);
  check('a wrong code does not connect', bad.pc !== 'connected', bad.pc);
  const stillStreaming = await snap(rx);
  check('the wrong code does not disturb the paired receiver', stillStreaming.pc === 'connected');
  await intruderBrowser.close();

  // ----- relay restart in the middle of a session ------------------------------------
  await stopRelay(relay);
  const relay2 = startRelay();
  await waitRelay();
  await sleep(4000);
  const senderAfter = await snap(sender);
  check('sender keeps its session across a relay restart (no re-registration needed)',
        !/Reconnecting/.test(senderAfter.tx), senderAfter.tx.slice(0, 60));
  await rx.reload();
  const afterRestart = await waitFor(rx, st => st.pc === 'connected', 60);
  check('receiver reconnects after the relay restarts, without the code', !!afterRestart);
  await rx.evaluate(() => rxDisconnect());
  await sleep(4000);
  const disc = await snap(rx);
  check('Disconnect stops the stream', disc.pc !== 'connected', disc.pc);
  await rx.evaluate(() => rxConnectNow());
  const reco = await waitFor(rx, st => st.pc === 'connected', 60);
  check('Connect again resumes without the code', !!reco && !reco.pinBox);
  await stopRelay(relay2);
} catch (err) {
  check('flow completed without errors', false, err.message);
} finally {
  await browser.close();
  await stopRelay(relay);
}
const failed = results.filter(r => !r).length;
console.log(failed ? `${failed} check(s) failed` : `all ${results.length} checks passed`);
process.exit(failed ? 1 : 0);
