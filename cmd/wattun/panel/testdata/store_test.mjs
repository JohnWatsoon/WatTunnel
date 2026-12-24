// Run by web_test.go, next to a copy of the panel's web files.
import assert from 'node:assert';
const el = () => new Proxy(function () {}, { get: (_, k) => k === Symbol.toPrimitive ? () => '' : k === 'then' ? undefined : el(), set: () => true, apply: () => el() });
Object.assign(globalThis, { IntersectionObserver: class { observe() {} unobserve() {} }, MutationObserver: class { observe() {} }, getComputedStyle: () => ({ getPropertyValue: n => ({ '--card': '#fff', '--fg': '#17171a' })[n] || '' }), document: Object.assign(Object.create(null), { documentElement: {}, addEventListener() {}, querySelector: () => null, querySelectorAll: () => [], createElement: el, createElementNS: el, createTextNode: el, body: el() }), addEventListener() {}, matchMedia: () => ({ matches: true, addEventListener() {} }), localStorage: { getItem: () => null, setItem() {} }, requestAnimationFrame: () => 0 });

/* a server whose clock is 91 minutes ahead of this browser, with one speed test that ends while the page looks away */
const AHEAD = 5460, started = Math.floor(Date.now() / 1000) + AHEAD;
let state = 'running', details = 0;
globalThis.fetch = async path => {
  const j = { id: 'j1', kind: 'speedtest', title: 'Speed test of a', tunnel: 'a', started, state, rc: 0 };
  if (path === 'api/jobs/j1') { details++; Object.assign(j, { log: ['a: 10 MB download ...'].concat(state === 'done' ? ['RESULT=35.68/25.65'] : []) }) }
  return { ok: true, status: 200, headers: new Headers({ Date: new Date(Date.now() + AHEAD * 1000).toUTCString() }), json: async () => path === 'api/jobs' ? { jobs: [j] } : path.startsWith('api/jobs/') ? j : { tunnels: [], kharej: [] } };
};
const { S, pollJobs } = await import('./store.js'), ui = await import('./ui.js');
S.me = {};
await pollJobs();
assert.equal(S.job.j1.state, 'running');

/* it ends, and the next answer the page gets is the list, which already says so */
state = 'done';
S.jobsAt = 0;
await pollJobs();
assert.equal(S.jobs[0].state, 'done');
assert.equal(S.job.j1.state, 'done', 'the open view of a finished job still says running');
const n = details;
S.jobsAt = 0;
await pollJobs();
assert.equal(details, n, 'a finished job is read only once');

/* ages count from the server's clock, not from the browser's */
assert.ok(Math.abs(ui.nowS() - started) < 5, 'server time is off by ' + (ui.nowS() - started) + ' s');
assert.equal(ui.ago(started - 120), '2 min ago');

/* on a computer whose clock is right, an answer that took a minute says nothing about the clock */
ui.syncClock(new Date().toUTCString(), Date.now());
ui.syncClock(new Date().toUTCString(), Date.now() - 60000);
assert.ok(Math.abs(ui.nowS() - Date.now() / 1000) < 2, 'a slow answer moved the clock by ' + (ui.nowS() - Date.now() / 1000) + ' s');

/* a canvas takes "r,g,b", and a colour may be written with three digits: this was the invisible time under the charts */
const { rgb } = await import('./matrix.js');
assert.equal(rgb('var(--fg)'), '23,23,26');
assert.equal(rgb('var(--card)'), '255,255,255');
process.exit(0);
