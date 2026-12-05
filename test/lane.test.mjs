// The lane's history between quiet spells, with the real Kaspa SDK (public/kaspa): after a quiet spell longer than the finality depth Kaspa restarts
// the lane's tip, so the replayer splits the history into stretches, each proven at its own last block; and a lane that went quiet is not mistaken for
// a lying feed. Run: npm test
import fs from 'node:fs';
import path from 'node:path';
import { webcrypto } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
if (!globalThis.crypto) globalThis.crypto = webcrypto;
const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const k = await import(pathToFileURL(path.join(ROOT, 'public/kaspa/kaspa.js')).href);
k.initSync({ module: fs.readFileSync(path.join(ROOT, 'public/kaspa/kaspa_bg.wasm')) });
const { laneExpired, sameLane, laneNext, laneKeyOf, LANE_FINALITY_DEPTH: F } = await import('../src/chain/lanefeed.js');
const { createLaneReplay } = await import('../src/lane/replay.js');

let fails = 0;
const ok = (c, m) => { console.log((c ? 'ok   ' : 'FAIL ') + m); if (!c) fails++; };
const throws = f => { try { f(); return null; } catch (e) { return e.message; } };
const hex = (n, len = 64) => n.toString(16).padStart(len, '0');

// ---- expiry, and the false alarm it caused
ok(!laneExpired(1000, 1000 + F) && laneExpired(1000, 1000 + F + 1), 'a lane entry expires one block after the finality depth (' + F + ' blocks), as consensus has it');
const lane = { tip: hex(7), blue: '1000' };
ok(sameLane({ active: false }, lane, true, BigInt(1000 + F + 50)) === true, 'a lane quiet for longer than the finality depth shows no entry: the right answer, not a lying feed');
ok(/no entry/.test(throws(() => sameLane({ active: false }, lane, true, 1500n))), 'a lane still live that shows no entry is still caught');
ok(sameLane({ active: true, tip: hex(7), blueScore: 1000n }, lane, true, 9999999n) === true, 'a node that still shows the old entry must show the same one (it does)');
ok(/do not hash/.test(throws(() => sameLane({ active: true, tip: hex(8), blueScore: 1000n }, lane, true, 9999999n))), '...and a different tip there is caught');

// ---- stretches: a quiet spell longer than the finality depth starts a new one; a reorganisation puts them back
const sub = '73fac52e00000000000000000000000000000000', laneKey = laneKeyOf(k, sub);
const block = (n, blue) => ({ chainBlockHeader: { hash: hex(1000 + n), daaScore: String(blue + 5) }, acceptedTransactions: [],
  laneCtx: { blueScore: String(blue), daaScore: String(blue + 5), parentTimestamp: String(1_700_000_000_000 + n), parentSeqCommit: hex(500 + n),
    txs: [{ transactionId: hex(2000 + n), version: 1, mergeIndex: 1 }] } });
const quietGap = F + 500;
const blocks = [block(1, 1000), block(2, 1010), block(3, 1010 + quietGap), block(4, 1020 + quietGap)];
let answers = [{ chainBlockAcceptedTransactions: blocks, removedChainBlockHashes: [] }];
const rpc = { async getVirtualChainFromBlockV2() { return answers.shift() || { chainBlockAcceptedTransactions: [], removedChainBlockHashes: [] }; } };
const idx = createLaneReplay({ rpc, startHash: hex(999), startDaa: '900', lane: { subnetworkId: sub, start: null, kaspa: k } });
await idx.catchUp();
const st = idx.stretches;
ok(st.length === 2 && st[0].last.hash === hex(1002) && st[1].last.hash === hex(1004), 'two stretches: blocks 1-2, then 3-4 after a quiet spell of ' + quietGap + ' blocks');
const fresh = laneNext(k, laneKey, null, blocks[2].laneCtx), then = laneNext(k, laneKey, fresh, blocks[3].laneCtx);
ok(st[1].last.lane.tip === then.tip && st[0].last.lane.tip !== st[1].last.lane.tip, 'the second stretch restarts from the chain\'s commitment, not from the first stretch\'s tip (as consensus does)');
ok(idx.world.lane.tip === st[1].last.lane.tip, 'the newest lane state is the last stretch\'s');
answers = [{ chainBlockAcceptedTransactions: [], removedChainBlockHashes: [hex(1003), hex(1004)] }];
await idx.poll();
ok(idx.stretches.length === 1 && idx.stretches[0].last.hash === hex(1002) && idx.world.lane.tip === idx.stretches[0].last.lane.tip, 'a reorganisation that removes blocks 3-4 puts the stretches back to one, ending at block 2');
answers = [{ chainBlockAcceptedTransactions: [], removedChainBlockHashes: [hex(1002)] }];
await idx.poll();
ok(idx.stretches.length === 1 && idx.stretches[0].last.hash === hex(1001), '...and removing block 2 moves that stretch\'s end back to block 1');

// ---- blocks out of order are refused (a source slipping in a block dated before the real ones, or a stretch of its own)
{
  const lies = [];
  let answers2 = [{ chainBlockAcceptedTransactions: [block(1, 1000), block(2, 1010), block(3, 990), block(4, 1010), block(5, 1020)], removedChainBlockHashes: [] }];
  const rpc2 = { async getVirtualChainFromBlockV2() { return answers2.shift() || { chainBlockAcceptedTransactions: [], removedChainBlockHashes: [] }; } };
  const idx2 = createLaneReplay({ rpc: rpc2, startHash: hex(999), startDaa: '900', lane: { subnetworkId: sub, start: null, kaspa: k }, onLie: w => lies.push(w) });
  await idx2.catchUp();
  ok(lies.length === 2 && idx2.stretches.length === 1 && idx2.stretches[0].last.hash === hex(1005), 'a block older than the one before it, or one repeating the lane\'s last blue score, is a lie and is not played');
  const lies3 = [];
  let answers3 = [{ chainBlockAcceptedTransactions: [block(1, 800)], removedChainBlockHashes: [] }];
  const idx3 = createLaneReplay({ rpc: { async getVirtualChainFromBlockV2() { return answers3.shift() || { chainBlockAcceptedTransactions: [], removedChainBlockHashes: [] }; } }, startHash: hex(999), startDaa: '900', lane: { subnetworkId: sub, start: null, kaspa: k }, onLie: w => lies3.push(w) });
  await idx3.catchUp();
  ok(lies3.length === 1 && idx3.stretches.length === 0, 'a block dated before the app\'s own start is a lie');
}

// ---- a reorganisation deeper than the history kept (src/lane/replay.js onDeep): halted with the reason, not replayed from a start nodes may have pruned
{
  const { HISTORY_KEEP } = await import('../src/lane/replay.js');
  const run = async (removed, onDeep) => {
    let answers4 = [{ chainBlockAcceptedTransactions: [block(1, 1000), block(2, 1010), block(3, 1020)], removedChainBlockHashes: [] }, { chainBlockAcceptedTransactions: [], removedChainBlockHashes: removed }];
    const idx4 = createLaneReplay({ rpc: { async getVirtualChainFromBlockV2() { return answers4.shift() || { chainBlockAcceptedTransactions: [], removedChainBlockHashes: [] }; } },
      startHash: hex(999), startDaa: '900', lane: { subnetworkId: sub, start: null, kaspa: k }, ...(onDeep ? { onDeep } : {}) });
    await idx4.poll(); const r = await idx4.poll(); const after = await idx4.poll();
    return { idx4, r, after };
  };
  const deep = [];
  const a = await run([hex(1003), hex(1002), hex(1001), hex(999)], w => deep.push(w));
  ok(deep.length === 1 && /further back than the 4000/.test(deep[0]) && a.r.deep && a.after.deep && a.idx4.stats.deep === 1 && HISTORY_KEEP === 4000,
    'a reorganisation reaching past the blocks remembered (here past the start) stops the replay and says why; it reads nothing more (the browser halts the app: a reload replays from the feeds and archives)');
  const deep2 = [];
  const b = await run([hex(1003), hex(1002), hex(424242)], w => deep2.push(w));
  ok(deep2.length === 1 && b.r.deep, '...also when the removed list names a block the replay never played beside ones it did (before: rolled back to the oldest one it knew, keeping the orders of blocks removed before it)');
  const deep3 = [];
  const c3 = await run([hex(1003), hex(1002)], w => deep3.push(w));
  ok(deep3.length === 0 && !c3.r.deep && c3.idx4.stats.reorgs === 1 && c3.idx4.stretches[0].last.hash === hex(1001), 'a reorganisation within the history is undone as before, with no alarm');
  const d = await run([hex(1003), hex(1002), hex(1001), hex(999)], null);
  ok(!d.r.deep && d.idx4.stats.reorgs === 1, 'without onDeep (tools, tests) the replay starts again from the start block, as before');
}

// ---- the build's reference header (src/chain/reference.js): a floor on the difficulty one node alone can claim
{
  const { floorTarget, referenceTarget, checkReference, loadReference, FLOOR_DRIFT, FLOOR_DOUBLING_MS, FLOOR_MAX_AGE_MS } = await import('../src/chain/reference.js');
  const { createLaneCheck } = await import('../src/chain/lanefeed.js');
  const ref = JSON.parse(fs.readFileSync(path.join(ROOT, 'public/reference-header.json'), 'utf8'));
  const when = Number(ref.header.timestamp);
  const c = checkReference(k, ref, 'testnet-10', when);
  ok(c.hash === ref.hash && c.target > 0n && c.floor === c.target * 2n && checkReference(k, ref, 'testnet-10', when + 10 * 86400000).floor === c.target * FLOOR_DRIFT,
    'the shipped reference header hashes to its block and meets its proof of work; its floor is 2 times its target on its first day, ' + FLOOR_DRIFT + ' times at ten days');
  const bent = { ...ref, header: { ...ref.header, bits: ref.header.bits + 1 } };
  ok(/does not hash/.test(throws(() => checkReference(k, bent, 'testnet-10'))), 'a reference header with an easier target written in does not hash to its block');
  ok(/not testnet-11/.test(throws(() => checkReference(k, ref, 'testnet-11'))), 'a reference header of another network is refused');
  ok(/could not be read/.test(await loadReference(k, 'testnet-10', { fetchImpl: async () => { throw new Error('404'); } }).catch(e => e.message)), 'without its reference header the page does not start a lane (fails closed)');
  ok(floorTarget(1000n, 0, FLOOR_DOUBLING_MS - 1) === 8000n && floorTarget(1000n, 0, FLOOR_DOUBLING_MS) === 16000n && floorTarget(1000n, 0, FLOOR_MAX_AGE_MS) === 16000n && floorTarget(1000n, 5000, 0) === 2000n,
    'the floor: x8 up to 30 days, x16 up to 60 days, and no more generous than that (a clock before the header counts as no age)');
  {
    const DAY = 86400000;
    ok(floorTarget(1000n, 0, DAY - 1) === 2000n && floorTarget(1000n, 0, DAY) === 4000n && floorTarget(1000n, 0, 7 * DAY - 1) === 4000n && floorTarget(1000n, 0, 7 * DAY) === 8000n,
      'the margin by age: a basis under a day old gives a floor 2 times its target, under a week 4 times, under 30 days 8');
    // MARGINS FROM DATA (eighteenth review): the worst honest falls in difficulty in the explorers' history (reference.js) must pass with room to
    // spare: 2.94-fold (mainnet, any window up to 60 days, outside the launch and Crescendo) and 1.71-fold (testnet-10, its nine days). An honest
    // chain is refused past floor x EASY_FACTOR; the margins must keep that at least 2.5 times the worst fall, and no more than 4 times
    // (the old x4 / x8 / x16 / x32 margins let 16 / 32 / 64 / 128-fold through: 5 to 44 times the worst fall).
    const { EASY_FACTOR } = await import('../src/chain/headers.js');
    const WORST = 2.94, windows = [DAY - 1, 7 * DAY - 1, 30 * DAY - 1, FLOOR_MAX_AGE_MS];
    const allowed = windows.map(a => Number(floorTarget(1000n, 0, a) * EASY_FACTOR) / 1000);
    ok(allowed.every(x => x >= 2.5 * WORST) && allowed[0] <= 4 * WORST && allowed.join() === '8,16,32,64',
      'THE FIX (margins from data): an honest chain is refused only past an 8 / 16 / 32 / 64-fold fall within a day / week / month / two months of its basis (' + allowed.join(' / ') + '), 2.7 times the worst fall the explorers show (2.94), not 16 / 32 / 64 / 128');
  }
  ok(/too old to verify difficulty/.test(throws(() => floorTarget(1000n, 0, FLOOR_MAX_AGE_MS + 1))) && /too old to verify difficulty/.test(throws(() => checkReference(k, ref, 'testnet-10', when + FLOOR_MAX_AGE_MS + 1))),
    'a reference header more than 60 days old is refused: "this version is too old to verify difficulty" (before: the floor halved every month, 1/4096 after six)');
  ok(referenceTarget({ node: 9000n, floor: 4000n }) === 4000n && referenceTarget({ node: 3000n, floor: 4000n }) === 3000n,
    'one node alone: an easy tip cannot set a reference easier than the floor; a harder one is taken as it is');
  ok(referenceTarget({ node: 9000n, witness: 8000n, floor: 4000n }) === 4000n && referenceTarget({ witness: 8000n, floor: 4000n }) === 4000n,
    'two nodes (both from one public list, perhaps both the attacker\'s) showing easy tips cannot set a reference easier than the floor either');
  ok(referenceTarget({ node: 2000n, witness: 3000n, floor: 4000n }) === 3000n && referenceTarget({ node: 3000n, witness: 2500n, floor: 4000n }) === 3000n && referenceTarget({ node: 9000n, witness: 8000n }) === 9000n,
    '...of two tips that count, the EASIER is taken (one node can no longer raise the reference), never easier than the floor');
  ok(referenceTarget({ floor: 4000n }) === null, 'no tip known: no reference yet (nothing is judged)');

  // weak subjectivity: the newest basis this page verified replaces the shipped header once newer (reference.js nextBasis, loadBasis, saveBasis)
  {
    const { nextBasis, loadBasis, saveBasis, basisKey } = await import('../src/chain/reference.js');
    const DAY = 24 * 3600 * 1000, T = c.target;
    const mem = () => { const m = new Map(); return { getItem: x => (m.has(x) ? m.get(x) : null), setItem: (x, v) => m.set(x, String(v)), m }; };
    // an old build, opened 90 days after its header: refused on a first visit, fine for someone whose page verified tips 10 days ago
    ok(/too old/.test(throws(() => checkReference(k, ref, 'testnet-10', when + 90 * DAY))), 'a first visit with a build 90 days old is refused (it would trust only the shipped header)');
    const seen = { target: T, at: when + 80 * DAY };
    const c2 = checkReference(k, ref, 'testnet-10', when + 90 * DAY, seen);
    ok(c2.basisFrom === 'seen' && c2.floor === T * FLOOR_DRIFT, '...while a page that verified tips 10 days ago judges by those: the 60 days run from the last visit, not from the build');
    ok(checkReference(k, ref, 'testnet-10', when + DAY, { target: T, at: when - DAY }).basisFrom === 'shipped', 'a basis older than the shipped header is not used (a newer build wins)');
    ok(/too old/.test(throws(() => checkReference(k, ref, 'testnet-10', when + 200 * DAY, { target: T, at: when + 100 * DAY }))), 'a basis more than 60 days old is refused too');
    // the basis follows difficulty up at once, down slowly
    const b0 = { target: 1_000_000n, at: 0 };
    ok(nextBasis(b0, 600_000n, DAY).target === 600_000n && nextBasis(b0, 400_000n, DAY).target === 500_000n && nextBasis(b0, 1n, 0).target === 1_000_000n,
      'a harder tip becomes the basis, but no more than twice as hard per day of the basis\'s age (nothing at once)');
    // two colluding nodes showing tips 1000 times too hard at every minute's refresh: a day of that hardens the basis at most double (a lockout of a
    // page whose basis is a month old needs 64: the floor is 16 times the basis, and a header 4 times easier than that is refused). NINTH REVIEW: the old rule, 1 + age/day at every
    // step, compounded to e (2.7-fold) a day at one update a minute, so the claimed "at most double a day" failed (this test fails on the old code).
    const BIG = 10n ** 30n;                                                 // a real target's size: rounding is then negligible
    const hardenFor = (days, everyMs) => { let rb = { target: BIG, at: 0 }; for (let t = everyMs; t <= days * DAY; t += everyMs) rb = nextBasis(rb, rb.target / 1000n, t); return rb.target; };
    const day1 = hardenFor(1, 60000), sixDays = hardenFor(6, 60000), fiveDays = hardenFor(5, 60000);
    const fold = x => Number((BIG * 1000n) / x) / 1000;
    ok(day1 >= BIG / 2n, 'nodes showing tips 1000 times too hard every minute for a day harden the basis at most double (' + fold(day1) + '-fold)');
    ok(fiveDays > BIG / 64n && sixDays >= BIG / 64n && fold(sixDays) > 63.99,
      'the 64-fold raise that locks a page out takes six days of such visits (5 days: ' + fold(fiveDays) + '-fold; 6 days: ' + fold(sixDays) + '-fold)');
    ok(fold(nextBasis({ target: BIG, at: 0 }, 1n, 6 * DAY).target) <= 7, '...while a single visit after six days away hardens it at most 7-fold (a long absence is one step of 1 + age)');
    ok(nextBasis(b0, 50_000_000n, 30 * DAY).target === 2_000_000n && nextBasis(b0, 50_000_000n, 0).target === 1_000_000n && nextBasis(b0, 1_500_000n, 30 * DAY).target === 1_500_000n,
      'an easier tip loosens the basis by at most double per 30 days of its age (nothing at once)');
    let b = b0;
    for (let i = 1; i <= 1000; i++) b = nextBasis(b, b.target * 64n, i * 86_400);             // the attack: nodes with easy tips at every visit, 1000 visits in one day
    ok(b.target < 1_040_000n, 'nodes showing tips 64 times easier on every one of 1000 visits in a day loosen the basis by under 4% (no faster than an ageing build: ' + b.target + ')');
    let h = b0;
    for (let d2 = 1; d2 <= 60; d2++) h = nextBasis(h, 2_000_000n, d2 * DAY);                   // honest: difficulty halved, daily visits
    ok(h.target === 2_000_000n, 'an honest halving of difficulty is followed within a month of daily visits');
    // A VERIFIED CHAIN MAY LOWER THE BASIS (tenth review): an honest 100-fold fall in difficulty (a large miner leaving testnet) was followed at double
    // a month, so for months the floor (basis x 16, x 4 more for EASY_FACTOR) refused the honest chain whenever the light client was not verified,
    // with no attacker. The light client's target comes with a work proof: the basis takes it at once. (Fails on the old code, which ignored it.)
    {
      const { floorTarget } = await import('../src/chain/reference.js');
      const { EASY_FACTOR } = await import('../src/chain/headers.js');
      const honest = b0.target * 100n, now = 2 * DAY;
      const words = nextBasis(b0, honest, now), verified = nextBasis(b0, honest, now, { verified: true });
      const passes = bs => honest <= floorTarget(bs.target, bs.at, now) * EASY_FACTOR;
      ok(verified.target === honest && passes(verified) && !passes(words),
        'a 100-fold honest fall verified by the light client moves the basis at once, so the floor no longer refuses the honest chain (two nodes\' word alone: ' + (Number(words.target) / Number(b0.target)).toFixed(2) + '-fold, refused)');
      ok(nextBasis(b0, b0.target / 1000n, 60_000, { verified: true }).target * 100n >= b0.target * 99n, '...while a harder verified tip still raises it no faster than double a day');
    }
    // RESET CHAIN CHECKS (tenth review): what the page keeps to judge the chain is removed alone, never the wallet, pinned nodes or apps' data
    {
      const { resetChainChecks } = await import('../src/chain/reference.js');
      const m = new Map([['kb.vault', 'w'], ['pmmo.vault.main', 'w0'], ['kb.basis.testnet-10', 'b'], ['kb.basis.mainnet', 'b2'], ['kb.lc.testnet-10', 'a'], ['kb.lc.follow', '1'], ['kb.badfeeds', '{}'], ['kb.nodes.testnet-10', '[]'], ['kb.store.canvas.x', 's'], ['kb.kasia.pos.x', 'p']]);
      const st = { get length() { return m.size; }, key: i => [...m.keys()][i] ?? null, getItem: x => (m.has(x) ? m.get(x) : null), setItem: (x, v) => m.set(x, String(v)), removeItem: x => m.delete(x) };
      const gone = resetChainChecks(st);
      ok(gone.sort().join() === 'kb.badfeeds,kb.basis.mainnet,kb.basis.testnet-10,kb.lc.testnet-10' && [...m.keys()].sort().join() === 'kb.kasia.pos.x,kb.lc.follow,kb.nodes.testnet-10,kb.store.canvas.x,kb.vault,pmmo.vault.main',
        'resetting chain checks removes the basis, the light client\'s anchor and the skipped feeds, and keeps the wallet, pinned nodes, settings and apps\' data');
      ok(resetChainChecks({ get length() { throw new Error('denied'); } }).length === 0, '...and never throws on a refused storage');
    }
    // A RESET IS WHAT AN ATTACKER WANTS (fourteenth review): a reset happens at once only on evidence an attacker cannot cheaply make, clears only
    // what that evidence implicates, and is otherwise only scheduled, a day later, cancellable
    {
      const R = await import('../src/chain/reference.js');
      const DAY = 24 * 3600 * 1000, now = Date.UTC(2026, 11, 1, 12);
      const store = entries => { const m = new Map(entries); return { m, get length() { return m.size; }, key: i => [...m.keys()][i] ?? null, getItem: x => (m.has(x) ? m.get(x) : null), setItem: (x, v) => m.set(x, String(v)), removeItem: x => m.delete(x) }; };
      const anchorAt = ms => JSON.stringify({ hash: 'ab'.repeat(32), header: { timestamp: String(ms) } });
      const has = (R.lockoutEvidence && R.scheduleReset && R.applyDueReset && R.resetForEvidence && R.noteLockout && R.cancelReset) || null;
      // no evidence: a recent anchor, no lockout noted
      const quiet = store([['kb.vault', 'w'], ['kb.basis.testnet-10', 'b'], ['kb.lc.testnet-10', anchorAt(now - 3600000)], ['kb.badfeeds', '{}']]);
      const none = has ? R.lockoutEvidence(quiet, 'testnet-10', now) : null;
      const after = has ? R.scheduleReset(quiet, now) : null;
      const early = has ? R.applyDueReset(quiet, now + DAY - 60000) : 'x', due = has ? R.applyDueReset(quiet, now + DAY + 1000) : null;
      ok(!!has && none.length === 0 && after === now + DAY && early === null && quiet.m.has('kb.basis.testnet-10') === false && due && due.includes('kb.lc.testnet-10') && quiet.m.has('kb.vault')
        && R.resetState(quiet).done === now + DAY + 1000,
        'THE FIX: with no evidence of a lockout, Reset chain checks only schedules a reset: nothing changes for a day, then the next visit resets (before, it reset at once, which is what two nodes of one attacker who stopped a lane for free would want)');
      const cancel = store([['kb.basis.testnet-10', 'b']]);
      if (has) { R.scheduleReset(cancel, now); R.cancelReset(cancel); }
      ok(!!has && R.applyDueReset(cancel, now + 2 * DAY) === null && cancel.m.has('kb.basis.testnet-10'), '...and a scheduled reset can be cancelled');
      // evidence 'away': the anchor this device saved is older than nodes keep (by this device's clock): clears the anchor only, keeps the basis
      const away = store([['kb.vault', 'w'], ['kb.basis.testnet-10', 'b'], ['kb.lc.testnet-10', anchorAt(now - 2 * DAY)], ['kb.badfeeds', '{}']]);
      const evA = has ? R.lockoutEvidence(away, 'testnet-10', now) : [];
      const goneA = has ? R.resetForEvidence(away, evA, now) : [];
      ok(evA.length === 1 && evA[0].kind === 'away' && /48 hours ago/.test(evA[0].text) && goneA.sort().join() === 'kb.badfeeds,kb.lc.testnet-10' && away.m.has('kb.basis.testnet-10') && away.m.has('kb.vault'),
        'THE FIX: an anchor older than nodes keep is evidence (shown with its age); that reset forgets the anchor only, and keeps the basis');
      // evidence 'basis': tips both nodes know were far easier than the floor: clears the basis only, keeps the anchor (the work check stays required)
      const locked = store([['kb.basis.testnet-10', 'b'], ['kb.lc.testnet-10', anchorAt(now - 3600000)]]);
      if (has) R.noteLockout(locked, 'testnet-10', { tip: 1000n, floor: 10n }, now - 60000);
      const evB = has ? R.lockoutEvidence(locked, 'testnet-10', now) : [], staleB = has ? R.lockoutEvidence(locked, 'testnet-10', now + 2 * 3600000) : [1];
      const goneB = has ? R.resetForEvidence(locked, evB, now) : [];
      ok(evB.length === 1 && evB[0].kind === 'basis' && /100 times easier/.test(evB[0].text) && staleB.length === 0 && goneB.sort().join() === 'kb.basis.testnet-10,kb.lockout.testnet-10' && locked.m.has('kb.lc.testnet-10'),
        'THE FIX: tips both nodes know far easier than the floor, seen within the hour, are evidence; that reset forgets the basis only, never the anchor (two nodes can show easy tips cheaply)');
    }
    const s = mem();
    ok(saveBasis(s, 'testnet-10', { target: 12345n, at: 678 }) && loadBasis(s, 'testnet-10').target === 12345n && loadBasis(s, 'testnet-10').at === 678 && loadBasis(s, 'mainnet') === null && basisKey('mainnet') !== basisKey('testnet-10'),
      'the basis is saved per network and read back');
    s.m.set(basisKey('testnet-10'), '{"target":"-5","at":1}');
    const broken = { getItem: () => { throw new Error('denied'); }, setItem: () => { throw new Error('denied'); } };
    ok(loadBasis(s, 'testnet-10') === null && loadBasis(broken, 'testnet-10') === null && saveBasis(broken, 'testnet-10', b0) === false,
      'a malformed or refused storage gives no basis (the shipped header is used), and never an error');
    s.m.set(basisKey('testnet-10'), JSON.stringify({ target: String(T), at: when + 80 * DAY }));
    const lr = await loadReference(k, 'testnet-10', { fetchImpl: async () => ({ json: async () => ref }), nowMs: when + 90 * DAY, storage: s });
    ok(lr.basisFrom === 'seen', 'loadReference reads the saved basis from the storage it is given');
  }
  const { checkReferenceOf } = await import('../src/chain/lanefeed.js');
  ok(checkReferenceOf({ witness: 16000n, floor: 4000n }) === 4000n && checkReferenceOf({ witness: 16000n }) === 16000n
    && checkReferenceOf({ witness: 1000n, node: 3000n, floor: 4000n }) === 3000n && checkReferenceOf({ node: 9000n, floor: 4000n }) === 4000n
    && checkReferenceOf({ floor: 4000n }) === 4000n && checkReferenceOf({}) === null,
    'the lane check uses the same reference as mining blocks (the easier of the tips that count, never easier than the floor; the floor alone before any tip)');

  // the lane check refuses a node's header that is far easier than the floor, before any proof of its own; with a generous floor it does not
  const Z = '00'.repeat(32);
  const mineHdr = (parent, bits = 0x207fffff, daa = 5000n) => {
    for (let nonce = 0n; nonce < 5000n; nonce++) {
      const f = { version: 1, parentsByLevel: [[parent]], hashMerkleRoot: Z, acceptedIdMerkleRoot: Z, utxoCommitment: Z, timestamp: 1700000000000n, bits, nonce, daaScore: daa, blueWork: '00', blueScore: daa, pruningPoint: Z };
      const H = new k.Header(f), pow = new k.PoW(H), [work] = pow.checkWork(nonce);
      if (work) return { hash: H.finalize(), target: pow.target, header: { ...f, timestamp: '1700000000000', nonce: String(nonce), daaScore: String(daa), blueScore: String(daa) } };
    }
    throw new Error('could not mine a test header');
  };
  const parent = mineHdr(Z), tip = mineHdr(parent.hash);
  const node = { getSink: async () => ({ sink: tip.hash }), getBlockDagInfo: async () => ({ virtualDaaScore: '5000' }), getSeqCommitLaneProof: async () => ({ junk: true }),
    getBlock: async ({ hash }) => ({ block: hash === tip.hash ? { header: tip.header, verboseData: { selectedParentHash: parent.hash } } : { header: parent.header, verboseData: {} } }) };
  const run = async floor => { const lies = []; const lc = createLaneCheck({ kaspa: k, rpc: node, laneKey, current: () => null, floor, onLie: w => lies.push(w) }); await lc.check(); return lies[0] || ''; };
  const hard = await run(c.floor), generous = await run(tip.target), none = await run(null);
  ok(/far easier than the chain/.test(hard), 'single-node mode: a tip mined at an easy target of its own is refused against the build\'s floor at the first check');
  ok(!/far easier/.test(generous) && !/far easier/.test(none), '...while a floor that allows it (or none: before this change) lets it on to the proof check');

  // ---- the reference-raising attack (30 Nov 2026, outside review): one dishonest node mines ONE header at an inflated (harder) target on the real
  // tip and shows it as its tip. Its work checks; counted, it made the honest chain look more than 4 times too easy (a halt), and stored as the basis
  // it locked the page out. A tip now counts only once the other node knows it (reference.js crossKnown, tipsReference; lanefeed.js createLaneCheck).
  {
    const { crossKnown, tipsReference } = await import('../src/chain/reference.js');
    const P = mineHdr(Z), T1 = mineHdr(P.hash, 0x207fffff, 5000n), T2 = mineHdr(P.hash, 0x207fffff, 5010n), T3 = mineHdr(P.hash, 0x207fffff, 5020n);
    const X = mineHdr(P.hash, 0x2000ffff, 5005n);                     // 128 times harder than the chain's target: the inflated header
    ok(X.target * 100n < T1.target, 'the attack header meets a target over 100 times harder than the chain\'s (' + (T1.target / X.target) + 'x)');
    const fakeNode = (known, sinks) => {
      const by = new Map(known.map(h => [h.hash, h]));
      return { known: by, sinks, getSink: async () => ({ sink: (sinks.length > 1 ? sinks.shift() : sinks[0]).hash }), getBlockDagInfo: async () => ({ virtualDaaScore: '5020' }),
        getSeqCommitLaneProof: async () => ({ junk: true }),
        getBlock: async ({ hash }) => { const h = by.get(hash); if (!h) throw new Error('cannot find header'); return { block: { header: h.header, verboseData: { selectedParentHash: P.hash, isChainBlock: true } } }; } };
    };
    ok(crossKnown({ node: { hash: 'x', target: 5n }, witness: { hash: 'y', target: 9n }, nodeKnown: false, witnessKnown: true, paired: true }).node === null
      && crossKnown({ node: { hash: 'x', target: 5n }, paired: false }).node === 5n && crossKnown({ node: { hash: 'x', target: 5n }, paired: false }).cross === false,
      'crossKnown: paired, a tip the other node does not know does not count; alone, the node\'s tip counts but nothing may be stored from it');
    // the mining-block reference (host.js): the dishonest node shows X, the honest witness shows T1 and has never seen X
    const A = fakeNode([P, T1, T2, T3, X], [X]), W = fakeNode([P, T1, T2, T3], [T1]);
    const r1 = await tipsReference({ kaspa: k, rpc: A, witness: W, floor: null, settleMs: 0 });
    ok(r1.node === null && r1.witness === T1.target && r1.reference === T1.target && r1.cross,
      'one node showing an inflated header: it does not count (the honest node never saw it); the reference is the honest tip, and only that may be stored');
    const alone = await tipsReference({ kaspa: k, rpc: fakeNode([P, T1, X], [X]), witness: null, floor: null, settleMs: 0 });
    ok(alone.reference === X.target && !alone.cross, 'control: with no second node the inflated tip is taken (as before for every page), but never stored as the basis');
    const r2 = await tipsReference({ kaspa: k, rpc: fakeNode([P, T1, T2], [T2]), witness: fakeNode([P, T1, T2], [T1]), floor: null, settleMs: 0 });
    ok(r2.node === T2.target && r2.witness === T1.target && r2.cross, 'two honest nodes at slightly different tips: both count (each knows the other\'s)');
    const late = fakeNode([P, T1], [T1]);                           // the witness learns the node's newest tip a moment later
    const r3 = await tipsReference({ kaspa: k, rpc: fakeNode([P, T1, T2], [T2]), witness: late, floor: null, settleMs: 0, sleep: async () => { late.known.set(T2.hash, T2); } });
    ok(r3.node === T2.target, '...a tip that had not yet reached the other node is asked about once more and then counts');
    const wrongTarget = fakeNode([P, T1, { ...X, hash: T2.hash }], [T1]);   // a node that "knows" the hash only under another header
    const r4 = await tipsReference({ kaspa: k, rpc: fakeNode([P, T1, T2], [T2]), witness: wrongTarget, floor: null, settleMs: 0 });
    ok(r4.node === null, '...but only with a header that hashes to it and has the same target');
    // the lane check (lanefeed.js): the dishonest first node shows X once, then the real chain
    const lies = [], liesAlone = [];
    const node2 = fakeNode([P, T1, T2, T3, X], [X, T2, T3]), wit2 = fakeNode([P, T1, T2, T3], [T1, T2, T3]);
    const lcA = createLaneCheck({ kaspa: k, rpc: node2, witness: wit2, laneKey, current: () => null, latest: () => null, floor: null, onLie: w => lies.push(w), verifyProof: () => ({ active: false }) });
    await lcA.check(); await lcA.check(); await lcA.check();
    ok(!lies.length && lcA.stats.witness.checked >= 1, 'lane check with an honest second node: the inflated header raises nothing, and the real chain after it is not refused as too easy');
    const lcB = createLaneCheck({ kaspa: k, rpc: fakeNode([P, T1, T2, T3, X], [X, T2, T3]), laneKey, current: () => null, latest: () => null, floor: null, onLie: w => liesAlone.push(w), verifyProof: () => ({ active: false }) });
    await lcB.check(); await lcB.check();
    ok(liesAlone.length === 1 && /far easier/.test(liesAlone[0]), 'control: the same node with no second one halts the app (the old rule everywhere; one node alone can stop an app anyway)');
    // FRESHNESS (eleventh review): a clean check vouches the state is on the chain, not that it is the newest; an order that asks for the newest
    // state needs both nodes' verified tips within FRESH_DAA (about 10 s) of each other. Fails on the old code (no stats.fresh: such an order was
    // signed with the second node a minute ahead).
    const { FRESH_DAA, NODE_LAG_MAX } = await import('../src/chain/lanefeed.js');
    const T4 = mineHdr(P.hash, 0x207fffff, 5020n + FRESH_DAA + 80n);
    const fresh = async (nodeSinks, witSinks) => {
      const all = [P, T1, T2, T3, T4], lc = createLaneCheck({ kaspa: k, rpc: fakeNode(all, nodeSinks), witness: fakeNode(all, witSinks), laneKey, current: () => null, latest: () => null, floor: null, verifyProof: () => ({ active: false }) });
      await lc.check(); await lc.check();
      return lc.stats;
    };
    const same = await fresh([T3], [T3]), ahead = await fresh([T3], [T4]);
    ok(!!same.covered && !!same.fresh, 'both nodes at the same tip: the state is vouched for, and fresh');
    ok(!!ahead.covered && ahead.fresh === null && FRESH_DAA + 80n < NODE_LAG_MAX,
      '...the second node ' + (FRESH_DAA + 80n) + ' DAA ahead (within the minute tolerated): still vouched for, but not fresh, so a first-come or trade order waits');

    // THE WALL CLOCK (fifteenth review, lanefeed.js tipClockProblem): every verified tip must be near this page's clock, at a DAA score that fits
    // the time since the shipped header. Fails on the old code, which had no clock and vouched for a tip of any date.
    {
      const L = await import('../src/chain/lanefeed.js');
      const TS = 1700000000000, all = [P, T1, T2, T3];
      const run = async (now, ref = null) => {
        const lies = [], lc = createLaneCheck({ kaspa: k, rpc: fakeNode(all, [T3]), witness: fakeNode(all, [T3]), laneKey, current: () => null, latest: () => null, floor: null,
          onLie: w => lies.push(w), verifyProof: () => ({ active: false }), clock: { now: () => now, ref } });
        await lc.check(); await lc.check();
        return { covered: lc.stats.covered, hold: lc.stats.clockHold, lie: lies[0] || '' };
      };
      const fine = await run(TS + 5000), old = await run(TS + 10 * 60000), early = await run(TS - 10 * 60000);
      ok(!!fine.covered && !old.covered && /before this device/.test(old.hold || '') && !early.covered && /ahead of this device/.test(early.hold || ''),
        'THE FIX (wall clock): a chain tip dated ten minutes before (or after) this device\'s clock is not vouched for, so nothing is signed on it; one five seconds old is');
      const fits = await run(TS + 5000, { ts: TS - 100000, daa: '4020' }), off = await run(TS + 5000, { ts: TS - 100000, daa: '-5980' });
      ok(!!fits.covered && !fits.lie && /should be near/.test(off.lie), 'THE FIX (wall clock): a tip whose DAA score does not fit ten a second since the shipped header is a lie (10,000 off over 100 s); one that fits passes');
      const tc = L.tipClockProblem;
      ok(!!tc && tc({ ts: 1796108949261, daa: '637731863' }, 1796108956109, { ts: 1796081140640, daa: '637453725' }) === null,
        '...the real testnet-10 tip of 1 Dec 2026 against the shipped header (10.002 a second over 7.7 hours) passes');
    }
    // A FEED'S OWN EVIDENCE (fifteenth review, lanefeed.js feedConflict): a feed that sends a block's own headers and lane proof is not dropped on the
    // nodes' word: if its evidence holds and the nodes' chain cannot contain it, that is conflicting evidence (the app halts, the feed is kept).
    {
      const L = await import('../src/chain/lanefeed.js');
      const X = mineHdr(P.hash, 0x207fffff, 5030n), lane = { tip: 'aa'.repeat(32), blue: String(X.header.blueScore) };
      const ev = (h = X.header) => [{ hash: X.hash, daa: String(X.header.daaScore), blue: String(X.header.blueScore), end: { header: h, parentHash: P.hash, parentHeader: P.header, proof: {} } }];
      const proofSays = tip => () => ({ active: true, tip, blueScore: BigInt(X.header.blueScore) });
      const judge = (o = {}) => (L.feedConflict ? L.feedConflict(k, { evidence: ev(), laneOf: h => (h === X.hash ? lane : undefined), laneKey, reference: X.target, verifyProof: proofSays(lane.tip), ...o }) : Promise.resolve('none'));
      const without = await judge({ nodes: [fakeNode([P, T1, T2, T3], [T3]), fakeNode([P, T1, T2, T3], [T3])] });
      ok(!!(without && without.conflict) && without.conflict.hash === X.hash && /first node: unknown/.test(without.conflict.why),
        'THE FIX (a feed\'s own evidence): a block the feed sent with headers at the reference\'s work and a lane proof matching its transactions, which neither node has, is CONFLICTING EVIDENCE, not a lying feed (before: the feed was dropped and the node read)');
      const behind = await judge({ nodes: [fakeNode([P, X, T3], [T3])], nodeLane: { active: true, blue: String(X.header.blueScore - 0 + 600), tip: 'bb'.repeat(32), atBlue: '9000' } });
      const cannot = await judge({ nodes: [fakeNode([P, X, T3], [T3])], nodeLane: { active: true, blue: '4000', tip: 'bb'.repeat(32), atBlue: '9000' } });
      ok(behind === null && !!(cannot && cannot.conflict) && /could not follow/.test(cannot.conflict.why),
        '...nodes that have the block on their chain, whose tip shows the lane moved later: the feed is merely behind (blamed as before); a tip showing the lane last moved BEFORE the feed\'s proven block cannot be on a chain through it: conflict');
      const easy = await judge({ nodes: [fakeNode([P], [P])], reference: X.target / 2n });
      const forged = await judge({ nodes: [fakeNode([P], [P])], evidence: ev({ ...X.header, nonce: String(BigInt(X.header.nonce) + 1n) }) });
      const otherTip = await judge({ nodes: [fakeNode([P], [P])], verifyProof: proofSays('cc'.repeat(32)) });
      ok(!!(easy && easy.fails) && /easier than the reference/.test(easy.fails) && !!(forged && forged.fails) && !!(otherTip && otherTip.fails) && /does not match/.test(otherTip.fails),
        '...but evidence that fails (a header easier than the reference, a header that does not hash to the block, a lane proof that does not match the feed\'s blocks) leaves the feed blamed as before');
      // the feed reader keeps what a feed sends with its blocks (`end`), for the judge above
      const body = JSON.stringify({ removed: [], blocks: [{ hash: X.hash, daaScore: X.header.daaScore, blueScore: X.header.blueScore, parentTimestamp: '1', parentSeqCommit: 'ab'.repeat(32), txs: [], end: ev()[0].end }] });
      const srcX = L.createLaneSource({ kaspa: k, node: {}, feeds: [{ url: 'https://feed.example', fetchImpl: async () => ({ ok: true, status: 200, text: async () => body }) }], subnetworkId: sub, network: 'testnet-10' });
      await srcX.getVirtualChainFromBlockV2({ startHash: 'ab'.repeat(32) });
      const kept = typeof srcX.evidence === 'function' ? srcX.evidence() : [];
      ok(kept.length === 1 && kept[0].hash === X.hash && kept[0].end.parentHash === P.hash, '...and the feed reader keeps the headers and proof a feed sends with a block, for that judgement');
    }
  }

  // signing waits for a clean check covering what the app shows (lanefeed.js stats.covered, host.js waitSignable). The proof itself is stubbed
  // (verifyProof): what is tested is what the check does with its answer.
  {
    let chain = { active: true, tip: 'T1', blueScore: 5000n };
    let mine = { tip: 'T1', blue: '5000' };
    const lies = [];
    const lc = createLaneCheck({ kaspa: k, rpc: node, laneKey, current: () => null, latest: () => mine, floor: null, onLie: w => lies.push(w), verifyProof: () => chain });
    await lc.check();
    ok(lc.stats.covered && lc.stats.covered.tip === 'T1' && !lies.length, 'a check that proves the page\'s newest lane entry at the chain tip vouches for it: signing may go on');
    mine = { tip: 'T2', blue: '5000' };                               // a feed added an order the chain does not have (same blue, its own tip)
    await lc.check();
    ok(lies.length === 1 && /not the one the feed/.test(lies[0]), 'an added order at the chain\'s own lane block is caught at once');
    lies.length = 0;
    const lc2 = createLaneCheck({ kaspa: k, rpc: node, laneKey, current: () => null, latest: () => mine, floor: null, onLie: w => lies.push(w), verifyProof: () => chain });
    mine = { tip: 'T1', blue: '5000' }; await lc2.check();
    mine = { tip: 'T3', blue: '5100' };                               // a feed added a block of its own after the chain's last lane entry
    await lc2.check();
    ok(!lies.length && lc2.stats.proofs >= 1 && lc2.stats.covered === null,
      'activity the chain does not show is not yet a halt (one check), and nothing is vouched for meanwhile (before: "checked" stayed true, so it could be signed)');
    await lc2.check(); await lc2.check();
    ok(lies.length === 1 && /does not show/.test(lies[0]), '...three in a row halt the app, about 30 s later');
    const lc3 = createLaneCheck({ kaspa: k, rpc: node, laneKey, current: () => null, latest: () => null, floor: null, verifyProof: () => ({ active: false }) });
    await lc3.check();
    ok(lc3.stats.covered && lc3.stats.covered.tip === null, 'a quiet lane the chain shows quiet is vouched for as quiet');
    // a chain that stands still (the same verified tip for longer than STALL_MS) vouches for nothing: nodes showing a branch of their own must keep mining it
    const { STALL_MS } = await import('../src/chain/lanefeed.js');
    const realNow = Date.now; let clock = realNow();
    Date.now = () => clock;
    try {
      const later = mineHdr(parent.hash, 0x207fffff, 5100n);           // the node's next tip, at a higher DAA score
      let head = tip;
      const moving = { ...node, getSink: async () => ({ sink: head.hash }),
        getBlock: async ({ hash }) => ({ block: hash === head.hash ? { header: head.header, verboseData: { selectedParentHash: parent.hash } } : { header: parent.header, verboseData: {} } }) };
      const lc4 = createLaneCheck({ kaspa: k, rpc: moving, laneKey, current: () => null, latest: () => null, floor: null, verifyProof: () => ({ active: false }) });
      await lc4.check();
      const fresh = !!lc4.stats.covered && !lc4.stats.stalled;
      clock += STALL_MS + 1000; await lc4.check();
      ok(fresh && lc4.stats.stalled && lc4.stats.covered === null, 'a verified tip that has not moved for ' + STALL_MS / 1000 + ' s: the chain counts as stalled and nothing is vouched for (signing waits)');
      head = later; clock += 10000; await lc4.check();
      ok(!lc4.stats.stalled && !!lc4.stats.covered, '...and once the verified tip moves on, it is vouched for again');
      // THE VIEW HOLD (twenty-second review): a stalled chain held SIGNING only, and the app went on showing its frozen state as current. Now, past
      // the grace, the page stops showing it as current. Old code: no view guard, so nothing holds the view (the check below fails).
      const H22 = await import('../src/browser/host.js');
      const guard = H22.createViewGuard ? H22.createViewGuard({ startedAt: clock }) : { judge: () => null };
      const viewNow = () => guard.judge({ now: Date.now(), movedAt: lc4.stats.movedAt, clockHold: lc4.stats.clockHold || null, chainHold: null });
      const t0 = clock, atStart = viewNow();
      clock += 30000; await lc4.check(); const within = viewNow();       // frozen for 30 s: still within the grace
      clock += 31000 + 60000; await lc4.check(); const past = viewNow(); // frozen for two minutes, checks still running
      clock += 600000; const hung = viewNow();                           // ten minutes more with no check finishing at all (a node that never answers)
      ok(atStart === null && within === null && !!past && past.kinds.includes('frozen') && /has not moved for 121 s/.test(past.why) && !!hung && /has not moved for 721 s/.test(hung.why),
        'THE FIX (view hold): a frozen tip beyond the grace (' + ((H22.VIEW_GRACE_MS || 60000) / 1000) + ' s) holds the VIEW, not only signing (dimmed as possibly false), checks running or hung; within the grace it shows: ' + (past && past.why));
      ok(H22.signingHold && /has not moved/.test(H22.signingHold({ checked: true, crossChecked: true, laneCheck: { covered: { tip: 't', confirmed: 'h' } }, shownTip: 't', viewHold: past }) || ''),
        '...and a held view signs nothing (the signing predicate names it)');
      head = mineHdr(parent.hash, 0x207fffff, 5200n); clock += 1000; await lc4.check();
      ok(viewNow() === null, '...it lifts once the verified tip moves on (' + (t0 && 'after ' + Math.round((clock - t0) / 1000) + ' s') + ')');
    } finally { Date.now = realNow; }
  }

  // successive tips of one node must be consistent as consensus makes them (lanefeed.js tipStepProblem): never less blue work, never back, and
  // enough blue work for the blue blocks gained
  {
    const { tipStepProblem, workOf, blueWorkOf, TIP_SLACK } = await import('../src/chain/lanefeed.js');
    const W = workOf(1000n), at = (w, s) => ({ blueWork: w, blueScore: s, daa: s });
    ok(tipStepProblem(at(100n * W, 100n), at(5000n * W, 5000n), 1000n) === null, 'a tip that gained blue work and blue score together passes');
    ok(/less blue work/.test(tipStepProblem(at(5000n * W, 5000n), at(4000n * W, 5100n), 1000n)), 'a tip with less blue work than the one before (a lighter branch after a heavier one) is refused');
    ok(/went back/.test(tipStepProblem(at(5000n * W, 5000n), at(5000n * W, 5000n - TIP_SLACK - 1n), 1000n)) && tipStepProblem(at(5000n * W, 5000n), at(5000n * W, 4900n), 1000n) === null,
      'a tip that went back more than a minute of blocks is refused; a few blocks (a reorganisation of the newest) are not');
    ok(/could carry/.test(tipStepProblem(at(100n * W, 100n), at(101n * W, 100_000n), 1000n)), 'a tip claiming many more blue blocks than its blue work could carry is refused');
    ok(blueWorkOf({ blueWork: '000000000000000000000000000000000008019e32c18182' }) === 0x8019e32c18182n && blueWorkOf({}) === null, 'blue work is read from the header\'s hex');
    // real testnet-10 chain blocks (recorded): every pair, oldest first, passes against the easiest target the page accepts
    const real = JSON.parse(fs.readFileSync(path.join(ROOT, 'test/fixtures/real-blocks.json'), 'utf8')).blocks.map(x => x.header)
      .sort((p, q) => (BigInt(p.blueScore) < BigInt(q.blueScore) ? -1 : 1));
    const tipOf = hd => ({ blueWork: blueWorkOf(hd), blueScore: BigInt(hd.blueScore), daa: BigInt(hd.daaScore) });
    let pairs = 0, pass = 0;
    for (let i = 0; i < real.length; i++) for (let j = i + 1; j < real.length; j++) { pairs++; if (tipStepProblem(tipOf(real[i]), tipOf(real[j]), c.target * 4n) === null) pass++; }
    ok(pairs > 0 && pass === pairs, 'real testnet-10 blocks: ' + pass + ' of ' + pairs + ' ordered pairs are consistent');
    // in the lane check: a node whose tip falls back to a lighter one three checks in a row is called out; once is not
    const withWork = (daa, blueWork) => {
      for (let nonce = 0n; nonce < 5000n; nonce++) {
        const f = { version: 1, parentsByLevel: [[parent.hash]], hashMerkleRoot: Z, acceptedIdMerkleRoot: Z, utxoCommitment: Z, timestamp: 1700000000000n, bits: 0x207fffff, nonce, daaScore: daa, blueWork, blueScore: daa, pruningPoint: Z };
        const H = new k.Header(f), [w] = new k.PoW(H).checkWork(nonce);
        if (w) return { hash: H.finalize(), header: { ...f, timestamp: '1700000000000', nonce: String(nonce), daaScore: String(daa), blueScore: String(daa) } };
      }
      throw new Error('could not mine a test header');
    };
    const H1 = withWork(5200n, 'ffff'), L1 = withWork(5300n, '0f');
    let head = H1;
    const nd = { ...node, getSink: async () => ({ sink: head.hash }),
      getBlock: async ({ hash }) => ({ block: hash === head.hash ? { header: head.header, verboseData: { selectedParentHash: parent.hash } } : { header: parent.header, verboseData: {} } }) };
    const lies = [];
    const lc5 = createLaneCheck({ kaspa: k, rpc: nd, laneKey, current: () => null, latest: () => null, floor: null, onLie: w => lies.push(w), verifyProof: () => ({ active: false }) });
    await lc5.check(); head = L1; await lc5.check();
    ok(!lies.length && lc5.stats.covered === null, 'a node whose tip turns lighter once is not yet called out, but nothing is vouched for meanwhile');
    await lc5.check(); await lc5.check();
    ok(lies.length === 1 && /less blue work/.test(lies[0]), '...three checks in a row: the lane check halts the app (a node showing a lighter branch after a heavier one)');
  }
}

// ---- step 1b (eighth review): a block the first node proves must be one the second node HAS, on its chain. Before 1 Dec 2026 only a block the second
// node knew had to be on its chain, so a private block (mined by a node working with a feed) passed.
{
  const { createLaneCheck, PRUNE_MARGIN_DAA } = await import('../src/chain/lanefeed.js');
  const Z = '00'.repeat(32);
  const mh = (parent, daa) => {
    for (let nonce = 0n; nonce < 5000n; nonce++) {
      const f = { version: 1, parentsByLevel: [[parent]], hashMerkleRoot: Z, acceptedIdMerkleRoot: Z, utxoCommitment: Z, timestamp: 1700000000000n, bits: 0x207fffff, nonce, daaScore: daa, blueWork: '00', blueScore: daa, pruningPoint: Z };
      const H = new k.Header(f), [w] = new k.PoW(H).checkWork(nonce);
      if (w) return { hash: H.finalize(), header: { ...f, timestamp: '1700000000000', nonce: String(nonce), daaScore: String(daa), blueScore: String(daa) } };
    }
    throw new Error('could not mine a test header');
  };
  const D = PRUNE_MARGIN_DAA + 50000n;
  const PP = mh(Z, 100n), P = mh(PP.hash, D - 10n), B = mh(P.hash, D), T = mh(P.hash, D + 20n);   // B: the private block; T: the real tip
  const nodeOf = (known, opts = {}) => { const by = new Map(known.map(h => [h.hash, h]));
    return { getSink: async () => ({ sink: T.hash }), getBlockDagInfo: async () => ({ virtualDaaScore: String(D + 20n), pruningPointHash: PP.hash }), getSeqCommitLaneProof: async () => ({}),
      getBlock: async ({ hash }) => { const h = by.get(hash); if (!h) throw new Error('cannot find header ' + hash); return { block: { header: h.header, verboseData: { selectedParentHash: h === PP ? Z : P.hash, isChainBlock: opts.offChain !== hash } } }; } }; };
  const run = async witness => { const lies = [], covered = [];
    const lc = createLaneCheck({ kaspa: k, rpc: nodeOf([PP, P, B, T]), witness, laneKey, current: () => ({ hash: B.hash, daa: String(D), lane: null }), latest: () => null, floor: null,
      onLie: w => lies.push(w), verifyProof: () => ({ active: false }) });
    for (let i = 0; i < 5 && !lies.length; i++) { await lc.check(); covered.push(!!lc.stats.covered); }
    return { lies, covered }; };
  const priv = await run(nodeOf([PP, P, T]));
  ok(priv.lies.length === 1 && /does not have \(or would not give\) block/.test(priv.lies[0]) && priv.covered.slice(1).every(c => !c),
    'THE ATTACK: a block the first node proves but the second node never saw (a private block) halts the app after three checks, and nothing is vouched for meanwhile');
  const honest = await run(nodeOf([PP, P, B, T]));
  ok(!honest.lies.length && honest.covered.every(Boolean), 'control: a block both nodes have, on their chains, passes');
  const off = await run(nodeOf([PP, P, B, T], { offChain: B.hash }));
  ok(off.lies.length === 1 && /not on its chain/.test(off.lies[0]), 'a block the second node has, but not on its chain, halts as before');
}

// ---- THE SIGNING PREDICATE (seventeenth review). The first node proves a private block at check N; the second node is first asked about it at
// check N+1 (it is the "tip of the check before" only then). Before, check N alone vouched for the state (stats.covered), so the page could sign in
// between. Now the condition the page signs under is one function (host.js maySign), and it needs the second node to have, as a chain block, a
// block at which a proof showed the very lane tip the state reflects, asked in the same check (covered.confirmed).
{
  const { createLaneCheck } = await import('../src/chain/lanefeed.js');
  const H = await import('../src/browser/host.js');
  const Z = '00'.repeat(32);
  const mh = (parent, daa) => {
    for (let nonce = 0n; nonce < 5000n; nonce++) {
      const f = { version: 1, parentsByLevel: [[parent]], hashMerkleRoot: Z, acceptedIdMerkleRoot: Z, utxoCommitment: Z, timestamp: 1700000000000n, bits: 0x207fffff, nonce, daaScore: daa, blueWork: '00', blueScore: daa, pruningPoint: Z };
      const Hd = new k.Header(f), [w] = new k.PoW(Hd).checkWork(nonce);
      if (w) return { hash: Hd.finalize(), header: { ...f, timestamp: '1700000000000', nonce: String(nonce), daaScore: String(daa), blueScore: String(daa) } };
    }
    throw new Error('could not mine a test header');
  };
  const P = mh(Z, 9000n), T1 = mh(P.hash, 9010n), T2 = mh(P.hash, 9020n), S = mh(P.hash, 9030n);   // S: node 1's private block; T1, T2 honest
  const honestLane = { active: true, tip: 'aa'.repeat(32), blueScore: 4000n }, forgedLane = { active: true, tip: 'bb'.repeat(32), blueScore: 5000n };
  const nodeOf = (known, sinkOf) => { const by = new Map(known.map(h => [h.hash, h]));
    return { getSink: async () => ({ sink: sinkOf() }), getBlockDagInfo: async () => ({ virtualDaaScore: '9030', pruningPointHash: P.hash }), getSeqCommitLaneProof: async () => ({}),
      getBlock: async ({ hash }) => { const h = by.get(hash); if (!h) throw new Error('cannot find header ' + hash); return { block: { header: h.header, verboseData: { selectedParentHash: P.hash, isChainBlock: true } } }; } }; };
  const run = async witnessHasS => {
    let sink = T1.hash, mine = { tip: honestLane.tip, blue: '4000' };
    const node = nodeOf([P, T1, T2, S], () => sink), witness = nodeOf(witnessHasS ? [P, T1, T2, S] : [P, T1, T2], () => T2.hash);
    const lies = [], lc = createLaneCheck({ kaspa: k, rpc: node, witness, laneKey, current: () => null, latest: () => mine, floor: null, onLie: w => lies.push(w),
      verifyProof: (_k, { blockHash }) => (blockHash === S.hash ? forgedLane : honestLane) });
    const appAt = () => ({ halted: lies.length > 0, checked: lc.stats.proofs > 0, crossChecked: lc.stats.witness.checked > 0, chainHold: null, historyHold: null, laneCheck: lc.stats, shownTip: mine.tip });
    // the old condition (host.js before this fix: signable = no halt, a covering check of the state shown, under single-node mode's crossChecked)
    const may = H.maySign || (a => !a.halted && a.crossChecked && !!a.laneCheck.covered && a.laneCheck.covered.tip === a.shownTip);
    await lc.check(); sink = T2.hash; await lc.check();                // honest checks: the second node confirms the first node's chain
    const before = may(appAt());
    sink = S.hash; mine = { tip: forgedLane.tip, blue: '5000' };      // check N: the first node's tip is its private block; the feed sends its lane entry
    await lc.check();
    return { before, atN: may(appAt()), lies, why: H.signingHold ? H.signingHold(appAt()) : '' };
  };
  const attack = await run(false);
  ok(attack.before === true && attack.atN === false && !attack.lies.length && /second node has not yet confirmed/.test(attack.why || ''),
    'THE FIX (signing predicate): a private block the first node proves at check N, before the second node is asked about it at N+1, is not signed on (before: the clean check N alone let the page sign until N+1)');
  const control = await run(true);
  ok(control.atN === true, 'control: the same block, one the second node has as a chain block, is signed on at check N');
  // the predicate's other conditions, one at a time
  const base = { halted: false, checked: true, crossChecked: true, chainHold: null, historyHold: null, shownTip: 't', laneCheck: { covered: { tip: 't', confirmed: 'h' }, fresh: { at: 1000 } }, now: 2000 };
  const holds = [{ halted: true }, { checked: false }, { crossChecked: false }, { historyHold: 'old stretch' }, { chainHold: 'not verified' }, { laneCheck: { ...base.laneCheck, stalled: true } },
    { laneCheck: { ...base.laneCheck, clockHold: 'late' } }, { shownTip: 'u' }, { laneCheck: { ...base.laneCheck, covered: { tip: 't', confirmed: null } } }, { fresh: true, now: 99999 }];
  ok(H.maySign && H.maySign(base) && H.maySign({ ...base, fresh: true }) && holds.every(h => !H.maySign({ ...base, ...h })),
    'maySign: every condition holds signing on its own (a halt, no check yet, no second node, unproven history, the work check, a stalled chain, the clock, another state, an unconfirmed block, a stale fresh check)');
}

// ---- WHO SAYS A BLOCK IS PRUNED (thirteenth review). A stretch's last block that no node can prove is "never on the chain" (the app halts) if it is
// settled and still kept by every node, and "too old to prove" (its orders marked unproven) otherwise. Before, only the first node's own pruning point
// said what is kept, so a lying first node naming a recent block as its pruning point relabelled a made-up recent stretch as merely unproven.
{
  const { createLaneCheck, PRUNE_MARGIN_DAA } = await import('../src/chain/lanefeed.js');
  const { PRUNING_DEPTH_DAA = 1080000n } = await import('../src/chain/lanefeed.js');
  const Z = '00'.repeat(32);
  const mh = (parent, daa) => {
    for (let nonce = 0n; nonce < 5000n; nonce++) {
      const f = { version: 1, parentsByLevel: [[parent]], hashMerkleRoot: Z, acceptedIdMerkleRoot: Z, utxoCommitment: Z, timestamp: 1700000000000n, bits: 0x207fffff, nonce, daaScore: daa, blueWork: '00', blueScore: daa, pruningPoint: Z };
      const H = new k.Header(f), [w] = new k.PoW(H).checkWork(nonce);
      if (w) return { hash: H.finalize(), header: { ...f, timestamp: '1700000000000', nonce: String(nonce), daaScore: String(daa), blueScore: String(daa) } };
    }
    throw new Error('could not mine a test header');
  };
  const D = PRUNING_DEPTH_DAA + PRUNE_MARGIN_DAA + 50000n;
  const PP = mh(Z, 100n), P = mh(PP.hash, D - 10n), T = mh(P.hash, D + 20n);
  const nodeOf = pruningPoint => { const by = new Map([PP, P, T].map(h => [h.hash, h]));
    return { getSink: async () => ({ sink: T.hash }), getBlockDagInfo: async () => ({ virtualDaaScore: String(D + 20n), pruningPointHash: pruningPoint.hash }), getSeqCommitLaneProof: async () => ({}),
      getBlock: async ({ hash }) => { const h = by.get(hash); if (!h) throw new Error('cannot find header ' + hash); return { block: { header: h.header, verboseData: { selectedParentHash: h === PP ? Z : P.hash, isChainBlock: true } } }; } }; };
  const judge = async (node, daa) => {
    const lies = [];
    const lc = createLaneCheck({ kaspa: k, rpc: node, witness: null, laneKey, current: () => null, latest: () => null, floor: null, onLie: w => lies.push(w), verifyProof: () => ({ active: false }) });
    await lc.check();
    const h = await lc.checkStretches([{ firstTick: 0, last: { hash: 'ab'.repeat(32), daa: String(daa), lane: null } }]);
    return { h, lies };
  };
  const liar = await judge(nodeOf(P), D - 5000n);                     // a made-up stretch ending 5,000 blocks (8 minutes) ago; the node names P as its pruning point
  ok(liar.h.bad === 1 && liar.h.gone === 0 && liar.lies.length === 1,
    'THE FIX: a made-up stretch ending minutes ago is never on the chain (a halt), even when the first node names a recent block as its pruning point (before: "too old to prove", marked unproven)');
  const old = await judge(nodeOf(PP), 1000n);                         // a stretch older than the pruning depth, with an honest pruning point
  ok(old.h.gone === 1 && old.h.bad === 0 && !old.lies.length, 'control: a stretch older than nodes keep is still "too old to prove", not a lie');
}

// ---- EVERY STRETCH ACCOUNTED FOR (sixteenth review). Stretches at hours 0, 14 and 28 of a lane, with 13-hour quiet spells (longer than the finality
// depth): a feed that leaves out the middle one serves two stretches, each of which proves at its own last block. Before, nothing more was asked. Now
// the quiet spell before a stretch the replay did not read from a node is read from the node (its chain blocks, and the lane proved at blocks no more
// than the finality depth apart), and the left-out stretch shows in the proof at the next such block.
{
  const LF = await import('../src/chain/lanefeed.js'), H = await import('../src/browser/host.js');
  const Z = '00'.repeat(32);
  const mh = (parent, daa) => {
    for (let nonce = 0n; nonce < 5000n; nonce++) {
      const f = { version: 1, parentsByLevel: [[parent]], hashMerkleRoot: Z, acceptedIdMerkleRoot: Z, utxoCommitment: Z, timestamp: 1700000000000n, bits: 0x207fffff, nonce, daaScore: daa, blueWork: '00', blueScore: daa, pruningPoint: Z };
      const Hd = new k.Header(f), [w] = new k.PoW(Hd).checkWork(nonce);
      if (w) return { hash: Hd.finalize(), daa, header: { ...f, timestamp: '1700000000000', nonce: String(nonce), daaScore: String(daa), blueScore: String(daa) } };
    }
    throw new Error('could not mine a test header');
  };
  const D = BigInt(F), B0 = 1000n;
  // the chain: S0 (the first stretch's last block), Q1, the left-out stretch's block M, Q2, Q3, then the third stretch's first (and last) block S2
  const PP = mh(Z, 100n), S0 = mh(PP.hash, B0), Q1 = mh(S0.hash, B0 + D), M = mh(Q1.hash, B0 + D + 100n), Q2 = mh(M.hash, B0 + D + 100n + D / 2n), Q3 = mh(Q2.hash, B0 + 2n * D + 150n), S2 = mh(Q3.hash, B0 + 2n * D + 300n);
  const chain = [PP, S0, Q1, M, Q2, Q3, S2], parentOf = new Map(chain.map((b, i) => [b.hash, i ? chain[i - 1].hash : Z]));
  const t0 = hex(70), tM = hex(71), t2 = hex(72);
  // the real lane at each chain block: last moved at S0, then at M (when the chain has it), then at S2
  const laneAt = (hash, withM) => {
    const x = chain.find(b => b.hash === hash), moves = [[S0, t0], ...(withM ? [[M, tM]] : []), [S2, t2]].filter(([b]) => b.daa <= x.daa);
    const last = moves[moves.length - 1];
    return !last || last[0].daa + D < x.daa ? { active: false } : { active: true, tip: last[1], blueScore: last[0].daa };
  };
  const nodeOf = ({ pruned = false } = {}) => ({
    getSink: async () => ({ sink: S2.hash }), getBlockDagInfo: async () => ({ virtualDaaScore: String(S2.daa), pruningPointHash: PP.hash }), getSeqCommitLaneProof: async () => ({}),
    getBlock: async ({ hash }) => { const b = chain.find(x => x.hash === hash); if (!b) throw new Error('cannot find header ' + hash); return { block: { header: b.header, verboseData: { selectedParentHash: parentOf.get(hash), isChainBlock: true } } }; },
    getVirtualChainFromBlock: async ({ startHash }) => { if (pruned) throw new Error('cannot find header ' + startHash); const i = chain.findIndex(b => b.hash === startHash); return { removedChainBlockHashes: [], addedChainBlockHashes: chain.slice(i + 1).map(b => b.hash) }; },
  });
  const served = [
    { firstTick: 0, first: { hash: S0.hash, daa: String(S0.daa), blue: String(S0.daa) }, from: 'start', prev: { hash: PP.hash, daa: '100', lane: null }, last: { hash: S0.hash, daa: String(S0.daa), lane: { tip: t0, blue: String(S0.daa) } } },
    { firstTick: 9, first: { hash: S2.hash, daa: String(S2.daa), blue: String(S2.daa) }, from: null, prev: { hash: S0.hash, daa: String(S0.daa), lane: { tip: t0, blue: String(S0.daa) } }, last: { hash: S2.hash, daa: String(S2.daa), lane: { tip: t2, blue: String(S2.daa) } } },
  ];
  const judge = async (withM, opts) => {
    const lies = [];
    const lc = LF.createLaneCheck({ kaspa: k, rpc: nodeOf(opts), laneKey, current: () => null, latest: () => null, floor: null, onLie: (w, who) => lies.push([w, who]), verifyProof: (_k, { blockHash }) => laneAt(blockHash, withM) });
    const h = await lc.checkStretches(served.map(s => ({ ...s })));
    return { h, lies };
  };
  const attack = await judge(true);
  ok(attack.h.proven === 2 && attack.lies.length === 1 && attack.lies[0][1] === 'feed' && /a stretch was left out/.test(attack.lies[0][0]) && (attack.h.gaps || [])[1] === 'bad',
    'THE FIX (every stretch accounted for): a feed that leaves out a stretch between two it serves is caught: each served stretch proves at its own end, and the lane proved inside the quiet spell shows the one left out (fails on the old code: nothing was asked)');
  const honest = await judge(false);
  ok(!honest.lies.length && honest.h.gaps.join() === 'start,proven' && honest.h.gapsUnproven === 0 && honest.h.provenFrom === 0 && H.historyHold({ lane: {} }, honest.h) === null,
    'control: with no stretch left out the quiet spell is proven (one proof within the finality depth of each point), and nothing holds signing');
  const old = await judge(true, { pruned: true });
  ok(!old.lies.length && old.h.gaps[1] === 'gone' && old.h.gapsUnproven === 1 && old.h.provenFrom === 9 && /could be missing/.test(H.historyHold({ lane: {} }, old.h) || ''),
    'a quiet spell the node can no longer list (pruned) is unproven, not a lie: signing is held on it as on an unproven stretch (unless the record tolerates it)');
  // the replay says how each quiet spell is known: within the finality depth of the start, read from a node's full data, or only the source's word
  let ansF = [{ chainBlockAcceptedTransactions: blocks, removedChainBlockHashes: [] }];
  const rF = createLaneReplay({ rpc: { async getVirtualChainFromBlockV2() { return ansF.shift() || { chainBlockAcceptedTransactions: [], removedChainBlockHashes: [] }; } }, startHash: hex(999), startDaa: '900', lane: { subnetworkId: sub, start: null, kaspa: k } });
  await rF.catchUp();
  const sF = rF.stretches;
  ok(sF.length === 2 && sF[0].from === 'start' && sF[1].from === null && sF[1].prev.hash === hex(1002) && sF[1].first.hash === hex(1003),
    'the replay marks the first stretch as continuing from the start and the next, served by a feed, as resting on its quiet spell being read');
  {
    let ans = [{ chainBlockAcceptedTransactions: [block(1, 1000), block(2, 1010)], removedChainBlockHashes: [] }];
    const quietNode = (n, blue) => ({ chainBlockHeader: { hash: hex(5000 + n), daaScore: String(blue + 5), blueScore: String(blue), timestamp: '1700000000000', acceptedIdMerkleRoot: hex(600 + n) }, acceptedTransactions: [] });
    const laneNode = (n, blue) => ({ ...quietNode(n, blue), acceptedTransactions: [{ version: 1, subnetworkId: sub, inputs: [], outputs: [], payload: '', verboseData: { transactionId: hex(3000 + n) } }] });
    const r = createLaneReplay({ rpc: { async getVirtualChainFromBlockV2() { return ans.shift() || { chainBlockAcceptedTransactions: [], removedChainBlockHashes: [] }; },
      async getBlock() { return { block: { header: { timestamp: '1700000000000', acceptedIdMerkleRoot: hex(9) } } }; } }, startHash: hex(999), startDaa: '900', lane: { subnetworkId: sub, start: null, kaspa: k } });
    await r.catchUp();
    ans = [{ chainBlockAcceptedTransactions: [quietNode(1, 1100), quietNode(2, 1010 + F), laneNode(3, 1010 + quietGap)], removedChainBlockHashes: [] }];
    await r.catchUp();
    ok(r.stretches.length === 2 && r.stretches[1].from === 'node', '...and a stretch whose quiet spell the replay read from a node\'s full data (every chain block of it) needs no more');
  }
}

// ---- a second node must confirm the first node's chain before anything is signed (src/browser/host.js createCrossCheck, used for Kasia)
{
  const { createCrossCheck } = await import('../src/browser/host.js');
  let sinks = ['a1', 'a2', 'a3', 'a4', 'a5', 'a6'];
  const rpc1 = { getSink: async () => ({ sink: sinks.shift() }) };
  const knows = set => ({ getBlock: async ({ hash }) => { if (!set.has(hash)) throw new Error('cannot find header'); return { block: { header: {}, verboseData: {} } }; } });
  let w = knows(new Set(['a1', 'a2']));
  const xc = createCrossCheck({ rpc: rpc1, witness: () => w });
  await xc.check();
  ok(!xc.ok, 'not cross-checked before the second node has confirmed a tip of the first');
  await xc.check();
  ok(xc.ok && xc.stats.confirmed === 1, 'cross-checked once the second node knows the first node\'s tip of the round before');
  await xc.check(); await xc.check(); await xc.check();
  ok(xc.ok && xc.stats.confirmed === 2 && xc.stats.missed === 2, '...and still after one or two misses (a block can be seconds from reaching it)');
  await xc.check();
  ok(!xc.ok, 'no longer after three misses in a row (a branch the second node never saw): signing stops again');
  w = null;
  ok(!xc.ok, 'and never without a second node');
}

// ---- A REAL PROOF, VERIFIED BY THE SHIPPED SDK (twenty-fourth review: the SDK is now built from PR 1178's public head, ac49c50, which takes
// seqCommit from the caller and no blockHash). test/fixtures/lane-proof-tn10.json: a released testnet-10 node's getSeqCommitLaneProof for the
// canvas lane at a chain block (the lane quiet there, so a proof of absence), with that block's header and its selected parent's.
{
  const LF = await import('../src/chain/lanefeed.js'), H = await import('../src/chain/headers.js');
  const fx = JSON.parse(fs.readFileSync(path.join(ROOT, 'test/fixtures/lane-proof-tn10.json'), 'utf8'));
  const hdrOk = H.verifyHeader(k, fx.header, fx.blockHash, fx.header.parentsByLevel[0].includes(fx.parentHeader.hash) ? fx.parentHeader.hash : null);
  const args = over => ({ proof: fx.proof, laneKey: fx.laneKey, blockHash: fx.blockHash, header: fx.header, parentHeader: fx.parentHeader, ...over });
  const good = (() => { try { return LF.checkProof(k, args({})); } catch (e) { return { err: e.message }; } })();
  ok(hdrOk.ok && laneKeyOf(k, fx.subnetworkId) === fx.laneKey && good && good.active === false && !good.err,
    'THE SDK (ac49c50 build): a real testnet-10 lane proof verifies against the seq commit of the header this page verified (' + JSON.stringify(good) + ')');
  const other = '11'.repeat(32);
  ok(!!throws(() => LF.checkProof(k, args({ header: { ...fx.header, acceptedIdMerkleRoot: other } })))
    && !!throws(() => LF.checkProof(k, args({ parentHeader: { ...fx.parentHeader, acceptedIdMerkleRoot: other } })))
    && !!throws(() => LF.checkProof(k, args({ proof: { ...fx.proof, inactivityShortcut: other } }))),
    '...and fails against another seq commit, another parent commitment, or a changed proof');
  ok(/needs the verified header/.test(throws(() => LF.checkProof(k, args({ header: { ...fx.header, acceptedIdMerkleRoot: undefined } }))) || ''),
    '...and the page never calls it without a seq commit from a header it verified');
}

// ---- A REAL PROOF WITH THE LANE ACTIVE, AS AN ARCHIVE STORES IT (5 Dec: the canvas archive failed on every run from 3 Dec with "invalid type:
// string, expected u64"). test/fixtures/lane-proof-active-tn10.json: a testnet-10 node's proof at a canvas lane block, passed through JSON exactly as
// tools/archive-github.mjs writes it, so its lane entry's blueScore is decimal text. The only earlier real proof was one of absence (no entry, no
// number), which is why no test saw this.
{
  const LF = await import('../src/chain/lanefeed.js'), H = await import('../src/chain/headers.js');
  const fx = JSON.parse(fs.readFileSync(path.join(ROOT, 'test/fixtures/lane-proof-active-tn10.json'), 'utf8'));
  const hdrOk = H.verifyHeader(k, fx.header, fx.blockHash, fx.parentHeader.hash);
  const args = over => ({ proof: fx.proof, laneKey: fx.laneKey, blockHash: fx.blockHash, header: fx.header, parentHeader: fx.parentHeader, ...over });
  const got = (() => { try { return LF.checkProof(k, args({})); } catch (e) { return { err: e.message }; } })();
  ok(hdrOk.ok && typeof fx.proof.lane.blueScore === 'string' && got.active === true && got.blueScore === BigInt(fx.blueScore) && /^[0-9a-f]{64}$/.test(got.tip),
    'AN ARCHIVED PROOF: a real proof with the lane active, its blueScore stored as text, verifies (' + JSON.stringify(got, (_, v) => typeof v === 'bigint' ? String(v) : v) + ')');
  const asNumber = { ...fx.proof, lane: { ...fx.proof.lane, blueScore: Number(fx.proof.lane.blueScore) } };
  ok((() => { try { return LF.checkProof(k, args({ proof: asNumber })).active === true; } catch { return false; } })(), '...and with it as a plain number');
  const later = { ...fx.proof, lane: { ...fx.proof.lane, blueScore: String(BigInt(fx.proof.lane.blueScore) + 1n) } };
  ok(!!throws(() => LF.checkProof(k, args({ proof: later }))) && !!throws(() => LF.checkProof(k, args({ proof: { ...fx.proof, lane: { ...fx.proof.lane, blueScore: '1e9' } } }))),
    '...and a changed blueScore, or one that is not a whole number, is still refused');
}

console.log(fails ? fails + ' FAILED' : 'all lane checks passed');
process.exit(fails ? 1 : 0);
