// A world's orders in a Kaspa lane of its own (KIP-21), and a feed that serves only that lane, checked so the feed cannot drop, add, change or reorder one.
//
// Kaspa keeps, for each lane (subnetwork id), a running tip in every chain block's header commitment (accepted_id_merkle_root = seq_commit):
//   tip(B) = H(tip before B, lane key, digest of the lane's transactions B accepted (id, version, position), B's context)
// so a page that knows a trusted tip at some block, and is handed every later block where the lane moved with its transactions, can rebuild the tip
// itself and compare it with a node's lane proof at a later block, checked against a header the page verified (src/chain/headers.js). A feed that
// left out a block, a transaction, or changed one, ends on a different tip. A lying node cannot help it: the proof is checked against the header.
//
// A LANE WORLD (game config `lane: { subnetworkId, start }`) counts only orders sent as version-1 transactions in its lane whose first input spends a
// plain pay-to-public-key coin, and takes the luck of its ticks from the lane tip (not from the newest chain block's hash). Both rules make a page that
// reads the whole chain and a page that reads only the lane compute exactly the same world. The lane tip lives in the world itself (`world.lane`:
// { tip, blue }), so a snapshot carries it.
//
// The SDK functions used here (verifySeqCommitLaneProof, seqCommitLaneTipNext, seqCommitLaneKey) are in our own build of Kaspa's SDK until Kaspa
// ships them (rusty-kaspa pull request 1178).
//
// A feed block: { hash, blueScore, daaScore, parentTimestamp, parentSeqCommit, txs: [{ transactionId, version, mergeIndex, payload }] }, in chain order,
// only blocks that accepted transactions of the lane. `parentTimestamp` is the selected parent's header timestamp (the lane tip's context uses it).
// A block may also carry `end`: { header, parentHash, parentHeader, proof }, its own header, its selected parent's and the lane proof there (as a lane
// archive item ends: lanearchive.js); a feed that sends them is not dropped on the nodes' word alone (feedConflict).
import { checkInput, plainSigOf } from './sigcheck.js';
import { verifyHeader, EASY_FACTOR } from './headers.js';
import { minedProblem } from './txproof.js';
import { referenceTarget } from './reference.js';
import { readerOrder } from '../lane/readerrules.js';
// a lane archive's JSON tags for big numbers and bytes ({ $n }, { $b: hex }: lanearchive.js fromPlain), undone, for an `end` an archive passes on
const unplain = v => (Array.isArray(v) ? v.map(unplain) : v && typeof v === 'object' ? (typeof v.$n === 'string' && Object.keys(v).length === 1 ? BigInt(v.$n)
  : typeof v.$b === 'string' && Object.keys(v).length === 1 ? Uint8Array.from(v.$b.match(/../g) || [], h => parseInt(h, 16)) : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, unplain(x)]))) : v);
const seedOf = blockHash => (typeof blockHash === 'string' && /^[0-9a-f]{8}/.test(blockHash) ? parseInt(blockHash.slice(0, 8), 16) : 0);   // luck from a block hash

/** Kaspa's finality depth in blocks (testnet-10 and mainnet at 10 blocks a second): a lane entry older than this has expired. */
export const LANE_FINALITY_DEPTH = 432000;
/** The compute budget of a lane order's input: 11 units = 1,100 grams, one signature check (1,000) and its bytes. */
export const LANE_BUDGET = 11;

/** The lane key of a subnetwork id (40 hex characters). */
export const laneKeyOf = (kaspa, subnetworkId) => kaspa.seqCommitLaneKey(subnetworkId);

/** Is this transaction (as a node sends it) one of the lane's? Version 1 or later, in the lane's subnetwork. */
export const isLaneTx = (t, subnetworkId) => Number(t.version) >= 1 && String(t.subnetworkId || '').toLowerCase() === subnetworkId;

const P2PK = /^0000(20[0-9a-f]{64}ac)$/;
const P2PK_ECDSA = /^0000(21[0-9a-f]{66}ab)$/;
/**
 * A transaction's id, worked out from its contents (as a node sends them). Kaspa's id covers everything but the signature scripts: version, inputs'
 * outpoints and sequences, outputs, lock time, subnetwork, gas and payload. So it proves WHAT a transaction says and which coins it spends, but not
 * the signatures (paper section 13).
 */
export function txIdOf(kaspa, t) {
  return new kaspa.Transaction({
    version: Number(t.version), lockTime: BigInt(t.lockTime || 0), subnetworkId: t.subnetworkId, gas: BigInt(t.gas || 0), payload: t.payload || '',
    inputs: t.inputs.map(i => ({ previousOutpoint: i.previousOutpoint, signatureScript: i.signatureScript || '', sequence: BigInt(i.sequence || 0), sigOpCount: Number(i.sigOpCount || 0), computeBudget: Number(i.computeBudget || 0) })),
    outputs: t.outputs.map(o => ({ value: BigInt(o.value), scriptPublicKey: o.scriptPublicKey, ...(o.covenant ? { covenant: o.covenant } : {}) })),
  }).id;
}
/**
 * The coin an input spends, read from the full PREVIOUS transaction (`prev`, as a node sends a transaction), which made it: { spk, amount } (spk as
 * "vvvv" + script hex), or throws why not. Kaspa's id covers each output's value and script (rusty-kaspa consensus/core/src/hashing/tx.rs write_output,
 * for both id versions: id_v0 and id_v1's rest digest), and the UTXO set keys every coin by its maker's id and index (consensus/core/src/utxo/utxo_diff.rs
 * add_transaction). So a transaction that hashes to the outpoint's id holds, at the outpoint's index, the coin's real script and amount: what the
 * spender's signature hash commits to (sigcheck.js). Signature scripts are left out of the id, so the previous transaction's own signatures do not matter.
 */
export function coinFromPrev(kaspa, prev, outpoint) {
  if (!prev || typeof prev !== 'object' || !Array.isArray(prev.inputs) || !Array.isArray(prev.outputs)) throw new Error('a malformed previous transaction');
  let id = null; try { id = txIdOf(kaspa, prev); } catch { /* below */ }
  if (!id) throw new Error('a previous transaction that cannot be read');
  if (id !== String(outpoint && outpoint.transactionId || '').toLowerCase()) throw new Error('a previous transaction that does not hash to the id the input names');
  const i = Number(outpoint.index), o = Number.isInteger(i) && i >= 0 ? prev.outputs[i] : undefined;
  if (!o) throw new Error('a previous transaction with no output ' + outpoint.index);
  return { spk: spkHexOf(o.scriptPublicKey), amount: String(o.value) };
}
/** A plain single-key coin, Schnorr or ECDSA: the coins whose signature this page can check itself (sigcheck.js checkInput). */
export const isPlainCoin = spk => typeof spk === 'string' && (P2PK.test(spk.toLowerCase()) || P2PK_ECDSA.test(spk.toLowerCase()));
/** A signature script that is one signature with SIGHASH_ALL, pushed the usual way: how wallets spend a plain coin (every other way consensus accepts:
 *  sigcheck.js plainSigOf, which the checks below use). */
export const PLAIN_SIG = /^41[0-9a-fA-F]{128}01$/;
/** Is this signature script one signature push, of any hash type, however pushed: how a plain single-key coin is spent? */
export const signedLikePlain = sc => !!plainSigOf(sc);
/** A script public key as the node sends it ("0000" + script hex): is it a plain pay-to-public-key script? */
export const isP2pk = spk => typeof spk === 'string' && P2PK.test(spk.toLowerCase());

/** The sender of a lane world's order: the address of the coin its first input spends, if that coin is a plain pay-to-public-key one; else null. */
export function laneSenderOf(t) {
  const e = t.inputs && t.inputs[0] && t.inputs[0].verboseData && t.inputs[0].verboseData.utxoEntry;
  if (!e || !isPlainCoin(typeof e.scriptPublicKey === 'string' ? e.scriptPublicKey : spkHexOf(e.scriptPublicKey))) return null;
  return (e.verboseData && e.verboseData.scriptPublicKeyAddress) || null;
}

/** The luck a lane world's ticks roll from: the lane tip (0 before the lane's first transaction). */
export const laneSeed = world => (world.lane && world.lane.tip ? seedOf(world.lane.tip) : 0);

/** A chain block header's part a lane tip needs from it when it is the next block's selected parent: { ts, sc }. */
export const hdrOf = h => ({ ts: String(h.timestamp), sc: String(h.acceptedIdMerkleRoot) });

/**
 * The lane context of a chain block as a node sends it at the "Full" data level (`cb`: { chainBlockHeader, acceptedTransactions }), or null when it accepted
 * none of the lane's transactions. `prev` is the previous chain block's hdrOf (the selected parent: along the chain, the block before).
 * A transaction's position is its index among ALL the transactions the block accepted (consensus counts them all).
 */
export function laneCtxOfFull(cb, subnetworkId, prev) {
  const txs = [];
  cb.acceptedTransactions.forEach((t, i) => { if (isLaneTx(t, subnetworkId)) txs.push({ transactionId: t.verboseData.transactionId, version: Number(t.version), mergeIndex: i }); });
  if (!txs.length) return null;
  if (!prev) throw new Error('lane: the previous chain block\'s header is not known');
  const h = cb.chainBlockHeader;
  return { blueScore: String(h.blueScore), daaScore: String(h.daaScore), parentTimestamp: prev.ts, parentSeqCommit: prev.sc, txs };
}

/** The lane state after one block: `cur` ({ tip, blue } or null), the block's context `ctx` (laneCtxOfFull's shape). Returns { tip, blue }. */
export function laneNext(kaspa, laneKey, cur, ctx, finalityDepth = LANE_FINALITY_DEPTH) {
  const blue = BigInt(ctx.blueScore);
  const live = cur && BigInt(cur.blue) >= blue - BigInt(finalityDepth);
  const tip = kaspa.seqCommitLaneTipNext({
    parentRef: live ? cur.tip : ctx.parentSeqCommit, laneKey,
    transactions: ctx.txs.map(t => ({ transactionId: t.transactionId, version: Number(t.version), mergeIndex: Number(t.mergeIndex) })),
    timestamp: BigInt(ctx.parentTimestamp), daaScore: BigInt(ctx.daaScore), blueScore: blue,
  });
  return { tip, blue: String(blue) };
}

/**
 * A proof as the SDK takes it. A proof that went through JSON (an archive item, a saved copy) carries its lane entry's blueScore as decimal text,
 * and the SDK refuses text where it wants a u64 ("invalid type: string, expected u64"): the canvas archive failed on every run from 3 Dec until this.
 * Anything else that is not a whole number is left as it is, for the SDK to refuse.
 */
export function sdkProof(proof) {
  const l = proof && proof.lane;
  if (!l || typeof l !== 'object' || typeof l.blueScore === 'bigint') return proof;
  const s = typeof l.blueScore === 'number' && Number.isSafeInteger(l.blueScore) ? String(l.blueScore) : l.blueScore;
  return typeof s === 'string' && /^[0-9]{1,20}$/.test(s) ? { ...proof, lane: { ...l, blueScore: BigInt(s) } } : proof;
}

/**
 * Checks a lane proof against a verified header. Returns { active, tip, blueScore } or throws.
 * `blockHash` is the block the proof was asked for, and `header` that block's header as this page verified it (its hash and proof of work: headers.js);
 * `header` needs acceptedIdMerkleRoot. `parentHeader` (optional) is the selected parent's, to check the proof's parent link too.
 * The SDK (rusty-kaspa PR 1178 at ac49c50, the PR's public head; docs/sdk-build.md) verifies the proof against `seqCommit`, which comes from the
 * caller and never from the proof: here, the acceptedIdMerkleRoot of `header`, which this page verified as `blockHash`'s (headers.js). Nothing
 * the node sends with the proof is trusted for it. (Until the twenty-fourth review the page shipped a build of 00db3af, which also took
 * `blockHash` and checked a header the node could send; no public node sends one, so every check already rested on `seqCommit`.)
 * Works with both SDK shapes: the newer returns the lane entry or undefined, the older { active, lane }.
 */
export function checkProof(kaspa, { proof, laneKey, blockHash, header, parentHeader }) {
  if (!blockHash) throw new Error('checkProof needs the hash of the block the proof is for');
  if (!header || !header.acceptedIdMerkleRoot) throw new Error('checkProof needs the verified header of the block the proof is for');
  const v = kaspa.verifySeqCommitLaneProof({ proof: sdkProof(proof), laneKey, seqCommit: header.acceptedIdMerkleRoot, ...(parentHeader ? { parentSeqCommit: parentHeader.acceptedIdMerkleRoot } : {}) });
  const entry = v && typeof v === 'object' && 'active' in v ? (v.active ? v.lane : null) : (v || null);
  return entry ? { active: true, tip: entry.tip, blueScore: BigInt(entry.blueScore) } : { active: false };
}

/**
 * Rebuilds the lane tip over the feed's blocks, starting from a trusted tip `start` ({ tip, blueScore } from a checked proof, or null for a lane with
 * no entry yet). `finalityDepth` is the network's finality depth in blocks: an entry older than that has expired, and the next block anchors on its
 * parent's seq_commit instead (as consensus does). Returns { tip, blueScore } after the last block.
 */
export function rebuildTip(kaspa, { laneKey, start, blocks, finalityDepth }) {
  let cur = start ? { tip: start.tip, blue: String(start.blueScore) } : null;
  let lastBlue = -1n;
  for (const b of blocks) {
    const blue = BigInt(b.blueScore);
    if (blue <= lastBlue) throw new Error('feed blocks out of order at ' + b.hash);
    lastBlue = blue;
    if (!b.txs.length) throw new Error('feed block ' + b.hash + ' has no transactions of the lane');
    cur = laneNext(kaspa, laneKey, cur, b, finalityDepth);
  }
  return cur && { tip: cur.tip, blueScore: BigInt(cur.blue) };
}

/**
 * The whole check: the feed's blocks, rebuilt from the trusted start, must end exactly on the tip a verified proof shows at `end` (a chain block at
 * or after the feed's last block). Returns true or throws with the reason. A proof whose lane entry is newer than the feed's last block means the
 * feed left out later activity; an older one means the feed made some up.
 */
export function checkFeed(kaspa, { laneKey, start, blocks, finalityDepth, endProof, endHash, endHeader, endParentHeader }) {
  const end = checkProof(kaspa, { proof: endProof, laneKey, blockHash: endHash, header: endHeader, parentHeader: endParentHeader });
  const rebuilt = rebuildTip(kaspa, { laneKey, start, blocks, finalityDepth });
  return sameLane(end, rebuilt && { tip: rebuilt.tip, blue: String(rebuilt.blueScore) }, blocks.length > 0);
}

/** Has a lane entry last moved at blue score `laneBlue` expired by blue score `atBlue` (quiet for longer than the finality depth)? */
export const laneExpired = (laneBlue, atBlue, finalityDepth = LANE_FINALITY_DEPTH) => BigInt(laneBlue) + BigInt(finalityDepth) < BigInt(atBlue);

/**
 * Does a checked proof (`end`) agree with a lane state the page rebuilt (`lane`: { tip, blue } or null)? True or throws with the reason.
 * `atBlue`: the blue score of the block the proof is for. A lane quiet for longer than the finality depth drops out of Kaspa's active set, so a proof
 * there shows no entry: that is the right answer, not a lie (and if the node still shows the entry, it must be the same one).
 */
export function sameLane(end, lane, sawActivity = !!lane, atBlue = null) {
  if (!end.active) {
    if (sawActivity && !(lane && atBlue !== null && laneExpired(lane.blue, atBlue))) throw new Error('the feed shows activity, but the lane has no entry at the end block');
    return true;
  }
  if (!lane) throw new Error('the lane moved, but the feed shows nothing');
  if (BigInt(lane.blue) !== end.blueScore) throw new Error(`the lane last moved at blue score ${end.blueScore}, the feed's last block is at ${lane.blue}`);
  if (lane.tip !== end.tip) throw new Error('the transactions in the feed do not hash to the lane tip in the proof');
  return true;
}

/**
 * The page's watch on its lane. Every `every` ms:
 *   1. it takes a block it has played (`current()` -> { hash, lane }: the block and the lane state right after it), asks its NODE for that block's header,
 *      its selected parent's header and a lane proof, verifies both headers (hash and proof of work) and the proof against them, and compares. A feed that
 *      dropped, added or changed a lane transaction is caught here (onLie);
 *   2. it asks for a proof at the chain's tip (the node's sink), checked the same way. If the lane moved there later than anything the page has played
 *      (`latest()` -> { blue }), the feed is behind or hiding orders: said after `HIDE_CHECKS` checks in a row (so a feed a few seconds behind is not
 *      called a liar). Without this, a feed that simply stopped sending would never be caught: step 1 only checks blocks the feed itself sent.
 * A block that went away in a reorganisation, or a node that does not answer, says nothing (stats.skipped).
 * onLie(why, who): who failed: 'feed' (the lane's data), 'node' (a header or proof) or 'nodes' (the two nodes disagree: either may be lying).
 * checkStretches(list): proves each stretch of the lane's history (src/lane/replay.js `stretches`) at its last block, once (see there).
 */
const HIDE_CHECKS = 3;
/** How far (in blue score, about blocks) the node's tip may trail a second node's before it counts as behind: about a minute. */
export const NODE_LAG_MAX = 600n;
/** A block this much newer (in DAA score, about an hour) than a node's pruning point is one every node must still have. */
export const PRUNE_MARGIN_DAA = 36000n;
/**
 * WHO SAYS A BLOCK IS PRUNED (thirteenth review, 1 Dec 2026). Kaspa keeps every block whose blue score is within its pruning depth of the tip: 30 hours
 * of blocks, 1,080,000 at ten a second (rusty-kaspa consensus/core/src/config/constants.rs PRUNING_DURATION x BPS, bps.rs pruning_depth; the pruning
 * point is the newest pruning sample at least that deep). A block's DAA score grows at least as fast as its blue score (red blocks count toward DAA,
 * not blue), so a block younger than this by DAA score, against the tip this page VERIFIED, is one every honest synced node still keeps. Before this,
 * only the first node's word on its own pruning point said so, and a lying node naming a recent block as its pruning point turned a made-up recent
 * stretch from "never on the chain" (a halt) into "too old to prove" (unproven). Now a node's pruning point can only widen what counts as kept,
 * never narrow it, and either node's counts (a lying node naming an old one makes a halt, which it could cause anyway).
 */
export const PRUNING_DEPTH_DAA = 1080000n;
/** A block this much older (in DAA score, about a minute) than the newest verified tip has reached every node, or never existed. */
export const SETTLE_DAA = 600n;
/** Checks in a row with no proof that could be checked (about a minute) before the lane counts as uncheckable and the app halts. */
export const UNCHECKED_MAX = 6;
/** The page's clock against the chain's verified tip, in ticks (DAA_PER_TICK DAA scores each): never more than CLOCK_SLACK_TICKS (a minute) ahead. */
export const DAA_PER_TICK = 6, CLOCK_SLACK_TICKS = 100;
/**
 * THE WALL CLOCK (fifteenth review, 1 Dec 2026). Until now nothing tied a verified tip to the time: headers mined in advance, for a branch shown at any
 * later hour, passed every check but "the tip moved within a minute". Now each verified chain tip must also be (a) within FUTURE_MS + CLOCK_MARGIN_MS
 * of this page's clock, either way (Kaspa itself refuses a header more than FUTURE_MS ahead of a node's clock: rusty-kaspa consensus
 * pre_ghostdag_validation.rs, timestamp_deviation_tolerance x 1000 ms; an honest tip is seconds old), and (b) at a DAA score that fits its timestamp:
 * DAA_PER_SECOND a second since the build's shipped header, within DAA_RATE_SLACK of the time between them and never less than DAA_SLACK (measured
 * 1 Dec 2026: 10.002 a second since the shipped header on testnet-10, 9.998 and 9.996 over 39 and 35 hours on testnet-10 and mainnet). A tip outside
 * (a) holds signing (the page's own clock may be wrong); one breaking (b) is a lie, since no honest chain does. What this buys: a header is usable
 * only near the time it names, so a branch's headers cannot be mined once and shown whenever. What it does not: the attacker writes the timestamps
 * and DAA scores, so headers mined ahead for the minutes they will be shown still pass; the price of a branch is unchanged.
 */
export const FUTURE_MS = 132000, CLOCK_MARGIN_MS = 30000, DAA_PER_SECOND = 10, DAA_RATE_SLACK = 0.02, DAA_SLACK = 3000n;
/** A verified tip ({ ts: ms, daa }) against this page's clock `nowMs` and the shipped header (`ref`: { ts, daa }, or null): null, { hold: why } or { fail: why }. */
export function tipClockProblem({ ts, daa }, nowMs, ref = null) {
  const t = Number(ts), off = t - Number(nowMs), bound = FUTURE_MS + CLOCK_MARGIN_MS;
  if (ref && ref.ts !== undefined && ref.daa !== undefined) {
    const span = t - Number(ref.ts), want = BigInt(ref.daa) + BigInt(Math.round((span / 1000) * DAA_PER_SECOND)), got = BigInt(daa);
    const slack = BigInt(Math.round(Math.abs(span / 1000) * DAA_PER_SECOND * DAA_RATE_SLACK)), d = got > want ? got - want : want - got;
    if (d > (slack > DAA_SLACK ? slack : DAA_SLACK)) return { fail: 'its chain tip claims DAA score ' + got + ' at ' + new Date(t).toISOString() + ', but the chain makes ' + DAA_PER_SECOND + ' a second, so it should be near ' + want + ' (from this build\'s shipped header)' };
  }
  if (off > bound) return { hold: 'the chain tip is dated ' + Math.round(off / 1000) + ' s ahead of this device\'s clock (more than Kaspa allows): mined in advance, or this clock is wrong' };
  if (-off > bound) return { hold: 'the chain tip is dated ' + Math.round(-off / 1000) + ' s before this device\'s clock: an old tip, or this clock is wrong' };
  return null;
}
/**
 * `witness` (optional): a second node, found separately (or a function giving it, or null while it is being found). Each check it must (a) see the block just checked as a chain block, so a node showing the page
 * a branch of its own (mined with real proof of work, which the header check cannot tell apart) is caught, and (b) not be far ahead of the node, so a
 * node that stalls or holds back new blocks is caught. Both are said only after HIDE_CHECKS checks in a row (a block can be seconds from settling).
 */
/**
 * QUICK FIRST ROUNDS (3 Dec 2026). The second node confirms the first node's chain by knowing, at a round, the tip the first node showed at the round
 * before (step 3), and the block behind the state shown as a chain block (step 7b): so the first confirmation came a whole round (10 s) after the
 * first check, and the app waited that long to be signable. The rounds after start() now come QUICK_ROUNDS_MS apart (3 s: some thirty blocks,
 * time enough to reach every node, as the ten seconds were), then every `every` ms as before. Every check in a round is the same; only when the
 * first ones run changes.
 */
export const QUICK_ROUNDS_MS = [3000, 3000];
/** Signing waits while the newest verified chain tip has not moved (its DAA score) for this long: a chain that stands still is not the live one. */
export const STALL_MS = 60000;
/**
 * FRESHNESS (eleventh review, 1 Dec 2026). A clean check vouches that what the page shows is on the chain, not that it is the newest: the second node
 * may be up to NODE_LAG_MAX (about a minute) ahead of the first, and a feed that holds orders back is halted only after HIDE_CHECKS checks (about
 * 30 s), so an order can be signed on a state a minute old. For orders where that matters (a first-come name, a trade) a request may ask for a FRESH
 * state: the latest check must have ended clean within FRESH_MS, with both nodes' verified tips within FRESH_DAA of each other (about ten seconds of
 * blocks) and neither showing lane activity the page was not given. stats.fresh = { at, lag } after such a check, else null.
 */
export const FRESH_DAA = 100n, FRESH_MS = 15000;
/**
 * The lane check's reference target: THE REFERENCE of src/chain/reference.js (the easier of the two nodes' latest verified chain tips that count,
 * never easier than the build's `floor`; with a second node, a tip counts only once the other node knows it), and the floor alone while no tip
 * counts yet. Null without either.
 */
export function checkReferenceOf({ node = null, witness = null, floor = null }) {
  const ref = referenceTarget({ node, witness, floor });
  return ref === null ? floor : ref;
}
/** A header's blue work as a number (the node sends it as hex). */
export const blueWorkOf = hd => { const w = String(hd && hd.blueWork !== undefined ? hd.blueWork : '').replace(/^0x/i, ''); return /^[0-9a-f]+$/i.test(w) ? BigInt('0x' + w) : null; };
/** The expected number of hashes to meet a target: Kaspa's work for a block (consensus/pow calc_work: 2^256 / (target + 1)). */
export const workOf = target => (1n << 256n) / (BigInt(target) + 1n);
/** Blue score a node's newer tip may stand behind its older one before that counts (a reorganisation of the newest blocks): about a minute. */
export const TIP_SLACK = 600n;
/**
 * Successive verified tips of ONE node must be consistent the way consensus makes them (createLaneCheck step 2b): the sink is the tip of most blue work,
 * so a later one never has less; and the blue work gained must be enough for the blue blocks gained, each at least the work of the easiest target the
 * page accepts (`easiest`: reference x EASY_FACTOR). `prev`, `cur`: { blueWork, blueScore, daa }. Returns null, or why not.
 * This stops a node from showing a lighter branch after a heavier one, and numbers no chain could have. It does not make an attacker mine anything
 * more: the numbers in a header are its maker's to write; only the headers in between (a header chain, paper section 13) would.
 */
export function tipStepProblem(prev, cur, easiest = null) {
  if (!prev || !cur || prev.blueWork === null || cur.blueWork === null) return null;
  if (cur.blueWork < prev.blueWork) return 'its chain tip has less blue work than the tip it showed before (a lighter branch after a heavier one)';
  if (cur.blueScore + TIP_SLACK < prev.blueScore || cur.daa + TIP_SLACK < prev.daa) return 'its chain tip went back (blue score ' + prev.blueScore + ' to ' + cur.blueScore + ')';
  const gained = cur.blueScore - prev.blueScore;
  if (easiest !== null && gained > TIP_SLACK && cur.blueWork - prev.blueWork < (gained - TIP_SLACK) * workOf(easiest))
    return 'its chain tip claims ' + gained + ' more blue blocks than its blue work could carry at any difficulty the page accepts';
  return null;
}
// `floor` (optional): the easiest target the build's reference header allows (src/chain/reference.js floorTarget), applied always, with or without a second node.
// `lightClient` (optional, src/chain/lightclient.js): once it has verified the chain from an anchor, a proof counts only at a block ON that chain, a block
// it shows is NOT on it is a lie, and the chain's difficulty is the one it verified instead of the build's floor. Until then (or while it is
// unavailable) the two-node reference judges, as before (the nodes' tips that count, never easier than the floor; the floor alone while none counts);
// stats.difficulty says which: 'light client', 'two-node reference', 'one-node reference' (no second node), 'floor' or 'none'.
// `clock` (optional): { ref: { ts, daa } of the build's shipped header, or null; now: () => ms }: every verified chain tip is judged by tipClockProblem
// (THE WALL CLOCK, above); stats.clockHold says why signing waits, if it does.
export function createLaneCheck({ kaspa, rpc, laneKey, current, latest = () => null, tickOf = () => null, witness = null, floor = null, lightClient = null, onLie = () => {}, onHistory = () => {}, every = 10000, quick = QUICK_ROUNDS_MS, verifyProof = checkProof, clock = null, timers = { set: (f, ms) => setTimeout(f, ms), clear: t => clearTimeout(t) } }) {   // verifyProof: tests only
  // stats.proofs: verified proofs that agreed with the page (at a played block, or at a chain tip). Until one has, the lane is NOT checked: the loader
  // signs nothing, and a minute of checks with none (UNCHECKED_MAX) halts the app (a node that only stalls must not pass for a check).
  // stats.covered: what the LATEST check vouched for, for signing (src/browser/host.js signable): { tip } of the page's newest lane entry that
  // check proved (null tip: the page had no entry, or only one older than the finality depth while the chain shows the lane quiet), or null when
  // the latest check proved nothing or left a suspicion pending (activity the chain does not show, a block off the second node's chain, a tip the
  // second node never saw). A halt needs HIDE_CHECKS of those in a row (about 30 s); signing need not wait for the halt, only for a clean check.
  const stats = { checked: 0, skipped: 0, bad: 0, proofs: 0, last: null, tip: null, history: null, covered: null, fresh: null, rounds: 0, witness: { checked: 0, skipped: 0, lag: null } };
  const wit = () => (typeof witness === 'function' ? witness() : witness);   // a second node may arrive later (found in the background)
  let lastTipDaa = null;                                               // the newest tip's DAA score this page verified (provenAt)
  let timer = null, busy = false, behind = 0, extra = 0, offChain = 0, offAt = 0, lagging = 0, unchecked = 0, hiddenW = 0, prevSink = null, prevAt = null;
  // each node's last verified tip ({ blueWork, blueScore, daa }), and how many checks in a row its next tip was inconsistent with it (tipStepProblem)
  const lastTip = { node: null, witness: null }, oddTip = { node: 0, witness: 0 };
  const stepTip = (who, r) => {
    const cur = { blueWork: r.blueWork, blueScore: r.blue, daa: r.daa }, ref = refNow();
    const why = tipStepProblem(lastTip[who], cur, ref === null ? null : ref * EASY_FACTOR);
    if (why) return ++oddTip[who] >= HIDE_CHECKS ? why : null;       // the previous tip is kept to judge the next against
    oddTip[who] = 0; lastTip[who] = cur; return null;
  };
  // The targets (difficulty) of the two nodes' latest verified chain tips THAT COUNT. A header whose target is more than EASY_FACTOR times easier
  // than the reference (the easier of the tips that count, never easier than the build's floor: src/chain/reference.js) is refused: a branch mined
  // at an easy target of its own. With a second node, a tip counts only once the OTHER node has its header with the same target (step 3, one check
  // later): one node showing a header it mined at an inflated target would otherwise raise the reference until the honest chain looked too easy
  // and halted the app. Alone, the node's tip counts (`lone`). Both nodes come from one public list and could both be an attacker's, so neither
  // alone nor the two together may set a reference easier than the floor (and the floor alone judges the first headers). The same rule judges
  // mining blocks (host.js).
  const tipTargets = { node: null, witness: null };
  let lone = null, nodeTipNow = null, prevNodeTip = null, prevWTip = null;   // { hash, target } of tips waiting to be known by the other node
  // the light client's verified target when it is ready (src/chain/lightclient.js); otherwise the two-node reference above
  const lcReady = () => !!(lightClient && lightClient.ready && lightClient.target !== null);
  const refNow = () => (lcReady() ? lightClient.target : checkReferenceOf(wit() ? { ...tipTargets, floor } : { node: lone, floor }));
  const tooEasy = t => { const ref = refNow(); return ref !== null && t > ref * EASY_FACTOR; };
  // what judges difficulty now, for stats and the status bar: 'light client'; else the nodes' tips that count ('two-node reference' with a second node,
  // 'one-node reference' alone), unless the floor bounds them or none counts yet ('floor'); 'none' with neither (nothing is judged yet)
  const difficultyBy = () => {
    if (lcReady()) return 'light client';
    const tips = (wit() ? [tipTargets.node, tipTargets.witness] : [lone]).filter(t => t !== null);
    if (!tips.length) return floor === null ? 'none' : 'floor';
    const easiest = tips.reduce((a, b) => (b > a ? b : a));
    if (floor !== null && floor < easiest) return 'floor';
    return wit() ? 'two-node reference' : 'one-node reference';
  };
  stats.difficulty = difficultyBy(); stats.onChain = { yes: 0, unknown: 0 };
  // does node `n` have block `hash` with a header that checks and has target `target`? (a tip of the other node: it then counts)
  const knowsTip = async (n, t) => { try { const v = verifyHeader(kaspa, (await n.getBlock({ hash: t.hash, includeTransactions: false })).block.header, t.hash); return v.ok && v.target === t.target; } catch { return false; } };
  // The newest verified tip's DAA score and when (by this page's clock) it last grew: signing waits while it has stood still for STALL_MS.
  let moved = { daa: null, at: 0 };
  // The DAA score of a node's pruning point (asked once a minute): a block newer than this is one every node still keeps.
  const pruned = new WeakMap();
  // the node's own tip DAA (unverified: used only before this page has verified a tip, to decide whether a block has had time to settle)
  async function nodeTipDaa() { try { return BigInt((await rpc.getBlockDagInfo()).virtualDaaScore); } catch { return null; } }
  async function pruningDaa(n = rpc) {
    const was = pruned.get(n) || { at: 0, daa: null };
    if (Date.now() - was.at < 60000) return was.daa;
    try { const pp = (await n.getBlockDagInfo()).pruningPointHash; pruned.set(n, { at: Date.now(), daa: BigInt((await n.getBlock({ hash: pp, includeTransactions: false })).block.header.daaScore) }); }
    catch { /* keep the old one */ }
    return (pruned.get(n) || was).daa;
  }
  /**
   * A verified lane proof at `hash` (`daa`: its DAA score, if the page knows it), from `nodes` in turn: { blue, daa, end } (the block's blue and DAA
   * scores from its verified header, the proof checked against that header), { bad: why }, { gone } (no node has the block, and it is older than nodes
   * keep: nothing can be said), or { missing } (no node has it, though it is newer than every node's pruning point: it was never on the chain, so
   * whoever named it lied). Both headers must hash to their blocks and meet their proof of work, the block must name its selected parent as a parent,
   * and neither target may be far easier than the chain's. A node that cannot give the block is not believed on that: the second node is asked.
   */
  async function provenAt(hash, daa = null, nodes = [rpc, wit()]) {
    let known = false;                                                 // did any node have the block at all (even if it could not prove it)?
    for (const node of nodes.filter(Boolean)) {
      let b, p, proof;
      try { b = (await node.getBlock({ hash, includeTransactions: false })).block; } catch { continue; }   // this node does not have it: try the other
      known = true;
      try {
        p = (await node.getBlock({ hash: b.verboseData.selectedParentHash, includeTransactions: false })).block;
        proof = await node.getSeqCommitLaneProof({ blockHash: hash, laneKey });
      } catch { continue; }                                            // has it, cannot prove it (it left the chain, or is too new): try the other
      const ph = b.verboseData.selectedParentHash;
      const hv = verifyHeader(kaspa, b.header, hash, ph), pv = verifyHeader(kaspa, p.header, ph);
      if (!hv.ok) return { bad: 'its header failed: ' + hv.why };
      if (!pv.ok) return { bad: 'its parent\'s header failed: ' + pv.why };
      if (lcReady()) {
        // the light client: is this block on the chain it verified? (it follows the node first if the block is newer than what it has)
        let on = lightClient.onChain(hash, b.header.daaScore);
        if (on === 'unknown' && lightClient.following && typeof lightClient.follow === 'function') { await lightClient.follow(); on = lcReady() ? lightClient.onChain(hash, b.header.daaScore) : 'unknown'; }
        if (on === 'no') return { bad: 'it is not on the chain the light client verified from its anchor (a branch the node shows)' };
        stats.onChain[on === 'yes' ? 'yes' : 'unknown']++;
      }
      stats.difficulty = difficultyBy();
      if (tooEasy(hv.target) || tooEasy(pv.target)) return { bad: 'its target is far easier than the chain\'s (a branch mined at an easy target of its own)' };
      try { return { blue: BigInt(b.header.blueScore), daa: BigInt(b.header.daaScore), ts: Number(b.header.timestamp), blueWork: blueWorkOf(b.header), target: hv.target, end: verifyProof(kaspa, { proof, laneKey, blockHash: hash, header: b.header, parentHeader: p.header }) }; }
      catch (e) { return { bad: String(e.message || e) }; }
    }
    // Not on the chain: no node could prove the block (none has it, or none has it on its chain), though it is old enough to have settled everywhere
    // (SETTLE_DAA before the newest tip) and new enough that every node still keeps it and its proof (PRUNE_MARGIN_DAA after the pruning point).
    // Whoever named it lied. A block too new or too old to judge says nothing (gone).
    if (daa !== null) {
      const tip = lastTipDaa !== null ? lastTipDaa : await nodeTipDaa();
      if (tip !== null && BigInt(daa) < tip - SETTLE_DAA) {
        // kept by every honest node: younger than the pruning depth by the verified tip, or newer than EITHER node's own pruning point (WHO SAYS A
        // BLOCK IS PRUNED, above). Only the verified tip can say so alone: before any tip is verified, a node's own pruning point still decides.
        if (lastTipDaa !== null && BigInt(daa) > lastTipDaa - PRUNING_DEPTH_DAA + PRUNE_MARGIN_DAA) return { missing: true, known };
        for (const n of [rpc, wit()].filter(Boolean)) {
          const pd = await pruningDaa(n);
          if (pd !== null && BigInt(daa) > pd + PRUNE_MARGIN_DAA) return { missing: true, known };
        }
      }
    }
    return { gone: true };
  }
  const fail = (why, who) => { stats.bad++; onLie(why, who); return false; };
  // THE SECOND NODE CONFIRMS THE BLOCK BEHIND THE STATE (seventeenth review, 1 Dec 2026). A clean check vouched for the state shown (stats.covered)
  // from the first node's proof alone; the second node was asked about the block that proof was made at only at the NEXT check (steps 1b and 3:
  // the block of ten seconds before). So a first node proving a private block at check N left the page free to sign until check N+1 asked the
  // second node about it. Now `covered.confirmed` names a block at which a proof showed the very lane tip the state reflects AND which the second
  // node has, positively, as a chain block (verboseData.isChainBlock === true), asked in this check; null otherwise (no second node, it lacks every
  // such block, or it did not answer). Signing requires it (src/browser/host.js maySign). `proofBlocks`: lane tip -> the blocks proofs showed it at,
  // newest last (a few, for a few tips): a tip proven at an earlier check, at a block the second node has had time to receive, confirms at once.
  const proofBlocks = new Map(), tipKey = t => (t === null || t === undefined ? '' : String(t));
  const noteProof = (tip, hash) => {
    const key = tipKey(tip), list = proofBlocks.get(key) || [];
    if (list[list.length - 1] !== hash) list.push(hash);
    proofBlocks.delete(key); proofBlocks.set(key, list.slice(-4));                   // newest tip last (Map order)
    while (proofBlocks.size > 4) proofBlocks.delete(proofBlocks.keys().next().value);
  };
  async function confirmedBy(w, tip) {
    for (const h of (proofBlocks.get(tipKey(tip)) || []).slice().reverse().slice(0, 3)) {
      try { const b = (await w.getBlock({ hash: h, includeTransactions: false })).block; if (b && b.header && b.verboseData && b.verboseData.isChainBlock === true) return h; } catch { /* not there, or no answer */ }
    }
    return null;
  }
  // THE WALL CLOCK (above): a verified tip far from this page's clock holds signing (clockHold); one whose DAA score does not fit its time is a lie
  let clockHold = null;
  const clockOf = r => { if (!clock) return null; const p = tipClockProblem({ ts: r.ts, daa: r.daa }, clock.now ? clock.now() : Date.now(), clock.ref || null); if (p && p.hold) clockHold = p.hold; return p && p.fail ? p.fail : null; };
  async function check() {
    if (busy) return null; busy = true;
    let cover;                                                         // what this check vouches for (stats.covered), if it ends clean
    clockHold = null;
    try {
      let why = null, proved = false, atProved = null;
      stats.covered = null; stats.fresh = null;                        // until this check ends clean, nothing is vouched for
      let wDaa = null;                                                 // the second node's verified tip this check (FRESHNESS)
      // 1. a block the page played (from the feed): the tips must match
      const at = current();
      if (at && at.hash) {
        const r = await provenAt(at.hash, at.daa === undefined ? null : at.daa);
        if (r.missing) return fail('the feed sent block ' + at.hash.slice(0, 12) + ', which no node can prove on the chain though nodes keep blocks that old', 'feed');
        if (r.gone) stats.skipped++;
        else {
          if (r.bad) why = r.bad; else try { sameLane(r.end, at.lane, !!at.lane, r.blue); } catch (e) { why = String(e.message || e); }
          stats.checked++; stats.last = { hash: at.hash, ok: !why, why };
          if (why) return fail('the lane at chain block ' + at.hash.slice(0, 12) + ' does not match: ' + why, r.bad ? 'node' : 'feed');
          proved = true; atProved = { hash: at.hash, daa: r.daa };
          if (at.lane) { cover = { tip: at.lane.tip }; noteProof(at.lane.tip, at.hash); }
        }
      }
      // 1b. the second node must HAVE the block proven at the check before (ten seconds old: time enough to reach every node), as a chain block. A
      //     block the first node proves but no other node ever saw is a private block, mined to carry orders of its own. (Until 1 Dec 2026, eighth
      //     review: only a block the second node knew had to be on its chain, so a private block passed.) Unknown counts only while the block is
      //     newer than the second node's own pruning point by PRUNE_MARGIN_DAA (older, it may be pruned: nothing is said). HIDE_CHECKS misses in a
      //     row (about 30 s) halt the app; nothing is vouched for (signed) while one is pending.
      const w1 = wit();
      if (w1 && prevAt) {
        let wb = null; try { wb = (await w1.getBlock({ hash: prevAt.hash, includeTransactions: false })).block; } catch { /* never seen, or no answer: the same here */ }
        let miss = false, why = '';
        if (wb && wb.verboseData && wb.verboseData.isChainBlock === false) { miss = true; why = 'has block ' + prevAt.hash.slice(0, 12) + ', but not on its chain'; }
        else if (!(wb && wb.header)) {
          const pd = await pruningDaa(w1);
          if (pd !== null && prevAt.daa > pd + PRUNE_MARGIN_DAA) { miss = true; why = 'does not have (or would not give) block ' + prevAt.hash.slice(0, 12); }
        }
        offAt = miss ? offAt + 1 : 0;
        if (offAt >= HIDE_CHECKS) return fail('a second node ' + why + ', ' + HIDE_CHECKS + ' checks in a row, though the node proved it: the node may be showing a branch of its own', 'nodes');
      }
      if (atProved) prevAt = atProved;
      // 2. the chain's tip, by the node: the lane there, and the page's clock against the tip's verified DAA score
      let sink = null; try { sink = (await rpc.getSink()).sink; } catch { /* no answer */ }
      let sinkDaa = null;
      if (sink) {
        const r = await provenAt(sink, null, [rpc]), mine = latest();
        if (r.bad) return fail('the chain tip ' + sink.slice(0, 12) + ' did not check: ' + r.bad, 'node');
        if (!r.gone) {
          const e = r.end;
          const step = stepTip('node', r);
          if (step) return fail('the node: ' + step, 'node');
          const late = clockOf(r);
          if (late) return fail('the node: ' + late, 'node');
          sinkDaa = r.daa; lone = r.target; nodeTipNow = { hash: sink, target: r.target };
          // the chain's newest lane entry against the page's: the same entry must have the same tip (this also checks the newest blocks, which step 1
          // leaves alone); a newer one means the feed is behind or hiding orders; an older one, or none while the page's is still live, means the feed
          // sent activity the chain does not show. The last two can be a few seconds of lag, so only HIDE_CHECKS in a row count.
          let odd = null, added = false;
          if (e.active && mine && e.blueScore === BigInt(mine.blue)) {
            if (e.tip !== mine.tip) return fail('the lane tip at the chain tip ' + sink.slice(0, 12) + ' is not the one the feed\'s orders hash to', 'feed');
            cover = { tip: mine.tip }; noteProof(mine.tip, sink);      // the page's newest entry, proven at the chain's tip
          } else if (e.active && (!mine || e.blueScore > BigInt(mine.blue))) odd = 'the lane moved at blue score ' + e.blueScore + ', but the feed has not sent it (behind or hiding orders)';
          else if (mine && (e.active || !laneExpired(mine.blue, r.blue))) { odd = 'the feed sent lane activity (blue score ' + mine.blue + ') that the chain tip does not show'; added = true; }
          else { cover = { tip: mine ? mine.tip : null }; noteProof(cover.tip, sink); }   // quiet: no entry, or only one older than the finality depth, as the chain shows
          behind = odd ? behind + 1 : 0;
          extra = added ? extra + 1 : 0;                               // possibly added orders: nothing is signed until a check is clean again
          // (with the lane there as the node proved it: a feed's own evidence is weighed against it, src/browser/host.js judgeFeed)
          stats.tip = { hash: sink, active: e.active, behind, blue: e.active ? String(e.blueScore) : null, tip: e.active ? e.tip : null, atBlue: String(r.blue) };
          if (behind >= HIDE_CHECKS) return fail(odd, 'feed');
          if (!odd) proved = true;
        }
      }
      let tipDaa = sinkDaa;                                            // the newest verified tip, of either node (for the clock, step 4)
      if (sinkDaa !== null && (lastTipDaa === null || sinkDaa > lastTipDaa)) lastTipDaa = sinkDaa;
      // 3. the second node, judged only by what this page verified itself (never by the first node's word on its own chain):
      //    - its own tip, proven: if the lane moved there later than anything the page has, the page is being shown less than the chain holds;
      //    - the two verified tips' DAA scores: the first node far behind is stalled, or holding back blocks;
      //    - the first node's tip of the previous check (about ten seconds, a hundred blocks, deep: settled) must be on the second node's chain: a
      //      node showing a branch of its own, mined with real proof of work that the header check cannot tell from the real chain, is caught.
      const w = wit();
      if (w) {
        let ws = null; try { ws = (await w.getSink()).sink; } catch { /* no answer */ }
        if (ws) {
          const r = await provenAt(ws, null, [w]), mine = latest();
          if (r.bad) return fail('the second node\'s chain tip did not check: ' + r.bad, 'nodes');
          if (!r.gone) {
            const step = stepTip('witness', r);
            if (step) return fail('the second node: ' + step, 'nodes');
            const late = clockOf(r);
            if (late) return fail('the second node: ' + late, 'nodes');
            if (tipDaa === null || r.daa > tipDaa) tipDaa = r.daa;
            wDaa = r.daa;
            // the second node's tip of the check before counts once the first node has it (a tip of this instant may not have reached it yet)
            if (prevWTip && await knowsTip(rpc, prevWTip)) tipTargets.witness = prevWTip.target;
            prevWTip = { hash: ws, target: r.target };
            hiddenW = r.end.active && (!mine || r.end.blueScore > BigInt(mine.blue)) ? hiddenW + 1 : 0;
            if (hiddenW >= HIDE_CHECKS) return fail('a second node shows the lane moved at blue score ' + r.end.blueScore + ', which this page was never shown', 'nodes');
            if (sinkDaa !== null) {
              const lag = r.daa - sinkDaa;
              lagging = lag > NODE_LAG_MAX ? lagging + 1 : 0;
              stats.witness.lag = String(lag);
              if (lagging >= HIDE_CHECKS) return fail('the node is ' + lag + ' blocks behind a second node: stalled, or holding back blocks', 'nodes');
            }
          }
        }
        if (prevSink) {
          // the second node must KNOW the first node's tip of ten seconds ago. Blocks of a branch mined in private never reach other nodes; an honest
          // tip that lost to a parallel block is still known everywhere (only not on the chain), so "not on its chain" is no sign of a lie.
          let wb = null; try { wb = (await w.getBlock({ hash: prevSink, includeTransactions: false })).block; } catch { /* never seen */ }
          const agrees = !!(wb && wb.verboseData);
          if (agrees) stats.witness.checked++; else stats.witness.skipped++;
          if (agrees && prevNodeTip && prevNodeTip.hash === prevSink && await knowsTip(w, prevNodeTip)) tipTargets.node = prevNodeTip.target;
          offChain = agrees ? 0 : offChain + 1;
          if (offChain >= HIDE_CHECKS) return fail('a second node has never seen the node\'s chain tip, ' + HIDE_CHECKS + ' times in a row: the node may be showing a branch of its own', 'nodes');
        }
      }
      if (sink) { prevSink = sink; prevNodeTip = nodeTipNow; }
      // 4. the page's clock (its ticks come from the DAA scores the feed sends, which only lane blocks' tips cover): never ahead of the newest verified
      //    tip of either node. A feed that names a quiet chain block with a made-up DAA score would move every app's time. (A clock BEHIND is only
      //    late: honest feeds do not send every quiet block, and orders held back are caught by step 2.)
      const t = tickOf();
      if (t !== null && t !== undefined && tipDaa !== null) {
        const tipTick = Number(tipDaa) / DAA_PER_TICK;
        stats.clockLag = Math.round(tipTick - t);
        if (t > tipTick + CLOCK_SLACK_TICKS) return fail('the feed set the app\'s clock ahead of the chain (tick ' + t + ', the chain\'s tip is at ' + Math.floor(tipTick) + ')', 'feed');
      }
      // 5. nothing proven this round
      if (proved) { stats.proofs++; unchecked = 0; } else unchecked++;
      if (unchecked >= UNCHECKED_MAX) return fail('no node has given a proof that could be checked for ' + UNCHECKED_MAX + ' checks: the lane cannot be checked', 'node');
      // 6. a chain that stands still: the newest verified tip's DAA score has not grown for STALL_MS. Nothing else makes the tip move: nodes showing
      //    a branch of their own could otherwise mine its couple of headers once and show it for good. Honest testnet-10 and mainnet make ten blocks
      //    a second. Not a halt (a node's hiccup), only no signing meanwhile (stats.stalled).
      const now = Date.now();
      if (tipDaa !== null && (moved.daa === null || tipDaa > moved.daa)) moved = { daa: tipDaa, at: now };
      stats.stalled = moved.daa !== null && now - moved.at > STALL_MS;
      stats.movedAt = moved.daa !== null ? moved.at : null;             // when the verified tip last grew (host.js THE VIEW HOLD measures from it)
      // 7. what this check vouches for: only when it proved the page's lane and left no suspicion of added orders or a private branch pending
      //    (a feed merely behind, or a node lagging, shows the person an older state, not a forged one), and the chain is moving
      stats.clockHold = clockHold;
      if (lastTipDaa !== null) stats.tipDaa = String(lastTipDaa);
      if (proved && cover && !extra && !offAt && !offChain && !oddTip.node && !oddTip.witness && !stats.stalled && !clockHold) {
        // 7b. THE SECOND NODE CONFIRMS THE BLOCK BEHIND THE STATE (above), now, not at the next check
        const wc = wit();
        stats.covered = { ...cover, confirmed: wc ? await confirmedBy(wc, cover.tip) : null };
      }
      // 8. FRESHNESS (above): both tips verified now, close together, and neither shows the lane further than the page has it
      const lagNow = wDaa !== null && sinkDaa !== null ? wDaa - sinkDaa : null;
      if (stats.covered && lagNow !== null && (lagNow < 0n ? -lagNow : lagNow) <= FRESH_DAA && !behind && !hiddenW) stats.fresh = { at: now, lag: String(lagNow) };
      return true;
    } finally { busy = false; stats.rounds++; stats.difficulty = difficultyBy(); }
  }
  /**
   * The lane's history, stretch by stretch: a proof at a stretch's last block commits to every block of that stretch (each tip includes the one before),
   * but not to the stretches before it (after a quiet spell longer than the finality depth, Kaspa restarts the lane's tip from the chain's commitment).
   * So each stretch is proven at its own last block, while nodes still keep it. Result: { stretches, proven, gone, bad, provenFrom } (provenFrom: the
   * tick from which every later stretch is proven, or null if the newest is not).
   */
  /**
   * EVERY STRETCH ACCOUNTED FOR (sixteenth review, 1 Dec 2026). A proof at a stretch's last block covers that stretch only, so proving each stretch
   * at its end said nothing about a stretch LEFT OUT between two proven ones: a feed serving stretches ending at hours 0 and 28 of a lane that also
   * moved at hour 14 (quiet spells of 13 hours each, longer than the finality depth) passed every check, and the app's state lacked hour 14's orders.
   * A new stretch's first tip restarts from the chain's own commitment (laneNext), so it commits to nothing before it: the quiet spell itself must
   * be read. `quiet(prev, first)` reads it from a node while it keeps the blocks: the node lists the chain blocks from `prev` (the block the lane
   * last moved at, as the page has it) to `first` (the stretch's first block), and the page proves the lane at chain blocks of that list no more
   * than the finality depth apart. A lane entry the page does not have shows up in the proof at the next such block (an entry stays in Kaspa's
   * active set for the finality depth after it last moved), and activity within the finality depth before `first` would have chained into
   * `first`'s own tip, which the stretch's end proof covers. So: the proof at a chain block X must show the lane as `prev` left it (the same entry,
   * or none once it expired by X). Each block is chosen by its verified header's blue score (a binary search over the list), proven like any
   * other (provenAt), and must be on the second node's chain. Result: 'proven', { gone: why } (the node cannot list or prove it: pruned, or not
   * answering; nothing is said), or { bad: why, who }. About one proof per 12 hours of quiet; the list costs about 65 bytes a chain block (some
   * 28 MB for a 13-hour spell), once per quiet spell. A quiet spell the replay read from a node's full data needs none (replay.js `from`).
   */
  const QUIET_MAX_BLOCKS = 3_000_000;                                  // about three and a half days of chain blocks: longer quiet spells are not read
  const QUIET_RETRY_MS = 600000, quietDone = new Map();               // quiet spells read (prev>first -> { q, at })
  async function quiet(prev, first) {
    const depth = BigInt(LANE_FINALITY_DEPTH), F = String(first.hash).toLowerCase();
    const hashes = [];
    let from = String(prev.hash).toLowerCase(), found = false;
    for (let page = 0; page < 10000 && !found; page++) {
      let r; try { r = await rpc.getVirtualChainFromBlock({ startHash: from, includeAcceptedTransactionIds: false }); } catch (e) { return { gone: 'the node cannot list the chain from block ' + from.slice(0, 12) + ' (' + String((e && e.message) || e).slice(0, 80) + ')' }; }
      if (r.removedChainBlockHashes && r.removedChainBlockHashes.length && page === 0) return { gone: 'block ' + from.slice(0, 12) + ' is no longer on the node\'s chain' };
      const added = (r.addedChainBlockHashes || []).map(x => String(x).toLowerCase());
      const k = added.indexOf(F);
      if (k >= 0) { hashes.push(...added.slice(0, k)); found = true; break; }
      if (!added.length) break;
      hashes.push(...added); from = added[added.length - 1];
      if (hashes.length > QUIET_MAX_BLOCKS) return { gone: 'a quiet spell longer than ' + QUIET_MAX_BLOCKS + ' chain blocks is not read' };
    }
    stats.quietListed = (stats.quietListed || 0) + hashes.length;
    if (!found) return { gone: 'the node\'s chain from block ' + String(prev.hash).slice(0, 12) + ' does not reach block ' + F.slice(0, 12) };
    // the blue score of listed block i, from its header (verified: its hash and proof of work); null when the node does not give it
    const blues = new Map();
    const blueAt = async i => {
      if (blues.has(i)) return blues.get(i);
      let v = null; try { const hd = (await rpc.getBlock({ hash: hashes[i], includeTransactions: false })).block.header; if (verifyHeader(kaspa, hd, hashes[i]).ok) v = BigInt(hd.blueScore); } catch { /* none */ }
      blues.set(i, v); return v;
    };
    let covered = prev.lane ? BigInt(prev.lane.blue) : null;
    if (covered === null) {                                            // the start, with no lane yet: its own blue score
      try { const hd = (await rpc.getBlock({ hash: prev.hash, includeTransactions: false })).block.header; if (verifyHeader(kaspa, hd, prev.hash).ok) covered = BigInt(hd.blueScore); } catch { /* below */ }
      if (covered === null) return { gone: 'the node does not give the start block\'s header' };
    }
    const need = BigInt(first.blue) - depth - 1n;                       // activity after this would have chained into the stretch's own first tip
    let lo = 0;
    while (covered < need) {
      // the last listed block at or below covered + depth + 1 (its proof shows any entry made since `covered`)
      const limit = covered + depth + 1n;
      let a = lo, b = hashes.length - 1, pick = -1;
      while (a <= b) { const m = (a + b) >> 1, bm = await blueAt(m); if (bm === null) return { gone: 'the node does not give the header of chain block ' + hashes[m].slice(0, 12) }; if (bm <= limit) { pick = m; a = m + 1; } else b = m - 1; }
      const x = pick < 0 ? null : await blueAt(pick);
      if (pick < 0 || x <= covered) return { gone: 'no chain block within the finality depth after blue score ' + covered + ' in the node\'s list' };
      const r = await provenAt(hashes[pick]);
      if (r.gone) return { gone: 'no node proves chain block ' + hashes[pick].slice(0, 12) };
      if (r.bad || r.missing) return { bad: 'chain block ' + hashes[pick].slice(0, 12) + ' of the quiet spell did not check: ' + (r.bad || 'no node proves it'), who: 'node' };
      const w = wit();
      if (w) { let wb = null; try { wb = (await w.getBlock({ hash: hashes[pick], includeTransactions: false })).block; } catch { /* none */ } if (!(wb && wb.header) || (wb.verboseData && wb.verboseData.isChainBlock === false)) return { gone: 'the second node does not have chain block ' + hashes[pick].slice(0, 12) + ' on its chain' }; }
      try { sameLane(r.end, prev.lane || null, !!prev.lane, r.blue); }
      catch (e) {
        const moved = r.end.active ? ' (it moved at blue score ' + r.end.blueScore + ')' : '';
        return { bad: 'between the stretches ending at block ' + String(prev.hash).slice(0, 12) + ' and beginning at ' + F.slice(0, 12) + ', the lane at chain block ' + hashes[pick].slice(0, 12) + ' is not as the feed left it' + moved + ': a stretch was left out (' + String(e.message || e) + ')', who: 'feed' };
      }
      stats.quietProofs = (stats.quietProofs || 0) + 1;
      covered = x; lo = pick;
    }
    return 'proven';
  }
  async function checkStretches(list) {
    // states[i]: 'proven' (a node proved its last block), 'gone' (too old for nodes: nothing proves it, it rests on its source alone; the host marks
    // its orders 'unproven'), 'bad' (it failed: the app halts)
    // gaps[i]: how the quiet spell before stretch i is accounted for (EVERY STRETCH ACCOUNTED FOR): 'start' or 'node' (the replay knows it, replay.js
    // `from`), 'proven' (read from a node here), 'gone' (nothing can be read: a stretch may be missing there, so the history is unproven), 'bad'
    const h = { stretches: list.length, proven: 0, gone: 0, bad: 0, provenFrom: null, states: list.map(() => 'gone'), gaps: list.map(() => 'gone'), gapsUnproven: 0 };
    let unbroken = true;
    for (let i = list.length - 1; i >= 0; i--) {
      const s = list[i], r = await provenAt(s.last.hash, s.last.daa === undefined ? null : s.last.daa);
      // the quiet spell before it (a stretch from an older replay shape carries no `first`: nothing is said)
      let gap = s.from === 'start' || s.from === 'node' ? s.from : !s.first || !s.prev ? 'gone' : null;
      if (gap === null) {
        // read once per quiet spell (the history is checked again whenever the newest stretch grows); one that could not be read is tried again
        // after QUIET_RETRY_MS
        const key = String(s.prev.hash) + '>' + String(s.first.hash), was = quietDone.get(key);
        let q;
        if (was && (was.q === 'proven' || was.q.bad || Date.now() - was.at < QUIET_RETRY_MS)) q = was.q;
        else { try { q = await quiet(s.prev, s.first); } catch (e) { q = { gone: String((e && e.message) || e) }; } quietDone.set(key, { q, at: Date.now() }); }
        if (q === 'proven') gap = 'proven';
        else if (q.bad) { gap = 'bad'; h.bad++; onLie(q.bad, q.who); }
        else { gap = 'gone'; h.gapWhy = q.gone; }
      }
      h.gaps[i] = gap;
      if (gap === 'gone') h.gapsUnproven++;
      if (r.gone) { h.gone++; unbroken = false; continue; }
      let why = r.bad || (r.missing ? 'no node can prove that block on the chain, though nodes keep blocks that old' : null);
      if (!why) try { sameLane(r.end, s.last.lane, true, r.blue); } catch (e) { why = String(e.message || e); }
      if (why) { h.bad++; h.states[i] = 'bad'; unbroken = false; onLie('the lane\'s history up to chain block ' + s.last.hash.slice(0, 12) + ' does not match: ' + why, r.bad ? 'node' : 'feed'); continue; }
      h.proven++; h.states[i] = 'proven';
      if (unbroken) h.provenFrom = s.firstTick;
      if (gap !== 'start' && gap !== 'node' && gap !== 'proven') unbroken = false;   // a stretch may be missing before it: nothing older is vouched for
    }
    stats.history = h; onHistory(h);
    return h;
  }
  // QUICK FIRST ROUNDS (above): after start(), the rounds come `quick` ms apart, then every `every` ms
  let stopped = false;
  function start() {
    if (timer) return;
    stopped = false;
    let i = 0;
    const next = () => { timer = timers.set(() => { if (stopped) return; check(); next(); }, i < quick.length ? quick[i++] : every); };
    next();
  }
  return { stats, check, checkStretches, start, stop() { stopped = true; timers.clear(timer); timer = null; } };
}

/**
 * A FEED'S OWN EVIDENCE (fifteenth review, 1 Dec 2026). When a feed and the nodes disagreed, the page blamed the feed, skipped it for an hour and read the
 * node. With two nodes of one attacker (A2 unmet, the default) that threw away the one honest witness: the record's feed, showing the real lane, was
 * dropped in favour of the attacker's branch. A feed may now send, with any block, that block's header, its selected parent's and the lane proof there
 * (`end`: { header, parentHash, parentHeader, proof }, the shape a lane archive item ends on: lanearchive.js). Before the feed is blamed, the newest
 * such blocks it sent are weighed (`evidence`: [{ hash, daa, blue, end }], oldest first; at most four, newest first):
 *   - its own evidence must hold: both headers hash to their blocks and meet their proof of work, the header is the block the feed sent (its DAA and
 *     blue scores), its target is no easier than the REFERENCE (it carries at least the work of a block at the difficulty the page judges by), and the
 *     lane proof against it matches the lane the page rebuilt from the feed (`laneOf(hash)`). If not: { fails: why }, and the feed is blamed as before;
 *   - if it holds, the nodes' view must be able to contain that block: each node (`nodes`) must have it on its chain (one that lacks it while every
 *     honest node keeps it, `keptAfterDaa`, or has it off its chain, cannot), and the first node's verified lane at its chain tip (`nodeLane`: { active,
 *     blue, tip, atBlue }, lanefeed.js stats.tip) must be one a chain through it could reach (the lane last moved no earlier, or at the same blue score
 *     with the same tip, or quiet only after the finality depth). If not: { conflict }, two proven views of the lane that cannot both be the chain's.
 *     The page cannot weigh the branches (it has no header chain between them, and the blue work in a header is its maker's to write), so it HALTS
 *     and shows both, and the feed is not skipped (host.js);
 *   - null: no evidence, or the nodes' view contains it (the feed is behind, or wrong about something newer): the feed is blamed as before.
 * What it costs a feed to halt an app this way: one header at no less than the reference's difficulty, W under A2.
 */
export async function feedConflict(kaspa, { evidence = [], laneOf = () => undefined, laneKey, reference = null, nodes = [], nodeLane = null, keptAfterDaa = null, verifyProof = checkProof }) {
  for (const ev of evidence.slice(-4).reverse()) {
    const lane = laneOf(ev.hash), short = String(ev.hash).slice(0, 12), e = ev.end || {};
    if (lane === undefined) continue;                                  // a block the page no longer holds (a reorganisation): says nothing
    const hv = verifyHeader(kaspa, e.header || {}, ev.hash, e.parentHash), pv = verifyHeader(kaspa, e.parentHeader || {}, e.parentHash);
    if (!hv.ok) return { fails: 'the header it sent for block ' + short + ' failed: ' + hv.why };
    if (!pv.ok) return { fails: 'the parent header it sent for block ' + short + ' failed: ' + pv.why };
    if (String(e.header.daaScore) !== String(ev.daa) || String(e.header.blueScore) !== String(ev.blue)) return { fails: 'the header it sent for block ' + short + ' is not that block (other scores)' };
    if (reference === null || reference === undefined) return null;    // nothing to weigh it by yet
    if (hv.target > BigInt(reference)) return { fails: 'the header it sent for block ' + short + ' is easier than the reference: it is no evidence of the chain' };
    try { sameLane(verifyProof(kaspa, { proof: e.proof, laneKey, blockHash: ev.hash, header: e.header, parentHeader: e.parentHeader }), lane, !!lane, BigInt(ev.blue)); }
    catch (x) { return { fails: 'its lane proof at block ' + short + ' does not match the blocks it sent: ' + String((x && x.message) || x) }; }
    const views = [];
    for (const n of nodes.filter(Boolean)) {
      let b = null; try { b = (await n.getBlock({ hash: ev.hash, includeTransactions: false })).block; } catch { /* does not have it */ }
      views.push(!(b && b.header) ? 'unknown' : b.verboseData && b.verboseData.isChainBlock === false ? 'off its chain' : 'on its chain');
    }
    const kept = keptAfterDaa === null || keptAfterDaa === undefined || BigInt(ev.daa) > BigInt(keptAfterDaa);
    const missing = views.some(v => v === 'off its chain' || (v === 'unknown' && kept));
    const bX = BigInt(ev.blue);
    const cannotFollow = !!(nodeLane && lane) && (nodeLane.active ? (BigInt(nodeLane.blue) < bX || (BigInt(nodeLane.blue) === bX && nodeLane.tip !== lane.tip))
      : !(nodeLane.atBlue !== null && nodeLane.atBlue !== undefined && laneExpired(bX, nodeLane.atBlue)));
    if (!missing && !cannotFollow) return null;
    return { conflict: { hash: ev.hash, daa: String(ev.daa), blue: String(ev.blue), target: hv.target, blueWork: blueWorkOf(e.header), lane, nodes: views, nodeLane,
      why: missing ? 'block ' + short + ' (' + views.map((v, i) => (i ? 'second node: ' : 'first node: ') + v).join(', ') + ')'
        : 'block ' + short + ', which the nodes\' verified chain tip could not follow (the lane there ' + (nodeLane.active ? 'last moved at blue score ' + nodeLane.blue : 'is quiet') + ', the feed\'s block is at ' + ev.blue + ')' } };
  }
  return null;
}

// ---- the mining block in the accepting chain block's past (sixth review, 30 Nov 2026) -------------------------------------------------------------
// A mining proof (txproof.js) shows a header with real work whose merkle root holds the order's full hash. Alone, nothing ties that header to the
// chain: a source could mine ONE private header at a quarter of the reference difficulty carrying re-signed copies of many old orders, which the
// published-block check (createMinedCheck) never asks about once an order is older than a day. So the mining block must also be in the PAST of the
// chain block that accepted the order: a short path of headers from that block (the lane block the source named, whose DAA and blue scores the lane
// tip covers) through parents (parentsByLevel[0], the direct parents) down to the mining block. Each header on it must hash to its block, meet its own
// target and stand within the reference (EASY_FACTOR), and name the next as a parent; the last names the mining block. A block's transactions are
// accepted by the chain block whose mergeset holds it, and every block between them is in that mergeset, so the path is short: on 30 Nov 2026, 351 of
// 363 mining blocks on testnet-10 were a direct parent of the accepting chain block and none was more than 4 hops below it; on mainnet, 309 of 309
// were direct parents (read-only probe outside the repository).
// What it buys: the mining block is a real block of the DAG if the accepting block is. A source that also forges the accepting block must mine one more
// header within the reference for EVERY lane block whose orders it re-signs (its hash is the lane block's, its scores the lane tip's), not one for all.
// While nodes keep the blocks, the accepting block is a chain block they serve, and a node is asked for the path (fetchParentPath); after that only
// the source can send it (`mined.links`).
/** The most parent hops allowed from the accepting chain block down to the mining block. */
export const MAX_LINK_HOPS = 12;
const low = h => String(h || '').toLowerCase();
const parentsOf = hd => ((hd && hd.parentsByLevel && hd.parentsByLevel[0]) || []).map(low);
/**
 * null if `links` ([{ hash, header }], from the accepting chain block down) is a path of verified headers from `accepting` ({ hash, daaScore,
 * blueScore }: the lane block) to the block `minedHash`; else why not. `targetOk(target)`: true / false / null (no reference yet).
 */
export function parentPathProblem(kaspa, { accepting, minedHash, links, targetOk }) {
  if (!Array.isArray(links) || !links.length) return 'no parent path from the accepting chain block';
  if (links.length > MAX_LINK_HOPS) return 'a parent path longer than ' + MAX_LINK_HOPS + ' hops';
  for (let i = 0; i < links.length; i++) {
    const l = links[i];
    if (!l || typeof l !== 'object' || !l.header || !/^[0-9a-f]{64}$/i.test(String(l.hash))) return 'a malformed parent path';
    const v = verifyHeader(kaspa, l.header, low(l.hash));
    if (!v.ok) return 'a header on the parent path failed: ' + v.why;
    const k = targetOk(v.target);
    if (k !== true) return k === null ? 'no difficulty to judge the parent path against yet' : 'a header on the parent path has a target far easier than the chain\'s';
    const next = i + 1 < links.length ? low(links[i + 1].hash) : low(minedHash);
    if (!parentsOf(l.header).includes(next)) return 'the parent path is broken: a header does not name the next block as a parent';
  }
  const a = links[0];
  if (low(a.hash) !== low(accepting.hash)) return 'the parent path does not start at the chain block that accepted the order';
  if (String(a.header.daaScore) !== String(accepting.daaScore) || String(a.header.blueScore) !== String(accepting.blueScore)) return 'the accepting block\'s header is not the lane block the source named (its DAA or blue score differs)';
  return null;
}
/**
 * The path from chain block `acceptingHash` down to `minedHash` ([{ hash, header }], parentPathProblem's shape), asked of `node` while it keeps those
 * blocks; null when it cannot give one. Breadth first through direct parents, only through blocks of the accepting block's mergeset when the node
 * names it, at most `maxHeaders` headers fetched.
 */
export async function fetchParentPath(node, acceptingHash, minedHash, { maxHops = MAX_LINK_HOPS, maxHeaders = 64 } = {}) {
  const A = low(acceptingHash), M = low(minedHash), got = new Map();
  let fetched = 0;
  const get = async h => {
    if (got.has(h)) return got.get(h);
    if (++fetched > maxHeaders) throw new Error('too many headers');
    const b = (await node.getBlock({ hash: h, includeTransactions: false })).block;
    got.set(h, b); return b;
  };
  let a; try { a = await get(A); } catch { return null; }
  const v = a.verboseData || {}, ms = new Set([...(v.mergeSetBluesHashes || []), ...(v.mergeSetRedsHashes || [])].map(low));
  const from = new Map([[A, null]]);
  let frontier = [A];
  try {
    for (let d = 0; d < maxHops && frontier.length; d++) {
      const next = [];
      for (const x of frontier) {
        const b = await get(x);
        for (const p of parentsOf(b.header)) {
          if (p === M) { const path = []; for (let y = x; y !== null; y = from.get(y)) path.unshift({ hash: y, header: got.get(y).header }); return path; }
          if ((ms.size && !ms.has(p)) || from.has(p)) continue;    // every block between them is in the accepting block's mergeset
          from.set(p, x); next.push(p);
        }
      }
      frontier = next;
    }
  } catch { /* the node does not keep them, or the path is too long to look for */ }
  return null;
}

// ---- the lane-only feed, read by a page ------------------------------------------------------------------------------------------------------------

const spkHexOf = s => (typeof s === 'string' ? s.toLowerCase() : (Number(s.version || 0).toString(16).padStart(4, '0') + String(s.script || '')).toLowerCase());
/** The address of a script public key (as a node sends it), worked out here rather than taken from the node's own label. */
export const addressOfSpk = (kaspa, s, network) => { try { const a = kaspa.addressFromScriptPublicKey(spkHexOf(s), network); return a ? a.toString() : null; } catch { return null; } };

/**
 * A lane feed client shaped like the node calls an indexer makes (src/chain/indexer.js: getVirtualChainFromBlockV2), so the same rules play it. It asks a
 * feed (tools/kaspa/lane-feed.mjs, or anyone serving the same answers) for the chain blocks after the newest it holds, and checks what it can at once:
 *   - every transaction is in the lane, and its id, recomputed from its contents, is the id the feed names (so its payload is the one Kaspa accepted);
 *   - its sender: the coin its first input spends. If that coin is an output of a lane transaction already checked, its address is known; otherwise
 *     (a coin from outside the lane) the feed sends the full transaction that made the coin (`prev0`): it must hash to the id the input names, and the
 *     coin at the input's index is the real one (coinFromPrev), so the signature is checked against it and a re-signed copy fails. A feed that cannot
 *     send it (the previous transaction is older than its node keeps) names the coin (`entry0`) and proves the signatures were mined (`mined`,
 *     txproof.js), and the signature is checked against the named coin (Kaspa's signature hash commits to the coin's script and amount). A renewal's
 *     second input likewise (`prev1`, else `entry1`).
 * What it cannot check at once (that no lane transaction was left out or added) is the lane tip, rebuilt by the indexer and compared with proofs
 * (createLaneCheck). Throws on a lie.
 * `start` ({ hash, daa }): where this reader starts, when that may be older than the feed still holds (src/chain/laneserve.js): until the first answer,
 * the request also names the start's DAA score, and every block in that answer must come after it.
 */
// `targetOk(target)`: is a block's target near the chain's (true / false / null: no reference yet)? For the blocks feeds say mined an order (below).
// `linkOf(acceptingHash, minedHash)`: the parent path between them from a node (fetchParentPath), for a mining proof the feed sent without one.
// `workSenders`: the app's record accepts senders proven by a mining header's own work alone (`lane.senders: "work"`, an app that grants nothing by
// sender, such as the canvas). Otherwise an order whose signatures need a mining proof and that has no parent path is not believed from the feed.
// Each transaction passed on carries `senderProof`: how its first input's coin, and so its sender, was proven (README "proof levels").
// `olderThanKept(daa)`: is a block at that DAA score older than every honest node keeps (createPruneJudge)? Then a missing parent path is excused (settleLink).
export function createLaneFeedRpc({ kaspa, url, subnetworkId, network, fetchImpl = (...a) => fetch(...a), keep = 40, start = null, targetOk = () => null, linkOf = null, workSenders = false, olderThanKept = null }) {
  const lie = m => Object.assign(new Error(m), { lie: true });      // the feed sent something false (not merely: it is down)
  const outs = new Map();          // 'txid:index' -> { addr, spk }: plain pay-to-public-key outputs of checked lane transactions
  let held = [];                   // the chain blocks handed to the indexer, oldest first (what it holds)
  let evidence = [];               // the newest blocks the feed sent with their own headers and lane proof (`end`), for feedConflict
  const stats = { bytes: 0, txs: 0, sigChecks: 0, chained: 0, mined: 0, polls: 0, prevChecks: 0, linked: 0, linkedByNode: 0, workOnly: 0 };
  const addrOf = spk => { const a = kaspa.addressFromScriptPublicKey(spk, network); return a ? a.toString() : null; };

  // `b`: the lane block that accepted it ({ hash, daaScore, blueScore }), where a parent path to its mining block must start
  function checkTx(e, b) {
    const t = e.tx;
    if (!isLaneTx(t, subnetworkId)) throw lie('the lane feed sent a transaction from outside the lane');
    const id = txIdOf(kaspa, t);
    if (id !== e.transactionId) throw lie('the lane feed sent a transaction whose contents do not hash to its id');
    // REFUSALS FIRST (thirteenth review): a transaction every reader refuses as an order (src/lane/readerrules.js readerOrder: not an order, too
    // long, an engine kind) is never handed to an app, so its sender is never looked at: no signature check, no previous transaction, no mining
    // proof. Only its outputs are kept, as lane coins (its id, checked above, covers them). A flood of such junk costs a reader an id each.
    if (!readerOrder(t.payload)) {
      t.outputs.forEach((o, i) => { const spk = spkHexOf(o.scriptPublicKey); if (isPlainCoin(spk)) outs.set(id + ':' + i, { addr: addrOf(spk), spk, amount: o.value }); });
      stats.txs++; stats.refused = (stats.refused || 0) + 1;
      const bare = x => { const { verboseData: _unchecked, ...rest } = x; return rest; };
      return { ...t, verboseData: { transactionId: id }, fromFeed: true, minedBy: null, senderProof: null, linkWanted: null, linkFor: null, inputs: t.inputs.map(bare) };
    }
    // The id covers no signature script, so a feed could change any of them unseen. Each one is taken only when this page checked it itself (a plain
    // coin it knows, from an earlier lane transaction or from the previous transaction that made it: `verified`); for every other input the
    // signatures must be the ones a real block mined (the block's header and the merkle path from the transaction's FULL hash, signatures included:
    // txproof.js). Until 30 Nov 2026 a proof was asked only for a coin the feed named: a feed could garble an outside coin's signature script until it
    // no longer read as a plain coin's, name no coin, and the order counted for nobody, every lane proof still passing (ported from KaspaVerse,
    // src/chain/lanefeed.js, 30 Nov 2026). A feed that sends no proof for such a transaction is not called a liar (an older feed): the page reads its
    // node for that block, which proves every lane transaction mined (src/lane/replay.js).
    let minedDone = false, minedBy = null, linked = false, linkWanted = null;
    const needMined = () => {
      if (minedDone) return; minedDone = true;
      if (!e.mined) throw new Error('the lane feed sent no mining proof for a transaction whose signatures this page cannot check itself (' + id.slice(0, 12) + '): reading the node instead');
      const why = minedProblem({ t, mined: e.mined, verify: (hd, h) => verifyHeader(kaspa, hd, h), targetOk });
      if (why && targetOk(0n) === null) throw new Error('no difficulty to judge mined blocks against yet: reading again later');   // not the feed's fault
      if (why) throw lie('the signatures of an order are not proven mined (' + id.slice(0, 12) + '): ' + why);
      stats.mined++;
      minedBy = String(e.mined.block).toLowerCase();                  // must also turn out published (createMinedCheck)
      // ... and in the past of the chain block that accepted it (parentPathProblem): from the feed's own path, else asked of a node (settleLink)
      const acc = { hash: b.hash, daaScore: String(b.daaScore), blueScore: String(b.blueScore) };
      if (e.mined.links === undefined || e.mined.links === null) { linkWanted = { accepting: acc, mined: minedBy }; return; }
      const lp = parentPathProblem(kaspa, { accepting: acc, minedHash: minedBy, links: e.mined.links, targetOk });
      if (lp && targetOk(0n) === null) throw new Error('no difficulty to judge mined blocks against yet: reading again later');
      if (lp) throw lie('the block said to have mined an order is not proven in the past of the chain block that accepted it (' + id.slice(0, 12) + '): ' + lp);
      linked = true; stats.linked++;
    };
    const verified = new Set();      // inputs whose coin is known here and whose signature this page checked itself: the only signature scripts taken unproven
    const in0 = t.inputs[0], key = in0 ? in0.previousOutpoint.transactionId + ':' + in0.previousOutpoint.index : null;
    let sender = key ? outs.get(key) : null, proof = sender ? 'chained' : null;
    // the coin input `n` spends, from the previous transaction the feed sent (`prev0`, `prev1`): null when it sent none. A feed that also names the coin
    // (`entry0`, `entry1`) must name that one.
    const prevCoin = (n, input) => {
      const p = e['prev' + n];
      if (p === undefined || p === null) return null;
      let c; try { c = coinFromPrev(kaspa, p, input.previousOutpoint); } catch (x) { throw lie('the lane feed sent a previous transaction that does not prove the coin input ' + n + ' spends (' + id.slice(0, 12) + '): ' + x.message); }
      const named = e['entry' + n];
      if (named && (spkHexOf(named.scriptPublicKey) !== c.spk || String(named.amount) !== c.amount)) throw lie('the lane feed named a coin for input ' + n + ' that is not the one its previous transaction made (' + id.slice(0, 12) + ')');
      stats.prevChecks++;
      return c;
    };
    const coin0 = !sender && in0 ? prevCoin(0, in0) : null;
    if (sender) {
      // a coin made by an earlier lane transaction (known here, so the feed need not name it): its spender must still have signed for it. An
      // unproven earlier transaction could have made a coin carrying anybody's script.
      // WHY THIS CHECK STAYS (fourteenth review, 1 Dec 2026). Under A2 (one honest node) and in a proven stretch it is redundant: the tip covers this
      // transaction's id, the id covers the payload and the outpoint, the outpoint's id covers the coin's script and amount, and consensus accepted
      // the transaction only with a valid signature by that key over a hash that, for every hash type Kaspa allows, includes this input's
      // outpoint, the coin's script and amount and the payload (sigcheck.js sighashOf). But A2 is not met by default: two nodes of one attacker
      // can show a branch mined at the floor, and a branch's blocks were never validated by any honest node, so its lane tips can commit to a
      // transaction that spends a user's lane coin with no valid signature at all. This check is then the only thing that keeps such a branch
      // from crediting an order to that user (c = 1, which state rules grant by); with it, a false state holds only the attacker's own orders
      // and real ones. Unproven stretches likewise. So it is not skipped for c = 1 (test/senders.test.mjs: "without a valid signature").
      stats.chained++;                                                 // (kept: a block sent again must find the coin still known)
      const tx = { ...t, inputs: t.inputs.map((x, i) => (i ? x : { ...x, verboseData: { utxoEntry: { amount: String(sender.amount), scriptPublicKey: sender.spk } } })) };
      const r = checkInput(tx, 0); stats.sigChecks++;
      if (r !== 'ok') throw lie('an order spends a coin of an earlier lane transaction without a valid signature for it (' + id.slice(0, 12) + ')');
      verified.add(0);
    }
    else if (coin0) {
      // The coin is from outside the lane, and the feed sent the transaction that made it: its id proves the coin's real script and amount (coinFromPrev),
      // so the signature is checked against THAT coin. A re-signed copy (someone else's signature for a coin they claim) fails here, whoever mined it, so
      // no mining proof is needed. A coin that is not a plain one counts for nobody, as on the node's full data (laneSenderOf).
      if (isPlainCoin(coin0.spk)) {
        const tx = { ...t, inputs: t.inputs.map((x, i) => (i ? x : { ...x, verboseData: { utxoEntry: { amount: coin0.amount, scriptPublicKey: coin0.spk } } })) };
        const r = checkInput(tx, 0); stats.sigChecks++;
        if (r === 'bad') throw lie('an order\'s signature does not match the coin its previous transaction made (' + id.slice(0, 12) + '): a re-signed copy');
        if (r === 'ok') { sender = { addr: addrOf(coin0.spk), spk: coin0.spk }; verified.add(0); proof = 'prev'; }
      }
    }
    else if (in0 && signedLikePlain(in0.signatureScript) && !(e.entry0 && isPlainCoin(spkHexOf(e.entry0.scriptPublicKey)))) {
      // signed like a plain single-key coin, but the feed names no such coin: without it the order would silently count for nobody, and the lane tip
      // (ids, versions, positions) would not show it. That is censorship by omission, so it is a lie.
      throw lie('the lane feed did not name the plain coin an order spends (' + id.slice(0, 12) + '): it would have dropped that order');
    }
    else if (in0 && e.entry0 && isPlainCoin(spkHexOf(e.entry0.scriptPublicKey))) {
      // The coin is from outside the lane, named by the feed with no previous transaction, and the signature too: the id covers neither. So the
      // signatures must be the ones a real block mined (txproof.js: the block's header and the merkle path to it). Then the signature is checked against
      // the named coin. (Weaker than the previous transaction: a miner who mines a re-signed copy could still mislead.) A feed that names a coin
      // and sends no proof is caught: it claims a coin it cannot back.
      if (!e.mined) throw lie('an order paid from a coin outside the lane is not proven mined (' + id.slice(0, 12) + '): no proof was sent');
      needMined();
      const tx = { ...t, inputs: t.inputs.map((x, i) => (i ? x : { ...x, verboseData: { utxoEntry: { amount: String(e.entry0.amount), scriptPublicKey: spkHexOf(e.entry0.scriptPublicKey) } } })) };
      const r = checkInput(tx, 0); stats.sigChecks++;
      if (r === 'bad') throw lie('the lane feed named a coin whose key did not sign the transaction (' + id.slice(0, 12) + ')');
      if (r === 'ok') { const spk = spkHexOf(e.entry0.scriptPublicKey); sender = { addr: addrOf(spk), spk }; proof = 'named'; }
    }
    // (rules version 14) a keep-alive renewal's second input is the renewer's coin (src/chain/indexer.js renewalOf): resolved like the first, from a lane
    // transaction already checked, from its previous transaction (`prev1`) or from the coin the feed names (`entry1`), whose signature is then checked. A feed that names none (one older than rules
    // 14) cannot be played: the page reads the node's full data instead, rather than count the renewal differently from it.
    let second = null;
    const in1 = t.inputs[1];
    if (t.inputs.length === 2 && /^00/.test(String(in0 && in0.signatureScript || '').toLowerCase())) {
      const key1 = in1.previousOutpoint.transactionId + ':' + in1.previousOutpoint.index;
      second = outs.get(key1) || null;
      // the second coin from outside the lane: from its previous transaction when the feed sends one (`prev1`, which decides it), else as the feed names it
      // (`entry1`, whose signature is checked but, unlike the first input's, not proven mined: the previous transaction closes that)
      const coin1 = second ? null : prevCoin(1, in1);
      const named1 = coin1 ? { amount: coin1.amount, scriptPublicKey: coin1.spk } : e.entry1;
      if (second) {
        // as the first input: a coin an earlier lane transaction made still needs its owner's signature
        outs.delete(key1); stats.chained++;
        const tx = { ...t, inputs: t.inputs.map((x, i) => (i !== 1 ? x : { ...x, verboseData: { utxoEntry: { amount: String(second.amount), scriptPublicKey: second.spk } } })) };
        const r = checkInput(tx, 1); stats.sigChecks++;
        if (r !== 'ok') throw lie('a renewal spends a coin of an earlier lane transaction without a valid signature for it (' + id.slice(0, 12) + ')');
        verified.add(1);
      }
      else if (named1) {
        const spk1 = spkHexOf(named1.scriptPublicKey);
        if (isP2pk(spk1)) {
          const tx = { ...t, inputs: t.inputs.map((x, i) => (i !== 1 ? x : { ...x, verboseData: { utxoEntry: { amount: String(named1.amount), scriptPublicKey: spk1 } } })) };
          const r = checkInput(tx, 1); stats.sigChecks++;
          if (r === 'bad') throw lie('the lane feed named a second coin whose key did not sign the transaction (' + id.slice(0, 12) + ')');
          if (r === 'ok') { second = { addr: addrOf(spk1), spk: spk1 }; if (coin1) verified.add(1); }
        } else second = { addr: null, spk: spk1 };                       // not a plain coin: no renewer, as on the node's full data
      } else throw new Error('the lane feed does not name the second coin of a script spend (an older feed): reading the node instead');
    }
    // every other signature script must be the mined one (above)
    if (t.inputs.some((x, i) => !verified.has(i))) needMined();
    t.outputs.forEach((o, i) => { const spk = spkHexOf(o.scriptPublicKey); if (isPlainCoin(spk)) outs.set(id + ':' + i, { addr: addrOf(spk), spk, amount: o.value }); });
    if (outs.size > 200000) for (const k of [...outs.keys()].slice(0, 50000)) outs.delete(k);
    stats.txs++;
    const known = (s, x) => ({ ...x, verboseData: { utxoEntry: { scriptPublicKey: s.spk, verboseData: s.addr ? { scriptPublicKeyAddress: s.addr } : {} } } });
    // Only what was checked here goes on. The feed's own `verboseData` on an input (which coin it spends, whose address that is) is NOT covered by the
    // transaction id, nor by the lane tip: passed on, it would let a feed relabel its own correctly signed order as anybody's. So it is dropped from
    // every input, and only a sender established above (a chained lane output, or a named coin whose signature checked) is put back.
    const bare = x => { const { verboseData: _unchecked, ...rest } = x; return rest; };
    return {
      ...t, verboseData: { transactionId: id }, fromFeed: true, minedBy,   // (its sender is checked here: the page's own signature check skips it)
      senderProof: proof === 'named' ? (linked ? 'linked' : 'mined') : proof, linkWanted, linkFor: proof,
      inputs: t.inputs.map((x, i) => (i === 0 && sender ? known(sender, bare(x)) : i === 1 && second ? known(second, bare(x)) : bare(x))),
    };
  }
  // A mining proof the feed sent without a parent path: asked of a node while it keeps those blocks. Without one, only an app whose record accepts
  // senders proven by work alone takes the order (senderProof 'mined'); for any other the feed is not believed for that block (as with a missing proof).
  async function settleLink(t) {
    const w = t.linkWanted, named = t.linkFor; delete t.linkWanted; delete t.linkFor;
    if (!w) return t;
    let links = null; if (linkOf) try { links = await linkOf(w.accepting.hash, w.mined); } catch { links = null; }
    if (links && !parentPathProblem(kaspa, { accepting: w.accepting, minedHash: w.mined, links, targetOk })) { stats.linkedByNode++; if (named === 'named') t.senderProof = 'linked'; return t; }
    if (workSenders) { stats.workOnly++; return t; }
    // HISTORY OLDER THAN NODES KEEP (1 Dec 2026). "Reading the node instead" is no way on for a block no node keeps any more: the node cannot list the
    // chain from there either, so an app whose lane started more than about 30 hours ago never opened ("cannot find header"). When the accepting
    // block is older than every honest node keeps (`olderThanKept`: createPruneJudge, below, by the verified tip and both nodes' pruning points) the
    // order is taken as the feed gives it, its sender proven by the mining header's work alone (senderProof 'mined', stats.unlinked, t.unlinked).
    // That is the trust an unproven stretch already rests on (a feed can leave such orders out or add its own): the page marks it so, and signing
    // waits on it unless the record tolerates unproven history (src/browser/host.js historyHold). A block nodes still keep needs its path, as before.
    let old = false; if (olderThanKept) try { old = await olderThanKept(w.accepting.daaScore); } catch { old = false; }
    if (old === true) { stats.unlinked = (stats.unlinked || 0) + 1; t.unlinked = true; return t; }
    throw new Error('the lane feed sent no parent path from the chain block that accepted an order (' + String(t.verboseData.transactionId).slice(0, 12) + ') to the block that mined it, and no node gave one: not believed (reading the node instead)');
  }

  return {
    stats,
    url: url,
    evidence: () => evidence.slice(),
    async getVirtualChainFromBlockV2({ startHash }) {
      const i = held.lastIndexOf(startHash);
      if (i < 0) held = [startHash]; else held.length = i + 1;
      const fromDaa = start && held.length === 1 && held[0] === start.hash && Number.isFinite(Number(start.daa)) ? Number(start.daa) : null;   // nothing received yet
      const r = await fetchImpl(url.replace(/\/$/, '') + '/lane?have=' + held.slice(-keep).join(',') + (fromDaa !== null ? '&daa=' + fromDaa : ''));
      const text = await r.text(); stats.bytes += text.length; stats.polls++;
      if (!r.ok) throw new Error('lane feed: ' + r.status + ' ' + text.slice(0, 120));
      const j = JSON.parse(text);
      const removed = Array.isArray(j.removed) ? j.removed : [];
      if (removed.length) {
        const gone = new Set(removed), k = held.findIndex(h => gone.has(h));
        if (k <= 0 || held.slice(k).some(h => !gone.has(h))) throw lie('the lane feed removed blocks that are not the newest it sent');
        held.length = k;
        evidence = evidence.filter(x => !gone.has(x.hash));
      }
      if (fromDaa !== null && (j.blocks || []).some(b => !(Number(b.daaScore) > fromDaa))) throw lie('the lane feed answered from before the start it was given');
      const blocks = [];
      for (const b of j.blocks || []) {
        const txs = [];
        for (const e of b.txs || []) txs.push(await settleLink(checkTx(e, b)));
        const ctx = txs.length ? { blueScore: String(b.blueScore), daaScore: String(b.daaScore), parentTimestamp: String(b.parentTimestamp), parentSeqCommit: b.parentSeqCommit,
          txs: b.txs.map((e, k) => ({ transactionId: txs[k].verboseData.transactionId, version: Number(txs[k].version), mergeIndex: Number(e.mergeIndex) })) } : null;
        if (ctx) for (let k = 1; k < ctx.txs.length; k++) if (!(ctx.txs[k].mergeIndex > ctx.txs[k - 1].mergeIndex)) throw lie('the lane feed sent positions out of order');
        blocks.push({ chainBlockHeader: { hash: b.hash, daaScore: String(b.daaScore) }, acceptedTransactions: txs, laneCtx: ctx });
        held.push(b.hash);
        // the block's own headers and lane proof, if the feed sent them: kept, unchecked, until the feed is to be blamed (feedConflict)
        if (b.end && typeof b.end === 'object') { evidence.push({ hash: b.hash, daa: String(b.daaScore), blue: String(b.blueScore), end: unplain(b.end) }); if (evidence.length > 8) evidence.shift(); stats.evidence = (stats.evidence || 0) + 1; }
      }
      if (held.length > 4000) held.splice(0, held.length - 4000);
      return { removedChainBlockHashes: removed, chainBlockAcceptedTransactions: blocks };
    },
  };
}

// ---- were the blocks that mined orders ever published?
// A block's header and merkle path prove an order's signatures were mined (txproof.js), and its work is checked against the chain's difficulty; but work
// alone does not show the block was published. A block kept private, at a target up to EASY_FACTOR times easier than the chain's, could carry
// re-signed copies of many orders for a fraction of one block's work. So every block said to have mined an order paid from outside the lane must also be
// known to EVERY node that is not its source: a feed's block to both nodes (either may be the feed's accomplice, so neither alone may vouch for it), the
// first node's block to the second node (the first node is its source); with no second node yet, a feed's block to the first node, and the first
// node's own waits. Unknown to any node asked (it answers that it has no such header) while the block that accepted the order is recent
// (MINED_RECENT_DAA), it was never published, and whoever sent it lied. A node that does not answer is asked again, but only until MINED_GRACE_DAA past
// the settling time (about five minutes): silence is no vouching, so a dishonest node cannot keep a private block pending for ever by not answering.
// (Until 1 Dec 2026, eighth review: with a second node only the second node was asked about a feed's block, and silence kept it pending, so a second
// node working with the feed let a private block pass.) Older blocks may already be pruned (nodes keep about a day and a half), so those are counted,
// not judged. A block just accepted is given MINED_SETTLE_DAA to reach every node first. `daa`: the accepting chain block's DAA score (checked by the
// lane proofs), never the mined header's own, which whoever made it chose. A dishonest node can halt the app this way (it says "unknown"), as with
// every check it joins: that is liveness, not safety.
export const MINED_RECENT_DAA = 24 * 3600 * 10, MINED_SETTLE_DAA = 600, MINED_GRACE_DAA = 3000;
export function createMinedCheck({ node, witness = null, onLie = () => {}, recent = MINED_RECENT_DAA, settle = MINED_SETTLE_DAA, grace = MINED_GRACE_DAA }) {
  const wit = () => (typeof witness === 'function' ? witness() : witness);
  const pending = new Map(), done = new Set();
  const stats = { confirmed: 0, old: 0, unchecked: 0, pending: 0 };
  // true: it has the block; false: it says it has no such header; null: no answer (asked again later)
  const knows = async (n, hash) => {
    try { const r = await n.getBlock({ hash, includeTransactions: false }); return !!(r && r.block && r.block.header); }
    catch (e) { return /cannot find|not found/i.test(String((e && e.message) || e)) ? false : null; }
  };
  return {
    stats,
    note(hash, daa, who) { const h = String(hash).toLowerCase(); if (!/^[0-9a-f]{64}$/.test(h) || done.has(h) || pending.has(h)) return; pending.set(h, { daa: Number(daa), who }); stats.pending = pending.size; },
    async check() {
      if (!pending.size) return;
      const w = wit();
      let now = null;
      for (const n of [w, node].filter(Boolean)) { try { now = Number((await n.getBlockDagInfo()).virtualDaaScore); break; } catch { /* the next */ } }
      if (now === null) return;
      for (const [h, m] of [...pending]) {
        const finish = k => { pending.delete(h); done.add(h); stats[k]++; };
        if (now - m.daa < settle) continue;
        const asked = m.who === 'feed' ? [node, w].filter(Boolean) : w ? [w] : [];   // every node but the block's own source
        if (!asked.length) { if (now - m.daa > recent) finish('unchecked'); continue; }   // the node's own, and no second node yet
        const said = [];
        for (const n of asked) said.push(await knows(n, h));
        if (said.every(r => r === true)) { finish('confirmed'); continue; }
        if (now - m.daa > recent) { finish('old'); continue; }
        const unknown = said.some(r => r === false), silent = now - m.daa > settle + grace;
        if (!unknown && !silent) continue;                                   // a node did not answer: asked again, within the grace
        const who = asked.length === 2 ? (said[0] !== true && said[1] !== true ? 'either node' : said[0] !== true ? 'the first node' : 'the second node')
          : asked[0] === w ? 'the second node' : 'the node';
        finish('unchecked');
        onLie('the block said to have mined an order (' + h.slice(0, 12) + ') is ' + (unknown ? 'unknown to ' : 'not vouched for in time by ') + who
          + ': it was never published, so those signatures are not the ones the chain accepted', m.who);   // (a dishonest node can cause this too, as with every check it joins)
        return;
      }
      stats.pending = pending.size;
      if (done.size > 20000) done.clear();
    },
  };
}

/**
 * IS A BLOCK OLDER THAN NODES KEEP? (1 Dec 2026) createPruneJudge({ nodes, verifiedTipDaa }) -> async daa => true only when no rule says every honest
 * node still keeps a block at that DAA score (WHO SAYS A BLOCK IS PRUNED, above, the other way round): not younger than PRUNING_DEPTH_DAA by the
 * verified tip (`verifiedTipDaa()`, the light client's, or null), not newer than any node's own pruning point by PRUNE_MARGIN_DAA, and at least one
 * of them placing it below. Either node's pruning point can only make a block count as kept: a node naming a recent one widens nothing while the
 * other node or the verified tip says otherwise, and one naming an old one only makes the page insist on a path (liveness, not safety).
 * `nodes`: the nodes, or a function giving them (null entries skipped).
 */
export function createPruneJudge({ nodes, verifiedTipDaa = () => null, margin = PRUNE_MARGIN_DAA, cacheMs = 60000 }) {
  const seen = new WeakMap();                                         // node -> { at, daa } of its pruning point (asked once a minute)
  const pointOf = async n => {
    const c = seen.get(n); if (c && Date.now() - c.at < cacheMs) return c.daa;
    try { const pp = (await n.getBlockDagInfo()).pruningPointHash; const daa = BigInt((await n.getBlock({ hash: pp, includeTransactions: false })).block.header.daaScore); seen.set(n, { at: Date.now(), daa }); return daa; }
    catch { return c ? c.daa : null; }
  };
  return async daa => {
    let d; try { d = BigInt(daa); } catch { return false; }
    const tip = verifiedTipDaa();
    let below = false;
    if (tip !== null && tip !== undefined) { if (d > BigInt(tip) - PRUNING_DEPTH_DAA + margin) return false; below = true; }
    for (const n of (typeof nodes === 'function' ? nodes() : nodes || []).filter(Boolean)) {
      const pd = await pointOf(n);
      if (pd === null) continue;
      if (d > pd + margin) return false;
      below = true;
    }
    return below;
  };
}

/**
 * Where a lane world's page reads its world: the lane feeds it knows (`feeds`: URLs, tried in order), and the node's full data when none answers. Shaped like
 * the node calls an indexer makes. A feed that fails is left alone for `retryMs` and tried again later; a feed caught lying (a transaction that does not hash
 * to its id, a sender that did not sign) is never asked again (`ban` does the same for one the lane check caught). Switching between a feed and the node is
 * seamless: the indexer plays both with the same rules. stats.using: the feed's URL, or 'node'.
 * A feed may also be given as { url, fetchImpl }: a lane archive on Arweave (lanearchive.js) answers that way, as a feed, and is checked as one.
 */
// `olderThanKept(daa)` (createPruneJudge): for the feeds, so a block older than every node keeps needs no parent path (settleLink)
export function createLaneSource({ kaspa, node, feeds, subnetworkId, network, fetchImpl, retryMs = 120000, start = null, targetOk, workSenders = false, olderThanKept = null, log = () => {} }) {
  const linkOf = (a, m) => fetchParentPath(node, a, m);            // a parent path the feed did not send, from the node while it keeps those blocks
  const list = feeds.map(f => {
    const url = typeof f === 'string' ? f : f.url, fi = typeof f === 'string' ? fetchImpl : f.fetchImpl;
    return { url, rpc: createLaneFeedRpc({ kaspa, url, subnetworkId, network, start, linkOf, workSenders, olderThanKept, ...(targetOk ? { targetOk } : {}), ...(fi ? { fetchImpl: fi } : {}) }), downUntil: 0, banned: false };
  });
  const stats = { using: null, fails: 0, lies: 0, switches: 0, feeds: list.map(c => c.rpc.stats), bytes: 0 };
  const use = u => { if (stats.using !== u) { if (stats.using !== null) stats.switches++; log('lane world: reading from ' + u); stats.using = u; } };
  return {
    stats,
    get url() { return node.url; },
    getBlock: a => node.getBlock(a),
    getSeqCommitLaneProof: a => node.getSeqCommitLaneProof(a),
    ban(url) { const c = list.find(x => x.url === url); if (c) c.banned = true; },
    // the blocks the feed in use sent with headers and a lane proof of their own (feedConflict); [] while the node is read
    evidence() { const c = list.find(x => x.url === stats.using); return c ? c.rpc.evidence() : []; },
    async getVirtualChainFromBlockV2(args) {
      const ask = async c => {
        try { const r = await c.rpc.getVirtualChainFromBlockV2(args); c.downUntil = 0; use(c.url); stats.bytes = list.reduce((a, x) => a + x.rpc.stats.bytes, 0); return r; }
        catch (e) {
          if (e && e.lie) { c.banned = true; stats.lies++; log('lane feed ' + c.url + ' lied: ' + e.message); }
          else { c.downUntil = Date.now() + retryMs; stats.fails++; log('lane feed ' + c.url + ' did not answer: ' + String((e && e.message) || e).slice(0, 100)); }
          return null;
        }
      };
      for (const c of list) {
        if (c.banned || Date.now() < c.downUntil) continue;
        const r = await ask(c); if (r) return r;
      }
      use('node');
      try { return await node.getVirtualChainFromBlockV2({ ...args, dataVerbosityLevel: 'Full' }); }
      catch (e) {
        // OLDER THAN NODES KEEP (1 Dec 2026): the node no longer has the block the lane is read from (an app's start, or a lane block, more than about
        // 30 hours old). It never will again, so every feed and archive not caught lying is asked once more at once, resting after a failure or not,
        // rather than failing the app
        const why = String((e && e.message) || e);
        if (!/cannot find|not found/i.test(why)) throw e;
        for (const c of list) { if (c.banned) continue; const r = await ask(c); if (r) return r; }
        throw new Error('the node no longer keeps block ' + String(args && args.startHash || '').slice(0, 12) + ' (nodes keep about 30 hours), where this lane is read from, and no feed or archive of the lane answered: reload to try again (' + why.slice(0, 100) + ')');
      }
    },
  };
}
