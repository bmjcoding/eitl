// The real Kubernetes substrate code (substrates/kubernetes), driven from the EITL tests so the Python fake
// can't drift from it silently. Run with node (it strips the .ts types):
//   node substrate_boundary.mjs <blacksand worktree> <mode> <JSON payload>
// Prints one JSON answer. Kubernetes is the substrate's own scripted cluster
// (test/fake-cluster.ts); nothing here reaches a real one.
//   admission      [{argv, inputs: {name: size}, timeout}]   -> [accepted?]   (checkSpec)
//   receipt-names  {root, keys}                               -> [receipt dir] (receiptDir)
//   paused         {dir}  a sender paused after its claim, its runner clock past the deadline:
//                  -> {status (receiptStatus while paused), after (the sender, released)}
//   lost-api       {args} our `k8s run` arguments; the API goes away after dispatch
//                  -> {status, complete, cleanup, objects_left}   (runSpec + runOnce)
//   request-digest [args] lists of our `k8s run` arguments    -> [requestDigest(runSpec(args))]
//   claim          {args} a real durable claim, its runner stopped before the first API call
//                  -> the claim as readReceipt reads it      (runSpec + runOnce + readReceipt)

import path from "node:path";
import { pathToFileURL } from "node:url";

const [root, mode, payloadText] = process.argv.slice(2);
const payload = JSON.parse(payloadText);
// Blacksand main ff76485 and later: the substrate lives in substrates/kubernetes.
const load = (file) => import(pathToFileURL(path.join(root, "substrates/kubernetes", file)).href);
const { checkSpec, requestDigest, runOnce } = await load("src/run.ts");
const { runSpec } = await load("src/command.ts");
const { provisionReceipts, receiptDir, receiptStatus, readReceipt } = await load("src/receipt.ts");
const { commandSpec, fakeCluster, workspaceTar } = await load("test/fake-cluster.ts");

const deps = (kubectl, now, hex) => ({
  kubectl, now, randomHex: (n) => hex.repeat(n * 2),
  bundle: async () => { throw new Error("unused"); }, progress: () => {}, sleep: async () => {},
});

let answer;
if (mode === "admission") {
  answer = payload.map(({ argv, inputs, timeout }) => {
    const files = Object.fromEntries(Object.entries(inputs).map(([name, size]) => [name, Buffer.alloc(size)]));
    try {
      checkSpec(commandSpec(path.join(root, "never-created-by-eitl-tests"), { timeoutSeconds: timeout, command: { argv, inputs: files } }));
      return true;
    } catch {
      return false;
    }
  });
} else if (mode === "receipt-names") {
  answer = payload.keys.map((key) => path.basename(receiptDir(payload.root, key)));
} else if (mode === "paused") {
  const receipts = provisionReceipts(path.join(payload.dir, "receipts"));
  const spec = commandSpec(receiptDir(receipts, "paused"), { key: "paused" });
  const cluster = fakeCluster("", workspaceTar({ "out/decision.json": "{}\n" }));
  let release, reached, first = true;
  const gate = new Promise((r) => (release = r));
  const entered = new Promise((r) => (reached = r));
  let runnerNow = Date.now();
  const pending = runOnce(spec, deps(async (args, options) => {
    if (first) { first = false; reached(); await gate; } // paused after its durable claim
    return cluster.kubectl(args, options);
  }, () => runnerNow, "a"));
  await entered;
  runnerNow = Date.parse(readReceipt(spec.out).claim.deadline) + 1000; // the runner's clock jumps
  const status = await receiptStatus(receipts, "paused", cluster.kubectl, runnerNow);
  release();
  const record = await pending;
  answer = { status, after: { complete: record.run.complete, status: record.run.status,
    creates: cluster.calls.filter((c) => c.args[0] === "create").length } };
} else if (mode === "lost-api") {
  const spec = runSpec(payload.args.filter((a) => a !== "--json"));
  const live = fakeCluster("", workspaceTar({}));
  let disconnected = false;
  const record = await runOnce(spec, deps(async (args, options) => {
    if (args[0] === "exec" && args.at(-1) === "run") disconnected = true;
    if (disconnected) return { status: 1, stdout: Buffer.alloc(0), stderr: "API unavailable after dispatch" };
    return live.kubectl(args, options);
  }, () => Date.now(), "b"));
  answer = { status: record.run.status, complete: record.run.complete, cleanup: record.cleanup.status,
    objects_left: live.objects.length };
} else if (mode === "request-digest") {
  answer = payload.map((args) => requestDigest(runSpec(args.filter((a) => a !== "--json"))));
 } else if (mode === "receipt-replay") {
  const spec = runSpec(payload.args.filter((a) => a !== "--json"));
  const cluster = fakeCluster("", workspaceTar({"out/argv.json": "[]\n"}));
  const base = cluster.kubectl;
  const record = await runOnce(spec, deps(async (args, options) => {
    const result = await base(args, options);
    if (payload.failed && args[0] === "exec" && args.at(-1) === "run") return {...result, status: 7};
    return result;
  }, () => Date.now(), "d"));
  let forbidden_calls = 0;
  const forbid = () => { forbidden_calls++; throw new Error("dispatch dependency called during replay"); };
  const replay = runSpec([...payload.args.filter((a) => a !== "--json"), "--replay-only"]);
  const replayed = await runOnce(replay, {kubectl: forbid, now: forbid, randomHex: forbid,
    bundle: forbid, progress: forbid, sleep: forbid});
  answer = {record, replayed, forbidden_calls, digest: requestDigest(spec), replay_digest: requestDigest(replay)};
} else if (mode === "claim") {
  const spec = runSpec(payload.args.filter((a) => a !== "--json"));
  let reached;
  const entered = new Promise((r) => (reached = r));
  void runOnce(spec, deps(async () => { reached(); await new Promise(() => {}); }, () => Date.now(), "c"));
  await entered; // claimed, and stopped forever before its first API call: no record
  answer = readReceipt(spec.out).claim;
} else {
  throw new Error(`unknown mode ${mode}`);
}
process.stdout.write(JSON.stringify(answer));
