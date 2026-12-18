// Tests of the gRPC-web requests and answers in scripts/testnet.js, against fixed bytes.
// Run: node --test "tools/*.test.mjs"
import assert from "node:assert/strict";
import test from "node:test";
import { addressUtxos, addressUtxosArg, blockRange, blocks, call, fields, frame, latestBlock, repeated, sendTransaction, serverInfo, transaction, txFilter } from "../scripts/testnet.js";

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const URL = "https://example.test";
const TIP = frame(Uint8Array.of(0x08, 0xac, 0x02)); // BlockID with height 300

test("frame: a flag byte 0, a 4-byte big-endian length, then the message", () => {
  assert.equal(hex(frame(Uint8Array.of(1, 2, 3))), "0000000003010203");
  assert.equal(hex(frame(new Uint8Array(0))), "0000000000");
});

test("GetLatestBlock sends an empty ChainSpec and reads the height", async () => {
  let sent;
  const tip = await latestBlock(URL + "/", async (url, init) => {
    sent = { url, body: init.body, headers: init.headers };
    return answer([TIP, trailer("0")]);
  });
  assert.equal(sent.url, `${URL}/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock`);
  assert.equal(hex(sent.body), "0000000000");
  assert.equal(sent.headers["content-type"], "application/grpc-web+proto");
  assert.equal(sent.headers["x-grpc-web"], "1");
  assert.equal(tip.height, 300);
});

test("BlockRange: two BlockIDs, field 1 and field 2, heights as varints", () => {
  assert.equal(hex(blockRange(1, 3)), "0a02080112020803");
  // 4,658,536 = 0x471568, the varint e8 aa 9c 02.
  assert.equal(hex(blockRange(4658536, 4658538)), "0a0508e8aa9c02" + "120508eaaa9c02");
});

test("TxFilter: the hash is field 3", () => {
  const hash = Uint8Array.from({ length: 32 }, (_, i) => i);
  assert.equal(hex(txFilter(hash)), "1a20" + hex(hash));
});

test("GetTransaction sends the TxFilter and reads data and height", async () => {
  let body;
  const tx = await transaction(Uint8Array.of(9, 8), URL, async (_url, init) => {
    body = init.body;
    return answer([frame(Uint8Array.of(0x0a, 2, 0xaa, 0xbb, 0x10, 7)), trailer("0")]);
  });
  assert.equal(hex(body), "00000000041a020908");
  assert.equal(hex(tx.data), "aabb");
  assert.equal(tx.height, 7);
  assert.equal(tx.chain, "main");
});

test("GetTransaction: height 0 is the mempool, and the fork sentinel stays a fork", async () => {
  const one = async (...bytes) => transaction(Uint8Array.of(1), URL, async () => answer([frame(Uint8Array.of(0x0a, 0, ...bytes)), trailer("0")]));
  assert.deepEqual(await one(), { data: new Uint8Array(0), height: 0, chain: "mempool" });
  // 0xffffffffffffffff as a varint: nine bytes of 0xff and a 0x01.
  const fork = await one(0x10, ...Array(9).fill(0xff), 0x01);
  assert.deepEqual([fork.height, fork.chain], [null, "fork"]);
});

test("fields reads a varint and a bytes field", () => {
  const f = fields(Uint8Array.of(0x08, 0x96, 0x01, 0x12, 2, 0xde, 0xad));
  assert.equal(f[1], 150n);
  assert.equal(hex(f[2]), "dead");
  assert.throws(() => fields(Uint8Array.of(0x12, 5, 1)), /past the message/);
});

test("call: a stream split in one-byte chunks yields each message", async () => {
  const chunks = [...concat([frame(Uint8Array.of(1)), frame(Uint8Array.of(2, 3)), trailer("0")])].map((b) => Uint8Array.of(b));
  assert.deepEqual(await collect(answer(chunks)), [[1], [2, 3]]);
});

test("call: Trailers-Only, an empty body with the status in the headers", async () => {
  assert.deepEqual(await collect(answer([], { "grpc-status": "0" })), []);
  await assert.rejects(collect(answer([], { "grpc-status": "14", "grpc-message": "down" })), /grpc-status 14 down/);
  const res = answer([], { "grpc-status": "14" });
  await assert.rejects(collect(res), /grpc-status 14/);
  assert.equal(res.bodyCancelled, 1);
});

test("call: each failure is an error", async () => {
  await assert.rejects(collect({ ok: false, status: 415 }), /HTTP 415/);
  const bad = Object.assign(answer([]), { ok: false, status: 503 });
  await assert.rejects(collect(bad), /HTTP 503/);
  assert.equal(bad.bodyCancelled, 1);
  await assert.rejects(collect(answer([trailer("14")])), /grpc-status 14/);
  await assert.rejects(collect(answer([frame(Uint8Array.of(1))])), /ended with no status/);
  await assert.rejects(collect(answer([frame(Uint8Array.of(1, 2, 3)).subarray(0, 6)])), /inside a message/);
  const noStatus = frame(new TextEncoder().encode("x"));
  noStatus[0] = 0x80;
  await assert.rejects(collect(answer([noStatus])), /trailer with no status/);
  const compressed = frame(Uint8Array.of(1));
  compressed[0] = 1;
  await assert.rejects(collect(answer([compressed, trailer("0")])), /compressed/);
});

test("a non-zero trailer after a message is an error, also for a one-answer call", async () => {
  await assert.rejects(collect(answer([frame(Uint8Array.of(1)), trailer("2")])), /grpc-status 2/);
  // Another field with the name "x-grpc-status" must not hide the real status, or stand for it.
  const two = frame(new TextEncoder().encode("x-grpc-status: 0\r\ngrpc-status: 14\r\n"));
  two[0] = 0x80;
  await assert.rejects(collect(answer([two])), /grpc-status 14/);
  const only = frame(new TextEncoder().encode("x-grpc-status: 0\r\n"));
  only[0] = 0x80;
  await assert.rejects(collect(answer([only])), /trailer with no status/);
  await assert.rejects(latestBlock(URL, async () => answer([TIP, trailer("2")])), /grpc-status 2/);
});

test("a caller that stops early closes the stream", async () => {
  const res = answer([frame(Uint8Array.of(1)), frame(Uint8Array.of(2)), trailer("0")]);
  for await (const _ of blocks(1, 2, URL, async () => res)) break;
  assert.equal(res.cancelled, 1);
});

test("latestBlock: an answer with no height is an error", async () => {
  await assert.rejects(latestBlock(URL, async () => answer([frame(new Uint8Array(0)), trailer("0")])), /no height/);
});

// A trailer frame: flag 0x80, then the text "grpc-status: N".
const ascii = (text) => [...new TextEncoder().encode(text)];

test("GetLightdInfo: the branch ID is hex text in field 6, the height is field 7", async () => {
  // consensusBranchId "42e13092" and blockHeight 4,743,799 (the varint f7 c4 a1 02).
  const info = Uint8Array.of(0x32, 8, ...ascii("42e13092"), 0x38, 0xf7, 0xc4, 0xa1, 0x02);
  assert.deepEqual(await serverInfo(URL, async () => answer([frame(info), trailer("0")])), { branchId: 0x42e13092, height: 4743799 });
  await assert.rejects(serverInfo(URL, async () => answer([frame(Uint8Array.of(0x38, 5)), trailer("0")])), /no branch ID/);
});

test("GetAddressUtxos: each address is field 1 of the request, each coin is field 1 of the answer", async () => {
  assert.equal(hex(addressUtxosArg(["ab", "c"])), "0a026162" + "0a0163");
  const txid = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  // One coin: txid, index 2, valueZat 130000 (the varint d0 f7 07), height 300, address "tmA".
  const coin = [0x0a, 32, ...txid, 0x10, 2, 0x20, 0xd0, 0xf7, 0x07, 0x28, 0xac, 0x02, 0x32, 3, ...ascii("tmA")];
  const list = Uint8Array.from([0x0a, coin.length, ...coin, 0x0a, coin.length, ...coin]);
  let sent;
  const coins = await addressUtxos(["tmA"], URL, async (url, init) => {
    sent = { url, body: init.body };
    return answer([frame(list), trailer("0")]);
  });
  assert.equal(sent.url, `${URL}/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetAddressUtxos`);
  assert.equal(hex(sent.body), "0000000005" + "0a03746d41");
  assert.equal(coins.length, 2);
  assert.deepEqual(coins[0], { address: "tmA", txid, index: 2, value: 130000n, height: 300 });
  // An address with no coins: an empty list.
  assert.deepEqual(await addressUtxos(["tmA"], URL, async () => answer([frame(new Uint8Array(0)), trailer("0")])), []);
});

test("repeated gives each value of one field", () => {
  const values = repeated(Uint8Array.of(0x0a, 1, 7, 0x10, 5, 0x12, 1, 9, 0x0a, 2, 8, 8), 1);
  assert.deepEqual(values.map((value) => [...value]), [[7], [8, 8]]);
});

test("SendTransaction sends the bytes in field 1, and a code other than 0 is an error", async () => {
  let body;
  const ok = await sendTransaction(Uint8Array.of(5, 0, 0, 0x80), URL, async (_url, init) => {
    body = init.body;
    return answer([frame(Uint8Array.of(0x12, 4, ...ascii("txid"))), trailer("0")]);
  });
  assert.equal(hex(body), "0000000006" + "0a0405000080");
  assert.equal(ok, "txid");
  // errorCode -26 as an int32 varint (ten bytes), and a message.
  const refused = Uint8Array.of(0x08, 0xe6, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x12, 3, ...ascii("bad"));
  await assert.rejects(sendTransaction(Uint8Array.of(1), URL, async () => answer([frame(refused), trailer("0")])), /refused the transaction \(-26\)\. bad/);
});

function trailer(status) {
  const out = frame(new TextEncoder().encode(`grpc-status: ${status}\r\n`));
  out[0] = 0x80;
  return out;
}
const concat = (parts) => Uint8Array.from(parts.flatMap((p) => [...p]));
async function collect(res) {
  const got = [];
  for await (const m of call(URL, "M", [], async () => res)) got.push([...m]);
  return got;
}
// A fetch answer. `cancelled` counts the calls of reader.cancel().
function answer(chunks, headers = {}) {
  let i = 0;
  const res = {
    ok: true,
    status: 200,
    headers: new Headers(headers),
    cancelled: 0,
    bodyCancelled: 0,
    body: {
      cancel: async () => void res.bodyCancelled++,
      getReader: () => ({
        read: async () => (i < chunks.length ? { value: chunks[i++], done: false } : { done: true }),
        cancel: async () => void res.cancelled++,
      }),
    },
  };
  return res;
}
