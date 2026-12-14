// Testnet connection: three lightwalletd calls over gRPC-web with fetch, in plain JavaScript.
// Message tags are from walletrpc/service.proto at lightwallet-protocol v0.6.0 (299805c).

// The only Testnet endpoint with CORS today. To use another server, change this line.
export const ENDPOINT = "https://zcash-testnet.chainsafe.dev";

export const SERVICE = "cash.z.wallet.sdk.rpc.CompactTxStreamer";

function varint(n) {
  const out = [];
  let v = BigInt(n);
  while (v > 127n) {
    out.push(Number(v & 127n) | 128);
    v >>= 7n;
  }
  out.push(Number(v));
  return out;
}

const blockId = (height) => [0x08, ...varint(height)];
export const blockRange = (start, end) => {
  const a = blockId(start);
  const b = blockId(end);
  return [0x0a, a.length, ...a, 0x12, b.length, ...b];
};
export const txFilter = (hash) => [0x1a, ...varint(hash.length), ...hash];

// The gRPC-web frame: one flag byte (0 for data), a 4-byte big-endian length, then the message.
export function frame(msg) {
  const out = new Uint8Array(5 + msg.length);
  new DataView(out.buffer).setUint32(1, msg.length);
  out.set(msg, 5);
  return out;
}

// Reads the varint and bytes fields of one message. The result maps a field number to a BigInt or a Uint8Array.
export function fields(msg) {
  const out = {};
  let i = 0;
  const readVarint = () => {
    let v = 0n;
    let shift = 0n;
    for (;;) {
      if (i >= msg.length) throw new Error("a field runs past the message");
      const byte = msg[i++];
      v |= BigInt(byte & 127) << shift;
      shift += 7n;
      if (!(byte & 128)) return v;
    }
  };
  while (i < msg.length) {
    const tag = Number(readVarint());
    if ((tag & 7) === 0) out[tag >> 3] = readVarint();
    else if ((tag & 7) === 2) {
      const n = Number(readVarint());
      if (i + n > msg.length) throw new Error("a field runs past the message");
      out[tag >> 3] = msg.subarray(i, i + n);
      i += n;
    } else throw new Error("unexpected field type");
  }
  return out;
}

// Yields each message of a gRPC-web response as it arrives. An empty body with grpc-status in the headers
// is a valid empty answer. A status other than 0, in the headers or in a trailer frame, is an error.
export async function* call(endpoint, method, request, fetchImpl = fetch) {
  const res = await fetchImpl(`${endpoint.replace(/\/$/, "")}/${SERVICE}/${method}`, {
    method: "POST",
    headers: { "content-type": "application/grpc-web+proto", "x-grpc-web": "1" },
    body: frame(Uint8Array.from(request)),
  });
  const refuse = async (message) => {
    await res.body?.cancel().catch(() => {}); // an answer that is refused is not read
    throw new Error(message);
  };
  if (!res.ok) await refuse(`${method}: HTTP ${res.status}`);
  const status = res.headers.get("grpc-status");
  if (status !== null && status !== "0") {
    await refuse(`${method}: grpc-status ${status} ${res.headers.get("grpc-message") ?? ""}`);
  }
  const reader = res.body.getReader();
  try {
    let buf = new Uint8Array(0);
    let sawTrailer = false;
    for (;;) {
      const { value, done } = await reader.read();
      if (value) {
        const next = new Uint8Array(buf.length + value.length);
        next.set(buf);
        next.set(value, buf.length);
        buf = next;
      }
      while (buf.length >= 5) {
        const len = new DataView(buf.buffer, buf.byteOffset).getUint32(1);
        if (buf.length < 5 + len) break;
        const body = buf.subarray(5, 5 + len);
        if (buf[0] & 1) throw new Error(`${method}: a compressed message`);
        if (buf[0] & 0x80) {
          sawTrailer = true;
          const text = new TextDecoder().decode(body);
          const m = /(?:^|\n)grpc-status:\s*(\d+)/i.exec(text);
          if (!m) throw new Error(`${method}: a trailer with no status`);
          if (m[1] !== "0") throw new Error(`${method}: grpc-status ${m[1]} ${text.trim()}`);
        } else {
          yield body.slice();
        }
        buf = buf.subarray(5 + len);
      }
      if (done) break;
    }
    if (buf.length) throw new Error(`${method}: the response ends inside a message`);
    if (!sawTrailer && status === null) throw new Error(`${method}: the response ended with no status`);
  } finally {
    // A caller that stops early, or an error, closes the stream.
    await reader.cancel().catch(() => {});
  }
}

// The one message of an answer. The loop reads to the end, so the trailer status is checked.
async function only(stream, method) {
  let message;
  for await (const m of stream) message ??= m;
  if (!message) throw new Error(`${method} returned nothing`);
  return message;
}

// The tip of the chain: { height, hash }. The request is an empty ChainSpec.
export async function latestBlock(endpoint = ENDPOINT, fetchImpl = fetch) {
  const f = fields(await only(call(endpoint, "GetLatestBlock", [], fetchImpl), "GetLatestBlock"));
  if (!f[1]) throw new Error("GetLatestBlock: the answer has no height");
  return { height: Number(f[1]), hash: f[2] ?? new Uint8Array(0) };
}

// Yields each compact block from start to end (inclusive) as raw protobuf bytes.
export const blocks = (start, end, endpoint = ENDPOINT, fetchImpl = fetch) =>
  call(endpoint, "GetBlockRange", blockRange(start, end), fetchImpl);

// One full transaction: { data, height, chain }. The txid is 32 bytes in the order of CompactTx.hash.
// RawTransaction.height is 0 in the mempool and 0xffffffffffffffff on a fork (lightwallet-protocol v0.6.0).
// Thus chain is "main" (height is a Number), "mempool" (height 0) or "fork" (height null).
export async function transaction(txidBytes, endpoint = ENDPOINT, fetchImpl = fetch) {
  const f = fields(await only(call(endpoint, "GetTransaction", txFilter(txidBytes), fetchImpl), "GetTransaction"));
  const raw = f[2] ?? 0n;
  const chain = raw === 0n ? "mempool" : raw === 0xffffffffffffffffn ? "fork" : "main";
  return { data: f[1] ?? new Uint8Array(0), height: chain === "fork" ? null : Number(raw), chain };
}

// Each value of a repeated bytes field of one message. `fields` keeps the last value only.
export function repeated(msg, field) {
  const out = [];
  let i = 0;
  const readVarint = () => {
    let v = 0n;
    let shift = 0n;
    for (;;) {
      if (i >= msg.length) throw new Error("a field runs past the message");
      const byte = msg[i++];
      v |= BigInt(byte & 127) << shift;
      shift += 7n;
      if (!(byte & 128)) return v;
    }
  };
  while (i < msg.length) {
    const tag = Number(readVarint());
    if ((tag & 7) === 0) readVarint();
    else if ((tag & 7) === 2) {
      const n = Number(readVarint());
      if (i + n > msg.length) throw new Error("a field runs past the message");
      if (tag >> 3 === field) out.push(msg.subarray(i, i + n));
      i += n;
    } else throw new Error("a field has a type that the demo does not read");
  }
  return out;
}

const text = (bytes) => new TextDecoder().decode(bytes ?? new Uint8Array(0));
const bytesField = (tag, bytes) => [tag, ...varint(bytes.length), ...bytes];

// The state of the server: { branchId, height }. The request is an empty message.
// LightdInfo.consensusBranchId (field 6) is hex text. LightdInfo.blockHeight is field 7.
export async function serverInfo(endpoint = ENDPOINT, fetchImpl = fetch) {
  const f = fields(await only(call(endpoint, "GetLightdInfo", [], fetchImpl), "GetLightdInfo"));
  const branch = text(f[6]);
  if (!/^[0-9a-f]{8}$/i.test(branch) || !f[7]) throw new Error("GetLightdInfo: the answer has no branch ID or no height");
  return { branchId: parseInt(branch, 16), height: Number(f[7]) };
}

// GetAddressUtxosArg: each address is field 1. With no start height and no limit, the server gives each coin.
export const addressUtxosArg = (addresses) => addresses.flatMap((address) => bytesField(0x0a, new TextEncoder().encode(address)));

// The coins of transparent addresses that no transaction in a block has spent:
// [{ address, txid, index, value, height }]. The txid is 32 bytes in the order of the transaction encoding.
// GetAddressUtxosReply: txid 1, index 2, valueZat 4, height 5, address 6.
export async function addressUtxos(addresses, endpoint = ENDPOINT, fetchImpl = fetch) {
  const coins = [];
  for await (const list of call(endpoint, "GetAddressUtxos", addressUtxosArg(addresses), fetchImpl)) {
    for (const reply of repeated(list, 1)) {
      const f = fields(reply);
      if (!f[1] || f[1].length !== 32) throw new Error("GetAddressUtxos: a coin has no txid");
      coins.push({ address: text(f[6]), txid: f[1].slice(), index: Number(f[2] ?? 0n), value: f[4] ?? 0n, height: Number(f[5] ?? 0n) });
    }
  }
  return coins;
}

// Sends the bytes of a transaction to the network. The answer is the text of the server, which has the txid.
// RawTransaction.data is field 1. SendResponse: errorCode 1 (0 is success), errorMessage 2.
export async function sendTransaction(bytes, endpoint = ENDPOINT, fetchImpl = fetch) {
  const f = fields(await only(call(endpoint, "SendTransaction", bytesField(0x0a, bytes), fetchImpl), "SendTransaction"));
  const code = Number(BigInt.asIntN(32, f[1] ?? 0n));
  if (code !== 0) throw new Error(`SendTransaction: the server refused the transaction (${code}). ${text(f[2])}`);
  return text(f[2]);
}
