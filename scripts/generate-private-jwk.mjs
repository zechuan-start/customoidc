import { webcrypto } from "node:crypto";

const cryptoImpl = globalThis.crypto ?? webcrypto;
const encoder = new TextEncoder();

function base64Url(bytes) {
  return Buffer.from(bytes)
    .toString("base64")
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

async function jwkThumbprint(publicJwk) {
  const canonical = JSON.stringify({
    e: publicJwk.e,
    kty: publicJwk.kty,
    n: publicJwk.n
  });
  const digest = await cryptoImpl.subtle.digest("SHA-256", encoder.encode(canonical));
  return base64Url(new Uint8Array(digest));
}

const pair = await cryptoImpl.subtle.generateKey(
  {
    name: "RSASSA-PKCS1-v1_5",
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: "SHA-256"
  },
  true,
  ["sign", "verify"]
);

const privateJwk = await cryptoImpl.subtle.exportKey("jwk", pair.privateKey);
const publicJwk = await cryptoImpl.subtle.exportKey("jwk", pair.publicKey);
const kid = await jwkThumbprint(publicJwk);

const output = {
  ...privateJwk,
  kid,
  alg: "RS256",
  use: "sig",
  key_ops: ["sign"]
};

console.log(JSON.stringify(output));
