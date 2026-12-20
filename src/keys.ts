// Signing with a raw private key, per chain. Each signer checks the key
// controls the address before it signs anything.
//
// These are for tests, scripts and keys you hold in software. With an HSM or a
// custody platform, pass your own `sign` function to prove() instead: it gets
// the same SignRequest and returns the signature in the same encoding.
import { ed25519 } from "@noble/curves/ed25519.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { ripemd160 } from "@noble/hashes/legacy.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import {
	bytesToHex,
	concatBytes,
	hexToBytes,
	utf8ToBytes,
} from "@noble/hashes/utils.js";
import { base58, base58check, base64, bech32 } from "@scure/base";
import type { Chain, SignRequest, Signer } from "./types.js";

const b58check = base58check(sha256);
const hash160 = (b: Uint8Array) => ripemd160(sha256(b));

/** Read a key from hex (64 chars, 0x optional), base58, or a JSON byte array (solana-keygen). */
export function parsePrivateKey(text: string): Uint8Array {
	const t = text.trim();
	if (t.startsWith("[")) return Uint8Array.from(JSON.parse(t) as number[]);
	const hex = t.replace(/^0x/i, "");
	if (/^[0-9a-fA-F]+$/.test(hex) && hex.length % 2 === 0) return hexToBytes(hex);
	return base58.decode(t);
}

/** A varint as Bitcoin message signing writes the message length. */
function compactSize(n: number): Uint8Array {
	if (n < 0xfd) return Uint8Array.of(n);
	if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, n >> 8);
	return Uint8Array.of(0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, n >>> 24);
}

const recoverable = (digest: Uint8Array, key: Uint8Array) => {
	const s = secp256k1.sign(digest, key, { prehash: false, format: "recovered" });
	return { recovery: s[0], compact: s.slice(1) };
};

/** BIP-137: compact signature with a header that says the address type. */
function signBitcoin(key: Uint8Array, req: SignRequest): string {
	if (req.format !== "bip137")
		throw new Error(
			"The raw-key signer does BIP-137 only. Taproot and BIP-322 need your own sign function.",
		);
	const pub = secp256k1.getPublicKey(key, true);
	const h = hash160(pub);
	const p2pkh = b58check.encode(concatBytes(Uint8Array.of(0x00), h));
	const p2sh = b58check.encode(
		concatBytes(Uint8Array.of(0x05), hash160(concatBytes(Uint8Array.of(0, 0x14), h))),
	);
	const p2wpkh = bech32.encode("bc", [0, ...bech32.toWords(h)]);
	const base =
		req.address === p2pkh ? 31 : req.address === p2sh ? 35 : req.address === p2wpkh ? 39 : 0;
	if (!base) throw new Error("This key doesn't control that Bitcoin address.");
	const prefix = utf8ToBytes("\x18Bitcoin Signed Message:\n");
	const msg = utf8ToBytes(req.message);
	const digest = sha256(sha256(concatBytes(prefix, compactSize(msg.length), msg)));
	const { recovery, compact } = recoverable(digest, key);
	return base64.encode(concatBytes(Uint8Array.of(base + recovery), compact));
}

function evmAddress(key: Uint8Array): string {
	const pub = secp256k1.getPublicKey(key, false);
	return `0x${bytesToHex(keccak_256(pub.subarray(1)).subarray(-20))}`;
}

/** EIP-191 personal_sign. */
function signEvm(key: Uint8Array, req: SignRequest): string {
	if (evmAddress(key) !== req.address.toLowerCase())
		throw new Error("This key doesn't control that EVM address.");
	const msg = utf8ToBytes(req.message);
	const digest = keccak_256(
		concatBytes(utf8ToBytes(`\x19Ethereum Signed Message:\n${msg.length}`), msg),
	);
	const { recovery, compact } = recoverable(digest, key);
	return `0x${bytesToHex(concatBytes(compact, Uint8Array.of(27 + recovery)))}`;
}

/** Ed25519 over the message's UTF-8 bytes; accepts a 32-byte seed or a 64-byte Solana secret key. */
function signSolana(key: Uint8Array, req: SignRequest): string {
	const seed = key.length === 64 ? key.subarray(0, 32) : key;
	if (seed.length !== 32) throw new Error("A Solana key is 32 or 64 bytes.");
	if (base58.encode(ed25519.getPublicKey(seed)) !== req.address)
		throw new Error("This key doesn't control that Solana address.");
	return base58.encode(ed25519.sign(utf8ToBytes(req.message), seed));
}

function tronAddress(key: Uint8Array): string {
	const pub = secp256k1.getPublicKey(key, false);
	return b58check.encode(
		concatBytes(Uint8Array.of(0x41), keccak_256(pub.subarray(1)).subarray(-20)),
	);
}

/** TIP-191, as TronWeb signMessageV2. */
function signTron(key: Uint8Array, req: SignRequest): string {
	if (tronAddress(key) !== req.address)
		throw new Error("This key doesn't control that Tron address.");
	const msg = utf8ToBytes(req.message);
	const digest = keccak_256(
		concatBytes(utf8ToBytes(`\x19TRON Signed Message:\n${msg.length}`), msg),
	);
	const { recovery, compact } = recoverable(digest, key);
	return bytesToHex(concatBytes(compact, Uint8Array.of(27 + recovery)));
}

const SIGNERS: Record<Chain, (key: Uint8Array, req: SignRequest) => string> = {
	bitcoin: signBitcoin,
	ethereum: signEvm,
	solana: signSolana,
	tron: signTron,
};

/**
 * A signer for a raw private key (hex, base58 or a JSON byte array). It refuses
 * to sign for an address the key doesn't control.
 */
export function privateKeySigner(privateKey: string | Uint8Array): Signer {
	const key = typeof privateKey === "string" ? parsePrivateKey(privateKey) : privateKey;
	return async (req) => SIGNERS[req.chain](key, req);
}

/** The address a key controls on a chain (Bitcoin: native SegWit), e.g. to find what to prove. */
export function addressOf(chain: Chain, privateKey: string | Uint8Array): string {
	const key = typeof privateKey === "string" ? parsePrivateKey(privateKey) : privateKey;
	if (chain === "bitcoin")
		return bech32.encode("bc", [0, ...bech32.toWords(hash160(secp256k1.getPublicKey(key, true)))]);
	if (chain === "ethereum") return evmAddress(key);
	if (chain === "tron") return tronAddress(key);
	const seed = key.length === 64 ? key.subarray(0, 32) : key;
	return base58.encode(ed25519.getPublicKey(seed));
}
