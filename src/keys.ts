// Signing a prepared payload with a private key held in software, for every
// key type AddressProofs uses. No chain knowledge here: the payload already is
// exactly what to sign. With an HSM or a custody platform, pass your own `sign`
// function to prove() instead.
import { ed25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import { schnorr, secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { base58 } from "@scure/base";
import * as sr25519 from "@scure/sr25519";
import type { KeyType, SignRequest, Signer } from "./types.js";

/** Read a key from hex (0x optional), base58, or a JSON byte array (solana-keygen). */
export function parsePrivateKey(text: string): Uint8Array {
	const t = text.trim();
	if (t.startsWith("[")) return Uint8Array.from(JSON.parse(t) as number[]);
	const hex = t.replace(/^0x/i, "");
	if (/^[0-9a-fA-F]+$/.test(hex) && hex.length % 2 === 0) return hexToBytes(hex);
	return base58.decode(t);
}

const N = secp256k1.Point.Fn.ORDER;
const be = (b: Uint8Array) => BigInt(`0x${bytesToHex(b) || "0"}`);
const be32 = (n: bigint) => hexToBytes(n.toString(16).padStart(64, "0"));
const le = (b: Uint8Array) => {
	let n = 0n;
	for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]);
	return n;
};
const le32 = (n: bigint) => Uint8Array.from({ length: 32 }, (_, i) => Number((n >> BigInt(8 * i)) & 0xffn));
const taggedHash = (tag: string, ...msgs: Uint8Array[]) => {
	const t = sha256(utf8ToBytes(tag));
	return sha256(concatBytes(t, t, ...msgs));
};
const seed32 = (key: Uint8Array) => (key.length === 64 ? key.subarray(0, 32) : key);

const SIGN: Record<KeyType, (key: Uint8Array, payload: Uint8Array) => Uint8Array> = {
	// r‖s‖v; AddressProofs encodes it for the chain.
	secp256k1: (key, digest) => {
		const s = secp256k1.sign(digest, key, { prehash: false, format: "recovered" });
		return concatBytes(s.slice(1), Uint8Array.of(s[0]));
	},
	// A 32-byte seed or a 64-byte secret key (seed ‖ public key, as Solana writes it).
	ed25519: (key, payload) => ed25519.sign(payload, seed32(key)),
	// A 64-byte sr25519 secret key, or a 32-byte mini-secret (seed).
	sr25519: (key, payload) =>
		sr25519.sign(key.length === 64 ? key : sr25519.secretFromSeed(key), payload),
	bip340: (key, digest) => schnorr.sign(digest, key),
	// BIP-341 key-path: the key tweaked by its own x-only public key (no script tree).
	"bip340-taproot": (key, digest) => {
		const pub = secp256k1.getPublicKey(key, true);
		const d = pub[0] === 3 ? N - be(key) : be(key);
		const tweaked = (d + be(taggedHash("TapTweak", pub.subarray(1)))) % N;
		return schnorr.sign(digest, be32(tweaked));
	},
	// Zilliqa EC-Schnorr: r = sha256(compressed(kG) ‖ compressed(P) ‖ msg) mod n, s = k − r·d.
	"zilliqa-schnorr": (key, msg) => {
		const P = secp256k1.getPublicKey(key, true);
		for (;;) {
			const k = be(secp256k1.utils.randomSecretKey()) % N;
			const Q = secp256k1.Point.BASE.multiply(k).toBytes(true);
			const r = be(sha256(concatBytes(Q, P, msg))) % N;
			const s = (((k - r * be(key)) % N) + N) % N;
			if (r !== 0n && s !== 0n) return concatBytes(be32(r), be32(s));
		}
	},
	// ECDSA on P-256 over the digest: r‖s.
	p256: (key, digest) => p256.sign(digest, key, { prehash: false }),
	contract: () => {
		throw new Error("A contract wallet's signature comes from the wallet, not from one key.");
	},
	// Monero crypto::generate_signature with the spend secret key (32 bytes, little-endian).
	"monero-spend": (key, hash) => {
		const L = ed25519.Point.Fn.ORDER;
		const x = le(key) % L;
		const P = ed25519.Point.BASE.multiply(x).toBytes();
		const k = le(ed25519.utils.randomSecretKey()) % L || 1n;
		const comm = ed25519.Point.BASE.multiply(k).toBytes();
		const c = le(keccak_256(concatBytes(hash, P, comm))) % L;
		const r = (((k - c * x) % L) + L) % L;
		return concatBytes(le32(c), le32(r));
	},
};

/**
 * A signer for a private key in software (hex, base58 or a JSON byte array).
 * It signs whatever AddressProofs prepared, so make sure the key is the
 * address's: a signature by another key fails the verification.
 */
export function privateKeySigner(privateKey: string | Uint8Array): Signer {
	const key = typeof privateKey === "string" ? parsePrivateKey(privateKey) : privateKey;
	return async (req: SignRequest) => {
		const sign = SIGN[req.keyType];
		if (!sign) throw new Error(`Unknown key type ${req.keyType}.`);
		return bytesToHex(sign(key, req.payload));
	};
}
