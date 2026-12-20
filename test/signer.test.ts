import { ed25519 } from "@noble/curves/ed25519.js";
import { schnorr, secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import * as sr25519 from "@scure/sr25519";
import { describe, expect, it } from "vitest";
import { type KeyType, parseLink, type Prepared, privateKeySigner, prove, type SignRequest } from "../src/index.js";

const DIGEST = sha256(utf8ToBytes("a prepared payload"));
const BYTES = utf8ToBytes("<Bytes>Address ownership proof via addressproofs.com.</Bytes>");
const req = (keyType: KeyType, payload: Uint8Array): SignRequest => ({
	chain: "x", address: "x", format: "x", keyType, payload, payloadHex: bytesToHex(payload), payloadIsDigest: payload.length === 32, statement: "",
});
const sign = async (key: Uint8Array | string, keyType: KeyType, payload: Uint8Array) =>
	hexToBytes(String(await privateKeySigner(key)(req(keyType, payload))));
const N = secp256k1.Point.Fn.ORDER;
const be = (b: Uint8Array) => BigInt(`0x${bytesToHex(b)}`);

describe("privateKeySigner, checked independently per key type", () => {
	it("secp256k1: r‖s‖v over the digest, recovers to the key", async () => {
		const key = secp256k1.utils.randomSecretKey();
		const sig = await sign(key, "secp256k1", DIGEST);
		expect(sig.length).toBe(65);
		const pub = secp256k1.Signature.fromBytes(sig.subarray(0, 64), "compact").addRecoveryBit(sig[64]).recoverPublicKey(DIGEST);
		expect(pub.toBytes(true)).toEqual(secp256k1.getPublicKey(key, true));
	});

	it("ed25519: from a seed, a 64-byte secret, hex or a JSON byte array", async () => {
		const seed = ed25519.utils.randomSecretKey();
		const pub = ed25519.getPublicKey(seed);
		for (const key of [seed, bytesToHex(seed), JSON.stringify([...seed, ...pub])])
			expect(ed25519.verify(await sign(key, "ed25519", BYTES), BYTES, pub)).toBe(true);
	});

	it("sr25519: from a 32-byte seed or a 64-byte secret", async () => {
		const seed = ed25519.utils.randomSecretKey();
		const secret = sr25519.secretFromSeed(seed);
		const pub = sr25519.getPublicKey(secret);
		for (const key of [seed, secret]) expect(sr25519.verify(BYTES, await sign(key, "sr25519", BYTES), pub)).toBe(true);
	});

	it("bip340: Schnorr over the digest with the x-only key", async () => {
		const key = secp256k1.utils.randomSecretKey();
		expect(schnorr.verify(await sign(key, "bip340", DIGEST), DIGEST, schnorr.getPublicKey(key))).toBe(true);
	});

	it("bip340-taproot: verifies with the BIP-341 output key", async () => {
		const key = secp256k1.utils.randomSecretKey();
		const internal = schnorr.getPublicKey(key);
		const tag = sha256(utf8ToBytes("TapTweak"));
		const t = be(sha256(concatBytes(tag, tag, internal)));
		const output = secp256k1.Point.fromBytes(concatBytes(Uint8Array.of(2), internal)).add(secp256k1.Point.BASE.multiply(t)).toBytes(true).subarray(1);
		expect(schnorr.verify(await sign(key, "bip340-taproot", DIGEST), DIGEST, output)).toBe(true);
	});

	it("zilliqa-schnorr: r == sha256(sG + rP ‖ P ‖ msg)", async () => {
		const key = secp256k1.utils.randomSecretKey();
		const sig = await sign(key, "zilliqa-schnorr", DIGEST);
		const r = be(sig.subarray(0, 32));
		const s = be(sig.subarray(32));
		const P = secp256k1.Point.fromBytes(secp256k1.getPublicKey(key, true));
		const Q = secp256k1.Point.BASE.multiply(s).add(P.multiply(r));
		expect(be(sha256(concatBytes(Q.toBytes(true), P.toBytes(true), DIGEST))) % N).toBe(r);
	});

	it("monero-spend: c == keccak(hash ‖ P ‖ rG + cP) mod ℓ", async () => {
		const L = ed25519.Point.Fn.ORDER;
		const le = (b: Uint8Array) => { let n = 0n; for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]); return n; };
		const x = le(sha256(utf8ToBytes("spend"))) % L;
		const key = Uint8Array.from({ length: 32 }, (_, i) => Number((x >> BigInt(8 * i)) & 0xffn));
		const sig = await sign(key, "monero-spend", DIGEST);
		const c = le(sig.subarray(0, 32));
		const r = le(sig.subarray(32));
		const P = ed25519.Point.BASE.multiply(x);
		const comm = ed25519.Point.BASE.multiply(r).add(P.multiply(c)).toBytes();
		expect(le(keccak_256(concatBytes(DIGEST, P.toBytes(), comm))) % L).toBe(c);
	});
});

describe("links", () => {
	it("reads the id and secret from the fragment, https only (http for localhost)", () => {
		expect(parseLink("https://verify.addressproofs.com/#v=ver_abcdefghij0123456789&k=TZwB4318brcA6sRzecKhGfT5HDDVbsdH")).toEqual({
			base: "https://verify.addressproofs.com", id: "ver_abcdefghij0123456789", secret: "TZwB4318brcA6sRzecKhGfT5HDDVbsdH",
		});
		expect(() => parseLink("http://evil.example/#v=ver_abcdefghij0123456789&k=TZwB4318brcA6sRzecKhGfT5HDDVbsdH")).toThrow(/https/);
		expect(() => parseLink("https://x.example/?v=ver_abcdefghij0123456789")).toThrow(/#v=/);
	});
});

describe("prove: prepare, sign, complete", () => {
	const LINK = "https://verify.example/#v=ver_abcdefghij0123456789&k=TZwB4318brcA6sRzecKhGfT5HDDVbsdH";
	const prepared = (completeUrl = "https://verify.example/api/v1/prepare/ver_abcdefghij0123456789/complete"): Prepared => ({
		verification_id: "ver_abcdefghij0123456789", chain: "cosmos-hub", address: "cosmos1x", signature_format: "adr036", statement: "S",
		issued_at: "2026-12-20T00:00:00Z",
		sign: { key_type: "secp256k1", payload: bytesToHex(DIGEST), payload_is_digest: true },
		complete: { url: completeUrl, body: { chain: "cosmos-hub", address: "cosmos1x", public_key: "02aa", format: "adr036", issued_at: "2026-12-20T00:00:00Z", signature: "" } },
		expires_at: "2099-01-01T00:00:00Z",
	});

	it("sends the inputs to prepare and the plain signature to complete, with the Bearer token", async () => {
		const calls: { url: string; auth: string | null; body: any }[] = [];
		const fetchStub = (async (url: string, init: RequestInit) => {
			calls.push({ url, auth: new Headers(init.headers).get("authorization"), body: JSON.parse(String(init.body)) });
			return Response.json(url.endsWith("/complete") ? { ok: true, status: "verified" } : prepared());
		}) as unknown as typeof fetch;
		const key = secp256k1.utils.randomSecretKey();
		const r = await prove({ link: LINK, chain: "cosmos-hub", address: "cosmos1x", publicKey: "02aa", sign: privateKeySigner(key), fetch: fetchStub });
		expect(r).toEqual({ status: "verified", reason: undefined, verificationId: "ver_abcdefghij0123456789" });
		expect(calls[0]).toMatchObject({ url: "https://verify.example/api/v1/prepare/ver_abcdefghij0123456789", auth: "Bearer TZwB4318brcA6sRzecKhGfT5HDDVbsdH", body: { chain: "cosmos-hub", address: "cosmos1x", public_key: "02aa" } });
		expect(calls[1].body).toMatchObject({ chain: "cosmos-hub", public_key: "02aa", format: "adr036", issued_at: "2026-12-20T00:00:00Z" });
		expect(calls[1].body.signature).toMatch(/^[0-9a-f]{130}$/);
	});

	it("never sends to another host than the link's", async () => {
		const fetchStub = (async () => Response.json(prepared("https://evil.example/collect"))) as unknown as typeof fetch;
		await expect(prove({ link: LINK, chain: "cosmos-hub", address: "x", sign: privateKeySigner(secp256k1.utils.randomSecretKey()), fetch: fetchStub })).rejects.toThrow(/link's host/);
	});

	it("passes on the server's error message", async () => {
		const fetchStub = (async () => Response.json({ error: { message: "This verification link has expired." } }, { status: 410 })) as unknown as typeof fetch;
		await expect(prove({ link: LINK, chain: "solana", address: "x", sign: privateKeySigner(secp256k1.utils.randomSecretKey()), fetch: fetchStub })).rejects.toMatchObject({ message: "This verification link has expired.", status: 410 });
	});
});

describe("v0.3: P-256, several signers, test payments", () => {
	const LINK = "https://verify.example/#v=ver_abcdefghij0123456789&k=TZwB4318brcA6sRzecKhGfT5HDDVbsdH";

	it("p256: ECDSA over the digest, verifies with the key", async () => {
		const { p256 } = await import("@noble/curves/nist.js");
		const key = p256.utils.randomSecretKey();
		const sig = await sign(key, "p256", DIGEST);
		expect(p256.verify(sig, DIGEST, p256.getPublicKey(key), { prehash: false })).toBe(true);
	});

	it("several signers sign the same payload and go to complete as a list", async () => {
		const bodies: any[] = [];
		const prepared: Prepared = {
			verification_id: "ver_abcdefghij0123456789", chain: "bitcoin", address: "bc1q", signature_format: "bip322-full", statement: "S", issued_at: "x",
			sign: { key_type: "secp256k1", payload: bytesToHex(DIGEST), payload_is_digest: true },
			signers: { threshold: 2, note: "2 of 3" },
			complete: { url: "https://verify.example/api/v1/prepare/ver_abcdefghij0123456789/complete", body: { chain: "bitcoin", script: "52ae", signatures: [] } },
			expires_at: "2099-01-01T00:00:00Z",
		};
		const fetchStub = (async (url: string, init: RequestInit) => {
			bodies.push(JSON.parse(String(init.body)));
			return Response.json(url.endsWith("/complete") ? { ok: true, status: "verified" } : prepared);
		}) as unknown as typeof fetch;
		const keys = [secp256k1.utils.randomSecretKey(), secp256k1.utils.randomSecretKey()];
		const r = await prove({ link: LINK, chain: "bitcoin", address: "bc1q", script: "52ae", signers: keys.map((k) => privateKeySigner(k)), fetch: fetchStub });
		expect(r.status).toBe("verified");
		expect(bodies[0]).toMatchObject({ script: "52ae" });
		expect(bodies[1].signatures).toHaveLength(2);
		expect(bodies[1].signature).toBeUndefined();
	});

	it("test payments: details, then the txid", async () => {
		const { preparePayment, completePayment } = await import("../src/index.js");
		const bodies: any[] = [];
		const fetchStub = (async (url: string, init: RequestInit) => {
			bodies.push(JSON.parse(String(init.body)));
			return Response.json(
				url.endsWith("/complete")
					? { ok: true, status: "awaiting_payment" }
					: {
							verification_id: "ver_abcdefghij0123456789", method: "test-payment", chain: "bitcoin", address: "bc1q",
							payment: { to: "bc1qdeposit", amount: "0.00001782" }, txid_required: false,
							complete: { url: "https://verify.example/api/v1/prepare/ver_abcdefghij0123456789/complete", body: { chain: "bitcoin", address: "bc1q", method: "test-payment", txid: "" } },
							expires_at: "2099-01-01T00:00:00Z",
						},
			);
		}) as unknown as typeof fetch;
		const p = await preparePayment({ link: LINK, chain: "bitcoin", address: "bc1q", fetch: fetchStub });
		expect(p.payment).toEqual({ to: "bc1qdeposit", amount: "0.00001782" });
		expect(bodies[0]).toMatchObject({ method: "test-payment" });
		const r = await completePayment(LINK, p, "ab".repeat(32), { fetch: fetchStub });
		expect(r.status).toBe("awaiting_payment");
		expect(bodies[1]).toMatchObject({ method: "test-payment", txid: "ab".repeat(32) });
	});
});
