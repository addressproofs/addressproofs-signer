import { ed25519 } from "@noble/curves/ed25519.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { base58, base64 } from "@scure/base";
import { describe, expect, it } from "vitest";
import {
	addressOf,
	parseLink,
	type Prepared,
	privateKeySigner,
	prove,
	type SignRequest,
} from "../src/index.js";

const KEY = bytesToHex(secp256k1.utils.randomSecretKey());
const ED = ed25519.utils.randomSecretKey();
const MESSAGE = "Address ownership proof via addressproofs.com. I own or control the address X. Nonce n. Issued at 2026-12-20T15:00:00Z.";
const req = (chain: SignRequest["chain"], address: string, format: string, message = MESSAGE): SignRequest => ({
	chain, address, format, message, statement: MESSAGE, scheme: "", encoding: "",
});

const recoverKey = (digest: Uint8Array, compact: Uint8Array, recovery: number) =>
	secp256k1.Signature.fromBytes(compact, "compact").addRecoveryBit(recovery).recoverPublicKey(digest);

describe("raw-key signers, checked independently", () => {
	it("Bitcoin BIP-137 (native SegWit): header 39+, recovers to the key", async () => {
		const address = addressOf("bitcoin", KEY);
		expect(address).toMatch(/^bc1q/);
		const hexMsg = bytesToHex(sha256(utf8ToBytes(MESSAGE)));
		const sig = base64.decode(await privateKeySigner(KEY)(req("bitcoin", address, "bip137", hexMsg)));
		expect(sig[0]).toBeGreaterThanOrEqual(39);
		const m = utf8ToBytes(hexMsg);
		const digest = sha256(sha256(concatBytes(utf8ToBytes("\x18Bitcoin Signed Message:\n"), Uint8Array.of(m.length), m)));
		const pub = recoverKey(digest, sig.slice(1), sig[0] - 39);
		expect(bytesToHex(pub.toBytes(true))).toBe(bytesToHex(secp256k1.getPublicKey(Buffer.from(KEY, "hex"), true)));
	});

	it("EIP-191: recovers to the address", async () => {
		const address = addressOf("ethereum", KEY);
		const sig = (await privateKeySigner(KEY)(req("ethereum", address.toUpperCase().replace("0X", "0x"), "eip191"))).slice(2);
		const bytes = Buffer.from(sig, "hex");
		const m = utf8ToBytes(MESSAGE);
		const digest = keccak_256(concatBytes(utf8ToBytes(`\x19Ethereum Signed Message:\n${m.length}`), m));
		const pub = recoverKey(digest, bytes.subarray(0, 64), bytes[64] - 27).toBytes(false);
		expect(`0x${bytesToHex(keccak_256(pub.subarray(1)).subarray(-20))}`).toBe(address);
	});

	it("Solana Ed25519: verifies with the address, from a seed or a 64-byte secret", async () => {
		const address = addressOf("solana", ED);
		const secret64 = concatBytes(ED, ed25519.getPublicKey(ED));
		for (const key of [bytesToHex(ED), JSON.stringify([...secret64])]) {
			const sig = base58.decode(await privateKeySigner(key)(req("solana", address, "ed25519")));
			expect(ed25519.verify(sig, utf8ToBytes(MESSAGE), base58.decode(address))).toBe(true);
		}
	});

	it("Tron TIP-191: recovers to the address", async () => {
		const address = addressOf("tron", KEY);
		expect(address).toMatch(/^T/);
		const bytes = Buffer.from(await privateKeySigner(KEY)(req("tron", address, "tip191")), "hex");
		const m = utf8ToBytes(MESSAGE);
		const digest = keccak_256(concatBytes(utf8ToBytes(`\x19TRON Signed Message:\n${m.length}`), m));
		const pub = recoverKey(digest, bytes.subarray(0, 64), bytes[64] - 27).toBytes(false);
		expect(pub).toEqual(secp256k1.getPublicKey(Buffer.from(KEY, "hex"), false));
	});

	it("refuses an address the key doesn't control, and BIP-322", async () => {
		const other = bytesToHex(secp256k1.utils.randomSecretKey());
		await expect(privateKeySigner(KEY)(req("ethereum", addressOf("ethereum", other), "eip191"))).rejects.toThrow(/doesn't control/);
		await expect(privateKeySigner(KEY)(req("tron", addressOf("tron", other), "tip191"))).rejects.toThrow(/doesn't control/);
		await expect(privateKeySigner(KEY)(req("bitcoin", addressOf("bitcoin", KEY), "bip322-simple"))).rejects.toThrow(/BIP-137 only/);
	});
});

describe("links", () => {
	it("reads the id and secret from the fragment, https only (http for localhost)", () => {
		expect(parseLink("https://verify.addressproofs.com/#v=ver_abcdefghij0123456789&k=TZwB4318brcA6sRzecKhGfT5HDDVbsdH")).toEqual({
			base: "https://verify.addressproofs.com",
			id: "ver_abcdefghij0123456789",
			secret: "TZwB4318brcA6sRzecKhGfT5HDDVbsdH",
		});
		expect(() => parseLink("http://evil.example/#v=ver_abcdefghij0123456789&k=TZwB4318brcA6sRzecKhGfT5HDDVbsdH")).toThrow(/https/);
		expect(() => parseLink("https://x.example/?v=ver_abcdefghij0123456789")).toThrow(/#v=/);
		expect(parseLink("http://verify.localhost:4401/#v=ver_abcdefghij0123456789&k=TZwB4318brcA6sRzecKhGfT5HDDVbsdH").base).toBe("http://verify.localhost:4401");
	});
});

describe("prove: prepare, sign, submit", () => {
	const LINK = "https://verify.example/#v=ver_abcdefghij0123456789&k=TZwB4318brcA6sRzecKhGfT5HDDVbsdH";
	const prepared = (address: string, submitUrl = "https://verify.example/api/v1/callback/ver_abcdefghij0123456789"): Prepared => ({
		verification_id: "ver_abcdefghij0123456789",
		chain: "solana",
		address,
		signature_format: "ed25519",
		statement: MESSAGE,
		sign: { message: MESSAGE, scheme: "Ed25519", signature_encoding: "base58" },
		submit: { url: submitUrl, body: { proofs: [{ address, signature: "", wire_message: { signature: "" }, evidence: {} }] } },
		expires_at: "2099-01-01T00:00:00Z",
	});

	it("sends the secret as a Bearer token and the signature in both fields", async () => {
		const address = addressOf("solana", ED);
		const calls: { url: string; auth: string | null; body: any }[] = [];
		const fetchStub = (async (url: string, init: RequestInit) => {
			calls.push({ url, auth: new Headers(init.headers).get("authorization"), body: JSON.parse(String(init.body)) });
			return Response.json(url.includes("/prepare/") ? prepared(address) : { ok: true, status: "verified" });
		}) as unknown as typeof fetch;
		const r = await prove({ link: LINK, chain: "solana", address, sign: privateKeySigner(ED), fetch: fetchStub });
		expect(r).toEqual({ status: "verified", reason: undefined, verificationId: "ver_abcdefghij0123456789" });
		expect(calls[0]).toMatchObject({ url: "https://verify.example/api/v1/prepare/ver_abcdefghij0123456789", auth: "Bearer TZwB4318brcA6sRzecKhGfT5HDDVbsdH", body: { chain: "solana", address } });
		const proof = calls[1].body.proofs[0];
		expect(proof.signature).toBeTruthy();
		expect(proof.wire_message.signature).toBe(proof.signature);
	});

	it("never submits to another host than the link's", async () => {
		const address = addressOf("solana", ED);
		const fetchStub = (async () => Response.json(prepared(address, "https://evil.example/collect"))) as unknown as typeof fetch;
		await expect(prove({ link: LINK, chain: "solana", address, sign: privateKeySigner(ED), fetch: fetchStub })).rejects.toThrow(/link's host/);
	});

	it("passes on the server's error message", async () => {
		const fetchStub = (async () => Response.json({ error: { message: "This verification link has expired." } }, { status: 410 })) as unknown as typeof fetch;
		await expect(prove({ link: LINK, chain: "solana", address: "x", sign: privateKeySigner(ED), fetch: fetchStub })).rejects.toMatchObject({ message: "This verification link has expired.", status: 410 });
	});
});
