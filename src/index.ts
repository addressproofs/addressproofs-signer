// @addressproofs/signer: prove a crypto address to AddressProofs from a
// server, an HSM or a custody platform, on any chain AddressProofs supports
// for signing.
//
//   const result = await prove({ link, chain: "cosmos-hub", address, publicKey, sign });
//
// 1. prepare: AddressProofs builds the statement and the exact payload to sign.
// 2. sign: your function (or privateKeySigner) signs the payload; keys never leave you.
// 3. complete: the plain signature goes back; AddressProofs wraps it for the
//    chain and checks it.
//
// There is no chain logic here, and the only network calls are to the
// AddressProofs host in the link.
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import type { Prepared, PreparedPayment, Result, SignRequest, Signer } from "./types.js";

export { parsePrivateKey, privateKeySigner } from "./keys.js";
export type { KeyType, Prepared, PreparedPayment, Result, SignRequest, Signer } from "./types.js";

export const VERSION = "0.3.0";

export class AddressProofsError extends Error {
	constructor(
		message: string,
		readonly status?: number,
	) {
		super(message);
		this.name = "AddressProofsError";
	}
}

/** The verification id, the link's secret and the host, from a signing link. */
export function parseLink(link: string): { base: string; id: string; secret: string } {
	let url: URL;
	try {
		url = new URL(link.trim());
	} catch {
		throw new AddressProofsError("That isn't a link.");
	}
	const params = new URLSearchParams(url.hash.replace(/^#/, ""));
	const id = params.get("v") ?? "";
	const secret = params.get("k") ?? "";
	if (!/^ver_[A-Za-z0-9]{6,40}$/.test(id) || !/^[A-Za-z0-9]{16,64}$/.test(secret))
		throw new AddressProofsError(
			"The link must carry #v=ver_…&k=… (the url of a verification, as the exchange shared it).",
		);
	const local = /^(localhost|127\.0\.0\.1|\[::1\])$|\.localhost$/.test(url.hostname);
	if (url.protocol !== "https:" && !(url.protocol === "http:" && local))
		throw new AddressProofsError("The link must use https.");
	return { base: url.origin, id, secret };
}

export interface Options {
	/** The verification's url, as the exchange shared it. */
	link: string;
	/** A chain id: bitcoin, ethereum (or any EVM chain id), solana, cosmos-hub, polkadot, ton… */
	chain: string;
	address: string;
	/** Hex. Needed where the address is only a hash of the key: XRP, Cosmos, Cardano, Sui, Aptos, Tezos, Hedera, Zilliqa, named NEAR accounts. */
	publicKey?: string;
	/** TON: the wallet's StateInit, base64 BOC. */
	stateInit?: string;
	/**
	 * Bitcoin: "bip137" or "bip322-simple" (Taproot). Polkadot family: "ed25519"
	 * for Ed25519 accounts. EVM contract wallets: "safe" or "erc1271".
	 */
	format?: string;
	/** Bitcoin-family multisig: the witness script (or P2SH redeem script), hex. */
	script?: string;
	/** Your fetch (proxy, timeouts); defaults to the global one. */
	fetch?: typeof fetch;
}

async function call<T>(doFetch: typeof fetch, url: string, secret: string, body: unknown): Promise<T> {
	const res = await doFetch(url, {
		method: "POST",
		headers: {
			Authorization: `Bearer ${secret}`,
			"Content-Type": "application/json",
			"User-Agent": `addressproofs-signer/${VERSION}`,
		},
		body: JSON.stringify(body),
		signal: AbortSignal.timeout(30_000),
	});
	const text = await res.text();
	let data: unknown;
	try {
		data = JSON.parse(text);
	} catch {
		throw new AddressProofsError(`HTTP ${res.status}: not JSON`, res.status);
	}
	if (!res.ok) {
		const message = (data as { error?: { message?: string } } | null)?.error?.message ?? `HTTP ${res.status}`;
		throw new AddressProofsError(message, res.status);
	}
	return data as T;
}

/** Only ever send to the link's host, whatever an answer says. */
function onLinkHost(url: string, base: string): string {
	if (new URL(url).origin !== base) throw new AddressProofsError("The address in the answer isn't on the link's host.");
	return url;
}

/** Step 1: the statement and what to sign. */
export async function prepare(options: Options): Promise<Prepared> {
	const { base, id, secret } = parseLink(options.link);
	return call<Prepared>(options.fetch ?? fetch, `${base}/api/v1/prepare/${id}`, secret, {
		chain: options.chain,
		address: options.address,
		...(options.publicKey ? { public_key: options.publicKey } : {}),
		...(options.stateInit ? { state_init: options.stateInit } : {}),
		...(options.format ? { format: options.format } : {}),
		...(options.script ? { script: options.script } : {}),
	});
}

/** The request a signer gets for a prepared proof. */
export function signRequest(prepared: Prepared): SignRequest {
	return {
		chain: prepared.chain,
		address: prepared.address,
		format: prepared.signature_format,
		keyType: prepared.sign.key_type,
		payload: hexToBytes(prepared.sign.payload),
		payloadHex: prepared.sign.payload,
		payloadIsDigest: prepared.sign.payload_is_digest,
		statement: prepared.statement,
	};
}

const toHex = (s: string | Uint8Array) =>
	typeof s === "string" ? s.trim().replace(/^0x/i, "") : bytesToHex(s);

/** Step 3: send the plain signature back (or several: multisig co-signers, Safe owners). */
export async function complete(
	link: string,
	prepared: Prepared,
	signature: string | Uint8Array | (string | Uint8Array)[],
	options: { fetch?: typeof fetch } = {},
): Promise<Result> {
	const { base, secret } = parseLink(link);
	const { signature: _s, signatures: _ss, ...body } = prepared.complete.body;
	const filled = Array.isArray(signature)
		? { ...body, signatures: signature.map(toHex) }
		: { ...body, signature: toHex(signature) };
	const r = await call<{ status: string; reason?: string }>(
		options.fetch ?? fetch,
		onLinkHost(prepared.complete.url, base),
		secret,
		filled,
	);
	return { status: r.status, reason: r.reason, verificationId: prepared.verification_id };
}

/**
 * Prepare, sign and complete in one call. `sign` for one key; `signers` for
 * several (multisig co-signers, Safe owners), each signing the same payload.
 */
export async function prove(
	options: Options & ({ sign: Signer; signers?: never } | { signers: Signer[]; sign?: never }),
): Promise<Result> {
	const prepared = await prepare(options);
	const req = signRequest(prepared);
	const signature = options.signers
		? await Promise.all(options.signers.map((s) => s(req)))
		: await (options.sign as Signer)(req);
	return complete(options.link, prepared, signature, { fetch: options.fetch });
}

/** Test payments, step 1: the deposit address, the exact amount and any memo. */
export async function preparePayment(
	options: Omit<Options, "publicKey" | "stateInit" | "format" | "script"> & { chainId?: number },
): Promise<PreparedPayment> {
	const { base, id, secret } = parseLink(options.link);
	return call<PreparedPayment>(options.fetch ?? fetch, `${base}/api/v1/prepare/${id}`, secret, {
		chain: options.chain,
		address: options.address,
		method: "test-payment",
		...(options.chainId ? { chain_id: options.chainId } : {}),
	});
}

/** Test payments, step 2: after paying, say so with the transaction id; AddressProofs then watches the chain. */
export async function completePayment(
	link: string,
	prepared: PreparedPayment,
	txid: string,
	options: { fetch?: typeof fetch } = {},
): Promise<Result> {
	const { base, secret } = parseLink(link);
	const r = await call<{ status: string; reason?: string }>(
		options.fetch ?? fetch,
		onLinkHost(prepared.complete.url, base),
		secret,
		{ ...prepared.complete.body, txid: txid.trim() },
	);
	return { status: r.status, reason: r.reason, verificationId: prepared.verification_id };
}
