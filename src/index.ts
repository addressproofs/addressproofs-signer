// @addressproofs/signer: prove a crypto address to AddressProofs from a
// server, an HSM or a custody platform.
//
//   const result = await prove({ link, chain: "ethereum", address, sign });
//
// 1. prepare: AddressProofs builds the statement and says exactly what to sign.
// 2. sign: your function (or privateKeySigner) signs it; keys never leave you.
// 3. submit: the signed proof goes back, and AddressProofs checks it.
//
// The only network calls are to the AddressProofs host in the link.
import type { Chain, Prepared, Result, SignRequest, Signer } from "./types.js";

export { addressOf, parsePrivateKey, privateKeySigner } from "./keys.js";
export type { Chain, Prepared, Result, SignRequest, Signer } from "./types.js";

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
	chain: Chain | "evm";
	address: string;
	/** Bitcoin only: "bip137" (default, not Taproot) or "bip322-simple". */
	format?: "bip137" | "bip322-simple";
	/** Your fetch (proxy, timeouts); defaults to the global one. */
	fetch?: typeof fetch;
}

async function call<T>(
	doFetch: typeof fetch,
	url: string,
	secret: string,
	body: unknown,
): Promise<T> {
	const res = await doFetch(url, {
		method: "POST",
		headers: {
			Authorization: `Bearer ${secret}`,
			"Content-Type": "application/json",
			"User-Agent": "addressproofs-signer/0.1.0",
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
		const message =
			(data as { error?: { message?: string } } | null)?.error?.message ?? `HTTP ${res.status}`;
		throw new AddressProofsError(message, res.status);
	}
	return data as T;
}

/** Step 1: what to sign. */
export async function prepare(options: Options): Promise<Prepared> {
	const { base, id, secret } = parseLink(options.link);
	return call<Prepared>(options.fetch ?? fetch, `${base}/api/v1/prepare/${id}`, secret, {
		chain: options.chain,
		address: options.address,
		...(options.format ? { format: options.format } : {}),
	});
}

/** The request a signer gets for a prepared proof. */
export function signRequest(prepared: Prepared): SignRequest {
	return {
		chain: prepared.chain,
		address: prepared.address,
		format: prepared.signature_format,
		message: prepared.sign.message,
		statement: prepared.statement,
		scheme: prepared.sign.scheme,
		encoding: prepared.sign.signature_encoding,
	};
}

/** Step 3: send the signed proof back. */
export async function submit(
	link: string,
	prepared: Prepared,
	signature: string,
	options: { fetch?: typeof fetch } = {},
): Promise<Result> {
	const { base, secret } = parseLink(link);
	// Only ever to the host in the link, whatever the answer said.
	if (new URL(prepared.submit.url).origin !== base)
		throw new AddressProofsError("The submit address isn't on the link's host.");
	const body = structuredClone(prepared.submit.body);
	const proof = body.proofs[0] as { signature: string; wire_message: { signature: string } };
	proof.signature = signature.trim();
	proof.wire_message.signature = signature.trim();
	const r = await call<{ status: string; reason?: string }>(
		options.fetch ?? fetch,
		prepared.submit.url,
		secret,
		body,
	);
	return { status: r.status, reason: r.reason, verificationId: prepared.verification_id };
}

/** Prepare, sign and submit in one call. */
export async function prove(options: Options & { sign: Signer }): Promise<Result> {
	const prepared = await prepare(options);
	const signature = await options.sign(signRequest(prepared));
	return submit(options.link, prepared, signature, { fetch: options.fetch });
}
