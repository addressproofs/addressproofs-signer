/** The chains a proof can be made for from a server. "evm" is accepted as an alias of "ethereum". */
export type Chain = "bitcoin" | "ethereum" | "solana" | "tron";

/** What to sign, as AddressProofs' prepare call returned it. */
export interface SignRequest {
	chain: Chain;
	address: string;
	/** bip137, bip322-simple, eip191, ed25519 or tip191. */
	format: string;
	/** The exact text to sign (UTF-8). For Bitcoin, the statement's SHA-256 as hex. */
	message: string;
	/** The statement the signature binds to, to show whoever approves it. */
	statement: string;
	/** How to sign, in words. */
	scheme: string;
	/** The encoding the signature must come back in. */
	encoding: string;
}

/** Signs a request; returns the signature in `request.encoding`. Your HSM or custody platform goes here. */
export type Signer = (request: SignRequest) => Promise<string>;

/** The answer of POST /api/v1/prepare/{id}. */
export interface Prepared {
	verification_id: string;
	chain: Chain;
	address: string;
	signature_format: string;
	statement: string;
	sign: { message: string; scheme: string; signature_encoding: string };
	submit: { url: string; body: { proofs: Record<string, unknown>[] } };
	expires_at: string;
}

export interface Result {
	/** verified, needs_review, failed, or awaiting_payment. */
	status: string;
	/** Why, when the proof was refused. */
	reason?: string;
	verificationId: string;
}
