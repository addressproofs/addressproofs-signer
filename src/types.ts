/**
 * How a payload is signed (see https://addressproofs.com/docs/server-signing):
 * secp256k1, bip340 and bip340-taproot sign the 32-byte payload as a digest;
 * ed25519 and sr25519 sign the payload bytes; zilliqa-schnorr and monero-spend
 * are those chains' own schemes.
 */
export type KeyType =
	| "secp256k1"
	| "ed25519"
	| "sr25519"
	| "bip340"
	| "bip340-taproot"
	| "zilliqa-schnorr"
	| "monero-spend"
	| "p256"
	| "contract";

/** What to sign, as AddressProofs' prepare call returned it. */
export interface SignRequest {
	chain: string;
	address: string;
	/** The proof format, e.g. bip137, eip191, adr036. */
	format: string;
	keyType: KeyType;
	/** The exact bytes to sign (a 32-byte digest for secp256k1, bip340 and the chain schemes). */
	payload: Uint8Array;
	payloadHex: string;
	payloadIsDigest: boolean;
	/** The statement the signature binds to: show it to whoever approves the signature. */
	statement: string;
}

/**
 * Signs a request and returns the plain signature, hex (or bytes). secp256k1:
 * r‖s (64 bytes) or r‖s‖v (65); every other key type: 64 bytes.
 * Your HSM or custody platform goes here.
 */
export type Signer = (request: SignRequest) => Promise<string | Uint8Array>;

/** The answer of POST /api/v1/prepare/{id}. */
export interface Prepared {
	verification_id: string;
	chain: string;
	address: string;
	signature_format: string;
	statement: string;
	issued_at: string;
	sign: { key_type: KeyType; payload: string; payload_is_digest: boolean };
	/** Several signers (multisig co-signers, Safe owners): who signs, and how many. */
	signers?: { keys?: string[]; threshold?: number; note: string };
	complete: { url: string; body: Record<string, unknown> };
	text?: {
		message: string;
		scheme: string;
		signature_encoding: string;
		submit: { url: string; body: unknown };
	};
	expires_at: string;
}

/** The answer of prepare with method "test-payment". */
export interface PreparedPayment {
	verification_id: string;
	method: "test-payment";
	chain: string;
	address: string;
	/** Send exactly this, from the address, in one transaction. */
	payment: { to: string; amount: string; memo?: string; chain_id?: number };
	txid_required: boolean;
	complete: { url: string; body: Record<string, unknown> };
	expires_at: string;
}

export interface Result {
	/** verified, needs_review, failed, or awaiting_payment. */
	status: string;
	/** Why, when the proof was refused. */
	reason?: string;
	verificationId: string;
}
