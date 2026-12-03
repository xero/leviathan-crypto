//                  ▄▄▄▄▄▄▄▄▄▄
//           ▄████████████████████▄▄          ▒  ▄▀▀ ▒ ▒ █ ▄▀▄ ▀█▀ █ ▒ ▄▀▄ █▀▄
//        ▄██████████████████████ ▀████▄      ▓  ▓▀  ▓ ▓ ▓ ▓▄▓  ▓  ▓▀▓ ▓▄▓ ▓ ▓
//      ▄█████████▀▀▀     ▀███████▄▄███████▌  ▀▄ ▀▄▄ ▀▄▀ ▒ ▒ ▒  ▒  ▒ █ ▒ ▒ ▒ █
//     ▐████████▀   ▄▄▄▄     ▀████████▀██▀█▌
//     ████████      ███▀▀     ████▀  █▀ █▀       Leviathan Crypto Library
//     ███████▌    ▀██▀         ███
//      ███████   ▀███           ▀██ ▀█▄      Repository & Mirror:
//       ▀██████   ▄▄██            ▀▀  ██▄    github.com/xero/leviathan-crypto
//         ▀█████▄   ▄██▄             ▄▀▄▀    unpkg.com/leviathan-crypto
//            ▀████▄   ▄██▄
//              ▐████   ▐███                  Author: xero (https://x-e.ro)
//       ▄▄██████████    ▐███         ▄▄      License: MIT
//    ▄██▀▀▀▀▀▀▀▀▀▀     ▄████      ▄██▀
//  ▄▀  ▄▄█████████▄▄  ▀▀▀▀▀     ▄███         This file is provided completely
//   ▄██████▀▀▀▀▀▀██████▄ ▀▄▄▄▄████▀          free, "as is", and without
//  ████▀    ▄▄▄▄▄▄▄ ▀████▄ ▀█████▀  ▄▄▄▄     warranty of any kind. The author
//  █████▄▄█████▀▀▀▀▀▀▄ ▀███▄      ▄████      assumes absolutely no liability
//   ▀██████▀             ▀████▄▄▄████▀       for its {ab,mis,}use.
//                           ▀█████▀▀
//
// test/unit/slhdsa/slhdsa-long-msg.test.ts
//
/**
 * SLH-DSA long-message KATs, FIPS 205 §10.2.1 Algorithm 22 / §9.2 Algorithm 19.
 *
 * FIPS 205 places no bound on |M|. The WASM module stages M' through an
 * 11 KB window, so these vectors sit on window multiples and run past the
 * 60 KB INPUT region and the 128 KB linear memory. Expecteds come from
 * RustCrypto slh-dsa (test/vectors/slhdsa_long_msg.ts, re-derived by
 * scripts/verify-vectors on every CI run); the three 128f cases at 61374,
 * 61375 and 70000 bytes also match an external FIPS 205 implementation.
 *
 * Also covers: hedged signing over multiple chunks, verify rejecting a flipped
 * byte in the first, a middle and the last chunk, and the single-shot entry
 * points refusing layouts that would run past INPUT.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { createHash } from 'node:crypto';
import { SlhDsa128f, SlhDsa192f, SlhDsa256f, SlhDsaBase } from '../../../src/ts/slhdsa/index.js';
import { loadSlhdsa, exports_, hex, toHex } from './helpers.js';
import { slhdsa_long_msg, type SlhDsaLongMsgVector } from '../../vectors/slhdsa_long_msg.js';

const CLS: Record<SlhDsaLongMsgVector['parameterSet'], () => SlhDsaBase> = {
	'SLH-DSA-SHAKE-128f': () => new SlhDsa128f(),
	'SLH-DSA-SHAKE-192f': () => new SlhDsa192f(),
	'SLH-DSA-SHAKE-256f': () => new SlhDsa256f(),
};

// Message byte i = (i * 131 + 7) & 0xff, per the vector file.
const msg = (len: number) => Uint8Array.from({ length: len }, (_, i) => (i * 131 + 7) & 0xff);
const sha256 = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');

beforeAll(async () => {
	await loadSlhdsa();
});

describe('SLH-DSA long-message KATs (RustCrypto slh-dsa)', () => {
	for (const v of slhdsa_long_msg) {
		it(`tcId ${v.tcId} ${v.parameterSet} |M|=${v.msgLen} |ctx|=${v.ctx.length / 2}`, () => {
			const dsa = CLS[v.parameterSet]();
			const { signingKey, verificationKey } = dsa.keygenDerand(hex(v.seed));
			expect(toHex(verificationKey)).toBe(v.pk.toLowerCase());
			const M = msg(v.msgLen), ctx = hex(v.ctx);
			const sig = dsa.signDeterministic(signingKey, M, ctx);
			expect(sha256(sig)).toBe(v.sigSha256.toLowerCase());
			expect(dsa.verify(verificationKey, M, sig, ctx)).toBe(true);
		});
	}
});

describe('SLH-DSA multi-chunk sign / verify', () => {
	const dsa = () => new SlhDsa128f();
	const seed = Uint8Array.from({ length: 48 }, (_, i) => i);

	it('hedged signature over 200000 bytes verifies', () => {
		const d = dsa(), { signingKey, verificationKey } = d.keygenDerand(seed), M = msg(200000);
		expect(d.verify(verificationKey, M, d.sign(signingKey, M))).toBe(true);
	});

	it('verify rejects a flipped byte in the first, a middle and the last chunk', () => {
		const d = dsa(), { signingKey, verificationKey } = d.keygenDerand(seed), M = msg(70000);
		const sig = d.signDeterministic(signingKey, M);
		for (const i of [0, 30000, M.length - 1]) {
			const bad = M.slice();
			bad[i] ^= 1;
			expect(d.verify(verificationKey, bad, sig)).toBe(false);
		}
	});
});

describe('SLH-DSA single-shot entry points bound their INPUT layout', () => {
	it('slhSignInternal traps when sk || M || opt_rand would pass INPUT', () => {
		const x = exports_();
		x.slhSetParams128f();
		try {
			expect(() => x.slhSignInternal(0xF000 - 5 * 16 + 1)).toThrow();
			expect(() => x.slhSignInternal(-1)).toThrow();
		} finally {
			x.wipeBuffers();
		}
	});

	it('slhVerifyInternal returns 0 when pk || M || sig would pass INPUT', () => {
		const x = exports_();
		x.slhSetParams128f();
		try {
			expect(x.slhVerifyInternal(0xF000 - 2 * 16 - 17088 + 1)).toBe(0);
			expect(x.slhVerifyInternal(-1)).toBe(0);
		} finally {
			x.wipeBuffers();
		}
	});

	it('slhMsgAbsorb traps on a chunk larger than the MSG window', () => {
		const x = exports_();
		x.slhSetParams128f();
		try {
			expect(() => x.slhMsgAbsorb(x.getMsgSize() + 1)).toThrow();
		} finally {
			x.wipeBuffers();
		}
	});
});
