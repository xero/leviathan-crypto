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

// test/vectors/slhdsa_long_msg.ts
//
// SLH-DSA (FIPS 205) long-message sigGen vectors, SHAKE-fast subset.
//
// Source: RustCrypto slh-dsa =0.2.0-rc.5, the crate and Cargo.lock pinned
// in scripts/verify-vectors, which recomputes every record on each run.
// The 128f records with msgLen 61374, 61375 and 70000 (empty ctx) were
// also cross-checked against an external, independently written FIPS 205
// implementation; all three signature digests agree.
//
// Inputs per record:
//   seed   3n bytes, byte i = i & 0xff. Split as SK.seed = seed[0..n],
//          SK.prf = seed[n..2n], PK.seed = seed[2n..3n] and fed to
//          slh_keygen_internal (FIPS 205 §9.1 Algorithm 18).
//   M      msgLen bytes, byte i = (i * 131 + 7) & 0xff. Not stored, since
//          the larger messages would dwarf the rest of the corpus.
//   ctx    hex; empty unless noted.
//
// Signing is pure mode, deterministic: M' = 0x00 || len(ctx) || ctx || M
// (FIPS 205 §10.2.1 Algorithm 22), then slh_sign_internal(M', opt_rand)
// with opt_rand = PK.seed (§9.2 Algorithm 19, deterministic variant).
//
// sigSha256 is the SHA-256 of the full signature rather than the signature
// itself, keeping each record a few hundred bytes instead of 17-50 KB.
//
// Message lengths sit on or one byte past M' sizes of 11264 and 22528
// bytes and secret key (4n bytes) plus M' sizes of 61440 bytes, then run
// well beyond them (131072 and 200000 bytes), so signing is exercised
// where M' cannot fit in a single fixed-size WASM input region.

export interface SlhDsaLongMsgVector {
	tcId:         number;
	parameterSet: 'SLH-DSA-SHAKE-128f' | 'SLH-DSA-SHAKE-192f' | 'SLH-DSA-SHAKE-256f';
	seed:         string; // hex, SK.seed || SK.prf || PK.seed
	pk:           string; // hex, PK.seed || PK.root
	msgLen:       number;
	ctx:          string; // hex
	sigSha256:    string; // hex
}

export const slhdsa_long_msg: SlhDsaLongMsgVector[] = [
	{
		tcId: 1,
		parameterSet: 'SLH-DSA-SHAKE-128f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f',
		pk: '202122232425262728292a2b2c2d2e2fa90e4715b9a925c332801767fd786371',
		msgLen: 0,
		ctx: '',
		sigSha256: 'b1a44a90add24cc063fa92782d150ff4a03f9d99971e9f02b15d9163906095fb',
	},
	{
		tcId: 2,
		parameterSet: 'SLH-DSA-SHAKE-128f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f',
		pk: '202122232425262728292a2b2c2d2e2fa90e4715b9a925c332801767fd786371',
		msgLen: 11262,
		ctx: '',
		sigSha256: 'ed9ee35e6a64cb10bd84f961921ee89e591f8f17f31d4ab2e11e4ebd919c7de4',
	},
	{
		tcId: 3,
		parameterSet: 'SLH-DSA-SHAKE-128f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f',
		pk: '202122232425262728292a2b2c2d2e2fa90e4715b9a925c332801767fd786371',
		msgLen: 11263,
		ctx: '',
		sigSha256: 'f193adf7500e52736be50d4571a8cbf05ec67f96c4e0b5935a845a662705c4f5',
	},
	{
		tcId: 4,
		parameterSet: 'SLH-DSA-SHAKE-128f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f',
		pk: '202122232425262728292a2b2c2d2e2fa90e4715b9a925c332801767fd786371',
		msgLen: 22526,
		ctx: '',
		sigSha256: 'f7d8741f104f11b77769b4e4bedbf1bce2c7c2747ca53e5693e2f0b07483b136',
	},
	{
		tcId: 5,
		parameterSet: 'SLH-DSA-SHAKE-128f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f',
		pk: '202122232425262728292a2b2c2d2e2fa90e4715b9a925c332801767fd786371',
		msgLen: 61374,
		ctx: '',
		sigSha256: 'df851c4e2071287fe0c1f112bab84206007b221afa757c20a068f7252277b3ff',
	},
	{
		tcId: 6,
		parameterSet: 'SLH-DSA-SHAKE-128f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f',
		pk: '202122232425262728292a2b2c2d2e2fa90e4715b9a925c332801767fd786371',
		msgLen: 61375,
		ctx: '',
		sigSha256: '53e07295e30cfc641b587cb40a81e77163417cee3c84d3eeb7098dfa81144742',
	},
	{
		tcId: 7,
		parameterSet: 'SLH-DSA-SHAKE-128f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f',
		pk: '202122232425262728292a2b2c2d2e2fa90e4715b9a925c332801767fd786371',
		msgLen: 70000,
		ctx: '',
		sigSha256: '8de4d54bcacf9a27f72f25dad9b5af1765a763788327d84742e5c36f4c96a69a',
	},
	{
		tcId: 8,
		parameterSet: 'SLH-DSA-SHAKE-128f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f',
		pk: '202122232425262728292a2b2c2d2e2fa90e4715b9a925c332801767fd786371',
		msgLen: 131072,
		ctx: '',
		sigSha256: 'f1e767edf1e714d1681741cde59375ee55c44ebe223a1a2254a474153f90a38b',
	},
	{
		tcId: 9,
		parameterSet: 'SLH-DSA-SHAKE-128f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f',
		pk: '202122232425262728292a2b2c2d2e2fa90e4715b9a925c332801767fd786371',
		msgLen: 200000,
		ctx: '',
		sigSha256: 'a8830a71be44acebeb12152122a7741b9678b9b1497dc18777215439e1061028',
	},
	{
		tcId: 10,
		parameterSet: 'SLH-DSA-SHAKE-128f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f',
		pk: '202122232425262728292a2b2c2d2e2fa90e4715b9a925c332801767fd786371',
		msgLen: 70000,
		ctx: '000102030405060708090a0b0c0d0e0f',
		sigSha256: '491e12e2757dc6785115f0466119142584a025f9d9e1dee83819b88c20375143',
	},
	{
		tcId: 11,
		parameterSet: 'SLH-DSA-SHAKE-192f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f4041424344454647',
		pk: '303132333435363738393a3b3c3d3e3f40414243444546473f01b06bebed020a459696868d115fe8507ded8dc08e825d',
		msgLen: 11263,
		ctx: '',
		sigSha256: '6c709d7f88bcaa6e2b581358ee4e88c01962a84a103a3064d9c884b5d2db26d8',
	},
	{
		tcId: 12,
		parameterSet: 'SLH-DSA-SHAKE-192f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f4041424344454647',
		pk: '303132333435363738393a3b3c3d3e3f40414243444546473f01b06bebed020a459696868d115fe8507ded8dc08e825d',
		msgLen: 61343,
		ctx: '',
		sigSha256: 'f43c101bc107696cc22eb7c224604fab4559aad46c0bf5cdcd77ccfff9fee820',
	},
	{
		tcId: 13,
		parameterSet: 'SLH-DSA-SHAKE-192f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f4041424344454647',
		pk: '303132333435363738393a3b3c3d3e3f40414243444546473f01b06bebed020a459696868d115fe8507ded8dc08e825d',
		msgLen: 70000,
		ctx: '',
		sigSha256: '6ea7a25eaaafbc1c04dafec7b92c8ba187efe921c077322be382b7c3b331d5d2',
	},
	{
		tcId: 14,
		parameterSet: 'SLH-DSA-SHAKE-192f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f4041424344454647',
		pk: '303132333435363738393a3b3c3d3e3f40414243444546473f01b06bebed020a459696868d115fe8507ded8dc08e825d',
		msgLen: 200000,
		ctx: '',
		sigSha256: '04575879a9083d2dd9f41f5fbf3d6c099803b537d68cc6a7115670e38f760023',
	},
	{
		tcId: 15,
		parameterSet: 'SLH-DSA-SHAKE-192f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f4041424344454647',
		pk: '303132333435363738393a3b3c3d3e3f40414243444546473f01b06bebed020a459696868d115fe8507ded8dc08e825d',
		msgLen: 70000,
		ctx: '000102030405060708090a0b0c0d0e0f',
		sigSha256: '843eaffabde99c730ac05d8cab3f15ae25d7d5e8358f723ca107e30843bc38ee',
	},
	{
		tcId: 16,
		parameterSet: 'SLH-DSA-SHAKE-256f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f',
		pk: '404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f818d7e76beef979b5bbf9161fdefa21bd0fe0bfe19157a5711a8de8a8f6878e6',
		msgLen: 11263,
		ctx: '',
		sigSha256: '1c1430f5a64b2b7a63e5c15cd30c734c5c3f470c2db1540d3182532d304c358a',
	},
	{
		tcId: 17,
		parameterSet: 'SLH-DSA-SHAKE-256f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f',
		pk: '404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f818d7e76beef979b5bbf9161fdefa21bd0fe0bfe19157a5711a8de8a8f6878e6',
		msgLen: 61311,
		ctx: '',
		sigSha256: 'f867058c769a511db0b279e8f618d471a5addd73bdc7524ea19a7f90cb1884cf',
	},
	{
		tcId: 18,
		parameterSet: 'SLH-DSA-SHAKE-256f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f',
		pk: '404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f818d7e76beef979b5bbf9161fdefa21bd0fe0bfe19157a5711a8de8a8f6878e6',
		msgLen: 70000,
		ctx: '',
		sigSha256: '6a9bacddb786ea6dbc82432f40d8a67e7b4dcd10518144a648f7d406c06996df',
	},
	{
		tcId: 19,
		parameterSet: 'SLH-DSA-SHAKE-256f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f',
		pk: '404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f818d7e76beef979b5bbf9161fdefa21bd0fe0bfe19157a5711a8de8a8f6878e6',
		msgLen: 200000,
		ctx: '',
		sigSha256: 'e86ed0339880771ad937d99895cefd935f309e6b936b577a56634d76cfa50e39',
	},
	{
		tcId: 20,
		parameterSet: 'SLH-DSA-SHAKE-256f',
		seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f',
		pk: '404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f818d7e76beef979b5bbf9161fdefa21bd0fe0bfe19157a5711a8de8a8f6878e6',
		msgLen: 70000,
		ctx: '000102030405060708090a0b0c0d0e0f',
		sigSha256: '1b507d6611017879e4616d1cb675d24aceb8f1122885375b1afed3367589f727',
	},
];
