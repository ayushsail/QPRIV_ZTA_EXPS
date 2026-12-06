pragma circom 2.0.0;

/*
 * QPriv-ZTA E7 verify-not-decode authentication relation.
 *
 * BCH code: [63,18,21] over GF(2^6),
 * primitive polynomial x^6 + x + 1, designed distance 17,
 * frozen correction radius t = 8.
 *
 * The circuit does NOT run a BCH decoder.  The client decodes
 * z = w' XOR P locally; this circuit verifies that the private witness
 * contains a valid codeword c, the code-offset error vector
 * e = w' XOR P XOR c, wt(e) <= t, the Poseidon commitment, the helper-data
 * hash and the domain-separated context tag.
 *
 * Public signals are listed in the component main declaration below.
 * All other signals are private witness values.
 */

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/bitify.circom";

template QPrivAuth() {
    // Public inputs
    signal input commitment;
    signal input helper_hash;
    signal input nonce;
    signal input session_id;
    signal input resource_id;
    signal input transcript_hi;
    signal input transcript_lo;
    signal input protocol_tag;
    signal input context_tag;

    // Private witness
    signal input w_prime[63];
    signal input helper_data[63];
    signal input codeword[63];
    signal input secret_hi;
    signal input secret_lo;

    // Derived private signals
    signal e[63];
    signal xor_wp[63];
    signal codeword_packed;
    signal helper_packed;
    signal weight;

    // 1. Every bit-vector input is boolean.
    for (var i = 0; i < 63; i++) {
        w_prime[i] * (w_prime[i] - 1) === 0;
        helper_data[i] * (helper_data[i] - 1) === 0;
        codeword[i] * (codeword[i] - 1) === 0;
    }

    // 2. Code-offset error relation e = w' XOR P XOR c.
    for (var i = 0; i < 63; i++) {
        xor_wp[i] <== w_prime[i] + helper_data[i] - 2*w_prime[i]*helper_data[i];
        e[i] <== xor_wp[i] + codeword[i] - 2*xor_wp[i]*codeword[i];
    }

    // 3. BCH codeword validity: H * c = 0 over GF(2).
    // Each row is an XOR chain; the final parity must be zero.
    // BCH parity row 0: c[0] ^ c[2] ^ c[7] ^ c[9] ^ c[10] ^ c[11] ^ c[13] ^ c[15] ^ c[16] ^ c[18]
    signal parity_0[11];
    parity_0[0] <== 0;
    parity_0[1] <== parity_0[0] + codeword[0] - 2*parity_0[0]*codeword[0];
    parity_0[2] <== parity_0[1] + codeword[2] - 2*parity_0[1]*codeword[2];
    parity_0[3] <== parity_0[2] + codeword[7] - 2*parity_0[2]*codeword[7];
    parity_0[4] <== parity_0[3] + codeword[9] - 2*parity_0[3]*codeword[9];
    parity_0[5] <== parity_0[4] + codeword[10] - 2*parity_0[4]*codeword[10];
    parity_0[6] <== parity_0[5] + codeword[11] - 2*parity_0[5]*codeword[11];
    parity_0[7] <== parity_0[6] + codeword[13] - 2*parity_0[6]*codeword[13];
    parity_0[8] <== parity_0[7] + codeword[15] - 2*parity_0[7]*codeword[15];
    parity_0[9] <== parity_0[8] + codeword[16] - 2*parity_0[8]*codeword[16];
    parity_0[10] <== parity_0[9] + codeword[18] - 2*parity_0[9]*codeword[18];
    parity_0[10] === 0;

    // BCH parity row 1: c[1] ^ c[3] ^ c[8] ^ c[10] ^ c[11] ^ c[12] ^ c[14] ^ c[16] ^ c[17] ^ c[19]
    signal parity_1[11];
    parity_1[0] <== 0;
    parity_1[1] <== parity_1[0] + codeword[1] - 2*parity_1[0]*codeword[1];
    parity_1[2] <== parity_1[1] + codeword[3] - 2*parity_1[1]*codeword[3];
    parity_1[3] <== parity_1[2] + codeword[8] - 2*parity_1[2]*codeword[8];
    parity_1[4] <== parity_1[3] + codeword[10] - 2*parity_1[3]*codeword[10];
    parity_1[5] <== parity_1[4] + codeword[11] - 2*parity_1[4]*codeword[11];
    parity_1[6] <== parity_1[5] + codeword[12] - 2*parity_1[5]*codeword[12];
    parity_1[7] <== parity_1[6] + codeword[14] - 2*parity_1[6]*codeword[14];
    parity_1[8] <== parity_1[7] + codeword[16] - 2*parity_1[7]*codeword[16];
    parity_1[9] <== parity_1[8] + codeword[17] - 2*parity_1[8]*codeword[17];
    parity_1[10] <== parity_1[9] + codeword[19] - 2*parity_1[9]*codeword[19];
    parity_1[10] === 0;

    // BCH parity row 2: c[0] ^ c[4] ^ c[7] ^ c[10] ^ c[12] ^ c[16] ^ c[17] ^ c[20]
    signal parity_2[9];
    parity_2[0] <== 0;
    parity_2[1] <== parity_2[0] + codeword[0] - 2*parity_2[0]*codeword[0];
    parity_2[2] <== parity_2[1] + codeword[4] - 2*parity_2[1]*codeword[4];
    parity_2[3] <== parity_2[2] + codeword[7] - 2*parity_2[2]*codeword[7];
    parity_2[4] <== parity_2[3] + codeword[10] - 2*parity_2[3]*codeword[10];
    parity_2[5] <== parity_2[4] + codeword[12] - 2*parity_2[4]*codeword[12];
    parity_2[6] <== parity_2[5] + codeword[16] - 2*parity_2[5]*codeword[16];
    parity_2[7] <== parity_2[6] + codeword[17] - 2*parity_2[6]*codeword[17];
    parity_2[8] <== parity_2[7] + codeword[20] - 2*parity_2[7]*codeword[20];
    parity_2[8] === 0;

    // BCH parity row 3: c[0] ^ c[1] ^ c[2] ^ c[5] ^ c[7] ^ c[8] ^ c[9] ^ c[10] ^ c[15] ^ c[16] ^ c[17] ^ c[21]
    signal parity_3[13];
    parity_3[0] <== 0;
    parity_3[1] <== parity_3[0] + codeword[0] - 2*parity_3[0]*codeword[0];
    parity_3[2] <== parity_3[1] + codeword[1] - 2*parity_3[1]*codeword[1];
    parity_3[3] <== parity_3[2] + codeword[2] - 2*parity_3[2]*codeword[2];
    parity_3[4] <== parity_3[3] + codeword[5] - 2*parity_3[3]*codeword[5];
    parity_3[5] <== parity_3[4] + codeword[7] - 2*parity_3[4]*codeword[7];
    parity_3[6] <== parity_3[5] + codeword[8] - 2*parity_3[5]*codeword[8];
    parity_3[7] <== parity_3[6] + codeword[9] - 2*parity_3[6]*codeword[9];
    parity_3[8] <== parity_3[7] + codeword[10] - 2*parity_3[7]*codeword[10];
    parity_3[9] <== parity_3[8] + codeword[15] - 2*parity_3[8]*codeword[15];
    parity_3[10] <== parity_3[9] + codeword[16] - 2*parity_3[9]*codeword[16];
    parity_3[11] <== parity_3[10] + codeword[17] - 2*parity_3[10]*codeword[17];
    parity_3[12] <== parity_3[11] + codeword[21] - 2*parity_3[11]*codeword[21];
    parity_3[12] === 0;

    // BCH parity row 4: c[0] ^ c[1] ^ c[3] ^ c[6] ^ c[7] ^ c[8] ^ c[13] ^ c[15] ^ c[17] ^ c[22]
    signal parity_4[11];
    parity_4[0] <== 0;
    parity_4[1] <== parity_4[0] + codeword[0] - 2*parity_4[0]*codeword[0];
    parity_4[2] <== parity_4[1] + codeword[1] - 2*parity_4[1]*codeword[1];
    parity_4[3] <== parity_4[2] + codeword[3] - 2*parity_4[2]*codeword[3];
    parity_4[4] <== parity_4[3] + codeword[6] - 2*parity_4[3]*codeword[6];
    parity_4[5] <== parity_4[4] + codeword[7] - 2*parity_4[4]*codeword[7];
    parity_4[6] <== parity_4[5] + codeword[8] - 2*parity_4[5]*codeword[8];
    parity_4[7] <== parity_4[6] + codeword[13] - 2*parity_4[6]*codeword[13];
    parity_4[8] <== parity_4[7] + codeword[15] - 2*parity_4[7]*codeword[15];
    parity_4[9] <== parity_4[8] + codeword[17] - 2*parity_4[8]*codeword[17];
    parity_4[10] <== parity_4[9] + codeword[22] - 2*parity_4[9]*codeword[22];
    parity_4[10] === 0;

    // BCH parity row 5: c[0] ^ c[1] ^ c[4] ^ c[8] ^ c[10] ^ c[11] ^ c[13] ^ c[14] ^ c[15] ^ c[23]
    signal parity_5[11];
    parity_5[0] <== 0;
    parity_5[1] <== parity_5[0] + codeword[0] - 2*parity_5[0]*codeword[0];
    parity_5[2] <== parity_5[1] + codeword[1] - 2*parity_5[1]*codeword[1];
    parity_5[3] <== parity_5[2] + codeword[4] - 2*parity_5[2]*codeword[4];
    parity_5[4] <== parity_5[3] + codeword[8] - 2*parity_5[3]*codeword[8];
    parity_5[5] <== parity_5[4] + codeword[10] - 2*parity_5[4]*codeword[10];
    parity_5[6] <== parity_5[5] + codeword[11] - 2*parity_5[5]*codeword[11];
    parity_5[7] <== parity_5[6] + codeword[13] - 2*parity_5[6]*codeword[13];
    parity_5[8] <== parity_5[7] + codeword[14] - 2*parity_5[7]*codeword[14];
    parity_5[9] <== parity_5[8] + codeword[15] - 2*parity_5[8]*codeword[15];
    parity_5[10] <== parity_5[9] + codeword[23] - 2*parity_5[9]*codeword[23];
    parity_5[10] === 0;

    // BCH parity row 6: c[1] ^ c[2] ^ c[5] ^ c[9] ^ c[11] ^ c[12] ^ c[14] ^ c[15] ^ c[16] ^ c[24]
    signal parity_6[11];
    parity_6[0] <== 0;
    parity_6[1] <== parity_6[0] + codeword[1] - 2*parity_6[0]*codeword[1];
    parity_6[2] <== parity_6[1] + codeword[2] - 2*parity_6[1]*codeword[2];
    parity_6[3] <== parity_6[2] + codeword[5] - 2*parity_6[2]*codeword[5];
    parity_6[4] <== parity_6[3] + codeword[9] - 2*parity_6[3]*codeword[9];
    parity_6[5] <== parity_6[4] + codeword[11] - 2*parity_6[4]*codeword[11];
    parity_6[6] <== parity_6[5] + codeword[12] - 2*parity_6[5]*codeword[12];
    parity_6[7] <== parity_6[6] + codeword[14] - 2*parity_6[6]*codeword[14];
    parity_6[8] <== parity_6[7] + codeword[15] - 2*parity_6[7]*codeword[15];
    parity_6[9] <== parity_6[8] + codeword[16] - 2*parity_6[8]*codeword[16];
    parity_6[10] <== parity_6[9] + codeword[24] - 2*parity_6[9]*codeword[24];
    parity_6[10] === 0;

    // BCH parity row 7: c[2] ^ c[3] ^ c[6] ^ c[10] ^ c[12] ^ c[13] ^ c[15] ^ c[16] ^ c[17] ^ c[25]
    signal parity_7[11];
    parity_7[0] <== 0;
    parity_7[1] <== parity_7[0] + codeword[2] - 2*parity_7[0]*codeword[2];
    parity_7[2] <== parity_7[1] + codeword[3] - 2*parity_7[1]*codeword[3];
    parity_7[3] <== parity_7[2] + codeword[6] - 2*parity_7[2]*codeword[6];
    parity_7[4] <== parity_7[3] + codeword[10] - 2*parity_7[3]*codeword[10];
    parity_7[5] <== parity_7[4] + codeword[12] - 2*parity_7[4]*codeword[12];
    parity_7[6] <== parity_7[5] + codeword[13] - 2*parity_7[5]*codeword[13];
    parity_7[7] <== parity_7[6] + codeword[15] - 2*parity_7[6]*codeword[15];
    parity_7[8] <== parity_7[7] + codeword[16] - 2*parity_7[7]*codeword[16];
    parity_7[9] <== parity_7[8] + codeword[17] - 2*parity_7[8]*codeword[17];
    parity_7[10] <== parity_7[9] + codeword[25] - 2*parity_7[9]*codeword[25];
    parity_7[10] === 0;

    // BCH parity row 8: c[0] ^ c[2] ^ c[3] ^ c[4] ^ c[9] ^ c[10] ^ c[14] ^ c[15] ^ c[17] ^ c[26]
    signal parity_8[11];
    parity_8[0] <== 0;
    parity_8[1] <== parity_8[0] + codeword[0] - 2*parity_8[0]*codeword[0];
    parity_8[2] <== parity_8[1] + codeword[2] - 2*parity_8[1]*codeword[2];
    parity_8[3] <== parity_8[2] + codeword[3] - 2*parity_8[2]*codeword[3];
    parity_8[4] <== parity_8[3] + codeword[4] - 2*parity_8[3]*codeword[4];
    parity_8[5] <== parity_8[4] + codeword[9] - 2*parity_8[4]*codeword[9];
    parity_8[6] <== parity_8[5] + codeword[10] - 2*parity_8[5]*codeword[10];
    parity_8[7] <== parity_8[6] + codeword[14] - 2*parity_8[6]*codeword[14];
    parity_8[8] <== parity_8[7] + codeword[15] - 2*parity_8[7]*codeword[15];
    parity_8[9] <== parity_8[8] + codeword[17] - 2*parity_8[8]*codeword[17];
    parity_8[10] <== parity_8[9] + codeword[26] - 2*parity_8[9]*codeword[26];
    parity_8[10] === 0;

    // BCH parity row 9: c[0] ^ c[1] ^ c[2] ^ c[3] ^ c[4] ^ c[5] ^ c[7] ^ c[9] ^ c[13] ^ c[27]
    signal parity_9[11];
    parity_9[0] <== 0;
    parity_9[1] <== parity_9[0] + codeword[0] - 2*parity_9[0]*codeword[0];
    parity_9[2] <== parity_9[1] + codeword[1] - 2*parity_9[1]*codeword[1];
    parity_9[3] <== parity_9[2] + codeword[2] - 2*parity_9[2]*codeword[2];
    parity_9[4] <== parity_9[3] + codeword[3] - 2*parity_9[3]*codeword[3];
    parity_9[5] <== parity_9[4] + codeword[4] - 2*parity_9[4]*codeword[4];
    parity_9[6] <== parity_9[5] + codeword[5] - 2*parity_9[5]*codeword[5];
    parity_9[7] <== parity_9[6] + codeword[7] - 2*parity_9[6]*codeword[7];
    parity_9[8] <== parity_9[7] + codeword[9] - 2*parity_9[7]*codeword[9];
    parity_9[9] <== parity_9[8] + codeword[13] - 2*parity_9[8]*codeword[13];
    parity_9[10] <== parity_9[9] + codeword[27] - 2*parity_9[9]*codeword[27];
    parity_9[10] === 0;

    // BCH parity row 10: c[1] ^ c[2] ^ c[3] ^ c[4] ^ c[5] ^ c[6] ^ c[8] ^ c[10] ^ c[14] ^ c[28]
    signal parity_10[11];
    parity_10[0] <== 0;
    parity_10[1] <== parity_10[0] + codeword[1] - 2*parity_10[0]*codeword[1];
    parity_10[2] <== parity_10[1] + codeword[2] - 2*parity_10[1]*codeword[2];
    parity_10[3] <== parity_10[2] + codeword[3] - 2*parity_10[2]*codeword[3];
    parity_10[4] <== parity_10[3] + codeword[4] - 2*parity_10[3]*codeword[4];
    parity_10[5] <== parity_10[4] + codeword[5] - 2*parity_10[4]*codeword[5];
    parity_10[6] <== parity_10[5] + codeword[6] - 2*parity_10[5]*codeword[6];
    parity_10[7] <== parity_10[6] + codeword[8] - 2*parity_10[6]*codeword[8];
    parity_10[8] <== parity_10[7] + codeword[10] - 2*parity_10[7]*codeword[10];
    parity_10[9] <== parity_10[8] + codeword[14] - 2*parity_10[8]*codeword[14];
    parity_10[10] <== parity_10[9] + codeword[28] - 2*parity_10[9]*codeword[28];
    parity_10[10] === 0;

    // BCH parity row 11: c[2] ^ c[3] ^ c[4] ^ c[5] ^ c[6] ^ c[7] ^ c[9] ^ c[11] ^ c[15] ^ c[29]
    signal parity_11[11];
    parity_11[0] <== 0;
    parity_11[1] <== parity_11[0] + codeword[2] - 2*parity_11[0]*codeword[2];
    parity_11[2] <== parity_11[1] + codeword[3] - 2*parity_11[1]*codeword[3];
    parity_11[3] <== parity_11[2] + codeword[4] - 2*parity_11[2]*codeword[4];
    parity_11[4] <== parity_11[3] + codeword[5] - 2*parity_11[3]*codeword[5];
    parity_11[5] <== parity_11[4] + codeword[6] - 2*parity_11[4]*codeword[6];
    parity_11[6] <== parity_11[5] + codeword[7] - 2*parity_11[5]*codeword[7];
    parity_11[7] <== parity_11[6] + codeword[9] - 2*parity_11[6]*codeword[9];
    parity_11[8] <== parity_11[7] + codeword[11] - 2*parity_11[7]*codeword[11];
    parity_11[9] <== parity_11[8] + codeword[15] - 2*parity_11[8]*codeword[15];
    parity_11[10] <== parity_11[9] + codeword[29] - 2*parity_11[9]*codeword[29];
    parity_11[10] === 0;

    // BCH parity row 12: c[3] ^ c[4] ^ c[5] ^ c[6] ^ c[7] ^ c[8] ^ c[10] ^ c[12] ^ c[16] ^ c[30]
    signal parity_12[11];
    parity_12[0] <== 0;
    parity_12[1] <== parity_12[0] + codeword[3] - 2*parity_12[0]*codeword[3];
    parity_12[2] <== parity_12[1] + codeword[4] - 2*parity_12[1]*codeword[4];
    parity_12[3] <== parity_12[2] + codeword[5] - 2*parity_12[2]*codeword[5];
    parity_12[4] <== parity_12[3] + codeword[6] - 2*parity_12[3]*codeword[6];
    parity_12[5] <== parity_12[4] + codeword[7] - 2*parity_12[4]*codeword[7];
    parity_12[6] <== parity_12[5] + codeword[8] - 2*parity_12[5]*codeword[8];
    parity_12[7] <== parity_12[6] + codeword[10] - 2*parity_12[6]*codeword[10];
    parity_12[8] <== parity_12[7] + codeword[12] - 2*parity_12[7]*codeword[12];
    parity_12[9] <== parity_12[8] + codeword[16] - 2*parity_12[8]*codeword[16];
    parity_12[10] <== parity_12[9] + codeword[30] - 2*parity_12[9]*codeword[30];
    parity_12[10] === 0;

    // BCH parity row 13: c[4] ^ c[5] ^ c[6] ^ c[7] ^ c[8] ^ c[9] ^ c[11] ^ c[13] ^ c[17] ^ c[31]
    signal parity_13[11];
    parity_13[0] <== 0;
    parity_13[1] <== parity_13[0] + codeword[4] - 2*parity_13[0]*codeword[4];
    parity_13[2] <== parity_13[1] + codeword[5] - 2*parity_13[1]*codeword[5];
    parity_13[3] <== parity_13[2] + codeword[6] - 2*parity_13[2]*codeword[6];
    parity_13[4] <== parity_13[3] + codeword[7] - 2*parity_13[3]*codeword[7];
    parity_13[5] <== parity_13[4] + codeword[8] - 2*parity_13[4]*codeword[8];
    parity_13[6] <== parity_13[5] + codeword[9] - 2*parity_13[5]*codeword[9];
    parity_13[7] <== parity_13[6] + codeword[11] - 2*parity_13[6]*codeword[11];
    parity_13[8] <== parity_13[7] + codeword[13] - 2*parity_13[7]*codeword[13];
    parity_13[9] <== parity_13[8] + codeword[17] - 2*parity_13[8]*codeword[17];
    parity_13[10] <== parity_13[9] + codeword[31] - 2*parity_13[9]*codeword[31];
    parity_13[10] === 0;

    // BCH parity row 14: c[0] ^ c[2] ^ c[5] ^ c[6] ^ c[8] ^ c[11] ^ c[12] ^ c[13] ^ c[14] ^ c[15] ^ c[16] ^ c[32]
    signal parity_14[13];
    parity_14[0] <== 0;
    parity_14[1] <== parity_14[0] + codeword[0] - 2*parity_14[0]*codeword[0];
    parity_14[2] <== parity_14[1] + codeword[2] - 2*parity_14[1]*codeword[2];
    parity_14[3] <== parity_14[2] + codeword[5] - 2*parity_14[2]*codeword[5];
    parity_14[4] <== parity_14[3] + codeword[6] - 2*parity_14[3]*codeword[6];
    parity_14[5] <== parity_14[4] + codeword[8] - 2*parity_14[4]*codeword[8];
    parity_14[6] <== parity_14[5] + codeword[11] - 2*parity_14[5]*codeword[11];
    parity_14[7] <== parity_14[6] + codeword[12] - 2*parity_14[6]*codeword[12];
    parity_14[8] <== parity_14[7] + codeword[13] - 2*parity_14[7]*codeword[13];
    parity_14[9] <== parity_14[8] + codeword[14] - 2*parity_14[8]*codeword[14];
    parity_14[10] <== parity_14[9] + codeword[15] - 2*parity_14[9]*codeword[15];
    parity_14[11] <== parity_14[10] + codeword[16] - 2*parity_14[10]*codeword[16];
    parity_14[12] <== parity_14[11] + codeword[32] - 2*parity_14[11]*codeword[32];
    parity_14[12] === 0;

    // BCH parity row 15: c[1] ^ c[3] ^ c[6] ^ c[7] ^ c[9] ^ c[12] ^ c[13] ^ c[14] ^ c[15] ^ c[16] ^ c[17] ^ c[33]
    signal parity_15[13];
    parity_15[0] <== 0;
    parity_15[1] <== parity_15[0] + codeword[1] - 2*parity_15[0]*codeword[1];
    parity_15[2] <== parity_15[1] + codeword[3] - 2*parity_15[1]*codeword[3];
    parity_15[3] <== parity_15[2] + codeword[6] - 2*parity_15[2]*codeword[6];
    parity_15[4] <== parity_15[3] + codeword[7] - 2*parity_15[3]*codeword[7];
    parity_15[5] <== parity_15[4] + codeword[9] - 2*parity_15[4]*codeword[9];
    parity_15[6] <== parity_15[5] + codeword[12] - 2*parity_15[5]*codeword[12];
    parity_15[7] <== parity_15[6] + codeword[13] - 2*parity_15[6]*codeword[13];
    parity_15[8] <== parity_15[7] + codeword[14] - 2*parity_15[7]*codeword[14];
    parity_15[9] <== parity_15[8] + codeword[15] - 2*parity_15[8]*codeword[15];
    parity_15[10] <== parity_15[9] + codeword[16] - 2*parity_15[9]*codeword[16];
    parity_15[11] <== parity_15[10] + codeword[17] - 2*parity_15[10]*codeword[17];
    parity_15[12] <== parity_15[11] + codeword[33] - 2*parity_15[11]*codeword[33];
    parity_15[12] === 0;

    // BCH parity row 16: c[0] ^ c[4] ^ c[8] ^ c[9] ^ c[11] ^ c[14] ^ c[17] ^ c[34]
    signal parity_16[9];
    parity_16[0] <== 0;
    parity_16[1] <== parity_16[0] + codeword[0] - 2*parity_16[0]*codeword[0];
    parity_16[2] <== parity_16[1] + codeword[4] - 2*parity_16[1]*codeword[4];
    parity_16[3] <== parity_16[2] + codeword[8] - 2*parity_16[2]*codeword[8];
    parity_16[4] <== parity_16[3] + codeword[9] - 2*parity_16[3]*codeword[9];
    parity_16[5] <== parity_16[4] + codeword[11] - 2*parity_16[4]*codeword[11];
    parity_16[6] <== parity_16[5] + codeword[14] - 2*parity_16[5]*codeword[14];
    parity_16[7] <== parity_16[6] + codeword[17] - 2*parity_16[6]*codeword[17];
    parity_16[8] <== parity_16[7] + codeword[34] - 2*parity_16[7]*codeword[34];
    parity_16[8] === 0;

    // BCH parity row 17: c[0] ^ c[1] ^ c[2] ^ c[5] ^ c[7] ^ c[11] ^ c[12] ^ c[13] ^ c[16] ^ c[35]
    signal parity_17[11];
    parity_17[0] <== 0;
    parity_17[1] <== parity_17[0] + codeword[0] - 2*parity_17[0]*codeword[0];
    parity_17[2] <== parity_17[1] + codeword[1] - 2*parity_17[1]*codeword[1];
    parity_17[3] <== parity_17[2] + codeword[2] - 2*parity_17[2]*codeword[2];
    parity_17[4] <== parity_17[3] + codeword[5] - 2*parity_17[3]*codeword[5];
    parity_17[5] <== parity_17[4] + codeword[7] - 2*parity_17[4]*codeword[7];
    parity_17[6] <== parity_17[5] + codeword[11] - 2*parity_17[5]*codeword[11];
    parity_17[7] <== parity_17[6] + codeword[12] - 2*parity_17[6]*codeword[12];
    parity_17[8] <== parity_17[7] + codeword[13] - 2*parity_17[7]*codeword[13];
    parity_17[9] <== parity_17[8] + codeword[16] - 2*parity_17[8]*codeword[16];
    parity_17[10] <== parity_17[9] + codeword[35] - 2*parity_17[9]*codeword[35];
    parity_17[10] === 0;

    // BCH parity row 18: c[1] ^ c[2] ^ c[3] ^ c[6] ^ c[8] ^ c[12] ^ c[13] ^ c[14] ^ c[17] ^ c[36]
    signal parity_18[11];
    parity_18[0] <== 0;
    parity_18[1] <== parity_18[0] + codeword[1] - 2*parity_18[0]*codeword[1];
    parity_18[2] <== parity_18[1] + codeword[2] - 2*parity_18[1]*codeword[2];
    parity_18[3] <== parity_18[2] + codeword[3] - 2*parity_18[2]*codeword[3];
    parity_18[4] <== parity_18[3] + codeword[6] - 2*parity_18[3]*codeword[6];
    parity_18[5] <== parity_18[4] + codeword[8] - 2*parity_18[4]*codeword[8];
    parity_18[6] <== parity_18[5] + codeword[12] - 2*parity_18[5]*codeword[12];
    parity_18[7] <== parity_18[6] + codeword[13] - 2*parity_18[6]*codeword[13];
    parity_18[8] <== parity_18[7] + codeword[14] - 2*parity_18[7]*codeword[14];
    parity_18[9] <== parity_18[8] + codeword[17] - 2*parity_18[8]*codeword[17];
    parity_18[10] <== parity_18[9] + codeword[36] - 2*parity_18[9]*codeword[36];
    parity_18[10] === 0;

    // BCH parity row 19: c[0] ^ c[3] ^ c[4] ^ c[10] ^ c[11] ^ c[14] ^ c[16] ^ c[37]
    signal parity_19[9];
    parity_19[0] <== 0;
    parity_19[1] <== parity_19[0] + codeword[0] - 2*parity_19[0]*codeword[0];
    parity_19[2] <== parity_19[1] + codeword[3] - 2*parity_19[1]*codeword[3];
    parity_19[3] <== parity_19[2] + codeword[4] - 2*parity_19[2]*codeword[4];
    parity_19[4] <== parity_19[3] + codeword[10] - 2*parity_19[3]*codeword[10];
    parity_19[5] <== parity_19[4] + codeword[11] - 2*parity_19[4]*codeword[11];
    parity_19[6] <== parity_19[5] + codeword[14] - 2*parity_19[5]*codeword[14];
    parity_19[7] <== parity_19[6] + codeword[16] - 2*parity_19[6]*codeword[16];
    parity_19[8] <== parity_19[7] + codeword[37] - 2*parity_19[7]*codeword[37];
    parity_19[8] === 0;

    // BCH parity row 20: c[1] ^ c[4] ^ c[5] ^ c[11] ^ c[12] ^ c[15] ^ c[17] ^ c[38]
    signal parity_20[9];
    parity_20[0] <== 0;
    parity_20[1] <== parity_20[0] + codeword[1] - 2*parity_20[0]*codeword[1];
    parity_20[2] <== parity_20[1] + codeword[4] - 2*parity_20[1]*codeword[4];
    parity_20[3] <== parity_20[2] + codeword[5] - 2*parity_20[2]*codeword[5];
    parity_20[4] <== parity_20[3] + codeword[11] - 2*parity_20[3]*codeword[11];
    parity_20[5] <== parity_20[4] + codeword[12] - 2*parity_20[4]*codeword[12];
    parity_20[6] <== parity_20[5] + codeword[15] - 2*parity_20[5]*codeword[15];
    parity_20[7] <== parity_20[6] + codeword[17] - 2*parity_20[6]*codeword[17];
    parity_20[8] <== parity_20[7] + codeword[38] - 2*parity_20[7]*codeword[38];
    parity_20[8] === 0;

    // BCH parity row 21: c[0] ^ c[5] ^ c[6] ^ c[7] ^ c[9] ^ c[10] ^ c[11] ^ c[12] ^ c[15] ^ c[39]
    signal parity_21[11];
    parity_21[0] <== 0;
    parity_21[1] <== parity_21[0] + codeword[0] - 2*parity_21[0]*codeword[0];
    parity_21[2] <== parity_21[1] + codeword[5] - 2*parity_21[1]*codeword[5];
    parity_21[3] <== parity_21[2] + codeword[6] - 2*parity_21[2]*codeword[6];
    parity_21[4] <== parity_21[3] + codeword[7] - 2*parity_21[3]*codeword[7];
    parity_21[5] <== parity_21[4] + codeword[9] - 2*parity_21[4]*codeword[9];
    parity_21[6] <== parity_21[5] + codeword[10] - 2*parity_21[5]*codeword[10];
    parity_21[7] <== parity_21[6] + codeword[11] - 2*parity_21[6]*codeword[11];
    parity_21[8] <== parity_21[7] + codeword[12] - 2*parity_21[7]*codeword[12];
    parity_21[9] <== parity_21[8] + codeword[15] - 2*parity_21[8]*codeword[15];
    parity_21[10] <== parity_21[9] + codeword[39] - 2*parity_21[9]*codeword[39];
    parity_21[10] === 0;

    // BCH parity row 22: c[1] ^ c[6] ^ c[7] ^ c[8] ^ c[10] ^ c[11] ^ c[12] ^ c[13] ^ c[16] ^ c[40]
    signal parity_22[11];
    parity_22[0] <== 0;
    parity_22[1] <== parity_22[0] + codeword[1] - 2*parity_22[0]*codeword[1];
    parity_22[2] <== parity_22[1] + codeword[6] - 2*parity_22[1]*codeword[6];
    parity_22[3] <== parity_22[2] + codeword[7] - 2*parity_22[2]*codeword[7];
    parity_22[4] <== parity_22[3] + codeword[8] - 2*parity_22[3]*codeword[8];
    parity_22[5] <== parity_22[4] + codeword[10] - 2*parity_22[4]*codeword[10];
    parity_22[6] <== parity_22[5] + codeword[11] - 2*parity_22[5]*codeword[11];
    parity_22[7] <== parity_22[6] + codeword[12] - 2*parity_22[6]*codeword[12];
    parity_22[8] <== parity_22[7] + codeword[13] - 2*parity_22[7]*codeword[13];
    parity_22[9] <== parity_22[8] + codeword[16] - 2*parity_22[8]*codeword[16];
    parity_22[10] <== parity_22[9] + codeword[40] - 2*parity_22[9]*codeword[40];
    parity_22[10] === 0;

    // BCH parity row 23: c[2] ^ c[7] ^ c[8] ^ c[9] ^ c[11] ^ c[12] ^ c[13] ^ c[14] ^ c[17] ^ c[41]
    signal parity_23[11];
    parity_23[0] <== 0;
    parity_23[1] <== parity_23[0] + codeword[2] - 2*parity_23[0]*codeword[2];
    parity_23[2] <== parity_23[1] + codeword[7] - 2*parity_23[1]*codeword[7];
    parity_23[3] <== parity_23[2] + codeword[8] - 2*parity_23[2]*codeword[8];
    parity_23[4] <== parity_23[3] + codeword[9] - 2*parity_23[3]*codeword[9];
    parity_23[5] <== parity_23[4] + codeword[11] - 2*parity_23[4]*codeword[11];
    parity_23[6] <== parity_23[5] + codeword[12] - 2*parity_23[5]*codeword[12];
    parity_23[7] <== parity_23[6] + codeword[13] - 2*parity_23[6]*codeword[13];
    parity_23[8] <== parity_23[7] + codeword[14] - 2*parity_23[7]*codeword[14];
    parity_23[9] <== parity_23[8] + codeword[17] - 2*parity_23[8]*codeword[17];
    parity_23[10] <== parity_23[9] + codeword[41] - 2*parity_23[9]*codeword[41];
    parity_23[10] === 0;

    // BCH parity row 24: c[0] ^ c[2] ^ c[3] ^ c[7] ^ c[8] ^ c[11] ^ c[12] ^ c[14] ^ c[16] ^ c[42]
    signal parity_24[11];
    parity_24[0] <== 0;
    parity_24[1] <== parity_24[0] + codeword[0] - 2*parity_24[0]*codeword[0];
    parity_24[2] <== parity_24[1] + codeword[2] - 2*parity_24[1]*codeword[2];
    parity_24[3] <== parity_24[2] + codeword[3] - 2*parity_24[2]*codeword[3];
    parity_24[4] <== parity_24[3] + codeword[7] - 2*parity_24[3]*codeword[7];
    parity_24[5] <== parity_24[4] + codeword[8] - 2*parity_24[4]*codeword[8];
    parity_24[6] <== parity_24[5] + codeword[11] - 2*parity_24[5]*codeword[11];
    parity_24[7] <== parity_24[6] + codeword[12] - 2*parity_24[6]*codeword[12];
    parity_24[8] <== parity_24[7] + codeword[14] - 2*parity_24[7]*codeword[14];
    parity_24[9] <== parity_24[8] + codeword[16] - 2*parity_24[8]*codeword[16];
    parity_24[10] <== parity_24[9] + codeword[42] - 2*parity_24[9]*codeword[42];
    parity_24[10] === 0;

    // BCH parity row 25: c[1] ^ c[3] ^ c[4] ^ c[8] ^ c[9] ^ c[12] ^ c[13] ^ c[15] ^ c[17] ^ c[43]
    signal parity_25[11];
    parity_25[0] <== 0;
    parity_25[1] <== parity_25[0] + codeword[1] - 2*parity_25[0]*codeword[1];
    parity_25[2] <== parity_25[1] + codeword[3] - 2*parity_25[1]*codeword[3];
    parity_25[3] <== parity_25[2] + codeword[4] - 2*parity_25[2]*codeword[4];
    parity_25[4] <== parity_25[3] + codeword[8] - 2*parity_25[3]*codeword[8];
    parity_25[5] <== parity_25[4] + codeword[9] - 2*parity_25[4]*codeword[9];
    parity_25[6] <== parity_25[5] + codeword[12] - 2*parity_25[5]*codeword[12];
    parity_25[7] <== parity_25[6] + codeword[13] - 2*parity_25[6]*codeword[13];
    parity_25[8] <== parity_25[7] + codeword[15] - 2*parity_25[7]*codeword[15];
    parity_25[9] <== parity_25[8] + codeword[17] - 2*parity_25[8]*codeword[17];
    parity_25[10] <== parity_25[9] + codeword[43] - 2*parity_25[9]*codeword[43];
    parity_25[10] === 0;

    // BCH parity row 26: c[0] ^ c[4] ^ c[5] ^ c[7] ^ c[11] ^ c[14] ^ c[15] ^ c[44]
    signal parity_26[9];
    parity_26[0] <== 0;
    parity_26[1] <== parity_26[0] + codeword[0] - 2*parity_26[0]*codeword[0];
    parity_26[2] <== parity_26[1] + codeword[4] - 2*parity_26[1]*codeword[4];
    parity_26[3] <== parity_26[2] + codeword[5] - 2*parity_26[2]*codeword[5];
    parity_26[4] <== parity_26[3] + codeword[7] - 2*parity_26[3]*codeword[7];
    parity_26[5] <== parity_26[4] + codeword[11] - 2*parity_26[4]*codeword[11];
    parity_26[6] <== parity_26[5] + codeword[14] - 2*parity_26[5]*codeword[14];
    parity_26[7] <== parity_26[6] + codeword[15] - 2*parity_26[6]*codeword[15];
    parity_26[8] <== parity_26[7] + codeword[44] - 2*parity_26[7]*codeword[44];
    parity_26[8] === 0;

    // BCH parity row 27: c[1] ^ c[5] ^ c[6] ^ c[8] ^ c[12] ^ c[15] ^ c[16] ^ c[45]
    signal parity_27[9];
    parity_27[0] <== 0;
    parity_27[1] <== parity_27[0] + codeword[1] - 2*parity_27[0]*codeword[1];
    parity_27[2] <== parity_27[1] + codeword[5] - 2*parity_27[1]*codeword[5];
    parity_27[3] <== parity_27[2] + codeword[6] - 2*parity_27[2]*codeword[6];
    parity_27[4] <== parity_27[3] + codeword[8] - 2*parity_27[3]*codeword[8];
    parity_27[5] <== parity_27[4] + codeword[12] - 2*parity_27[4]*codeword[12];
    parity_27[6] <== parity_27[5] + codeword[15] - 2*parity_27[5]*codeword[15];
    parity_27[7] <== parity_27[6] + codeword[16] - 2*parity_27[6]*codeword[16];
    parity_27[8] <== parity_27[7] + codeword[45] - 2*parity_27[7]*codeword[45];
    parity_27[8] === 0;

    // BCH parity row 28: c[2] ^ c[6] ^ c[7] ^ c[9] ^ c[13] ^ c[16] ^ c[17] ^ c[46]
    signal parity_28[9];
    parity_28[0] <== 0;
    parity_28[1] <== parity_28[0] + codeword[2] - 2*parity_28[0]*codeword[2];
    parity_28[2] <== parity_28[1] + codeword[6] - 2*parity_28[1]*codeword[6];
    parity_28[3] <== parity_28[2] + codeword[7] - 2*parity_28[2]*codeword[7];
    parity_28[4] <== parity_28[3] + codeword[9] - 2*parity_28[3]*codeword[9];
    parity_28[5] <== parity_28[4] + codeword[13] - 2*parity_28[4]*codeword[13];
    parity_28[6] <== parity_28[5] + codeword[16] - 2*parity_28[5]*codeword[16];
    parity_28[7] <== parity_28[6] + codeword[17] - 2*parity_28[6]*codeword[17];
    parity_28[8] <== parity_28[7] + codeword[46] - 2*parity_28[7]*codeword[46];
    parity_28[8] === 0;

    // BCH parity row 29: c[0] ^ c[2] ^ c[3] ^ c[8] ^ c[9] ^ c[11] ^ c[13] ^ c[14] ^ c[15] ^ c[16] ^ c[17] ^ c[47]
    signal parity_29[13];
    parity_29[0] <== 0;
    parity_29[1] <== parity_29[0] + codeword[0] - 2*parity_29[0]*codeword[0];
    parity_29[2] <== parity_29[1] + codeword[2] - 2*parity_29[1]*codeword[2];
    parity_29[3] <== parity_29[2] + codeword[3] - 2*parity_29[2]*codeword[3];
    parity_29[4] <== parity_29[3] + codeword[8] - 2*parity_29[3]*codeword[8];
    parity_29[5] <== parity_29[4] + codeword[9] - 2*parity_29[4]*codeword[9];
    parity_29[6] <== parity_29[5] + codeword[11] - 2*parity_29[5]*codeword[11];
    parity_29[7] <== parity_29[6] + codeword[13] - 2*parity_29[6]*codeword[13];
    parity_29[8] <== parity_29[7] + codeword[14] - 2*parity_29[7]*codeword[14];
    parity_29[9] <== parity_29[8] + codeword[15] - 2*parity_29[8]*codeword[15];
    parity_29[10] <== parity_29[9] + codeword[16] - 2*parity_29[9]*codeword[16];
    parity_29[11] <== parity_29[10] + codeword[17] - 2*parity_29[10]*codeword[17];
    parity_29[12] <== parity_29[11] + codeword[47] - 2*parity_29[11]*codeword[47];
    parity_29[12] === 0;

    // BCH parity row 30: c[0] ^ c[1] ^ c[2] ^ c[3] ^ c[4] ^ c[7] ^ c[11] ^ c[12] ^ c[13] ^ c[14] ^ c[17] ^ c[48]
    signal parity_30[13];
    parity_30[0] <== 0;
    parity_30[1] <== parity_30[0] + codeword[0] - 2*parity_30[0]*codeword[0];
    parity_30[2] <== parity_30[1] + codeword[1] - 2*parity_30[1]*codeword[1];
    parity_30[3] <== parity_30[2] + codeword[2] - 2*parity_30[2]*codeword[2];
    parity_30[4] <== parity_30[3] + codeword[3] - 2*parity_30[3]*codeword[3];
    parity_30[5] <== parity_30[4] + codeword[4] - 2*parity_30[4]*codeword[4];
    parity_30[6] <== parity_30[5] + codeword[7] - 2*parity_30[5]*codeword[7];
    parity_30[7] <== parity_30[6] + codeword[11] - 2*parity_30[6]*codeword[11];
    parity_30[8] <== parity_30[7] + codeword[12] - 2*parity_30[7]*codeword[12];
    parity_30[9] <== parity_30[8] + codeword[13] - 2*parity_30[8]*codeword[13];
    parity_30[10] <== parity_30[9] + codeword[14] - 2*parity_30[9]*codeword[14];
    parity_30[11] <== parity_30[10] + codeword[17] - 2*parity_30[10]*codeword[17];
    parity_30[12] <== parity_30[11] + codeword[48] - 2*parity_30[11]*codeword[48];
    parity_30[12] === 0;

    // BCH parity row 31: c[0] ^ c[1] ^ c[3] ^ c[4] ^ c[5] ^ c[7] ^ c[8] ^ c[9] ^ c[10] ^ c[11] ^ c[12] ^ c[14] ^ c[16] ^ c[49]
    signal parity_31[15];
    parity_31[0] <== 0;
    parity_31[1] <== parity_31[0] + codeword[0] - 2*parity_31[0]*codeword[0];
    parity_31[2] <== parity_31[1] + codeword[1] - 2*parity_31[1]*codeword[1];
    parity_31[3] <== parity_31[2] + codeword[3] - 2*parity_31[2]*codeword[3];
    parity_31[4] <== parity_31[3] + codeword[4] - 2*parity_31[3]*codeword[4];
    parity_31[5] <== parity_31[4] + codeword[5] - 2*parity_31[4]*codeword[5];
    parity_31[6] <== parity_31[5] + codeword[7] - 2*parity_31[5]*codeword[7];
    parity_31[7] <== parity_31[6] + codeword[8] - 2*parity_31[6]*codeword[8];
    parity_31[8] <== parity_31[7] + codeword[9] - 2*parity_31[7]*codeword[9];
    parity_31[9] <== parity_31[8] + codeword[10] - 2*parity_31[8]*codeword[10];
    parity_31[10] <== parity_31[9] + codeword[11] - 2*parity_31[9]*codeword[11];
    parity_31[11] <== parity_31[10] + codeword[12] - 2*parity_31[10]*codeword[12];
    parity_31[12] <== parity_31[11] + codeword[14] - 2*parity_31[11]*codeword[14];
    parity_31[13] <== parity_31[12] + codeword[16] - 2*parity_31[12]*codeword[16];
    parity_31[14] <== parity_31[13] + codeword[49] - 2*parity_31[13]*codeword[49];
    parity_31[14] === 0;

    // BCH parity row 32: c[1] ^ c[2] ^ c[4] ^ c[5] ^ c[6] ^ c[8] ^ c[9] ^ c[10] ^ c[11] ^ c[12] ^ c[13] ^ c[15] ^ c[17] ^ c[50]
    signal parity_32[15];
    parity_32[0] <== 0;
    parity_32[1] <== parity_32[0] + codeword[1] - 2*parity_32[0]*codeword[1];
    parity_32[2] <== parity_32[1] + codeword[2] - 2*parity_32[1]*codeword[2];
    parity_32[3] <== parity_32[2] + codeword[4] - 2*parity_32[2]*codeword[4];
    parity_32[4] <== parity_32[3] + codeword[5] - 2*parity_32[3]*codeword[5];
    parity_32[5] <== parity_32[4] + codeword[6] - 2*parity_32[4]*codeword[6];
    parity_32[6] <== parity_32[5] + codeword[8] - 2*parity_32[5]*codeword[8];
    parity_32[7] <== parity_32[6] + codeword[9] - 2*parity_32[6]*codeword[9];
    parity_32[8] <== parity_32[7] + codeword[10] - 2*parity_32[7]*codeword[10];
    parity_32[9] <== parity_32[8] + codeword[11] - 2*parity_32[8]*codeword[11];
    parity_32[10] <== parity_32[9] + codeword[12] - 2*parity_32[9]*codeword[12];
    parity_32[11] <== parity_32[10] + codeword[13] - 2*parity_32[10]*codeword[13];
    parity_32[12] <== parity_32[11] + codeword[15] - 2*parity_32[11]*codeword[15];
    parity_32[13] <== parity_32[12] + codeword[17] - 2*parity_32[12]*codeword[17];
    parity_32[14] <== parity_32[13] + codeword[50] - 2*parity_32[13]*codeword[50];
    parity_32[14] === 0;

    // BCH parity row 33: c[0] ^ c[3] ^ c[5] ^ c[6] ^ c[12] ^ c[14] ^ c[15] ^ c[51]
    signal parity_33[9];
    parity_33[0] <== 0;
    parity_33[1] <== parity_33[0] + codeword[0] - 2*parity_33[0]*codeword[0];
    parity_33[2] <== parity_33[1] + codeword[3] - 2*parity_33[1]*codeword[3];
    parity_33[3] <== parity_33[2] + codeword[5] - 2*parity_33[2]*codeword[5];
    parity_33[4] <== parity_33[3] + codeword[6] - 2*parity_33[3]*codeword[6];
    parity_33[5] <== parity_33[4] + codeword[12] - 2*parity_33[4]*codeword[12];
    parity_33[6] <== parity_33[5] + codeword[14] - 2*parity_33[5]*codeword[14];
    parity_33[7] <== parity_33[6] + codeword[15] - 2*parity_33[6]*codeword[15];
    parity_33[8] <== parity_33[7] + codeword[51] - 2*parity_33[7]*codeword[51];
    parity_33[8] === 0;

    // BCH parity row 34: c[1] ^ c[4] ^ c[6] ^ c[7] ^ c[13] ^ c[15] ^ c[16] ^ c[52]
    signal parity_34[9];
    parity_34[0] <== 0;
    parity_34[1] <== parity_34[0] + codeword[1] - 2*parity_34[0]*codeword[1];
    parity_34[2] <== parity_34[1] + codeword[4] - 2*parity_34[1]*codeword[4];
    parity_34[3] <== parity_34[2] + codeword[6] - 2*parity_34[2]*codeword[6];
    parity_34[4] <== parity_34[3] + codeword[7] - 2*parity_34[3]*codeword[7];
    parity_34[5] <== parity_34[4] + codeword[13] - 2*parity_34[4]*codeword[13];
    parity_34[6] <== parity_34[5] + codeword[15] - 2*parity_34[5]*codeword[15];
    parity_34[7] <== parity_34[6] + codeword[16] - 2*parity_34[6]*codeword[16];
    parity_34[8] <== parity_34[7] + codeword[52] - 2*parity_34[7]*codeword[52];
    parity_34[8] === 0;

    // BCH parity row 35: c[2] ^ c[5] ^ c[7] ^ c[8] ^ c[14] ^ c[16] ^ c[17] ^ c[53]
    signal parity_35[9];
    parity_35[0] <== 0;
    parity_35[1] <== parity_35[0] + codeword[2] - 2*parity_35[0]*codeword[2];
    parity_35[2] <== parity_35[1] + codeword[5] - 2*parity_35[1]*codeword[5];
    parity_35[3] <== parity_35[2] + codeword[7] - 2*parity_35[2]*codeword[7];
    parity_35[4] <== parity_35[3] + codeword[8] - 2*parity_35[3]*codeword[8];
    parity_35[5] <== parity_35[4] + codeword[14] - 2*parity_35[4]*codeword[14];
    parity_35[6] <== parity_35[5] + codeword[16] - 2*parity_35[5]*codeword[16];
    parity_35[7] <== parity_35[6] + codeword[17] - 2*parity_35[6]*codeword[17];
    parity_35[8] <== parity_35[7] + codeword[53] - 2*parity_35[7]*codeword[53];
    parity_35[8] === 0;

    // BCH parity row 36: c[0] ^ c[2] ^ c[3] ^ c[6] ^ c[7] ^ c[8] ^ c[10] ^ c[11] ^ c[13] ^ c[16] ^ c[17] ^ c[54]
    signal parity_36[13];
    parity_36[0] <== 0;
    parity_36[1] <== parity_36[0] + codeword[0] - 2*parity_36[0]*codeword[0];
    parity_36[2] <== parity_36[1] + codeword[2] - 2*parity_36[1]*codeword[2];
    parity_36[3] <== parity_36[2] + codeword[3] - 2*parity_36[2]*codeword[3];
    parity_36[4] <== parity_36[3] + codeword[6] - 2*parity_36[3]*codeword[6];
    parity_36[5] <== parity_36[4] + codeword[7] - 2*parity_36[4]*codeword[7];
    parity_36[6] <== parity_36[5] + codeword[8] - 2*parity_36[5]*codeword[8];
    parity_36[7] <== parity_36[6] + codeword[10] - 2*parity_36[6]*codeword[10];
    parity_36[8] <== parity_36[7] + codeword[11] - 2*parity_36[7]*codeword[11];
    parity_36[9] <== parity_36[8] + codeword[13] - 2*parity_36[8]*codeword[13];
    parity_36[10] <== parity_36[9] + codeword[16] - 2*parity_36[9]*codeword[16];
    parity_36[11] <== parity_36[10] + codeword[17] - 2*parity_36[10]*codeword[17];
    parity_36[12] <== parity_36[11] + codeword[54] - 2*parity_36[11]*codeword[54];
    parity_36[12] === 0;

    // BCH parity row 37: c[0] ^ c[1] ^ c[2] ^ c[3] ^ c[4] ^ c[8] ^ c[10] ^ c[12] ^ c[13] ^ c[14] ^ c[15] ^ c[16] ^ c[17] ^ c[55]
    signal parity_37[15];
    parity_37[0] <== 0;
    parity_37[1] <== parity_37[0] + codeword[0] - 2*parity_37[0]*codeword[0];
    parity_37[2] <== parity_37[1] + codeword[1] - 2*parity_37[1]*codeword[1];
    parity_37[3] <== parity_37[2] + codeword[2] - 2*parity_37[2]*codeword[2];
    parity_37[4] <== parity_37[3] + codeword[3] - 2*parity_37[3]*codeword[3];
    parity_37[5] <== parity_37[4] + codeword[4] - 2*parity_37[4]*codeword[4];
    parity_37[6] <== parity_37[5] + codeword[8] - 2*parity_37[5]*codeword[8];
    parity_37[7] <== parity_37[6] + codeword[10] - 2*parity_37[6]*codeword[10];
    parity_37[8] <== parity_37[7] + codeword[12] - 2*parity_37[7]*codeword[12];
    parity_37[9] <== parity_37[8] + codeword[13] - 2*parity_37[8]*codeword[13];
    parity_37[10] <== parity_37[9] + codeword[14] - 2*parity_37[9]*codeword[14];
    parity_37[11] <== parity_37[10] + codeword[15] - 2*parity_37[10]*codeword[15];
    parity_37[12] <== parity_37[11] + codeword[16] - 2*parity_37[11]*codeword[16];
    parity_37[13] <== parity_37[12] + codeword[17] - 2*parity_37[12]*codeword[17];
    parity_37[14] <== parity_37[13] + codeword[55] - 2*parity_37[13]*codeword[55];
    parity_37[14] === 0;

    // BCH parity row 38: c[0] ^ c[1] ^ c[3] ^ c[4] ^ c[5] ^ c[7] ^ c[10] ^ c[14] ^ c[17] ^ c[56]
    signal parity_38[11];
    parity_38[0] <== 0;
    parity_38[1] <== parity_38[0] + codeword[0] - 2*parity_38[0]*codeword[0];
    parity_38[2] <== parity_38[1] + codeword[1] - 2*parity_38[1]*codeword[1];
    parity_38[3] <== parity_38[2] + codeword[3] - 2*parity_38[2]*codeword[3];
    parity_38[4] <== parity_38[3] + codeword[4] - 2*parity_38[3]*codeword[4];
    parity_38[5] <== parity_38[4] + codeword[5] - 2*parity_38[4]*codeword[5];
    parity_38[6] <== parity_38[5] + codeword[7] - 2*parity_38[5]*codeword[7];
    parity_38[7] <== parity_38[6] + codeword[10] - 2*parity_38[6]*codeword[10];
    parity_38[8] <== parity_38[7] + codeword[14] - 2*parity_38[7]*codeword[14];
    parity_38[9] <== parity_38[8] + codeword[17] - 2*parity_38[8]*codeword[17];
    parity_38[10] <== parity_38[9] + codeword[56] - 2*parity_38[9]*codeword[56];
    parity_38[10] === 0;

    // BCH parity row 39: c[0] ^ c[1] ^ c[4] ^ c[5] ^ c[6] ^ c[7] ^ c[8] ^ c[9] ^ c[10] ^ c[13] ^ c[16] ^ c[57]
    signal parity_39[13];
    parity_39[0] <== 0;
    parity_39[1] <== parity_39[0] + codeword[0] - 2*parity_39[0]*codeword[0];
    parity_39[2] <== parity_39[1] + codeword[1] - 2*parity_39[1]*codeword[1];
    parity_39[3] <== parity_39[2] + codeword[4] - 2*parity_39[2]*codeword[4];
    parity_39[4] <== parity_39[3] + codeword[5] - 2*parity_39[3]*codeword[5];
    parity_39[5] <== parity_39[4] + codeword[6] - 2*parity_39[4]*codeword[6];
    parity_39[6] <== parity_39[5] + codeword[7] - 2*parity_39[5]*codeword[7];
    parity_39[7] <== parity_39[6] + codeword[8] - 2*parity_39[6]*codeword[8];
    parity_39[8] <== parity_39[7] + codeword[9] - 2*parity_39[7]*codeword[9];
    parity_39[9] <== parity_39[8] + codeword[10] - 2*parity_39[8]*codeword[10];
    parity_39[10] <== parity_39[9] + codeword[13] - 2*parity_39[9]*codeword[13];
    parity_39[11] <== parity_39[10] + codeword[16] - 2*parity_39[10]*codeword[16];
    parity_39[12] <== parity_39[11] + codeword[57] - 2*parity_39[11]*codeword[57];
    parity_39[12] === 0;

    // BCH parity row 40: c[1] ^ c[2] ^ c[5] ^ c[6] ^ c[7] ^ c[8] ^ c[9] ^ c[10] ^ c[11] ^ c[14] ^ c[17] ^ c[58]
    signal parity_40[13];
    parity_40[0] <== 0;
    parity_40[1] <== parity_40[0] + codeword[1] - 2*parity_40[0]*codeword[1];
    parity_40[2] <== parity_40[1] + codeword[2] - 2*parity_40[1]*codeword[2];
    parity_40[3] <== parity_40[2] + codeword[5] - 2*parity_40[2]*codeword[5];
    parity_40[4] <== parity_40[3] + codeword[6] - 2*parity_40[3]*codeword[6];
    parity_40[5] <== parity_40[4] + codeword[7] - 2*parity_40[4]*codeword[7];
    parity_40[6] <== parity_40[5] + codeword[8] - 2*parity_40[5]*codeword[8];
    parity_40[7] <== parity_40[6] + codeword[9] - 2*parity_40[6]*codeword[9];
    parity_40[8] <== parity_40[7] + codeword[10] - 2*parity_40[7]*codeword[10];
    parity_40[9] <== parity_40[8] + codeword[11] - 2*parity_40[8]*codeword[11];
    parity_40[10] <== parity_40[9] + codeword[14] - 2*parity_40[9]*codeword[14];
    parity_40[11] <== parity_40[10] + codeword[17] - 2*parity_40[10]*codeword[17];
    parity_40[12] <== parity_40[11] + codeword[58] - 2*parity_40[11]*codeword[58];
    parity_40[12] === 0;

    // BCH parity row 41: c[0] ^ c[3] ^ c[6] ^ c[8] ^ c[12] ^ c[13] ^ c[16] ^ c[59]
    signal parity_41[9];
    parity_41[0] <== 0;
    parity_41[1] <== parity_41[0] + codeword[0] - 2*parity_41[0]*codeword[0];
    parity_41[2] <== parity_41[1] + codeword[3] - 2*parity_41[1]*codeword[3];
    parity_41[3] <== parity_41[2] + codeword[6] - 2*parity_41[2]*codeword[6];
    parity_41[4] <== parity_41[3] + codeword[8] - 2*parity_41[3]*codeword[8];
    parity_41[5] <== parity_41[4] + codeword[12] - 2*parity_41[4]*codeword[12];
    parity_41[6] <== parity_41[5] + codeword[13] - 2*parity_41[5]*codeword[13];
    parity_41[7] <== parity_41[6] + codeword[16] - 2*parity_41[6]*codeword[16];
    parity_41[8] <== parity_41[7] + codeword[59] - 2*parity_41[7]*codeword[59];
    parity_41[8] === 0;

    // BCH parity row 42: c[1] ^ c[4] ^ c[7] ^ c[9] ^ c[13] ^ c[14] ^ c[17] ^ c[60]
    signal parity_42[9];
    parity_42[0] <== 0;
    parity_42[1] <== parity_42[0] + codeword[1] - 2*parity_42[0]*codeword[1];
    parity_42[2] <== parity_42[1] + codeword[4] - 2*parity_42[1]*codeword[4];
    parity_42[3] <== parity_42[2] + codeword[7] - 2*parity_42[2]*codeword[7];
    parity_42[4] <== parity_42[3] + codeword[9] - 2*parity_42[3]*codeword[9];
    parity_42[5] <== parity_42[4] + codeword[13] - 2*parity_42[4]*codeword[13];
    parity_42[6] <== parity_42[5] + codeword[14] - 2*parity_42[5]*codeword[14];
    parity_42[7] <== parity_42[6] + codeword[17] - 2*parity_42[6]*codeword[17];
    parity_42[8] <== parity_42[7] + codeword[60] - 2*parity_42[7]*codeword[60];
    parity_42[8] === 0;

    // BCH parity row 43: c[0] ^ c[5] ^ c[7] ^ c[8] ^ c[9] ^ c[11] ^ c[13] ^ c[14] ^ c[16] ^ c[61]
    signal parity_43[11];
    parity_43[0] <== 0;
    parity_43[1] <== parity_43[0] + codeword[0] - 2*parity_43[0]*codeword[0];
    parity_43[2] <== parity_43[1] + codeword[5] - 2*parity_43[1]*codeword[5];
    parity_43[3] <== parity_43[2] + codeword[7] - 2*parity_43[2]*codeword[7];
    parity_43[4] <== parity_43[3] + codeword[8] - 2*parity_43[3]*codeword[8];
    parity_43[5] <== parity_43[4] + codeword[9] - 2*parity_43[4]*codeword[9];
    parity_43[6] <== parity_43[5] + codeword[11] - 2*parity_43[5]*codeword[11];
    parity_43[7] <== parity_43[6] + codeword[13] - 2*parity_43[6]*codeword[13];
    parity_43[8] <== parity_43[7] + codeword[14] - 2*parity_43[7]*codeword[14];
    parity_43[9] <== parity_43[8] + codeword[16] - 2*parity_43[8]*codeword[16];
    parity_43[10] <== parity_43[9] + codeword[61] - 2*parity_43[9]*codeword[61];
    parity_43[10] === 0;

    // BCH parity row 44: c[1] ^ c[6] ^ c[8] ^ c[9] ^ c[10] ^ c[12] ^ c[14] ^ c[15] ^ c[17] ^ c[62]
    signal parity_44[11];
    parity_44[0] <== 0;
    parity_44[1] <== parity_44[0] + codeword[1] - 2*parity_44[0]*codeword[1];
    parity_44[2] <== parity_44[1] + codeword[6] - 2*parity_44[1]*codeword[6];
    parity_44[3] <== parity_44[2] + codeword[8] - 2*parity_44[2]*codeword[8];
    parity_44[4] <== parity_44[3] + codeword[9] - 2*parity_44[3]*codeword[9];
    parity_44[5] <== parity_44[4] + codeword[10] - 2*parity_44[4]*codeword[10];
    parity_44[6] <== parity_44[5] + codeword[12] - 2*parity_44[5]*codeword[12];
    parity_44[7] <== parity_44[6] + codeword[14] - 2*parity_44[6]*codeword[14];
    parity_44[8] <== parity_44[7] + codeword[15] - 2*parity_44[7]*codeword[15];
    parity_44[9] <== parity_44[8] + codeword[17] - 2*parity_44[8]*codeword[17];
    parity_44[10] <== parity_44[9] + codeword[62] - 2*parity_44[9]*codeword[62];
    parity_44[10] === 0;

    // 4. Hamming weight bound wt(e) <= t.
    var weight_acc = 0;
    for (var i = 0; i < 63; i++) {
        weight_acc += e[i];
    }
    weight <== weight_acc;
    component weight_check = LessEqThan(6);
    weight_check.in[0] <== weight;
    weight_check.in[1] <== 8;
    weight_check.out === 1;

    // 5. Canonical packing: bit i has weight 2^i.
    var codeword_acc = 0;
    var helper_acc = 0;
    for (var i = 0; i < 63; i++) {
        codeword_acc += codeword[i] * (1 << i);
        helper_acc += helper_data[i] * (1 << i);
    }
    codeword_packed <== codeword_acc;
    helper_packed <== helper_acc;

    // 6. Commitment C = Poseidon(DOMAIN_COMMIT, c, s_hi, s_lo).
    component commitment_hash = Poseidon(4);
    commitment_hash.inputs[0] <== 0x51505a54412f76312f65372f636f6d6d69746d656e74;
    commitment_hash.inputs[1] <== codeword_packed;
    commitment_hash.inputs[2] <== secret_hi;
    commitment_hash.inputs[3] <== secret_lo;
    commitment === commitment_hash.out;

    // 7. Helper-data binding Hp = Poseidon(DOMAIN_HELPER, P).
    component helper_hash_calc = Poseidon(2);
    helper_hash_calc.inputs[0] <== 0x51505a54412f76312f65372f68656c7065722d64617461;
    helper_hash_calc.inputs[1] <== helper_packed;
    helper_hash === helper_hash_calc.out;

    // 8. Context binding: commitment, helper data, nonce, session,
    // resource, KEM transcript digest and protocol tag.
    component context_hash = Poseidon(9);
    context_hash.inputs[0] <== 0x51505a54412f76312f65372f636f6e74657874;
    context_hash.inputs[1] <== commitment;
    context_hash.inputs[2] <== helper_hash;
    context_hash.inputs[3] <== nonce;
    context_hash.inputs[4] <== session_id;
    context_hash.inputs[5] <== resource_id;
    context_hash.inputs[6] <== transcript_hi;
    context_hash.inputs[7] <== transcript_lo;
    context_hash.inputs[8] <== protocol_tag;
    context_tag === context_hash.out;

    // 9. Canonical field ranges for every bounded public/private value.
    component nonce_bits = Num2Bits(128);
    nonce_bits.in <== nonce;
    component session_bits = Num2Bits(128);
    session_bits.in <== session_id;
    component resource_bits = Num2Bits(128);
    resource_bits.in <== resource_id;
    component transcript_hi_bits = Num2Bits(128);
    transcript_hi_bits.in <== transcript_hi;
    component transcript_lo_bits = Num2Bits(128);
    transcript_lo_bits.in <== transcript_lo;
    component secret_hi_bits = Num2Bits(128);
    secret_hi_bits.in <== secret_hi;
    component secret_lo_bits = Num2Bits(128);
    secret_lo_bits.in <== secret_lo;
    component protocol_tag_bits = Num2Bits(64);
    protocol_tag_bits.in <== protocol_tag;
}

component main {public [commitment, helper_hash, nonce, session_id, resource_id, transcript_hi, transcript_lo, protocol_tag, context_tag]} = QPrivAuth();
