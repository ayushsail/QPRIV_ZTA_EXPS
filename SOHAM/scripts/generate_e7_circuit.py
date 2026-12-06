"""Generate the frozen E7 Circom circuit from the BCH parity-check matrix.

Run from the repository root:

    .venv\\Scripts\\python.exe scripts\\generate_e7_circuit.py

The generated source is committed.  Re-running the generator must reproduce the
same bytes for the same BCH parameters, domain tags and circuit schema.
"""

from __future__ import annotations

from pathlib import Path

from qpriv_zta.crypto.bch import BCH_63_18_21
from qpriv_zta.crypto.commitment import (
    DOMAIN_COMMIT,
    DOMAIN_CONTEXT,
    DOMAIN_HELPER,
)
from qpriv_zta.paths import REPO_ROOT

OUTPUT = REPO_ROOT / "circuits" / "qpriv_auth.circom"

PUBLIC_SIGNALS = [
    "commitment",
    "helper_hash",
    "nonce",
    "session_id",
    "resource_id",
    "transcript_hi",
    "transcript_lo",
    "protocol_tag",
    "context_tag",
]


def _hex(value: int) -> str:
    return f"0x{value:x}"


def _parity_blocks(code) -> list[str]:
    blocks: list[str] = []
    for row_index, row in enumerate(code.parity_check_matrix):
        positions = [index for index, value in enumerate(row) if value]
        lines = [
            f"    // BCH parity row {row_index}: "
            + " ^ ".join(f"c[{position}]" for position in positions),
            f"    signal parity_{row_index}[{len(positions) + 1}];",
            f"    parity_{row_index}[0] <== 0;",
        ]
        for offset, position in enumerate(positions):
            lines.append(
                f"    parity_{row_index}[{offset + 1}] <== "
                f"parity_{row_index}[{offset}] + codeword[{position}] - "
                f"2*parity_{row_index}[{offset}]*codeword[{position}];"
            )
        lines.append(f"    parity_{row_index}[{len(positions)}] === 0;")
        lines.append("")
        blocks.extend(lines)
    return blocks


def generate_source() -> str:
    code = BCH_63_18_21
    lines: list[str] = [
        "pragma circom 2.0.0;",
        "",
        "/*",
        " * QPriv-ZTA E7 verify-not-decode authentication relation.",
        " *",
        f" * BCH code: [{code.n},{code.k},{code.minimum_distance}] over GF(2^6),",
        f" * primitive polynomial x^6 + x + 1, designed distance {code.designed_distance},",
        f" * frozen correction radius t = {code.t}.",
        " *",
        " * The circuit does NOT run a BCH decoder.  The client decodes",
        " * z = w' XOR P locally; this circuit verifies that the private witness",
        " * contains a valid codeword c, the code-offset error vector",
        " * e = w' XOR P XOR c, wt(e) <= t, the Poseidon commitment, the helper-data",
        " * hash and the domain-separated context tag.",
        " *",
        " * Public signals are listed in the component main declaration below.",
        " * All other signals are private witness values.",
        " */",
        "",
        'include "circomlib/circuits/poseidon.circom";',
        'include "circomlib/circuits/comparators.circom";',
        'include "circomlib/circuits/bitify.circom";',
        "",
        "template QPrivAuth() {",
        "    // Public inputs",
    ]
    for signal in PUBLIC_SIGNALS:
        lines.append(f"    signal input {signal};")
    lines.extend(
        [
            "",
            "    // Private witness",
            f"    signal input w_prime[{code.n}];",
            f"    signal input helper_data[{code.n}];",
            f"    signal input codeword[{code.n}];",
            "    signal input secret_hi;",
            "    signal input secret_lo;",
            "",
            "    // Derived private signals",
            f"    signal e[{code.n}];",
            f"    signal xor_wp[{code.n}];",
            "    signal codeword_packed;",
            "    signal helper_packed;",
            "    signal weight;",
            "",
            "    // 1. Every bit-vector input is boolean.",
            f"    for (var i = 0; i < {code.n}; i++) {{",
            "        w_prime[i] * (w_prime[i] - 1) === 0;",
            "        helper_data[i] * (helper_data[i] - 1) === 0;",
            "        codeword[i] * (codeword[i] - 1) === 0;",
            "    }",
            "",
            "    // 2. Code-offset error relation e = w' XOR P XOR c.",
            f"    for (var i = 0; i < {code.n}; i++) {{",
            "        xor_wp[i] <== w_prime[i] + helper_data[i] - 2*w_prime[i]*helper_data[i];",
            "        e[i] <== xor_wp[i] + codeword[i] - 2*xor_wp[i]*codeword[i];",
            "    }",
            "",
            "    // 3. BCH codeword validity: H * c = 0 over GF(2).",
            "    // Each row is an XOR chain; the final parity must be zero.",
        ]
    )
    lines.extend(_parity_blocks(code))
    lines.extend(
        [
            "    // 4. Hamming weight bound wt(e) <= t.",
            "    var weight_acc = 0;",
            f"    for (var i = 0; i < {code.n}; i++) {{",
            "        weight_acc += e[i];",
            "    }",
            "    weight <== weight_acc;",
            f"    component weight_check = LessEqThan({code.m});",
            "    weight_check.in[0] <== weight;",
            f"    weight_check.in[1] <== {code.t};",
            "    weight_check.out === 1;",
            "",
            "    // 5. Canonical packing: bit i has weight 2^i.",
            "    var codeword_acc = 0;",
            "    var helper_acc = 0;",
            f"    for (var i = 0; i < {code.n}; i++) {{",
            "        codeword_acc += codeword[i] * (1 << i);",
            "        helper_acc += helper_data[i] * (1 << i);",
            "    }",
            "    codeword_packed <== codeword_acc;",
            "    helper_packed <== helper_acc;",
            "",
            "    // 6. Commitment C = Poseidon(DOMAIN_COMMIT, c, s_hi, s_lo).",
            "    component commitment_hash = Poseidon(4);",
            f"    commitment_hash.inputs[0] <== {_hex(DOMAIN_COMMIT)};",
            "    commitment_hash.inputs[1] <== codeword_packed;",
            "    commitment_hash.inputs[2] <== secret_hi;",
            "    commitment_hash.inputs[3] <== secret_lo;",
            "    commitment === commitment_hash.out;",
            "",
            "    // 7. Helper-data binding Hp = Poseidon(DOMAIN_HELPER, P).",
            "    component helper_hash_calc = Poseidon(2);",
            f"    helper_hash_calc.inputs[0] <== {_hex(DOMAIN_HELPER)};",
            "    helper_hash_calc.inputs[1] <== helper_packed;",
            "    helper_hash === helper_hash_calc.out;",
            "",
            "    // 8. Context binding: commitment, helper data, nonce, session,",
            "    // resource, KEM transcript digest and protocol tag.",
            "    component context_hash = Poseidon(9);",
            f"    context_hash.inputs[0] <== {_hex(DOMAIN_CONTEXT)};",
            "    context_hash.inputs[1] <== commitment;",
            "    context_hash.inputs[2] <== helper_hash;",
            "    context_hash.inputs[3] <== nonce;",
            "    context_hash.inputs[4] <== session_id;",
            "    context_hash.inputs[5] <== resource_id;",
            "    context_hash.inputs[6] <== transcript_hi;",
            "    context_hash.inputs[7] <== transcript_lo;",
            "    context_hash.inputs[8] <== protocol_tag;",
            "    context_tag === context_hash.out;",
            "",
            "    // 9. Canonical field ranges for every bounded public/private value.",
            "    component nonce_bits = Num2Bits(128);",
            "    nonce_bits.in <== nonce;",
            "    component session_bits = Num2Bits(128);",
            "    session_bits.in <== session_id;",
            "    component resource_bits = Num2Bits(128);",
            "    resource_bits.in <== resource_id;",
            "    component transcript_hi_bits = Num2Bits(128);",
            "    transcript_hi_bits.in <== transcript_hi;",
            "    component transcript_lo_bits = Num2Bits(128);",
            "    transcript_lo_bits.in <== transcript_lo;",
            "    component secret_hi_bits = Num2Bits(128);",
            "    secret_hi_bits.in <== secret_hi;",
            "    component secret_lo_bits = Num2Bits(128);",
            "    secret_lo_bits.in <== secret_lo;",
            "    component protocol_tag_bits = Num2Bits(64);",
            "    protocol_tag_bits.in <== protocol_tag;",
            "}",
            "",
            "component main {public ["
            + ", ".join(PUBLIC_SIGNALS)
            + "]} = QPrivAuth();",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    source = generate_source()
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(source)
    print(f"Wrote {OUTPUT} ({len(source)} bytes)")


if __name__ == "__main__":
    main()
