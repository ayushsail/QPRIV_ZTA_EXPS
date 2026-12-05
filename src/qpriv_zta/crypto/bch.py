"""BCH code used by the E7 code-offset fuzzy reconstruction relation.

The frozen code is the primitive binary BCH code of length 63 over GF(2^6)
with primitive polynomial ``x^6 + x + 1``.  Its generator polynomial has roots
``alpha^1 .. alpha^16`` (designed distance 17), dimension 18 and exact minimum
distance 21.  E7 deliberately uses the conservative correction radius ``t = 8``
because the manuscript states a Hamming-distance tolerance of eight.

The decoder in this module is a conventional bounded-distance BCH decoder
(syndrome calculation, Berlekamp-Massey, Chien search).  It is used only by the
client-side simulation and test-vector generator.  The Circom circuit verifies
the code-offset relation; it does not execute this decoder.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Sequence

M = 6
N = (1 << M) - 1
PRIMITIVE_POLYNOMIAL = 0b1000011  # x^6 + x + 1
GENERATOR_POLYNOMIAL_BITS = "1011110011000010110101001010011101001111010101"
GENERATOR_DEGREE = len(GENERATOR_POLYNOMIAL_BITS) - 1
K = N - GENERATOR_DEGREE
T = 8
DESIGNED_DISTANCE = 17
EXACT_MINIMUM_DISTANCE = 21


def _gf_mul(a: int, b: int) -> int:
    """Multiply two GF(2^6) elements represented as integers."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        b >>= 1
        a <<= 1
        if a & (1 << M):
            a ^= PRIMITIVE_POLYNOMIAL
    return result & N


def _gf_pow(a: int, exponent: int) -> int:
    """Raise a GF(2^6) element to an integer power."""
    result = 1
    while exponent:
        if exponent & 1:
            result = _gf_mul(result, a)
        a = _gf_mul(a, a)
        exponent >>= 1
    return result


def _gf_inv(a: int) -> int:
    """Return the multiplicative inverse of a non-zero GF(2^6) element."""
    if a == 0:
        raise ZeroDivisionError("zero has no multiplicative inverse")
    return _gf_pow(a, N - 1)


def _poly_mul_gf(left: Sequence[int], right: Sequence[int]) -> list[int]:
    """Multiply two polynomials with GF(2^6) coefficients (high degree first)."""
    result = [0] * (len(left) + len(right) - 1)
    for i, a in enumerate(left):
        for j, b in enumerate(right):
            result[i + j] ^= _gf_mul(a, b)
    return result


def _poly_divmod_gf(
    dividend: Sequence[int], divisor: Sequence[int]
) -> tuple[list[int], list[int]]:
    """Divide polynomials with GF(2^6) coefficients (high degree first)."""
    remainder = list(dividend)
    while len(remainder) > 1 and remainder[0] == 0:
        remainder.pop(0)
    if len(remainder) < len(divisor):
        return [0], remainder
    quotient = [0] * (len(remainder) - len(divisor) + 1)
    divisor_lead_inverse = _gf_inv(divisor[0])
    for i in range(len(quotient)):
        coefficient = _gf_mul(remainder[i], divisor_lead_inverse)
        quotient[i] = coefficient
        if coefficient:
            for j, value in enumerate(divisor):
                remainder[i + j] ^= _gf_mul(coefficient, value)
    tail = remainder[len(quotient) :]
    while len(tail) > 1 and tail[0] == 0:
        tail.pop(0)
    return quotient, tail


def _poly_eval_gf(poly: Sequence[int], x: int) -> int:
    """Evaluate a GF(2^6) polynomial (high degree first) at ``x``."""
    result = 0
    for coefficient in poly:
        result = _gf_mul(result, x) ^ coefficient
    return result


def _cyclotomic_cosets(t: int) -> list[list[int]]:
    """Return the distinct cyclotomic cosets modulo 63 for roots 1..2t."""
    seen: set[int] = set()
    cosets: list[list[int]] = []
    for root in range(1, 2 * t + 1):
        if root in seen:
            continue
        coset: list[int] = []
        value = root
        while value not in coset:
            coset.append(value)
            seen.add(value)
            value = (value * 2) % N
        cosets.append(sorted(coset))
    return cosets


def _minimal_polynomial(exponent: int) -> list[int]:
    """Return the binary minimal polynomial of alpha^exponent."""
    coset: list[int] = []
    value = exponent
    while value not in coset:
        coset.append(value)
        value = (value * 2) % N
    polynomial = [1]
    for item in coset:
        root = _gf_pow(2, item)
        polynomial = _poly_mul_gf(polynomial, [1, root])
    if any(coefficient not in (0, 1) for coefficient in polynomial):
        raise ValueError(f"minimal polynomial for alpha^{exponent} is not binary")
    return polynomial


def _build_generator_polynomial(t: int) -> list[int]:
    """Build the binary BCH generator polynomial for roots 1..2t."""
    generator = [1]
    for coset in _cyclotomic_cosets(t):
        minimal = _minimal_polynomial(coset[0])
        product = [0] * (len(generator) + len(minimal) - 1)
        for i, a in enumerate(generator):
            for j, b in enumerate(minimal):
                product[i + j] ^= a & b
        generator = product
    return generator


def _bits_to_int(bits: Iterable[int]) -> int:
    """Pack a bit sequence into an integer with the first bit most significant."""
    value = 0
    for bit in bits:
        value = (value << 1) | int(bit)
    return value


def _int_to_bits(value: int, length: int) -> list[int]:
    """Unpack an integer into a fixed-length bit list, most significant first."""
    return [(value >> (length - 1 - index)) & 1 for index in range(length)]


def hamming_weight(bits: Sequence[int]) -> int:
    """Return the Hamming weight of a bit sequence."""
    return sum(1 for bit in bits if int(bit) != 0)


def hamming_distance(left: Sequence[int], right: Sequence[int]) -> int:
    """Return the Hamming distance between two equal-length bit sequences."""
    if len(left) != len(right):
        raise ValueError("bit sequences must have equal length")
    return sum(1 for a, b in zip(left, right) if int(a) != int(b))


@dataclass(frozen=True)
class BCHDecodeResult:
    """Outcome of one client-side bounded-distance decode."""

    codeword: tuple[int, ...] | None
    status: str
    corrected_errors: int
    syndromes: tuple[int, ...]

    @property
    def success(self) -> bool:
        return self.codeword is not None


class BCHCode:
    """Primitive binary BCH code with a systematic encoder and bounded decoder."""

    def __init__(
        self,
        *,
        t: int = T,
        primitive_polynomial: int = PRIMITIVE_POLYNOMIAL,
    ) -> None:
        if primitive_polynomial != PRIMITIVE_POLYNOMIAL:
            raise ValueError(
                "E7 freezes the GF(2^6) primitive polynomial x^6 + x + 1 (0x43)"
            )
        if t != T:
            raise ValueError(f"E7 freezes t = {T}; got {t}")
        generator = _build_generator_polynomial(t)
        generator_bits = "".join(str(bit) for bit in generator)
        if generator_bits != GENERATOR_POLYNOMIAL_BITS:
            raise ValueError(
                "computed generator polynomial does not match the frozen E7 polynomial"
            )
        if len(generator) - 1 != GENERATOR_DEGREE:
            raise ValueError("generator polynomial has the wrong degree")
        self.n = N
        self.k = K
        self.t = T
        self.m = M
        self.designed_distance = DESIGNED_DISTANCE
        self.minimum_distance = EXACT_MINIMUM_DISTANCE
        self.primitive_polynomial = PRIMITIVE_POLYNOMIAL
        self.generator_polynomial = tuple(generator)
        self.generator_polynomial_bits = GENERATOR_POLYNOMIAL_BITS

        generator_matrix: list[tuple[int, ...]] = []
        for index in range(self.k):
            message = [0] * self.k
            message[index] = 1
            generator_matrix.append(self.encode(message))
        self.generator_matrix = tuple(generator_matrix)

        parity = [row[self.k :] for row in generator_matrix]
        parity_check: list[tuple[int, ...]] = []
        for row_index in range(self.n - self.k):
            row = [parity[column][row_index] for column in range(self.k)]
            row.extend(1 if column == row_index else 0 for column in range(self.n - self.k))
            parity_check.append(tuple(row))
        self.parity_check_matrix = tuple(parity_check)

    def validate_bits(self, bits: Sequence[int], length: int, name: str) -> None:
        if len(bits) != length:
            raise ValueError(f"{name} must contain exactly {length} bits")
        if any(int(bit) not in (0, 1) for bit in bits):
            raise ValueError(f"{name} must contain only 0 and 1")

    def encode(self, message: Sequence[int]) -> tuple[int, ...]:
        """Systematically encode a 18-bit message into a 63-bit codeword."""
        self.validate_bits(message, self.k, "message")
        shifted = [int(bit) for bit in message] + [0] * (self.n - self.k)
        _, remainder = _poly_divmod_gf(shifted, list(self.generator_polynomial))
        remainder = [0] * (self.n - self.k - len(remainder)) + remainder
        return tuple(int(bit) for bit in message) + tuple(int(bit) for bit in remainder)

    def is_codeword(self, bits: Sequence[int]) -> bool:
        """Return True when H * bits = 0 over GF(2)."""
        self.validate_bits(bits, self.n, "codeword")
        for row in self.parity_check_matrix:
            if sum(bit * coefficient for bit, coefficient in zip(bits, row)) & 1:
                return False
        return True

    def syndrome(self, received: Sequence[int], root: int) -> int:
        """Evaluate the received polynomial at alpha^root."""
        self.validate_bits(received, self.n, "received word")
        value = 0
        alpha_root = _gf_pow(2, root)
        for bit in received:
            value = _gf_mul(value, alpha_root) ^ int(bit)
        return value

    def syndromes(self, received: Sequence[int]) -> tuple[int, ...]:
        """Return syndromes S_1 .. S_2t."""
        return tuple(self.syndrome(received, root) for root in range(1, 2 * self.t + 1))

    @staticmethod
    def _berlekamp_massey(syndromes: Sequence[int]) -> list[int]:
        """Return the error locator polynomial (lowest degree first)."""
        connection = [1]
        previous = [1]
        locator_degree = 0
        shift = 1
        previous_discrepancy = 1
        for index in range(len(syndromes)):
            discrepancy = syndromes[index]
            for degree in range(1, locator_degree + 1):
                if degree < len(connection):
                    discrepancy ^= _gf_mul(connection[degree], syndromes[index - degree])
            if discrepancy == 0:
                shift += 1
                continue
            scale = _gf_mul(discrepancy, _gf_inv(previous_discrepancy))
            saved = connection[:]
            if len(connection) < len(previous) + shift:
                connection.extend([0] * (len(previous) + shift - len(connection)))
            for offset, coefficient in enumerate(previous):
                connection[offset + shift] ^= _gf_mul(scale, coefficient)
            if 2 * locator_degree <= index:
                locator_degree = index + 1 - locator_degree
                previous = saved
                previous_discrepancy = discrepancy
                shift = 1
            else:
                shift += 1
        return connection[: locator_degree + 1]

    def decode(self, received: Sequence[int]) -> BCHDecodeResult:
        """Decode a received word with the bounded-distance BCH decoder."""
        self.validate_bits(received, self.n, "received word")
        received_bits = [int(bit) for bit in received]
        syndromes = self.syndromes(received_bits)
        if not any(syndromes):
            return BCHDecodeResult(tuple(received_bits), "no-errors", 0, syndromes)

        locator = self._berlekamp_massey(syndromes)
        degree = len(locator) - 1
        if degree > self.t:
            return BCHDecodeResult(
                None, f"locator-degree-{degree}-exceeds-t", 0, syndromes
            )

        # A position i contributes X_i = alpha^(n-1-i); the locator root is
        # X_i^-1 = alpha^(i+1).  Evaluate with the highest-degree coefficient
        # first because Berlekamp-Massey returns lowest-degree first.
        error_positions: list[int] = []
        reversed_locator = list(reversed(locator))
        for position in range(self.n):
            root = _gf_pow(2, position + 1)
            if _poly_eval_gf(reversed_locator, root) == 0:
                error_positions.append(position)
        if len(error_positions) != degree:
            return BCHDecodeResult(
                None,
                f"chien-roots-{len(error_positions)}-locator-degree-{degree}",
                0,
                syndromes,
            )

        corrected = received_bits[:]
        for position in error_positions:
            corrected[position] ^= 1
        if any(self.syndromes(corrected)):
            return BCHDecodeResult(None, "post-correction-syndrome-nonzero", 0, syndromes)
        if not self.is_codeword(corrected):
            return BCHDecodeResult(None, "post-correction-not-codeword", 0, syndromes)
        return BCHDecodeResult(
            tuple(corrected), "corrected", len(error_positions), syndromes
        )

    def minimum_distance_exhaustive(self) -> int:
        """Return the exact minimum distance by enumerating all codewords.

        For a linear code the minimum distance equals the minimum non-zero
        codeword weight.  The generator matrix is enumerated in Gray-code
        order so that each step XORs exactly one generator row into the
        running codeword; 2^18 - 1 steps are required for this code.
        """
        rows = [
            int("".join(str(int(bit)) for bit in row), 2)
            for row in self.generator_matrix
        ]
        best = self.n
        current = 0
        previous_gray = 0
        for index in range(1, 1 << self.k):
            gray = index ^ (index >> 1)
            changed = gray ^ previous_gray
            row_index = changed.bit_length() - 1
            current ^= rows[row_index]
            weight = current.bit_count()
            if weight < best:
                best = weight
            previous_gray = gray
        return best

    def describe(self) -> dict[str, object]:
        """Return frozen code parameters for manifests and reports."""
        return {
            "name": f"BCH({self.n},{self.k},{self.minimum_distance})",
            "n": self.n,
            "k": self.k,
            "d": self.minimum_distance,
            "designed_distance": self.designed_distance,
            "t": self.t,
            "m": self.m,
            "field": "GF(2^6)",
            "primitive_polynomial": "x^6 + x + 1 (0x43)",
            "generator_polynomial_bits": self.generator_polynomial_bits,
            "generator_polynomial_degree": len(self.generator_polynomial) - 1,
            "generator_matrix_shape": [len(self.generator_matrix), self.n],
            "parity_check_matrix_shape": [len(self.parity_check_matrix), self.n],
            "parity_check_row_weights": sorted(
                {sum(row) for row in self.parity_check_matrix}
            ),
            "exact_minimum_distance_method": "exhaustive enumeration of 2^18 codewords",
        }


BCH_63_18_21 = BCHCode()
