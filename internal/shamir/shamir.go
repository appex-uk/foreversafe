// Package shamir implements Shamir's Secret Sharing over GF(2^8).
//
// A secret is split into n shares such that any k of them recover it and any
// k-1 reveal nothing about it. Each byte of the secret is shared independently
// with its own random degree k-1 polynomial.
//
// Shares carry no integrity protection: Combine cannot tell whether it was
// given k valid shares, fewer than k, or tampered ones, and will return
// unrelated bytes in those cases. Share a random key and use it with an AEAD
// (for example AES-GCM) if you need to detect that.
package shamir

import (
	"crypto/rand"
	"errors"
)

// Share layout: len(secret) y-values followed by one x-coordinate byte.

// Split divides secret into n shares, any k of which can recover it.
// Requires 2 <= k <= n <= 255 and a non-empty secret.
func Split(secret []byte, n, k int) ([][]byte, error) {
	switch {
	case len(secret) == 0:
		return nil, errors.New("shamir: empty secret")
	case k < 2:
		return nil, errors.New("shamir: threshold k must be at least 2")
	case n < k:
		return nil, errors.New("shamir: shares n must be at least threshold k")
	case n > 255:
		return nil, errors.New("shamir: at most 255 shares")
	}

	shares := make([][]byte, n)
	for i := range shares {
		shares[i] = make([]byte, len(secret)+1)
		shares[i][len(secret)] = byte(i + 1) // x = 0 is reserved for the secret
	}

	coeffs := make([]byte, k)
	for b, s := range secret {
		coeffs[0] = s
		if _, err := rand.Read(coeffs[1:]); err != nil {
			return nil, err
		}
		// The top coefficient must be non-zero so the polynomial really has
		// degree k-1; otherwise fewer than k shares would leak information.
		for coeffs[k-1] == 0 {
			if _, err := rand.Read(coeffs[k-1:]); err != nil {
				return nil, err
			}
		}
		for _, sh := range shares {
			x := sh[len(secret)]
			var y byte // Horner evaluation
			for i := k - 1; i >= 0; i-- {
				y = mul(y, x) ^ coeffs[i]
			}
			sh[b] = y
		}
	}
	clear(coeffs)
	return shares, nil
}

// Combine recovers the secret from at least k shares produced by Split.
func Combine(shares [][]byte) ([]byte, error) {
	if len(shares) < 2 {
		return nil, errors.New("shamir: need at least 2 shares")
	}
	size := len(shares[0])
	if size < 2 {
		return nil, errors.New("shamir: share too short")
	}
	var seen [256]bool
	for _, sh := range shares {
		if len(sh) != size {
			return nil, errors.New("shamir: shares have differing lengths")
		}
		x := sh[size-1]
		if x == 0 {
			return nil, errors.New("shamir: invalid share")
		}
		if seen[x] {
			return nil, errors.New("shamir: duplicate share")
		}
		seen[x] = true
	}

	// Lagrange basis polynomials evaluated at x = 0.
	basis := make([]byte, len(shares))
	for i, si := range shares {
		xi := si[size-1]
		num, den := byte(1), byte(1)
		for j, sj := range shares {
			if i != j {
				xj := sj[size-1]
				num = mul(num, xj)
				den = mul(den, xi^xj)
			}
		}
		basis[i] = mul(num, inv(den))
	}

	secret := make([]byte, size-1)
	for b := range secret {
		for i, sh := range shares {
			secret[b] ^= mul(sh[b], basis[i])
		}
	}
	return secret, nil
}

// mul multiplies in GF(2^8) modulo x^8+x^4+x^3+x+1 without secret-dependent
// branches or table lookups.
func mul(a, b byte) byte {
	var p byte
	for range 8 {
		p ^= a & -(b & 1)
		a = a<<1 ^ (0x1b & -(a >> 7))
		b >>= 1
	}
	return p
}

// inv returns a^254, the multiplicative inverse of a (and 0 for 0).
func inv(a byte) byte {
	a2 := mul(a, a)
	a4 := mul(a2, a2)
	a8 := mul(a4, a4)
	a16 := mul(a8, a8)
	a32 := mul(a16, a16)
	a64 := mul(a32, a32)
	a128 := mul(a64, a64)
	return mul(mul(mul(a128, a64), mul(a32, a16)), mul(mul(a8, a4), a2))
}
