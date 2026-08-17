# Verifiable Generation of NIST P-256 / P-384 / P-521 Curves

## Run the script

### Prerequisites

- [Rust](https://www.rust-lang.org/tools/install) (2021 or later)
- `cargo` (installed automatically with Rust)

Check the installation:
```bash
rustc --version
cargo --version
```

### Execution
 
```bash
cargo run
```

In optimized mode (release, faster):
```bash
cargo run --release
```

## Context

This README explains the mathematics behind the "verifiably random" generation of Weierstrass elliptic curves P-256, P-384, and P-521, as specified in NIST SP 800-186 (§3.2.1 and Appendix C.3.1.) and SEC1 v2 (§3.1.3.1). 

### Why this mechanism?

A Weierstrass curve over a prime field $\mathbb{F}_p$ is defined by the equation:

$$y^2 \equiv x^3 + ax + b \pmod p$$

The choice of the pair $(a,b)$ determines the security of the curve, since *weak* curves exist that make certain discrete logarithm computations faster than expected.

To try to dispel any suspicion of a backdoor ("*nothing up my sleeve*"), NIST sets $a \equiv -3 \pmod p$ (a choice motivated by the efficiency of computations in projective coordinates), then derives $b$ in a deterministic and verifiable manner from a 160-bit public `Seed`, using SHA-1. However, this seed has been the source of numerous [questions](https://saweis.net/posts/nist-curve-seed-origins.html).

### Overview of the algorithm

The algorithm consists of three main steps:

1. Seed expansion: Starting with the 160 bits of the `Seed`, generate enough pseudorandom bits by repeatedly applying SHA-1 (which produces only 160 bits per call).
2. Extraction of the integer $c$: retain only a specific number of bits from those generated in step 1.
3. Calculation of $b$: Solve the equation $b^2 \cdot c \equiv a^3 \pmod p$ to determine $b$ using a modular square root.

### Parameters derived from the size of the prime

Let $p$ be the prime number defining the field $\mathbb{F}_p$, and $m = \lceil \log_2 p \rceil$ its size in bits.

We use SHA-1 as the hash function, with an output of $t = 160$ bits. We then define:

$$s = \left\lfloor \frac{m-1}{t} \right\rfloor
\qquad\qquad
k = m - s\cdot t - 1$$

$s+1$ is the number of hash blocks needed to cover $m$ bits, and $k$ is a remainder term that ensures the total number of useful bits produced is exactly $m$.

### Extending the seed using hash blocks

Let $S$ be the integer represented by the 160 bits of the `Seed`. We generate $s+1$ hash blocks $H_0, H_1, \dots, H_s$:

$$H_j = \mathrm{SHA1}\big((S + j) \bmod 2^{160}\big), \qquad j = 0, 1, \dots, s$$

Each $H_j$ is 160 bits (20 bytes) long. We concatenate them in order:

$$H = H_0 \,\|\, H_1 \,\|\, \dots \,\|\, H_s$$

for a total of $(s+1)\times 160$ bits.

### Finding the integer $c$

The specification (SEC1 v2 §3.1.3.1, step 7) defines $c$ as follows:

$$c = \left(\sum_{j=0}^{s} H_j \cdot 2^{\,t\,(s-j)}\right) \bmod 2^{\,k+s\cdot t}$$

In the code, we interpret $H$ as a $(s+1)t$-bit integer, then keep only its $k + s\cdot t$ least significant bits:

$$c = H \bmod 2^{\,k+s\cdot t}$$

### Final check of $c$ (= $r$ in SEC1 v2)

Once $c$ has been extracted, the specification imposes two constraints before proceeding (Step 8 of SEC1):

$$c \neq 0 \qquad \text{and} \qquad 4c + 27 \not\equiv 0 \pmod p$$

The second test ensures that the resulting curve will not have a zero discriminant (the condition $4a^3+27b^2\neq0$ for non-singularity, combined with the relation $b^2c\equiv a^3$ in Section 6 below).

### Calculating $b$ from $c$

The relationship between $b$ and $c$ is:

$$b^2 \cdot c \equiv a^3 \pmod p$$

Since $a \equiv -3 \pmod p$ (as defined by NIST convention), we have $a^3 \equiv -27 \pmod p$, which yields the form most commonly cited in the literature:

$$b^2 \cdot c \equiv -27 \pmod p$$

To extract $b$, we solve:

$$b = \sqrt{\dfrac{a^3}{c}} \pmod p$$

To do this:
$c^{-1} \bmod p$ is computed by modular exponentiation using Fermat’s Little Theorem, since $p$ is prime:

$$c^{-1} \equiv c^{\,p-2} \pmod p$$

We take advantage of the fact that 
$$p \equiv 3 \pmod 4$$

Thus, extracting a square root modulo $p$ (when it exists) is particularly simple because if $x$ is a quadratic residue modulo $p$, we do not need the general [Tonelli-Shanks algorithm](https://en.wikipedia.org/wiki/Tonelli%E2%80%93Shanks_algorithm):

$$\sqrt{x} \equiv x^{\frac{p+1}{4}} \pmod p$$

Explanation: If $x = y^2$ for some $y$, then since $p \equiv 3 \pmod{4}$, we have $\frac{p+1}{4}\in\mathbb{N}$, and 
$$x^{\frac{p+1}{4}} = y^{\,2\cdot\frac{p+1}{4}} = y^{\frac{p+1}{2}}
= y \cdot y^{\frac{p-1}{2}} = y \cdot \left(\frac{y}{p}\right) = \pm y$$

where $\left(\frac{y}{p}\right)$ is the Legendre symbol.

$x^{(p+1)/4}$ yields a correct result only if $x$ is indeed a quadratic residue (otherwise, the result obtained is definitely not a square root); the `Seed` for each P-256/P-384/P-521 curve was specifically chosen by NIST so that this test would succeed.

## References

- Certicom Research, *SEC 1: Elliptic Curve Cryptography*, version 2.0, 2009, §3.1.3.1 "Curve Selection" et §3.1.3.2 "Verifiably Random Curve Verification". <https://www.secg.org/sec1-v2.pdf>
- NIST SP 800-186, *Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters*, February 2023, 3.2.1 ("Weierstrass Curves"), Appendix C.3.1 ("Generation of Pseudorandom Curves (Prime Case)") and C.3.2 (Verification of Curve Generation (Prime Case)"). <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf>
