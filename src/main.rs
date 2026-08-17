//! Verifiable generation of NIST elliptic curve parameters
//! (P-256, P-384, P-521), in accordance with NIST SP 800-186
//! and SEC1 v2.

use crypto_bigint::{NonZeroUint, U256, U384, U576, Uint};
use sha1::{Digest, Sha1};

// Official NIST parameters
const P_256_SEED_HEX: &str = "C49D360886E704936A6678E1139D26B7819F7E90";
const P_256_P_HEX: &str = "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF";
const P_256_B_HEX: &str = "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B";
const P_256_C_HEX: &str = "7EFBA1662985BE9403CB055C75D4F7E0CE8D84A9C5114ABCAF3177680104FA0D";

const P_384_SEED_HEX: &str = "A335926AA319A27A1D00896A6773A4827ACDAC73";
const P_384_P_HEX: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF";
const P_384_B_HEX: &str = "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF";
const P_384_C_HEX: &str = "79D1E655F868F02FFF48DCDEE14151DDB80643C1406D0CA10DFE6FC52009540A495E8042EA5F744F6E184667CC722483";

const P_521_SEED_HEX: &str = "D09E8800291CB85396CC6717393284AAA0DA64BA";
const P_521_P_HEX: &str = "1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
const P_521_B_HEX: &str = "51953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00";
const P_521_C_HEX: &str = "B48BFA5F420A34949539D2BDFC264EEEEB077688E44FBF0AD8F6D0EDB37BD6B533281000518E19F1B9FFBE0FE9ED8A3C2200B8F875E523868C70C1E5BF55BAD637";

const SHA1_OUTPUT_BITS: u32 = 160;

/// Verifiable result of the derivation: the coefficient `b` of the
/// curve `y^2 = x^3 + a*x + b (mod p)`, along with the
/// intermediate integer `c`
struct CurveCoefficients<T> {
    b: T,
    c: T,
}

/// Modular exponentiation ("square and multiply")
fn mod_pow<const LIMBS: usize>(
    mut base: Uint<LIMBS>,
    mut exponent: Uint<LIMBS>,
    modulus: &NonZeroUint<LIMBS>,
) -> Uint<LIMBS> {
    let mut result = Uint::<LIMBS>::ONE;
    while exponent != Uint::<LIMBS>::ZERO {
        if exponent & Uint::<LIMBS>::ONE == Uint::<LIMBS>::ONE {
            result = result.mul_mod_vartime(&base, modulus);
        }
        exponent >>= 1;
        base = base.mul_mod_vartime(&base, modulus);
    }
    result
}

/// Derives a verifiable `(b, c)` from a 160-bit `seed_hex`,
/// for the curve `y^2 = x^3 + a*x + b (mod p)`.
fn derive_curve_coefficients<const LIMBS: usize>(
    seed_hex: &str,
    p: Uint<LIMBS>,
    a: Uint<LIMBS>,
) -> CurveCoefficients<Uint<LIMBS>> {
    let q = p;
    let q_nz = q.to_nz().unwrap();
    let m = p.bits();
    let t = SHA1_OUTPUT_BITS;
    let s = (m - 1) / t;
    let k = m - s * t - 1;

    let seed_len_bits: u32 = hex::decode(seed_hex).unwrap().len() as u32 * 8;
    let seed_len_bytes: usize = (seed_len_bits / 8) as usize;
    let seed_as_int = Uint::<LIMBS>::from_str_radix_vartime(seed_hex, 16).unwrap();

    let mask_160_bits = (Uint::<LIMBS>::ONE << 160) - Uint::<LIMBS>::ONE;

    // Generate hash blocks
    let mut hash_blocks: Vec<[u8; 20]> = Vec::with_capacity((s + 1) as usize);
    for j in 0..(s + 1) {
        let seed_plus_j: Uint<LIMBS> = (seed_as_int + Uint::<LIMBS>::from(j)) & mask_160_bits;
        let seed_plus_j_bytes = seed_plus_j.to_be_bytes();
        let offset = seed_plus_j_bytes.len() - seed_len_bytes;
        let hash_j = Sha1::digest(&seed_plus_j_bytes[offset..]);
        hash_blocks.push(hash_j.into());
    }

    // Concatenate hash blocks
    let mut concatenated_hash_blocks = Vec::with_capacity(hash_blocks.len() * 20);
    for block in &hash_blocks {
        concatenated_hash_blocks.extend_from_slice(block);
    }

    let low_order_bytes = &concatenated_hash_blocks[(concatenated_hash_blocks.len() - LIMBS * 8)..];

    // Extract `c`
    let kept_bits: u32 = k + s * t;
    let low_order_bits_mask: Uint<LIMBS> = (Uint::<LIMBS>::ONE << kept_bits) - Uint::<LIMBS>::ONE;
    let c: Uint<LIMBS> = Uint::<LIMBS>::from_be_slice(low_order_bytes) & low_order_bits_mask;

    assert!(c < q, "c must be strictly less than p");

    if a == Uint::<LIMBS>::ZERO {
        panic!("Error: a = 0");
    }

    // Condition for the non-singularity of
    // the resulting curve (via b^2 * c ≡ a^3)
    if c.mul_mod_vartime(&Uint::<LIMBS>::from_u8(4), &q_nz) == q - Uint::<LIMBS>::from_u8(27) {
        panic!("Error: 4c + 27 = 0 (mod p)");
    }

    // Calculate the value of b
    let a_squared = a.mul_mod_vartime(&a, &q_nz);
    let a_cubed = a_squared.mul_mod_vartime(&a, &q_nz);
    let c_inv = c.invert_mod(&q_nz).unwrap();
    let a_cubed_over_c = a_cubed.mul_mod_vartime(&c_inv, &q_nz);

    // The direct square root formula x^((p+1)/4) is valid
    // only if p ≡ 3 (mod 4)
    assert_eq!(
        q % Uint::<LIMBS>::from_u8(4),
        Uint::<LIMBS>::from_u8(3),
        "This square root method requires that p ≡ 3 (mod 4)"
    );

    let sqrt_exponent: Uint<LIMBS> = (q + Uint::<LIMBS>::ONE) / Uint::<LIMBS>::from_u8(4);
    let b_candidate: Uint<LIMBS> = mod_pow(a_cubed_over_c, sqrt_exponent, &q_nz);

    // x^((p+1)/4) yields a correct result only if x was already
    // a quadratic residue modulo p
    if b_candidate.mul_mod_vartime(&b_candidate, &q_nz) != a_cubed_over_c {
        panic!("Error: a^3/c is not a square mod p (choose another seed)");
    }

    CurveCoefficients { b: b_candidate, c }
}

/// Process an official hexadecimal value
/// and can pad it with leading zeros.
fn parse_official_hex<const LIMBS: usize>(hex_str: &str, hex_digits: usize) -> Uint<LIMBS> {
    let padded = format!("{:0>width$}", hex_str, width = hex_digits);
    let bytes = hex::decode(padded).unwrap();
    Uint::<LIMBS>::from_be_slice(&bytes)
}

fn main() {
    // Weierstrass Curve P-256
    let p256_p = U256::from_be_hex(P_256_P_HEX);
    let p256_a = (p256_p - U256::from(3u32)) % p256_p; // a ≡ -3 (mod p)
    let p256_result = derive_curve_coefficients::<4>(P_256_SEED_HEX, p256_p, p256_a);

    let p256_official_b = parse_official_hex::<4>(P_256_B_HEX, 64);
    let p256_official_c = parse_official_hex::<4>(P_256_C_HEX, 64);
    assert_eq!(p256_official_b, p256_result.b);
    assert_eq!(p256_official_c, p256_result.c);
    println!(
        "Parameters verified for P-256: a = {}, b = {}, c = {}",
        p256_a, p256_result.b, p256_result.c
    );

    // Weierstrass Curve P-384
    let p384_p = U384::from_be_hex(P_384_P_HEX);
    let p384_a = (p384_p - U384::from(3u32)) % p384_p;
    let p384_result = derive_curve_coefficients::<6>(P_384_SEED_HEX, p384_p, p384_a);

    let p384_official_b = parse_official_hex::<6>(P_384_B_HEX, 96);
    let p384_official_c = parse_official_hex::<6>(P_384_C_HEX, 96);
    assert_eq!(p384_official_b, p384_result.b);
    assert_eq!(p384_official_c, p384_result.c);
    println!(
        "Parameters verified for P-384: a = {}, b = {}, c = {}",
        p384_a, p384_result.b, p384_result.c
    );

    // Weierstrass Curve P-521
    const P_521_HEX_DIGITS: usize = 144;
    let p521_p_hex = format!("{:0>width$}", P_521_P_HEX, width = P_521_HEX_DIGITS);
    let p521_p = U576::from_be_hex(&p521_p_hex);
    let p521_a = (p521_p - U576::from(3u32)) % p521_p;
    let p521_result = derive_curve_coefficients::<9>(P_521_SEED_HEX, p521_p, p521_a);

    let p521_official_b = parse_official_hex::<9>(P_521_B_HEX, P_521_HEX_DIGITS);
    let p521_official_c = parse_official_hex::<9>(P_521_C_HEX, P_521_HEX_DIGITS);
    assert_eq!(p521_official_b, p521_result.b);
    assert_eq!(p521_official_c, p521_result.c);
    println!(
        "Parameters verified for P-521: a = {}, b = {}, c = {}",
        p521_a, p521_result.b, p521_result.c
    );

    println!("Correspondance: OK for P-256, P-384 and P-521!");
}
