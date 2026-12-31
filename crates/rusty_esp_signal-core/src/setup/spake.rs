//! SPAKE2+ over P-256 (RFC 9383, P256-SHA256-HKDF-SHA256-HMAC-SHA256), the
//! protocol's suite 1 (sections 5.2-5.4), and the device's signature over
//! the Reply.
//!
//! The browser is the prover (it knows the code), the device the verifier
//! (it stores `w0` and `L`). `idProver` and `idVerifier` are empty; the
//! device is bound by the Context and by its signature.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::elliptic_curve::group::Group;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::elliptic_curve::{Field, PrimeField};
use p256::{AffinePoint, EncodedPoint, FieldBytes, ProjectivePoint, Scalar};
use rusty_esp_core::error::{Error, Result};
use rusty_esp_core::hal::Rng;
use rusty_esp_mid_core::setup as mid_setup;
use sha2::{Digest, Sha256};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

use super::seal::{Opener, Sealer};
use super::{Context, DEVPUB_LEN, Secrets, Verifier};

/// Bytes of a share: an uncompressed P-256 point.
pub const SHARE_LEN: usize = 65;
/// Bytes of a confirmation (HMAC-SHA256).
pub const CONFIRM_LEN: usize = 32;
/// Bytes of the device's signature over the Reply (`r || s`).
pub const SIG_LEN: usize = 64;

/// RFC 9383's `M` for P-256, uncompressed.
const M_BYTES: [u8; SHARE_LEN] = hex65(
    "04886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f\
     5ff355163e43ce224e0b0e65ff02ac8e5c7be09419c785e0ca547d55a12e2d20",
);
/// RFC 9383's `N` for P-256, uncompressed.
const N_BYTES: [u8; SHARE_LEN] = hex65(
    "04d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49\
     07d60aa6bfade45008a636337f5168c64d9bd36034808cd564490b1e656edbe7",
);

/// `2^64 · p`, `2^128 · p` and `2^192 · p` of a fixed point `p`.
type Comb = [[u8; SHARE_LEN]; 3];

/// The generator's, `M`'s and `N`'s, for [`mul_add_fixed`]. Public values; a
/// test doubles its way to them.
const G_COMB: Comb = [
    hex65(
        "040fa822bc2811aaa58492592e326e25de29493baaad651f7e90e75cb48e14db63\
         bff44ae8f5dba80d6f4ad4bcb3df188b34b1a65050fe82f5e41124545f462ee7",
    ),
    hex65(
        "04447d739beedb5e67fb982fd588c6766efc35ff7dc297eac357c84fc9d789bd85\
         2d4825ab834131eee12e9d953a4aaff73d349b95a7fae5000c7e33c972e25b32",
    ),
    hex65(
        "04a6d39677a78492762736ff8344315fc596439591a3c6b94a6cf20ffb313728be\
         674f84749b0b881666b8babd2d27ecdf824a920c2284059bf2bab833c357f5f4",
    ),
];
const M_COMB: Comb = [
    hex65(
        "04084fed3bf009b2e1ad4fd8fcf8032300088f001755e854bc2f9637abc5c01638\
         f5588b2020ae84489ef522fabffdf2e0b116612f3527440899ab2f051de01578",
    ),
    hex65(
        "04c75b96e8e035984157761cd20db5485551df3996ac8074b13bb0f9e6c3544a3f\
         a103209ef1645766eb506148cd1de482fe961694af52c24e2a61458c7a3e184b",
    ),
    hex65(
        "04738fd871a76410dc7538d98a70fe70d74b9e7bd72cdfe2ccf1a07931cd776deb\
         706149e25073ed6f6cce2750dda15ec5257bf0c1643b73d4f3730bb50b32f284",
    ),
];
const N_COMB: Comb = [
    hex65(
        "0406c26095a71cc3b8260c3a2c07580d2de2d72572188687bda369214280f7d491\
         11320d2ee343e7c5a1445396dcf2548af9d8304bb5c952254632a4d1afb05f9b",
    ),
    hex65(
        "045596860686b9182e2c1612857dd82e8e386c4c9eb78d7d748554e0a89618db28\
         15723d885341a06cc05a317affdae7e712f57cc30c954090ba617592b671060e",
    ),
    hex65(
        "049f6933f9c25146ec57028a59d6ddf0019fbc7286bccfddba235bb5af5a4d185b\
         ce54f3dea75dc6fc76811995ee7c3f76b40fc6660ca735220773a70107bbab00",
    ),
];

const INFO_B2D: &[u8] = b"janus-setup-v1 b2d";
const INFO_D2B: &[u8] = b"janus-setup-v1 d2b";

/// An uncompressed SEC1 point on the curve, not the identity; anything
/// else is `InvalidFormat`.
pub(super) fn point(bytes: &[u8]) -> Result<AffinePoint> {
    if bytes.len() != SHARE_LEN || bytes[0] != 0x04 {
        return Err(Error::InvalidFormat);
    }
    let encoded = EncodedPoint::from_bytes(bytes).map_err(|_| Error::InvalidFormat)?;
    let point = Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&encoded))
        .ok_or(Error::InvalidFormat)?;
    if bool::from(point.is_identity()) {
        return Err(Error::InvalidFormat);
    }
    Ok(point)
}

/// A point as 65 uncompressed bytes. The identity has no such encoding:
/// `Crypto` (a computed `Z` or `V` that collapsed means a hostile share).
///
/// The affine point says which it is. Asked of the projective one, `p256`
/// brings that and the identity to affine form to compare them: two field
/// inversions more, 256 squarings each.
fn encode(p: &ProjectivePoint) -> Result<[u8; SHARE_LEN]> {
    let affine = p.to_affine();
    if bool::from(affine.is_identity()) {
        return Err(Error::Crypto);
    }
    let encoded = affine.to_encoded_point(false);
    let mut out = [0u8; SHARE_LEN];
    out.copy_from_slice(encoded.as_bytes());
    Ok(out)
}

/// The multiples `0 · p .. 15 · p`.
fn multiples(p: &ProjectivePoint) -> [ProjectivePoint; 16] {
    let mut t = [ProjectivePoint::IDENTITY; 16];
    t[1] = *p;
    for i in 2..16 {
        t[i] = if i % 2 == 0 {
            t[i / 2].double()
        } else {
            t[i - 1] + p
        };
    }
    t
}

/// `t[digit]`, read by looking at every entry: neither the addresses nor the
/// branches say which one was wanted.
fn select(t: &[ProjectivePoint; 16], digit: u8) -> ProjectivePoint {
    let mut out = ProjectivePoint::IDENTITY;
    for (i, entry) in (0u8..).zip(t) {
        out.conditional_assign(entry, i.ct_eq(&digit));
    }
    out
}

/// The sum of the products `point · scalar`, one for every term: the point as
/// its [`multiples`], the scalar as big-endian bytes, as many in every term.
///
/// A multiplication on its own is four doublings and an addition for every
/// four bits; done together, one run of doublings serves every term. The same
/// operations run in the same order whatever the scalars are, and the
/// multiples are read by [`select`], as `p256`'s own multiplication does it.
fn ladder<const N: usize>(terms: [(&[ProjectivePoint; 16], &[u8]); N]) -> ProjectivePoint {
    let mut acc = ProjectivePoint::IDENTITY;
    for i in 0..2 * terms[0].1.len() {
        if i > 0 {
            for _ in 0..4 {
                acc = acc.double();
            }
        }
        for (table, scalar) in &terms {
            acc += select(table, scalar[i / 2] >> (4 - 4 * (i % 2)) & 15);
        }
    }
    acc
}

/// `p · k + q · l`.
///
/// Out of line, as [`mul_add_fixed`] is: each has 3 KB of tables, and inlined
/// into one caller they stand on the stack side by side.
#[inline(never)]
fn mul_add(p: &ProjectivePoint, k: &Scalar, q: &ProjectivePoint, l: &Scalar) -> ProjectivePoint {
    let (mut k, mut l) = (k.to_bytes(), l.to_bytes());
    let out = ladder([(&multiples(p), &k), (&multiples(q), &l)]);
    k.zeroize();
    l.zeroize();
    out
}

/// `t[b]`: the sum of `2^(64 i) · p` over the bits `i` of `b`.
fn comb(p: &ProjectivePoint, high: &Comb) -> [ProjectivePoint; 16] {
    let mut t = [ProjectivePoint::IDENTITY; 16];
    t[1] = *p;
    for (i, bytes) in high.iter().enumerate() {
        t[2 << i] = ProjectivePoint::from(point(bytes).expect("a multiple of a point"));
    }
    for b in 3usize..16 {
        let lowest = b & b.wrapping_neg();
        if b != lowest {
            t[b] = t[b - lowest] + t[lowest];
        }
    }
    t
}

/// Bits `i`, `i + 64`, `i + 128` and `i + 192` of a big-endian scalar, the
/// first lowest: an index into its point's [`comb`].
fn column(scalar: &[u8], i: usize) -> u8 {
    (0..4).fold(0, |d, q| {
        d | (scalar[31 - 8 * q - i / 8] >> (i % 8) & 1) << q
    })
}

/// `p · k + q · l` for two fixed points: each scalar is four of 64 bits, and
/// a bit of all four is one addition out of the point's [`comb`]. So 63
/// doublings do for what [`mul_add`] needs 252. Like it, the same operations
/// in the same order whatever the scalars are.
#[inline(never)]
fn mul_add_fixed(
    (p, p_high): (&ProjectivePoint, &Comb),
    k: &Scalar,
    (q, q_high): (&ProjectivePoint, &Comb),
    l: &Scalar,
) -> ProjectivePoint {
    let (ps, qs) = (comb(p, p_high), comb(q, q_high));
    let (mut k, mut l) = (k.to_bytes(), l.to_bytes());
    let mut acc = ProjectivePoint::IDENTITY;
    for i in (0..64).rev() {
        if i != 63 {
            acc = acc.double();
        }
        acc += select(&ps, column(&k, i));
        acc += select(&qs, column(&l, i));
    }
    k.zeroize();
    l.zeroize();
    acc
}

fn m() -> ProjectivePoint {
    ProjectivePoint::from(point(&M_BYTES).expect("RFC 9383's M is a point"))
}

fn n() -> ProjectivePoint {
    ProjectivePoint::from(point(&N_BYTES).expect("RFC 9383's N is a point"))
}

/// A scalar from 32 big-endian bytes in `[1, n-1]`.
fn scalar(bytes: &[u8; 32]) -> Result<Scalar> {
    let mut repr = FieldBytes::default();
    repr.copy_from_slice(bytes);
    let s = Option::<Scalar>::from(Scalar::from_repr(repr)).ok_or(Error::InvalidFormat)?;
    repr.zeroize();
    if bool::from(s.is_zero()) {
        return Err(Error::InvalidFormat);
    }
    Ok(s)
}

/// A uniform scalar in `[1, n-1]` from `rng`, by rejection.
fn random_scalar(rng: &mut impl Rng) -> Result<Scalar> {
    let mut bytes = [0u8; 32];
    for _ in 0..16 {
        rng.fill(&mut bytes)?;
        if let Ok(s) = scalar(&bytes) {
            bytes.zeroize();
            return Ok(s);
        }
    }
    bytes.zeroize();
    Err(Error::Crypto)
}

/// RFC 9383's key schedule over one session.
struct Keys {
    confirm_p: [u8; 32],
    confirm_v: [u8; 32],
    shared: [u8; 32],
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.confirm_p.zeroize();
        self.confirm_v.zeroize();
        self.shared.zeroize();
    }
}

fn lp8(h: &mut Sha256, part: &[u8]) {
    h.update((part.len() as u64).to_le_bytes());
    h.update(part);
}

#[allow(clippy::too_many_arguments)]
fn schedule(
    context: &[u8],
    id_p: &[u8],
    id_v: &[u8],
    share_p: &[u8; SHARE_LEN],
    share_v: &[u8; SHARE_LEN],
    z: &[u8; SHARE_LEN],
    v: &[u8; SHARE_LEN],
    w0: &Scalar,
) -> Keys {
    let mut tt = Sha256::new();
    let mut w0_bytes = w0.to_bytes();
    for part in [
        context,
        id_p,
        id_v,
        &M_BYTES[..],
        &N_BYTES[..],
        share_p,
        share_v,
        z,
        v,
        &w0_bytes[..],
    ] {
        lp8(&mut tt, part);
    }
    w0_bytes.zeroize();
    let mut k_main: [u8; 32] = tt.finalize().into();
    let hk = Hkdf::<Sha256>::new(None, &k_main);
    let mut confirmation = [0u8; 64];
    hk.expand(b"ConfirmationKeys", &mut confirmation)
        .expect("64 bytes is a valid HKDF length");
    let mut keys = Keys {
        confirm_p: [0; 32],
        confirm_v: [0; 32],
        shared: [0; 32],
    };
    keys.confirm_p.copy_from_slice(&confirmation[..32]);
    keys.confirm_v.copy_from_slice(&confirmation[32..]);
    hk.expand(b"SharedKey", &mut keys.shared)
        .expect("32 bytes is a valid HKDF length");
    confirmation.zeroize();
    k_main.zeroize();
    keys
}

fn mac(key: &[u8; 32], share: &[u8; SHARE_LEN]) -> [u8; CONFIRM_LEN] {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(share);
    m.finalize().into_bytes().into()
}

fn direction_key(shared: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(None, shared)
        .expand(info, &mut out)
        .expect("32 bytes is a valid HKDF length");
    out
}

/// Both ends of an established session: the keys that seal what each side
/// sends and open what it receives.
pub struct Established {
    send: Sealer,
    recv: Opener,
}

impl Established {
    fn new(shared: &[u8; 32], browser: bool) -> Self {
        let mut b2d = direction_key(shared, INFO_B2D);
        let mut d2b = direction_key(shared, INFO_D2B);
        let (send, recv) = if browser { (&b2d, &d2b) } else { (&d2b, &b2d) };
        let out = Established {
            send: Sealer::new(send),
            recv: Opener::new(recv),
        };
        b2d.zeroize();
        d2b.zeroize();
        out
    }

    /// The sealer for what this side sends and the opener for what it
    /// receives.
    #[must_use]
    pub fn split(self) -> (Sealer, Opener) {
        (self.send, self.recv)
    }
}

// ---- the browser: the prover ---------------------------------------------

/// The browser's half of a session, between Start and Reply.
pub struct Prover {
    secrets: Secrets,
    x: Scalar,
    share_p: [u8; SHARE_LEN],
    context: Context,
}

impl Prover {
    /// Starts a session: draws `x` from `rng` and computes
    /// `shareP = x*G + w0*M`.
    pub fn start(secrets: Secrets, context: Context, rng: &mut impl Rng) -> Result<Self> {
        let x = random_scalar(rng)?;
        Self::with_scalar(secrets, context, x)
    }

    /// [`Prover::start`] with `x` given (32 bytes, big-endian, in
    /// `[1, n-1]`): for test vectors only.
    #[doc(hidden)]
    pub fn start_with_scalar(secrets: Secrets, context: Context, x: &[u8; 32]) -> Result<Self> {
        Self::with_scalar(secrets, context, scalar(x)?)
    }

    fn with_scalar(secrets: Secrets, context: Context, x: Scalar) -> Result<Self> {
        let share_p = encode(&mul_add_fixed(
            (&ProjectivePoint::GENERATOR, &G_COMB),
            &x,
            (&m(), &M_COMB),
            &secrets.w0,
        ))?;
        Ok(Prover {
            secrets,
            x,
            share_p,
            context,
        })
    }

    /// `shareP`, for Start.
    #[must_use]
    pub fn share_p(&self) -> &[u8; SHARE_LEN] {
        &self.share_p
    }

    /// The Context this session was started with.
    #[must_use]
    pub fn context(&self) -> &Context {
        &self.context
    }

    /// Takes the device's `shareV` and `confirmV` from Reply. `shareV` not a
    /// point is `InvalidFormat`; `confirmV` wrong (a wrong code, or not this
    /// device's verifier) is `Crypto`. On success: `confirmP` for Confirm,
    /// and the session's keys. The Reply's signature is checked separately
    /// ([`verify_reply`]) against the device the browser expects.
    pub fn finish(
        self,
        share_v: &[u8],
        confirm_v: &[u8],
    ) -> Result<([u8; CONFIRM_LEN], Established)> {
        let keys = prover_keys(
            self.context.as_bytes(),
            b"",
            b"",
            &self.secrets,
            &self.x,
            &self.share_p,
            share_v,
        )?;
        let share_v: &[u8; SHARE_LEN] = share_v.try_into().map_err(|_| Error::InvalidFormat)?;
        let mut want_v = mac(&keys.confirm_v, &self.share_p);
        let ok = bool::from(want_v.as_slice().ct_eq(confirm_v));
        want_v.zeroize();
        if !ok {
            return Err(Error::Crypto);
        }
        Ok((
            mac(&keys.confirm_p, share_v),
            Established::new(&keys.shared, true),
        ))
    }
}

impl Drop for Prover {
    fn drop(&mut self) {
        self.x.zeroize();
    }
}

fn prover_keys(
    context: &[u8],
    id_p: &[u8],
    id_v: &[u8],
    secrets: &Secrets,
    x: &Scalar,
    share_p: &[u8; SHARE_LEN],
    share_v: &[u8],
) -> Result<Keys> {
    let y = ProjectivePoint::from(point(share_v)?);
    let share_v: &[u8; SHARE_LEN] = share_v.try_into().map_err(|_| Error::InvalidFormat)?;
    // Z = x(Y - w0 N) and V = w1(Y - w0 N), each as the sum it is, over
    // the same multiples of the same two points
    let (ys, ns) = (multiples(&y), multiples(&n()));
    let both = |k: &Scalar| {
        let mut product = -secrets.w0;
        product *= k;
        let (mut k, mut l) = (k.to_bytes(), product.to_bytes());
        product.zeroize();
        let out = encode(&ladder([(&ys, &k), (&ns, &l)]));
        k.zeroize();
        l.zeroize();
        out
    };
    let z = both(x)?;
    let v = both(&secrets.w1)?;
    Ok(schedule(
        context,
        id_p,
        id_v,
        share_p,
        share_v,
        &z,
        &v,
        &secrets.w0,
    ))
}

// ---- the device: the verifier -----------------------------------------------

/// The device's half of a session, between Reply and Confirm.
pub struct Response {
    share_v: [u8; SHARE_LEN],
    confirm_v: [u8; CONFIRM_LEN],
    expect_p: [u8; CONFIRM_LEN],
    shared: [u8; 32],
}

/// Answers Start: draws `y` from `rng`, computes `shareV = y*G + w0*N`,
/// `Z = y*(X - w0*M)`, `V = y*L` and the key schedule. `shareP` not a point
/// is `InvalidFormat`.
pub fn respond(
    verifier: &Verifier,
    context: &Context,
    share_p: &[u8],
    rng: &mut impl Rng,
) -> Result<Response> {
    let y = random_scalar(rng)?;
    respond_inner(verifier, context.as_bytes(), b"", b"", share_p, y)
}

/// [`respond`] with `y` given: for test vectors only.
#[doc(hidden)]
pub fn respond_with_scalar(
    verifier: &Verifier,
    context: &Context,
    share_p: &[u8],
    y: &[u8; 32],
) -> Result<Response> {
    respond_inner(verifier, context.as_bytes(), b"", b"", share_p, scalar(y)?)
}

fn respond_inner(
    verifier: &Verifier,
    context: &[u8],
    id_p: &[u8],
    id_v: &[u8],
    share_p: &[u8],
    mut y: Scalar,
) -> Result<Response> {
    let x = ProjectivePoint::from(point(share_p)?);
    let share_p: &[u8; SHARE_LEN] = share_p.try_into().map_err(|_| Error::InvalidFormat)?;
    let share_v = encode(&mul_add_fixed(
        (&ProjectivePoint::GENERATOR, &G_COMB),
        &y,
        (&n(), &N_COMB),
        &verifier.w0,
    ))?;
    // Z = y(X - w0 M), as the sum it is
    let mut product = -verifier.w0;
    product *= &y;
    let z = encode(&mul_add(&x, &y, &m(), &product));
    product.zeroize();
    let z = z?;
    let v = encode(&(ProjectivePoint::from(verifier.l) * y))?;
    y.zeroize();
    let keys = schedule(context, id_p, id_v, share_p, &share_v, &z, &v, &verifier.w0);
    Ok(Response {
        share_v,
        confirm_v: mac(&keys.confirm_v, share_p),
        expect_p: mac(&keys.confirm_p, &share_v),
        shared: keys.shared,
    })
}

impl Response {
    /// `shareV`, for Reply.
    #[must_use]
    pub fn share_v(&self) -> &[u8; SHARE_LEN] {
        &self.share_v
    }

    /// `confirmV`, for Reply.
    #[must_use]
    pub fn confirm_v(&self) -> &[u8; CONFIRM_LEN] {
        &self.confirm_v
    }

    /// Takes the browser's `confirmP` from Confirm, compared in constant
    /// time. Wrong (a wrong code) is `Crypto`, and the session's keys are
    /// gone with `self`.
    pub fn confirm(self, confirm_p: &[u8]) -> Result<Established> {
        if bool::from(self.expect_p.as_slice().ct_eq(confirm_p)) {
            Ok(Established::new(&self.shared, false))
        } else {
            Err(Error::Crypto)
        }
    }
}

impl Drop for Response {
    fn drop(&mut self) {
        self.expect_p.zeroize();
        self.shared.zeroize();
    }
}

// ---- the device's signature over the Reply ---------------------------------

/// The prehash the device signs with its `did:mata` key (protocol 5.3):
/// mID's [`rusty_esp_mid_core::setup::reply_prehash`] over this session's
/// Context, `SHA-256("janus-setup-v1/reply\n" || u16be(len(Context)) ||
/// Context || shareP || shareV || confirmV)`.
#[must_use]
pub fn reply_prehash(
    context: &Context,
    share_p: &[u8; SHARE_LEN],
    share_v: &[u8; SHARE_LEN],
    confirm_v: &[u8; CONFIRM_LEN],
) -> [u8; 32] {
    mid_setup::reply_prehash(context.as_bytes(), share_p, share_v, confirm_v)
        .expect("a Context is at most 64 bytes")
}

/// The browser's check of the Reply's signature against the device it was
/// shown (`devpub`, the compressed key in Discover), by mID's rules: low-s
/// only. A signature of another length is `InvalidFormat`; one that does
/// not verify (another key, another session, a high-s twin) is `Crypto`.
pub fn verify_reply(devpub: &[u8; DEVPUB_LEN], prehash: &[u8; 32], sig: &[u8]) -> Result<()> {
    let sig: &[u8; SIG_LEN] = sig.try_into().map_err(|_| Error::InvalidFormat)?;
    mid_setup::verify_reply(devpub, prehash, sig)
}

const fn hex65(h: &str) -> [u8; SHARE_LEN] {
    let b = h.as_bytes();
    let mut out = [0u8; SHARE_LEN];
    let mut i = 0;
    let mut j = 0;
    while i < SHARE_LEN {
        // skip the whitespace a line continuation leaves
        while b[j] == b' ' || b[j] == b'\n' {
            j += 1;
        }
        out[i] = (nibble(b[j]) << 4) | nibble(b[j + 1]);
        i += 1;
        j += 2;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("not a hex digit"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> std::vec::Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn s32(hex: &str) -> Scalar {
        scalar(&h(hex).try_into().unwrap()).unwrap()
    }

    /// The identity has no share encoding, whatever its projective
    /// coordinates are.
    #[test]
    fn a_collapsed_point_does_not_encode() {
        let g = ProjectivePoint::GENERATOR;
        for p in [ProjectivePoint::IDENTITY, g - g, g * -Scalar::ONE + g] {
            assert_eq!(encode(&p), Err(Error::Crypto));
        }
        let two = encode(&g.double()).unwrap();
        assert_eq!(point(&two), Ok((g + g).to_affine()));
    }

    /// The combs' points are the fixed points doubled 64 times and again, and
    /// a sum over quartered scalars is the sum over whole ones.
    #[test]
    fn quartered_scalars_are_whole_ones() {
        let g = ProjectivePoint::GENERATOR;
        for (p, high) in [(g, &G_COMB), (m(), &M_COMB), (n(), &N_COMB)] {
            let mut doubled = p;
            for bytes in high {
                doubled = (0..64).fold(doubled, |p, _| p.double());
                assert_eq!(doubled, ProjectivePoint::from(point(bytes).unwrap()));
            }
        }
        let mut s = s32("bb8e1bbcf3c48f62c08db243652ae55d3e5586053fca77102994f23ad95491b3");
        let two_64 = (0..64).fold(Scalar::ONE, |s, _| s.double());
        let two_128 = (0..128).fold(Scalar::ONE, |s, _| s.double());
        let mut scalars = std::vec![
            Scalar::ZERO,
            Scalar::ONE,
            -Scalar::ONE,
            two_128,
            two_128 - Scalar::ONE,
            two_128 * two_64 - Scalar::ONE,
            two_64,
        ];
        for _ in 0..12 {
            s = s * s + Scalar::ONE;
            scalars.push(s);
        }
        for (i, k) in scalars.iter().enumerate() {
            let l = &scalars[(5 * i + 3) % scalars.len()];
            for (q, high) in [(m(), &M_COMB), (n(), &N_COMB)] {
                let got = mul_add_fixed((&g, &G_COMB), k, (&q, high), l);
                assert_eq!(got, g * k + q * l, "{i}");
            }
        }
    }

    /// Two multiplications done together are the two done apart, also where
    /// a scalar is 0 or -1, where the points are equal or opposite, and where
    /// the sum is the identity.
    #[test]
    fn together_is_the_sum_of_apart() {
        let g = ProjectivePoint::GENERATOR;
        let mut points = std::vec![g, -g, m(), n(), g + m()];
        let mut scalars = std::vec![Scalar::ZERO, Scalar::ONE, -Scalar::ONE];
        let mut s = s32("bb8e1bbcf3c48f62c08db243652ae55d3e5586053fca77102994f23ad95491b3");
        for i in 0..6 {
            s = s * s + Scalar::ONE;
            scalars.push(s);
            points.push(points[i] * s);
        }
        for (i, p) in points.iter().enumerate() {
            for (j, q) in points.iter().enumerate() {
                for t in 0..scalars.len() {
                    let (k, l) = (scalars[t], scalars[(t + i + 2 * j) % scalars.len()]);
                    assert_eq!(mul_add(p, &k, q, &l), p * &k + q * &l, "{i} {j} {t}");
                }
            }
        }
        assert_eq!(mul_add(&g, &s, &g, &-s), ProjectivePoint::IDENTITY);
    }

    /// RFC 9383 Appendix C, the P256-SHA256-HKDF-SHA256-HMAC-SHA256 vector,
    /// through both roles' internals (its identities are "client" and
    /// "server"; the protocol's are empty).
    #[test]
    fn rfc_9383_vector() {
        let context = b"SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256 Test Vectors";
        let secrets = Secrets {
            w0: s32("bb8e1bbcf3c48f62c08db243652ae55d3e5586053fca77102994f23ad95491b3"),
            w1: s32("7e945f34d78785b8a3ef44d0df5a1a97d6b3b460409a345ca7830387a74b1dba"),
        };
        let x = s32("d1232c8e8693d02368976c174e2088851b8365d0d79a9eee709c6a05a2fad539");
        let y = s32("717a72348a182085109c8d3917d6c43d59b224dc6a7fc4f0483232fa6516d8b3");
        let verifier = Verifier::from_secrets(&secrets, &[0; 16], 1_000);

        let share_p = encode(&(ProjectivePoint::GENERATOR * x + m() * secrets.w0)).unwrap();
        let device = respond_inner(&verifier, context, b"client", b"server", &share_p, y).unwrap();
        let browser = prover_keys(
            context,
            b"client",
            b"server",
            &secrets,
            &x,
            &share_p,
            &device.share_v,
        )
        .unwrap();

        assert_eq!(
            browser.confirm_p[..],
            h("871ae3f7b78445e34438fb284504240239031c39d80ac23eb5ab9be5ad6db58a")[..]
        );
        assert_eq!(
            browser.confirm_v[..],
            h("ccd53c7c1fa37b64a462b40db8be101cedcf838950162902054e644b400f1680")[..]
        );
        assert_eq!(
            browser.shared[..],
            h("0c5f8ccd1413423a54f6c1fb26ff01534a87f893779c6e68666d772bfd91f3e7")[..]
        );
        assert_eq!(device.shared[..], browser.shared[..]);
        assert_eq!(
            device.confirm_v[..],
            h("9747bcc4f8fe9f63defee53ac9b07876d907d55047e6ff2def2e7529089d3e68")[..]
        );
        assert_eq!(
            mac(&browser.confirm_p, &device.share_v)[..],
            h("926cc713504b9b4d76c9162ded04b5493e89109f6d89462cd33adc46fda27527")[..]
        );
        assert_eq!(device.expect_p, mac(&browser.confirm_p, &device.share_v));
        assert_eq!(share_p[..3], h("04ef3b")[..]);
        assert_eq!(device.share_v[..3], h("04c0f6")[..]);
    }

    #[test]
    fn m_and_n_are_the_rfcs() {
        // the compressed forms RFC 9383 prints
        assert_eq!(
            point(&M_BYTES).unwrap().to_encoded_point(true).as_bytes(),
            &h("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f")[..]
        );
        assert_eq!(
            point(&N_BYTES).unwrap().to_encoded_point(true).as_bytes(),
            &h("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49")[..]
        );
    }

    #[test]
    fn points_that_are_refused() {
        let mut bad = M_BYTES;
        bad[64] ^= 1; // off the curve
        assert_eq!(point(&bad).err(), Some(Error::InvalidFormat));
        assert_eq!(point(&M_BYTES[..33]).err(), Some(Error::InvalidFormat)); // compressed length
        let mut compressed_tag = M_BYTES;
        compressed_tag[0] = 0x02;
        assert_eq!(point(&compressed_tag).err(), Some(Error::InvalidFormat));
        assert_eq!(point(&[0u8; SHARE_LEN]).err(), Some(Error::InvalidFormat));
    }
}
