//! Breathing (and, with caveats, heart rate) from the slow rhythm in Wi-Fi
//! channel state.
//!
//! A chest rising and falling changes a path length by a centimetre or so,
//! which at 2.4 GHz is a fraction of a wavelength -- enough to move the
//! amplitude and phase of some subcarriers by a few percent, periodically,
//! at the breathing rate. Nobody moving otherwise, that rhythm is the
//! strongest thing in the channel. This module finds it.
//!
//! # The pipeline
//!
//! 1. **Decimate.** A frame every 20 ms is far more than a rhythm at 0.2 to
//!    0.5 Hz needs. Blocks of `decim` frames are averaged per subcarrier
//!    into one sample, which is also an anti-alias filter. 50 Hz in, 10 Hz
//!    out, is the shape the ledger's captures suggest.
//! 2. **Window.** The last `N` decimated samples per subcarrier -- 200 at
//!    10 Hz is twenty seconds, four periods of the slowest breath.
//! 3. **Autocorrelate**, per subcarrier, over the band's lag range only:
//!    breathing at 0.15–0.55 Hz is a period of 1.8–6.7 s, lags 18–67 at
//!    10 Hz -- and from lag 2 upward, for the reason in step 4.
//!    Each subcarrier's autocorrelation is normalised by its own energy and
//!    corrected for the shrinking overlap, then they are **summed** -- the
//!    rhythm adds across subcarriers while their noise does not.
//! 4. **Pick the FIRST significant peak, scanning up from lag 2**, refine it
//!    with a parabola through its neighbours, and read a rate off it. The
//!    first, not the highest, and from below the band, not from its edge:
//!    a rhythm's autocorrelation peaks at every multiple of its period, so
//!    a heartbeat at 1.2 Hz has a perfect peak at 2.5 s -- inside the
//!    breathing band -- and would be read as 24 breaths a minute. Scanning
//!    from lag 2 finds its true period first, below the band, and the
//!    estimate is reported and **flagged** rather than accepted. The
//!    peak's height is the confidence: a subcarrier whose signal repeats
//!    exactly one period later has an autocorrelation of 1 there, noise ~0.
//!    An estimate is accepted only strictly inside its band; on an edge
//!    the rhythm is beyond it.
//!
//! Everything is integer. The two inner products are
//! [`rusty_esp_dsp::sample::dot_i16`] and `sum_sq_i16`, which are the
//! house's vectorised kernels on the S3 and plain loops on a RISC-V part.
//!
//! # Feed it normalised features, and know what that means
//!
//! [`super::csi::Features::normalised`] cancels a common gain, which is
//! what W1b found the amplitude detector's false presence to be. Breathing
//! survives normalisation because it is not common-mode: a changing path
//! is frequency-selective, so different subcarriers move by different
//! amounts and in different directions. A modulation that hit every
//! subcarrier identically would be normalised away -- and would not be a
//! body. The estimator takes either; the ledger's numbers are on
//! normalised features.
//!
//! # Heart rate, honestly
//!
//! The same machinery with a 0.7–2.0 Hz band and a faster sample rate. The
//! signal is ten times smaller than breathing and one link at 20 MHz has
//! little to resolve it with; RuView reports it from the same hardware, and
//! it is offered here as a band to try, **not** as a measurement to trust
//! without a reference count beside it. [`VitalsConfig::heart`] says so in
//! its name and its docs.
//!
//! # What the numbers are, and are not
//!
//! Derived and checked against synthetic captures with known rates and an
//! independent float replica (`tools/csi_vitals_oracle.py`), and held to
//! one property on the real captures the ledger names: **an empty room must
//! not grow a breathing rate.** No accuracy against a person is claimed; the
//! Cuenca dataset has no vitals labels, and a recording of our own with a
//! reference count is the plan's hardware step.

use rusty_esp_core::Micros;
use rusty_esp_dsp::sample::{dot_i16, sum_sq_i16};

use super::csi::{Features, MAX_SUBCARRIERS};

/// A frequency band, in millihertz, so a configuration is integers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Band {
    /// Lowest rate of interest.
    pub lo_mhz: u32,
    /// Highest rate of interest.
    pub hi_mhz: u32,
}

impl Band {
    /// Breathing: 9 to 30 per minute -- resting adults and sleep. Not lower:
    /// the slowest breath must fit three times in the window, and a 20 s
    /// window at 9 per minute holds exactly three.
    pub const BREATHING: Band = Band {
        lo_mhz: 150,
        hi_mhz: 550,
    };
    /// Heart: 42 to 132 per minute.
    ///
    /// Both bands reach a little past the rates they are for, because an
    /// estimate is accepted only strictly inside its band: a peak sitting on
    /// an edge means the rhythm is beyond it, not on it.
    pub const HEART: Band = Band {
        lo_mhz: 700,
        hi_mhz: 2200,
    };

    /// The lag range (inclusive) this band covers at `rate_hz` samples per
    /// second: a period of `1/hi` to `1/lo` seconds.
    #[must_use]
    pub const fn lags(self, rate_hz: u32) -> (usize, usize) {
        // period in samples = rate / f = rate * 1000 / f_mhz; the shortest
        // period is the highest rate, rounded in, the longest rounded out.
        let lo = (rate_hz * 1000) / self.hi_mhz;
        let hi = (rate_hz * 1000).div_ceil(self.lo_mhz);
        (if lo < 2 { 2 } else { lo as usize }, hi as usize)
    }
}

/// How to estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VitalsConfig {
    /// Frames averaged into one sample. `1` means no decimation.
    pub decim: u16,
    /// The decimated sample rate, Hz. The caller knows the frame rate and
    /// chose `decim`; this is `frame_rate / decim`, stated rather than
    /// measured, because the frames' own timestamps are the transport's
    /// business and a wrong rate here reads as a wrong BPM, not a crash.
    pub rate_hz: u32,
    /// The band to search.
    pub band: Band,
    /// Samples between estimates. Ten at 10 Hz is once a second.
    pub update_every: u16,
    /// The confidence (permille) at or above which an estimate is
    /// `accepted`. Below it the rate is still reported, flagged.
    pub accept_permille: u16,
    /// Samples of centred moving average to subtract before analysis, or 0.
    ///
    /// A high-pass, for the heart band: breathing is a few percent of the
    /// amplitude and a heartbeat a fraction of one, so over the heart's
    /// short lags the autocorrelation is the breath's slow curve with the
    /// heartbeat as a ripple on it, and the peak sits at the band's edge.
    /// Subtracting a one-second moving average cuts 0.2 Hz by about 24 dB
    /// and passes 1.2 Hz nearly whole. Breathing needs none.
    pub highpass: u16,
}

impl VitalsConfig {
    /// Breathing from `frame_hz` frames per second, decimated to 10 Hz,
    /// an estimate every second.
    ///
    /// `frame_hz` must be a multiple of 10; the ledger's captures are 50.
    #[must_use]
    pub const fn breathing(frame_hz: u32) -> Self {
        VitalsConfig {
            decim: (frame_hz / 10) as u16,
            rate_hz: 10,
            band: Band::BREATHING,
            update_every: 10,
            accept_permille: 400,
            highpass: 0,
        }
    }

    /// Heart rate from `frame_hz` frames per second, decimated to 25 Hz,
    /// an estimate every second. **A band to try, not a number to trust**
    /// without a reference beside it; see the module note.
    ///
    /// `frame_hz` must be a multiple of 25.
    #[must_use]
    pub const fn heart(frame_hz: u32) -> Self {
        VitalsConfig {
            decim: (frame_hz / 25) as u16,
            rate_hz: 25,
            band: Band::HEART,
            update_every: 25,
            accept_permille: 400,
            highpass: 25,
        }
    }
}

/// One estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vitals {
    /// The rate, in tenths of a cycle per minute (`152` is 15.2 BPM).
    pub bpm_x10: u16,
    /// The peak of the summed, normalised autocorrelation, permille: how
    /// much of the window repeats one period later. `0` when nothing does.
    pub confidence: u16,
    /// The refined lag the rate was read from, in sixteenths of a sample.
    pub lag_x16: u32,
    /// `confidence >= accept_permille` AND the rhythm sits strictly inside
    /// the band. A rhythm faster than the band -- a heartbeat seen through
    /// the breathing band, a walker's gait -- is reported here with the
    /// rate it actually has and `accepted` false.
    pub accepted: bool,
    /// When the window ended.
    pub at: Micros,
}

/// The estimator: a window of `N` decimated samples per subcarrier.
///
/// `N` decimated samples at [`VitalsConfig::rate_hz`] is the observation
/// window: 200 at 10 Hz is twenty seconds. The ring is `N × 64 × 2` bytes
/// -- 25.6 KiB at `N = 200` -- which is the cost of watching twenty seconds
/// of fifty-six subcarriers; a device that watches fewer may pass a layout
/// with fewer.
pub struct VitalsEstimator<const N: usize> {
    config: VitalsConfig,
    /// Decimated samples, one row per sample, in ring order.
    ring: [[i16; MAX_SUBCARRIERS]; N],
    /// The block being averaged into the next sample.
    acc: [i32; MAX_SUBCARRIERS],
    acc_n: u16,
    count: u8,
    filled: usize,
    next: usize,
    since_update: u16,
    last: Option<Vitals>,
}

impl<const N: usize> core::fmt::Debug for VitalsEstimator<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VitalsEstimator")
            .field("window", &N)
            .field("filled", &self.filled)
            .field("last", &self.last)
            .finish_non_exhaustive()
    }
}

impl<const N: usize> VitalsEstimator<N> {
    /// A window of `N` samples at `config.rate_hz`.
    #[must_use]
    pub const fn new(config: VitalsConfig) -> Self {
        VitalsEstimator {
            config,
            ring: [[0; MAX_SUBCARRIERS]; N],
            acc: [0; MAX_SUBCARRIERS],
            acc_n: 0,
            count: 0,
            filled: 0,
            next: 0,
            since_update: 0,
            last: None,
        }
    }

    /// The configuration in use.
    #[must_use]
    pub const fn config(&self) -> &VitalsConfig {
        &self.config
    }

    /// The most recent estimate, if the window has produced one.
    #[must_use]
    pub const fn last(&self) -> Option<Vitals> {
        self.last
    }

    /// True once the window holds `N` samples.
    #[must_use]
    pub const fn warm(&self) -> bool {
        self.filled >= N
    }

    /// Forget the window (a channel change, a layout change).
    pub fn reset(&mut self) {
        self.filled = 0;
        self.next = 0;
        // the frames of a sample not yet whole belong to the old window too
        self.acc = [0; MAX_SUBCARRIERS];
        self.acc_n = 0;
        self.count = 0;
        self.since_update = 0;
        self.last = None;
    }

    /// Feed one frame's features; an estimate comes back every
    /// `update_every` decimated samples once the window is full.
    ///
    /// The amplitudes are averaged over `decim` frames into one sample. A
    /// frame with a different subcarrier count resets the window, as the
    /// presence detectors do.
    pub fn push(&mut self, features: &Features, now: Micros) -> Option<Vitals> {
        let n = usize::from(features.count).min(MAX_SUBCARRIERS);
        if n == 0 {
            return None;
        }
        if self.count != 0 && features.count != self.count {
            self.reset();
        }
        self.count = features.count;
        for (a, &v) in self.acc[..n].iter_mut().zip(&features.amplitude[..n]) {
            *a += i32::from(v);
        }
        self.acc_n += 1;
        if self.acc_n < self.config.decim.max(1) {
            return None;
        }
        // One decimated sample: the block mean, which fits i16 because every
        // amplitude does (≤ 4 096 normalised, ≤ 724 raw).
        let d = i32::from(self.acc_n);
        let slot = &mut self.ring[self.next];
        for (s, a) in slot[..n].iter_mut().zip(self.acc[..n].iter_mut()) {
            *s = (*a / d) as i16;
            *a = 0;
        }
        self.acc_n = 0;
        self.next = (self.next + 1) % N;
        if self.filled < N {
            self.filled += 1;
        }
        self.since_update += 1;
        if self.filled < N || self.since_update < self.config.update_every.max(1) {
            return None;
        }
        self.since_update = 0;
        let v = self.estimate(now);
        self.last = Some(v);
        Some(v)
    }

    /// The estimate over the current window.
    fn estimate(&self, now: Micros) -> Vitals {
        let n_sc = usize::from(self.count).min(MAX_SUBCARRIERS);
        let (lo, hi) = self.config.band.lags(self.config.rate_hz);
        let hi = hi.min(N.saturating_sub(2));
        let empty = Vitals {
            bpm_x10: 0,
            confidence: 0,
            lag_x16: 0,
            accepted: false,
            at: now,
        };
        if lo >= hi || n_sc == 0 {
            return empty;
        }
        // The summed normalised autocorrelation from lag 1 to one past the
        // band, one permille value per lag: the scan starts at 2 (see the
        // module note) and the parabola wants a neighbour each side.
        let lo_ext = 1;
        let hi_ext = (hi + 1).min(N - 1);
        let mut summed = [0i32; MAX_LAGS];
        let width = hi_ext - lo_ext + 1;
        if width > MAX_LAGS {
            return empty;
        }
        let mut used = 0u32;
        let mut x = [0i16; N];
        // In time order the ring is two runs: from the oldest sample to the
        // end, then from the start. Walking them needs no `% N` per sample.
        let (newer, older) = self.ring.split_at(self.next.min(N));
        for sc in 0..n_sc {
            // The subcarrier's series in time order, mean removed. The mean
            // is the thing normalised features hold near 1 024 and a body
            // does not move; what is left is the rhythm and the noise.
            let (first, then) = x.split_at_mut(older.len());
            let mut sum = 0i32;
            for (run, rows) in [(first, older), (then, newer)] {
                for (slot, row) in run.iter_mut().zip(rows) {
                    *slot = row[sc];
                    sum = sum.wrapping_add(i32::from(row[sc]));
                }
            }
            // 65 535 samples of an i16 fit an i32; no window is near that
            let mean = if N <= 65_535 {
                sum / N as i32
            } else {
                (x.iter().map(|&v| i64::from(v)).sum::<i64>() / N as i64) as i32
            };
            for slot in &mut x {
                let v = i32::from(*slot) - mean;
                *slot = v.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
            }
            if self.config.highpass > 1 {
                highpass(&mut x, usize::from(self.config.highpass));
            }
            let energy = sum_sq_i16(&x);
            if energy <= 0 {
                continue;
            }
            used += 1;
            // Cauchy-Schwarz: at every lag, and after every term, the sum of
            // products is at most the energy. So an energy that fits an i32
            // says an i32 accumulator is exact, for all the lags at once. It
            // does for every rhythm on a normalised frame (an rms deviation
            // under 3 276 at N = 200, where the level itself is 1 024).
            let narrow = energy <= i64::from(i32::MAX);
            let rho = Rho::<N>::new(energy);
            let mut lag = lo_ext;
            while lag <= hi_ext {
                if narrow && hi_ext - lag >= 3 {
                    for (j, r) in (lag..).zip(four_dots_narrow(&x, lag)) {
                        summed[j - lo_ext] += rho.permille(i64::from(r), j);
                    }
                    lag += 4;
                    continue;
                }
                // r[lag], corrected for the shrinking overlap so a long lag
                // is not penalised for having fewer terms: r · N / (N − lag).
                let r = if narrow {
                    i64::from(dot_narrow(&x[..N - lag], &x[lag..]))
                } else {
                    dot_i16(&x[..N - lag], &x[lag..])
                };
                summed[lag - lo_ext] += rho.permille(r, lag);
                lag += 1;
            }
        }
        if used == 0 {
            return empty;
        }
        // The FIRST significant peak from lag 2 up to the band's top, not
        // the highest. A rhythm's autocorrelation peaks at its period and
        // at every multiple of it, and the overlap correction favours the
        // longer lag slightly, so the highest peak can be a sub-harmonic (a
        // 12 per minute breath read as 6 -- the float replica made exactly
        // that mistake before this rule) and a peak inside the band can be
        // a harmonic of a faster rhythm below it (a heartbeat read as 24
        // breaths). Scan upward from 2 and take the first local maximum
        // within 15 % of the highest.
        let mut global = i32::MIN;
        for lag in 2..=hi {
            global = global.max(summed[lag - lo_ext]);
        }
        let floor = if global > 0 {
            global - global * 15 / 100
        } else {
            global
        };
        let mut best = lo;
        let mut best_v = i32::MIN;
        for lag in 2..=hi {
            let i = lag - lo_ext;
            let v = summed[i];
            if v >= floor && v >= summed[i - 1] && v >= summed[i + 1] {
                best = lag;
                best_v = v;
                break;
            }
        }
        if best_v == i32::MIN {
            // No local maximum reached the floor (a monotone curve): the
            // highest value, which will sit on an edge and not be accepted.
            for lag in 2..=hi {
                let v = summed[lag - lo_ext];
                if v > best_v {
                    best_v = v;
                    best = lag;
                }
            }
        }
        let confidence = (best_v / used as i32).clamp(0, 1000) as u16;
        let inside = best > lo && best < hi;
        // Parabolic refinement through the neighbours, in sixteenths.
        let (a, b, c) = (
            summed[best - 1 - lo_ext],
            summed[best - lo_ext],
            summed[best + 1 - lo_ext],
        );
        let denom = a - 2 * b + c;
        let delta_x16 = if denom < 0 {
            // vertex offset = (a − c) / (2 · (a − 2b + c)), in [−0.5, 0.5]
            ((a - c) * 8 / denom).clamp(-8, 8)
        } else {
            0
        };
        let lag_x16 = (best as i32 * 16 + delta_x16).max(16) as u32;
        // BPM × 10 = 600 · rate / lag = 600 · rate · 16 / lag_x16.
        let bpm_x10 =
            ((9600 * self.config.rate_hz + lag_x16 / 2) / lag_x16).min(u32::from(u16::MAX)) as u16;
        Vitals {
            bpm_x10,
            confidence,
            lag_x16,
            accepted: inside && confidence >= self.config.accept_permille,
            at: now,
        }
    }
}

/// `r · 1000 · N / ((N − lag) · energy)`, clamped to ±2 000: a lag's sum of
/// products as permille of the series' own energy, corrected for the overlap.
///
/// Numerator and denominator are both past `u32`, and a 64-bit division is a
/// library call on a 32-bit core, once per lag per subcarrier. But
/// `|r| ≤ energy`, so the quotient is at most `1000 · N / (N − lag)`: thirteen
/// bits at the shortest overlap taken here, which the leading bits of both
/// sides give to within one. A remainder taken in full then settles it, so the value is exact.
struct Rho<const N: usize> {
    energy: i64,
    /// The shift that brings `N · energy` under 2^20; `None` when the energy
    /// is not a u32 and everything is left to the long division.
    shift: Option<u32>,
}

impl<const N: usize> Rho<N> {
    fn new(energy: i64) -> Self {
        let shift = u32::try_from(energy).ok().filter(|_| N <= 4_000).map(|e| {
            let whole = N as u64 * u64::from(e);
            (64 - whole.leading_zeros()).saturating_sub(20)
        });
        Rho { energy, shift }
    }

    fn permille(&self, r: i64, lag: usize) -> i32 {
        let left = N - lag;
        // An overlap under an eighth of the window would leave the leading
        // bits of its denominator too few.
        match self.shift {
            Some(s) if left * 8 >= N => {
                // |r| ≤ energy < 2^32, and N ≤ 4 000 holds 1000 · N to 2^22
                let num = u64::from(r.unsigned_abs() as u32) * u64::from(1000 * N as u32);
                let den = left as u64 * u64::from(self.energy as u32);
                // `N · energy >> s` is under 2^20, so `num >> s` is under
                // 1000 · 2^20 and both are u32s.
                let mut q = (num >> s) as u32 / (den >> s) as u32;
                let rem = num.wrapping_sub(u64::from(q) * den) as i64;
                if rem < 0 {
                    q -= 1;
                } else if rem as u64 >= den {
                    q += 1;
                }
                let q = q.min(2000) as i32;
                if r < 0 { -q } else { q }
            }
            _ => self.long(r, lag),
        }
    }

    fn long(&self, r: i64, lag: usize) -> i32 {
        let rho = r * 1000 * N as i64 / ((N - lag) as i64 * self.energy);
        rho.clamp(-2000, 2000) as i32
    }
}

/// `Σ a[i] · b[i]` where the caller knows `Σ a² ≤ i32::MAX` and the same of
/// `b`: exact, without the carry a 64-bit accumulator costs a 32-bit core at
/// every term.
fn dot_narrow(a: &[i16], b: &[i16]) -> i32 {
    let (mut a, mut b) = (a.chunks_exact(4), b.chunks_exact(4));
    let mut r = 0i32;
    for (x, y) in a.by_ref().zip(b.by_ref()) {
        r += i32::from(x[0]) * i32::from(y[0]);
        r += i32::from(x[1]) * i32::from(y[1]);
        r += i32::from(x[2]) * i32::from(y[2]);
        r += i32::from(x[3]) * i32::from(y[3]);
    }
    for (&x, &y) in a.remainder().iter().zip(b.remainder()) {
        r += i32::from(x) * i32::from(y);
    }
    r
}

/// [`dot_narrow`] of `x` with itself at the lags `lag .. lag + 4`, on the same
/// terms; `lag + 3 < x.len()`.
///
/// A sum of its own loads every sample twice for each lag. Neighbouring lags
/// want the same ones: a sample is loaded once here for four lags, and so is
/// its partner, which the next lag needs a step later. Each lag's products
/// are still added oldest first, so each running sum stays under the energy.
fn four_dots_narrow(x: &[i16], lag: usize) -> [i32; 4] {
    let n = x.len() - lag - 3;
    let late = &x[lag..];
    let (mut r0, mut r1, mut r2, mut r3) = (0i32, 0i32, 0i32, 0i32);
    // the partners at hand: of the next sample, at the first three lags
    let (mut y0, mut y1, mut y2) = (i32::from(late[0]), i32::from(late[1]), i32::from(late[2]));
    let (mut a, mut b) = (&x[..n], &late[3..]);
    while let (Some((p, a_rest)), Some((q, b_rest))) =
        (a.split_first_chunk::<4>(), b.split_first_chunk::<4>())
    {
        let (v, y3) = (i32::from(p[0]), i32::from(q[0]));
        r0 += v * y0;
        r1 += v * y1;
        r2 += v * y2;
        r3 += v * y3;
        let (v, y4) = (i32::from(p[1]), i32::from(q[1]));
        r0 += v * y1;
        r1 += v * y2;
        r2 += v * y3;
        r3 += v * y4;
        let (v, y5) = (i32::from(p[2]), i32::from(q[2]));
        r0 += v * y2;
        r1 += v * y3;
        r2 += v * y4;
        r3 += v * y5;
        let (v, y6) = (i32::from(p[3]), i32::from(q[3]));
        r0 += v * y3;
        r1 += v * y4;
        r2 += v * y5;
        r3 += v * y6;
        (y0, y1, y2) = (y4, y5, y6);
        (a, b) = (a_rest, b_rest);
    }
    for (&v, &y3) in a.iter().zip(b) {
        let (v, y3) = (i32::from(v), i32::from(y3));
        r0 += v * y0;
        r1 += v * y1;
        r2 += v * y2;
        r3 += v * y3;
        (y0, y1, y2) = (y1, y2, y3);
    }
    // the shorter lags overlap by up to three samples more
    let (v0, v1, v2) = (i32::from(x[n]), i32::from(x[n + 1]), i32::from(x[n + 2]));
    r0 += v0 * y0;
    r0 += v1 * y1;
    r0 += v2 * y2;
    r1 += v0 * y1;
    r1 += v1 * y2;
    r2 += v0 * y2;
    [r0, r1, r2, r3]
}

/// Subtract a centred moving average of `m` samples from `x`, in place.
///
/// The edges use the average over what is inside the series. `m` even is
/// treated as `m − 1`, so the window is symmetric.
fn highpass<const N: usize>(x: &mut [i16; N], m: usize) {
    let half = (m.min(N) / 2).max(1);
    let mut y = [0i16; N];
    // A running sum over [i − half, i + half] ∩ [0, N).
    let mut sum: i32 = 0;
    let mut lo = 0usize;
    let mut hi = 0usize; // exclusive
    for i in 0..N {
        let want_lo = i.saturating_sub(half);
        let want_hi = (i + half + 1).min(N);
        while hi < want_hi {
            sum += i32::from(x[hi]);
            hi += 1;
        }
        while lo < want_lo {
            sum -= i32::from(x[lo]);
            lo += 1;
        }
        let avg = sum / (hi - lo) as i32;
        y[i] = (i32::from(x[i]) - avg).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
    }
    *x = y;
}

/// Room for the widest band this module defines and then some: breathing
/// at 10 Hz is lags 20..=67, heart at 25 Hz is 12..=36, plus a neighbour
/// each side. 128 `i32`s of stack. A band wider than this is refused with
/// an empty estimate rather than a truncated one.
const MAX_LAGS: usize = 128;

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    /// The short division is the long one for every sum a series can have.
    #[test]
    fn a_short_rho_is_the_long_one() {
        fn check<const N: usize>(seed: u64) {
            let mut s = seed;
            let mut next = || {
                s = s
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                s >> 16
            };
            for round in 0..60_000u64 {
                let energy = match round % 8 {
                    0 => 1 + next() % 40,
                    1 => u64::from(u32::MAX) - next() % 40,
                    2 => 1 << (round / 8 % 34),
                    _ => 1 + (next() >> (16 + next() % 32)),
                };
                let rho = Rho::<N>::new(energy as i64);
                let lag = (next() % N as u64) as usize;
                let left = (N - lag) as i64;
                // any |r| ≤ energy, and the ones where the quotient turns over
                let k = (next() % 2_002) as i64;
                let turn = k * left * energy as i64 / (1000 * N as i64);
                for r in [
                    (next() % (energy + 1)) as i64,
                    energy as i64,
                    0,
                    turn,
                    turn + 1,
                    turn - 1,
                ] {
                    let r = r.min(energy as i64);
                    for r in [r, -r] {
                        assert_eq!(
                            rho.permille(r, lag),
                            rho.long(r, lag),
                            "N={N} energy={energy} lag={lag} r={r}"
                        );
                    }
                }
            }
        }
        check::<2>(1);
        check::<30>(2);
        check::<200>(3);
        check::<250>(4);
        check::<4000>(5);
    }

    /// The narrow sum is the wide one wherever its caller may use it, up to
    /// the bound itself.
    #[test]
    fn the_narrow_dot_is_the_wide_one_under_the_energy_bound() {
        let mut s = 3u32;
        let mut next = || {
            s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (s >> 16) as i16
        };
        let mut used = 0;
        for round in 0..4_000usize {
            let n = 1 + round % 251;
            let shift = round % 15;
            let mut x: Vec<i16> = (0..n).map(|_| next() >> shift).collect();
            if round % 9 == 0 {
                x.fill(if round % 2 == 0 { i16::MIN } else { 46 });
            }
            if sum_sq_i16(&x) > i64::from(i32::MAX) {
                continue;
            }
            used += 1;
            for lag in [0, 1, 2, 3, n / 2, n - 1] {
                let (a, b) = (&x[..n - lag.min(n)], &x[lag.min(n)..]);
                assert_eq!(
                    i64::from(dot_narrow(a, b)),
                    dot_i16(a, b),
                    "n={n} lag={lag}"
                );
            }
        }
        assert!(used > 1_000, "{used} series were in range");
        // four lags at once are the four alone, for every length and lag
        for n in 4..=40usize {
            let x: Vec<i16> = (0..n).map(|_| next() >> 3).collect();
            for lag in 1..=n - 4 {
                let four = four_dots_narrow(&x, lag);
                for (l, r) in (lag..).zip(four) {
                    assert_eq!(i64::from(r), dot_i16(&x[..n - l], &x[l..]), "n={n} lag={l}");
                }
            }
        }
        for lag in [1, 2, 60, 96, 199, 246] {
            let x: Vec<i16> = (0..250).map(|_| next() >> 4).collect();
            for (l, r) in (lag..).zip(four_dots_narrow(&x, lag)) {
                assert_eq!(i64::from(r), dot_i16(&x[..250 - l], &x[l..]), "lag={l}");
            }
        }
        // the most a series can hold: 32 767² + 32 767² < 2^31
        assert_eq!(
            dot_narrow(&[i16::MAX; 2], &[i16::MAX; 2]),
            2 * 32_767 * 32_767
        );
    }

    /// A frame of normalised-scale amplitudes: each subcarrier its own
    /// static level near 1 024, modulated by a rhythm with its own depth
    /// and sign -- a changing path is frequency-selective -- plus noise.
    fn frame(t: f64, rhythms: &[(f64, f64)], noise: f64, seed: &mut u32) -> Features {
        let mut f = Features {
            amplitude: [0; MAX_SUBCARRIERS],
            count: 56,
            mean: 0,
            variance: 0,
        };
        let mut sum = 0u32;
        for (k, amp) in f.amplitude[..56].iter_mut().enumerate() {
            let base = 900.0 + ((k * 37) % 250) as f64;
            let mut v = base;
            for (i, &(hz, depth)) in rhythms.iter().enumerate() {
                let sign = if (k + i) % 3 == 0 { -1.0 } else { 1.0 };
                let d = depth * (0.5 + ((k * 11 + i * 5) % 10) as f64 / 10.0);
                v *= 1.0 + sign * d * (core::f64::consts::TAU * hz * t + k as f64 * 0.7).sin();
            }
            // xorshift noise, uniform in [-noise, noise]
            *seed ^= *seed << 13;
            *seed ^= *seed >> 17;
            *seed ^= *seed << 5;
            let u = (*seed as f64 / u32::MAX as f64) * 2.0 - 1.0;
            v += u * noise;
            let a = v.round().max(0.0) as u16;
            *amp = a;
            sum += u32::from(a);
        }
        f.mean = (sum / 56) as u16;
        f
    }

    fn run(hz: f64, depth: f64, noise: f64, seconds: f64, cfg: VitalsConfig) -> Vec<Vitals> {
        let mut est = VitalsEstimator::<200>::new(cfg);
        let mut seed = 0x1234_5678u32;
        let mut out = Vec::new();
        let frames = (seconds * 50.0) as usize;
        for n in 0..frames {
            let t = n as f64 / 50.0;
            let f = frame(t, &[(hz, depth)], noise, &mut seed);
            if let Some(v) = est.push(&f, Micros(n as u64 * 20_000)) {
                out.push(v);
            }
        }
        out
    }

    #[test]
    fn the_bands_map_to_the_right_lags() {
        assert_eq!(Band::BREATHING.lags(10), (18, 67));
        assert_eq!(Band::HEART.lags(25), (11, 36));
        assert_eq!(VitalsConfig::breathing(50).decim, 5);
        assert_eq!(VitalsConfig::heart(50).decim, 2);
    }

    #[test]
    fn a_clean_breath_at_15_bpm_is_read_to_a_tenth() {
        let out = run(0.25, 0.03, 0.0, 40.0, VitalsConfig::breathing(50));
        assert!(
            !out.is_empty(),
            "the window fills at 20 s and reports every second"
        );
        let last = out.last().unwrap();
        assert!((i32::from(last.bpm_x10) - 150).abs() <= 3, "{last:?}");
        assert!(last.confidence > 900, "{last:?}");
        assert!(last.accepted);
    }

    #[test]
    fn a_noisy_breath_at_12_bpm_is_still_read() {
        // 3 % modulation under noise of ±20 on a level near 1 024 (2 %).
        let out = run(0.2, 0.03, 20.0, 40.0, VitalsConfig::breathing(50));
        let last = out.last().unwrap();
        assert!((i32::from(last.bpm_x10) - 120).abs() <= 8, "{last:?}");
        assert!(last.accepted, "{last:?}");
    }

    #[test]
    fn noise_alone_is_not_a_breath() {
        let out = run(0.25, 0.0, 20.0, 40.0, VitalsConfig::breathing(50));
        let last = out.last().unwrap();
        assert!(!last.accepted, "noise read as breathing: {last:?}");
        assert!(last.confidence < 300, "{last:?}");
    }

    #[test]
    fn a_rate_outside_the_band_is_not_reported_as_inside_it() {
        // 1.2 Hz (72 per minute) through the BREATHING band. Its
        // autocorrelation has a perfect peak at 2.5 s -- three periods --
        // which is inside the band, and a global-max or in-band-only rule
        // read it as 24 breaths a minute at 99 % confidence. Scanning from
        // lag 2 finds the true period first and flags the estimate.
        let out = run(1.2, 0.03, 5.0, 40.0, VitalsConfig::breathing(50));
        let last = out.last().unwrap();
        assert!(!last.accepted, "a heartbeat accepted as a breath: {last:?}");
        // and the rate it reports is the rhythm's own
        assert!((i32::from(last.bpm_x10) - 720).abs() <= 40, "{last:?}");
    }

    #[test]
    fn heart_at_72_bpm_is_read_from_the_heart_band_on_a_clean_signal() {
        let out = run(1.2, 0.006, 0.0, 40.0, VitalsConfig::heart(50));
        let last = out.last().unwrap();
        assert!((i32::from(last.bpm_x10) - 720).abs() <= 15, "{last:?}");
        assert!(last.accepted, "{last:?}");
    }

    /// A sample is the mean of `decim` frames. The frames of one a reset
    /// interrupts belong to the old window: they are not in the new one's
    /// first sample, whoever asked for the reset.
    #[test]
    fn a_reset_mid_sample_leaves_nothing_behind() {
        let cfg = VitalsConfig::breathing(50);
        let series = |est: &mut VitalsEstimator<200>| {
            let mut seed = 7u32;
            (0..1_100u64)
                .filter_map(|n| {
                    let mut f = frame(n as f64 / 50.0, &[(0.25, 0.03)], 4.0, &mut seed);
                    f.count = 52;
                    est.push(&f, Micros(n * 20_000))
                })
                .collect::<Vec<_>>()
        };
        let fresh = series(&mut VitalsEstimator::new(cfg));
        assert!(!fresh.is_empty());
        for asked in [true, false] {
            let mut est = VitalsEstimator::<200>::new(cfg);
            let mut seed = 1u32;
            for n in 0..3 {
                est.push(&frame(0.0, &[], 0.0, &mut seed), Micros(n));
            }
            if asked {
                est.reset();
            }
            assert_eq!(series(&mut est), fresh, "reset() called: {asked}");
        }
    }

    #[test]
    fn a_count_change_resets_the_window() {
        let cfg = VitalsConfig::breathing(50);
        let mut est = VitalsEstimator::<200>::new(cfg);
        let mut seed = 1u32;
        for n in 0..1100 {
            est.push(
                &frame(n as f64 / 50.0, &[(0.25, 0.03)], 0.0, &mut seed),
                Micros(n),
            );
        }
        assert!(est.warm());
        let mut short = frame(0.0, &[], 0.0, &mut seed);
        short.count = 52;
        est.push(&short, Micros(2000));
        assert!(!est.warm());
        assert!(est.last().is_none());
    }
}
