//! The statistic and the regression rule of docs/design/netlab.md,
//! "Comparison and the regression rule".

use serde::{Deserialize, Serialize};

/// Bootstrap resamples per comparison.
const RESAMPLES: usize = 10_000;
/// The share of the baseline's median a difference must reach.
const RELATIVE_THRESHOLD: f64 = 0.02;
/// The completion-rate difference that counts: one percentage point.
const RATE_THRESHOLD: f64 = 0.01;

/// What a metric measures, which decides the threshold and the direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A time or a byte count: lower is better.
    Cost,
    /// The share of requests that completed: higher is better.
    Rate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Verdict {
    Win,
    Regression,
    NoDifference,
}

/// The difference between two sides on one metric.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Difference {
    pub(crate) baseline_median: f64,
    pub(crate) candidate_median: f64,
    /// Candidate median minus baseline median.
    pub(crate) change: f64,
    /// The 95% bootstrap interval of `change`.
    pub(crate) interval: [f64; 2],
    pub(crate) verdict: Verdict,
}

/// Compares two non-empty sets of runs.
pub(crate) fn compare(kind: Kind, baseline: &[f64], candidate: &[f64]) -> Difference {
    let baseline_median = median(&mut baseline.to_vec());
    let candidate_median = median(&mut candidate.to_vec());
    let change = candidate_median - baseline_median;
    let interval = bootstrap(baseline, candidate);
    let threshold = match kind {
        Kind::Cost => baseline_median.abs() * RELATIVE_THRESHOLD,
        Kind::Rate => RATE_THRESHOLD,
    };
    let excludes_zero = interval[0] > 0.0 || interval[1] < 0.0;
    // The tolerance keeps a difference of exactly the threshold, which binary
    // fractions may put a rounding error below it.
    let verdict = if !excludes_zero || change.abs() < threshold - 1e-12 {
        Verdict::NoDifference
    } else if (change < 0.0) == (kind == Kind::Cost) {
        Verdict::Win
    } else {
        Verdict::Regression
    };
    Difference {
        baseline_median,
        candidate_median,
        change,
        interval,
        verdict,
    }
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(f64::total_cmp);
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        f64::midpoint(values[middle - 1], values[middle])
    } else {
        values[middle]
    }
}

/// The 95% percentile-bootstrap interval of the difference of medians. The
/// generator is seeded alike every time, so a results file always yields the
/// same report.
fn bootstrap(baseline: &[f64], candidate: &[f64]) -> [f64; 2] {
    let mut state = 0;
    let mut resampled_median = |values: &[f64]| {
        let mut resample: Vec<f64> = (0..values.len())
            .map(|_| values[random_index(&mut state, values.len())])
            .collect();
        median(&mut resample)
    };
    let mut differences: Vec<f64> = (0..RESAMPLES)
        .map(|_| resampled_median(candidate) - resampled_median(baseline))
        .collect();
    differences.sort_by(f64::total_cmp);
    let tail = RESAMPLES / 40;
    [differences[tail], differences[RESAMPLES - 1 - tail]]
}

/// A `SplitMix64` step, scaled to an index below `len`.
fn random_index(state: &mut u64, len: usize) -> usize {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    let index = (u128::from(z) * len as u128) >> 64;
    usize::try_from(index).expect("an index below a slice's length")
}

#[cfg(test)]
mod tests {
    use super::{Kind, Verdict, compare, median};

    /// Ten runs spread by 1% around `centre`.
    fn runs(centre: f64) -> Vec<f64> {
        (0..10)
            .map(|run| centre * (1.0 + f64::from(run - 5) / 500.0))
            .collect()
    }

    #[test]
    fn median_averages_the_middle_pair() {
        assert!((median(&mut [3.0, 1.0, 2.0]) - 2.0).abs() < 1e-9);
        assert!((median(&mut [4.0, 1.0, 2.0, 3.0]) - 2.5).abs() < 1e-9);
    }

    #[test]
    fn a_clear_shift_is_a_win_or_a_regression_by_direction() {
        let verdict = |kind, a, b| compare(kind, &runs(a), &runs(b)).verdict;
        assert_eq!(verdict(Kind::Cost, 100.0, 90.0), Verdict::Win);
        assert_eq!(verdict(Kind::Cost, 100.0, 110.0), Verdict::Regression);
        assert_eq!(verdict(Kind::Rate, 0.5, 0.9), Verdict::Win);
        assert_eq!(verdict(Kind::Rate, 0.9, 0.5), Verdict::Regression);
    }

    #[test]
    fn a_shift_below_the_threshold_is_no_difference() {
        // The interval excludes zero, but the shift is 1%.
        let shifted = compare(Kind::Cost, &[100.0; 10], &[101.0; 10]);
        assert!(shifted.interval[0] > 0.0);
        assert_eq!(shifted.verdict, Verdict::NoDifference);
        let at_threshold = compare(Kind::Rate, &[1.0; 10], &[0.99; 10]);
        assert_eq!(at_threshold.verdict, Verdict::Regression);
    }

    #[test]
    fn a_shift_inside_the_spread_is_no_difference() {
        let baseline = [80.0, 120.0, 90.0, 110.0, 100.0, 85.0, 115.0, 95.0];
        let candidate = [84.0, 126.0, 94.0, 116.0, 105.0, 89.0, 121.0, 99.0];
        let result = compare(Kind::Cost, &baseline, &candidate);
        assert!(result.change > 2.0);
        assert!(result.interval[0] < 0.0 && result.interval[1] > 0.0);
        assert_eq!(result.verdict, Verdict::NoDifference);
    }

    #[test]
    fn the_same_runs_always_give_the_same_interval() {
        let once = compare(Kind::Cost, &runs(10.0), &runs(11.0));
        let again = compare(Kind::Cost, &runs(10.0), &runs(11.0));
        assert_eq!(
            once.interval.map(f64::to_bits),
            again.interval.map(f64::to_bits)
        );
    }
}
