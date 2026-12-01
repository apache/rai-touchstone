"""Statistics for evaluation results: intervals, paired comparisons, noise.

Vendored from trashpanda (src/trashpanda/bench/stats.py; only this note added) so both
harnesses compute intervals and verdicts the same way. Edit both together.

Standard library only, so the same file can be shared with other harnesses
(Touchstone vendors it unchanged). Every function takes plain lists.

The methods follow the evaluation literature:

* Standard errors and 95% intervals on every score; errors clustered when
  items come in related groups (Miller 2024, "Adding Error Bars to Evals").
* Model comparisons on per-item paired differences, not on two separate
  averages (Miller 2024, recommendation 4).
* Cluster bootstrap for ratio metrics such as bits per byte.
* Signal-to-noise ratio of a benchmark from the spread between models and the
  checkpoint-to-checkpoint wobble of one model (Heineman et al. 2025).
* pass@k (Chen et al. 2021) and pass^k (Yao et al. 2024) from n trials.
* Prediction-powered inference for a mean when a model judge labels many items
  and people label a few (Angelopoulos et al. 2023).
* Cohen's kappa for judge-versus-human agreement.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass
import math
import random
from typing import Callable, Hashable, Iterable, Sequence

Z95 = 1.959963984540054


@dataclass(frozen=True)
class Estimate:
    """A score with its uncertainty. ``ci`` is a 95% interval."""

    value: float
    se: float | None
    ci: tuple[float, float] | None
    n: int
    clusters: int | None = None
    method: str = "clt"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["ci"] = list(self.ci) if self.ci is not None else None
        return data

    def __str__(self) -> str:  # "0.523 (0.501–0.545, n=2000)"
        if self.ci is None:
            return f"{self.value:.4g} (n={self.n})"
        return f"{self.value:.4g} ({self.ci[0]:.4g}–{self.ci[1]:.4g}, n={self.n})"


def _mean(values: Sequence[float]) -> float:
    return sum(values) / len(values)


def mean_estimate(values: Sequence[float], clusters: Sequence[Hashable] | None = None) -> Estimate:
    """Mean with a CLT standard error, clustered when ``clusters`` is given.

    The clustered form is the sandwich estimator
    SE^2 = G/(G-1) * sum_g (sum_{i in g} (x_i - mean))^2 / n^2,
    which reduces to roughly the plain SE when every item is its own cluster.
    """
    n = len(values)
    if n == 0:
        raise ValueError("no values")
    mean = _mean(values)
    if n == 1:
        return Estimate(mean, None, None, 1, 1 if clusters is not None else None)
    if clusters is None:
        variance = sum((x - mean) ** 2 for x in values) / (n - 1)
        se = math.sqrt(variance / n)
        return Estimate(mean, se, (mean - Z95 * se, mean + Z95 * se), n)
    if len(clusters) != n:
        raise ValueError("clusters must match values")
    sums: dict[Hashable, float] = defaultdict(float)
    for x, g in zip(values, clusters):
        sums[g] += x - mean
    g_count = len(sums)
    if g_count < 2:
        return Estimate(mean, None, None, n, g_count, "clustered")
    se = math.sqrt(g_count / (g_count - 1) * sum(s * s for s in sums.values())) / n
    return Estimate(mean, se, (mean - Z95 * se, mean + Z95 * se), n, g_count, "clustered")


def proportion_estimate(successes: int, n: int) -> Estimate:
    """Wilson interval: better than the normal interval near 0 or 1."""
    if n <= 0:
        raise ValueError("n must be positive")
    p = successes / n
    denom = 1 + Z95 ** 2 / n
    centre = (p + Z95 ** 2 / (2 * n)) / denom
    half = Z95 * math.sqrt(p * (1 - p) / n + Z95 ** 2 / (4 * n * n)) / denom
    return Estimate(p, math.sqrt(p * (1 - p) / n), (max(0.0, centre - half), min(1.0, centre + half)), n, method="wilson")


def bootstrap(
    items: Sequence,
    statistic: Callable[[Sequence], float],
    *,
    clusters: Sequence[Hashable] | None = None,
    resamples: int = 1000,
    seed: int = 0,
) -> Estimate:
    """Percentile bootstrap of any statistic, resampling whole clusters if given.

    Use for ratios (bits per byte = total bits / total bytes), medians, or
    anything the CLT formulas don't cover.
    """
    n = len(items)
    if n == 0:
        raise ValueError("no items")
    value = statistic(items)
    rng = random.Random(seed)
    if clusters is None:
        groups = [[item] for item in items]
    else:
        by_cluster: dict[Hashable, list] = defaultdict(list)
        for item, g in zip(items, clusters):
            by_cluster[g].append(item)
        groups = list(by_cluster.values())
    if len(groups) < 2:
        return Estimate(value, None, None, n, len(groups), "bootstrap")
    stats = []
    for _ in range(resamples):
        sample = [item for _ in range(len(groups)) for item in groups[rng.randrange(len(groups))]]
        stats.append(statistic(sample))
    stats.sort()
    lo = stats[int(0.025 * (resamples - 1))]
    hi = stats[int(math.ceil(0.975 * (resamples - 1)))]
    mean = _mean(stats)
    se = math.sqrt(sum((s - mean) ** 2 for s in stats) / (resamples - 1))
    return Estimate(value, se, (lo, hi), n, len(groups) if clusters is not None else None, "bootstrap")


def ratio_estimate(numerators: Sequence[float], denominators: Sequence[float], clusters: Sequence[Hashable] | None = None, *, resamples: int = 1000, seed: int = 0) -> Estimate:
    """sum(num) / sum(den) with a cluster-bootstrap interval (e.g. bits / bytes)."""
    pairs = list(zip(numerators, denominators))

    def stat(sample: Sequence[tuple[float, float]]) -> float:
        den = sum(d for _, d in sample)
        return sum(nu for nu, _ in sample) / den if den else float("nan")

    return bootstrap(pairs, stat, clusters=clusters, resamples=resamples, seed=seed)


@dataclass(frozen=True)
class Comparison:
    """B minus A on the same items."""

    metric: str
    difference: Estimate
    a: float
    b: float
    correlation: float | None
    verdict: str  # "better", "worse", "within noise"
    higher_is_better: bool
    min_effect: float

    def to_dict(self) -> dict:
        data = asdict(self)
        data["difference"] = self.difference.to_dict()
        return data


def paired_difference(
    a: Sequence[float],
    b: Sequence[float],
    *,
    clusters: Sequence[Hashable] | None = None,
    metric: str = "score",
    higher_is_better: bool = True,
    min_effect: float = 0.0,
) -> Comparison:
    """Compare two systems on the same items.

    The verdict is "better" or "worse" only when the 95% interval of the
    difference excludes zero AND the difference is larger than ``min_effect``
    (the noise floor: seed or checkpoint variance measured separately).
    """
    if len(a) != len(b):
        raise ValueError("paired comparison needs the same items in both")
    diffs = [y - x for x, y in zip(a, b)]
    est = mean_estimate(diffs, clusters)
    corr = correlation(a, b)
    verdict = "within noise"
    if est.ci is not None:
        lo, hi = est.ci
        improves = (lo > 0 and est.value > min_effect) if higher_is_better else (hi < 0 and -est.value > min_effect)
        regresses = (hi < 0 and -est.value > min_effect) if higher_is_better else (lo > 0 and est.value > min_effect)
        verdict = "better" if improves else "worse" if regresses else "within noise"
    return Comparison(metric, est, _mean(a), _mean(b), corr, verdict, higher_is_better, min_effect)


def paired_ratio_difference(
    num_a: Sequence[float], den_a: Sequence[float], num_b: Sequence[float], den_b: Sequence[float],
    *, clusters: Sequence[Hashable] | None = None, metric: str = "ratio", higher_is_better: bool = False,
    min_effect: float = 0.0, resamples: int = 1000, seed: int = 0,
) -> Comparison:
    """Paired cluster bootstrap of ratio(B) - ratio(A), e.g. bits per byte."""
    rows = list(zip(num_a, den_a, num_b, den_b))

    def ratio(sample, i, j):
        den = sum(r[j] for r in sample)
        return sum(r[i] for r in sample) / den if den else float("nan")

    est = bootstrap(rows, lambda s: ratio(s, 2, 3) - ratio(s, 0, 1), clusters=clusters, resamples=resamples, seed=seed)
    a_value, b_value = ratio(rows, 0, 1), ratio(rows, 2, 3)
    verdict = "within noise"
    if est.ci is not None:
        lo, hi = est.ci
        if higher_is_better:
            verdict = "better" if lo > 0 and est.value > min_effect else "worse" if hi < 0 and -est.value > min_effect else verdict
        else:
            verdict = "better" if hi < 0 and -est.value > min_effect else "worse" if lo > 0 and est.value > min_effect else verdict
    return Comparison(metric, est, a_value, b_value, None, verdict, higher_is_better, min_effect)


def correlation(a: Sequence[float], b: Sequence[float]) -> float | None:
    n = len(a)
    if n < 2:
        return None
    ma, mb = _mean(a), _mean(b)
    sa = math.sqrt(sum((x - ma) ** 2 for x in a))
    sb = math.sqrt(sum((y - mb) ** 2 for y in b))
    if sa == 0 or sb == 0:
        return None
    return sum((x - ma) * (y - mb) for x, y in zip(a, b)) / (sa * sb)


def min_detectable_effect(n: int, sd_a: float, sd_b: float, rho: float = 0.0, *, power: float = 0.8) -> float:
    """Smallest true paired difference a test of size 0.05 detects with ``power``.

    Miller 2024, recommendation 5: plan the number of items before running.
    """
    z_power = _normal_quantile(power)
    var = sd_a ** 2 + sd_b ** 2 - 2 * rho * sd_a * sd_b
    return (Z95 + z_power) * math.sqrt(max(var, 0.0) / n)


def items_needed(effect: float, sd_a: float, sd_b: float, rho: float = 0.0, *, power: float = 0.8) -> int:
    z_power = _normal_quantile(power)
    var = sd_a ** 2 + sd_b ** 2 - 2 * rho * sd_a * sd_b
    return max(1, math.ceil((Z95 + z_power) ** 2 * var / effect ** 2))


def _normal_quantile(p: float) -> float:
    # Acklam's rational approximation; accurate to ~1e-9, plenty here.
    if not 0 < p < 1:
        raise ValueError("p must be in (0, 1)")
    a = [-3.969683028665376e01, 2.209460984245205e02, -2.759285104469687e02, 1.383577518672690e02, -3.066479806614716e01, 2.506628277459239e00]
    b = [-5.447609879822406e01, 1.615858368580409e02, -1.556989798598866e02, 6.680131188771972e01, -1.328068155288572e01]
    c = [-7.784894002430293e-03, -3.223964580411365e-01, -2.400758277161838e00, -2.549732539343734e00, 4.374664141464968e00, 2.938163982698783e00]
    d = [7.784695709041462e-03, 3.224671290700398e-01, 2.445134137142996e00, 3.754408661907416e00]
    lo = 0.02425
    if p < lo:
        q = math.sqrt(-2 * math.log(p))
        return (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1)
    if p > 1 - lo:
        return -_normal_quantile(1 - p)
    q = p - 0.5
    r = q * q
    return (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q / (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1)


def signal_to_noise(final_scores: Sequence[float], checkpoint_scores: Sequence[Sequence[float]]) -> dict[str, float | None]:
    """Heineman et al. 2025: signal = relative dispersion of final scores across
    models; noise = mean relative std of each model's last few checkpoints."""
    if len(final_scores) < 2:
        return {"signal": None, "noise": None, "snr": None}
    mean = _mean(final_scores)
    signal = (max(final_scores) - min(final_scores)) / abs(mean) if mean else None
    noises = []
    for scores in checkpoint_scores:
        if len(scores) >= 2:
            m = _mean(scores)
            sd = math.sqrt(sum((s - m) ** 2 for s in scores) / (len(scores) - 1))
            if m:
                noises.append(sd / abs(m))
    noise = _mean(noises) if noises else None
    snr = signal / noise if signal is not None and noise else None
    return {"signal": signal, "noise": noise, "snr": snr}


def noise_floor(scores: Sequence[float]) -> Estimate:
    """Spread of one metric across repeated runs of the same config (seeds or
    the last few checkpoints). Its SD is the ``min_effect`` for comparisons."""
    return mean_estimate(list(scores))


def pass_at_k(n: int, c: int, k: int) -> float:
    """Unbiased pass@k from n samples with c correct (Chen et al. 2021)."""
    if k > n:
        raise ValueError("k must be <= n")
    if n - c < k:
        return 1.0
    return 1.0 - math.prod((n - c - i) / (n - i) for i in range(k))


def pass_hat_k(n: int, c: int, k: int) -> float:
    """pass^k: chance that k independent trials ALL succeed (Yao et al. 2024),
    estimated without bias as C(c, k) / C(n, k)."""
    if k > n:
        raise ValueError("k must be <= n")
    return math.comb(c, k) / math.comb(n, k)


def cohen_kappa(a: Sequence[Hashable], b: Sequence[Hashable]) -> float | None:
    """Agreement between two labelers beyond chance (judge vs people)."""
    if len(a) != len(b) or not a:
        raise ValueError("need two equal, non-empty label lists")
    n = len(a)
    observed = sum(x == y for x, y in zip(a, b)) / n
    labels = set(a) | set(b)
    expected = sum((list(a).count(lab) / n) * (list(b).count(lab) / n) for lab in labels)
    if expected == 1:
        return None
    return (observed - expected) / (1 - expected)


def ppi_mean(
    human_labels: Sequence[float],
    judge_on_labeled: Sequence[float],
    judge_on_unlabeled: Sequence[float],
) -> Estimate:
    """Prediction-powered estimate of a mean (Angelopoulos et al. 2023).

    The judge's mean on the large unlabeled set is corrected by its average
    error on the small human-labeled set. Unbiased whatever the judge's error;
    a worse judge only widens the interval.
    """
    n, big_n = len(human_labels), len(judge_on_unlabeled)
    if n < 2 or big_n < 2 or len(judge_on_labeled) != n:
        raise ValueError("need >= 2 labeled and >= 2 unlabeled items")
    rectifier = [h - j for h, j in zip(human_labels, judge_on_labeled)]
    theta = _mean(judge_on_unlabeled) + _mean(rectifier)
    var_u = _var(judge_on_unlabeled) / big_n
    var_r = _var(rectifier) / n
    se = math.sqrt(var_u + var_r)
    return Estimate(theta, se, (theta - Z95 * se, theta + Z95 * se), n + big_n, method="ppi")


def _var(values: Sequence[float]) -> float:
    m = _mean(values)
    return sum((x - m) ** 2 for x in values) / (len(values) - 1)


def summarize(values: Iterable[float]) -> dict[str, float]:
    data = sorted(values)
    if not data:
        return {}
    return {"min": data[0], "median": data[len(data) // 2], "max": data[-1], "mean": _mean(data)}
