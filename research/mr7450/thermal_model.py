# SPDX-License-Identifier: GPL-3.0-or-later

"""Offline single-component RC calibration. Uses only Python's standard library."""

import argparse
import csv
from dataclasses import dataclass
import json
import math
from pathlib import Path
import statistics
from typing import Optional


@dataclass(frozen=True)
class Sample:
    at: float
    boundary: float
    excitation: float
    target: Optional[float]


def coefficients(window, tau):
    """Endpoint T = base + gain * weight. Only the first target seeds the simulation."""
    base, weight = window[0].target, 0.0
    if base is None:
        raise ValueError("a measured initial temperature is required")
    for before, after in zip(window, window[1:]):
        mix = -math.expm1(-(after.at - before.at) / tau)
        base += mix * (before.boundary - base)
        weight += mix * (before.excitation - weight)
    return base, weight


def fit(windows, *, positive_gain, min_tau, max_tau):
    if not (0 < min_tau < max_tau) or not windows:
        raise ValueError("training windows or time-constant search bounds unavailable")
    # Fit the gain analytically at each candidate time constant.
    scores = []
    for i in range(201):
        tau = min_tau * (max_tau / min_tau) ** (i / 200)
        features = [coefficients(w, tau) for w in windows]
        squared_weights = math.fsum(weight**2 for _, weight in features)
        if squared_weights == 0:
            continue
        gain = math.fsum(weight * (w[-1].target - base)
                   for w, (base, weight) in zip(windows, features)) / squared_weights
        if positive_gain and gain <= 0:
            continue
        mse = statistics.mean((base + gain * weight - w[-1].target)**2
                              for w, (base, weight) in zip(windows, features))
        scores.append((mse, tau, gain, i))
    if not scores:
        raise ValueError("no positive, finite thermal response could be fitted")
    _, tau, gain, i = min(scores)
    return {"tau_s": tau, "gain": gain, "at_search_boundary": i in (0, 200)}


def error_stats(errors):
    if not errors:
        raise ValueError("no held-out endpoints to score")
    ordered = sorted(abs(e) for e in errors)
    return {"n": len(errors), "mae_c": statistics.mean(ordered),
            "p95_abs_c": ordered[math.ceil(0.95 * len(ordered)) - 1],
            "worst_underestimate_c": max(0.0, -min(errors))}


def windows_for(segments, horizon):
    """Non-overlapping windows. Adjacent windows may share a measured boundary sample."""
    windows = []
    for segment in segments:
        start = None
        for end, sample in enumerate(segment):
            if sample.target is None:
                continue
            if start is None:
                start = end
            elif sample.at - segment[start].at >= horizon:
                windows.append(segment[start:end + 1])
                start = end
    return windows


def evaluate(windows, model):
    estimates, errors, persistence_errors = [], [], []
    for window in windows:
        base, weight = coefficients(window, model["tau_s"])
        estimate = base + model["gain"] * weight
        estimates.append(estimate)
        errors.append(estimate - window[-1].target)
        persistence_errors.append(window[0].target - window[-1].target)
    return {"model": error_stats(errors), "hold_last": error_stats(persistence_errors)}, estimates


def read_reference_run(path, max_gap, channel):
    """The power in each row is the mean dissipated watts until the next row."""
    samples, current = [], []
    columns = ("epoch_s", "reference_c", "dissipated_w", "component_c")
    previous_at = None
    with Path(path).open(encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        if reader.fieldnames is None or not (set(columns) | {"sensor"}).issubset(reader.fieldnames):
            raise ValueError("required columns: sensor, " + ", ".join(columns))
        for index, row in enumerate(reader, start=2):
            if row["sensor"] != channel:
                raise ValueError(f"row {index}: sensor does not match the requested channel")
            at = float(row["epoch_s"])
            if not math.isfinite(at) or (previous_at is not None and at <= previous_at):
                raise ValueError(f"row {index}: timestamps must be finite and strictly increasing")
            previous_at = at
            if any(not (row[c] or "").strip() for c in ("reference_c", "dissipated_w")):
                if current:
                    samples.append(current)
                current = []
                continue
            boundary, power = float(row["reference_c"]), float(row["dissipated_w"])
            label = (row["component_c"] or "").strip()
            component = float(label) if label else None
            if (not math.isfinite(boundary) or not math.isfinite(power) or power < 0
                    or (component is not None and not math.isfinite(component))):
                raise ValueError(f"row {index}: invalid temperature or dissipated power")
            if current and at - current[-1].at > max_gap:
                samples.append(current)
                current = []
            current.append(Sample(at, boundary, power, component))
    if current:
        samples.append(current)
    return samples


def project_segments(segments, model):
    """One measured seed per uninterrupted segment. Inputs supply all later predictions."""
    points, seed_indices = [], []
    for segment in segments:
        start = next((i for i, sample in enumerate(segment) if sample.target is not None), None)
        if start is None or start + 1 >= len(segment):
            continue
        estimate = segment[start].target
        seed_indices.append((len(points), estimate))
        for before, after in zip(segment[start:], segment[start + 1:]):
            mix = -math.expm1(-(after.at - before.at) / model["tau_s"])
            equilibrium = before.boundary + model["gain"] * before.excitation
            estimate += mix * (equilibrium - estimate)
            points.append((after.at, estimate, after.target))
    return points, seed_indices


def continuous_holdout(segments, model):
    points, seeds = project_segments(segments, model)
    errors, baseline = [], []
    for index, (start, seed) in enumerate(seeds):
        stop = seeds[index + 1][0] if index + 1 < len(seeds) else len(points)
        for _, estimate, truth in points[start:stop]:
            if truth is not None:
                errors.append(estimate - truth)
                baseline.append(seed - truth)
    return {"segments": len(seeds), "model": error_stats(errors),
            "hold_last": error_stats(baseline)}, points


def calibrate_component(training, holdout, horizon, min_tau, max_tau):
    if not training or not holdout or training[-1][-1].at >= holdout[0][0].at:
        raise ValueError("both runs must contain observations, with training preceding holdout")
    fit_windows, test_windows = [windows_for(r, horizon) for r in (training, holdout)]
    if len(fit_windows) < 3 or len(test_windows) < 2:
        raise ValueError("insufficient complete time windows with measured endpoints")
    if len({s.excitation for w in fit_windows for s in w[:-1]}) < 2:
        raise ValueError("training has no changes in component dissipation")
    model = fit(fit_windows, positive_gain=True, min_tau=min_tau, max_tau=max_tau)
    scores, _ = evaluate(test_windows, model)
    continuous, points = continuous_holdout(holdout, model)
    return {"scope": "offline, each replay is seeded by a measured component temperature",
            "training_windows": len(fit_windows), "holdout_windows": len(test_windows),
            "window_s": horizon, "tau_s": model["tau_s"], "effective_K_per_W": model["gain"],
            "time_constant_at_search_limit": model["at_search_boundary"],
            "holdout_windows_scores": scores, "holdout_continuous": continuous}, points


def save_estimates(path, channel, points):
    out = path.open("x", newline="")
    try:
        with out:
            writer = csv.writer(out)
            writer.writerow(("sensor", "epoch_s", "estimated_c", "comparison_c"))
            writer.writerows((channel, *p) for p in points)
    except OSError:
        path.unlink()
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("training_csv", type=Path)
    parser.add_argument("holdout_csv", type=Path)
    parser.add_argument("--channel", required=True, help="Single identified sensor, same in both files")
    parser.add_argument("--max-gap-s", required=True, type=float)
    parser.add_argument("--window-s", required=True, type=float)
    parser.add_argument("--tau-min-s", required=True, type=float)
    parser.add_argument("--tau-max-s", required=True, type=float)
    parser.add_argument("--estimates-out", type=Path,
                        help="Save the new run, or the holdout if none was supplied, to a new CSV")
    parser.add_argument("--new-run", type=Path,
                        help="Optional subsequent run; true temperature is only needed as a seed")
    args = parser.parse_args()
    if args.new_run and not args.estimates_out:
        parser.error("--new-run requires --estimates-out")
    if not (0 < args.max_gap_s < math.inf and 0 < args.window_s < math.inf
            and 0 < args.tau_min_s < args.tau_max_s < math.inf):
        parser.error("time intervals must be finite and positive, with ordered tau limits")
    try:
        runs = [read_reference_run(path, args.max_gap_s, args.channel)
                for path in (args.training_csv, args.holdout_csv)]
        result, points = calibrate_component(*runs, args.window_s, args.tau_min_s, args.tau_max_s)
        if args.new_run:
            incoming = read_reference_run(args.new_run, args.max_gap_s, args.channel)
            if not incoming or incoming[0][0].at <= runs[1][-1][-1].at:
                raise ValueError("new run must begin after the held-out calibration run")
            model = {"tau_s": result["tau_s"], "gain": result["effective_K_per_W"]}
            new_points, seeds = project_segments(incoming, model)
            if not new_points:
                raise ValueError("new run lacks a component seed followed by continuous inputs")
            result["new_samples_estimated"] = len(new_points)
            result["new_segment_seeds_used"] = len(seeds)
            points = new_points
        if args.estimates_out:
            save_estimates(args.estimates_out, args.channel, points)
    except (OSError, ValueError, TypeError) as exc:
        parser.exit(2, f"Cannot evaluate the supplied references: {exc}\n")
    print(json.dumps({"channel": args.channel, **result}, indent=2, allow_nan=False))
