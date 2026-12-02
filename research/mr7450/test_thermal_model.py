# SPDX-License-Identifier: GPL-3.0-or-later

import math
from pathlib import Path
import tempfile
import unittest

from thermal_model import (Sample, calibrate_component, continuous_holdout,
                           error_stats, project_segments, read_reference_run)


def example(start, gain, tau, channel):
    t = start
    temp = 33.0
    rows = []
    for i in range(300):
        boundary = 32 + 2 * math.sin((i + start / 10) / 25)
        phase = (i + start // 10) % (33 if channel == "cpu" else 47)
        power = 0.25 + (1.6 if 4 < phase < 14 else 0.15)
        rows.append(Sample(t, boundary, power, temp))
        temp += -math.expm1(-10/tau) * (boundary + gain * power - temp)
        t += 10
    return rows


class ThermalCalibrationTest(unittest.TestCase):
    def test_component_errors_require_independent_temperature_labels(self):
        training = example(0, 4, 60, "cpu")
        unlabelled = [Sample(s.at, s.boundary, s.excitation, None)
                      for s in example(10000, 4, 60, "cpu")]
        with self.assertRaisesRegex(ValueError, "measured endpoints"):
            calibrate_component([training], [unlabelled], 120, 30, 480)
        with self.assertRaisesRegex(ValueError, "no held-out endpoints"):
            error_stats([])

    def test_errors_preserve_underestimation_sign(self):
        self.assertEqual(error_stats([-4, 0, 2]), {
            "n": 3, "mae_c": 2, "p95_abs_c": 4, "worst_underestimate_c": 4,
        })

    def test_recovers_separate_synthetic_channels_blind(self):
        for sensor, g, tau in (("cpu", 4, 60), ("pa1", 8, 240)):
            with self.subTest(sensor=sensor):
                training = example(0, g, tau, sensor)
                held = example(10000, g, tau, sensor)
                result, trace = calibrate_component([training], [held], 120, 30, 480)
                self.assertAlmostEqual(result["tau_s"], tau, places=7)
                self.assertAlmostEqual(result["effective_K_per_W"], g, places=7)
                self.assertLess(result["holdout_continuous"]["model"]["mae_c"], 1e-8)
                self.assertEqual(len(trace), len(held)-1)

    def test_later_true_temperatures_do_not_enter_continuous_estimate(self):
        data = example(0, 4, 120, "cpu")
        altered = [v if i==0 else Sample(v.at, v.boundary, v.excitation, v.target + 24)
                   for i, v in enumerate(data)]
        model = {"tau_s": 120, "gain": 4}
        scores_a, a = continuous_holdout([data], model)
        scores_b, b = continuous_holdout([altered], model)
        self.assertEqual([v[1] for v in a], [v[1] for v in b])
        self.assertAlmostEqual(scores_b["model"]["mae_c"]-scores_a["model"]["mae_c"],24)

    def test_missing_power_splits_trace_but_zero_is_a_measurement(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"trace.csv"
            p.write_text("sensor,epoch_s,reference_c,dissipated_w,component_c\n"
                         "pa,0,30,2,35\npa,10,31,,36\npa,20,31,0,34\n"
                         "pa,25,30,3,36\npa,250,32,1,35\n")
            runs=read_reference_run(p,30,"pa")
            self.assertEqual([[v.at for v in s] for s in runs],[[0],[20,25],[250]])
            self.assertEqual(runs[1][0].excitation,0)
            with self.assertRaisesRegex(ValueError,"sensor does not match"):
                read_reference_run(p,30,"cpu")

    def test_optional_labels_need_a_seed_after_every_break(self):
        source = example(0, 4, 120, "cpu")
        sparse = [Sample(r.at, r.boundary, r.excitation, r.target if i == 3 else None)
                  for i, r in enumerate(source[:30])]
        unseeded = [Sample(r.at, r.boundary, r.excitation, None) for r in source[45:55]]
        model = {"tau_s": 120, "gain": 4}
        points, seeds = project_segments([sparse, unseeded], model)
        self.assertEqual(len(seeds), 1)
        self.assertEqual([t for t, _, _ in points], [r.at for r in source[4:30]])
        self.assertTrue(all(truth is None for _, _, truth in points))
        for (_, prediction, _), r in zip(points, source[4:30]):
            self.assertAlmostEqual(prediction, r.target)

    def test_overlapping_validation_rejected(self):
        run = example(0, 4, 120, "cpu")
        with self.assertRaisesRegex(ValueError,"preceding holdout"):
            calibrate_component([run],[run],120,30,480)

    def test_unvarying_power_does_not_qualify_load_calibration(self):
        template = example(0, 4, 120, "cpu")
        sequences = [[Sample(s.at+k,s.boundary,1,s.target) for s in template] for k in (0,4000)]
        with self.assertRaisesRegex(ValueError,"no changes"):
            calibrate_component([sequences[0]],[sequences[1]],120,30,480)

    def test_physically_valid_shared_boundary_ambiguity(self):
        # A reciprocal lumped network with equal hidden conductances. Swapping the
        # unmeasured CPU/PA powers swaps their temperatures throughout the run.
        def run(exchange):
            cpu, pa, board, battery = 35.0,35.0,35.0,35.0
            out=[]
            for i in range(1200):
                p, q = (1.2+(i//95)%2, .4+(i//130)%2)
                if exchange:p,q=q,p
                dc=(p-.25*(cpu-board))/10
                dp=(q-.25*(pa-board))/10
                dd=(.25*((cpu-board)+(pa-board))-.18*(board-battery)-.1*(board-25))/45
                db=(.18*(board-battery)-.04*(battery-25))/95
                cpu,pa,board,battery=cpu+dc,pa+dp,board+dd,battery+db
                out.append((cpu,pa,board,battery,p+q))
            return out
        a,b=run(False),run(True)
        self.assertGreater(max(abs(x[0]-y[0]) for x,y in zip(a,b)),3)
        for x,y in zip(a,b):
            self.assertEqual(x[2:],y[2:])
            self.assertEqual(x[0],y[1])


if __name__ == "__main__":
    unittest.main()
