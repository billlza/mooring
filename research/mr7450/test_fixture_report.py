# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import unittest

from fixture_report import FIRMWARE, FIXTURE, summarize


class FixtureReportTest(unittest.TestCase):
    def test_published_fixture_and_accuracy_scope(self):
        raw = FIXTURE.read_bytes()
        report = summarize(raw)
        self.assertEqual(report["fixture_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual((report["model"], report["firmware"]), ("MR7450", FIRMWARE))
        self.assertEqual(report["update_in_snapshot"], {"available": False, "download_bytes": 0})
        self.assertEqual(report["temperature_fields_checked"],
                         ["general.devTemperature", "power.batteryTemperature"])
        self.assertEqual(report["recognized_kernel_temperature_records_in_fixture"], 0)
        self.assertIsNone(report["retail_accuracy"]["cpu_mae_c"])
        self.assertIsNone(report["retail_accuracy"]["cellular_pa_mae_c"])

    def test_wrong_model_and_firmware(self):
        for field in ("model", "FWversion"):
            with self.subTest(field=field):
                data = json.loads(FIXTURE.read_bytes())
                data["general"][field] = "different build"
                with self.assertRaisesRegex(ValueError, "model or firmware"):
                    summarize(json.dumps(data).encode())

    def test_missing_or_invalid_values_do_not_indicate_no_update(self):
        for name, value in (("available", 0), ("dloadSize", None),
                            ("dloadSize", True), ("dloadSize", -1)):
            with self.subTest(name=name, value=value):
                data = json.loads(FIXTURE.read_bytes())
                data["fota"]["fwupdater"][name] = value
                with self.assertRaisesRegex(ValueError, "update availability or download size"):
                    summarize(json.dumps(data).encode())
        data = json.loads(FIXTURE.read_bytes())
        del data["fota"]["fwupdater"]["dloadSize"]
        with self.assertRaises(KeyError):
            summarize(json.dumps(data).encode())

    def test_missing_temperatures_and_placeholder_values_are_not_readings(self):
        for section, name in (("general", "devTemperature"), ("power", "batteryTemperature")):
            for value in (None, True, "unavailable"):
                with self.subTest(section=section, name=name, value=value):
                    data = json.loads(FIXTURE.read_bytes())
                    data[section][name] = value
                    with self.assertRaisesRegex(ValueError, "numeric temperature"):
                        summarize(json.dumps(data).encode())

    def test_an_advertised_update_does_not_supply_a_device_tree(self):
        data = json.loads(FIXTURE.read_bytes())
        data["fota"]["fwupdater"].update(available=True, dloadSize=8192)
        data["unrelated"] = "synthetic field outside the report"
        report = summarize(json.dumps(data).encode())
        self.assertEqual(report["update_in_snapshot"], {"available": True, "download_bytes": 8192})
        self.assertEqual(report["retail_device_tree"], "no OTA or board device tree supplied")
        self.assertNotIn(data["unrelated"], json.dumps(report))
