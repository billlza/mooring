# SPDX-License-Identifier: GPL-3.0-or-later

"""Format controls. All positive sample values in this file are synthetic."""

import io
import unittest
import zipfile

import thermal_log_readings as reader


def trace(zone, value, event="thermal_temperature"):
    return (
        f" kworker/u8:2-215 [003] d..2 255.237486: {event}: "
        f"thermal_zone={zone} id=5 temp_prev=78000 temp={value}\n"
    ).encode()


def qmi(sensor, value, module="qti_qmi_sensor"):
    return (
        f"<7>[  258.827932] [  T215] {module}:qmi_ts_update_temperature "
        f"sensor:{sensor} temperature:{value}\n"
    ).encode()


class TemperatureLogTest(unittest.TestCase):
    def test_two_text_members_have_independent_sources_and_clocks(self):
        package = io.BytesIO()
        with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("Tech Support.txt", trace("cpuss-0", 57300) + trace("pa1", 0))
            archive.writestr("Insight Log.txt", qmi("pa_1", 61000) + qmi("pa_1", 0))
        with zipfile.ZipFile(package) as archive:
            self.assertIsNone(archive.testzip())
            with archive.open("Tech Support.txt") as src:
                cpu, cached_pa = reader.inspect(src)["matched_channels"]
            with archive.open("Insight Log.txt") as src:
                updated_pa, = reader.inspect(src)["matched_channels"]
        self.assertEqual((cpu["channel"], cpu["maximum"]), ("cpuss-0", 57300))
        self.assertEqual(cpu["first_in_file"]["clock_seconds"], "255.237486")
        self.assertEqual((cached_pa["source"], cached_pa["minimum"]), ("kernel_thermal_zone", 0))
        self.assertEqual((updated_pa["source"], updated_pa["count"]), ("qmi_v1_valid_indication", 2))
        self.assertEqual((updated_pa["minimum"], updated_pa["maximum"]), (0, 61000))
        self.assertEqual(updated_pa["last_in_file"]["line"], 2)

    def test_v2_raw_units_and_invalid_sentinel(self):
        scanned = reader.inspect(io.BytesIO(qmi("sdr0_pa", 25000, "qti_qmi_sensor_v2")
                                             + trace("cpuss-2", -274000) + trace("cpuss-3", 0)))
        v2, cpu_zero = scanned["matched_channels"]
        self.assertEqual(v2["unit"], "raw_scale_unconfirmed")
        self.assertEqual(cpu_zero["last_in_file"]["value"], 0)
        self.assertEqual(scanned["out_of_range_records"], 1)

    def test_named_tsens_driver_records_match_cpu_hw_without_claiming_freshness(self):
        kernel = b"<7>[  37.120446] get_temp_tsens_valid:Sensor_id: 1 name:cpuss-0 temp: 48300\n"
        ipc = (b"[    58.700000000/         0x19d00] get_temp_tsens_valid: "
               b"Sensor_id: 4 name:cpuss-3 temp: 51200 [thermal-worker]\n")
        records = reader.inspect(io.BytesIO(kernel + ipc))
        dmesg, capture = records["matched_channels"]
        self.assertEqual((dmesg["source"], dmesg["hardware_id"], dmesg["minimum"]),
                         ("tsens_kernel_log", 1, 48300))
        self.assertEqual((capture["source"], capture["hardware_id"], capture["maximum"]),
                         ("tsens_ipc", 4, 51200))
        self.assertEqual(capture["first_in_file"]["clock_seconds"], "58.700000000")
        self.assertEqual(dmesg["unit"], "millidegree_C")
        self.assertIn("cached", dmesg["freshness"])
        self.assertEqual(records["unverified_tsens_records"], {})

    def test_tsens_conflicts_errors_and_unnamed_messages_do_not_supply_cpu_truth(self):
        record = b"[ 53.000001] get_temp_tsens_valid:Sensor_id: %d name:cpuss-0 temp: %d\n"
        lines = (record % (2, 44000) + record % (1, -5) + record % (1, 44123)
                 + b"[ 53.000002] get_temp_tsens_valid:Sensor_id: 1 temp: 44000\n")
        result = reader.inspect(io.BytesIO(lines))
        self.assertEqual(result["matched_channels"], [])
        self.assertEqual(result["unverified_tsens_records"],
                         {"name_does_not_match_reference_hw_id": 1,
                          "negative_value_overlaps_driver_errno": 1,
                          "not_on_reference_tsens_v2_grid": 1})

    def test_cached_qmi_trace_does_not_invent_a_unit(self):
        for zone in reader.MODEM_PA_ZONES:
            with self.subTest(zone=zone):
                self.assertEqual(reader.reading(trace(zone, 25600))["unit"], "raw_scale_unconfirmed")

    def test_advertised_channel_without_temperature_is_not_a_measurement(self):
        base = b"<7>[ 32.000001] qti_qmi_sensor_v2:verify_sensor_and_register QMI TS sensor[0][1]: "
        result = reader.inspect(io.BytesIO(base + b"pa_1\n" + base + b"pa_1\n" + base + b"sdr0\n"))
        self.assertEqual(result["qmi_v2_advertised_pa_channels"], ["pa_1"])
        self.assertEqual(result["matched_channels"], [])

    def test_pa_board_thermistors_stay_separate_from_modem_and_case(self):
        records = trace("pa-therm1", 25600) + trace("pa-therm2", 55250) + qmi("pa", 67000)
        other = (trace("sdx-case-therm", 48000) + trace("sdr-skin-therm", 56000)
                 + trace("ambient-therm", 32000) + trace("qtm-therm", 48000)
                 + trace("pa-therm3", 78000) + qmi("pa-therm1", 70000)
                 + trace("pa-therm1", 125000, "thermal_zone_trip"))
        scanned = reader.inspect(io.BytesIO(records + other))
        self.assertEqual([(c["channel"], c["source"], c["component"], c["minimum"], c["unit"])
                          for c in scanned["matched_channels"]], [
            ("pa-therm1", "kernel_thermal_zone", "RF PA thermistor (reference board)", 25600, "raw_scale_unconfirmed"),
            ("pa-therm2", "kernel_thermal_zone", "RF PA thermistor (reference board)", 55250, "raw_scale_unconfirmed"),
            ("pa", "qmi_v1_valid_indication", "RF PA thermal channel", 67000, "millidegree_C"),
        ])

    def test_configuration_nonthermal_channels_and_prose(self):
        controls = [
            trace("cpuss-1", 125000, "thermal_zone_trip"), trace("sub1_mcg_fr1_cc", 3),
            trace("ethphy-0", 70000), b"example: " + trace("cpuss-0", 80000).lstrip(),
            qmi("sdr0", 70000), qmi("modem_bcl_warn", 70000), qmi("pa", 70000, "other_module"),
            b"[ 157.25] qti_qmi_sensor:qmi_sensor_set_trips Sensor:pa high trip:85000\n",
            b"sensor:pa temperature:80000\n", b"cpuss-0 { temperature = <125000>; };\n",
            b"CPU usage 90%; RF power 23 dBm; Device Temperature 42 C; Battery 38 C\n",
            b"temp1_label=pa temp1_input=1300 mV\n",
        ]
        for line in controls:
            with self.subTest(line=line):
                self.assertIsNone(reader.reading(line))

    def test_board_trip_setting_and_channel_registration_do_not_supply_readings(self):
        data = (b"cpuss-0 { trips { hot { temperature = <90000>; }; }; };\n"
                b"pa-therm1 { thermal-sensors = <&pmic_adc 1>; };\n"
                b"[ 32.125] qti_qmi_sensor_v2:verify_sensor_and_register QMI TS sensor[0][1]: pa\n")
        report = reader.inspect(io.BytesIO(data))
        self.assertEqual(report["matched_channels"], [])
        self.assertEqual(report["qmi_v2_advertised_pa_channels"], ["pa"])

    def test_unknown_encoding_and_limits_are_explicit(self):
        for bad in (b"binary\x00text", b"x" * (reader.MAX_LINE + 2)):
            with self.assertRaises(ValueError):
                reader.inspect(io.BytesIO(bad))


if __name__ == "__main__":
    unittest.main()
