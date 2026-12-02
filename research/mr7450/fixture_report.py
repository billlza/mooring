# SPDX-License-Identifier: GPL-3.0-or-later

"""Summarize the published MR7450 fixture for the offline CI artifact."""

import io
import json
import math
from pathlib import Path

from thermal_log_readings import inspect


FIRMWARE = "NTGX75_10.04.43.01"
FIXTURE = (
    Path(__file__).resolve().parents[2]
    / "contract/router-fixtures/mr7450-ntgx75-10.04.43.01.json"
)


def summarize(raw):
    data = json.loads(raw)
    general = data["general"]
    if general["model"] != "MR7450" or general["FWversion"] != FIRMWARE:
        raise ValueError("fixture model or firmware differs from the expected MR7450 build")
    updater = data["fota"]["fwupdater"]
    available = updater["available"]
    size = updater["dloadSize"]
    if type(available) is not bool or type(size) is not int or size < 0:
        raise ValueError("invalid update availability or download size")

    fields = []
    for section, name in (("general", "devTemperature"), ("power", "batteryTemperature")):
        value = data[section][name]
        if type(value) not in (int, float) or not math.isfinite(value):
            raise ValueError(f"missing numeric temperature in {section}.{name}")
        fields.append(f"{section}.{name}")

    log = inspect(io.BytesIO(raw))
    return {
        "input": "repository router status fixture",
        "fixture_sha256": log["sha256"],
        "model": general["model"],
        "firmware": general["FWversion"],
        "update_in_snapshot": {"available": available, "download_bytes": size},
        "temperature_fields_checked": fields,
        "recognized_kernel_temperature_records_in_fixture": sum(
            channel["count"] for channel in log["matched_channels"]
        ),
        "retail_device_tree": "no OTA or board device tree supplied",
        "retail_accuracy": {
            "status": "not evaluated: requires timed estimates and independent component readings",
            "cpu_mae_c": None,
            "cellular_pa_mae_c": None,
        },
    }


def publication_report():
    report = summarize(FIXTURE.read_bytes())
    field_file = Path(__file__).with_name("field-summary-2026-12-02.json")
    field_summary = json.loads(field_file.read_bytes())
    if field_summary["firmware"] != report["firmware"]:
        raise ValueError("field summary and public fixture identify different builds")
    report["reported_local_aggregates"] = field_summary
    return report


if __name__ == "__main__":
    print(json.dumps(publication_report(), indent=2, allow_nan=False))
