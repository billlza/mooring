# SPDX-License-Identifier: GPL-3.0-or-later

"""Read recognized kernel temperature records from one local plaintext support log."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


BOARD_PA_ZONES = ("pa-therm1", "pa-therm2")
CPU_HW_IDS = {f"cpuss-{i}": i + 1 for i in range(4)}
MODEM_PA_ZONES = ("pa", "pa1", "sdr0_pa", "sdr1_pa")
TRACE_COMPONENTS = {
    **dict.fromkeys(CPU_HW_IDS, "CPU thermal zone"),
    **dict.fromkeys(MODEM_PA_ZONES, "RF PA thermal channel"),
    # The SDXPINN PMIC overlay wires these to AMUX THM1/2. Retail fitment
    # and physical placement require device-specific evidence.
    **dict.fromkeys(BOARD_PA_ZONES, "RF PA thermistor (reference board)"),
}
PA_QMI_NAMES = {"pa", "pa_1", "sdr0_pa", "sdr1_pa"}
MAX_BYTES = 128 * 1024 * 1024
MAX_LINE = 1024 * 1024

# The tracepoint prints both the previous and the current thermal-core value.
TRACE = re.compile(
    rb"^\s*[A-Za-z0-9_/:.+<>\[\]-]{1,64}-\d{1,10}\s+"
    rb"(?:\(\s*[^)]{1,16}\)\s+)?\[\d+\]\s+"
    rb"(?:[A-Za-z0-9.#/+!-]{1,10}\s+)?(?P<time>\d{1,15}\.\d{1,9}):\s+"
    rb"(?:thermal:)?thermal_temperature:\s+thermal_zone=(?P<zone>[A-Za-z0-9_-]+)"
    rb"\s+id=\d+\s+temp_prev=-?\d+\s+temp=(?P<value>-?\d{1,12})\s*$"
)
# These two drivers print this line only after a valid modem temperature report.
QMI = re.compile(
    rb"^\s*(?:<\d>)?\[\s*(?P<time>\d{1,15}\.\d{1,9})\]\s*"
    rb"(?:\[\s*[TC]\d+\]\s*)?(?P<module>qti_qmi_sensor(?:_v2)?):"
    rb"qmi_ts_update_temperature\s+sensor:(?P<zone>[A-Za-z0-9_-]+)"
    rb"\s+temperature:(?P<value>-?\d{1,12})\s*$"
)
QMI_LIST_V2 = re.compile(
    rb"^\s*(?:<\d>)?\[\s*(?P<time>\d{1,15}\.\d{1,9})\]\s*"
    rb"(?:\[\s*[TC]\d+\]\s*)?qti_qmi_sensor_v2:verify_sensor_and_register\s+"
    rb"QMI TS sensor\[\d{1,8}\]\[\d{1,8}\]:\s*(?P<zone>pa|pa_1|sdr0_pa|sdr1_pa)\s*$"
)
# The TSENS macro logs the function, hardware id and zone name together.
# IPC text adds a QTimer and task name; dmesg has only the kernel clock.
TSENS = re.compile(
    rb"^\s*(?:<\d>)?\[\s*(?P<time>\d{1,15}\.\d{1,9})"
    rb"(?:/\s*(?P<qtimer>0x[0-9a-fA-F]{1,16}|0))?\]\s*"
    rb"(?:\[\s*[TC]\d+\]\s*)?(?:tsens:\s*)?get_temp_tsens_valid:\s*"
    rb"Sensor_id:\s*(?P<hw>\d{1,2})\s+name:(?P<zone>cpuss-[0-3])\s+"
    rb"temp:\s*(?P<value>-?\d{1,12})(?:\s+\[(?P<task>[^\r\n\[\]]{1,16})\])?\s*$"
)


def reading(line):
    cpu = TSENS.fullmatch(line)
    if cpu and bool(cpu["qtimer"]) == bool(cpu["task"]):
        zone = cpu["zone"].decode("ascii")
        hw_id = int(cpu["hw"])
        value = int(cpu["value"])
        issue = None
        if hw_id != CPU_HW_IDS[zone]:
            issue = "name_does_not_match_reference_hw_id"
        elif -4095 <= value < 0:
            # The reference helper can return a negative regmap errno as its value.
            issue = "negative_value_overlaps_driver_errno"
        elif value % 100:
            issue = "not_on_reference_tsens_v2_grid"
        return {"source": "tsens_ipc" if cpu["qtimer"] else "tsens_kernel_log",
                "component": "CPU thermal zone", "channel": zone, "hardware_id": hw_id,
                "source_clock_seconds": cpu["time"].decode("ascii"), "value": value,
                "unit": "millidegree_C" if issue is None else "raw_scale_unconfirmed",
                "reference_issue": issue, "freshness": "driver_can_log_cached_temperature"}
    match = TRACE.fullmatch(line)
    if match:
        zone = match["zone"].decode("ascii")
        component = TRACE_COMPONENTS.get(zone)
        if component is None:
            return None
        evidence = "kernel_thermal_zone"
        # The reference Gen3 ADC's 100 kOhm thermistor table returns 25600
        # at nominal 25 C. A retail driver can use a different scale.
        # The QMI v2 path also forwards its original integer to the thermal core.
        # A trace cannot prove its scale merely by passing through that interface.
        unit = "millidegree_C" if zone in CPU_HW_IDS else "raw_scale_unconfirmed"
    else:
        match = QMI.fullmatch(line)
        if not match:
            return None
        zone = match["zone"].decode("ascii")
        if zone not in PA_QMI_NAMES:
            return None
        component = "RF PA thermal channel"
        version_two = match["module"] == b"qti_qmi_sensor_v2"
        evidence = "qmi_v2_valid_indication" if version_two else "qmi_v1_valid_indication"
        # The v1 driver multiplies decoded degrees by 1000. The v2 log prints
        # the received integer verbatim. Leave its scaling for firmware review.
        unit = "raw_scale_unconfirmed" if version_two else "millidegree_C"
    value = int(match["value"])
    return {
        "source": evidence,
        "component": component,
        "channel": zone,
        "source_clock_seconds": match["time"].decode("ascii"),
        "value": value,
        "unit": unit,
    }


def inspect(stream):
    sha = hashlib.sha256()
    channels = {}
    byte_count = 0
    line_count = 0
    rejected = 0
    unverified_tsens = {}
    advertised_pa = set()
    while True:
        line = stream.readline(MAX_LINE + 1)
        if not line:
            break
        line_count += 1
        byte_count += len(line)
        if len(line) > MAX_LINE or byte_count > MAX_BYTES:
            raise ValueError("text input exceeds inspection limits")
        if b"\x00" in line:
            raise ValueError("binary or differently encoded input; inspect its format first")
        sha.update(line)
        row = reading(line)
        if row is None:
            item = QMI_LIST_V2.fullmatch(line)
            if item:
                advertised_pa.add(item["zone"].decode("ascii"))
            continue
        if row.get("reference_issue"):
            issue = row["reference_issue"]
            unverified_tsens[issue] = unverified_tsens.get(issue, 0) + 1
            continue
        if row["unit"] == "millidegree_C" and not -100000 <= row["value"] <= 250000:
            rejected += 1
            continue
        key = (row["source"], row["channel"])
        sample = {"line": line_count, "clock_seconds": row["source_clock_seconds"], "value": row["value"]}
        if key not in channels:
            channels[key] = {k: row[k] for k in ("source", "component", "channel", "unit")}
            if "hardware_id" in row:
                channels[key].update(hardware_id=row["hardware_id"], freshness=row["freshness"])
            channels[key].update(count=0, first_in_file=sample, minimum=row["value"], maximum=row["value"])
        entry = channels[key]
        entry["count"] += 1
        entry["last_in_file"] = sample
        entry["minimum"] = min(entry["minimum"], row["value"])
        entry["maximum"] = max(entry["maximum"], row["value"])
    return {
        "sha256": sha.hexdigest(), "lines": line_count, "bytes": byte_count,
        "matched_channels": list(channels.values()), "out_of_range_records": rejected,
        "unverified_tsens_records": unverified_tsens,
        "qmi_v2_advertised_pa_channels": sorted(advertised_pa),
        "device_identity": "requires independent package or device metadata",
        "time_basis": "source trace/log clock; UTC and boot identity require separate evidence",
        "rf_sample_timing": "QMI-backed kernel zones can contain the modem driver's cached value. A matching valid indication documents an update in the reference driver. The separate PMIC thermistor zones use an ADC on the reference board.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    path = parser.parse_args().log
    if not path.is_file():
        parser.error("a regular plaintext log is required")
    try:
        with path.open("rb") as src:
            print(json.dumps(inspect(src), ensure_ascii=False, indent=2))
    except (OSError, ValueError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
