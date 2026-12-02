<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MR7450 offline thermal checks

The Actions job reads the repository's existing redacted MR7450 status fixture
and exercises thermal log decoding and model scoring with synthetic inputs.
Its JSON artifact identifies the fixture by firmware version and SHA-256. It
records the two status temperature field names and the update state reported
in that snapshot. [Public router fixture](../../contract/router-fixtures/mr7450-ntgx75-10.04.43.01.json)

The artifact also carries the dated field findings under
`reported_local_aggregates`. The local review on 2 December 2026 covered 79
same-build status snapshots and 669 device/battery pairs. It found zero pairs
with an independent CPU or cellular PA reference and did not obtain a signed
retail OTA. Those counts were collected on the owner's Mac. CI checks their
published schema and includes the aggregate record for comparison.
[Field summary](field-summary-2026-12-02.json)

Run the same checks from the repository root with Python 3.

```sh
python3 -B -W error -m unittest discover -s research/mr7450 -v
python3 -B -W error research/mr7450/fixture_report.py
```

**Retail hardware evidence.** Confirming the installed sensor map requires the
device tree and overlays for the matching hardware revision. Measuring
estimation error requires independent timestamped readings for each physical
sensor. Both error fields remain `null` in the CI artifact because the status
fixture supplies neither comparison series. NETGEAR documents on-device
updates for the European MR7450. [NETGEAR release guidance](https://www.netgear.com/uk/hub/wifi/mobile/mr7450-enhanced-5g-performance-with-the-latest-firmware-update/)

**Inspecting a support log locally.** Run
`python3 research/mr7450/thermal_log_readings.py PATH_TO_TEXT_LOG` on an
individual text member. The reader retains the source clock, channel and raw
unit of recognized records. A modem's channel advertisement is recorded
separately from its temperature indications. A thermal-zone trace can contain
a cached value. Attribution to a specific PA die or board thermistor needs
the vendor's board mapping. [Qualcomm reference sensor driver](https://android.googlesource.com/kernel/msm/+/b062d82f080541abb74f3273353c22874f19f823/drivers/thermal/qcom/qmi_sensors_v2.c)

**Scoring a component locally.** `thermal_model.py --help` describes the
training and later validation inputs. Each CSV represents one identified
sensor and contains `sensor,epoch_s,reference_c,dissipated_w,component_c`.
Use a common clock, a boundary temperature in °C, the component's mean
dissipated watts until the next sample, and an independent target reading
in °C. Each continuous segment needs a measured initial temperature.
Evaluation reports mean absolute error, the 95th percentile of absolute
error and the largest underestimate. The synthetic tests exercise these
metrics, missing observations and a held-out time interval.
