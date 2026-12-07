# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the actual glyph bounds in each exported radio history figure."""

from pathlib import Path
import subprocess
import sys
from xml.etree import ElementTree


def check_page(path):
    result = subprocess.run(
        ["pdftotext", "-bbox", str(path), "-"], check=True, capture_output=True
    )
    document = ElementTree.fromstring(result.stdout)
    (page,) = document.findall(".//{*}page")
    words = page.findall(".//{*}word")
    # Each word identifies one tick. Two-word service names share a baseline.
    groups = [
        ["B1", "B3", "B7", "B20", "n28", "n78"],
        ["lte", "nr5g", "no", "poll"],
        ["band_changed", "data_service_changed", "network_service_changed",
         "plmn_changed", "poll_failed", "poll_recovered", "router_rebooted",
         "service_lost", "service_regained", "session_restarted"],
    ]
    for labels in groups:
        boxes = []
        for label in labels:
            matches = [word for word in words if word.text == label]
            if len(matches) != 1:
                raise ValueError(f"{path}: expected one {label}, found {len(matches)}")
            word = matches[0]
            boxes.append((float(word.attrib["yMin"]), float(word.attrib["yMax"]), label))
        boxes.sort()
        for upper, lower in zip(boxes, boxes[1:]):
            if upper[1] > lower[0] + 0.5:  # half a PDF point for font rounding
                raise ValueError(f"{path}: overlapping tick labels {upper} and {lower}")
        print(f"{path.name}: {len(boxes)} distinct, separated tick labels")


if __name__ == "__main__":
    for size in ("default", "expanded"):
        check_page(Path(sys.argv[1]) / f"{size}.pdf")
