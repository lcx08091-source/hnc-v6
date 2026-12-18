"""Rebuild the small WOFF data URL in liquid.css. No font tool is needed at runtime.

python tools/ui_mock/readout_font.py 'Inter[opsz,wght].ttf'
Tested with fonttools 4.61.1. See THIRD_PARTY_NOTICES.md for source and licensing.
"""
import argparse
import base64
import hashlib
from io import BytesIO
from pathlib import Path
import re

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont


ROOT = Path(__file__).resolve().parents[2]
SOURCE_SHA = "29160a80ff49ddcab2c97711247e08b1fab27a484a329ce8b813d820dc559031"


def generate(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != SOURCE_SHA:
        raise ValueError("Unexpected Inter source. Check the licence and version before updating.")
    source = TTFont(path, recalcTimestamp=False)
    font = instantiateVariableFont(source, {"opsz": 24, "wght": (400, 720)}, inplace=True)
    options = subset.Options()
    options.name_IDs = [0, 1, 2, 3, 4, 5, 6, 13, 14, 16, 17]
    options.layout_features = ["tnum", "kern"]
    options.hinting = False
    cutter = subset.Subsetter(options)
    cutter.populate(text="0123456789.,")
    cutter.subset(font)
    name = font["name"]
    for index in [1, 3, 4, 6, 16]:
        name.removeNames(nameID=index)
        name.setName("HNCReadout" if index == 6 else "HNC Readout", index, 3, 1, 1033)
    # The licence travels with the subset, including in the one-file preview.
    name.setName((ROOT/"LICENSES/Inter-OFL.txt").read_text(), 13, 3, 1, 1033)
    font.flavor = "woff"
    out = BytesIO()
    font.save(out)
    return base64.b64encode(out.getvalue()).decode("ascii")


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("source", type=Path)
    url = generate(args.parse_args().source)
    css = ROOT/"webroot/css/liquid.css"
    text, count = re.subn(r'(?<=data:font/woff;base64,)[a-zA-Z0-9+/=]*', url, css.read_text())
    if count != 1:
        raise RuntimeError("Expected one readout font")
    css.write_text(text)
