"""Trusted fixture-only oracle; never imports arbitrary unapproved code."""
import json
import pathlib
import runpy
import sys

case, root = sys.argv[1:3]
app = runpy.run_path(str(pathlib.Path(root) / "app.py"))

def acceptance():
    return app["shipping_fee"](50) == 0

def regression():
    return app["shipping_fee"](49) == 4 and app["shipping_fee"](55) == 0

def negative():
    try:
        app["validate_total"](-1)
    except ValueError:
        return True
    return False

def existing_unit():
    sys.path.insert(0, str(pathlib.Path(root)))
    try:
        runpy.run_path(str(pathlib.Path(root) / "tests/test_baseline.py"))["test_positive"]()
        return True
    except AssertionError:
        return False
    finally:
        sys.path.pop(0)

cases = {"boundary": acceptance, "regression": regression, "negative": negative, "existing_unit": existing_unit}
try:
    success = cases[case]()
except Exception:
    sys.exit(2)
print(json.dumps({"case": case, "passed": success}, sort_keys=True))
sys.exit(0 if success else 1)
