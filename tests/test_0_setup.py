"""Runs first when tests are discovered: no test may write to the real result cache."""
import os

os.environ["HARVEST_NO_CACHE"] = "1"
