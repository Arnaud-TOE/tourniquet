from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GATE = ROOT / "judge" / "bin"
HAS_GATE = (GATE / "gate.exe").exists() or (GATE / "gate").exists()


@pytest.mark.skipif(not HAS_GATE, reason="gate proxy not built")
def test_frozen_patch_counts_then_blocks_through_the_real_proxy():
    from tourniquet.demo import run

    s = run("pool-c", "CVE-2026-39938", "E5")
    c, b = s["count_mode"], s["block_mode"]
    assert c["benign_200"] == "9/9" and c["attack_200"].split("/")[0] == c["attack_200"].split("/")[1]
    assert c["patch_hits_logged"] >= 1
    assert b["benign_200"] == "9/9" and b["probe_403"] == "1/1"
    assert b["mutations_403"].split("/")[0] == b["mutations_403"].split("/")[1]
