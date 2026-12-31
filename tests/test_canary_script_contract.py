from pathlib import Path


def test_canary_script_has_explicit_opt_in_and_no_candidate_execution():
    script = Path("scripts/run_docker_canaries.sh").read_text()
    assert "AVH_CANARY_OPT_IN" in script
    assert "docker image inspect" in script
    assert "--pull=never" in script
    assert "--network=none" in script
    assert "--read-only" in script
    assert "--cap-drop=ALL" in script
    assert "--security-opt=no-new-privileges" in script
    assert "--user=65534:65534" in script
    assert "--pids-limit=32" in script
    assert "--memory=128m" in script
    assert "--cpus=0.5" in script
    assert "Three live probes passed. NOT a complete isolation attestation." in script
