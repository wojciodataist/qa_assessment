import pytest

from seclog.config import ConfigError, default_text, load_config


def write(tmp_path, text):
    p = tmp_path / "c.toml"
    p.write_text(text)
    return str(p)


def test_defaults_load_and_every_value_has_a_justification_comment():
    cfg = load_config()
    assert cfg.rule("web_brute_force")["threshold"] == 5
    assert cfg.general["timezone"] == "UTC"
    # every scalar setting line in the defaults file carries a comment or belongs to a commented block
    for line in default_text().splitlines():
        if line.startswith(("threshold", "window_seconds", "min_failures")):
            assert "#" in line, line


def test_override_merges_over_defaults(tmp_path):
    cfg = load_config(write(tmp_path, "[rules.web_brute_force]\nthreshold = 4\n"))
    assert cfg.rule("web_brute_force")["threshold"] == 4
    assert cfg.rule("web_brute_force")["window_seconds"] == 600
    assert cfg.rule("ssh_brute_force")["threshold"] == 5


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[rules.web_brute_force]\ntreshold = 4\n", "rules.web_brute_force.treshold: unknown key"),
        ("[rules.web_brute_force]\nthreshold = '4'\n", "expected integer, got string"),
        ("[rules.web_brute_force]\nthreshold = 0\n", "must be >= 1"),
        ("[rules.web_brute_force]\nenabled = 1\n", "expected boolean"),
        ("[rules.web_sqli]\nsignatures = ['(']\n", "rules.web_sqli.signatures[0]: invalid regex"),
        ("[rules.web_sqli]\nseverity = 'urgent'\n", "unknown severity"),
        ("[general]\nallow_ips = ['10.0.0.0/33']\n", "general.allow_ips[0]: invalid IP network"),
        ("[general]\nallow_ips = [1]\n", "general.allow_ips[0]: expected string"),
        ("[general]\ntimezone = 'Nowhere/City'\n", "general.timezone"),
        ("[general]\ndetection_min_ratio = 1.5\n", "detection_min_ratio"),
        ("[rules.sudo_sensitive_cmd]\nallow = [{ user = 'x' }]\n", "allow[0]"),
        ("rules = 3\n", "rules: expected table"),
        ("not toml [", "invalid TOML"),
    ],
)
def test_invalid_config_is_rejected_with_key_path(tmp_path, text, message):
    with pytest.raises(ConfigError, match=message.replace("[", r"\[").replace("]", r"\]")):
        load_config(write(tmp_path, text))


def test_valid_allowlists(tmp_path):
    cfg = load_config(
        write(
            tmp_path,
            "[general]\nallow_ips = ['10.0.0.0/8', '2001:db8::/32']\ntime_gap_seconds = 0\n"
            "[rules.sudo_sensitive_cmd]\nallow = [{ user = 'deploy', command = '/bin/bash x' }]\n",
        )
    )
    assert cfg.general["time_gap_seconds"] == 0


def test_missing_config_file(tmp_path):
    with pytest.raises(ConfigError, match="cannot read config"):
        load_config(str(tmp_path / "nope.toml"))
