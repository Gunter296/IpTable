from itable_parser.sections.host import parse_packages, parse_systemd


def test_package_fields_and_iso_time():
    r = parse_packages(["PKG|bash|4.2.46-35.el7_9|x86_64|1600000000"])[0]
    assert r == {"name": "bash", "version": "4.2.46-35.el7_9", "arch": "x86_64", "install_time": "2020-09-13T12:26:40Z"}


def test_multiple_versions_kept():
    r = parse_packages(["PKG|kernel|3.10.0-1127|x86_64|1590000000", "PKG|kernel|3.10.0-1160|x86_64|1600000000"])
    assert [x["version"] for x in r] == ["3.10.0-1127", "3.10.0-1160"]


def test_bad_install_time_is_none():
    assert parse_packages(["PKG|x|1|noarch|"])[0]["install_time"] is None


def test_chkconfig_line():
    s = parse_systemd(["acpid          \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off"])[0]
    assert (s["unit"], s["enabled"], s["load"], s["active"], s["sub"]) == ("acpid", "enabled", None, None, None)
    assert s["runlevels"] == "0:off,1:off,2:on,3:on,4:on,5:on,6:off"


def test_chkconfig_disabled_when_3_off():
    assert parse_systemd(["ntpd 0:off 1:off 2:off 3:off 4:off 5:off 6:off"])[0]["enabled"] == "disabled"


def test_unit_file_only_has_null_state():
    u = parse_systemd(["UF|cron.service|disabled"])[0]
    assert (u["enabled"], u["load"], u["active"], u["sub"], u["runlevels"]) == ("disabled", None, None, None, None)
