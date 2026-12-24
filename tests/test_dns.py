import pytest

OLD, NEW = "192.0.2.10", "198.51.100.20"


def summary(zone):
    return sorted((r["type"], r["name"], r["content"], r["proxied"]) for r in zone["records"])


WANTED = [("A", "example.com", NEW, True), ("CNAME", "www.example.com", "example.com", True)]


def test_set_creates_then_reports_unchanged(api, cft):
    zone = api.add_zone("example.com")
    dry = cft("dns", "set", "example.com", NEW)
    assert dry.returncode == 0
    assert "create    A example.com" in dry.stdout and "Dry run" in dry.stdout
    assert api.writes() == []

    assert "created   A example.com" in cft("dns", "set", "example.com", NEW, "--apply").stdout
    assert summary(zone) == WANTED

    writes = len(api.writes())
    again = cft("dns", "set", "example.com", NEW, "--apply")
    assert again.stdout.count("unchanged") == 2
    assert len(api.writes()) == writes


def test_set_updates_in_place_and_keeps_other_records(api, cft):
    zone = api.add_zone(
        "example.com",
        [
            ("TXT", "example.com", "v=spf1 -all"),
            ("MX", "example.com", "mail.example.com"),
            ("A", "example.com", OLD, {"comment": "web server"}),
            ("CNAME", "www.example.com", "example.com", {"proxied": True}),
        ],
    )
    result = cft("dns", "set", "example.com", NEW, "--apply")
    assert f"updated   A example.com -> {NEW} (proxied), was {OLD}, not proxied" in result.stdout
    assert "unchanged CNAME" in result.stdout
    assert summary(zone) == sorted(
        [
            *WANTED,
            ("TXT", "example.com", "v=spf1 -all", False),
            ("MX", "example.com", "mail.example.com", False),
        ]
    )
    assert zone["records"][2]["comment"] == "web server"


@pytest.mark.parametrize(
    ("record", "message"),
    [
        (("CNAME", "example.com", "other.example"), "already has CNAME"),
        (("AAAA", "example.com", "2001:db8::1"), "already has AAAA"),
        (("A", "www.example.com", OLD), "already has A "),
        (("A", "example.com", "192.0.2.99"), "has 2 A records"),
    ],
)
def test_set_refuses_conflicts_without_touching_anything(api, cft, record, message):
    api.add_zone("example.com", [("A", "example.com", OLD), record])
    result = cft("dns", "set", "example.com", NEW, "--apply")
    assert result.returncode == 1
    assert message in result.stdout
    assert api.writes() == []


@pytest.mark.parametrize("ip", ["2001:db8::1", "example.com", "192.0.2.300"])
def test_set_needs_an_ipv4_address(api, cft, ip):
    api.add_zone("example.com")
    assert cft("dns", "set", "example.com", ip, "--apply").returncode == 2
    assert api.requests == []


def test_replace_ip_everywhere_across_pages(api, cft):
    zones = [
        api.add_zone(
            f"site{z}.example",
            [("A", f"host{n}.site{z}.example", OLD, {"proxied": n % 2 == 0}) for n in range(5)]
            + [("A", f"other.site{z}.example", "203.0.113.5"), ("TXT", f"site{z}.example", OLD)],
        )
        for z in range(5)
    ]
    before = [summary(z) for z in zones]
    dry = cft("dns", "replace-ip", OLD, NEW)
    assert dry.stdout.count("update ") == 25
    assert api.writes() == []

    result = cft("dns", "replace-ip", OLD, NEW, "--apply")
    assert result.returncode == 0, result.stdout
    assert result.stdout.count("updated ") == 25
    assert {tuple(body) for _, _, _, body in api.writes()} == {("type", "content")}
    for zone, old in zip(zones, before, strict=True):
        expected = [(t, n, NEW if (t, c) == ("A", OLD) else c, p) for t, n, c, p in old]
        assert summary(zone) == sorted(expected)

    assert "nothing to change" in cft("dns", "replace-ip", OLD, NEW, "--apply").stdout


def test_replace_ip_only_in_given_domains(api, cft):
    first = api.add_zone("example.com", [("A", "example.com", OLD)])
    second = api.add_zone("example.net", [("A", "example.net", OLD)])
    assert cft("dns", "replace-ip", OLD, NEW, "example.net", "--apply").returncode == 0
    assert first["records"][0]["content"] == OLD
    assert second["records"][0]["content"] == NEW


def test_replace_ip_with_an_empty_file_does_not_mean_everything(api, cft, tmp_path):
    api.add_zone("example.com", [("A", "example.com", OLD)])
    file = tmp_path / "domains.txt"
    file.write_text("# nothing yet\n")
    assert cft("dns", "replace-ip", OLD, NEW, "--file", file, "--apply").returncode == 2
    assert api.requests == []


def test_replace_ip_with_an_empty_file_name_does_not_mean_everything(api, cft):
    api.add_zone("example.com", [("A", "example.com", OLD)])
    assert cft("dns", "replace-ip", OLD, NEW, "--file", "", "--apply").returncode == 2
    assert api.requests == []


def test_replace_ip_stops_before_creating_a_duplicate(api, cft):
    records = [
        ("A", "a.example.com", OLD),
        ("A", "b.example.com", OLD),
        ("A", "b.example.com", NEW),
    ]
    api.add_zone("example.com", records)
    result = cft("dns", "replace-ip", OLD, NEW, "--apply")
    assert result.returncode == 1
    assert "b.example.com already has both addresses" in result.stdout
    assert api.writes() == []
