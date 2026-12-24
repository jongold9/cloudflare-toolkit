import http.client
import re
import subprocess
import sys
from urllib.parse import urlencode

import pytest
from fake_api import TOKEN


class Page:
    def __init__(self, port):
        self.port = port

    def request(self, method="GET", path="/", body=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        headers = {k.replace("_", "-"): v for k, v in headers.items()}
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        text = response.read().decode()
        connection.close()
        assert TOKEN not in text + str(response.headers)
        return response, text

    def csrf(self):
        return re.search(r'name="csrf" value="([^"]+)"', self.request()[1])[1]

    def purge(self, targets, csrf=None, **headers):
        form = urlencode({"csrf": self.csrf() if csrf is None else csrf, "targets": targets})
        return self.request("POST", "/purge", form, **headers)


@pytest.fixture
def web(api, env):
    api.add_zone("example.com")
    api.add_zone("example.net")
    command = [sys.executable, "-m", "cft", "web", "--port", "0", "--allow-host", "purge.example"]
    process = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env
    )
    first_line = process.stdout.readline()
    assert first_line.startswith("Listening on http://127.0.0.1:")
    yield Page(int(first_line.rsplit(":", 1)[1]))
    process.terminate()
    out, err = process.communicate(timeout=10)
    assert process.returncode == 0
    assert TOKEN not in out + err
    assert "Traceback" not in err


def test_result_for_every_line(api, web):
    lines = [
        "example.net",
        "https://www.example.com/a.css",
        "missing.example",
        "www.example.com",
        "https://example.com/b.css?x=1&y=2",
        "https://missing.example/",
    ]
    response, text = web.purge("\r\n".join(lines))
    assert response.status == 200
    rows = re.findall(r"<tr><td>(.*?)</td><td.*?>(.*?)</td></tr>", text)
    assert [line.replace("&amp;", "&") for line, _ in rows] == lines
    assert [status.split(":")[0] for _, status in rows] == [
        "OK", "OK", "Failed", "Failed", "OK", "Failed",
    ]  # fmt: skip
    assert [body for _, _, _, body in api.writes()] == [
        {"purge_everything": True},
        {"files": [lines[1], lines[4]]},
    ]


def test_input_is_escaped(web):
    evil = '</textarea><script>alert(1)</script>"'
    _, text = web.purge(evil)
    assert "<script>" not in text
    assert text.count("&lt;script&gt;alert(1)&lt;/script&gt;&quot;") == 2


def test_api_error_is_escaped(api, web):
    api.fail(
        "POST",
        "purge",
        200,
        body='{"success": false, "errors": [{"code": 1, "message": "<img src=x>"}]}',
    )
    _, text = web.purge("example.com")
    assert "&lt;img src=x&gt;" in text and "<img" not in text


@pytest.mark.parametrize("csrf", ["", "wrong", "é"])
def test_post_without_the_form_token_is_refused(api, web, csrf):
    assert web.purge("example.com", csrf=csrf)[0].status == 403
    assert api.requests == []


@pytest.mark.parametrize(
    "origin", ["https://evil.example", "null", "http://127.0.0.1:1", "http://[::1"]
)
def test_post_from_another_origin_is_refused(api, web, origin):
    assert web.purge("example.com", Origin=origin)[0].status == 403
    assert api.requests == []


def test_post_from_the_page_itself_is_accepted(web):
    assert web.purge("example.com", Origin=f"http://127.0.0.1:{web.port}")[0].status == 200


@pytest.mark.parametrize(
    "host",
    [
        "evil.example",
        "evil.example:8080",
        "",
        "localhost.evil",
        "[x",
        "evil@localhost",
        "localhost/x",
    ],
)
def test_dns_rebinding_gets_neither_the_page_nor_a_purge(api, web, host):
    response, text = web.request(Host=host)
    assert response.status == 403
    assert "csrf" not in text
    assert web.purge("example.com", Host=host)[0].status == 403
    assert api.requests == []


@pytest.mark.parametrize("host", ["localhost:9999", "127.0.0.1", "Purge.Example"])
def test_expected_hosts_are_accepted(web, host):
    assert web.request(Host=host)[0].status == 200


def test_security_headers(web):
    headers = web.request()[0].headers
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"


def test_limits_and_unknown_paths(api, web):
    assert web.request("POST", "/purge", "x" * 300_000)[0].status == 413
    assert web.request("POST", "/purge", iter([b"x"]))[0].status == 411
    assert web.purge("\n".join(f"{n}.example" for n in range(501)))[0].status == 413
    assert web.request(path="/purge")[0].status == 404
    assert web.request("POST", "/", "x")[0].status == 404
    assert api.requests == []


def test_url_hosts_that_are_not_valid_zone_names(api, web):
    urls = ["https://my_app.example.com/a.css", "https://example.com./b.css"]
    _, text = web.purge("\n".join(urls))
    assert "Failed" not in text
    assert [body for _, _, _, body in api.writes()] == [{"files": urls}]
