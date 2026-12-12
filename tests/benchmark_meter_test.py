"""Bounded loopback checks of the benchmark's ordinary HTTP meter."""
import contextlib
import http.client
import http.server
import socket
import unittest

from benchmark import Meter, RegistryReader, serve


PAYLOAD = b"native-cache-payload\n"


class Fixture(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def respond(self):
        assert self.connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY)
        if self.headers.get("X-Request-Hop") is not None:
            self.send_error(400, "request hop header reached backend")
            return
        status = {"/204": 204, "/304": 304}.get(self.path, 200)
        self.send_response(status)
        self.send_header("ETag", '"fixture"')
        self.send_header("Docker-Content-Digest", "sha256:fixture")
        self.send_header("X-Fixture-Hop", "remove")
        closes = self.path in ("/close", "/truncated")
        self.send_header("Connection", "close, X-Fixture-Hop" if closes else "X-Fixture-Hop")
        if self.path == "/chunked":
            self.send_header("Transfer-Encoding", "chunked")
        elif self.path != "/close" and status != 204:
            self.send_header("Content-Length", str(len(PAYLOAD)))
        self.end_headers()
        if self.command == "HEAD" or status in (204, 304):
            return
        if self.path == "/chunked":
            for offset in range(0, len(PAYLOAD), 5):
                chunk = PAYLOAD[offset:offset + 5]
                self.wfile.write((format(len(chunk), "x") + "\r\n").encode("ascii"))
                self.wfile.write(chunk)
                self.wfile.write(b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        elif self.path == "/truncated":
            self.wfile.write(PAYLOAD[:3])
        else:
            self.wfile.write(PAYLOAD)
        self.wfile.flush()
        if closes:
            self.close_connection = True

    do_GET = respond
    do_HEAD = respond


@contextlib.contextmanager
def endpoints():
    meter = Meter()
    with serve(Fixture, Meter()) as backend, \
         serve(RegistryReader, meter, upstream_port=backend) as proxy:
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", proxy, timeout=5)) as client:
            yield client, meter


class MeterTests(unittest.TestCase):
    def response(self, client, method, path, status=200, body=PAYLOAD, chunked=False, length=None):
        client.request(method, path, headers={"Connection": "keep-alive, X-Request-Hop",
                                              "X-Request-Hop": "remove"})
        response = client.getresponse()
        self.assertEqual(response.status, status)
        self.assertEqual(response.getheader("ETag"), '"fixture"')
        self.assertEqual(response.getheader("Docker-Content-Digest"), "sha256:fixture")
        self.assertIsNone(response.getheader("X-Fixture-Hop"))
        self.assertIsNone(response.getheader("Connection"))
        self.assertEqual(response.getheader("Transfer-Encoding"), "chunked" if chunked else None)
        self.assertEqual(response.getheader("Content-Length"), length)
        offset = 0
        for chunk in iter(lambda: response.read(7), b""):
            self.assertEqual(chunk, body[offset:offset + len(chunk)])
            offset += len(chunk)
        self.assertEqual(offset, len(body))

    def test_persistent_framing_and_backend_reconnect(self):
        with endpoints() as (client, meter):
            length = str(len(PAYLOAD))
            self.response(client, "GET", "/fixed", length=length)
            self.response(client, "HEAD", "/fixed", body=b"", length=length)
            self.response(client, "GET", "/chunked", chunked=True)
            self.response(client, "GET", "/close", chunked=True)
            self.response(client, "GET", "/fixed", length=length)
            receipt = meter.since(0)
            for event in receipt["events"]:
                self.assertLessEqual(event["started_ns"], event["upstream_headers_ns"])
                self.assertLessEqual(event["upstream_headers_ns"], event["headers_sent_ns"])
                self.assertLessEqual(event["headers_sent_ns"], event["finished_ns"])
            self.assertEqual(receipt["requests"], 5)
            self.assertEqual(receipt["response_body_bytes"], 4 * len(PAYLOAD))
            self.assertEqual(receipt["downstream_connections"], 1)
            self.assertEqual(receipt["upstream_connections"], 2)
            events = receipt["events"]
            self.assertEqual(len({row["upstream_connection"] for row in events[:4]}), 1)
            self.assertNotEqual(events[3]["upstream_connection"], events[4]["upstream_connection"])

    def test_bodyless_responses_preserve_reuse(self):
        with endpoints() as (client, meter):
            self.response(client, "GET", "/204", status=204, body=b"")
            self.response(client, "GET", "/304", status=304, body=b"", length=str(len(PAYLOAD)))
            self.response(client, "GET", "/fixed", length=str(len(PAYLOAD)))
            receipt = meter.since(0)
            self.assertEqual(receipt["requests"], 3)
            self.assertEqual(receipt["response_body_bytes"], len(PAYLOAD))
            self.assertEqual(receipt["downstream_connections"], 1)
            self.assertEqual(receipt["upstream_connections"], 1)

    def test_truncated_response_invalidates_receipt(self):
        with endpoints() as (client, meter):
            client.request("GET", "/truncated")
            response = client.getresponse()
            self.assertEqual(response.status, 200)
            count = 0
            for chunk in iter(lambda: response.read(7), b""):
                count += len(chunk)
            self.assertEqual(count, 3)
            with self.assertRaisesRegex(RuntimeError, "benchmark proxy failed.*IncompleteRead"):
                meter.since(0)
            with meter.lock:
                self.assertEqual(len(meter.events), 1)
                self.assertEqual(meter.events[0]["response_body_bytes"], 3)
                self.assertIsNotNone(meter.events[0]["proxy_error"])


if __name__ == "__main__":
    unittest.main()
