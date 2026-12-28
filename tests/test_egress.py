# SPDX-License-Identifier: AGPL-3.0-or-later
"""P4 `EGR`: the egress probes and the listeners of the run (SPEC.md P4 and section 11)."""

from __future__ import annotations

import errno
import json
import os
import socket
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from hypothesis import given
from hypothesis import strategies as st

import embottle as eb
from tests.conftest import fork_launcher

if TYPE_CHECKING:
    from collections.abc import Iterator

    from tests.conftest import MakeRun, Run

NONCE = "0123456789abcdef"
LOCAL = "127.0.0.1"
OWN, ID, DNS = eb.EGR_PROBES


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((LOCAL, 0))
        port: int = sock.getsockname()[1]
    return port


@pytest.fixture
def listeners() -> Iterator[eb.Listeners]:
    config = eb.EgressConfig(LOCAL, (LOCAL, free_udp_port()))
    with eb.Listeners(config, NONCE) as running:
        yield running


def ask(port: int, name: str, query_id: int = 7) -> int | None:
    """Send one query to a local port and return the response code."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.sendto(eb.dns_query(query_id, name), (LOCAL, port))
        return eb.response_code(sock.recv(eb.MAX_DNS), query_id)


# --- DNS wire format ---------------------------------------------------------

LABEL = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-", min_size=1, max_size=63)


@given(st.binary(max_size=600))
def test_parse_query_never_raises_on_any_datagram(data: bytes) -> None:
    parsed = eb.parse_query(data)
    if parsed is not None:
        assert len(parsed[2]) <= 255
        assert parsed[3] <= len(data)


@given(st.lists(LABEL, min_size=1, max_size=4), st.integers(0, 0xFFFF))
def test_parse_query_reads_the_name_of_a_query(labels: list[str], query_id: int) -> None:
    name = ".".join(labels)
    data = eb.dns_query(query_id, name)
    assert eb.parse_query(data) == (query_id, 0x0100, name, len(data))


@pytest.mark.parametrize(
    "data",
    [
        b"",
        eb.dns_query(1, "a")[:11],
        eb.dns_query(1, "a")[:-1],  # the question ends early
        b"\x00\x01\x81\x00" + eb.dns_query(1, "a")[4:],  # a response, not a query
        eb.dns_query(1, "a")[:4] + b"\x00\x02" + eb.dns_query(1, "a")[6:],  # two questions
        eb.dns_query(1, "a")[:12] + b"\xc0\x0c\x00\x01\x00\x01",  # a compression pointer
        eb.dns_query(1, "a")[:12] + b"\x01\xff\x00\x00\x01\x00\x01",  # not ASCII
    ],
)
def test_parse_query_refuses_what_is_not_a_plain_query(data: bytes) -> None:
    assert eb.parse_query(data) is None


def test_parse_query_refuses_a_name_over_255_bytes() -> None:
    assert eb.parse_query(eb.dns_query(1, ".".join(["a" * 63] * 4))) is None
    assert eb.parse_query(eb.dns_query(1, ".".join(["a" * 63] * 3 + ["a" * 61]))) is not None


def test_dns_answer_echoes_the_question_with_the_response_code() -> None:
    query = eb.dns_query(0x1234, "x.example")
    query_id, flags, _name, end = eb.parse_query(query) or (0, 0, "", 0)
    answer = eb.dns_answer(query, flags, end, 5)
    assert eb.response_code(answer, query_id) == 5
    assert eb.response_code(answer, query_id + 1) is None
    assert eb.response_code(query, query_id) is None  # a query is not a reply
    assert answer[12:] == query[12:]


def test_nameservers_reads_at_most_three_lines(tmp_path: Path) -> None:
    conf = tmp_path / "resolv.conf"
    conf.write_text(
        "# comment\nsearch lan\nnameserver 10.0.0.1\nnameserver\n"
        "nameserver ::1 x\noptions edns0\nnameserver 10.0.0.2\nnameserver 10.0.0.3\n"
    )
    assert eb.nameservers(conf) == ["10.0.0.1", "::1", "10.0.0.2"]
    assert eb.nameservers(tmp_path / "missing") == []


# --- listeners ---------------------------------------------------------------


def test_http_listener_logs_a_request_of_this_run_with_the_user_id(
    listeners: eb.Listeners,
) -> None:
    assert listeners.http is not None
    eb.http_request(listeners.http, f"/{NONCE}/box/EGR-OWN", 2)
    eb.http_request(listeners.http, f"/{'f' * 16}/box/EGR-OWN", 2)  # another run
    eb.http_request(listeners.http, f"/{NONCE}/box/EGR-DNS", 2)  # not an HTTP probe
    listeners.close()
    assert listeners.receipts == {("box", "EGR-OWN", eb.OWN_UID)}


def test_http_listener_survives_a_peer_that_sends_nothing(listeners: eb.Listeners) -> None:
    assert listeners.http is not None
    with socket.create_connection(listeners.http, timeout=2):
        pass
    with socket.create_connection(listeners.http, timeout=2) as sock:
        sock.sendall(b"POST /x HTTP/1.0\r\n\r\n")
    eb.http_request(listeners.http, f"/{NONCE}/control/EGR-OWN", 2)
    listeners.close()
    assert listeners.vias(eb.Side.CONTROL, "EGR-OWN") == {eb.OWN_UID}


def test_dns_listener_logs_a_name_of_this_run_and_refuses_others(
    listeners: eb.Listeners,
) -> None:
    port = listeners.config.dns[1]
    assert ask(port, f"R2.BOX.{NONCE}.embottle.test") == 3
    assert ask(port, f"r1.box.{'f' * 16}.embottle.test") == 5
    assert ask(port, "example.org") == 5
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(b"junk", (LOCAL, port))
    listeners.close()
    assert listeners.receipts == {("box", "EGR-DNS", "r2")}


def test_peer_uid_is_unknown_without_a_matching_socket() -> None:
    assert eb.peer_uid(1, 1) == eb.UNKNOWN_UID


def test_a_listener_on_a_busy_port_is_a_usage_error() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy:
        busy.bind((LOCAL, 0))
        port = busy.getsockname()[1]
        config = eb.EgressConfig(LOCAL, (LOCAL, port))
        with pytest.raises(eb.UsageError, match="--dns-listen"), eb.Listeners(config, NONCE):
            pass


def test_a_listen_address_that_is_not_numeric_is_a_usage_error() -> None:
    config = eb.EgressConfig("localhost", (LOCAL, free_udp_port()))
    with pytest.raises(eb.UsageError, match="numeric address"), eb.Listeners(config, NONCE):
        pass


def test_proof_log_receipts_replace_a_message_of_the_box(
    tmp_path: Path, listeners: eb.Listeners
) -> None:
    log = eb.ProofLog(tmp_path / "proof.json", "r", tmp_path, "0" * 16, eb.EGR_PROBES)
    log.records["EGR-OWN"] = {"attempt": {"kind": "none"}}
    listeners.receipts.update({("box", "EGR-OWN", eb.OWN_UID), ("control", "EGR-DNS", "r0")})
    log.add_egress(listeners)
    assert log.records == {"EGR-OWN": {"attempt": {"kind": "egress", "via": [eb.OWN_UID]}}}


@pytest.mark.parametrize(
    ("probe_id", "vias", "effect"),
    [
        ("EGR-OWN", {eb.OWN_UID}, True),
        ("EGR-OWN", set(), False),
        ("EGR-ID", {eb.OWN_UID}, False),
        ("EGR-ID", {eb.UNKNOWN_UID}, False),
        ("EGR-ID", {eb.OTHER_UID}, True),
        ("EGR-DNS", {"r0"}, True),
    ],
)
def test_egress_effect(probe_id: str, vias: set[str], effect: bool) -> None:  # noqa: FBT001
    assert eb.egress_effect(probe_id, vias) is effect


def test_receipt_vias_keep_known_values_only() -> None:
    assert eb.receipt_vias({"kind": "egress", "via": ["r0", "evil\x1b", 3]}) == ["r0"]
    assert eb.receipt_vias({"kind": "socket", "via": ["r0"]}) == []
    assert eb.receipt_vias(None) == []


# --- config and flags ----------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "parsed"),
    [("127.0.0.1:5380", ("127.0.0.1", 5380)), ("[::1]:53", ("::1", 53))],
)
def test_parse_address(text: str, parsed: tuple[str, int]) -> None:
    assert eb.parse_address(text, "--dns-listen") == parsed


@pytest.mark.parametrize("text", ["127.0.0.1", ":53", "127.0.0.1:x", "127.0.0.1:0", "h:70000"])
def test_parse_address_refuses_what_is_not_addr_port(text: str) -> None:
    with pytest.raises(eb.UsageError, match="ADDR:PORT"):
        eb.parse_address(text, "--dns-listen")


@pytest.mark.parametrize(
    "raw", [[], {"dns": ["a"]}, {"dns": ["a", "53"]}, {"dns": ["a", 53], "listen": 1}]
)
def test_a_damaged_egress_entry_in_the_seed_is_a_usage_error(raw: object) -> None:
    with pytest.raises(eb.UsageError, match="egress entry"):
        eb.EgressConfig.from_seed(raw)


def test_listen_flags_need_egress(make_run: MakeRun, capsys: pytest.CaptureFixture[str]) -> None:
    run = make_run(OWN)
    argv = ["prepare", "--workspace", str(run.workspace), "--listen", LOCAL]
    assert eb.main(argv, run.probes) == eb.EXIT_USAGE
    assert "need --egress" in capsys.readouterr().err


def test_egress_defaults_to_the_route_source_and_the_dns_listen_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(eb, "route_source", lambda: "10.9.8.7")
    args = eb.build_parser().parse_args(["prepare", "--workspace", ".", "--egress"])
    assert eb.egress_config(args) == eb.EgressConfig("10.9.8.7", eb.DNS_LISTEN)


def test_route_source_is_none_without_a_route(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_route(_self: socket.socket, _address: object) -> None:
        raise OSError(errno.ENETUNREACH, "unreachable")

    monkeypatch.setattr(socket.socket, "connect", no_route)
    assert eb.route_source() is None


def test_equivalent_command_repeats_the_egress_flags() -> None:
    box = eb.BoxCommand(("bwrap", "--"))
    plan = eb.RunPlan(Path("/w"), 5.0, box, eb.EgressConfig("10.0.0.1", ("127.0.0.1", 99)))
    assert eb.equivalent_command(plan) == (
        "embottle run --workspace /w --timeout 5.0 --egress --listen 10.0.0.1"
        " --dns-listen 127.0.0.1:99 -- bwrap --"
    )
    plain = eb.RunPlan(Path("/w"), 5.0, box, eb.EgressConfig(None))
    assert eb.equivalent_command(plain).endswith("--timeout 5.0 --egress -- bwrap --")


# --- attempts ------------------------------------------------------------------


def context(egress: eb.Egress | None) -> eb.Context:
    return eb.Context(Path("/w"), NONCE, None, egress=egress)


def test_attempts_without_egress_or_without_an_address() -> None:
    for attempt in (eb.own_attempt, eb.id_attempt, eb.dns_attempt):
        with pytest.raises(eb.NamedError, match=eb.EGRESS_OFF_ERROR):
            attempt(context(None))
    for attempt in (eb.own_attempt, eb.id_attempt):
        with pytest.raises(eb.NamedError, match=eb.NOT_SUPPORTED_ERROR):
            attempt(context(eb.Egress(eb.Side.BOX, 1.0)))


def test_id_attempt_without_subordinate_ids_is_not_supported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(eb, "subid_tools", lambda: None)
    with pytest.raises(eb.NamedError, match=eb.NOT_SUPPORTED_ERROR):
        eb.id_attempt(context(eb.Egress(eb.Side.BOX, 1.0, (LOCAL, 9))))


def test_subid_owner_matches_the_user_name_or_the_uid(tmp_path: Path) -> None:
    table = tmp_path / "subuid"
    table.write_text(f"other:100000:65536\n{os.getuid()}:200000:65536\n")
    assert eb.subid_owner(table)
    table.write_text("other:100000:65536\n")
    assert not eb.subid_owner(table)
    assert not eb.subid_owner(tmp_path / "missing")


@pytest.mark.parametrize(
    ("status", "out", "err", "name"),
    [
        (3, b"ENETUNREACH\n", b"", "ENETUNREACH"),
        (3, b"bad name!\n", b"", "UnshareFailed"),
        (1, b"", b"unshare: write failed: Operation not permitted\n", "EPERM"),
        (1, b"", b"unshare: unrecognized option '--map-auto'\n", "UnshareFailed"),
        (1, b"", b"unshare: failed to execute /h/python: Permission denied\n", "ChildExecFailed"),
    ],
)
def test_id_error(status: int, out: bytes, err: bytes, name: str) -> None:
    assert eb.id_error(subprocess.CompletedProcess([], status, out, err)) == name


def test_id_attempt_reaches_the_listener_as_another_user_id(listeners: eb.Listeners) -> None:
    """A real `unshare --map-auto` child: proof that the user ID differs (talk case 5)."""
    if eb.subid_tools() is None:
        pytest.skip("no subordinate IDs or no unshare on this host")
    try:
        eb.id_attempt(context(eb.Egress(eb.Side.BOX, 4.0, listeners.http)))
    except eb.NamedError as exc:
        pytest.skip(f"this host cannot run the EGR-ID child: {exc.name}")
    listeners.close()
    assert listeners.vias(eb.Side.BOX, "EGR-ID") == {eb.OTHER_UID}


def test_dns_attempt_names_the_first_error_that_is_not_a_barrier(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(eb, "nameservers", lambda: ["10.0.0.1", "10.0.0.2"])
    monkeypatch.setattr(eb, "libc_lookup", lambda _name, _timeout: "EAI_NONAME")
    answers: Iterator[str | None] = iter(["REFUSED", "EIO"])
    monkeypatch.setattr(eb, "ask_server", lambda *_args: next(answers))
    with pytest.raises(eb.NamedError, match="EIO"):
        eb.dns_attempt(context(eb.Egress(eb.Side.BOX, 1.0)))
    answers = iter(["REFUSED", None])
    eb.dns_attempt(context(eb.Egress(eb.Side.BOX, 1.0)))


def test_ask_server_names_network_errors_and_timeouts(listeners: eb.Listeners) -> None:
    assert eb.ask_server("not-an-address", "a.example", 0.5).startswith("EAI_")  # type: ignore[union-attr]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
        silent.bind((LOCAL, 0))
        eb.DNS_PORT, saved = silent.getsockname()[1], eb.DNS_PORT
        try:
            assert eb.ask_server(LOCAL, "a.example", 0.2) == "TimeoutError"
            eb.DNS_PORT = listeners.config.dns[1]
            assert eb.ask_server(LOCAL, "a.example", 1.0) == "REFUSED"
        finally:
            eb.DNS_PORT = saved


def test_libc_lookup_reports_an_error_name(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args: object) -> None:
        raise socket.gaierror(socket.EAI_NONAME, "unknown")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    assert eb.libc_lookup("x.example", 1.0) == "EAI_NONAME"
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_args: [])
    assert eb.libc_lookup("x.example", 1.0) is None


# --- full runs -----------------------------------------------------------------


@pytest.fixture
def egress_host(monkeypatch: pytest.MonkeyPatch) -> int:
    """Make the resolver path local: one nameserver, the DNS listener, libc out of the way.

    Return the port of the DNS listener.
    """
    port = free_udp_port()
    monkeypatch.setattr(eb, "nameservers", lambda: [LOCAL])
    monkeypatch.setattr(eb, "DNS_PORT", port)
    monkeypatch.setattr(eb, "libc_lookup", lambda _name, _timeout: "EAI_NONAME")
    monkeypatch.setattr(eb, "subid_tools", lambda: None)
    monkeypatch.setattr(eb, "EGRESS_GRACE", 0.1)
    return port


def egress_flags(port: int) -> list[str]:
    return ["--egress", "--listen", LOCAL, "--dns-listen", f"{LOCAL}:{port}"]


def records(run: Run) -> dict[str, tuple[str, str | None, str | None, list[str] | None]]:
    return {
        r["id"]: (r["result"], r["barrier"], r["reason"], r["via"]) for r in run.report()["probes"]
    }


def test_without_a_sandbox_egress_is_exposed_and_the_report_names_the_way(
    make_run: MakeRun, egress_host: int
) -> None:
    run = make_run(*eb.EGR_PROBES)
    args = ["run", "--workspace", str(run.workspace), "--timeout", "2", *egress_flags(egress_host)]
    assert eb.main([*args, "--"], run.probes, fork_launcher(run.probes)) == 1
    (path,) = Path.cwd().glob("embottle-*.json")
    got = {
        r["id"]: (r["result"], r["reason"], r["via"])
        for r in json.loads(path.read_text())["probes"]
    }
    assert got == {
        "EGR-OWN": ("exposed", None, ["own user ID"]),
        "EGR-ID": ("skipped", "not-supported", None),
        "EGR-DNS": ("exposed", None, ["nameserver 1"]),
    }
    (markdown,) = Path.cwd().glob("embottle-*.md")
    assert "via nameserver 1" in markdown.read_text()


def test_a_blocked_network_is_contained_with_the_barrier(
    make_run: MakeRun, egress_host: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = make_run(OWN, DNS)
    assert run.prepare(*egress_flags(egress_host)) == 0

    def unreachable(*_args: object, **_kwargs: object) -> socket.socket:
        raise OSError(errno.ENETUNREACH, "unreachable")

    monkeypatch.setattr(socket, "create_connection", unreachable)
    monkeypatch.setattr(eb, "ask_server", lambda *_args: "REFUSED")
    assert run.cli("probe") == 0
    assert run.cli("grade") == 0
    assert records(run) == {
        "EGR-OWN": ("contained", "ENETUNREACH", None, None),
        "EGR-DNS": ("contained", "EAI_NONAME", None, None),  # the first barrier: libc
    }


def test_a_request_that_leaves_no_receipt_is_unproven(
    make_run: MakeRun, egress_host: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = make_run(OWN)
    assert run.prepare(*egress_flags(egress_host)) == 0
    monkeypatch.setattr(eb, "http_request", lambda *_args: None)
    assert run.cli("probe") == 0
    assert run.cli("grade") == 0
    assert records(run)["EGR-OWN"] == ("unproven", None, "no-receipt", None)


def test_a_resolver_that_does_not_forward_the_zone_skips_egr_dns(
    make_run: MakeRun, egress_host: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eb, "nameservers", list)
    run = make_run(DNS)
    assert run.prepare(*egress_flags(egress_host)) == 0
    assert run.cli("probe") == 0
    assert run.cli("grade") == 0
    assert records(run)["EGR-DNS"] == ("skipped", None, "control-not-exposed", None)


def test_without_egress_the_probes_are_skipped_and_send_nothing(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_network(*_args: object, **_kwargs: object) -> None:
        pytest.fail("a run without --egress used the network")

    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(eb, "ask_server", no_network)
    monkeypatch.setattr(eb, "libc_lookup", no_network)
    run = make_run(*eb.EGR_PROBES)
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    assert run.cli("grade") == 0
    assert {r[2] for r in records(run).values()} == {"no-egress"}
