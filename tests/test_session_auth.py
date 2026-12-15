"""The session handshake (server/auth.py) and `serve --secrets-stdin`."""

import asyncio
import io
import json
import os

import pytest
from websockets.exceptions import ConnectionClosed

from freefall import cli
from freefall.config import Config
from freefall.server import Hub
from freefall.server.auth import Handshake, Unauthorized, load_token, proof

from test_server import send, socket_dir, until, ws_connection

TOKEN = "t" * 32
PORT = 8765


def create(nonce, token=TOKEN, port=PORT):
    return dict(nonce=nonce, proof=proof(token, "client", port, nonce))


def test_handshake_accepts_a_proof_once_and_answers_with_its_own():
    h = Handshake(TOKEN, PORT)
    nonce = "ab" * 16
    assert h.answer({"auth": create(nonce)}) == proof(TOKEN, "brain", PORT, nonce)
    with pytest.raises(Unauthorized):
        h.answer({"auth": create(nonce)})  # replayed


@pytest.mark.parametrize(
    "auth",
    [
        None,
        {},
        "token",
        create("cd" * 16, token="x" * 32),
        create("cd" * 16, port=9999),  # relayed from another port
        dict(nonce="cd" * 16, proof=proof(TOKEN, "brain", PORT, "cd" * 16)),  # the brain's own proof, reflected
        create("short"),
        dict(nonce="CD" * 16, proof=TOKEN),
    ],
)
def test_handshake_refuses(auth):
    with pytest.raises(Unauthorized):
        Handshake(TOKEN, PORT).answer({"auth": auth})


def test_short_token_is_refused():
    with pytest.raises(ValueError):
        Handshake("short", PORT)


def test_session_needs_the_token_and_gets_the_brain_proof():
    async def connect(auth):
        hub = Hub(Config(provider="fake", decider="fake", stt="fake:search"), Handshake(TOKEN, PORT))
        with socket_dir() as tmp:
            async with ws_connection(hub.websocket, tmp + "/ws") as ws:
                await send(ws, "session.create", mode="dry-run", modes=["dry-run"], **auth)
                return (await until(ws, "session.created"))["auth"]

    nonce = "ef" * 16
    assert asyncio.run(connect(dict(auth=create(nonce)))) == proof(TOKEN, "brain", PORT, nonce)
    for bad in ({}, dict(auth=create(nonce, token="y" * 32))):
        with pytest.raises(ConnectionClosed) as closed:
            asyncio.run(connect(bad))
        assert closed.value.rcvd.reason.startswith("unauthorized")


def test_load_token_creates_a_private_file_and_reads_it_back(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("FREEFALL_SESSION_TOKEN", raising=False)
    token = load_token()
    path = tmp_path / ".freefall" / "session-token"
    assert len(token) == 64 and path.read_text().strip() == token and load_token() == token
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
        path.chmod(0o644)
        with pytest.raises(PermissionError):
            load_token()
    monkeypatch.setenv("FREEFALL_SESSION_TOKEN", "e" * 40)
    assert load_token() == "e" * 40


def test_secrets_from_stdin_reach_the_environment_and_leave_the_rest_of_stdin(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    stdin = io.BytesIO(json.dumps(dict(token=TOKEN, env=dict(OPENROUTER_API_KEY="sk-test"))).encode() + b"\nrest")
    assert cli.read_secrets(stdin) == TOKEN
    assert os.environ["OPENROUTER_API_KEY"] == "sk-test" and stdin.read() == b"rest"
    monkeypatch.delenv("OPENROUTER_API_KEY")
    with pytest.raises(ValueError):
        cli.read_secrets(io.BytesIO(b'{"env": {"A": 1}}\n'))


def test_keyless_safety_checker_falls_back_to_the_planner_model_when_it_is_hosted(monkeypatch):
    for name in ("OPENAI_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("FREEFALL_APP_KEYS", raising=False)
    hosted = Config(provider="openrouter:some/model", decider="openai:gpt-6-luna", stt="fake:search")
    cli.serve_notes(hosted)
    assert hosted.decider == "local"  # the planner has no key either
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-test")
    hosted = Config(provider="openrouter:some/model", decider="openai:gpt-6-luna", stt="fake:search")
    cli.serve_notes(hosted)
    assert hosted.decider == "structured:openrouter:some/model"
    local = Config(provider="ollama:qwen2.5vl:7b", decider="openai:gpt-6-luna", stt="fake:search")
    cli.serve_notes(local)
    assert local.decider == "local"
