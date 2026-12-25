import concurrent.futures
import logging
import os
import random
import subprocess
import sys
import time
import uuid

import pytest

from fakes.commands import python
from fakes.keychain import FakeCredentialManager, FakeKeychain, FakeSecretTool, FakeSecurity
from fakes.shared_cases import cases, ids
from libre_devops_helpers.core import credential_manager
from libre_devops_helpers.core.errors import AuthError, InputError
from libre_devops_helpers.core.keychain import (
    SERVICE,
    MacKeychain,
    SecretService,
    WindowsCredentials,
    find,
    is_name,
    open_keychain,
)
from libre_devops_helpers.core.secret_command import SecretCommand

SHARED = cases("keychain")
KINDS = {
    kind: [case for case in SHARED if case["kind"] == kind]
    for kind in ("save", "macos-read", "length", "name", "windows-turn")
}


@pytest.fixture(autouse=True)
def secret_tool_is_installed(monkeypatch):
    """The Linux tool is looked for on the PATH, where a build machine has none."""
    found = "/usr/bin/secret-tool"
    monkeypatch.setattr("libre_devops_helpers.core.process.find_program", lambda name: found)


def windows():
    api = FakeCredentialManager()
    return WindowsCredentials(api), api


def macos(**options):
    command = FakeSecurity(**options)
    return MacKeychain(command), command


def linux(**options):
    command = FakeSecretTool(**options)
    return SecretService(command), command


EACH = pytest.mark.parametrize("system", [windows, macos, linux], ids=lambda make: make.__name__)


# What the three tools share ----------------------------------------------------------


@pytest.mark.parametrize("case", KINDS["save"], ids=ids(KINDS["save"]))
def test_every_tool_writes_a_secret_the_same_way(case):
    store, api = windows()
    store.save("snow-dev", case["value"])
    assert api.kept == {f"{SERVICE}:snow-dev": ("snow-dev", bytes.fromhex(case["windows"]))}
    assert store.load("snow-dev") == case["value"]
    store, command = macos()
    store.save("snow-dev", case["value"])
    line = case["macos"].replace("SERVICE", SERVICE) + "\n"
    assert command.calls[0] == (["-i"], line.encode())
    assert store.load("snow-dev") == case["value"]
    store, command = linux()
    store.save("snow-dev", case["value"])
    names = ["service", SERVICE, "username", "snow-dev"]
    label = f"--label={SERVICE}: snow-dev"
    assert command.calls[0] == (["store", label, *names], bytes.fromhex(case["linux"]))
    assert store.load("snow-dev") == case["value"]


@pytest.mark.parametrize("case", KINDS["macos-read"], ids=ids(KINDS["macos-read"]))
def test_every_tool_reads_what_security_shows_the_same_way(case):
    asked = []

    def security(cmd, **options):
        asked.append(cmd[-1])
        out, err = (case["shown"], "") if cmd[-1] == "-w" else ("keychain: x", case["details"])
        return subprocess.CompletedProcess(cmd, 0, f"{out}\n".encode(), f"{err}\n".encode())

    store = MacKeychain(security)
    if case["value"] is None:
        with pytest.raises(AuthError, match="is not text") as caught:
            store.load("snow-dev")
        assert case["shown"] not in str(caught.value)
    else:
        assert store.load("snow-dev") == case["value"]
    assert asked == (["-w"] if case["details"] is None else ["-w", "-g"])


@pytest.mark.parametrize("case", KINDS["length"], ids=ids(KINDS["length"]))
def test_what_would_be_cut_short_is_refused_before_it_is_sent(case):
    for system, make in (("windows", windows), ("macos", macos), ("linux", linux)):
        store, behind = make()
        longest = case["repeat"] * case[system]
        store.save("a" * 64, longest)  # the longest name as well
        assert store.load("a" * 64) == longest
        store, behind = make()
        with pytest.raises(InputError, match=f"too long for {store.title}"):
            store.save("snow-dev", longest + case["repeat"])
        assert not behind.kept


@pytest.mark.parametrize("case", KINDS["name"], ids=ids(KINDS["name"]))
def test_a_name_is_safe_wherever_it_goes(case):
    assert is_name(case["value"]) is case["ok"]
    if not case["ok"]:
        for make in (windows, macos, linux):
            store, behind = make()
            for act in (store.load, store.delete, lambda name, to=store: to.save(name, "s")):
                with pytest.raises(InputError, match="a secret's name is"):
                    act(case["value"])
            assert not getattr(behind, "calls", [])


@pytest.mark.parametrize("case", KINDS["windows-turn"], ids=ids(KINDS["windows-turn"]))
def test_every_tool_changes_a_credential_under_the_same_lock(case):
    store, api = windows()
    lock = case["value"].replace("SERVICE", SERVICE)
    store.save("snow-dev", "p4ss")
    removed = [store.delete("snow-dev"), store.delete("snow-dev")]
    assert removed == [True, False]
    changes = ["write", "settle", "read", "delete", "settle", "read", "delete"]
    assert api.calls == [(change, lock) for change in changes]
    # Reading needs no turn, and one that fails is given up.
    api.calls.clear()
    assert store.load("snow-dev") is None
    api.broken = True
    with pytest.raises(AuthError):
        store.save("snow-dev", "p4ss")
    assert (api.calls, api.held) == ([("read", None), ("write", lock)], None)


# Each store --------------------------------------------------------------------------


@EACH
def test_a_secret_is_replaced_and_removed(system):
    store, _ = system()
    assert store.load("snow-dev") is None
    store.save("snow-dev", "the last one, which was longer")
    store.save("snow-dev", "p4ss")
    store.save("other", "kept")
    assert store.load("snow-dev") == "p4ss"
    removed = [store.delete("snow-dev"), store.delete("snow-dev")]
    assert removed == [True, False]
    assert (store.load("snow-dev"), store.load("other")) == (None, "kept")


@EACH
def test_any_text_comes_back_exactly(system):
    store, _ = system()
    chosen = random.Random(20261225)
    alphabet = [chr(code) for code in range(1, 0x180)] + list(
        "пароль密码😀\u200b\u2028\ufeff\uffff"
    )
    for _ in range(400):
        value = "".join(chosen.choices(alphabet, k=chosen.randint(1, 40)))
        store.save("snow-dev", value)
        assert store.load("snow-dev") == value


@EACH
@pytest.mark.parametrize(
    ("value", "why"),
    [("", "empty"), ("p4ss\0word", "null character"), ("p4ss\udce4", "is not text")],
)
def test_what_a_store_would_not_give_back_is_refused(system, value, why):
    store, behind = system()
    with pytest.raises(InputError, match=why) as caught:
        store.save("snow-dev", value)
    assert "p4ss" not in str(caught.value)
    assert not behind.kept


@pytest.mark.parametrize("make", [macos, linux])
def test_a_secret_is_never_an_argument_or_in_a_log(make, caplog):
    store, command = make()
    with caplog.at_level(logging.DEBUG):
        for case in KINDS["save"]:
            store.save("snow-dev", case["value"])
            store.load("snow-dev")
        store.delete("snow-dev")
    given = [argument for args, _ in command.calls for argument in args]
    for case in KINDS["save"][:-1]:
        forms = (case["value"], case["value"].encode().hex())
        assert not [form for form in forms if form in given and form != "-w"]
        assert not [form for form in forms if len(form) > 2 and form in caplog.text]


@pytest.mark.parametrize("case", KINDS["windows-turn"], ids=ids(KINDS["windows-turn"]))
def test_every_tool_changes_a_credential_again_until_windows_has_it(case):
    store, api = windows()
    tries = case["tries"]
    api.mixes_up = tries - 1
    store.save("snow-dev", "p4ss")
    assert store.load("snow-dev") == "p4ss"
    api.mixes_up = tries - 1
    removed = store.delete("snow-dev")
    assert (removed, store.load("snow-dev")) == (True, None)
    calls = [call for call, _ in api.calls]
    assert (calls.count("write"), calls.count("delete")) == (tries, tries)
    # It does not try for ever, and says so.
    api.mixes_up = tries
    with pytest.raises(AuthError, match="did not keep the secret"):
        store.save("snow-dev", "p4ss")
    store.save("snow-dev", "p4ss")
    api.mixes_up = tries
    with pytest.raises(AuthError, match="still has a secret called 'snow-dev'"):
        store.delete("snow-dev")


def test_a_store_that_keeps_something_else_is_an_error():
    store, api = windows()
    api.write = lambda target, user, blob: None
    with pytest.raises(AuthError, match="did not keep the secret as it was given") as caught:
        store.save("snow-dev", "p4ss-word")
    assert "secret delete snow-dev" in caught.value.hint
    assert "p4ss-word" not in f"{caught.value} {caught.value.hint}"


def test_a_second_entry_of_the_same_name_is_not_left_unsaid():
    store, api = windows()
    store.save("snow-dev", "p4ss-word")
    api.delete = lambda target: True
    with pytest.raises(AuthError, match="still has a secret called 'snow-dev'") as caught:
        store.delete("snow-dev")
    assert "run the same again" in caught.value.hint


def test_what_is_not_text_is_refused_and_not_shown():
    store, api = windows()
    api.write(f"{SERVICE}:odd", "me", b"abc")  # UTF-16 is never an odd number of bytes
    with pytest.raises(AuthError, match="'odd' is not text") as caught:
        store.load("odd")
    assert "abc" not in str(caught.value)
    store, command = linux()
    command.kept[("service", SERVICE, "username", "odd")] = b"abc\xff"
    with pytest.raises(AuthError, match="'odd' is not text"):
        store.load("odd")
    api.write(f"{SERVICE}:nothing", "me", b"")
    assert WindowsCredentials(api).load("nothing") is None


def test_an_entry_added_to_the_macos_keychain_by_hand_is_read_and_replaced():
    store, command = macos()
    command.kept[(SERVICE, "by-hand")] = "pässwörd".encode()
    assert store.load("by-hand") == "pässwörd"
    store.save("by-hand", "another")
    assert command.kept == {(SERVICE, "by-hand"): b"another"}


# When it cannot be reached ------------------------------------------------------------


UNREACHABLE = [
    (lambda: WindowsCredentials(FakeCredentialManager(broken=True)), "logon session"),
    (lambda: macos(refuses=FakeSecurity.LOCKED)[0], "it is locked"),
    (lambda: macos(refuses=-128)[0], "you did not allow it"),
    (lambda: linux(broken="Cannot autolaunch D-Bus")[0], "D-Bus"),
]


@pytest.mark.parametrize(("make", "why"), UNREACHABLE, ids=[why for _, why in UNREACHABLE])
@pytest.mark.parametrize(
    "act",
    [
        lambda store: store.load("snow-dev"),
        lambda store: store.save("snow-dev", "s3cret"),
        lambda store: store.delete("snow-dev"),
    ],
    ids=["load", "save", "delete"],
)
def test_a_store_out_of_reach_says_why_and_never_shows_the_secret(make, why, act):
    store = make()
    with pytest.raises(AuthError, match=why) as caught:
        act(store)
    said = f"{caught.value} {caught.value.hint}"
    assert store.title in said
    assert "environment variable" in said
    assert "s3cret" not in said
    assert b"s3cret".hex() not in said


def test_the_entry_macos_could_not_tell_apart_is_never_in_the_error():
    def security(cmd, **options):
        code = 0 if cmd[-1] == "-w" else 1
        return subprocess.CompletedProcess(cmd, code, b"abcd1234\n", b'password: "abcd1234"\n')

    with pytest.raises(AuthError, match="cannot read the macOS keychain: exit code 1") as caught:
        MacKeychain(security).load("snow-dev")
    assert "abcd1234" not in f"{caught.value} {caught.value.hint}"


def test_linux_without_secret_tool_says_what_to_install(monkeypatch):
    monkeypatch.setattr("libre_devops_helpers.core.process.find_program", lambda name: None)
    with pytest.raises(AuthError, match="cannot read the system keyring") as caught:
        SecretService().load("snow-dev")
    assert "libsecret-tools" in caught.value.hint
    assert "environment variable" in caught.value.hint


def test_the_reason_a_keyring_gives_is_shown_without_its_libraries_own_noise():
    noise = "(secret-tool:418): GLib-GObject-CRITICAL **: g_object_unref: assertion failed"
    store, command = linux()
    command.answer = lambda args, stdin: (1, b"", f"{noise}\nsecret-tool: No D-Bus\n".encode())
    with pytest.raises(AuthError) as caught:
        store.load("snow-dev")
    assert str(caught.value) == "cannot read the system keyring: No D-Bus"


def test_a_keyring_that_never_answers_is_given_up_on():
    def waiting(cmd, **options):
        raise subprocess.TimeoutExpired(cmd, options["timeout"])

    with pytest.raises(AuthError, match="timed out") as caught:
        SecretService(waiting).load("snow-dev")
    assert "unlocked" in caught.value.hint


def test_open_keychain_opens_this_systems_store():
    opened = [open_keychain(platform=name) for name in ("win32", "darwin", "linux")]
    assert [type(store) for store in opened] == [WindowsCredentials, MacKeychain, SecretService]


# A profile's secret -------------------------------------------------------------------


def test_the_environment_wins_and_the_keychain_is_then_left_alone(caplog):
    keychain = FakeKeychain({"snow-dev": "kept"})
    with caplog.at_level(logging.INFO):
        assert find({"PASSWORD": "given"}, "PASSWORD", "snow-dev", lambda: keychain) == "given"
    assert "an environment variable is used, not the keychain" in caplog.text
    assert not [each for each in ("given", "snow-dev", "PASSWORD") if each in caplog.text]
    assert keychain.asked == []
    assert find({"PASSWORD": ""}, "PASSWORD", "snow-dev", lambda: keychain) == "kept"
    assert keychain.asked == ["snow-dev"]


def test_a_profile_that_names_no_secret_never_opens_the_keychain():
    def opened():
        raise AssertionError("the keychain was opened")

    assert find({}, "PASSWORD", None, opened) == ""


def test_a_command_gives_the_secret_unless_the_variable_has_it(tmp_path, caplog):
    def opened():
        raise AssertionError("the keychain was opened")

    ran = tmp_path / "ran"
    words = python(f"open({str(ran)!r}, 'w').close(); print('kept')")
    command = SecretCommand("password_command", words)
    with caplog.at_level(logging.INFO):
        given = find({"PASSWORD": "given"}, "PASSWORD", None, opened, command=command)
    assert given == "given"
    assert not ran.exists()
    assert "an environment variable is used, not the keychain or command" in caplog.text
    assert find({}, "PASSWORD", None, opened, command=command) == "kept"
    assert ran.exists()


def test_a_secret_that_was_never_saved_says_how_to_save_it():
    with pytest.raises(AuthError, match="no secret is saved as 'snow-dev'") as caught:
        find({}, "PASSWORD", "snow-dev", FakeKeychain)
    assert "secret set snow-dev" in caught.value.hint
    assert "PASSWORD" in caught.value.hint


# The real one: always on Windows and macOS, and on Linux where a keyring is running
# (LDO_TEST_KEYRING=1), which a build machine or WSL has none of unless it starts one.
REAL = sys.platform in ("win32", "darwin") or os.environ.get("LDO_TEST_KEYRING") == "1"
real = pytest.mark.skipif(not REAL, reason="no keyring is running here")


@pytest.fixture
def entry(monkeypatch):
    """The real store, and a name of this test's own in it, gone when the test ends."""
    monkeypatch.undo()  # the real secret-tool, where there is one
    store, name = open_keychain(), f"test-{uuid.uuid4().hex}"
    assert store.load(name) is None
    yield store, name
    store.delete(name)
    assert store.load(name) is None
    again = store.delete(name)
    assert again is False


@real
def test_this_systems_own_store_gives_back_every_shared_case(entry):
    store, name = entry
    for case in KINDS["save"]:
        store.save(name, case["value"])
        assert store.load(name) == case["value"], case["name"]


@real
def test_this_systems_own_store_keeps_the_longest_it_says_it_does(entry):
    store, name = entry
    for case in KINDS["length"]:
        longest = case["repeat"] * (store.limit // len(case["repeat"].encode(store.encoding)))
        store.save(name, longest)
        assert store.load(name) == longest
        with pytest.raises(InputError):
            store.save(name, longest + case["repeat"])


@real
def test_this_systems_own_store_gives_back_any_text(entry):
    store, name = entry
    chosen = random.Random(name)
    alphabet = [chr(code) for code in range(1, 0x180)] + list("пароль密码😀")
    for _ in range(12):
        value = "".join(chosen.choices(alphabet, k=chosen.randint(1, 40)))
        store.save(name, value)
        assert store.load(name) == value


@real
def test_this_systems_own_store_takes_changes_from_several_at_once(entry):
    store, name = entry

    def change(at: int) -> tuple[str, bool]:
        """Save one, look at the one before it, and remove every other."""
        store.save(f"{name}-{at}", f"value {at}")
        return f"{name}-{at}", at % 2 == 1 and store.delete(f"{name}-{at}")

    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        done = list(pool.map(change, range(12)))
    try:
        kept = [store.load(each) for each, _ in done]
        assert kept == [None if removed else f"value {at}" for at, (_, removed) in enumerate(done)]
        assert [removed for _, removed in done] == [at % 2 == 1 for at in range(len(done))]
    finally:
        for each, _ in done:
            store.delete(each)


windows_only = pytest.mark.skipif(
    sys.platform != "win32", reason="Credential Manager is Windows only"
)
LOCK = f"Local\\{SERVICE}-keychain"
HOLD = """
import sys, time
from libre_devops_helpers.core.credential_manager import turn
with turn(sys.argv[1]):
    print("held", flush=True)
    time.sleep(60)
"""
CHANGE = """
import sys
from libre_devops_helpers.core.keychain import open_keychain
store, name, remove = open_keychain(), sys.argv[1], sys.argv[2] == "remove"
store.save(name, "kept")
if remove and not store.delete(name):
    sys.exit("it was not there to remove")
"""


@windows_only
def test_a_change_waits_for_another_program_and_no_longer_when_that_is_killed(entry):
    store, name = entry
    command = [sys.executable, "-c", HOLD, LOCK]
    with (
        subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as holder,
        concurrent.futures.ThreadPoolExecutor(1) as pool,
    ):
        try:
            assert holder.stdout.readline() == "held\n"
            saving = pool.submit(store.save, name, "p4ss")
            waits = not concurrent.futures.wait([saving], timeout=0.5).done
            meanwhile = store.load(name)  # reading does not wait
        finally:
            holder.kill()
        saving.result(timeout=5)
    assert (waits, meanwhile, store.load(name)) == (True, None, "p4ss")


@windows_only
def test_a_lock_that_nobody_gives_back_is_done_without(entry, monkeypatch):
    store, name = entry
    monkeypatch.setattr(credential_manager, "_TURN_WAIT", 50)
    with credential_manager.turn(LOCK), concurrent.futures.ThreadPoolExecutor(1) as pool:
        pool.submit(store.save, name, "p4ss").result(timeout=5)
    assert store.load(name) == "p4ss"


@windows_only
def test_windows_keeps_what_several_programs_change_at_once(entry):
    store, name = entry
    names = [f"{name}-{at}" for at in range(20)]

    def change(at: int) -> bytes:
        act = "remove" if at % 2 else "keep"
        command = [sys.executable, "-c", CHANGE, names[at], act]
        return subprocess.run(command, capture_output=True, check=False).stderr

    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        failed = [said for said in pool.map(change, range(len(names))) if said]
    time.sleep(0.5)  # one that Windows loses is there at first
    kept = [store.load(each) for each in names]
    for each in names:
        store.delete(each)
    assert not failed
    assert kept == [None if at % 2 else "kept" for at in range(len(names))]


@windows_only
def test_windows_finds_what_cmdkey_adds(entry):
    store, name = entry
    command = ["cmdkey", f"/generic:{SERVICE}:{name}", "/user:me", "/pass:by-hand"]
    subprocess.run(command, check=True, capture_output=True)
    assert store.load(name) == "by-hand"
    assert credential_manager.read(f"{SERVICE}:{name}") == "by-hand".encode("utf-16-le")


@pytest.mark.skipif(sys.platform != "darwin", reason="the macOS keychain is macOS only")
@pytest.mark.parametrize("value", ["by-hand", "pässwörd", "70c3a47373", "back\\slash"])
def test_macos_finds_what_security_adds(entry, value):
    store, name = entry
    command = ["/usr/bin/security", "add-generic-password", "-s", SERVICE, "-a", name, "-w", value]
    subprocess.run(command, check=True, capture_output=True)
    assert store.load(name) == value
    store.save(name, "another")
    assert store.load(name) == "another"
