"""Tests for the inspect and message commands."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def run(*args, **kwargs):
    """Run the command line and return the finished run."""
    environment = dict(os.environ)
    environment['NO_COLOR'] = '1'
    environment.pop('FINDPHISH_CACHE_DIR', None)
    environment.pop('FINDPHISH_OFFLINE', None)
    environment.pop('FINDPHISH_NO_LIVE', None)
    return subprocess.run(
        [sys.executable, '-m', 'findphish', *args],
        capture_output=True, text=True, timeout=300,
        cwd=kwargs.pop('cwd', ROOT), env=environment)


# ------------------------------------------------------------------ inspect
def test_inspect_shows_what_is_inside_the_link():
    result = run('inspect', 'https://login.secure.example.com/reset?token=abc',
                 '--offline')
    assert result.returncode == 0
    assert 'what is inside the link' in result.stdout
    assert 'example.com' in result.stdout
    assert 'token' in result.stdout


def test_inspect_shows_the_evidence():
    result = run('inspect', 'https://github.com', '--offline')
    assert result.returncode == 0
    assert 'what each check said' in result.stdout
    assert 'model' in result.stdout


def test_inspect_json_is_valid():
    result = run('inspect', 'https://github.com', '--offline', '--format', 'json')
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload['schema_version'] == '1.0'
    assert 'anatomy' in payload
    assert 'evidence' in payload


def test_inspect_says_when_a_check_could_not_be_made():
    result = run('inspect', 'https://github.com', '--offline')
    assert 'not a promise' in result.stdout


def test_inspect_of_a_phishing_link_ends_with_a_failure_code():
    result = run('inspect', 'http://paypal-security.com/verify/login', '--offline')
    assert result.returncode == 1
    assert 'PHISHING' in result.stdout


def test_inspect_of_a_bad_link_ends_with_its_own_code():
    result = run('inspect', 'not-a-url', '--offline')
    assert result.returncode == 2


def test_inspect_writes_to_a_file(tmp_path):
    target = tmp_path / 'inspection.json'
    result = run('inspect', 'https://github.com', '--offline', '--format', 'json',
                 '--output', str(target))
    assert result.returncode == 0
    payload = json.loads(target.read_text())
    assert payload['anatomy']['host'] == 'github.com'


# ------------------------------------------------------------------ message
SAMPLE = """Your account will be suspended within 24 hours.
Enter your password here: https://paypaI-secure-login.example/account/verify
Do not share this message with anyone.
"""


def test_message_finds_the_links_and_the_wording(tmp_path):
    source = tmp_path / 'message.txt'
    source.write_text(SAMPLE)
    result = run('message', str(source), '--offline')
    assert result.returncode in (0, 1)
    assert 'the links in it' in result.stdout
    assert 'what the wording is doing' in result.stdout
    assert 'urgency' in result.stdout


def test_message_says_the_wording_is_not_a_model(tmp_path):
    source = tmp_path / 'message.txt'
    source.write_text(SAMPLE)
    result = run('message', str(source), '--offline')
    assert 'not a trained model' in result.stdout


def test_message_json_is_valid(tmp_path):
    source = tmp_path / 'message.txt'
    source.write_text(SAMPLE)
    result = run('message', str(source), '--offline', '--format', 'json')
    payload = json.loads(result.stdout)
    assert payload['schema_version'] == '1.0'
    assert payload['message']['links']
    assert payload['results']


def test_message_can_be_pasted_in(tmp_path):
    result = run('message', 'See https://example.com now', '--offline')
    assert result.returncode == 0
    assert 'example.com' in result.stdout


def test_a_message_with_a_phishing_link_ends_with_a_failure_code(tmp_path):
    source = tmp_path / 'message.txt'
    source.write_text("Go to http://paypal-security.com/verify/login now")
    result = run('message', str(source), '--offline')
    assert result.returncode == 1


def test_a_message_that_is_too_big_is_refused(tmp_path):
    source = tmp_path / 'big.txt'
    source.write_text('x' * (3 * 1024 * 1024))
    result = run('message', str(source), '--offline')
    assert result.returncode == 2
    assert 'larger than' in result.stderr


def test_the_message_is_not_written_anywhere(tmp_path):
    """The message must not be left behind on the disk."""
    source = tmp_path / 'message.txt'
    source.write_text(SAMPLE)
    before = sorted(os.listdir(tmp_path))
    run('message', str(source), '--offline')
    after = sorted(os.listdir(tmp_path))
    assert before == after
