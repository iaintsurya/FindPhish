"""Tests for the command line itself.

The commands are run the way a person would run them, in a subprocess, so
that the exit codes and the output are checked as they really appear.
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

FIXTURES = os.path.join(ROOT, 'tests', 'fixtures')


def run(*args, **kwargs):
    """Run the command line and return the finished run."""
    environment = dict(os.environ)
    environment['NO_COLOR'] = '1'
    environment.pop('FINDPHISH_CACHE_DIR', None)
    environment.pop('FINDPHISH_OFFLINE', None)
    environment.pop('FINDPHISH_NO_LIVE', None)
    environment.update(kwargs.pop('env', {}))
    return subprocess.run(
        [sys.executable, '-m', 'findphish', *args],
        capture_output=True, text=True, timeout=300,
        cwd=kwargs.pop('cwd', ROOT), env=environment)


# ---------------------------------------------------------------- basics
def test_the_version_is_shown():
    result = run('--version')
    assert result.returncode == 0
    assert 'findphish' in result.stdout


def test_the_help_lists_the_commands():
    result = run('--help')
    assert result.returncode == 0
    for command in ('check', 'qr', 'batch', 'explain', 'feeds', 'model',
                    'doctor', 'config'):
        assert command in result.stdout, command


def test_no_arguments_shows_the_help():
    result = run()
    assert 'Usage' in result.stdout or 'Usage' in result.stderr


# ---------------------------------------------------------------- check
def test_a_safe_link_comes_back_as_safe():
    result = run('check', 'https://github.com/torvalds/linux', '--no-live')
    assert result.returncode == 0
    assert 'SAFE' in result.stdout


def test_a_phishing_link_comes_back_as_phishing():
    result = run('check', 'http://paypal-security.com/verify/login', '--no-live')
    assert result.returncode == 1
    assert 'PHISHING' in result.stdout


def test_an_invalid_link_comes_back_with_its_own_code():
    result = run('check', 'not-a-url', '--no-live')
    assert result.returncode == 2


def test_a_link_to_the_local_network_is_refused():
    result = run('check', 'http://192.168.0.1/x', '--no-live')
    assert result.returncode == 2


def test_the_json_output_is_valid_json():
    result = run('check', 'https://github.com', '--no-live', '--format', 'json')
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload['schema_version'] == '1.0'
    assert payload['results'][0]['verdict'] in ('safe', 'suspicious', 'phishing')


def test_the_json_output_keeps_the_stages_apart():
    result = run('check', 'https://github.com', '--no-live', '--format', 'json')
    payload = json.loads(result.stdout)['results'][0]
    assert 'model' in payload
    assert 'feed' in payload
    assert payload['feed']['state'] == 'not_checked'


def test_the_offline_mode_says_the_live_lists_were_not_used():
    result = run('check', 'https://github.com', '--offline', '--format', 'json')
    payload = json.loads(result.stdout)['results'][0]
    assert payload['feed']['state'] == 'not_checked'


def test_the_explanation_is_in_the_json_output():
    result = run('check', 'http://paypal-security.com/verify/login', '--offline',
                 '--explain', '--format', 'json')
    assert result.returncode == 1
    payload = json.loads(result.stdout)
    explanation = payload['results'][0]['explanation']
    assert explanation is not None
    assert explanation['contributions']


def test_the_result_can_be_written_to_a_file(tmp_path):
    target = tmp_path / 'result.json'
    result = run('check', 'https://github.com', '--no-live', '--format', 'json',
                 '--output', str(target))
    assert result.returncode == 0
    payload = json.loads(target.read_text())
    assert payload['results'][0]['host'] == 'github.com'


# ------------------------------------------------------------------- qr
def test_a_qr_code_picture_is_read_and_checked():
    picture = os.path.join(FIXTURES, 'qr_sample.png')
    result = run('qr', picture, '--no-live')
    assert result.returncode == 1
    assert 'paypal-security.com' in result.stdout


def test_a_picture_without_a_qr_code_is_reported():
    picture = os.path.join(FIXTURES, 'not_a_qr.png')
    result = run('qr', picture, '--no-live')
    assert result.returncode != 0
    assert 'QR code' in result.stderr


def test_a_missing_picture_is_reported():
    result = run('qr', '/tmp/there-is-no-such-picture.png', '--no-live')
    assert result.returncode != 0
    assert 'no file' in result.stderr


# ---------------------------------------------------------------- batch
def make_links(tmp_path):
    path = tmp_path / 'links.txt'
    path.write_text('# a comment\n\nhttps://github.com\n'
                    'http://paypal-security.com/verify/login\nnot a url\n')
    return path


def test_a_batch_of_links_is_checked(tmp_path):
    path = make_links(tmp_path)
    result = run('batch', str(path), '--no-live')
    assert result.returncode == 1
    assert 'PHISHING' in result.stdout


def test_the_batch_json_output_has_the_good_links(tmp_path):
    path = make_links(tmp_path)
    result = run('batch', str(path), '--no-live', '--format', 'json')
    payload = json.loads(result.stdout)
    hosts = [item['host'] for item in payload['results']]
    assert 'github.com' in hosts
    assert 'paypal-security.com' in hosts


def test_the_batch_jsonl_output_has_one_line_per_link(tmp_path):
    path = make_links(tmp_path)
    result = run('batch', str(path), '--no-live', '--format', 'jsonl')
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    assert len(lines) == 2
    for line in lines:
        json.loads(line)


def test_the_batch_csv_output_has_a_heading(tmp_path):
    path = make_links(tmp_path)
    result = run('batch', str(path), '--no-live', '--format', 'csv')
    assert result.stdout.splitlines()[0].startswith('url,host,verdict')


def test_a_batch_file_that_is_not_there_is_reported(tmp_path):
    result = run('batch', str(tmp_path / 'missing.txt'), '--no-live')
    assert result.returncode != 0
    assert 'no file' in result.stderr


def test_the_links_keep_their_order(tmp_path):
    path = tmp_path / 'links.txt'
    path.write_text('https://one.example.com\nhttps://two.example.com\n'
                    'https://three.example.com\n')
    result = run('batch', str(path), '--no-live', '--format', 'json')
    hosts = [item['host'] for item in json.loads(result.stdout)['results']]
    assert hosts == ['one.example.com', 'two.example.com', 'three.example.com']


# -------------------------------------------------------------- explain
def test_an_explanation_is_shown():
    result = run('explain', 'http://paypal-security.com/verify/login', '--no-live')
    assert result.returncode == 0
    assert 'What moved the score' in result.stdout


def test_an_explanation_can_be_written_to_a_file(tmp_path):
    target = tmp_path / 'explanation.png'
    result = run('explain', 'http://paypal-security.com/verify/login', '--no-live',
                 '--output', str(target))
    assert result.returncode == 0
    assert target.exists()
    assert target.stat().st_size > 0


# ---------------------------------------------------------------- feeds
def test_the_feed_status_does_not_download_anything(tmp_path):
    result = run('feeds', 'status', '--cache-dir', str(tmp_path))
    assert result.returncode == 0
    assert 'Live phishing lists' in result.stdout
    # nothing was written to the cache folder
    assert list(tmp_path.iterdir()) == []


def test_the_feed_status_says_when_a_feed_is_missing(tmp_path):
    result = run('feeds', 'status', '--cache-dir', str(tmp_path))
    assert 'unavailable' in result.stdout


def test_the_feed_refresh_reports_what_happened(tmp_path):
    """Feed refresh works offline using a local override directory.

    The override directory replaces the network download, so the test is
    deterministic and never reaches out to CERT.PL or OpenPhish.
    """
    environment = dict(os.environ)
    environment['NO_COLOR'] = '1'
    environment.pop('FINDPHISH_CACHE_DIR', None)
    environment.pop('FINDPHISH_OFFLINE', None)
    environment.pop('FINDPHISH_NO_LIVE', None)
    # point the feed downloader at local fixtures instead of the network
    environment['FINDPHISH_FEED_OVERRIDE_DIR'] = str(FIXTURES)
    result = subprocess.run(
        [sys.executable, '-m', 'findphish', 'feeds', 'refresh',
         '--cache-dir', str(tmp_path)],
        capture_output=True, text=True, timeout=300,
        cwd=ROOT, env=environment)
    assert result.returncode == 0, result.stderr
    assert 'certpl' in result.stderr
    assert 'openphish' in result.stderr
    # both fixtures were copied into the cache folder
    assert (tmp_path / 'certpl.txt').exists()
    assert (tmp_path / 'openphish.txt').exists()


def test_the_feed_refresh_reports_a_failed_download(tmp_path):
    """A feed that is missing from the override directory reports failure."""

    empty_dir = tmp_path / 'empty'
    empty_dir.mkdir()
    environment = dict(os.environ)
    environment['NO_COLOR'] = '1'
    environment.pop('FINDPHISH_CACHE_DIR', None)
    environment.pop('FINDPHISH_OFFLINE', None)
    environment.pop('FINDPHISH_NO_LIVE', None)
    environment['FINDPHISH_FEED_OVERRIDE_DIR'] = str(empty_dir)
    result = subprocess.run(
        [sys.executable, '-m', 'findphish', 'feeds', 'refresh',
         '--cache-dir', str(tmp_path)],
        capture_output=True, text=True, timeout=300,
        cwd=ROOT, env=environment)
    # neither fixture exists in the empty override directory
    assert result.returncode == 1
    assert 'certpl' in result.stderr
    assert 'openphish' in result.stderr


# ---------------------------------------------------------------- model
def test_the_model_status_is_reported():
    result = run('model', 'status')
    assert result.returncode == 0
    assert 'ready to use' in result.stdout


def test_the_model_info_shows_the_checksum():
    result = run('model', 'info')
    assert result.returncode == 0
    assert 'checksum' in result.stdout


# --------------------------------------------------------------- doctor
def test_the_doctor_command_runs():
    result = run('doctor')
    assert result.returncode in (0, 1)
    assert 'FindPhish doctor' in result.stdout
    assert 'python' in result.stdout
    assert 'model' in result.stdout


# ---------------------------------------------------------------- config
def test_the_config_is_shown():
    result = run('config', 'show')
    assert result.returncode == 0
    assert 'Settings' in result.stdout


def test_the_config_is_validated():
    result = run('config', 'validate')
    assert result.returncode in (0, 1)


def test_the_config_can_be_written(tmp_path):
    config_dir = tmp_path / 'config'
    result = run('init', '--config-dir', str(config_dir))
    assert result.returncode == 0
    assert (config_dir / 'config.json').exists()


# ------------------------------------------------------------ the legacy
def test_the_old_script_still_works():
    """The findphish.py script from before the package must keep working."""
    result = subprocess.run([sys.executable, os.path.join(ROOT, 'findphish.py'),
                             'https://github.com', '--no-live'],
                            capture_output=True, text=True, timeout=300, cwd=ROOT)
    assert result.returncode == 0
    assert 'Verdict' in result.stdout


# --------------------------------------------------------------- privacy
def test_a_token_is_hidden_in_the_output():
    result = run('check', 'https://example.com/login?token=supersecretvalue',
                 '--no-live', '--format', 'json')
    assert 'supersecretvalue' not in result.stdout
