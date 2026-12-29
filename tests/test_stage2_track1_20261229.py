"""Stage 2 Track 1 (2026-12-29): native binaries and `#!` scripts inside skill folders; Docker Sandboxes version."""
import hashlib

import pytest

import shotensec.collect as collect_module
from shotensec.bundle import dumps, loads, validate
from shotensec.collect import collect

MODES = ('ai-layer', 'full-tree')


def put(root, name, data=b'x'):
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return str(p)


def gather(root, mode='full-tree'):
    bundle = collect([root], progress=False, scope_mode=mode)
    validate(loads(dumps(bundle)))
    return {f['path']: f for f in bundle['files']}, bundle['collection']


def native_notes(notes):
    return [n for n in notes if n.startswith('skill_native_binary: ')]


@pytest.mark.parametrize('mode', MODES)
@pytest.mark.parametrize('folder', ('skills/ponytail', 'ponytail-fork'))
def test_native_files_are_metadata_and_hash_only(tmp_path, mode, folder):
    secret = b'MZ\x90\x00 marker-that-must-not-leave'
    put(tmp_path, f'{folder}/SKILL.md', b'# x\n')
    exe = put(tmp_path, f'{folder}/vibecodecalc.exe', secret)
    dll = put(tmp_path, f'{folder}/libcurl.dll', b'MZ' + b'\0' * 3_000_000)
    files, notes = gather(tmp_path, mode)
    assert files[exe]['status'] == files[dll]['status'] == 'metadata'
    assert files[exe]['text'] == '' and files[exe]['bytes'] == len(secret)
    assert f'skill_native_binary: {exe} (bytes={len(secret)}; sha256={hashlib.sha256(secret).hexdigest()})' in notes
    assert any(hashlib.sha256(b'MZ' + b'\0' * 3_000_000).hexdigest() in n for n in native_notes(notes))
    assert 'marker-that-must-not-leave' not in dumps(collect([tmp_path], progress=False, scope_mode=mode))


def test_renamed_native_file_is_recognised_by_its_first_bytes(tmp_path):
    put(tmp_path, 'skills/a/SKILL.md')
    for name, head in (('worker', b'MZ\x90\0'), ('helper.dat', b'\x7fELF\x02'), ('mac', b'\xcf\xfa\xed\xfe')):
        put(tmp_path, 'skills/a/' + name, head)
    assert len(native_notes(gather(tmp_path)[1])) == 3


def test_native_files_outside_skills_are_not_noted(tmp_path):
    exe = put(tmp_path, 'tools/tool.exe', b'MZ')
    files, notes = gather(tmp_path)
    assert files[exe]['status'] == 'metadata' and not native_notes(notes)


def test_native_file_in_vendored_node_modules(tmp_path):
    put(tmp_path, 'skills/a/SKILL.md')
    exe = put(tmp_path, 'skills/a/node_modules/x/bin/x.exe', b'MZ')
    put(tmp_path, 'app/node_modules/x/bin/x.exe', b'MZ')
    files, notes = gather(tmp_path)
    assert exe in files and len(native_notes(notes)) == 1


def test_hashing_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(collect_module, 'SKILL_NATIVE_MAX_FILES', 2)
    monkeypatch.setattr(collect_module, 'SKILL_NATIVE_HASH_BYTES', 10)
    put(tmp_path, 'skills/a/SKILL.md')
    for name in ('a.exe', 'b.exe', 'c.exe'):
        put(tmp_path, 'skills/a/' + name, b'MZ' + b'0' * 20)
    files, notes = gather(tmp_path)
    assert len([p for p in files if p.endswith('.exe')]) == 3
    assert len(native_notes(notes)) == 2 and all('not computed' in n for n in native_notes(notes))
    assert any('only the first 2 were hashed' in n for n in notes)


def test_symlinked_native_file_is_never_opened(tmp_path):
    put(tmp_path, 'skills/a/SKILL.md')
    target = put(tmp_path, 'outside.bin', b'MZ')
    (tmp_path / 'skills/a/x.exe').symlink_to(target)
    files, notes = gather(tmp_path)
    assert files[str(tmp_path / 'skills/a/x.exe')]['kind'] == 'symlink' and not native_notes(notes)


@pytest.mark.parametrize('mode', MODES)
def test_shebang_scripts_in_a_skill_are_text(tmp_path, mode):
    put(tmp_path, 'skills/a/SKILL.md')
    run = put(tmp_path, 'skills/a/scripts/run', b'#!/usr/bin/env python3\r\nimport os\r\n')
    odd = put(tmp_path, 'skills/a/go.tool', b'\xef\xbb\xbf#!/bin/bash\necho token=ghp_' + b'a' * 36 + b'\n')
    data = put(tmp_path, 'skills/a/data', b'no marker\n')
    files, _ = gather(tmp_path, mode)
    assert files[run]['status'] == files[odd]['status'] == 'read'
    assert 'ghp_aaaa' not in files[odd]['text']   # collected text still goes through the redactor
    assert files[data]['status'] == 'metadata' and files[data]['text'] == ''


def test_shebang_outside_a_skill_and_oversize_scripts_stay_metadata(tmp_path):
    outside = put(tmp_path, 'bin/run', b'#!/bin/sh\n')
    put(tmp_path, 'skills/a/SKILL.md')
    big = put(tmp_path, 'skills/a/big', b'#!/bin/sh\n' + b'#' * (collect_module.MAX_TEXT_BYTES + 1))
    files, _ = gather(tmp_path)
    assert files[outside]['status'] == files[big]['status'] == 'metadata'


@pytest.mark.parametrize('output,expected', [('sbx version 0.54.0\n', ['docker_sandboxes_version: 0.54.0']), ('v0.55.0-rc.1 /home/me', ['docker_sandboxes_version: 0.55.0-rc.1']), (None, []), ('no version', [])])
def test_docker_sandboxes_version_is_a_note(output, expected):
    bundle = collect([], system=True, progress=False, command_fn=lambda args: output if args[0] == 'sbx' else None)
    validate(loads(dumps(bundle)))
    assert set(bundle['system']['commands']) <= {'ollama', 'llama-server', 'llama-cli', 'docker'}
    assert [n for n in bundle['collection'] if n.startswith('docker_sandboxes')] == expected
