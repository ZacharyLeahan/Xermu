"""Run with python -B tools/kodi/test_probe.py. No guest binaries needed."""
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

import probe
from client import describe_event
from debug_report import inspect_log


class ProbeTests(unittest.TestCase):
    def test_mixed_memory_header(self):
        index = (0x1200, [0x1000], {0x1000: ('handler', 'demo.obj')})
        result = inspect_log('[memory] guest=238.009 free=10182656[break] 0x00001012 hit 95 eflags=00200202', index)
        self.assertEqual(result['events'][0]['pc'], '0x00001012')

    def test_stalled_frame_evidence(self):
        index = (0x1200, [0x1000], {0x1000: ('join', 'thread.obj')})
        result = inspect_log("""[stalled] guest=51.100 last_flip=47.100 frames=2250 last_ran=2
[dispatch] thread=3 ready=1 priority=7 since_ms=4100.000 pc=00001040
[threads] 1 handle=101 prio=8 eip=80011750 esp=D011051C waiting
[threads] 1 stack: 00001004 00001008
""", index)
        self.assertIn('ready=1', result['stalls'][0]['dispatch'][0])
        self.assertIn('join+0x8', result['threads'][0]['stack_candidates'][1]['symbol'])
        self.assertNotIn('ebp_returns', result['threads'][0])

    def test_copy_sites(self):
        index = (0x1200, [0x1000], {0x1000: ('handler', 'demo.obj')})
        log = ('[copy-site] ret=00001012 calls=3 src_plus16=2 dst_plus16=1 size16=1 nonmultiple16=0 max=32\n'
               '[copy-site] ret=00001020 calls=9 src_plus16=1\n')
        context = {'0x1012': dict(symbol='handler+0x12 (demo.obj)', call='0x100d',
                                  target='0x9db9d0', exact=False)}
        sites = probe.copy_sites(log, index, {}, context)
        self.assertEqual(list(sites), ['0x1012'])
        self.assertEqual(sites['0x1012']['src_plus16'], 2)
        self.assertEqual(sites['0x1012']['dst_plus16'], 1)
        self.assertIn('approximate_context', sites['0x1012'])
        self.assertNotIn('call_source', sites['0x1012'])
        context['0x1012']['target'] = '0x1000'
        self.assertNotIn('approximate_context', probe.copy_sites(log, index, {}, context)['0x1012'])

    def test_live_labels_and_faults(self):
        index = (0x1200, [0x1000], {0x1000: ('handler', 'demo.obj')})
        lines = {'0x1012': ['demo.cpp', 132]}
        self.assertIn('handler+0x12 (demo.obj) demo.cpp:132',
                      describe_event('[fault] 0x00001012 eflags=0', index, lines))
        message = describe_event('[threads] 1 eip=80000000 ret=00001013', index, lines)
        self.assertIn('ret handler+0x13', message)
        self.assertNotIn('demo.cpp:132', message)
        self.assertIn('page fault', describe_event('[hle] page fault read va=0x4', index, lines))

    def test_manual_snapshot_once(self):
        with tempfile.TemporaryDirectory() as name, patch('probe.host_snapshot', return_value='captured') as snap:
            path, report, proc = Path(name), {}, Mock()
            probe.manual_snapshot(proc, 'gdb', path, report)
            snap.assert_not_called()
            (path/'host-threads.request').touch()
            for _ in range(2):
                probe.manual_snapshot(proc, 'gdb', path, report)
            snap.assert_called_once_with(proc, 'gdb', path)
            self.assertEqual(report['host_snapshot'], {'trigger':'manual','status':'captured'})

    def test_pad_only_config(self):
        with tempfile.TemporaryDirectory() as name, patch('probe.subprocess.Popen') as spawn:
            argv = ['probe.py', 'dummy.zip', 'hash', name, '--window', '--pad-only', '--run', __file__]
            spawn.return_value.pid = 123
            spawn.return_value.poll.return_value = 0
            spawn.return_value.wait.return_value = 0
            report = dict(files=0, imports=0, source={})
            with patch('probe.stage', return_value=report), patch('sys.argv', argv), patch('builtins.print'):
                self.assertEqual(probe.main(), 0)
            self.assertEqual((Path(name)/'xermu.ini').read_text(), '[system]\nram_mb = 64\n[input]\nport1 = gamepad1\n')
            self.assertNotIn('--hold-keys', spawn.call_args.args[0])

    def test_host_snapshot_child_only(self):
        proc = Mock(pid=123)
        proc.poll.return_value = 0
        with tempfile.TemporaryDirectory() as name, patch('probe.subprocess.run') as run:
            path = Path(name)
            self.assertEqual(probe.host_snapshot(proc, 'gdb', path), 'already exited')
            run.assert_not_called()
            proc.poll.return_value = None
            run.return_value.returncode = 1
            self.assertEqual(probe.host_snapshot(proc, 'gdb', path), 'failed')
            argv = run.call_args.args[0]
            self.assertIn('attach 123', argv)
            self.assertIn('detach', argv)

    def test_copy_arguments_require_function_entry(self):
        index = (0x1200, [0x1000], {0x1000: ('_memmove', 'memory.obj')})
        log = """[break] 0x00001000 hit 1
[break]   ebp=00002020
[break]   stack 0x00002000: 00001042 00002004 00001024 FFFFFFFF
"""
        event = inspect_log(log, index)['events'][0]
        self.assertEqual(event['copy']['count'], 0xffffffff)
        self.assertEqual(event['copy']['caller_return']['pc'], '0x00001042')
        self.assertEqual(event['copy']['source'], '0x1024')
        self.assertNotIn('copy', inspect_log(log.replace('0x00001000','0x00001001'), index)['events'][0])

    def test_fault_frames_and_access(self):
        index = (0x1200, [0x1000], {0x1000: ('demo', 'demo.cpp.obj')})
        result = inspect_log("""
[hle] CPU exception 14 at 0x00001012 (code 0xC0000005)
[hle] page fault read va=0x00000004
[fault] 0x00001012 eflags=00000202
[fault]   esp=00002000 ebp=00002004
[fault]   stack 0x00002000: 00001100 00002004 00001024
[threads] 2 eip=80000000 ret=00001042
[watch] eip=0x00001066 store pa=0x00200400
""", index, {'0x1012': ['demo.cpp', 12, 'line']})
        fault, watch = result['events']
        self.assertEqual(fault['source'][1], 12)
        self.assertEqual(fault['stack_top_candidate']['pc'], '0x00001100')
        self.assertEqual(len(fault['ebp_returns']), 1)  # cyclic EBP terminates
        self.assertIn('demo+0x24', fault['ebp_returns'][0]['symbol'])
        self.assertIn('read va=0x00000004', result['exceptions'][0]['access'])
        self.assertEqual(watch['kind'], 'watch')
        self.assertNotIn('source', watch)
        self.assertIn('demo+0x42', result['threads'][0]['locations'][1]['symbol'])

    def test_source_points(self):
        index = (0x1200, [0x1000], {})
        rows = {'0x1012': ['demo.cpp', 12, 'line'], '0x1200': ['demo.cpp', 12, 'excluded']}
        self.assertEqual(probe.source_points(rows, ['demo.cpp:12'], index), [0x1012])
        with self.assertRaises(ValueError):
            probe.source_points(rows, ['demo.cpp:13'], index)

    def test_key_guard_needs_null_and_matching_instruction(self):
        index = (0x2e9900, [0x2e9870], {0x2e9870: ('CInputManager5OnKeyERK4CKey', 'demo.obj')})
        log = """[break] 0x002E9882 hit 1
[break]   edi=00000000
[break]   mem 0x002E9882: 39 47 04
"""
        self.assertEqual(len(inspect_log(log, index)['guards']), 1)
        for changed in (log.replace('edi=0', 'edi=1'), log.replace('39 47', '39 48')):
            self.assertFalse(inspect_log(changed, index)['guards'])

    def test_diagnostics(self):
        data = probe.diagnostics('[capture] RESULT end=boot-failed steps=0 images=0')
        self.assertEqual(data['result']['end'], 'boot-failed')
        self.assertEqual(probe.diagnostics('no summary')['result'], {})

    def test_missing_terminator(self):
        data = bytearray(516)
        data[:4] = b'XBEH'
        struct.pack_into('<I', data, 0x104, 0x10000)
        struct.pack_into('<II', data, 0x11C, 1, 0x10180)
        struct.pack_into('<I', data, 0x158, 0x11000 ^ 0x5B6D40B6)
        struct.pack_into('<4I', data, 0x184, 0x11000, 4, 512, 4)
        struct.pack_into('<I', data, 512, 0x80000001)
        with self.assertRaises(ValueError):
            probe.retail_imports(data)

    def test_archive_guards(self):
        with tempfile.TemporaryDirectory() as d:
            archive = Path(d)/'test.zip'
            out = Path(d)/'new'
            with zipfile.ZipFile(archive, 'w') as z:
                z.writestr('KodiOmega/../escape', 'data')
            with self.assertRaisesRegex(ValueError, 'checksum'):
                probe.stage(archive, '0'*64, out)
            self.assertFalse(out.exists())
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, 'title path'):
                probe.stage(archive, digest, out)
            with self.assertRaises(FileExistsError):
                probe.stage(archive, digest, out)

    def test_kodi_exports(self):
        refs = probe.audit([57, 58, 259, 363, 9999])
        for n, name in [(57, 'InterlockedPopEntrySList'), (58, 'InterlockedPushEntrySList'),
                        (259, 'PsThreadObjectType'), (363, 'RtlVsnprintf')]:
            self.assertIn(name, refs[str(n)])
        self.assertIn(refs['9999'], ('unknown', 'review'))


if __name__ == '__main__':
    unittest.main()
