"""Run with python -B tools/kodi/test_probe.py. No guest binaries needed."""
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

import probe


class ProbeTests(unittest.TestCase):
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
