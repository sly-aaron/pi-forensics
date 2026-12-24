"""Synthetic format probe, derivation, adapter registry and expert package tests."""
import io
import json
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ctl'))
import pf_adapters
import pf_derive
import pf_experts
import pf_formats as fmt


class FormatProbeTests(unittest.TestCase):
    def test_magic_wins_over_suffix(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / 'noext'
            con = sqlite3.connect(db)
            con.execute('create table t(x int)')
            con.commit(); con.close()
            p = fmt.probe_file(db)
            self.assertEqual(p['artifact_kind'], 'sqlite_db')
            self.assertTrue(p['adapted'])
            self.assertEqual(p['confidence'], 'high')
            val = fmt.probe_bytes(db.read_bytes(), 'photo.jpg', size=db.stat().st_size)
            self.assertEqual(val['artifact_kind'], 'sqlite_db')
            self.assertTrue(val['extension_mismatch'])
            self.assertTrue(val['head_hex'].startswith('53514c69746520666f726d6174203300'))
            # Suffix alone cannot turn bytes into an image.
            text_as_png = fmt.probe_bytes(b'hello text\n', 'fake.png', size=11)
            self.assertEqual(text_as_png['artifact_kind'], 'text')
            self.assertTrue(text_as_png['extension_mismatch'])

    def test_unknown_and_empty_feedback(self):
        data = bytes(range(16)) + b'\xff' * 32
        p = fmt.probe_bytes(data, 'blob.bin', size=48)
        self.assertEqual(p['artifact_kind'], 'unknown_binary')
        self.assertFalse(p['adapted'])
        self.assertEqual(p['reason'], 'unknown_format')
        self.assertEqual(p['head_hex'], data[:64].hex())
        self.assertIn('未适配', p['hint'])
        empty = fmt.probe_bytes(b'', 'zero.txt', size=0)
        self.assertEqual(empty['artifact_kind'], 'empty')
        self.assertFalse(empty['adapted'])

    def test_common_formats_and_annotate(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as z:
            z.writestr('a.txt', 'x')
        self.assertEqual(fmt.probe_bytes(buf.getvalue(), 'x.zip')['artifact_kind'], 'zip_archive')
        from PIL import Image
        out = io.BytesIO()
        Image.new('RGB', (4, 3), 'red').save(out, 'PNG')
        self.assertEqual(fmt.probe_bytes(out.getvalue(), 'a.bin')['artifact_kind'], 'png_image')
        self.assertEqual(fmt.probe_bytes(b'regf' + b'\0' * 100, 'NTUSER.DAT')['artifact_kind'], 'registry_hive')
        self.assertEqual(fmt.probe_bytes(b'ElfFile\x00' + b'\0' * 100, 'Security.evtx')['artifact_kind'], 'evtx_log')
        self.assertEqual(fmt.probe_bytes(b'\xd4\xc3\xb2\xa1' + b'\0' * 100, 'a.pcap')['artifact_kind'], 'pcap_capture')
        self.assertEqual(fmt.probe_bytes(b'EVF\x09\x0d\x0a\xff\x00' + b'\0' * 20, 'a.e01')['artifact_kind'], 'ewf_image')
        probe = fmt.probe_bytes(b'\x7fELF' + b'\0' * 20, 'a.out')
        reg = pf_adapters.default_registry()
        if not reg.has_capability('binary_strings'):
            reg = pf_adapters.AdapterRegistry(toolbox={'tools': {'strings': {'path': sys.executable, 'iface': 'cli'}}}, tool_paths={})
        annotated = fmt.annotate_registry(probe, reg)
        self.assertIn('binary_strings', annotated['available_capabilities'])
        self.assertTrue(annotated['adapted'])

    def test_derive_provenance_and_bounded_facts(self):
        from PIL import Image
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'pic.bin'
            Image.new('RGB', (7, 5), 'blue').save(p, 'PNG')
            entry = {'source': 'S', 'source_hash': 'a' * 64, 'path': '/pic.bin',
                     'sha256': 'b' * 64, 'length': p.stat().st_size,
                     'coverage': {'complete': True, 'read_bytes': p.stat().st_size,
                                  'material_bytes': p.stat().st_size}}
            s = pf_derive.summarize(entry, p, pf_adapters.default_registry())
            self.assertEqual(s['artifact_kind'], 'png_image')
            self.assertEqual((s['facts']['width'], s['facts']['height']), (7, 5))
            for key in ('source_id', 'source_sha256', 'locator', 'parser', 'parser_version',
                        'coverage', 'time_semantics', 'parent_evidence'):
                self.assertIn(key, s)
            self.assertEqual(s['locator'], '/pic.bin')
            self.assertFalse(s['unsupported_format'])
            import tarfile
            z = Path(d) / 'a.tar'
            with tarfile.open(z, 'w') as t:
                info = tarfile.TarInfo('x.txt'); info.size = 1
                t.addfile(info, io.BytesIO(b'a'))
            s2 = pf_derive.summarize({'source': 'S', 'source_hash': 'a' * 64, 'path': '/a.tar',
                                      'sha256': 'c' * 64, 'length': z.stat().st_size,
                                      'coverage': {'complete': True}}, z)
            self.assertEqual(s2['artifact_kind'], 'tar_archive')
            self.assertEqual(s2['facts']['members'][0]['name'], 'x.txt')
            self.assertEqual(s2['coverage']['fact_scope'], 'bounded_header_and_listing')
            u = Path(d) / 'x.bin'; u.write_bytes(bytes(range(16)) * 4)
            s3 = pf_derive.summarize({'source': 'S', 'source_hash': 'a' * 64, 'path': '/x.bin',
                                      'sha256': 'd' * 64, 'length': u.stat().st_size,
                                      'coverage': {'complete': True}}, u)
            self.assertIn('格式未适配', s3['format_feedback'])
            self.assertIn('head_hex=', s3['format_feedback'])


class AdapterRegistryTests(unittest.TestCase):
    def registry(self, **kw):
        reg = pf_adapters.AdapterRegistry(**kw)
        needed = ('exiftool', 'sevenzip', 'regipy', 'strings')
        if not kw and not all((reg.get(k) or {}).get('available') for k in needed):
            syn = {k: {'path': sys.executable, 'iface': 'cli'} for k in needed}
            return pf_adapters.AdapterRegistry(toolbox={'tools': syn}, tool_paths={})
        return reg

    def test_load_does_not_execute_and_exposes_no_paths(self):
        reg = self.registry()
        self.assertGreaterEqual(reg.describe()['available_count'], 1)
        pub = json.dumps(reg.describe(), ensure_ascii=False)
        self.assertNotIn('D:\\\\', pub)
        self.assertNotIn('cmd_template', pub)
        entry = reg.get('exiftool')
        self.assertTrue(entry['available'])
        self.assertTrue(entry['readonly'] and entry['offline'])
        self.assertEqual(entry['capability_id'], 'exiftool')
        self.assertNotIn('path', reg._public(entry))
        lc = reg.get('lovelycarve')
        self.assertEqual(lc['transport'], 'l2')
        self.assertFalse(lc['invocable'])

    def test_missing_tool_is_unavailable_and_unknown_rejected(self):
        box = {'tools': {'exiftool': {'path': 'Z:/definitely/missing.exe', 'iface': 'cli'}}}
        reg = pf_adapters.AdapterRegistry(toolbox=box, tool_paths={})
        self.assertFalse(reg.describe()['adapters'][0]['available'])
        self.assertEqual(reg.describe()['available_count'], 0)
        self.assertIsNone(reg.resolve('something-not-there')[0])
        with self.assertRaises(pf_adapters.AdapterError):
            reg.validate_args('exiftool', {'file_id': 'abc'})

    def test_fixed_argv_and_validation(self):
        reg = self.registry()
        argv = reg.build_argv('sevenzip', 'C:/stage/input.zip')
        self.assertEqual(argv[0], reg.get('sevenzip')['path'])
        self.assertEqual(argv[1], 'l')
        self.assertNotIn(';', ' '.join(argv))
        reg.validate_args('regipy', {'file_id': 'x', 'key': '\\'})
        with self.assertRaises(pf_adapters.AdapterError):
            reg.validate_args('regipy', {'file_id': 'x', 'key': '--delete'})
        with self.assertRaises(pf_adapters.AdapterError):
            reg.validate_args('exiftool', {'file_id': 'x', 'extra': 1})
        with self.assertRaises(pf_adapters.AdapterError):
            reg.validate_args('lovelycarve', {'file_id': 'x'})

    def test_invoke_real_exiftool_and_replay_contract(self):
        from PIL import Image
        reg = pf_adapters.AdapterRegistry()
        if not (reg.get('exiftool') or {}).get('available'):
            self.skipTest('exiftool not configured locally')
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            src = base / 'in.png'
            Image.new('RGB', (7, 5), 'red').save(src, 'PNG')
            work = base / 'work'; work.mkdir()
            result = reg.invoke('exiftool', src, work_dir=work, timeout=30)
            self.assertEqual(result['status'], 'ok', result)
            self.assertEqual(result['issues'], [])
            self.assertIn('<INPUT>', result['stdout'])
            self.assertNotIn(str(base), result['stdout'])
            again = reg.invoke('exiftool', src, work_dir=base / 'work2', timeout=30)
            self.assertEqual(again['stdout_sha256'], result['stdout_sha256'])

    def test_local_tool_paths_are_metadata_only(self):
        tools = pf_adapters.local_tool_paths()
        self.assertIsInstance(tools, dict)
        for row in tools.values():
            self.assertTrue(Path(row['path']).is_file())


class ExpertPackageTests(unittest.TestCase):
    def test_packages_restore_all_legacy_chains(self):
        pkgs = pf_experts.load_packages()
        for name in ('mem_forensics', 'net_traffic', 'file_stego', 'mobile_app_db',
                     'server_db', 'reverse', 'timeline_log', 'win_artifact', 'open_ended'):
            self.assertIn(name, pkgs)
            row = pkgs[name]
            for key in ('expert_id', 'input_types', 'route_keywords', 'capability_requires',
                        'budget_hint', 'verify_profile', 'guidance', 'exit_conditions'):
                self.assertIn(key, row)
            self.assertEqual(row['expert_id'], name)
            self.assertTrue(row['advisory'])
            self.assertIn('入口判断', row['guidance'])
            self.assertIn('主路径', row['guidance'])
        self.assertEqual(pf_experts.catalog()['open_ended']['expert_id'], 'open_ended')

    def test_selection_is_advisory_by_intent_and_kind(self):
        spec = {'text': '分析内存镜像中的进程列表', 'deps': [], 'intent': {'route': 'general'}}
        self.assertIn('mem_forensics', pf_experts.select(spec))
        spec = {'text': '查看 pcap 流量的 DNS 会话', 'deps': [], 'intent': {'route': 'general'}}
        self.assertIn('net_traffic', pf_experts.select(spec))
        spec = {'text': '普通问题', 'deps': [], 'intent': {'route': 'general'}}
        payload = pf_experts.prompt_payload(spec, kinds=['sqlite_db'])
        self.assertEqual(payload['selected'][0], 'server_db')
        self.assertIn('不是工具白名单', payload['note'])
        self.assertEqual(pf_experts.select(spec, reroute=True), ['open_ended'])

    def test_capability_requirements_reflect_inventory(self):
        payload = pf_experts.prompt_payload({'text': 'evtx 日志', 'deps': [], 'intent': {'route': 'general'}},
                                            capability_inventory={'evtx_timeline': {'available': False}})
        pkg = payload['packages'][0]
        self.assertIn('evtx_timeline', pkg['missing_capabilities'])

    def test_recycle_bin_record_routes_to_win_artifact_not_server_db(self):
        spec = {'text': '根据本地用户 Tronic_Office 的回收站（Recycle Bin）记录，原始文件名是什么？',
                'deps': [], 'intent': {'route': 'records'}}
        selected = pf_experts.select(spec)
        self.assertEqual(selected[0], 'win_artifact', selected)
        forced = pf_experts.prompt_payload(spec, forced_expert='open_ended')
        self.assertEqual(forced['selected'], ['open_ended'])

    def test_audit_bitlocker_ooxml_doctype_pe_and_utf8_tail(self):
        import pf_formats as fm
        bl = b'\xeb\x58\x90-FVE-FS-' + b'\x00' * 501
        self.assertEqual(fm.probe_bytes(bl, 'vol.bin')['artifact_kind'], 'disk_image')
        docx = b'PK\x03\x04' + b'\x00' * 26 + b'[Content_Types].xml'
        self.assertEqual(fm.probe_bytes(docx, 'report.docx')['artifact_kind'], 'office_document')
        html = b'<!DOCTYPE HTML><html><body>ok</body></html>'
        self.assertEqual(fm.probe_bytes(html, 'index.htm')['artifact_kind'], 'html_document')
        pe = bytearray(600)
        pe[0:2] = b'MZ'
        pe[128:132] = b'PE\x00\x00'
        pe[510:512] = b'\x55\xaa'
        self.assertEqual(fm.probe_bytes(bytes(pe), 'sample.exe')['artifact_kind'], 'pe_executable')
        utf8_cut = ('取证日志测试记录\n' * 10).encode('utf-8')[:-1]
        self.assertEqual(fm.probe_bytes(utf8_cut, 'note.log')['artifact_kind'], 'text')


if __name__ == '__main__':
    unittest.main()
