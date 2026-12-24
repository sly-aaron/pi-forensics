"""Run only the offline runtime suite. No Pi profile or real case required."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SUITES = ('pf_store', 'pf_session', 'pf_media', 'pf_volume', 'pf_lovely', 'pf_misc', 'pf_formats', 'pf_workbench', 'pf_catalog', 'pf_bridge', 'pf_script', 'pf_understand', 'pf_reason', 'pf_runtime', 'pf_eval', 'pf_concurrency', 'pf_subcluster', 'gui_runtime')


def main():
    results = []
    for name in SUITES + ('pf_policy', 'bench_adaptive'):
        path = ROOT / 'scripts' / f'test_{name}.py'
        result = subprocess.run([sys.executable, '-I', '-B', '-X', 'utf8', str(path)],
                                capture_output=True, encoding='utf-8', errors='replace', timeout=120)
        output = result.stdout + result.stderr
        count = re.search(r'Ran (\d+) tests?', output)
        ok = bool(result.returncode == 0 and count and re.search(r'\bOK(?:\s*\(skipped=\d+\))?$', output.strip()))
        if not ok:
            print(output, file=sys.stderr)
            return 1
        results.append({'suite':name,'passed':int(count.group(1))})
    files = [ROOT / 'ctl' / (name+'.py') for name in SUITES if name not in ('gui_runtime', 'pf_concurrency')]
    files += [ROOT / f for f in ('ctl/forensics_ctl.py','gui/server.py','gui/index.html')]
    files += [ROOT / 'scripts' / ('test_' + r['suite'] + '.py') for r in results]
    files += [ROOT / f for f in ('ctl/pf_policy.py','ctl/pf_analysis.py','ctl/pf_catalog.py','ctl/pf_content.py','ctl/pf_content_io.py','ctl/pf_bridge.py','ctl/pf_script.py','ctl/pf_exec.py','ctl/lc_bridge.py','ctl/pf_formats.py','ctl/pf_derive.py','ctl/pf_adapters.py','ctl/pf_experts.py','ctl/pf_session_manager.py','ctl/pf_rpc.py','ctl/pf_tool_gateway.py','ctl/pf_gates.py','ctl/pf_prompts.py','ctl/pf_scheduler.py','ctl/pf_subcluster.py','ctl/pf_async_jobs.py','ctl/pf_prestudy.py','scripts/bench_adaptive.py')]
    print(json.dumps({'python':sys.version.split()[0], 'passed':sum(r['passed'] for r in results),
                      'suites':results, 'sha256':{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in files}}, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
