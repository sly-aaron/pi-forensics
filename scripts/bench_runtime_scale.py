"""Synthetic queue benchmark only. Never contacts a provider or reads an existing task."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_pf_runtime import Model, fixture, rt, atomic
import pf_eval


def main():
    with tempfile.TemporaryDirectory(prefix='pf-scale-') as tmp:
        base=Path(tmp)
        task, media=fixture(base,122)
        atomic(task/'question-specs.json', {
            f'Q{i}':dict(answer_type='size',deps=[f'Q{i-1}'] if i%4==0 else [])
            for i in range(1,123)})
        engine=rt.Runtime(task,media,Model(),model_key='offline-fake',workers=8,model_slots=4,
                          tool_slots=3, pool_root=base/'pool', budget=180)
        result=engine.run()
        if (result['state'],result['active'],result['verified'],result['done'])!=('completed',0,122,122):
            raise RuntimeError('incomplete queue: '+str(result['state']))
        key=pf_eval.template(pf_eval.load(engine.run_dir)[0])
        key['answers']={q:['12'] for q in key['answers']}
        atomic(base/'ref.json',key)
        report=pf_eval.evaluate(engine.run_dir,base/'ref.json')['summary']
        if report['correct'] != 122 or report['calls']['audit_calls'] != 122:
            raise RuntimeError('score or audit count mismatch')
        print(json.dumps(dict(synthetic=True,active=result['active'],summary=report),indent=2))


if __name__=='__main__':
    main()
