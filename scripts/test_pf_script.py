"""Synthetic sandbox and script-contract tests; no real model or case data."""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ctl'))
import pf_script


class ScriptTests(unittest.TestCase):
    rows=[{'id':1,'amount':7,'unit':'A','status':'done'},
          {'id':2,'amount':9,'unit':'A','status':'done'},
          {'id':3,'amount':100,'unit':'B','status':'done'},
          {'id':4,'amount':400,'unit':'A','status':'cancelled'}]

    def test_filter_sum_projection(self):
        value,stats=pf_script.execute('sum(r["amount"] for r in rows if r["unit"] == "A" and r["status"] == "done")',self.rows,['id','amount','unit','status'])
        self.assertEqual(value,16)
        self.assertLess(stats['steps'],100)
        values,_=pf_script.execute('[r["id"] for r in rows if r["amount"] > 8]',self.rows,['id','amount'])
        self.assertEqual(values,[2,3,4])

    def test_columns_and_dict(self):
        value,_=pf_script.execute('{"n": len(rows), "cols": columns, "sum": sum(r["amount"] for r in rows)}',self.rows,['id','amount'])
        self.assertEqual(value,{'n':4,'cols':['id','amount'],'sum':516})

    def test_whitelisted_functions_and_methods(self):
        value,_=pf_script.execute('sorted([str(r["unit"]).lower() for r in rows], reverse=True)',self.rows,['unit'])
        self.assertEqual(value,['b','a','a','a'])
        value,_=pf_script.execute('"|".join(r["status"].upper() for r in rows if r["id"] != 4)',self.rows,['id','status'])
        self.assertEqual(value,'DONE|DONE|DONE')
        value,_=pf_script.execute('round(sum(r["amount"] for r in rows) / len(rows), 2)',self.rows,['amount'])
        self.assertEqual(value,129.0)

    def test_rejects_code_execution_and_private_access(self):
        for code in ('__import__("os")','open("x")','(lambda x:x)','r.__class__',
                     '(__builtins__)','rows[0].__dict__','eval("1")','exec("x=1")',
                     '{"a":1}.get("a").__class__','[x for x in range(50000) for y in range(50000)]',
                     '10**100000','range(1000000000)','"a" * 100000000'):
            with self.subTest(code=code):
                with self.assertRaises(pf_script.ScriptError):
                    pf_script.execute(code,self.rows,['id'])

    def test_resource_limits(self):
        with self.assertRaises(pf_script.ScriptError):
            pf_script.execute('[r for r in rows]', [{'x':i} for i in range(50001)], ['x'])
        with self.assertRaises(pf_script.ScriptError):
            pf_script.execute('"x" * 100000', [], [])

    def test_determinism_and_syntax_rejection(self):
        code='sum(r["amount"] for r in rows)'
        self.assertEqual(pf_script.execute(code,self.rows,['amount'])[0],
                         pf_script.execute(code,self.rows,['amount'])[0])
        for bad in ('x = 1','import os','[x for x in rows if x] if','for x in rows: pass','\x00'):
            with self.subTest(bad=bad):
                with self.assertRaises(pf_script.ScriptError):
                    pf_script.validate_expression(bad)

    def test_audit_slicing_cancel_and_overflow_guards(self):
        # Sequence slicing works cleanly
        val, _ = pf_script.execute('[r["id"] for r in rows[1:3]]', self.rows, ['id'])
        self.assertEqual(val, [2, 3])
        val2, _ = pf_script.execute('"abcdef"[1:5:2]', [], [])
        self.assertEqual(val2, 'bd')
        # Huge range overflows / exceeds budget cleanly as ScriptError
        with self.assertRaises(pf_script.ScriptError):
            pf_script.execute('list(range(10**20))', [], [])
        # String expansion via join/replace bounded
        with self.assertRaises(pf_script.ScriptError):
            pf_script.execute('("x" * 1000).replace("x", "y" * 2000)', [], [])
        # Cooperative cancellation stops execution
        with self.assertRaises(pf_script.ScriptError):
            pf_script.execute('sum(r["amount"] for r in rows)', self.rows, ['amount'], check=lambda: True)


if __name__=='__main__': unittest.main()
