"""Deterministic, bounded expression sandbox for authorized table rows.

This is an AST interpreter, not Python eval.  It exposes no imports, file/env
access, assignments, arbitrary attributes, lambdas or process/network calls.
Rows come from an already-authorized immutable snapshot.  Every operation is
bounded and counted; code and output are saved by callers for replay.
"""
from __future__ import annotations
import ast
import json
import math
import types

MAX_CODE = 8000
MAX_STEPS = 200000
MAX_ITEMS = 50000
MAX_STR = 65536
MAX_INT_BITS = 256
MAX_RESULT_BYTES = 256 * 1024
MAX_DEPTH = 32
MAX_EXP = 64


class ScriptError(ValueError):
    pass


_METHODS = {
    str: frozenset(('lower', 'upper', 'casefold', 'strip', 'lstrip', 'rstrip',
                    'replace', 'split', 'rsplit', 'join', 'startswith', 'endswith',
                    'find', 'rfind', 'count', 'isdigit', 'isalpha', 'isalnum',
                    'isspace', 'islower', 'isupper')),
    (list, tuple): frozenset(('count', 'index')),
    dict: frozenset(('get', 'keys', 'values', 'items')),
}


def _check_constant(value):
    if value is None or type(value) in (bool, int, float, str):
        if type(value) is int and value.bit_length() > MAX_INT_BITS:
            raise ScriptError('整数字面量过大')
        if type(value) is float and not math.isfinite(value):
            raise ScriptError('浮点数字面量无效')
        if type(value) is str and len(value) > MAX_STR:
            raise ScriptError('字符串字面量过长')
        return value
    raise ScriptError('仅支持 JSON 标量字面量')


class _Validator(ast.NodeVisitor):
    def generic_visit(self, node):
        raise ScriptError('不支持的语法: ' + type(node).__name__)

    def visit_Expression(self, node):
        self.visit(node.body)

    def visit_Constant(self, node):
        _check_constant(node.value)

    def visit_Name(self, node):
        if not isinstance(node.ctx, ast.Load):
            raise ScriptError('禁止赋值或名称绑定')
        if node.id.startswith('__'):
            raise ScriptError('禁止私有名称')

    def visit_List(self, node):
        for item in node.elts: self.visit(item)

    def visit_Tuple(self, node):
        for item in node.elts: self.visit(item)

    def visit_Dict(self, node):
        if len(node.keys) > 1000: raise ScriptError('字面量过大')
        for k in node.keys:
            if k is None: raise ScriptError('不支持字典展开')
            self.visit(k)
        for v in node.values: self.visit(v)

    def visit_Set(self, node):
        raise ScriptError('不支持集合字面量')

    def visit_UnaryOp(self, node):
        if not isinstance(node.op, (ast.UAdd, ast.USub, ast.Not)):
            raise ScriptError('不支持的一元运算')
        self.visit(node.operand)

    def visit_BinOp(self, node):
        if not isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div,
                                    ast.FloorDiv, ast.Mod, ast.Pow)):
            raise ScriptError('不支持的二元运算')
        self.visit(node.left); self.visit(node.right)

    def visit_BoolOp(self, node):
        for value in node.values: self.visit(value)

    def visit_Compare(self, node):
        self.visit(node.left)
        for op in node.ops:
            if not isinstance(op, (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt,
                                   ast.GtE, ast.In, ast.NotIn, ast.Is, ast.IsNot)):
                raise ScriptError('不支持的比较运算')
        for c in node.comparators: self.visit(c)

    def visit_IfExp(self, node):
        self.visit(node.test); self.visit(node.body); self.visit(node.orelse)

    def visit_Subscript(self, node):
        self.visit(node.value); self.visit(node.slice)

    def visit_Slice(self, node):
        for part in (node.lower, node.upper, node.step):
            if part is not None: self.visit(part)

    def visit_Attribute(self, node):
        if not isinstance(node.ctx, ast.Load):
            raise ScriptError('禁止属性写入')
        if node.attr.startswith('_'):
            raise ScriptError('禁止私有属性')
        self.visit(node.value)

    def visit_Call(self, node):
        if any(isinstance(a, ast.Starred) for a in node.args):
            raise ScriptError('不支持参数展开')
        if any(k.arg is None for k in node.keywords):
            raise ScriptError('不支持关键字展开')
        self.visit(node.func)
        for a in node.args: self.visit(a)
        for k in node.keywords:
            if not k.arg or k.arg.startswith('_'): raise ScriptError('无效关键字')
            self.visit(k.value)

    def _comp(self, node, elt):
        if len(node.generators) != 1:
            raise ScriptError('推导式只支持一个有限迭代')
        gen = node.generators[0]
        if not isinstance(gen.target, ast.Name) or gen.is_async or gen.target.id.startswith('__'):
            raise ScriptError('推导式目标必须是单一名称')
        self.visit(gen.iter)
        for cond in gen.ifs: self.visit(cond)
        self.visit(elt)

    def visit_ListComp(self, node):
        self._comp(node, node.elt)

    def visit_GeneratorExp(self, node):
        self._comp(node, node.elt)

    def visit_DictComp(self, node):
        self._comp(node, node.key); self._comp(node, node.value)


def validate_expression(expression):
    if type(expression) is not str or not expression.strip():
        raise ScriptError('表达式不能为空')
    if len(expression) > MAX_CODE or '\x00' in expression:
        raise ScriptError('表达式过长或含非法字符')
    try:
        tree = ast.parse(expression, mode='eval')
    except (SyntaxError, ValueError):
        raise ScriptError('表达式语法无效') from None
    try:
        _Validator().visit(tree)
    except RecursionError:
        raise ScriptError('表达式嵌套过深') from None
    return tree


_FUNCS = frozenset(('len', 'sum', 'min', 'max', 'sorted', 'abs', 'round', 'int',
                    'float', 'str', 'bool', 'list', 'dict', 'tuple', 'any', 'all',
                    'enumerate', 'zip', 'range'))


def _is_number(value):
    return type(value) in (int, float)


def _number(value):
    return type(value) in (int, float)


def _iterable(value):
    if isinstance(value, dict):
        return list(value.keys())
    if isinstance(value, (str, list, tuple, range)):
        return value
    raise ScriptError('对象不可迭代')


class _Eval:
    def __init__(self, variables, check):
        self.vars = variables
        self.check = check or (lambda: False)
        self.steps = 0
        self.ops = 0

    def step(self, cost=1):
        self.steps += cost
        if self.steps > MAX_STEPS:
            raise ScriptError('执行步数超限')
        if self.steps == cost or self.steps % 1024 < cost:
            if self.check():
                raise ScriptError('已取消')

    def depth(self, env, depth):
        if depth > MAX_DEPTH:
            raise ScriptError('表达式嵌套过深')

    def eval(self, node, env, depth=0):
        self.depth(env, depth); self.step()
        method = getattr(self, 'n_' + type(node).__name__, None)
        if method is None:
            raise ScriptError('不支持的语法: ' + type(node).__name__)
        return method(node, env, depth + 1)

    def n_Constant(self, node, env, depth):
        return _check_constant(node.value)

    def n_Name(self, node, env, depth):
        if node.id in env:
            return env[node.id]
        if node.id in _FUNCS:
            return ('__builtin__', node.id)
        raise ScriptError('未定义名称: ' + node.id)

    def n_List(self, node, env, depth):
        if len(node.elts) > MAX_ITEMS: raise ScriptError('列表过大')
        return [self.eval(x, env, depth) for x in node.elts]

    def n_Tuple(self, node, env, depth):
        if len(node.elts) > MAX_ITEMS: raise ScriptError('元组过大')
        return tuple(self.eval(x, env, depth) for x in node.elts)

    def n_Dict(self, node, env, depth):
        if len(node.keys) > MAX_ITEMS: raise ScriptError('字典过大')
        out = {}
        for k, v in zip(node.keys, node.values):
            key = self.eval(k, env, depth)
            if type(key) not in (str, int, float, bool, type(None)):
                raise ScriptError('字典键必须是标量')
            out[key] = self.eval(v, env, depth)
        return out

    def n_UnaryOp(self, node, env, depth):
        value = self.eval(node.operand, env, depth)
        if isinstance(node.op, ast.Not): return not bool(value)
        if not _number(value): raise ScriptError('一元运算需要数值')
        return +value if isinstance(node.op, ast.UAdd) else -value

    def n_BinOp(self, node, env, depth):
        a = self.eval(node.left, env, depth); b = self.eval(node.right, env, depth)
        op = node.op
        try:
            if isinstance(op, ast.Add):
                if isinstance(a, str) and isinstance(b, str):
                    if len(a)+len(b)>MAX_STR: raise ScriptError('字符串过长')
                    return a+b
                if isinstance(a, (list, tuple)) and type(a) is type(b):
                    if len(a)+len(b)>MAX_ITEMS: raise ScriptError('序列过大')
                    return a+b
                if not (_number(a) and _number(b)): raise ScriptError('加法类型无效')
                return self._num(a+b)
            if isinstance(op, ast.Sub):
                if not (_number(a) and _number(b)): raise ScriptError('减法类型无效')
                return self._num(a-b)
            if isinstance(op, ast.Mult):
                if isinstance(a, str) and type(b) is int:
                    if b<0 or len(a)*b>MAX_STR: raise ScriptError('字符串重复过长')
                    return a*b
                if type(a) is int and isinstance(b, str):
                    if a<0 or len(b)*a>MAX_STR: raise ScriptError('字符串重复过长')
                    return b*a
                if isinstance(a, (list, tuple)) and type(b) is int:
                    if b<0 or len(a)*b>MAX_ITEMS: raise ScriptError('序列重复过长')
                    return a*b
                if not (_number(a) and _number(b)): raise ScriptError('乘法类型无效')
                return self._num(a*b)
            if isinstance(op, ast.Div):
                if not (_number(a) and _number(b)) or b==0: raise ScriptError('除法无效')
                return self._num(a/b)
            if isinstance(op, ast.FloorDiv):
                if not (_number(a) and _number(b)) or b==0: raise ScriptError('整除无效')
                return self._num(a//b)
            if isinstance(op, ast.Mod):
                if not (_number(a) and _number(b)) or b==0: raise ScriptError('取模无效')
                return self._num(a%b)
            if isinstance(op, ast.Pow):
                if not (_number(a) and _number(b)) or abs(b)>MAX_EXP: raise ScriptError('幂运算无效')
                if a==0 and b<0: raise ScriptError('幂运算无效')
                result=a**b
                if isinstance(result,complex) or (type(result) is int and result.bit_length()>MAX_INT_BITS):
                    raise ScriptError('幂运算结果过大')
                return self._num(result)
        except ScriptError: raise
        except (OverflowError,TypeError,ValueError,ZeroDivisionError):
            raise ScriptError('数值运算无效') from None
        raise ScriptError('不支持的运算')

    def _num(self, value):
        if type(value) is int:
            if value.bit_length()>MAX_INT_BITS: raise ScriptError('整数结果过大')
            return value
        if type(value) is float:
            if not math.isfinite(value): raise ScriptError('浮点结果无效')
            return value
        raise ScriptError('数值类型无效')

    def n_BoolOp(self, node, env, depth):
        if isinstance(node.op, ast.And):
            value=True
            for x in node.values:
                value=self.eval(x,env,depth)
                if not bool(value): return value
            return value
        value=False
        for x in node.values:
            value=self.eval(x,env,depth)
            if bool(value): return value
        return value

    def n_IfExp(self, node, env, depth):
        return self.eval(node.body if self.eval(node.test,env,depth) else node.orelse,env,depth)

    def n_Compare(self, node, env, depth):
        left=self.eval(node.left,env,depth)
        for op, comparator in zip(node.ops,node.comparators):
            right=self.eval(comparator,env,depth)
            try:
                if isinstance(op,ast.Eq): ok=left==right
                elif isinstance(op,ast.NotEq): ok=left!=right
                elif isinstance(op,ast.Lt): ok=left<right
                elif isinstance(op,ast.LtE): ok=left<=right
                elif isinstance(op,ast.Gt): ok=left>right
                elif isinstance(op,ast.GtE): ok=left>=right
                elif isinstance(op,ast.In):
                    if not isinstance(right,(str,list,tuple,range,dict)): raise ScriptError('成员运算对象无效')
                    ok=left in right
                elif isinstance(op,ast.NotIn):
                    if not isinstance(right,(str,list,tuple,range,dict)): raise ScriptError('成员运算对象无效')
                    ok=left not in right
                elif isinstance(op,ast.Is): ok=left is right
                elif isinstance(op,ast.IsNot): ok=left is not right
                else: raise ScriptError('不支持的比较')
            except ScriptError: raise
            except (TypeError,ValueError):
                raise ScriptError('比较类型无效') from None
            if not ok: return False
            if isinstance(left,(list,tuple,str,dict)) and len(left)>MAX_ITEMS: raise ScriptError('比较对象过大')
            left=right
        return True

    def n_Subscript(self, node, env, depth):
        value=self.eval(node.value,env,depth)
        if isinstance(node.slice, ast.Slice):
            lo = None if node.slice.lower is None else self.eval(node.slice.lower, env, depth)
            hi = None if node.slice.upper is None else self.eval(node.slice.upper, env, depth)
            st = None if node.slice.step is None else self.eval(node.slice.step, env, depth)
            index = slice(lo, hi, st)
        else:
            index=self.eval(node.slice,env,depth)
        try:
            if isinstance(value,(str,list,tuple)):
                if isinstance(index,slice):
                    if (index.start is not None and type(index.start) is not int) or (index.stop is not None and type(index.stop) is not int) or (index.step is not None and type(index.step) is not int):
                        raise ScriptError('切片参数无效')
                    if index.step==0: raise ScriptError('切片步长无效')
                    out=value[index]
                    if isinstance(out,str) and len(out)>MAX_STR or not isinstance(out,str) and len(out)>MAX_ITEMS:
                        raise ScriptError('切片结果过大')
                    return out
                if type(index) is not int: raise ScriptError('索引必须为整数')
                if not -len(value)<=index<len(value): raise ScriptError('索引越界')
                return value[index]
            if isinstance(value,dict):
                if type(index) not in (str,int,float,bool,type(None)): raise ScriptError('字典键无效')
                if index not in value: raise ScriptError('键不存在')
                return value[index]
        except ScriptError: raise
        except (IndexError,TypeError,KeyError):
            raise ScriptError('下标访问无效') from None
        raise ScriptError('对象不可下标')

    def n_Slice(self, node, env, depth):
        raise ScriptError('切片必须在索引内使用')

    def n_Attribute(self, node, env, depth):
        raise ScriptError('属性只能作为白名单方法调用')

    def n_ListComp(self, node, env, depth):
        return list(self._comp(node,env,depth))

    def n_GeneratorExp(self, node, env, depth):
        return self._comp(node,env,depth)

    def n_DictComp(self, node, env, depth):
        out={}
        for pair in self._comp(node,env,depth,pair=True):
            if type(pair[0]) not in (str,int,float,bool,type(None)):
                raise ScriptError('字典键必须为标量')
            out[pair[0]]=pair[1]
        return out

    def _comp(self, node, env, depth, pair=False):
        gen=node.generators[0]
        seq=self.eval(gen.iter,env,depth)
        if isinstance(seq,dict): seq=list(seq.keys())
        elif not isinstance(seq,(str,list,tuple,range)): raise ScriptError('推导式对象不可迭代')
        if len(seq)>MAX_ITEMS: raise ScriptError('迭代对象过大')
        for item in seq:
            self.step()
            local=dict(env); local[gen.target.id]=item
            keep=True
            for cond in gen.ifs:
                if not bool(self.eval(cond,local,depth)):
                    keep=False; break
            if not keep: continue
            if pair:
                yield (self.eval(node.key,local,depth),self.eval(node.value,local,depth))
            else:
                yield self.eval(node.elt,local,depth)

    def n_Call(self, node, env, depth):
        kw={}
        for k in node.keywords:
            if not k.arg or k.arg.startswith('_'): raise ScriptError('无效关键字')
            kw[k.arg]=self.eval(k.value,env,depth)
        args=[self.eval(a,env,depth) for a in node.args]
        if isinstance(node.func,ast.Attribute):
            target=self.eval(node.func.value,env,depth)
            return self._method(target,node.func.attr,args,kw)
        if isinstance(node.func,ast.Name) and node.func.id in _FUNCS:
            return self._builtin(node.func.id,args,kw)
        raise ScriptError('只能调用白名单函数或方法')

    def _method(self, target, name, args, kw):
        if kw: raise ScriptError('方法不支持关键字参数')
        if type(target) is str and name in _METHODS[str]:
            self.step(2)
            try:
                if name=='join':
                    if len(args)!=1: raise ScriptError('join 参数无效')
                    items=list(self._iter(args[0]))
                    if len(items)>MAX_ITEMS or not all(type(x) is str for x in items): raise ScriptError('join 参数无效')
                    est = sum(len(x) for x in items) + len(target) * max(0, len(items) - 1)
                    if est > MAX_STR: raise ScriptError('字符串过长')
                    out=target.join(items)
                    if len(out)>MAX_STR: raise ScriptError('字符串过长')
                    return out
                if name in ('replace','split','rsplit','find','rfind','count','startswith','endswith'):
                    if not 1<=len(args)<=2 or not all(isinstance(a,(str,int)) and not isinstance(a,bool) for a in args):
                        raise ScriptError('方法参数类型无效')
                    if name == 'replace' and len(args) >= 2 and isinstance(args[0], str) and isinstance(args[1], str):
                        old_s, new_s = args[0], args[1]
                        if len(new_s) > len(old_s):
                            occ = target.count(old_s) if old_s else (len(target) + 1)
                            if len(target) + occ * (len(new_s) - len(old_s)) > MAX_STR:
                                raise ScriptError('字符串过长')
                elif args:
                    raise ScriptError('方法参数数量无效')
                out=getattr(target,name)(*args)
            except ScriptError: raise
            except (TypeError,ValueError,OverflowError):
                raise ScriptError('方法调用无效') from None
            if isinstance(out,str) and len(out)>MAX_STR: raise ScriptError('字符串过长')
            if isinstance(out,list) and (len(out)>MAX_ITEMS or any(isinstance(x,str) and len(x)>MAX_STR for x in out)):
                raise ScriptError('列表过长')
            return out
        if type(target) in (list,tuple) and name in _METHODS[(list,tuple)]:
            self.step(2)
            try: return getattr(list if type(target) is list else tuple,name)(target,*args)
            except (TypeError,ValueError): raise ScriptError('方法调用无效') from None
        if type(target) is dict and name in _METHODS[dict]:
            self.step(2)
            if name=='get':
                if not 1<=len(args)<=2 or type(args[0]) not in (str,int,float,bool,type(None)):
                    raise ScriptError('get 参数无效')
                return target.get(args[0],args[1] if len(args)==2 else None)
            if args: raise ScriptError('方法参数数量无效')
            return list(getattr(target,name)())
        raise ScriptError('方法不在白名单: '+str(name))

    def _iter(self, value):
        if isinstance(value,dict): return list(value.keys())
        if isinstance(value,(str,list,tuple,range)): return value
        if isinstance(value, types.GeneratorType):
            return list(value)
        raise ScriptError('对象不可迭代')

    def _builtin(self, name, args, kw):
        self.step(2)
        if name=='len':
            if len(args)!=1 or kw or not isinstance(args[0],(str,list,tuple,dict,range)): raise ScriptError('len 参数无效')
            return len(args[0])
        if name=='sum':
            if len(args) not in (1,2) or kw: raise ScriptError('sum 参数无效')
            items=self._iter(args[0]); start=args[1] if len(args)==2 else 0
            if not _number(start): raise ScriptError('sum 初值无效')
            if len(items)>MAX_ITEMS: raise ScriptError('序列过大')
            total=start
            for x in items:
                if not _number(x): raise ScriptError('sum 需要数值')
                self.step()
                total=self._num(total+x)
            return total
        if name in ('min','max'):
            if kw: raise ScriptError('min/max 不支持关键字')
            items=self._iter(args[0]) if len(args)==1 else args
            if not items: raise ScriptError('min/max 参数为空')
            if len(items)>MAX_ITEMS: raise ScriptError('序列过大')
            try: return (min if name=='min' else max)(items)
            except TypeError: raise ScriptError('min/max 类型无效') from None
        if name=='sorted':
            if len(args)!=1 or set(kw)-{'reverse'}: raise ScriptError('sorted 参数无效')
            items=list(self._iter(args[0]))
            if len(items)>MAX_ITEMS: raise ScriptError('序列过大')
            try: return sorted(items,reverse=bool(kw.get('reverse',False)))
            except TypeError: raise ScriptError('sorted 类型不可比较') from None
        if name in ('abs','round'):
            if not 1<=len(args)<= (1 if name=='abs' else 2) or kw or not _number(args[0]): raise ScriptError(name+' 参数无效')
            if name=='round' and len(args)==2 and type(args[1]) is not int: raise ScriptError('round 位数无效')
            return self._num(abs(args[0]) if name=='abs' else round(*args))
        if name in ('int','float'):
            if len(args)!=1 or kw or isinstance(args[0],(dict,list,tuple)) or args[0] is None: raise ScriptError(name+' 参数无效')
            try: return self._num(int(args[0]) if name=='int' else float(args[0]))
            except (TypeError,ValueError,OverflowError): raise ScriptError(name+' 转换无效') from None
        if name=='str':
            if len(args)>1 or kw or (args and isinstance(args[0],(dict,list,tuple))): raise ScriptError('str 参数无效')
            out='' if not args else str(args[0])
            if len(out)>MAX_STR: raise ScriptError('字符串过长')
            return out
        if name=='bool':
            if len(args)>1 or kw: raise ScriptError('bool 参数无效')
            return bool(args[0]) if args else False
        if name in ('list','tuple'):
            if len(args)!=1 or kw: raise ScriptError(name+' 参数无效')
            items=list(self._iter(args[0]))
            if len(items)>MAX_ITEMS: raise ScriptError('序列过大')
            return items if name=='list' else tuple(items)
        if name=='dict':
            if kw or len(args)>1: raise ScriptError('dict 参数无效')
            if not args: return {}
            if isinstance(args[0],dict): return dict(args[0])
            items=list(self._iter(args[0]))
            if len(items)>MAX_ITEMS: raise ScriptError('序列过大')
            out={}
            for pair in items:
                if not isinstance(pair,(list,tuple)) or len(pair)!=2: raise ScriptError('dict 项无效')
                if type(pair[0]) not in (str,int,float,bool,type(None)): raise ScriptError('字典键必须为标量')
                out[pair[0]]=pair[1]
            return out
        if name in ('any','all'):
            if len(args)!=1 or kw: raise ScriptError(name+' 参数无效')
            items=list(self._iter(args[0]))
            if len(items)>MAX_ITEMS: raise ScriptError('序列过大')
            return any(items) if name=='any' else all(items)
        if name=='enumerate':
            if not 1<=len(args)<=2 or kw: raise ScriptError('enumerate 参数无效')
            start=args[1] if len(args)==2 else 0
            if type(start) is not int: raise ScriptError('enumerate 起点无效')
            items=list(self._iter(args[0]))
            if len(items)>MAX_ITEMS: raise ScriptError('序列过大')
            return [(start+i,x) for i,x in enumerate(items)]
        if name=='zip':
            if not args or kw: raise ScriptError('zip 参数无效')
            seqs=[list(self._iter(x)) for x in args]
            if any(len(x)>MAX_ITEMS for x in seqs): raise ScriptError('序列过大')
            return list(zip(*seqs))
        if name=='range':
            if not 1<=len(args)<=3 or kw or any(type(x) is not int for x in args): raise ScriptError('range 参数无效')
            try:
                r=range(*args)
                if len(r)>MAX_ITEMS: raise ScriptError('range 过大')
            except (ValueError, OverflowError):
                raise ScriptError('range 过大或参数无效') from None
            return r
        raise ScriptError('函数不在白名单: '+name)


def _json_value(value, depth=0):
    if depth>MAX_DEPTH: raise ScriptError('结果嵌套过深')
    if value is None or type(value) in (bool,int,float,str):
        if type(value) is float and not math.isfinite(value): raise ScriptError('结果浮点无效')
        if type(value) is int and value.bit_length()>MAX_INT_BITS: raise ScriptError('结果整数过大')
        if type(value) is str and len(value)>MAX_STR: raise ScriptError('结果字符串过长')
        return value
    if isinstance(value,(list,tuple)):
        if len(value)>MAX_ITEMS: raise ScriptError('结果列表过大')
        return [_json_value(x,depth+1) for x in value]
    if isinstance(value,dict):
        if len(value)>MAX_ITEMS: raise ScriptError('结果字典过大')
        out={}
        for k,v in value.items():
            if type(k) is not str: k=str(k)
            if len(k)>MAX_STR: raise ScriptError("结果键过长")
            out[k]=_json_value(v,depth+1)
        return out
    raise ScriptError('结果不是 JSON 值')


def execute(expression, rows, columns, *, check=None):
    tree=validate_expression(expression)
    if not isinstance(rows,list) or len(rows)>MAX_ITEMS: raise ScriptError('输入行数超限')
    if any(type(row) is not dict for row in rows): raise ScriptError('输入行必须为对象')
    env={'rows':rows,'columns':list(columns)}
    ev=_Eval(env,check)
    try: value=ev.eval(tree.body,env,0)
    except RecursionError: raise ScriptError('表达式嵌套过深') from None
    if isinstance(value,types.GeneratorType): value=list(value)
    result=_json_value(value)
    encoded=json.dumps(result,ensure_ascii=False,allow_nan=False,separators=(',',':'))
    if len(encoded.encode('utf-8'))>MAX_RESULT_BYTES: raise ScriptError('结果字节数超限')
    return result,dict(steps=ev.steps,ops=ev.ops,rows=len(rows),columns=list(columns),result_bytes=len(encoded.encode('utf-8')))
