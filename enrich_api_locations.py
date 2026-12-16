import bisect
import csv
import json
import re
import subprocess
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPORT = ROOT / "api_call_locations.csv"
OUTPUT = ROOT / "api_call_locations_enriched.csv"
LEGACY_INCLUDE = "/home/kwang/work/project/openssl-1.0.2u/install/include"
PQC_INCLUDE = "/home/kwang/work/project/openssl-3.5.8/install/include"
OPENSSL_PREFIXES = (
    "RAND_", "RSA_", "RSAPublicKey_", "PEM_", "EVP_", "DES_", "SSL_",
    "SSLv", "TLS_", "BIO_", "X509_", "EC_", "OBJ_", "OSSL_", "OPENSSL_", "ERR_",
)


def command(args):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if p.returncode:
        raise RuntimeError(f"Command failed: {args!r}\n{p.stderr}")
    return p.stdout


def location(obj, kind="begin"):
    loc = obj.get("range", {}).get(kind, {})
    return loc.get("expansionLoc", loc)


def offset(node):
    return location(node).get("offset")


def end_offset(node):
    loc = location(node, "end")
    if "offset" not in loc:
        return None
    return loc["offset"] + loc.get("tokLen", 1)


def node_text(node, data):
    start, end = offset(node), end_offset(node)
    if start is None or end is None or not 0 <= start <= end <= len(data):
        return ""
    return data[start:end].decode("utf-8").strip()


def direct_call(node):
    while node.get("kind") in ("ImplicitCastExpr", "ParenExpr", "CStyleCastExpr", "ExprWithCleanups"):
        children = node.get("inner", [])
        if len(children) != 1:
            return None
        node = children[0]
    if node.get("kind") != "CallExpr":
        return None
    children = node.get("inner", [])
    if not children:
        return None
    stack = [children[0]]
    while stack:
        child = stack.pop()
        ref = child.get("referencedDecl", {})
        if ref.get("kind") == "FunctionDecl":
            return ref.get("name")
        stack.extend(child.get("inner", []))
    return None


def decl_ref(node):
    while node.get("kind") in ("ImplicitCastExpr", "ParenExpr", "CStyleCastExpr"):
        children = node.get("inner", [])
        if len(children) != 1:
            return None
        node = children[0]
    if node.get("kind") == "DeclRefExpr":
        return node.get("referencedDecl", {}).get("id")
    return None


def line_for(data, byte_offset):
    return data.count(b"\n", 0, byte_offset) + 1


def prototype(decl):
    qt = decl.get("type", {}).get("qualType", "")
    if "(" not in qt:
        return ""
    ret = qt.split("(", 1)[0].strip()
    params = [x.get("type", {}).get("qualType", "")
              for x in decl.get("inner", []) if x.get("kind") == "ParmVarDecl"]
    if decl.get("variadic"):
        params.append("...")
    elif not params:
        params = ["void"]
    return f"{ret} {decl['name']}({', '.join(params)});"


def source_functions(ast, data):
    result = []
    for node in ast.get("inner", []):
        if node.get("kind") != "FunctionDecl":
            continue
        loc = node.get("loc", {})
        if "includedFrom" in loc or loc.get("file", "").startswith("/usr/"):
            continue
        bodies = [x for x in node.get("inner", []) if x.get("kind") == "CompoundStmt"]
        if not bodies:
            continue
        start, end = offset(node), end_offset(node)
        if start is None or end is None or not 0 <= start < end <= len(data):
            continue
        source_name = node.get("name", "")
        head = data[start:min(end, start + 300)].decode("utf-8", errors="replace")
        if not re.search(r"\b" + re.escape(source_name) + r"\s*\(", head):
            continue
        result.append((start, end, node, bodies[0]))
    return result


def event_details(expr, data):
    return {
        "expr": node_text(expr, data),
        "call": direct_call(expr),
        "alias": decl_ref(expr),
    }


def function_index(function, body, data):
    variables = {}
    events = defaultdict(list)

    for node in function.get("inner", []):
        if node.get("kind") == "ParmVarDecl" and node.get("name"):
            variables[node["id"]] = {
                "name": node["name"], "type": node.get("type", {}).get("qualType", ""),
                "param": True, "line": line_for(data, offset(node) or 0),
            }

    def walk(node, conditional=False):
        kind = node.get("kind", "")
        children = node.get("inner", [])
        here = offset(node)
        if kind == "VarDecl" and node.get("name"):
            variables[node["id"]] = {
                "name": node["name"], "type": node.get("type", {}).get("qualType", ""),
                "param": False, "line": line_for(data, here or 0),
            }
            if children and here is not None:
                details = event_details(children[-1], data)
                events[node["id"]].append((here, conditional, "initializer", details))
        elif kind in ("BinaryOperator", "CompoundAssignOperator") and node.get("opcode") in (
            "=", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", "<<=", ">>="
        ) and len(children) >= 2 and here is not None:
            var = decl_ref(children[0])
            if var:
                details = event_details(children[1], data)
                if node["opcode"] != "=":
                    details = {"expr": node_text(node, data), "call": None, "alias": None}
                events[var].append((here, conditional, "assignment", details))
        elif kind == "UnaryOperator" and node.get("opcode") in ("++", "--") and children and here is not None:
            var = decl_ref(children[0])
            if var:
                events[var].append((here, conditional, "mutation",
                                    {"expr": node_text(node, data), "call": None, "alias": None}))
        elif kind == "CallExpr" and here is not None:
            call_name = direct_call(node)
            for arg in children[1:]:
                stack = [arg]
                while stack:
                    item = stack.pop()
                    if item.get("kind") == "UnaryOperator" and item.get("opcode") == "&":
                        child = item.get("inner", [])
                        var = decl_ref(child[0]) if child else None
                        if var:
                            events[var].append((here, conditional, "address",
                                                {"expr": call_name or "간접 호출", "call": None, "alias": None}))
                    else:
                        stack.extend(item.get("inner", []))
        child_cond = conditional or kind in (
            "IfStmt", "SwitchStmt", "ForStmt", "WhileStmt", "DoStmt",
            "ConditionalOperator", "BinaryConditionalOperator"
        )
        for child in children:
            walk(child, child_cond)

    walk(body)
    names = defaultdict(list)
    for var, info in variables.items():
        names[info["name"]].append(var)
    for ev in events.values():
        ev.sort(key=lambda e: e[0])
    return variables, events, names


def is_constant(expr):
    expr = expr.strip()
    return bool(re.fullmatch(
        r'(?:NULL|[A-Z_][A-Z_0-9]*|[-+]?(?:0[xX][0-9a-fA-F]+|\d+)(?:[uUlL]+)?|'
        r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|sizeof\s*\(.*\))',
        expr, re.S))


def describe_var(name, at, variables, events, names, data, context, fn_name, depth=0):
    candidates = names.get(name, [])
    if len(candidates) != 1:
        return "변수 정의 미확정" if not candidates else "동명 변수가 있어 정의 미확정"
    var = candidates[0]
    info = variables[var]
    if "[" in info["type"]:
        return f"배열/버퍼, 실행 중 내용 변동 가능 (선언 {info['line']}행)"
    previous = [e for e in events.get(var, []) if e[0] < at]
    if not previous:
        if not info["param"]:
            return f"값 미확정 (선언 {info['line']}행)"
        result = f"함수 매개변수 (선언 {info['line']}행)"
        params = context["params"].get(fn_name, [])
        if var in params and depth < 3:
            param_index = params.index(var)
            traces = []
            for caller, pos, args in context["callers"].get(fn_name, []):
                if param_index >= len(args) or not args[param_index]:
                    continue
                trace = describe_arg(args[param_index], pos, context["indices"][caller],
                                     data, context, caller, depth + 1)
                traces.append(f"{caller}:{line_for(data, pos)}행 {trace}")
            if traces:
                result += "; 소스 내 호출자 후보: " + " | ".join(traces)
        return result
    last_unconditional = max((i for i, e in enumerate(previous) if not e[1]), default=-1)
    selected = previous[last_unconditional:] if last_unconditional >= 0 else previous
    desc = []
    for pos, conditional, kind, value in selected:
        line = line_for(data, pos)
        if kind == "address":
            summary = f"{value['expr']}에 주소 전달(변경 가능)"
        elif value["call"]:
            summary = f"{value['call']} 반환값"
        elif value["alias"] and depth < 3 and value["alias"] in variables and value["alias"] != var:
            target = variables[value["alias"]]["name"]
            traced = describe_var(target, pos, variables, events, names, data,
                                  context, fn_name, depth + 1)
            summary = f"{target}에서 대입; {traced}"
        elif is_constant(value["expr"]):
            summary = value["expr"]
        else:
            summary = f"실행 시 결정: {value['expr'] or '식 확인 불가'}"
        desc.append(f"{summary} ({line}행{' 조건부' if conditional else ''})")
    if last_unconditional < 0:
        desc.insert(0, "기존 값 가능")
    return "정적 정의 후보: " + "; ".join(desc)


def describe_arg(expr, at, index, data, context, fn_name, depth=0):
    expr = expr.strip()
    variables, events, names = index
    if is_constant(expr):
        return expr
    match = re.fullmatch(r"([A-Za-z_]\w*)\s*\(.*\)", expr, re.S)
    if match:
        return f"{expr} [반환값: {match.group(1)}]"
    match = re.fullmatch(r"(&\s*)?([A-Za-z_]\w*)", expr)
    if match:
        name = match.group(2)
        if name in names:
            desc = describe_var(name, at, variables, events, names, data,
                                context, fn_name, depth)
            return f"{expr} [{'주소; ' if match.group(1) else ''}{desc}]"
        if name in ("stdin", "stdout", "stderr"):
            return f"{expr} [표준 스트림]"
        return f"{expr} [외부/전역 값 또는 정의 미확정]"
    return f"{expr} [복합식; 실행 값 미확정]"


def split_args(fragment):
    # Mask comments and literals while preserving each character's position.
    masked = list(fragment)
    state = "code"
    i = 0
    while i < len(fragment):
        ch = fragment[i]
        nxt = fragment[i + 1] if i + 1 < len(fragment) else ""
        if state == "code":
            if ch == "/" and nxt in ("*", "/"):
                masked[i] = masked[i + 1] = " "
                state = "block" if nxt == "*" else "line"
                i += 2
                continue
            if ch in ('"', "'"):
                masked[i] = " "
                state = "string" if ch == '"' else "char"
        elif state == "block":
            if ch == "*" and nxt == "/":
                masked[i] = masked[i + 1] = " "
                state = "code"
                i += 2
                continue
            if ch != "\n":
                masked[i] = " "
        elif state == "line":
            if ch == "\n":
                state = "code"
            else:
                masked[i] = " "
        else:
            if ch == "\\" and nxt:
                masked[i] = masked[i + 1] = " "
                i += 2
                continue
            if (state == "string" and ch == '"') or (state == "char" and ch == "'"):
                masked[i] = " "
                state = "code"
            elif ch != "\n":
                masked[i] = " "
        i += 1
    masked = "".join(masked)
    open_pos = masked.index("(")
    body = fragment[open_pos + 1:-1]
    mask = masked[open_pos + 1:-1]
    if not mask.strip() and not body.strip():
        return []
    result, start = [], 0
    depth = [0, 0, 0]
    for i, ch in enumerate(mask):
        if ch in "([{":
            depth["([{".index(ch)] += 1
        elif ch in ")]}":
            depth[")]}".index(ch)] -= 1
        elif ch == "," and not any(depth):
            result.append(body[start:i].strip())
            start = i + 1
    result.append(body[start:].strip())
    return result


with REPORT.open(encoding="utf-8-sig", newline="") as stream:
    rows = list(csv.DictReader(stream))
original_columns = list(rows[0])
groups = defaultdict(list)
for row in rows:
    if row["source_file"]:
        groups[row["source_file"]].append(row)

max_args = 0
missing_prototypes = []
for source, items in sorted(groups.items()):
    path = ROOT / source
    text = path.read_text(encoding="utf-8")
    data = text.encode("utf-8")
    lines = text.splitlines(keepends=True)
    line_chars = [0]
    for line in lines:
        line_chars.append(line_chars[-1] + len(line))
    include = PQC_INCLUDE if "/pqc/" in source else LEGACY_INCLUDE
    opts = ["clang", "-Wno-deprecated-declarations", "-I" + include]
    ast = json.loads(command(opts + ["-fsyntax-only", "-Xclang", "-ast-dump=json", str(path)]))
    defs = source_functions(ast, data)
    if not defs:
        raise RuntimeError(f"No source function definitions found: {source}")
    declarations = {}
    for node in ast.get("inner", []):
        if node.get("kind") == "FunctionDecl" and node.get("name"):
            decl = prototype(node)
            if decl:
                declarations[node["name"]] = decl
    macros = {}
    macro_text = command(opts + ["-E", "-dM", str(path)])
    for line in macro_text.splitlines():
        match = re.match(r"#define\s+([A-Za-z_]\w*)\(", line)
        if match:
            macros[match.group(1)] = line
    indices = {}
    context = {"indices": {}, "params": {}, "callers": defaultdict(list)}
    for start, end, function, body in defs:
        indices[(start, end)] = function_index(function, body, data)
        name = function["name"]
        context["indices"][name] = indices[(start, end)]
        context["params"][name] = [child["id"] for child in function.get("inner", [])
                                    if child.get("kind") == "ParmVarDecl"]
    for start, end, function, body in defs:
        stack = [body]
        while stack:
            node = stack.pop()
            if node.get("kind") == "CallExpr":
                callee = direct_call(node)
                pos = offset(node)
                if callee in context["indices"] and pos is not None:
                    args = [node_text(arg, data) for arg in node.get("inner", [])[1:]]
                    context["callers"][callee].append((function["name"], pos, args))
            stack.extend(node.get("inner", []))
    for row in items:
        if row["status"] != "found":
            row["prototype"] = "다이어그램 항목: 소스에서 호출을 찾지 못함"
            row["prototype_source"] = ""
            row["argument_count"] = ""
            continue
        sl, sc, el, ec = (int(row[k]) for k in ("start_line", "start_column", "end_line", "end_column"))
        start_char = line_chars[sl - 1] + sc - 1
        end_char = line_chars[el - 1] + ec
        fragment = text[start_char:end_char]
        if not fragment.startswith(row["api"]) or not fragment.endswith(")"):
            raise RuntimeError(f"Location no longer matches source: {source}:{sl}:{sc}")
        at = len(text[:start_char].encode("utf-8"))
        containing = [(start, end) for start, end, _, _ in defs if start <= at < end]
        if len(containing) != 1:
            raise RuntimeError(f"Cannot identify enclosing function: {source}:{sl}:{sc}")
        function_name = next(f["name"] for start, end, f, _ in defs if (start, end) == containing[0])
        if row["api"] in macros:
            row["prototype"] = "함수형 매크로 (함수 prototype 없음): " + macros[row["api"]]
        else:
            row["prototype"] = declarations.get(row["api"], "")
            if not row["prototype"]:
                missing_prototypes.append((source, row["api"]))
                row["prototype"] = "선언 확인 불가"
        if row["api"] in context["indices"]:
            row["prototype_source"] = source
        elif row["api"].startswith(OPENSSL_PREFIXES):
            row["prototype_source"] = "OpenSSL 3.5.8 headers" if include == PQC_INCLUDE else "OpenSSL 1.0.2u headers"
        else:
            row["prototype_source"] = "시스템 C 헤더"
        args = split_args(fragment)
        row["argument_count"] = str(len(args))
        for i, arg in enumerate(args, 1):
            row[f"argument_{i}"] = describe_arg(arg, at, indices[containing[0]], data,
                                                context, function_name)
        max_args = max(max_args, len(args))
    print("Processed", source, len(items), "rows")

columns = original_columns + ["prototype", "prototype_source", "argument_count"] + [f"argument_{i}" for i in range(1, max_args + 1)]
with OUTPUT.open("w", encoding="utf-8-sig", newline="") as stream:
    writer = csv.DictWriter(stream, fieldnames=columns)
    writer.writeheader()
    writer.writerows(rows)
print("Output:", OUTPUT)
print("Maximum arguments:", max_args)
print("Missing prototypes:", sorted(set(missing_prototypes)))
