import ast

SECRET_WORDS = ("token", "secret", "password", "otp", "salt", "nonce", "key")
PRIVATE_WORDS = ("password", "passwd", "token", "secret", "api_key")
RANDOM_CALLS = {f"random.{name}" for name in ("random", "randint", "randrange", "choice", "choices", "sample", "getrandbits", "randbytes")}
UNSAFE_LOADS = {f"{module}.{func}" for module in ("pickle", "dill", "marshal") for func in ("load", "loads")}
HTTP_CALLS = {f"requests.{name}" for name in ("get", "post", "put", "patch", "delete", "head", "request")}
LOG_METHODS = {"debug", "info", "warning", "error", "exception", "critical"}
LOGGER_NAMES = {"logging", "logger", "log"}
SANITIZERS = {"secure_filename"}
FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)


def value_of(node):
    return node.value if isinstance(node, ast.Constant) else None

def is_built_string(node):
    if isinstance(node, (ast.JoinedStr, ast.BinOp)):return True
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format")

def is_private(node):
    """Does this variable, attribute or key name look sensitive?"""
    if isinstance(node, ast.Name):word = node.id
    elif isinstance(node, ast.Attribute):word = node.attr
    elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):word = str(node.slice.value)
    else:return False
    return any(private in word.lower() for private in PRIVATE_WORDS)


# ---------- taint tracking: which names hold request data ----------

def own_nodes(scope):
    """Nodes in this scope, without going inside nested functions."""
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, FUNCS):stack.extend(ast.iter_child_nodes(node))


def is_tainted(node, names):
    if isinstance(node, ast.Name):return node.id in names
    if isinstance(node, ast.Call):
        func = node.func
        called = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
        if called in SANITIZERS:return False
    return any(is_tainted(child, names) for child in ast.iter_child_nodes(node))


def assignment(node):
    """(targets, value) for anything that binds names."""
    if isinstance(node, ast.Assign):return node.targets, node.value
    if isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):return [node.target], node.value
    if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):return [node.target], node.iter
    if isinstance(node, ast.withitem) and node.optional_vars:return [node.optional_vars], node.context_expr
    return [], None

def stored_names(targets):
    return {x.id for target in targets for x in ast.walk(target) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)}

def find_taint(scope, inherited, result):
    """Map id(node) -> tainted names visible at that node."""
    nodes = list(own_nodes(scope))
    names = set(inherited)
    if isinstance(scope, FUNCS):  # parameters hide outer names
        names -= {a.arg for a in ast.walk(scope.args) if isinstance(a, ast.arg)}
    names.add("request")

    changed = True
    while changed:  # repeat until no new name gets tainted
        changed = False
        for node in nodes:
            targets, value = assignment(node)
            if value is None or not is_tainted(value, names):
                continue
            new = stored_names(targets) - names
            if new:
                names |= new
                changed = True

    for node in nodes:
        result[id(node)] = names
        if isinstance(node, FUNCS):
            find_taint(node, names, result)
    return result


# ---------- facts about the whole file ----------
def find_aliases(tree):
    """Local name -> full imported name."""
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                root = a.name.split(".")[0]
                aliases[a.asname or root] = a.name if a.asname else root
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return aliases


class Context:
    def __init__(self, tree):
        self.aliases = find_aliases(tree)
        self.taint = find_taint(tree, {"request"}, {})
        # variables assigned a built string
        self.built = {t.id for a in ast.walk(tree) if isinstance(a, ast.Assign) and is_built_string(a.value) for t in a.targets if isinstance(t, ast.Name)}
        # nodes inside a try body that has an except
        self.guarded = {id(x) for t in ast.walk(tree) if isinstance(t, ast.Try) and t.handlers for stmt in t.body for x in ast.walk(stmt)}

    def dotted(self, node):
        if isinstance(node, ast.Name): return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute): return f"{self.dotted(node.value)}.{node.attr}"
        return ""

    def uses_request(self, node):
        return is_tainted(node, self.taint.get(id(node), {"request"}))


class Call:
    """The parts of a call that the rules look at."""

    def __init__(self, node, ctx):
        self.node = node
        self.name = ctx.dotted(node.func)
        self.last = self.name.split(".")[-1]
        self.first = node.args[0] if node.args else None
        self.kw = {k.arg: k.value for k in node.keywords}

    def arg(self, keyword, position):
        """An argument passed by keyword or by position."""
        by_position = self.node.args[position] if len(self.node.args) > position else None
        return self.kw.get(keyword) or by_position


# ---------- rules for calls (each yields rule names) ----------

def injection_rules(call, ctx):
    first = call.first
    if call.name in {"eval", "exec"} and not isinstance(first, ast.Constant):
        yield "Use of eval/exec"
    if call.last in {"execute", "executemany"} and first:
        stored = isinstance(first, ast.Name) and first.id in ctx.built and ctx.uses_request(first)
        if is_built_string(first) or stored:
            yield "SQL built from strings"
    for flag in ("shell", "debug"):
        if value_of(call.kw.get(flag)) is True:
            yield f"{flag}=True"


def crypto_rules(call, ctx):
    name, kw = call.name, call.kw
    loader = call.arg("Loader", 1)
    unsafe_yaml = name == "yaml.load" and (not loader or "Safe" not in ctx.dotted(loader))
    unsafe_torch = name == "torch.load" and value_of(kw.get("weights_only")) is False
    if name in UNSAFE_LOADS or name == "yaml.unsafe_load" or unsafe_yaml or unsafe_torch: yield "Unsafe deserialization"
    weak_hash = (name in {"hashlib.md5", "hashlib.sha1"} and value_of(kw.get("usedforsecurity")) is not False)
    if weak_hash or name.endswith(("DES.new", "DES3.new", "ARC4.new")): yield "Weak cryptography"
    if name in {"jwt.encode", "jwt.decode"} and isinstance(value_of(call.arg("key", 1)), str): yield "Hardcoded JWT secret"


def web_rules(call, ctx):
    kw = call.kw
    origins = kw.get("origins") or kw.get("allow_origins")
    if origins:
        if any(value_of(x) == "*" for x in ast.walk(origins)):
            yield "Unsafe CORS"
    elif call.last == "CORS" and "resources" not in kw:
        yield "Unsafe CORS"

    # None in kw means **kwargs was passed, which may hold a timeout
    if call.name in HTTP_CALLS and None not in kw:
        timeout = kw.get("timeout")
        if timeout is None or (isinstance(timeout, ast.Constant) and timeout.value is None):
            yield "Request without timeout"


def file_rules(call, ctx):
    first = call.first
    if call.last in {"open", "send_file"} and first and ctx.uses_request(first):
        yield "Possible path traversal"

    if call.last == "save" and first:
        parts = list(ast.walk(first))
        raw_name = any(isinstance(x, ast.Attribute) and x.attr == "filename" for x in parts)
        cleaned = any(isinstance(x, ast.Call) and ctx.dotted(x.func).endswith("secure_filename") for x in parts)
        if raw_name and not cleaned:
            yield "Unsafe file upload"

    url = first or call.kw.get("url")
    if call.last in {"redirect", "RedirectResponse"} and url and ctx.uses_request(url):
        yield "Possible open redirect"


def data_rules(call, ctx):
    logger_call = (call.last in LOG_METHODS and LOGGER_NAMES & set(call.name.split(".")[:-1]))
    if call.name == "print" or logger_call:
        if any(is_private(x) for a in call.node.args for x in ast.walk(a)):
            yield "Sensitive data logged"
    if (call.name in {"int", "float"} and call.first and ctx.uses_request(call.first) and id(call.node) not in ctx.guarded): yield "Unvalidated number conversion"
    if any(k.arg is None and ctx.uses_request(k.value) for k in call.node.keywords):yield "Request data passed directly (mass assignment)"

CALL_RULES = (injection_rules, crypto_rules, web_rules, file_rules, data_rules)


# ---------- rules for other nodes (each yields (line, rule)) ----------

def exception_rules(handler, ctx):
    for ret in ast.walk(handler):
        if not (isinstance(ret, ast.Return) and ret.value):continue
        if any((isinstance(x, ast.Name) and x.id == handler.name) or (isinstance(x, ast.Call) and ctx.dotted(x.func) == "traceback.format_exc") for x in ast.walk(ret.value)): yield ret.lineno, "Exception details returned"


def assignment_rules(node, ctx):
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    names = " ".join(ast.unparse(t).lower() for t in targets)
    if ("jwt" in names and ("secret" in names or "key" in names) and isinstance(value_of(node.value), str)): yield node.lineno, "Hardcoded JWT secret"
    if any(word in names for word in SECRET_WORDS) and any(isinstance(x, ast.Call) and ctx.dotted(x.func) in RANDOM_CALLS for x in ast.walk(node.value)): yield node.lineno, "Insecure random for a secret"


def check_node(node, ctx):
    if isinstance(node, ast.ExceptHandler): yield from exception_rules(node, ctx)
    elif isinstance(node, ast.Subscript):
        if ast.unparse(node.value) in {"request.json", "request.get_json()"}:
            yield node.lineno, "Request field used without validation"
    elif isinstance(node, ast.Attribute):
        if node.attr == "MODE_ECB":
            yield node.lineno, "Weak cryptography"
    elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value:
        yield from assignment_rules(node, ctx)
    elif isinstance(node, ast.Call):
        call = Call(node, ctx)
        for rules in CALL_RULES:
            for rule in rules(call, ctx):
                yield node.lineno, rule


def check_python(text):
    """Return a list of (line number, rule name) for the source code."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    ctx = Context(tree)
    return [issue for node in ast.walk(tree) for issue in check_node(node, ctx)]