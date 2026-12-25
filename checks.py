import ast

SECRET_WORDS = ("token", "secret", "password", "otp", "salt", "nonce", "key")
RANDOM = {f"random.{n}" for n in (
    "random", "randint", "randrange", "choice", "choices", "sample", "getrandbits", "randbytes")}
UNSAFE_LOAD = {f"{m}.{f}" for m in ("pickle", "dill", "marshal") for f in ("load", "loads")}
HTTP = {f"requests.{n}" for n in ("get", "post", "put", "patch", "delete", "head", "request")}
LOG_METHODS = {"debug", "info", "warning", "error", "exception", "critical"}
PRIVATE = ("password", "passwd", "token", "secret", "api_key")

def check_python(text):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []

    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                root = a.name.split(".")[0]
                aliases[a.asname or root] = a.name if a.asname else root
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"

    def dotted(n):
        if isinstance(n, ast.Name):
            return aliases.get(n.id, n.id)
        if isinstance(n, ast.Attribute):
            return f"{dotted(n.value)}.{n.attr}"
        return ""

    def value_of(n):
        return n.value if isinstance(n, ast.Constant) else None

    def uses_request(n):
        return any(isinstance(x, ast.Name) and x.id == "request" for x in ast.walk(n))

    guarded = {id(x) for t in ast.walk(tree) if isinstance(t, ast.Try) and t.handlers
               for stmt in t.body for x in ast.walk(stmt)}

    def is_private(n):
        if isinstance(n, ast.Name):
            word = n.id
        elif isinstance(n, ast.Attribute):
            word = n.attr
        elif isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant):
            word = str(n.slice.value)
        else:
            return False
        return any(p in word.lower() for p in PRIVATE)

    issues = []
    for node in ast.walk(tree):
        def add(rule):
            issues.append((node.lineno, rule))

        if isinstance(node, ast.ExceptHandler):
            for ret in ast.walk(node):
                if isinstance(ret, ast.Return) and ret.value and any(
                        (isinstance(x, ast.Name) and x.id == node.name)
                        or (isinstance(x, ast.Call) and dotted(x.func) == "traceback.format_exc")
                        for x in ast.walk(ret.value)):
                    issues.append((ret.lineno, "Exception details returned"))

        if isinstance(node, ast.Subscript) and \
                ast.unparse(node.value) in {"request.json", "request.get_json()"}:
            add("Request field used without validation")

        if isinstance(node, ast.Attribute) and node.attr == "MODE_ECB":
            add("Weak cryptography")

        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names = " ".join(ast.unparse(t).lower() for t in targets)
            if "jwt" in names and any(w in names for w in ("secret", "key")) \
                    and isinstance(value_of(node.value), str):
                add("Hardcoded JWT secret")
            if any(w in names for w in SECRET_WORDS) and any(
                    isinstance(x, ast.Call) and dotted(x.func) in RANDOM
                    for x in ast.walk(node.value)):
                add("Insecure random for a secret")

        if not isinstance(node, ast.Call):
            continue
        full = dotted(node.func)
        last = full.split(".")[-1]
        first = node.args[0] if node.args else None
        kw = {k.arg: k.value for k in node.keywords}

        if full in {"eval", "exec"} and not isinstance(first, ast.Constant):
            add("Use of eval/exec")
        if last in {"execute", "executemany"} and first:
            formatted = isinstance(first, ast.Call) and dotted(first.func).endswith(".format")
            if formatted or isinstance(first, (ast.JoinedStr, ast.BinOp)):
                add("SQL built from strings")
        for flag in ("shell", "debug"):
            if value_of(kw.get(flag)) is True:
                add(f"{flag}=True")

        loader = kw.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
        if (full in UNSAFE_LOAD or full == "yaml.unsafe_load"
                or (full == "yaml.load" and (not loader or "Safe" not in dotted(loader)))
                or (full == "torch.load" and value_of(kw.get("weights_only")) is False)):
            add("Unsafe deserialization")

        if (full in {"hashlib.md5", "hashlib.sha1"} and value_of(kw.get("usedforsecurity")) is not False) \
                or full.endswith(("DES.new", "DES3.new", "ARC4.new")):
            add("Weak cryptography")

        if full in {"jwt.encode", "jwt.decode"}:
            key = kw.get("key") or (node.args[1] if len(node.args) > 1 else None)
            if isinstance(value_of(key), str):
                add("Hardcoded JWT secret")

        origins = kw.get("origins") or kw.get("allow_origins")
        if origins and any(value_of(x) == "*" for x in ast.walk(origins)):
            add("Unsafe CORS")
        elif last == "CORS" and not origins and "resources" not in kw:
            add("Unsafe CORS")

        if full in HTTP and None not in kw and value_of(kw.get("timeout")) is None \
                and (("timeout" not in kw) or isinstance(kw["timeout"], ast.Constant)):
            add("Request without timeout")

        if last in {"open", "send_file"} and first and uses_request(first):
            add("Possible path traversal")

        if last == "save" and first:
            parts = list(ast.walk(first))
            raw_name = any(isinstance(x, ast.Attribute) and x.attr == "filename" for x in parts)
            cleaned = any(isinstance(x, ast.Call) and dotted(x.func).endswith("secure_filename")
                          for x in parts)
            if raw_name and not cleaned:
                add("Unsafe file upload")

        url = first or kw.get("url")
        if last in {"redirect", "RedirectResponse"} and url and uses_request(url):
            add("Possible open redirect")

        parts = full.split(".")
        logs = full == "print" or (last in LOG_METHODS and
                                   {"logging", "logger", "log"} & set(parts[:-1]))
        if logs and any(is_private(x) for a in node.args for x in ast.walk(a)):
            add("Sensitive data logged")

        if full in {"int", "float"} and first and uses_request(first) and id(node) not in guarded:
            add("Unvalidated number conversion")
        if any(k.arg is None and uses_request(k.value) for k in node.keywords):
            add("Request data passed directly (mass assignment)")
    return issues
