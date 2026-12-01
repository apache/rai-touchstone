"""Finding fingerprints: what a finding is about, as structured fields.

Titles alone put the right earlier finding first only about 83% of the time
in our first evaluation: two runs word one issue differently, and many
issues share words. A
fingerprint describes a finding along independent axes, each of which two
runs tend to agree on even when the prose differs:

  WHERE  files        the files the report names
         locus        those files plus the files of every code anchor
         anchors      classes, Class#method, config keys and templates the
                      finding names, kept only if they exist in the source
                      at the audited commit (so invented names don't count)
         component    words from the paths (packages, directories, class
                      names split at capitals): the app area
  WHAT   asvs         requirement ids (6.3.3) and their sections (6.3)
         families     weakness families from a fixed taxonomy (xss_output,
                      session_lifetime, password_policy, ...), so CWE is not
                      needed (many reports have none)
         claim        the kind of claim: defect, missing_control, config,
                      docs, hardening
         cwe          when the report has one
  TEXT   tokens       content words of title and description, for TF-IDF

`key` is a short stable id for an issue (component + primary anchor or file +
main family), used to follow one issue across runs (canaries). Matching does
not rely on it. A Comparer turns two fingerprints into 12 similarity features;
a RankModel (conditional logit over all earlier findings) ranks the
candidates, and a DecisionModel (multinomial logit on the top candidates)
decides same / related / new with a confidence. Both are fitted on people's
matches (touchstone matcher fit) and saved as plain JSON weights.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Iterable, Sequence

from .formats import Item

# ------------------------------------------------------------------ taxonomy

FAMILIES: dict[str, str] = {
    "mfa_stepup": r"\bmfa\b|multi-?factor|second factor|step-?up|re-?authenticat",
    "password_policy": r"password (complexity|length|policy|strength)|common-password|dictionary|breached|context-specific|maxlength|minimum password|64.character",
    "password_storage": r"password encod|noop|no-op password|plain-?text password|key stretching|bcrypt|legacy (sha|password)|md5 and sha|passwordencoder",
    "session_lifetime": r"session (timeout|lifetime|expir|inactivity)|absolute maximum|idle timeout|session lifetimes",
    "session_mgmt": r"terminate (all |active )?sessions|active sessions|session invalidat|invalidate (active )?sessions|concurrent session|session fixation|stale in-session|applied to existing sessions",
    "remember_me": r"remember-?me",
    "secret_in_code": r"hard-?coded|default (cryptographic )?key|shipped in source",
    "key_mgmt": r"rotation|key management|cryptographic (inventory|discovery)|crypto(graphic)? agility|post-quantum|algorithm transition|migration (path|plan)",
    "crypto_strength": r"entropy|\bbits\b|weak hash|constant-time|sha-?1|\bmd5\b",
    "xss_output": r"\bxss\b|unescaped|escap|output encoding|html (context|attribute|escaping)|sanitiz|encoding of|innerhtml",
    "injection": r"injection|\bdn construction|crlf",
    "csrf": r"\bcsrf\b|salt|state-changing",
    "csp": r"content-security-policy|\bcsp\b|unsafe-inline|frame-ancestors|report-uri|report-to",
    "http_headers": r"nosniff|x-content-type|referrer-policy|cross-origin|cache-control|clear-site-data|charset|content-type",
    "cookies": r"cookie|samesite|__host|__secure|httponly",
    "upload": r"upload|file (size|type|count)|media ?file|thumbnail|pixel|imageio|multipart",
    "path_traversal": r"path (traversal|containment|validation)|traversal|\.\.|absolute path|directory name",
    "authz": r"authoriz|permission|cross-weblog|access (rule|control)|field-level|mass assignment|parameter binding|bean binding|\bidor\b|privilege|role change|@allowedmethods",
    "enumeration": r"enumerat|discloses username|username.*existence|username included",
    "notification": r"notif",
    "logging": r"\blog(ged|ging|s)?\b|debug level|audit trail|timezone|timestamp|mdc",
    "error_disclosure": r"stack ?trace|printstacktrace|exception message|error page|http 500|error\.general",
    "concurrency": r"race|toctou|check-then-act|thread-?safe|non-atomic|atomic|synchroniz|volatile|\block\b",
    "resource_limits": r"unbounded|exhaustion|\bdos\b|limit|quota|thread pool|retry|busy-wait|upper-bound",
    "transport": r"ldap://|unencrypted|https scheme|\btls\b|\bssl\b",
    "url_redirect": r"\burl\b|href|redirect|protocol validation|javascript:",
    "js_hygiene": r"global scope|global variables|\beval\(|dom clobbering|namespace isolation|duplicate function",
    "docs": r"document|not described|inventory|\bsbom\b|security model (lacks|omits)|policy",
    "identity_provider": r"\boidc\b|openid|keycloak|\bsso\b|\bidp\b|issuer",
    "transactions": r"transaction|rollback|orphaned|partial-failure|commits db",
}
_FAMILY_RE = {name: re.compile(pattern, re.IGNORECASE) for name, pattern in FAMILIES.items()}

CLAIMS: dict[str, str] = {
    "docs": r"\bdocument(ed|ation)?\b|not described|inventory|\bsbom\b|security model",
    "missing_control": r"^no |\bno (\w+ ){0,3}(check|mechanism|validation|limit|notification|expir)|\blacks?\b|\bmissing\b|without|not enforced|does not|not (set|configured|applied)",
    "defect": r"bypass|injection|allows|unescaped|overwrites|exposes|leak|race|discloses|hardcoded|executable|permits",
    "config": r"configur|header|cookie|\bcsp\b|default|properties|security\.xml|web\.xml",
    "hardening": r"defense.in.depth|hardening|weaken|implicit|not verifiable|cannot confirm|may not|may lack",
}
_CLAIM_RE = {name: re.compile(pattern, re.IGNORECASE) for name, pattern in CLAIMS.items()}

STOP = set("""a an the of in on to for and or is are be by with via not no from at as can may could
should would will this that these those it its into than then when where which who whom whose
all any each every some such only also both either neither nor but if so too very just over under
does do did has have had was were been being without within across per lacks lack missing
finding findings issue security application app user users data value values""".split())

COMMON_METHODS = {"get", "set", "execute", "tostring", "equals", "hashcode", "run", "init", "main", "save",
                  "load", "update", "create", "delete", "remove", "add", "list", "find", "check", "validate",
                  "process", "handle", "dopost", "doget", "service", "close", "open", "start", "stop"}


def _split_camel(name: str) -> list[str]:
    return [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", name)]


def words(text: str) -> list[str]:
    out = []
    for token in re.findall(r"[A-Za-z][A-Za-z0-9_]+", text):
        for w in ([token.lower()] + (_split_camel(token) if re.search(r"[a-z][A-Z]", token) else [])):
            if len(w) > 2 and w not in STOP:
                out.append(w[:-1] if w.endswith("s") and len(w) > 4 else w)   # crude plural folding
    return out


# ------------------------------------------------------------------ source index

class SourceIndex:
    """Names that exist in the audited source: classes, methods, config keys,
    templates. Built from a checkout at the audited commit."""

    def __init__(self) -> None:
        self.classes: dict[str, set[str]] = defaultdict(set)
        self.methods: dict[str, set[str]] = defaultdict(set)     # method -> files
        self.class_methods: dict[str, set[str]] = defaultdict(set)
        self.keys: dict[str, set[str]] = defaultdict(set)
        self.basenames: dict[str, set[str]] = defaultdict(set)

    SOURCE_SUFFIXES = {".java", ".properties", ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".kt"}

    @classmethod
    def build(cls, root: str | Path) -> "SourceIndex":
        """From a checkout on disk."""
        root = Path(root)

        def files():
            for path in root.rglob("*"):
                if not path.is_file() or ".git" in path.parts:
                    continue
                rel = path.relative_to(root).as_posix()
                if path.suffix.lower() not in cls.SOURCE_SUFFIXES:
                    yield rel, None
                    continue
                try:
                    yield rel, path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    yield rel, None
        return cls.from_files(files())

    @classmethod
    def from_files(cls, files) -> "SourceIndex":
        """From (path, text) pairs or a {path: text} dict, such as the source
        Governor downloaded for a scan (data store namespace files:{repo}).
        text may be None for files only named, not read."""
        index = cls()
        method_re = re.compile(r"^\s*(?:(?:public|protected|private|static|final|synchronized|abstract|default)\s+)+[\w<>\[\],.? ]+?\s+(\w+)\s*\(", re.M)
        class_re = re.compile(r"\b(?:class|interface|enum)\s+([A-Z]\w*)")
        for rel, text in (files.items() if isinstance(files, dict) else files):
            rel = str(rel).lstrip("/")
            path = Path(rel)
            index.basenames[path.name.lower()].add(rel)
            index.basenames[path.stem.lower()].add(rel)
            suffix = path.suffix.lower()
            if suffix not in cls.SOURCE_SUFFIXES or not isinstance(text, str):
                continue
            if suffix == ".java":
                for name in class_re.findall(text):
                    index.classes[name].add(rel)
                main = path.stem
                for method in method_re.findall(text):
                    index.methods[method].add(rel)
                    index.class_methods[main].add(method)
            elif suffix == ".py":
                main = path.stem
                for name in re.findall(r"^\s*class\s+([A-Za-z_]\w*)", text, re.M):
                    index.classes[name].add(rel)
                for method in re.findall(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(", text, re.M):
                    if not method.startswith("__"):
                        index.methods[method].add(rel)
                        index.class_methods[main].add(method)
            elif suffix in {".js", ".ts", ".tsx", ".jsx", ".go", ".kt"}:
                main = path.stem
                for name in re.findall(r"\b(?:class|interface|type|struct)\s+([A-Z]\w*)", text):
                    index.classes[name].add(rel)
                fn = r"(?:function\s+(\w+)|func\s+(?:\([^)]*\)\s*)?(\w+)|fun\s+(\w+)|(?:const|let)\s+(\w+)\s*=\s*(?:async\s*)?\()"
                for groups in re.findall(fn, text):
                    method = next(g for g in groups if g)
                    index.methods[method].add(rel)
                    index.class_methods[main].add(method)
            elif suffix == ".properties":
                for key in re.findall(r"^\s*([a-zA-Z][\w.\-]+)\s*[=:]", text, re.M):
                    if "." in key:
                        index.keys[key.lower()].add(rel)
        return index

    def summary(self) -> str:
        return (f"{len(self.classes)} classes, {sum(len(v) for v in self.class_methods.values())} methods, "
                f"{len(self.keys)} config keys, {len(self.basenames)} file names")

    def to_json(self) -> dict:
        return {k: {n: sorted(v) for n, v in getattr(self, k).items()} for k in ("classes", "methods", "class_methods", "keys", "basenames")}

    @classmethod
    def from_json(cls, data: dict) -> "SourceIndex":
        index = cls()
        for k in ("classes", "methods", "class_methods", "keys", "basenames"):
            getattr(index, k).update({n: set(v) for n, v in data.get(k, {}).items()})
        return index


# ------------------------------------------------------------------ fingerprint

@dataclass
class Fingerprint:
    id: str
    key: str
    files: list[str]
    locus: list[str]
    anchors: list[str]
    component: list[str]
    asvs: list[str]
    asvs_sections: list[str]
    families: list[str]
    claim: list[str]
    cwe: str | None
    severity: str
    title_tokens: list[str] = field(default_factory=list)
    tokens: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _anchors(text: str, index: SourceIndex | None) -> tuple[list[str], set[str]]:
    """Code names the finding mentions that exist in the source, and their files."""
    anchors: set[str] = set()
    files: set[str] = set()
    if index is None:
        return [], set()
    for cls_name, method in re.findall(r"\b([A-Z]\w+)\.(\w+)\s*\(", text):
        if cls_name in index.classes and method in index.class_methods.get(cls_name, set()):
            anchors.add(f"{cls_name}#{method}")
            files |= index.classes[cls_name]
    for name in set(re.findall(r"\b([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]*)+)\b", text)):
        if name in index.classes:
            anchors.add(name)
            files |= index.classes[name]
    for method in set(re.findall(r"\b([a-z]\w{5,})\s*\(", text)) | set(re.findall(r"`([a-z]\w{5,})`", text)):
        where = index.methods.get(method)
        if where and method.lower() not in COMMON_METHODS and len(where) <= 3:
            anchors.add(f"#{method}")
            files |= where
    for key in set(re.findall(r"\b([a-z][a-z0-9]+(?:\.[a-z0-9_]+)+)\b", text)):
        if key in index.keys:
            anchors.add(f"key:{key}")
    for base in set(re.findall(r"\b([\w\-]+\.(?:jsp|vm|xml|properties|js|java|md|adoc))\b", text)):
        hits = index.basenames.get(base.lower())
        if hits and len(hits) <= 3:
            anchors.add(f"file:{base.lower()}")
            files |= hits
    return sorted(anchors), files


def _component(paths: Iterable[str]) -> list[str]:
    out: set[str] = set()
    for path in paths:
        parts = path.split("/")
        trimmed = [p for p in parts[:-1] if p not in {"app", "src", "main", "java", "org", "apache", "webapp", "resources", "test", "com", "net"}]
        for part in trimmed[-3:]:
            out.update(w for w in words(part) if len(w) > 2)
        out.update(w for w in words(Path(path).stem) if len(w) > 2)
    return sorted(out)


def fingerprint(item: Item, index: SourceIndex | None = None) -> Fingerprint:
    text = f"{item.title}\n{item.description}"
    anchors, anchor_files = _anchors(text, index)
    files = sorted(set(item.files))
    locus = sorted({Path(f).name.lower() for f in files} | {Path(f).name.lower() for f in anchor_files})
    asvs = sorted(set(item.requirements))
    sections = sorted({".".join(r.split(".")[:2]) for r in asvs})
    lowered = text.lower()
    families = sorted(name for name, rx in _FAMILY_RE.items() if rx.search(item.title)) or \
        sorted(name for name, rx in _FAMILY_RE.items() if rx.search(lowered))
    claim = sorted(name for name, rx in _CLAIM_RE.items() if rx.search(item.title))
    component = _component(files + sorted(anchor_files))
    primary = (anchors[0] if anchors else (Path(files[0]).name if files else "")).lower()
    main_family = families[0] if families else "other"
    key = hashlib.sha1(f"{primary}|{main_family}|{','.join(sections)}".encode()).hexdigest()[:12]
    return Fingerprint(item.id, key, files, locus, anchors, component, asvs, sections, families, claim, item.category,
                       item.severity, sorted(set(words(item.title))), words(text))


# ------------------------------------------------------------------ comparing two fingerprints

class Idf:
    def __init__(self, docs: Sequence[Sequence[str]]):
        df: Counter = Counter()
        for doc in docs:
            df.update(set(doc))
        n = max(1, len(docs))
        self.weights = {w: math.log((1 + n) / (1 + c)) + 1 for w, c in df.items()}
        self.default = math.log(1 + n) + 1

    def vector(self, tokens: Sequence[str]) -> dict[str, float]:
        counts = Counter(tokens)
        vec = {w: (1 + math.log(c)) * self.weights.get(w, self.default) for w, c in counts.items()}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        return {w: v / norm for w, v in vec.items()}


def _cos(a: dict[str, float], b: dict[str, float]) -> float:
    if len(a) > len(b):
        a, b = b, a
    return sum(v * b.get(w, 0.0) for w, v in a.items())


def _jac(a: Iterable, b: Iterable) -> float:
    a, b = set(a), set(b)
    return len(a & b) / len(a | b) if a | b else 0.0


FEATURES = ["file", "locus", "anchor", "component", "asvs", "asvs_section", "family", "claim", "text", "title", "cwe", "severity"]


class Comparer:
    """Field-by-field similarity between fingerprints, with TF-IDF fitted on
    both sides so rare words (class names, config keys) weigh more."""

    def __init__(self, fingerprints: Sequence[Fingerprint]):
        self.idf = Idf([f.tokens for f in fingerprints])
        self.title_idf = Idf([f.title_tokens for f in fingerprints])
        self._vec: dict[int, dict] = {}
        self._tvec: dict[int, dict] = {}

    def _v(self, f: Fingerprint):
        if id(f) not in self._vec:
            self._vec[id(f)] = self.idf.vector(f.tokens)
            self._tvec[id(f)] = self.title_idf.vector(f.title_tokens)
        return self._vec[id(f)], self._tvec[id(f)]

    def features(self, a: Fingerprint, b: Fingerprint) -> list[float]:
        va, ta = self._v(a)
        vb, tb = self._v(b)
        base_a = {Path(x).name.lower() for x in a.files}
        base_b = {Path(x).name.lower() for x in b.files}
        return [
            _jac(base_a, base_b),
            _jac(a.locus, b.locus),
            _jac(a.anchors, b.anchors),
            _jac(a.component, b.component),
            float(bool(set(a.asvs) & set(b.asvs))),
            float(bool(set(a.asvs_sections) & set(b.asvs_sections))),
            _jac(a.families, b.families),
            _jac(a.claim, b.claim),
            _cos(va, vb),
            _cos(ta, tb),
            float(a.cwe is not None and a.cwe == b.cwe),
            float(a.severity == b.severity),
        ]


# ------------------------------------------------------------------ the models

def _dot(w: Sequence[float], x: Sequence[float]) -> float:
    return sum(a * b for a, b in zip(w, x))


def _softmax(scores: Sequence[float]) -> list[float]:
    top = max(scores)
    exps = [math.exp(s - top) for s in scores]
    total = sum(exps)
    return [e / total for e in exps]


class RankModel:
    """Which earlier finding is this one? A conditional-logit ranker: each
    candidate gets a score w.x, and fitting maximizes the softmax probability
    of the label people chose among all candidates. That optimizes ranking
    directly, unlike a per-pair classifier."""

    def __init__(self, weights: list[float] | None = None):
        self.weights = weights or [0.0] * len(FEATURES)

    def score(self, x: Sequence[float]) -> float:
        return _dot(self.weights, x)

    @classmethod
    def fit(cls, groups: Sequence[tuple[Sequence[Sequence[float]], int, float]], *, l2: float = 0.001,
            epochs: int = 600, lr: float = 1.0) -> "RankModel":
        """groups: (candidate feature rows, index of the right one, weight)."""
        model = cls()
        dim = len(FEATURES)
        total = sum(w for _, _, w in groups) or 1.0
        for _ in range(epochs):
            grad = [0.0] * dim
            for rows, target, weight in groups:
                probs = _softmax([model.score(x) for x in rows])
                for j in range(dim):
                    expected = sum(p * x[j] for p, x in zip(probs, rows))
                    grad[j] += weight * (expected - rows[target][j])
            for j in range(dim):
                model.weights[j] -= lr * (grad[j] / total + l2 * model.weights[j])
        return model


DECISION_FEATURES = ["top_prob", "margin", "file", "locus", "anchor", "asvs", "family", "claim", "text", "title"]
DECISIONS = ["same", "related", "new"]


def decision_features(ranked: Sequence[tuple[str, float, Sequence[float]]]) -> list[float]:
    """From the ranked candidates (id, score, pair features): how sure the
    ranker is, and how close the top candidate is field by field."""
    scores = [s for _, s, _ in ranked]
    probs = _softmax(scores)
    top = ranked[0][2]
    margin = scores[0] - scores[1] if len(scores) > 1 else scores[0]
    pick = {name: top[FEATURES.index(name)] for name in ("file", "locus", "anchor", "asvs", "family", "claim", "text", "title")}
    return [probs[0], margin] + [pick[n] for n in DECISION_FEATURES[2:]]


class DecisionModel:
    """same / related / new from the top candidate: multinomial logistic regression."""

    def __init__(self, weights: list[list[float]] | None = None, bias: list[float] | None = None):
        self.weights = weights or [[0.0] * len(DECISION_FEATURES) for _ in DECISIONS]
        self.bias = bias or [0.0] * len(DECISIONS)

    def probs(self, x: Sequence[float]) -> list[float]:
        return _softmax([b + _dot(w, x) for w, b in zip(self.weights, self.bias)])

    def decide(self, x: Sequence[float]) -> tuple[str, float]:
        p = self.probs(x)
        k = max(range(len(p)), key=p.__getitem__)
        return DECISIONS[k], p[k]

    @classmethod
    def fit(cls, xs: Sequence[Sequence[float]], ys: Sequence[str], *, l2: float = 0.05, epochs: int = 600, lr: float = 0.5,
            balanced: bool = False) -> "DecisionModel":
        model = cls()
        n = len(xs) or 1
        counts = Counter(ys)
        if balanced:
            class_weight = {c: n / (len(DECISIONS) * counts[c]) if counts[c] else 0.0 for c in DECISIONS}
        else:
            class_weight = {c: 1.0 for c in DECISIONS}
        for _ in range(epochs):
            gw = [[0.0] * len(DECISION_FEATURES) for _ in DECISIONS]
            gb = [0.0] * len(DECISIONS)
            for x, y in zip(xs, ys):
                p = model.probs(x)
                cw = class_weight[y]
                for k, c in enumerate(DECISIONS):
                    err = (p[k] - (1.0 if c == y else 0.0)) * cw
                    gb[k] += err
                    for j, v in enumerate(x):
                        gw[k][j] += err * v
            for k in range(len(DECISIONS)):
                model.bias[k] -= lr * gb[k] / n
                for j in range(len(DECISION_FEATURES)):
                    model.weights[k][j] -= lr * (gw[k][j] / n + l2 * model.weights[k][j])
        return model


class Matcher:
    """Rank candidates, then decide. Serializable to JSON so a fitted matcher
    can ship with a fixture or inside the Governor agent."""

    def __init__(self, rank: RankModel, decision: DecisionModel, meta: dict | None = None):
        self.rank = rank
        self.decision = decision
        self.meta = meta or {}

    def match(self, item: Fingerprint, candidates: Sequence[Fingerprint], comparer: Comparer, top_k: int = 5) -> dict:
        rows = [(c.id, comparer.features(item, c)) for c in candidates]
        ranked = sorted(((cid, self.rank.score(x), x) for cid, x in rows), key=lambda t: -t[1])
        if not ranked:
            return {"item": item.id, "target": None, "relation": "new", "confidence": 1.0, "candidates": []}
        relation, confidence = self.decision.decide(decision_features(ranked))
        probs = _softmax([s for _, s, _ in ranked])
        return {"item": item.id, "target": ranked[0][0] if relation != "new" else None, "relation": relation,
                "confidence": round(confidence, 4),
                "candidates": [{"id": cid, "p": round(p, 4)} for (cid, _, _), p in zip(ranked[:top_k], probs[:top_k])]}

    def to_json(self) -> dict:
        return {"features": FEATURES, "decision_features": DECISION_FEATURES, "decisions": DECISIONS,
                "rank_weights": self.rank.weights, "decision_weights": self.decision.weights,
                "decision_bias": self.decision.bias, "meta": self.meta}

    @classmethod
    def from_json(cls, data: dict) -> "Matcher":
        if data.get("features") != FEATURES or data.get("decision_features") != DECISION_FEATURES:
            raise ValueError("matcher was fitted on a different feature list; refit it")
        return cls(RankModel(list(data["rank_weights"])), DecisionModel([list(w) for w in data["decision_weights"]], list(data["decision_bias"])), data.get("meta", {}))

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_json(), indent=2) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "Matcher":
        return cls.from_json(json.loads(Path(path).read_text(encoding="utf-8")))
