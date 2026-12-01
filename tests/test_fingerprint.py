"""Fingerprints and the matcher, on synthetic findings only (no audited project's data)."""
import json
import random

from touchstone.fingerprint import Comparer, Matcher, SourceIndex, fingerprint
from touchstone.formats import Item, Label
from touchstone.match import match_items
from touchstone.matcher_eval import HumanPair, evaluate


def _tree(tmp_path):
    src = tmp_path / "src"
    (src / "app/web").mkdir(parents=True)
    (src / "app/web/LoginAction.java").write_text(
        "package app.web;\npublic class LoginAction {\n  public String authenticate(String u) { return u; }\n"
        "  private void resetLockout() {}\n}\n")
    (src / "app/web/Uploads.java").write_text("public class Uploads {\n  public void storeMediaFile(Object f) {}\n}\n")
    (src / "app/conf.properties").write_text("session.timeout.minutes=30\nupload.max.bytes=100\n")
    (src / "tool").mkdir()
    (src / "tool/sync.py").write_text("class Syncer:\n    def push_records(self):\n        pass\n\nasync def fetch_page(url):\n    pass\n")
    return src


def test_source_index_java_python_properties(tmp_path):
    index = SourceIndex.build(_tree(tmp_path))
    assert "LoginAction" in index.classes and "authenticate" in index.class_methods["LoginAction"]
    assert "Syncer" in index.classes and "push_records" in index.methods and "fetch_page" in index.methods
    assert "session.timeout.minutes" in index.keys
    again = SourceIndex.from_json(json.loads(json.dumps(index.to_json())))
    assert again.class_methods == index.class_methods


def test_fingerprint_anchors_only_real_names(tmp_path):
    index = SourceIndex.build(_tree(tmp_path))
    item = Item("F-1", "No account lockout after failed logins", files=["app/web/LoginAction.java"], requirements=["6.3.1"],
                description="`LoginAction.authenticate()` never calls `resetLockout`. `Imaginary.thing()` is not real. "
                            "Setting session.timeout.minutes does not help.")
    fp = fingerprint(item, index)
    assert "LoginAction#authenticate" in fp.anchors and "key:session.timeout.minutes" in fp.anchors
    assert not any("Imaginary" in a for a in fp.anchors)
    assert fp.asvs_sections == ["6.3"] and "missing_control" in fp.claim
    assert "loginaction.java" in fp.locus and "login" in fp.component
    # The stable key ignores wording.
    reworded = Item("F-9", "Brute force protection absent on login", files=item.files, requirements=["6.3.1"],
                    description="authenticate() in LoginAction has no lockout")
    assert fingerprint(reworded, index).files == fp.files


AREAS = ["login", "upload", "session", "comment", "search", "theme", "feed", "admin", "profile", "media",
         "plugin", "export", "invite", "tag", "category", "ping", "bookmark", "folder", "member", "webhook"]
PROBLEMS = [("unescaped output in", "xss_output", "5.3.3"), ("no rate limit on", "resource_limits", "2.4.1"),
            ("missing authorization check in", "authz", "8.2.2"), ("hardcoded key in", "secret_in_code", "13.3.1")]
WORDS = ["handler", "controller", "endpoint", "flow", "page", "service", "action", "module"]


def _synthetic(seed=0):
    """Earlier-run labels and a later run that rewords them, plus findings that are new."""
    rng = random.Random(seed)
    labels, run, pairs = [], [], []
    n = 0
    for area in AREAS:
        for phrase, family, req in rng.sample(PROBLEMS, 2):
            n += 1
            cls = area.capitalize() + "Action"
            path = f"app/{area}/{cls}.java"
            lid = f"L-{n:03d}"
            labels.append(Label(lid, f"{phrase.capitalize()} {area} {rng.choice(WORDS)}", files=[path], requirements=[req],
                                description=f"{cls}.execute() has {phrase} the {area} {rng.choice(WORDS)}.",
                                disposition=rng.choice(["false_positive", "valid", "hardening"])))
            if rng.random() < 0.8:   # the later run finds it again, worded differently
                rid = f"R-{len(run) + 1:03d}"
                run.append(Item(rid, f"{area.capitalize()} {rng.choice(WORDS)}: {phrase} it", files=[path] if rng.random() < 0.8 else [],
                                requirements=[req], description=f"In {cls} there is {phrase} {area} {rng.choice(WORDS)} code."))
                pairs.append(HumanPair(rid, lid, "same"))
    for k in range(12):   # new findings in areas nobody reported before
        rid = f"R-{len(run) + 1:03d}"
        run.append(Item(rid, f"Cleartext transport in {k}th sync", files=[f"net/sync{k}/Client.java"], requirements=["12.2.1"],
                        description="Plain HTTP is used for the sync client."))
        pairs.append(HumanPair(rid, None, "new"))
    return labels, run, pairs


def test_matcher_beats_title_and_round_trips():
    labels, run, pairs = _synthetic()
    report = evaluate(labels, run, pairs, folds=4)
    fp, title = report["methods"]["fingerprint"], report["methods"]["title"]
    assert fp["same_top1"] >= title["same_top1"] and fp["same_top1"] >= 0.9
    assert fp["decision"] >= 0.8 and fp["auto_decide_curve"][0]["accuracy"] >= 0.9
    matcher = Matcher.from_json(json.loads(json.dumps(report["matcher"])))
    fps = [fingerprint(l) for l in labels]
    comparer = Comparer(fps + [fingerprint(i) for i in run])
    a = matcher.match(fingerprint(run[0]), fps, comparer)
    b = Matcher.from_json(matcher.to_json()).match(fingerprint(run[0]), fps, comparer)
    assert a == b and a["target"] == pairs[0].target


def test_match_items_with_matcher_and_auto_band():
    labels, run, pairs = _synthetic()
    matcher = Matcher.from_json(evaluate(labels, run, pairs, folds=4)["matcher"])
    matches = {m.item: m for m in match_items(run, labels, matcher=matcher, auto_confidence=0.0)}
    truth = {p.item: p for p in pairs}
    right = sum((m.relation == "none") == (truth[i].relation == "new") and (m.relation == "none" or m.target == truth[i].target)
                for i, m in matches.items())
    assert right / len(run) >= 0.85 and {m.method for m in matches.values()} == {"matcher"}
    # Nothing is confident at 1.01: without a judge, every decision is kept but marked low confidence.
    assert {m.method for m in match_items(run[:3], labels, matcher=matcher, auto_confidence=1.01)} == {"matcher-low"}
