"""Hand-written repositories, independent of any suite generator."""

import unittest

from cbom_bench.suites.pyrepo import DRIFT, HEADER, REPOSITORIES, repository_name
from cbom_bench.suites.pyrepo.verify import derive, inspect, pairs

LIB = "third_party/tool-1.0"
OTHER = "third_party/tool-2.0"
INIT = f"{LIB}/tool/__init__.py"
SECOND = f"{OTHER}/tool/__init__.py"
BASE = {
    "main.py": HEADER + "import tool\n",
    "deps.py": 'LOCKED = ("third_party/tool-1.0",)\n',
    "app/__init__.py": "",
    INIT: "",
}


class Layout(unittest.TestCase):
    def test_header_and_lock(self):
        self.assertEqual(set(derive(BASE)), {"app", LIB})
        for path in ("main.py", "deps.py", INIT):
            with self.subTest(missing=path), self.assertRaises(ValueError):
                derive({k: v for k, v in BASE.items() if k != path})
        for text in ("import tool", "\n" + HEADER, HEADER.replace("[:0]", "[1:]"), HEADER + "sys.path[:0] = LOCKED"):
            with self.subTest(header=text), self.assertRaises(ValueError):
                derive({**BASE, "main.py": text})
        for text in (
            "", BASE["deps.py"] + "extra = 1", "OTHER = ()", "LOCKED = OTHER = ()",
            f"LOCKED = ['{LIB}']", f"LOCKED = ('{LIB}')", "LOCKED = (1,)", "LOCKED = ('app',)",
            f"LOCKED = ('{LIB}' + '',)", f"LOCKED = ('{LIB}', '{OTHER}')", f"LOCKED = ('{LIB}', '{LIB}')",
        ):
            with self.subTest(lock=text), self.assertRaises(ValueError):
                derive({**BASE, "main.py": HEADER, "deps.py": text})
        with self.assertRaises(ValueError):
            derive({**BASE, SECOND: "", "deps.py": f"LOCKED = ('{LIB}', '{OTHER}')"})

    def test_layout_and_root_collisions(self):
        for path in (
            "other.py", "app/../x.py", "app/extra.txt", "app/x.y.py", f"{LIB}/second/__init__.py",
            f"{LIB}/extra.py", "third_party/no_version/tool/__init__.py", "third_party/tool-1/tool/__init__.py",
            "third_party/tools-1.2/tool/__init__.py", "third_party/tools-1.2/tools/sub.py",
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                derive({**BASE, path: ""})
        for package in ("app", "main", "deps"):
            root = f"third_party/{package}-1.0"
            files = {**BASE, f"{root}/{package}/__init__.py": ""}
            self.assertIn(root, derive(files))
            with self.subTest(package=package), self.assertRaises(ValueError):
                derive({**files, "deps.py": f"LOCKED = ('{LIB}', '{root}')"})

    def test_unreachable_code_is_still_checked(self):
        for text in (
            "def broken(", "import subprocess", "import hashlib\nhashlib = None",
            "import hashlib\nhashlib.new(alg)", "import hashlib\nref = hashlib.new",
            "import hashlib\nhashlib.invalid()", "# café", "from hashlib import *",
            "from ..app import missing", "with work():\n    pass", "async def later():\n    pass",
            "def later():\n    yield 1", "def later(*args):\n    pass",
        ):
            for path in ("app/unseen.py", SECOND):
                with self.subTest(text=text, path=path), self.assertRaises(ValueError):
                    derive({**BASE, path: text})
        for text in ("open('test')", "import absent", "raise ValueError()", "assert False"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                derive({**BASE, INIT: text})


class Components(unittest.TestCase):
    def test_main_workload(self):
        case = derive({
            "main.py": HEADER + "import hashlib\nif sys.argv == ['main.py'] and not LOCKED:\n    hashlib.md5()",
            "deps.py": "LOCKED = ()",
        })["app"]
        self.assertEqual(case["uses"], ["md5"])

    def test_depth_saturates_at_five(self):
        files = {
            "main.py": HEADER + "import aa",
            "deps.py": """LOCKED = ('third_party/aa-1.0', 'third_party/bb-1.0', 'third_party/cc-1.0',
                                    'third_party/dd-1.0', 'third_party/ee-1.0', 'third_party/ff-1.0')""",
            "third_party/aa-1.0/aa/__init__.py": "import bb",
            "third_party/bb-1.0/bb/__init__.py": "import cc",
            "third_party/cc-1.0/cc/__init__.py": "import dd",
            "third_party/dd-1.0/dd/__init__.py": "import ee",
            "third_party/ee-1.0/ee/__init__.py": "import ff",
            "third_party/ff-1.0/ff/__init__.py": "import hashlib\nhashlib.md5()",
        }
        self.assertEqual(derive(files)["third_party/ff-1.0"]["traits"], {"md5": ["depth-5"]})

    def test_call_sites_and_import_stack(self):
        middle, last = "third_party/mid-2.1", "third_party/end-2.2.0"
        files = {
            "main.py": HEADER + "import app\napp.start()\n",
            "deps.py": f"LOCKED = ('{LIB}', '{middle}', '{last}')",
            "app/__init__.py": "import hashlib, tool\ndef start():\n    hashlib.md5()\n    tool.run()",
            INIT: "import hashlib, mid\ndef run():\n    hashlib.sha1()\n    mid.work()",
            f"{middle}/mid/__init__.py": "import end\ndef work():\n    end.finish()",
            f"{last}/end/__init__.py": "from .inner import finish",
            f"{last}/end/inner.py": "import hashlib\nhashlib.sha384()\ndef finish():\n    hashlib.sha256()",
        }
        cases = derive(files)
        self.assertEqual(cases["app"]["traits"], {"md5": ["depth-0"]})
        self.assertEqual(cases[LIB]["traits"], {"sha1": ["depth-1"]})
        self.assertEqual(cases[middle]["uses"], [])
        self.assertEqual(cases[last]["uses"], ["sha256", "sha384"])
        self.assertEqual(cases[last]["traits"], {"sha256": ["depth-3"], "sha384": ["depth-3"]})
        direct = derive({**files, "main.py": HEADER + "import end\nend.finish()"})
        self.assertEqual(direct[last]["traits"], {"sha256": ["depth-1"], "sha384": ["depth-1"]})
        self.assertEqual(direct[LIB]["uses"], [])

    def test_constructor_handoff_and_getattr(self):
        files = {
            **BASE, INIT: "def run(make):\n    make(b'data')",
            "main.py": HEADER + "import hashlib, tool\ntool.run(hashlib.sha512)",
        }
        for reference in ("hashlib.sha512", "getattr(hashlib, 'sha' + '512')"):
            cases = derive({**files, "main.py": files["main.py"].replace("hashlib.sha512", reference)})
            self.assertEqual(cases["app"]["uses"], [])
            self.assertEqual(cases["app"]["present"], ["sha512"])
            self.assertEqual(cases["app"]["traits"], {"sha512": ["unselected"]})
            self.assertEqual(cases[LIB]["uses"], ["sha512"])
            self.assertEqual(cases[LIB]["traits"], {"sha512": ["depth-1", "flow-cross-component"]})
        dropped = derive({**files, INIT: "def run(make):\n    pass"})
        self.assertEqual(dropped[LIB]["present"], [])

    def test_flow_and_exact_names_across_components(self):
        files = {
            **BASE, "main.py": HEADER + 'import tool\ntool.run("sha256")',
            INIT: "import hashlib\ndef run(name):\n    hashlib.new(name)",
            SECOND: 'ALTERNATIVES = ("md5", "sha1 retired", "SHA384")',
        }
        cases = derive(files)
        self.assertEqual(cases[LIB], {
            "group": "5 files", "form": "depth-1+flow-cross-component",
            "present": ["sha256"], "uses": ["sha256"], "unknown": {"present": [], "uses": []},
            "traits": {"sha256": ["depth-1", "flow-cross-component"]},
        })
        self.assertEqual(cases["app"]["unknown"], {"present": ["sha256"], "uses": []})
        self.assertEqual(cases["app"]["traits"], {})
        self.assertEqual(cases[OTHER]["unknown"]["present"], ["md5"])
        self.assertEqual(cases[OTHER]["traits"], {"sha1": ["string"], "sha384": ["string"]})
        literal = derive({**files, INIT: files[INIT].replace("new(name)", "new('sha256')")})
        self.assertEqual(literal["app"]["unknown"]["present"], [])
        self.assertEqual(literal[OTHER]["traits"]["md5"], ["string"])
        with self.assertRaisesRegex(ValueError, "undecidable"):
            derive({**files, "main.py": HEADER})

    def test_getattr_without_a_constructor_call(self):
        files = {**BASE, "app/__init__.py": "NAME = 'sha1'"}
        for name, unknown in (("'md5'", []), ("'md' + '5'", ["sha1"])):
            cases = derive({**files, INIT: f"import hashlib\nmake = getattr(hashlib, {name})"})
            self.assertEqual(cases[LIB]["traits"], {"md5": ["unselected"]})
            self.assertEqual(cases["app"]["present"], [])
            self.assertEqual(cases["app"]["unknown"]["present"], unknown)

    def test_easiest_event_orders_name_before_depth(self):
        files = {
            **BASE, "main.py": HEADER + "import tool, relay\ntool.run('md5')\nrelay.run()",
            "deps.py": f"LOCKED = ('{LIB}', 'third_party/relay-1.0')",
            INIT: "import hashlib\ndef run(name):\n    hashlib.new(name)",
            "third_party/relay-1.0/relay/__init__.py": "import tool\ndef run():\n    tool.other()",
            f"{LIB}/tool/label.py": "NAME = 'md5'",
        }
        direct = files[INIT] + "\ndef other():\n    hashlib.md5()"
        self.assertEqual(derive({**files, INIT: direct})[LIB]["traits"]["md5"], ["depth-2"])
        for extra, trait in (("", "flow-cross-file"), ("\nLABEL = 'md5'", "flow")):
            two = files[INIT] + "\ndef other():\n    run('m' + 'd5')" + extra
            case = derive({**files, INIT: two})[LIB]
            self.assertEqual(case["traits"]["md5"], ["depth-1", trait])

    def test_lock_swap_and_private_imports(self):
        files = {
            **BASE, "main.py": HEADER + "import tool\ntool.run()",
            INIT: "from tool.inner import make\ndef run():\n    make()",
            SECOND: "from .inner import make\ndef run():\n    make()",
            f"{LIB}/tool/inner.py": "from hashlib import sha256 as make",
            f"{OTHER}/tool/inner.py": "from hashlib import md5 as make",
        }
        for active, inactive, used, held in ((LIB, OTHER, "sha256", "md5"), (OTHER, LIB, "md5", "sha256")):
            cases = derive({**files, "deps.py": f"LOCKED = ('{active}',)"})
            self.assertEqual(cases[active]["uses"], [used])
            self.assertEqual(cases[inactive]["present"], [held])
            self.assertEqual(cases[inactive]["uses"], [])
            self.assertEqual(cases[inactive]["traits"][held], ["unlocked"])
        with self.assertRaises(ValueError):
            derive({**files, "deps.py": "LOCKED = ()"})
        with self.assertRaises(ValueError):
            derive({k: v for k, v in files.items() if k != f"{OTHER}/tool/inner.py"})

    def test_unloaded_dead_and_unselected(self):
        files = {**BASE, INIT: "import hashlib\ndef work():\n    hashlib.sha224()\nref = hashlib.sha512"}
        self.assertEqual(derive(files)[LIB]["traits"], {"sha224": ["dead-call"], "sha512": ["unselected"]})
        unloaded = derive({**files, "main.py": HEADER})
        self.assertEqual(unloaded[LIB]["traits"], {"sha224": ["unloaded"], "sha512": ["unloaded"]})
        self.assertEqual(derive({**files, "main.py": HEADER + "import tool\ntool.work()"})[LIB]["uses"], ["sha224"])

    def test_implied_and_unused_are_local(self):
        cases = derive({
            **BASE, "main.py": HEADER + "import tool, hmac\nhmac.digest(b'k', b'd', 'sha1')",
            INIT: "import hashlib\nfrom hashlib import sha1\nhashlib.pbkdf2_hmac('sha256', b'p', b's', 1)",
        })
        self.assertEqual(cases[LIB]["unknown"], {"present": ["hmac", "sha1"], "uses": ["hmac"]})
        self.assertEqual(cases["app"]["unknown"], {"present": [], "uses": []})

    def test_decoys_are_local(self):
        files = {
            **BASE, INIT: "import hashlib\nhashlib.md5()",
            "app/__init__.py": "# md5\nmd5_count = 3\ndef md5_label():\n    return 'md5 retired'",
        }
        case = derive(files)["app"]
        self.assertEqual(case["present"], [])
        self.assertEqual(case["traits"], {"md5": ["comment", "fake-api", "identifier", "string"]})
        self.assertEqual(case["form"], "comment+string+identifier+fake-api")
        self.assertEqual(derive(files)[LIB]["traits"], {"md5": ["depth-1"]})


def sized(files, size=10):
    return {**files, **{f"app/plain{i}.py": "" for i in range(len(files), size)}}


def sample(*repos):
    return {repository_name(42, index): files for index, files in enumerate(repos)}


FIRST = sized({**BASE, INIT: "import hashlib\nhashlib.sha1()\n"})
TWIN = {**FIRST, INIT: "import hashlib\nhashlib.sha256()\n"}


class Repositories(unittest.TestCase):
    def test_prefix_and_counts(self):
        cases = inspect(42, sample(FIRST, TWIN))
        self.assertEqual(len(cases), 4)
        for index in (0, 1):
            for owner in ("app", LIB):
                case = cases[f"{repository_name(42, index)}/{owner}"]
                self.assertEqual((case["index"], case["pair"], case["group"]), (index, 0, "10 files"))
        with self.assertRaisesRegex(ValueError, "seed"):
            inspect(43, sample(FIRST, TWIN))
        for sources in ({}, sample(FIRST), sample(*([FIRST, TWIN] * (REPOSITORIES // 2 + 1)))):
            with self.assertRaisesRegex(ValueError, "whole twin pairs"):
                inspect(42, sources)
        with self.assertRaisesRegex(ValueError, "expected 10 files"):
            inspect(42, sample(FIRST, BASE))

    def test_drift(self):
        renamed = {**TWIN, "app/extra.py": ""}
        del renamed["app/plain4.py"]
        for second in (
            FIRST, renamed, {**TWIN, "app/__init__.py": "# extra"},
            {**FIRST, INIT: FIRST[INIT] + "# added\n" * (DRIFT + 1)},
        ):
            with self.subTest(second=second), self.assertRaisesRegex(ValueError, "twins drift apart"):
                inspect(42, sample(FIRST, second))
        inspect(42, sample(FIRST, {**FIRST, INIT: FIRST[INIT] + "# added\n" * DRIFT}))

    def test_ladder_checks_both_twins(self):
        small = [FIRST, TWIN] * 40
        first = sized({**FIRST, SECOND: "# md5"}, 100)
        twin = sized({**TWIN, SECOND: "# md5"}, 100)
        inspect(42, sample(*small, first, twin))
        for changed in (
            {**twin, INIT: "import hashlib\nhashlib.md5()"},
            {**twin, INIT: "import hashlib\nfrom hashlib import md5; hashlib.sha256()"},
            {**twin, INIT: "import hashlib\nmake = hashlib.sha256; make()"},
        ):
            with self.subTest(text=changed[INIT]), self.assertRaisesRegex(ValueError, "ladder answers"):
                inspect(42, sample(*small, first, changed))
        for text in ("import hashlib\nhashlib.md5()", "from hashlib import sha256"):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "extra ladder component"):
                inspect(42, sample(*small, {**first, SECOND: text}, {**twin, SECOND: text}))
        missing = {**first, "main.py": HEADER, "deps.py": "LOCKED = ()", "app/empty.py": ""}
        del missing[INIT]
        with self.assertRaisesRegex(ValueError, "missing ladder component"):
            inspect(42, sample(*small, missing, twin))

    def test_pair_labels_and_sorted_component_paths(self):
        repos = [
            FIRST, {**FIRST, INIT: FIRST[INIT] + "# md5"},
            FIRST, {**FIRST, INIT: FIRST[INIT] + "unused = hashlib.sha512"},
            FIRST, {**FIRST, INIT: "import hashlib\nref = hashlib.sha1"},
            FIRST, TWIN,
        ]
        result = pairs(inspect(42, sample(*repos)))
        self.assertEqual([pair["name"] for pair in result], ["equivalent", "latent", "remove", "retarget"])
        for number, pair in enumerate(result):
            self.assertEqual(pair["group"], "10 files")
            self.assertEqual(pair["paths"], sorted(
                f"{repository_name(42, number * 2 + twin)}/{owner}"
                for twin in (0, 1) for owner in ("app", LIB)
            ))

    def test_same_algorithm_changes_owner(self):
        first = sized({
            **BASE, INIT: "import hashlib\ndef run():\n    hashlib.md5()",
            "main.py": HEADER + "import hashlib, tool\ntool.run()",
        })
        second = {**first, "main.py": HEADER + "import hashlib, tool\nhashlib.md5()"}
        self.assertEqual(pairs(inspect(42, sample(first, second)))[0]["name"], "retarget")


if __name__ == "__main__":
    unittest.main()
