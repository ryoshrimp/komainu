"""Counts the FAILURE and WARNING entries of exported conformance logs per condition.

usage: python3 -I conditions.py <export.zip>...

Prints "<count>\t<result>\t<src>\t<modules>" per (result, src), most frequent first.
"""
import collections
import json
import re
import sys
import zipfile
import zlib


def module_name(testname, filename):
    if isinstance(testname, str) and testname:
        return testname
    base = filename.rsplit("/", 1)[-1]
    base = re.sub(r"^test-log-", "", base)
    base = re.sub(r"\.json$", "", base)
    return base.rsplit("-", 1)[0]


def main(paths):
    counts = collections.Counter()
    modules = collections.defaultdict(set)
    for path in paths:
        try:
            zf = zipfile.ZipFile(path)
        except (OSError, zipfile.BadZipFile) as e:
            return fail(f"{path}: {e}")
        with zf:
            for name in zf.namelist():
                if not name.endswith(".json"):
                    continue
                try:
                    doc = json.loads(zf.read(name))
                except (ValueError, OSError, zipfile.BadZipFile, zlib.error, NotImplementedError, RuntimeError) as e:
                    return fail(f"{path}: {name}: {e}")
                if not isinstance(doc, dict) or "results" not in doc:
                    continue
                results = doc["results"]
                if not isinstance(results, list):
                    return fail(f"{path}: {name}: results is not an array")
                info = doc.get("testInfo")
                testname = info.get("testName") if isinstance(info, dict) else None
                module = module_name(testname, name)
                for entry in results:
                    if not isinstance(entry, dict):
                        return fail(f"{path}: {name}: a result entry is not an object")
                    result = entry.get("result")
                    if result in ("FAILURE", "WARNING"):
                        src = entry.get("src")
                        key = (result, "-" if src is None else str(src))
                        counts[key] += 1
                        modules[key].add(module)
    for key, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1])):
        print(f"{n}\t{key[0]}\t{key[1]}\t{','.join(sorted(modules[key]))}")
    return 0


def fail(message):
    print(f"conditions.py: {message}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(fail("usage: conditions.py <export.zip>..."))
    sys.exit(main(sys.argv[1:]))
