import io
import json
import unittest
import urllib.error
from unittest.mock import patch

import release


class ReleaseTests(unittest.TestCase):
    def metadata(self, names=release.ORDER):
        return json.dumps({
            "packages": [{"name": name, "version": "1.0.0", "id": name,
                          "publish": [] if name == "komainu-extra" else None,
                          "dependencies": []}
                         for name in (*names, "komainu-extra")],
            "workspace_members": [*names, "komainu-extra"],
        })

    @patch("release.subprocess.run")
    @patch("release.subprocess.check_output")
    @patch("release.published")
    def test_default_is_single_workspace_dry_run(self, published, metadata, run):
        metadata.return_value = self.metadata()
        release.release()
        published.assert_not_called()
        self.assertEqual([c.args[0] for c in run.call_args_list], [
            ["cargo", "publish", "--workspace", "--dry-run", "--locked"],
        ])

    @patch("release.subprocess.run")
    @patch("release.subprocess.check_output")
    @patch("release.published", return_value=False)
    def test_missing_member_fails_before_any_operation(self, published, metadata, run):
        metadata.return_value = self.metadata(release.ORDER[:-1])
        for publish in (False, True):
            with self.assertRaises(RuntimeError):
                release.release(publish=publish)
        run.assert_not_called()
        published.assert_not_called()

    @patch("release.subprocess.run")
    @patch("release.subprocess.check_output")
    @patch("release.published", side_effect=[True] + [False] * (len(release.ORDER) - 1))
    def test_publish_skips_existing_versions(self, published, metadata, run):
        metadata.return_value = self.metadata()
        release.release(publish=True)
        self.assertEqual([c.args[0] for c in run.call_args_list], [
            ["cargo", "publish", "--locked", "-p", name]
            for name in release.ORDER[1:]
        ])

    @patch("release.subprocess.run", side_effect=RuntimeError("publish failed"))
    @patch("release.subprocess.check_output")
    @patch("release.published", return_value=False)
    def test_failure_stops_dependents(self, published, metadata, run):
        metadata.return_value = self.metadata()
        with self.assertRaisesRegex(RuntimeError, "publish failed"):
            release.release(publish=True)
        self.assertEqual(run.call_count, 1)

    @patch("release.urllib.request.urlopen")
    def test_only_404_means_missing(self, urlopen):
        for status in (404, 403, 429, 500):
            error = urllib.error.HTTPError("url", status, "error", {}, io.BytesIO())
            urlopen.side_effect = error
            try:
                if status == 404:
                    self.assertFalse(release.published("name", "1.0.0"))
                else:
                    with self.assertRaises(urllib.error.HTTPError):
                        release.published("name", "1.0.0")
            finally:
                error.close()

    @patch("release.urllib.request.urlopen")
    def test_existing_and_yanked(self, urlopen):
        for yanked in (False, True):
            urlopen.return_value = io.StringIO(json.dumps({"version": {"yanked": yanked}}))
            if yanked:
                with self.assertRaisesRegex(RuntimeError, "yanked"):
                    release.published("name", "1.0.0")
            else:
                self.assertTrue(release.published("name", "1.0.0"))


def pkg(name, publish=None, deps=()):
    return {"name": name, "publish": publish,
            "dependencies": [{"name": d, "req": r} for d, r in deps]}


def workspace(*packages):
    return {p["name"]: p for p in packages}


class CheckOrderTests(unittest.TestCase):
    def test_each_problem_has_its_message(self):
        packages = workspace(pkg("a"), pkg("b"), pkg("c", publish=[]))
        cases = [
            (("a",), ["crate missing from ORDER: b"]),
            (("a", "b", "x"), ["unknown crate in ORDER: x"]),
            (("a", "b", "a"), ["duplicate crate in ORDER: a"]),
            (("a", "b", "c"), ["crate not published but in ORDER: c"]),
        ]
        for order, expected in cases:
            self.assertEqual(release.check_order(packages, order), expected)
        packages = workspace(pkg("a", deps=[("b", "^1")]), pkg("b"))
        self.assertEqual(release.check_order(packages, ("a", "b")),
                         ["a must come after b in ORDER"])
        self.assertEqual(release.check_order(packages, ("b", "a")), [])

    def test_keywords_follow_the_crates_io_rules(self):
        self.assertEqual(release.keyword_problems(["oauth2", "authorization-server", "sd-jwt"]), [])
        self.assertEqual(
            release.keyword_problems(["verifiable-credentials", "Oauth", "a", "b", "c", "d"]),
            ["6 keywords (crates.io allows 5)",
             "keyword 'verifiable-credentials' is longer than 20 characters",
             "keyword 'Oauth' has a character crates.io refuses"],
        )
        packages = {"komainu-jose": {"name": "komainu-jose", "publish": None, "dependencies": [],
                                     "keywords": ["verifiable-credentials"]}}
        self.assertEqual(
            release.check_order(packages, ("komainu-jose",)),
            ["komainu-jose: keyword 'verifiable-credentials' is longer than 20 characters"],
        )

    def test_multiple_problems_are_all_returned(self):
        packages = workspace(pkg("a", deps=[("b", "^1")]), pkg("b"), pkg("d"), pkg("c"))
        self.assertEqual(release.check_order(packages, ("a", "x", "b")), [
            "unknown crate in ORDER: x",
            "crate missing from ORDER: c",
            "crate missing from ORDER: d",
            "a must come after b in ORDER",
        ])

    def test_path_only_and_external_dependencies_are_ignored(self):
        packages = workspace(pkg("a", deps=[("b", "*"), ("serde", "^1")]), pkg("b"))
        self.assertEqual(release.check_order(packages, ("a", "b")), [])

    def test_duplicates_and_unknowns_use_first_position(self):
        packages = workspace(
            pkg("a", deps=[("b", "^1"), ("c", "^1"), ("c", "^1")]), pkg("b"), pkg("c"))
        self.assertEqual(release.check_order(packages, ("x", "b", "a", "c", "b", "x")), [
            "unknown crate in ORDER: x",
            "unknown crate in ORDER: x",
            "duplicate crate in ORDER: b",
            "duplicate crate in ORDER: x",
            "a must come after c in ORDER",
        ])

    @patch("release.published")
    @patch("release.subprocess.run")
    @patch("release.subprocess.check_output")
    def test_release_with_problems_does_nothing(self, metadata, run, published):
        metadata.return_value = ReleaseTests().metadata(release.ORDER[:-1])
        for publish in (False, True):
            with patch("sys.stdout", new_callable=io.StringIO) as out:
                with self.assertRaisesRegex(RuntimeError, "unknown crate in ORDER: komainu-server"):
                    release.release(publish=publish)
            self.assertEqual(out.getvalue(), "")
        run.assert_not_called()
        published.assert_not_called()

    def test_real_workspace(self):
        packages = release.load_packages()
        self.assertEqual(release.check_order(packages), [])
        order = tuple(n for n in release.ORDER if n != "komainu-adapter-reqwest")
        self.assertEqual(release.check_order(packages, order),
                         ["crate missing from ORDER: komainu-adapter-reqwest"])


if __name__ == "__main__":
    unittest.main()
