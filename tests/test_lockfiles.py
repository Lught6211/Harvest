"""The three newest advisories.py lockfile readers: yarn.lock, go.sum, Gemfile.lock."""
import unittest

from harvest.advisories import packages


class LockfileReaders(unittest.TestCase):
    def test_yarn_lock(self):
        text = (
            '"@scope/pkg@^1.0.0", "@scope/pkg@^1.0.1":\n'
            '  version "1.0.1"\n'
            '  resolved "https://x"\n\n'
            'lodash@^4.17.0:\n'
            '  version "4.17.21"\n'
        )
        found, skipped = packages("yarn.lock", text)
        self.assertEqual(found, [("@scope/pkg", "1.0.1"), ("lodash", "4.17.21")])
        self.assertEqual(skipped, 0)

    def test_go_sum(self):
        text = (
            "github.com/pkg/errors v0.9.1 h1:abc=\n"
            "github.com/pkg/errors v0.9.1/go.mod h1:def=\n"
        )
        found, _ = packages("go.sum", text)
        self.assertEqual(found, [("github.com/pkg/errors", "v0.9.1"), ("github.com/pkg/errors", "v0.9.1")])

    def test_gemfile_lock(self):
        text = (
            "GEM\n"
            "  remote: https://rubygems.org/\n"
            "  specs:\n"
            "    rails (7.0.4)\n"
            "    nokogiri (1.13.9)\n"
            "      mini_portile2 (~> 2.8.0)\n"
        )
        found, _ = packages("gemfile.lock", text)
        self.assertEqual(found, [("rails", "7.0.4"), ("nokogiri", "1.13.9")])

    def test_empty_inputs_are_survived(self):
        for name in ("yarn.lock", "go.sum", "gemfile.lock"):
            found, skipped = packages(name, "")
            self.assertEqual(found, [])
            self.assertEqual(skipped, 0)


if __name__ == "__main__":
    unittest.main()
