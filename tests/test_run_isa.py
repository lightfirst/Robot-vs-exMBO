from paths import ROOT
import sys
import unittest

sys.path.insert(0, str(ROOT))
import run


class RunIsaTests(unittest.TestCase):
    def test_parse_cpu_features(self):
        self.assertEqual(run.parse_cpu_features('CPU: missing MOVBE, BMI1, LZCNT\n'), ['MOVBE', 'BMI1', 'LZCNT'])
        self.assertEqual(run.parse_cpu_features('CPU: complete\n'), [])

    def test_rewrite_wanted_follows_cpu_by_default(self):
        self.assertTrue(run.isa_rewrite_wanted(['MOVBE'], {}))
        # The table is wanted on every CPU now: the rewrite also replaces the approximate
        # reciprocal instructions for cross-CPU online play.
        self.assertTrue(run.isa_rewrite_wanted([], {}))

    def test_fp_determinism_opt_out_leaves_the_cpu_rule(self):
        self.assertTrue(run.isa_rewrite_wanted(['MOVBE'], {'EXMBO_FP_DETERMINIZE': '0'}))
        self.assertFalse(run.isa_rewrite_wanted([], {'EXMBO_FP_DETERMINIZE': '0'}))

    def test_rewrite_forced(self):
        self.assertTrue(run.isa_rewrite_wanted([], {'EXMBO_ISA_REWRITE': '1'}))

    def test_rewrite_disabled(self):
        self.assertFalse(run.isa_rewrite_wanted(['MOVBE', 'BMI1'], {'EXMBO_ISA_REWRITE': '0'}))
        self.assertFalse(run.isa_rewrite_wanted([], {'EXMBO_ISA_REWRITE': '0'}))


if __name__ == '__main__':
    unittest.main()
