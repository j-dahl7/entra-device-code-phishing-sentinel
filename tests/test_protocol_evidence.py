"""Check query contracts and synthetic correlations without a tenant."""
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
KQL = ROOT / "kql"


class ProtocolEvidenceTests(unittest.TestCase):
    def test_each_hunt_requires_independent_protocol_evidence_for_both_rows(self):
        hunts = list((KQL / "defender-xdr").glob("*.kql"))
        self.assertEqual(len(hunts), 3)
        for hunt in hunts:
            source = hunt.read_text(encoding="utf-8")
            with self.subTest(hunt=hunt.name):
                self.assertEqual(source.count("EntraIdSignInEvents"), 1)
                self.assertIn("union SigninLogs, AADNonInteractiveUserSignInLogs", source)
                self.assertIn('AuthenticationProtocol =~ "deviceCode"', source)
                self.assertIn("join kind=inner ProtocolEvidence on TenantKey, AccountObjectId, ClientKey, CorrelationId, EvidenceResult", source)
                self.assertIn("Timestamp between (EvidenceTime - 2m .. EvidenceTime + 2m)", source)
                self.assertIn("isempty(EvidenceSessionId) or SessionId == EvidenceSessionId", source)
                self.assertEqual(source.count("    ConfirmedSignins\n"), 2)
                self.assertIn("SessionId, TenantKey, ", source)

    def test_cross_stream_pair_requires_protocol_and_exact_context(self):
        record = dict(tenant="a", user="u", client="c", correlation="event",
                      session="session", protocol="deviceCode", result="50199", minute=1)
        success = dict(record, result="0", minute=6)

        def matches(left, right):
            return (all(row["protocol"].lower() == "devicecode" for row in (left, right))
                    and all(left[k] and left[k] == right[k] for k in ("tenant", "user", "client", "correlation"))
                    and (not left["session"] or not right["session"] or left["session"] == right["session"])
                    and left["result"] == "50199" and right["result"].lower() in ("0", "success")
                    and 0 <= right["minute"] - left["minute"] <= 5)

        self.assertTrue(matches(record, success))
        self.assertTrue(matches(record, dict(success, session="", result="Success")))
        for key in ("tenant", "user", "client", "correlation", "protocol", "result", "session"):
            with self.subTest(key=key):
                self.assertFalse(matches(record, dict(success, **{key: "other"})))
                self.assertFalse(matches(dict(record, **{key: "other"}), success))
        for minute in (0, 7):
            self.assertFalse(matches(record, dict(success, minute=minute)))

    def test_report_only_example_is_pilot_scoped_with_explicit_recovery_exclusions(self):
        policy = json.loads((ROOT / "examples/device-code-report-only.json").read_text(encoding="utf-8"))
        self.assertEqual(policy["state"], "enabledForReportingButNotEnforced")
        conditions = policy["conditions"]
        self.assertEqual(conditions["authenticationFlows"], {"transferMethods": "deviceCodeFlow"})
        self.assertEqual(conditions["clientAppTypes"], ["all"])
        self.assertEqual(conditions["applications"], {"includeApplications": ["All"]})
        users = conditions["users"]
        self.assertEqual(set(users), {"includeGroups", "excludeGroups", "excludeUsers"})
        self.assertEqual(users["includeGroups"], ["<reviewed-pilot-group-object-id>"])
        self.assertEqual(len(set(users["excludeUsers"])), 2)
        for user in users["excludeUsers"]:
            self.assertRegex(user, "^<reviewed-emergency-access-user-[12]-object-id>$")
        self.assertEqual(users["excludeGroups"], ["<reviewed-time-limited-exceptions-group-object-id>"])
        self.assertEqual(policy["grantControls"], {"operator": "OR", "builtInControls": ["block"]})
