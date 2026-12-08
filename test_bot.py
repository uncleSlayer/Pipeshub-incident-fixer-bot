import hashlib
import hmac
import os
import tempfile
import unittest
from unittest import mock

import bot


class PureLogic(unittest.TestCase):
    def test_parse_jira_key(self):
        self.assertEqual(bot.parse_jira_key("Done.\n**CREATED: SEC-42**", "SEC"), "SEC-42")
        self.assertIsNone(bot.parse_jira_key("Similar to SEC-7, but I could not create it", "SEC"))
        self.assertIsNone(bot.parse_jira_key("CREATED: OPS-1", "SEC"))

    def test_owner_for_longest_prefix(self):
        owners = {"src/": "U_SRC", "src/auth/": "U_AUTH"}
        self.assertEqual(bot.owner_for(["src/auth/login.py"], owners, "U_DEF"), "U_AUTH")
        self.assertEqual(bot.owner_for(["src/api.py"], owners, "U_DEF"), "U_SRC")
        self.assertEqual(bot.owner_for(["README.md"], owners, "U_DEF"), "U_DEF")

    def test_signature(self):
        body = b'{"a":1}'
        sig = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
        self.assertTrue(bot.valid_signature("s3cret", body, sig))
        self.assertFalse(bot.valid_signature("wrong", body, sig))
        self.assertFalse(bot.valid_signature("s3cret", body, None))

    def test_is_new_incident(self):
        base = {"channel": "C1", "ts": "1.0", "user": "U1", "text": "SQL injection in /login"}
        self.assertTrue(bot.is_new_incident(base, "C1"))
        self.assertFalse(bot.is_new_incident(base, "C2"))
        for extra in ({"thread_ts": "0.5"}, {"bot_id": "B1"}, {"subtype": "message_changed"}, {"text": " "}):
            self.assertFalse(bot.is_new_incident({**base, **extra}, "C1"))

    def test_answer_text_from_sdk_model(self):
        conv = bot.models.Conversation.model_validate({"messages": [
            {"messageType": "user_query", "content": "q"},
            {"messageType": "bot_response", "content": " answer "}]})
        self.assertEqual(bot.answer_text(conv), "answer")
        failed = bot.models.Conversation.model_validate({"status": "Failed", "failReason": "no model"})
        self.assertRaisesRegex(RuntimeError, "no model", bot.answer_text, failed)

    def test_jira_update_requires_confirmation(self):
        with mock.patch.object(bot, "ask_agent", return_value="Done.\nUPDATED: SEC-1"):
            bot.link_pr_and_move_to_review("SEC-1", "https://x/pull/1")
        with mock.patch.object(bot, "ask_agent", return_value="I could not find that status"):
            self.assertRaises(RuntimeError, bot.link_pr_and_move_to_review, "SEC-1", "https://x/pull/1")

    def test_safe_query_has_no_tags(self):
        self.assertEqual(bot.safe_query("see <https://x|link> from <@U1>"), "see (https://x|link) from (@U1)")

    def test_slack_text(self):
        md = "### [BS-1](<https://j/BS-1>)\n---\n* **Date:** Aug 14 [1](<http://p/r#b=1>)\n  * nested"
        self.assertEqual(bot.slack_text(md), "*<https://j/BS-1|BS-1>*\n• *Date:* Aug 14 <http://p/r#b=1|1>\n  • nested")

    def test_run_redacts_secret(self):
        with self.assertRaises(RuntimeError) as ctx:
            bot.run(["sh", "-c", "echo token-abc >&2; exit 1"], os.getcwd(), "token-abc")
        self.assertNotIn("token-abc", str(ctx.exception))


    def test_gather_context_parses_severity(self):
        ans = "## Severity\nSEV-2, fix in 72 hours [1](http://p/r1)\n## Impact\n6 cross-account requests\nSEVERITY: SEV-2\nDEADLINE_HOURS: 72"
        with mock.patch.object(bot, "ask_with_sources", return_value=(ans, [{"app": "Confluence", "name": "Policy", "url": ""}])):
            ctx = bot.gather_context("export IDOR")
        self.assertEqual((ctx["severity"], ctx["deadline_hours"]), ("SEV-2", 72))
        self.assertNotIn("DEADLINE_HOURS", ctx["summary"])
        self.assertEqual(bot.section(ctx["summary"], "Impact"), "6 cross-account requests")
        self.assertEqual(bot.strip_citations("fix in 72 hours [1](http://p/r1), [2](<http://p/r2>)."), "fix in 72 hours.")

    def test_parse_fix_json(self):
        d = bot.parse_fix_json('Done.\n{"title": "fix(api): check owner", "fix": ["a"], "tests": "test_x"}\n')
        self.assertEqual((d["title"], d["fix"], d["tests"], d["risk"]), ("fix(api): check owner", ["a"], ["test_x"], ""))
        self.assertEqual(bot.parse_fix_json("no json")["title"], "fix: security incident")
        self.assertEqual(bot.slug("fix(api): Enforce account ownership on export download"), "enforce-account-ownership-on-export")

    @mock.patch.dict(os.environ, {"CONFLUENCE_SPACE": "123", "JIRA_BASE_URL": "https://x.atlassian.net"})
    def test_write_postmortem_prompt_and_page(self):
        d = {"title": "fix(api): enforce export ownership", "report": "r", "severity": "SEV-2", "impact": "i",
             "root_cause": "rc", "fix": ["check owner", "return 404"], "tests": ["t1"]}
        with mock.patch.object(bot, "ask_agent", return_value="Done.\nPAGE: https://x/wiki/p?pageId=9).") as ask:
            self.assertEqual(bot.write_postmortem("BS-4", d, "https://gh/pr/7"), "https://x/wiki/p?pageId=9")
        q = ask.call_args[0][0]
        self.assertIn("space_id 123 titled 'Postmortem: Enforce export ownership (BS-4)'", q)
        self.assertIn("- check owner\n- return 404", q)

    def test_codeowners_last_match_wins_and_skips_teams(self):
        co = "# owners\n*  @lead\n/api/  @alice @org/team\n/api/app.py @bob\n"
        self.assertEqual(bot.codeowners(co, ["api/app.py"]), ["bob"])
        self.assertEqual(bot.codeowners(co, ["api/db.py", "README.md"]), ["alice", "lead"])

    def test_plain_text(self):
        self.assertEqual(bot.plain_text("## Impact\n**6** calls to `x` in [BS-1](https://j/BS-1) [2](http://p/r)"),
                         "Impact\n6 calls to x in BS-1 (https://j/BS-1)")

    def test_source_labels(self):
        self.assertEqual(bot.source_label("SLACK WORKSPACE", "eng-api_2026-12-08_09-18-13"), ("Slack", "#eng-api"))
        self.assertEqual(bot.source_label("JIRA", "[BS-1] SECURITY (Aug 14): invoices"), ("Jira", "BS-1"))
        self.assertEqual(bot.source_label("KB", "posthog-export_exports-download_last-30-days"),
                         ("PostHog", "export: exports download, last 30 days"))
        self.assertEqual(bot.source_label("CONFLUENCE", "Policy"), ("Confluence", "Policy"))

    def test_due_date_rounds_up_to_days(self):
        self.assertEqual(bot.due_date(72, bot.date(2026, 12, 8)), bot.date(2026, 12, 11))
        self.assertEqual(bot.due_date(5, bot.date(2026, 12, 8)), bot.date(2026, 12, 9))

    def test_pr_body_and_sources(self):
        ctx = {"severity": "SEV-2", "deadline_hours": 72, "summary": "## Impact\n6 requests",
               "sources": [{"app": "Jira", "name": "BS-1", "url": "https://j/BS-1"}, {"app": "Knowledge base", "name": "posthog", "url": ""}]}
        d = {"root_cause": "No owner check.", "origin": "abc123 API: download (Sid, 2026-12-01)", "fix": ["Check owner"],
             "tests": ["test_x"], "test_output": "6 passed", "security_impact": "Cross-tenant read.", "risk": "Low."}
        body = bot.pr_body("BS-4", ctx, d, "pytest -q")
        for part in ("## Root cause", "Introduced in abc123", "`test_x`", "6 passed", "6 requests", "- Jira: [BS-1](https://j/BS-1)", "- Knowledge base: posthog"):
            self.assertIn(part, body)
        self.assertEqual(bot.sources_line(ctx["sources"]), "_Sources (Jira, Knowledge base):_ <https://j/BS-1|BS-1> · posthog")

class Flow(unittest.TestCase):
    """End-to-end flow with every external system mocked."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        env = {"DB_PATH": f"{self.tmp.name}/t.db", "GITHUB_REPO": "acme/app", "DEFAULT_OWNER_SLACK_ID": "U_OWNER",
               "FEATURE_OWNERS": '{"auth/": "U_AUTH"}', "CONFLUENCE_SPACE": "SEC"}
        self.env = mock.patch.dict(os.environ, env)
        self.env.start()
        bot.init_db()
        bot.slack = mock.Mock()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def posts(self):
        return [(c.kwargs["channel"], c.kwargs["text"]) for c in bot.slack.chat_postMessage.call_args_list]

    CTX = {"summary": "## Impact\n6 requests", "sources": [], "severity": "SEV-2", "deadline_hours": 72}
    FIX = {"title": "fix(auth): escape login query", "root_cause": "Unescaped input.", "fix": ["Use bound params"],
           "tests": ["test_login"], "security_impact": "", "risk": "", "changed": ["auth/login.py"],
           "tests_ok": True, "test_output": "3 passed", "reviewers": ["alice"], "branch": "fix/sec-1-x", "base": "main"}

    @mock.patch.object(bot, "write_postmortem", return_value="https://wiki/pm")
    @mock.patch.object(bot, "wait_for_ci", return_value="success")
    @mock.patch.object(bot, "link_pr_and_move_to_review")
    @mock.patch.object(bot, "open_pr", return_value=(7, "https://github.com/acme/app/pull/7", "sha1"))
    @mock.patch.object(bot, "fix_with_claude", return_value=FIX)
    @mock.patch.object(bot, "gather_context", return_value=CTX)
    @mock.patch.object(bot, "create_jira_ticket", return_value="SEC-1")
    @mock.patch.object(bot, "ask_pipeshub", return_value="Fixed, thanks!")
    def test_incident_then_approval(self, ask, create, ctx, fix, pr, link, ci, pm):
        bot.handle_incident("C1", "1.0", "U_REPORTER", "login is injectable")
        bot.handle_incident("C1", "1.0", "U_REPORTER", "login is injectable")  # redelivery is ignored
        self.assertEqual(create.call_count, 1)
        link.assert_called_once_with("SEC-1", "https://github.com/acme/app/pull/7")
        dm = [t for c, t in self.posts() if c == "U_AUTH"]
        self.assertTrue(dm and "CI green" in dm[0] and "3 passed" in dm[0])
        self.assertIn("review requested from @alice", self.posts()[-1][1])

        bot.handle_approval("acme/app", 7, "reviewer")
        bot.handle_approval("acme/app", 7, "reviewer")  # second approval is ignored
        self.assertEqual(ask.call_count, 1)
        self.assertEqual(self.posts()[-2], ("C1", "<@U_REPORTER> Fixed, thanks!"))
        self.assertIn("https://wiki/pm", self.posts()[-1][1])
        self.assertEqual(pm.call_args.args[1]["root_cause"], "Unescaped input.")

    @mock.patch.object(bot, "open_pr")
    @mock.patch.object(bot, "fix_with_claude", return_value={**FIX, "tests_ok": False, "test_output": "1 failed"})
    @mock.patch.object(bot, "gather_context", return_value=CTX)
    @mock.patch.object(bot, "create_jira_ticket", return_value="SEC-1")
    def test_failing_tests_block_the_pr(self, create, ctx, fix, pr):
        bot.handle_incident("C1", "3.0", "U_REPORTER", "x")
        pr.assert_not_called()
        self.assertIn("1 failed", self.posts()[-1][1])

    @mock.patch.object(bot, "gather_context", side_effect=RuntimeError("agent refused"))
    def test_failure_is_reported_in_thread(self, _):
        bot.handle_incident("C1", "2.0", "U_REPORTER", "x")
        self.assertIn("agent refused", self.posts()[-1][1])


if __name__ == "__main__":
    unittest.main()
