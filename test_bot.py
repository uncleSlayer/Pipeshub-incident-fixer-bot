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


class Flow(unittest.TestCase):
    """End-to-end flow with every external system mocked."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        env = {"DB_PATH": f"{self.tmp.name}/t.db", "GITHUB_REPO": "acme/app", "DEFAULT_OWNER_SLACK_ID": "U_OWNER",
               "FEATURE_OWNERS": '{"auth/": "U_AUTH"}'}
        self.env = mock.patch.dict(os.environ, env)
        self.env.start()
        bot.init_db()
        bot.slack = mock.Mock()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def posts(self):
        return [(c.kwargs["channel"], c.kwargs["text"]) for c in bot.slack.chat_postMessage.call_args_list]

    @mock.patch.object(bot, "link_pr_and_move_to_review")
    @mock.patch.object(bot, "open_pr", return_value=(7, "https://github.com/acme/app/pull/7"))
    @mock.patch.object(bot, "fix_with_claude", return_value=("incident/sec-1", "main", ["auth/login.py"], "fixed"))
    @mock.patch.object(bot, "find_past_incidents", return_value="SEC-3 in 2025, same bug")
    @mock.patch.object(bot, "create_jira_ticket", return_value="SEC-1")
    @mock.patch.object(bot, "ask_pipeshub", return_value="Fixed, thanks!")
    def test_incident_then_approval(self, ask, create, past, fix, pr, link):
        bot.handle_incident("C1", "1.0", "U_REPORTER", "login is injectable")
        bot.handle_incident("C1", "1.0", "U_REPORTER", "login is injectable")  # redelivery is ignored
        self.assertEqual(create.call_count, 1)
        link.assert_called_once_with("SEC-1", "https://github.com/acme/app/pull/7")
        self.assertIn("U_AUTH", [c for c, _ in self.posts()])  # owner DM

        bot.handle_approval("acme/app", 7, "reviewer")
        bot.handle_approval("acme/app", 7, "reviewer")  # second approval is ignored
        self.assertEqual(ask.call_count, 1)
        self.assertEqual(self.posts()[-1], ("C1", "<@U_REPORTER> Fixed, thanks!"))

    @mock.patch.object(bot, "create_jira_ticket", side_effect=RuntimeError("agent refused"))
    def test_failure_is_reported_in_thread(self, _):
        bot.handle_incident("C1", "2.0", "U_REPORTER", "x")
        self.assertIn("agent refused", self.posts()[-1][1])


if __name__ == "__main__":
    unittest.main()
