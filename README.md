# PipesHub Incident Fixer Bot

A demo bot that takes a security incident reported in Slack all the way to a reviewed fix:

1. Someone posts an incident in the incident Slack channel.
2. A **PipesHub agent** creates a Jira ticket for it.
3. **PipesHub** searches the company's connected sources for similar past incidents.
4. **Claude Code** runs headless on a fresh branch of the target repo and writes a fix, using the incident and that history.
5. The bot pushes the branch and opens a PR. It attaches the PR link to the Jira ticket and moves the ticket to *Under Review*.
6. The feature owner gets a Slack DM asking them to review the PR.
7. When the owner **approves** the PR, a GitHub webhook reaches the bot. **PipesHub** drafts a reply, and the bot posts it in the incident thread, addressed to the reporter.

Progress is posted in the incident's Slack thread at every step, including failures.

All PipesHub calls go through the official Python SDK (`pipeshub-sdk`). `agents.create_agent_conversation` runs the agent for every Jira change: creating the ticket, commenting the PR link and moving it to review. `conversations.create_conversation` handles the history search and the reply. The bot itself holds no Jira credentials.

## Requirements

- Python 3.10+, `git`
- [Claude Code](https://docs.claude.com/en/docs/claude-code) (`claude` on `PATH`), logged in or with `ANTHROPIC_API_KEY` set
- A public URL for the GitHub webhook (for a demo: `ngrok http 8080` or `cloudflared tunnel --url http://localhost:8080`)

## Setup

### Slack app
1. Create an app at api.slack.com/apps and turn on **Socket Mode**. Create an app-level token with `connections:write`: this is `SLACK_APP_TOKEN`.
2. Add these bot scopes: `channels:history`, `groups:history`, `chat:write`.
3. Under **Event Subscriptions**, subscribe to the bot events `message.channels` and `message.groups`.
4. Install the app and copy the bot token: this is `SLACK_BOT_TOKEN`.
5. Invite the bot to the incident channel, and put that channel's ID in `INCIDENT_CHANNEL_ID`.

### PipesHub
1. Create a personal access token for the bot's PipesHub user: `PIPESHUB_BEARER_AUTH`.
2. Create an agent with the **Jira** toolset enabled, and put its key in `PIPESHUB_AGENT_KEY`.
3. **Set the Jira "create issue", "add comment" and "update issue" tools to Allow (don't ask) for this agent or user.** PipesHub asks for approval before write tools by default. The bot runs unattended and cannot click an approval card, so without this rule no ticket is created.
4. Make sure Jira, Slack and Confluence (where your past incidents and postmortems live) are connected and indexed, so the history search finds something.

### Jira
The Jira account connected to the PipesHub agent must be able to create and edit issues in `JIRA_PROJECT_KEY`. The project's workflow needs a transition into the status in `JIRA_REVIEW_STATUS` (default `Under Review`).

### GitHub
1. `GITHUB_TOKEN`: a fine-grained token on `GITHUB_REPO` with **Contents: read/write** and **Pull requests: read/write**.
2. In the repo, go to **Settings → Webhooks → Add webhook**:
   - Payload URL: `https://<your public URL>/` (any path works)
   - Content type: `application/json`
   - Secret: the value of `GITHUB_WEBHOOK_SECRET`
   - Events: **Pull request reviews** only

### Owners
`DEFAULT_OWNER_SLACK_ID` reviews every fix unless `FEATURE_OWNERS` matches. `FEATURE_OWNERS` is optional JSON that maps a path prefix to a Slack user ID. The owner of the longest prefix matching a changed file is asked to review.

## Run

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # fill it in
set -a; . ./.env; set +a
python bot.py
```

Tests (no external services needed):

```bash
python -m unittest -v
```

## Demo script

1. In the incident channel, post: *"The /login endpoint is vulnerable to SQL injection through the username field."*
2. Watch the thread: Jira ticket, similar past incidents, Claude Code working, then the PR link.
3. The owner gets a DM with the PR. They approve it on GitHub.
4. The reporter gets a reply in the thread saying the issue is fixed.

## Security notes

- Incident text comes from Slack, so treat it as untrusted. Claude Code gets only file tools (`Read`, `Edit`, `Write`, `Glob`, `Grep`): no shell and no web access. It also runs without the bot's secrets in its environment. The bot does the git push and opens the PR itself.
- Webhook requests are rejected unless their `X-Hub-Signature-256` matches `GITHUB_WEBHOOK_SECRET`.
- The GitHub token is redacted from any git error the bot posts to Slack.

## Limits

- One target repository (`GITHUB_REPO`).
- State lives in a local SQLite file (`DB_PATH`). Run a single instance.
- Approval triggers the "fixed" reply even before the PR is merged, as the flow above specifies.
