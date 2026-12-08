# PipesHub Incident Fixer Bot

A demo bot that takes a security incident reported in Slack all the way to a reviewed fix:

1. Someone posts an incident in the incident Slack channel.
2. **PipesHub gathers context** from every connected source in one grounded answer: the severity and fix deadline from the incident policy (Confluence), similar past incidents and their fixes (Jira, postmortems), earlier warnings (Slack), and how much the endpoint is used (an analytics export). Each source is listed with a link.
3. A **PipesHub agent** files the Jira ticket with that severity, priority, labels and a due date from the policy.
4. **Claude Code** runs headless on the target repo and writes the fix, guided by that context. It returns a structured summary (title, root cause, fix, tests, impact, risk).
5. The bot **runs the repo's tests** (a failure blocks the PR), finds the commit that introduced the bug with `git blame`, pushes a `fix/...` branch and opens a PR with a conventional title, a full description (root cause, fix, test output, security impact, rollout, sources, checklist), labels, and a review request for the `CODEOWNERS` owner.
6. It waits for **CI**, then the agent links the PR in Jira and moves the ticket to *Under Review*, and the feature owner gets a Slack DM.
7. When the owner **approves** the PR, a GitHub webhook reaches the bot. It squash-merges the PR (`MERGE_ON_APPROVAL`), **PipesHub** drafts the reply to the reporter, and the agent writes a **postmortem draft in Confluence** and moves the ticket to *Done*.

Progress is posted in the incident's Slack thread at every step, including failures.

All PipesHub calls go through the official Python SDK (`pipeshub-sdk`). `agents.create_agent_conversation` runs the agent for every Jira change: creating the ticket, commenting the PR link and moving it to review. `conversations.create_conversation` gathers the context (with its citations) and drafts the reply. The agent also writes the Confluence postmortem. The bot itself holds no Jira credentials.

## Requirements

- Python 3.10+, `git`
- [Claude Code](https://docs.claude.com/en/docs/claude-code) (`claude` on `PATH`), logged in or with `ANTHROPIC_API_KEY` set
- A public URL for the GitHub webhook (for a demo: `ngrok http 8080` or `cloudflared tunnel --url http://localhost:8080`)

## Setup

### Slack app
1. Create an app at api.slack.com/apps and turn on **Socket Mode**. Create an app-level token with `connections:write`: this is `SLACK_APP_TOKEN`.
2. Add these bot scopes: `channels:history`, `groups:history`, `chat:write`. (PipesHub's Slack connector, if it uses the same app, also needs `channels:read`, `groups:read`, `users:read` and `files:read`.)
3. Under **Event Subscriptions**, subscribe to the bot events `message.channels` and `message.groups`.
4. Install the app and copy the bot token: this is `SLACK_BOT_TOKEN`.
5. Invite the bot to the incident channel, and put that channel's ID in `INCIDENT_CHANNEL_ID`.

### PipesHub
1. Create a personal access token for the bot's PipesHub user: `PIPESHUB_BEARER_AUTH`.
2. Create an agent with the **Jira** toolset (and **Confluence**, for postmortems) enabled, and put its key in `PIPESHUB_AGENT_KEY`.
3. **Set the Jira "create issue", "add comment" and "update issue" tools, and Confluence "create page", to Allow (don't ask) for this agent or user.** PipesHub asks for approval before write tools by default. The bot runs unattended and cannot click an approval card, so without this rule no ticket is created.
4. Connect and index the sources the context step should read: Confluence (policy, postmortems, checklists), Jira (past incidents), Slack (engineering channels) and any analytics exports (upload them to a collection).

### Jira
The Jira account connected to the PipesHub agent must be able to create and edit issues in `JIRA_PROJECT_KEY`. The project's workflow needs a transition into the status in `JIRA_REVIEW_STATUS` (default `Under Review`).

### GitHub
1. `GITHUB_TOKEN`: a fine-grained token on `GITHUB_REPO` with **Contents: read/write**, **Pull requests: read/write**, **Issues: read/write** (labels) and **Checks: read** (CI status).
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
2. Watch the thread: what PipesHub found (with sources), the Jira ticket with severity and due date, Claude Code working, then the PR with test and CI results.
3. The owner gets a DM with the PR. They approve it on GitHub.
4. The PR is merged, the reporter gets a reply in the thread, and a postmortem draft appears in Confluence.

## Security notes

- Incident text comes from Slack, so treat it as untrusted. Claude Code gets only file tools (`Read`, `Edit`, `Write`, `Glob`, `Grep`): no shell and no web access. It also runs without the bot's secrets in its environment. The bot does the git push and opens the PR itself.
- Webhook requests are rejected unless their `X-Hub-Signature-256` matches `GITHUB_WEBHOOK_SECRET`.
- The GitHub token is redacted from any git error the bot posts to Slack.

## Limits

- One target repository (`GITHUB_REPO`).
- State lives in a local SQLite file (`DB_PATH`). Run a single instance.
- Without `MERGE_ON_APPROVAL`, approval triggers the "fixed" reply before the PR is merged.
- The postmortem and the Jira *Done* move happen only when `CONFLUENCE_SPACE` is set. It must be the space's numeric ID (the Confluence tools reject the space key).
- PipesHub's backend ends an agent call after 5 minutes, so the postmortem prompt tells the agent to write the page without reading other pages first.
