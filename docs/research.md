# Why a desktop policy SDK?

Background research from before Rulepin was built. It explains why the project exists and what it borrowed.

An IT administrator wants to turn off one capability for everyone using an app.
The app developer has to answer three questions: where did the administrator
put the policy, can the app trust it, and which code actually enforces it?
The first two recur across apps. The third depends on what the app does.

## Evidence and limits

- [Obsidian administrators](https://forum.obsidian.md/t/add-enterprise-control-for-plugins-and-sync/83856)
  described blocked deployments over sync and plugin restrictions. One would
  consider paying for Sync if other destinations could be restricted.
- [Cursor administrators](https://forum.cursor.com/t/add-mdm-support-for-macos-jamf-kandji-intune/92325)
  described scripting user settings to satisfy rollout requirements. A
  script that seeds a preference cannot guarantee the user won't change it.
- [Docker Desktop](https://docs.docker.com/desktop/enterprise/hardened-desktop/settings-management/)
  includes managed settings in its Business subscription. This shows how a
  vendor packages the feature, not whether vendors will buy an SDK.
- [Linux policy requests](https://github.com/coder/code-server/discussions/7574)
  support including Ubuntu. They don't establish the relative size of demand.

These are examples, not a market survey. The open question is whether teams
prefer a shared dependency over maintaining a small app-specific loader.
Measure that by integrating a second, unrelated app after Anchor, tracking
what it can reuse without changes and what still requires native code.

## Prior art and design decisions

| Reference | What to borrow |
| --- | --- |
| [Tailscale syspolicy](https://github.com/tailscale/tailscale/tree/main/util/syspolicy) | Separate platform stores from application policy keys. [Linux](https://tailscale.com/docs/integrations/mdm/linux) uses a file that administrators distribute. |
| [VS Code](https://code.visualstudio.com/docs/enterprise/policies) | Publish the same setting names for Windows, macOS and Linux. Its [Node watcher](https://github.com/microsoft/vscode-policy-watcher) has a [stub Linux backend](https://github.com/microsoft/vscode-policy-watcher/blob/main/src/linux/PolicyWatcher.cc). |
| [T3 Code](https://github.com/pingdotgg/t3code/blob/main/docs/user/managed-policy.md) | Distinguish locked settings from defaults, load once at startup, and diagnose conflicting sources rather than silently choosing one. |
| [VS Code agent instructions](https://github.com/microsoft/vscode/blob/main/.github/skills/policy-and-managed-settings/SKILL.md) | Teach the coding agent how policy metadata connects to templates and tests. Keep generated admin files in sync with the app's schema. |

## First consumer: Anchor

Anchor already has a loader shared by its desktop and server processes.
Replace the reading step behind `readManagedPolicy` first, and keep the
client summary and server enforcement in Anchor. The plan is in
[anchor-integration.md](anchor-integration.md).

An earlier TypeScript prototype of this project left the platform readers
to the app, which had to inject a registry reader and a managed-preferences
reader. Rulepin moved them into a Rust core so that every language binding
reads the same sources the same way, and so that an app adds one dependency
instead of writing native code. The core does not depend on Electron or on
a user interface.

Before switching either entry point, run the old and new loaders against the
same fixtures. Compare the decoded policy or error category, not raw logs:

1. No configured source: preserve ordinary user settings.
2. One valid source: an overridable default yields to a saved value; a lock
   takes precedence even when its value is `false`. Removing the lock and
   restarting restores the saved choice.
3. An unreadable, untrusted or malformed source: stop startup with an
   actionable error. Never treat an error as an unmanaged machine.
4. Native policy plus a file on macOS, or one policy set both as locked and
   as a default: report conflict.
5. Attempt a change through the server API with the UI bypassed. The app
   must still enforce the lock.

Then verify on a managed Mac (forced profile versus ordinary preferences),
Windows 11 (Group Policy and Intune), and Ubuntu (root-owned file versus
user-writable replacement). What has been verified so far is listed in
[platforms.md](platforms.md). Rulepin is not an enrollment service or a
device manager, and enforcement stays in the app.
