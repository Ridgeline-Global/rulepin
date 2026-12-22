# Why a desktop policy SDK?

Background research from before Rulepin was built. It explains why the project exists and what it borrowed. Parts describe the first, general design. The [README](../README.md) says what Rulepin does now.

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
